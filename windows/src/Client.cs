using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace KeyBridge
{
    public interface IPointer
    {
        Point Position();
        void MoveTo(Point p);
        Rectangle[] Screens();
    }

    // Edge numbers are the Mac's edge the pointer left through: 0 left, 1 right, 2 top, 3 bottom.
    public static class Edges
    {
        public static bool Inside(Rectangle[] screens, Point p)
        {
            foreach (Rectangle r in screens) if (r.Contains(p)) return true;
            return false;
        }

        static Rectangle ScreenOf(Rectangle[] screens, Point p)
        {
            Rectangle best = screens[0];
            long bestD = long.MaxValue;
            foreach (Rectangle r in screens)
            {
                Point c = Clamp(r, p);
                long dx = c.X - p.X, dy = c.Y - p.Y, d = dx * dx + dy * dy;
                if (d < bestD) { bestD = d; best = r; }
            }
            return best;
        }

        public static Point Clamp(Rectangle r, Point p)
        {
            return new Point(Math.Max(r.Left, Math.Min(r.Right - 1, p.X)), Math.Max(r.Top, Math.Min(r.Bottom - 1, p.Y)));
        }

        // Where the pointer appears when entering from the Mac.
        public static Point EntryPoint(Rectangle[] screens, int edge, int frac)
        {
            Rectangle s = screens[0];
            foreach (Rectangle r in screens)
                if ((edge == 1 && r.Left < s.Left) || (edge == 0 && r.Right > s.Right) ||
                    (edge == 3 && r.Top < s.Top) || (edge == 2 && r.Bottom > s.Bottom)) s = r;
            int x = s.Left + (int)((long)frac * (s.Width - 1) / 65535);
            int y = s.Top + (int)((long)frac * (s.Height - 1) / 65535);
            if (edge == 1) x = s.Left + 2;
            else if (edge == 0) x = s.Right - 3;
            else if (edge == 3) y = s.Top + 2;
            else y = s.Bottom - 3;
            return new Point(x, y);
        }

        // Moves and clamps. Returns true, with the position along the edge, when the pointer goes back to the Mac.
        public static bool Step(Rectangle[] screens, Point from, int dx, int dy, int edge, out Point to, out int frac)
        {
            frac = 0;
            to = new Point(from.X + dx, from.Y + dy);
            if (Inside(screens, to)) return false;
            Rectangle s = ScreenOf(screens, from);
            Point wanted = to;
            to = Clamp(s, to);
            bool exit = (edge == 1 && wanted.X < s.Left && dx < 0 && !Inside(screens, new Point(s.Left - 1, to.Y)))
                || (edge == 0 && wanted.X >= s.Right && dx > 0 && !Inside(screens, new Point(s.Right, to.Y)))
                || (edge == 3 && wanted.Y < s.Top && dy < 0 && !Inside(screens, new Point(to.X, s.Top - 1)))
                || (edge == 2 && wanted.Y >= s.Bottom && dy > 0 && !Inside(screens, new Point(to.X, s.Bottom)));
            if (exit)
                frac = edge <= 1 ? (int)((long)(to.Y - s.Top) * 65535 / Math.Max(1, s.Height - 1))
                                 : (int)((long)(to.X - s.Left) * 65535 / Math.Max(1, s.Width - 1));
            return exit;
        }
    }

    public sealed class Client
    {
        readonly object gate = new object();
        readonly Mapper mapper;
        readonly IPointer pointer;
        readonly System.Threading.Timer timer;
        readonly Stopwatch clock = Stopwatch.StartNew();
        SecureChannel channel;
        TcpClient tcp;
        volatile bool stop;
        bool active;
        int edge;
        uint epoch;
        Point pos;
        long lastMove = -1000;

        public Action<string> Status = delegate { };
        public Action<string> ClipReceived = delegate { };
        public double MouseSpeed = 1.0;
        public string FileRoot;                          // null: no file sharing here
        public Action<Func<IFrames>> FileDial;           // instead: someone else carries the files; null ends it
        public Action<FileLink> FilesConnecting = delegate { };
        public Action LeftWindows = delegate { };        // the pointer went to the Mac; called while locked
        FileLink files;
        public ITouchpad Touchpad;                       // null: no trackpad gestures
        readonly TouchState touch = new TouchState();
        bool touching, padOpen;                          // the Mac was told; the device works right now
        long padRetry;
        double restX, restY;
        public string MachineName = Environment.MachineName;
        public byte[] DeviceId = new byte[16];
        public Action<byte[]> Paired = delegate { };         // the key to keep; called before it is used
        public Action<string> PairNumber = delegate { };     // to show; null when the question is over
        volatile bool confirmed;
        public int ConfirmMs = 60000;

        public Client(IOutput output, IPointer p, KeyMap map)
        {
            pointer = p;
            mapper = new Mapper(output, map);
            timer = new System.Threading.Timer(delegate { lock (gate) if (active) mapper.Tick(clock.ElapsedMilliseconds); }, null, 25, 25);
        }

        public void SetMap(KeyMap m) { lock (gate) { mapper.ReleaseAll(); mapper.Map = m; } }

        public void Start(string host, int port, string code) { Start(host, port, Credentials.FromCode(code), false); }

        // mayAsk: the user wants to connect, so the Mac may be asked when it does not know this PC.
        public void Start(string host, int port, Credentials credentials, bool mayAsk)
        {
            Thread t = new Thread(delegate () { Loop(host, port, credentials, mayAsk); });
            t.IsBackground = true;
            t.Start();
        }

        void Loop(string host, int port, Credentials credentials, bool mayAsk)
        {
            while (!stop)
            {
                bool paired = false;
                try
                {
                    Status("연결하는 중: " + host);
                    if (credentials == null)
                    {
                        if (!mayAsk) { Status("설정에서 연결을 눌러 주세요"); return; }
                        mayAsk = false;                          // asks once; the user may press again
                        credentials = Ask(host, port);
                        if (credentials == null) return;
                        continue;
                    }
                    RunOnce(host, port, credentials, ref paired);
                }
                catch (Exception e)
                {
                    if (stop) break;
                    bool refused = !paired && (e is UnknownDeviceException || (credentials != null && credentials.Id == null && (e is CryptographicException || e is EndOfStreamException)));
                    if (refused && mayAsk) { credentials = null; continue; }
                    if (e is UnknownDeviceException) { Status("맥에서 허용이 해제됐습니다. 설정에서 연결을 눌러 주세요"); return; }
                    if (credentials == null) { Status("연결 실패: " + e.Message); return; }
                    Status(paired ? "연결 끊김, 다시 시도합니다"
                        : (e is CryptographicException || e is EndOfStreamException) ? "연결 거부: 설정에서 연결을 눌러 주세요 (페어링 코드가 맞지 않습니다)"
                        : "연결 실패: " + e.Message);
                }
                for (int i = 0; i < 20 && !stop; i++) Thread.Sleep(100);
            }
        }

        // The user saw the same number on the Mac. Without this a machine that only pretends to be the Mac could allow itself.
        public void ConfirmNumber() { confirmed = true; }

        // Asks the Mac's user. null when the answer is no; then the status says why.
        Credentials Ask(string host, int port)
        {
            TcpClient c = new TcpClient();
            SecureChannel ch = null;
            try
            {
                lock (gate) { if (stop) return null; tcp = c; }
                IAsyncResult ar = c.BeginConnect(host, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(5000)) throw new IOException("응답이 없습니다");
                c.EndConnect(ar);
                c.NoDelay = true;
                c.ReceiveTimeout = 5000;
                c.SendTimeout = 3000;
                string number;
                try { ch = SecureChannel.Pair(c.GetStream(), out number); }
                catch (IOException) { throw new IOException("맥의 KeyBridge가 0.6.0 이상인지 확인하세요"); }
                confirmed = false;
                ch.Send(Msg.Make(Msg.PairHello, Msg.U8(Msg.Version), DeviceId, Encoding.UTF8.GetBytes(MachineName)));
                c.ReceiveTimeout = 75000;                        // the Mac gives its user 60 s
                PairNumber(Pairing.Pretty(number));
                Status("양쪽 번호가 같으면 맥에서 허용, 이 PC에서 확인을 눌러 주세요: " + Pairing.Pretty(number));
                byte[] m = ch.Receive();
                if (m[0] == Msg.PairOk && m.Length == 34 && m[1] == Msg.Version)
                {
                    Status("맥에서 허용했습니다. 번호가 같으면 이 PC에서도 확인을 눌러 주세요");
                    for (int i = 0; i < ConfirmMs / 50 && !confirmed && !stop; i++) Thread.Sleep(50);
                    if (stop) return null;
                    if (!confirmed) { Status("번호를 확인하지 않아 연결하지 않았습니다"); return null; }
                    byte[] key = new byte[32];
                    Buffer.BlockCopy(m, 2, key, 0, 32);
                    Paired(key);
                    return Credentials.FromKey(DeviceId, key);
                }
                byte why = m[0] == Msg.PairNo && m.Length > 1 ? m[1] : (byte)0;
                Status(why == Pairing.TimedOut ? "맥에서 응답이 없었습니다. 다시 연결을 눌러 주세요"
                    : why == Pairing.Busy ? "맥이 다른 연결 요청을 확인하는 중입니다"
                    : "맥에서 연결을 거부했습니다");
                return null;
            }
            catch (Exception e)
            {
                if (!stop) Status("연결 실패: " + e.Message);
                return null;
            }
            finally
            {
                PairNumber(null);
                lock (gate) tcp = null;
                c.Close();
                if (ch != null) ch.Dispose();
            }
        }

        void RunOnce(string host, int port, Credentials credentials, ref bool paired)
        {
            TcpClient c = new TcpClient();
            SecureChannel ch = null;
            FileLink link = null;
            bool dialed = false;
            try
            {
                lock (gate) { if (stop) return; tcp = c; }
                IAsyncResult ar = c.BeginConnect(host, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(5000)) throw new IOException("응답이 없습니다");
                c.EndConnect(ar);
                c.NoDelay = true;
                c.ReceiveTimeout = 5000;
                c.SendTimeout = 3000;
                ch = SecureChannel.Connect(c.GetStream(), credentials);
                ch.Send(Msg.Make(Msg.Hello, Msg.U8(Msg.Version), Encoding.UTF8.GetBytes(MachineName)));
                byte[] ok = ch.Receive();
                if (ok[0] != Msg.HelloOk || ok[1] != Msg.Version) throw new IOException("버전이 다릅니다");
                paired = true;
                lock (gate) channel = ch;
                if ((FileRoot != null || FileDial != null) && ok.Length >= 19 && (ok[2] & Msg.CanShareFiles) != 0)
                {
                    byte[] token = new byte[16];
                    Buffer.BlockCopy(ok, 3, token, 0, 16);
                    Func<IFrames> dial = delegate { return TcpFrames.Dial(host, port, credentials, token); };
                    if (FileDial != null) { FileDial(dial); dialed = true; }
                    else
                    {
                        link = new FileLink(dial, FileRoot);
                        FilesConnecting(link);
                        lock (gate) files = link;
                        link.Start();
                    }
                }
                Status("연결됨: " + host);
                lock (gate) touching = padOpen = Touchpad != null && Touchpad.Open();
                ch.Send(Msg.Make(Msg.MediaReady));
                if (touching) ch.Send(Msg.Make(Msg.TouchReady));
                while (!stop) Handle(ch.Receive());
            }
            finally
            {
                lock (gate) { channel = null; tcp = null; active = false; mapper.ReleaseAll(); files = null; touching = padOpen = false; touch.Clear(); if (Touchpad != null) Touchpad.Close(); }
                if (link != null) link.Stop();
                if (dialed) FileDial(null);
                c.Close();
                if (ch != null) ch.Dispose();
            }
        }

        public void Stop()
        {
            stop = true;
            timer.Dispose();
            lock (gate) { active = false; mapper.ReleaseAll(); if (tcp != null) tcp.Close(); }
        }

        public void SendClip(string text)
        {
            SecureChannel ch;
            lock (gate) ch = channel;
            byte[] b = Encoding.UTF8.GetBytes(text);
            if (ch == null || b.Length == 0 || b.Length > 1024 * 1024) return;
            ThreadPool.QueueUserWorkItem(delegate { try { ch.Send(Msg.Make(Msg.Clip, b)); } catch (Exception) { } });
        }

        public FileLink Files { get { lock (gate) return files; } }

        // Hands control back, for example when the PC gets locked.
        public void ReturnToMac() { lock (gate) if (active) GoBack(32768); }

        void GoBack(int frac)
        {
            active = false;
            mapper.ReleaseAll();
            LiftFingers();
            channel.Send(Msg.Make(Msg.Return, Msg.U32(epoch), Msg.U16(frac)));
            LeftWindows();
        }

        void LiftFingers() { Inject(new System.Collections.Generic.List<int[]>(), 0); }

        void Inject(System.Collections.Generic.List<int[]> contacts, uint time)
        {
            if (!touching) return;
            if (!padOpen)
            {
                long now = clock.ElapsedMilliseconds;
                if (contacts.Count == 0 || now < padRetry) return;
                padRetry = now + 1000;
                padOpen = Touchpad.Open();
                if (!padOpen) return;
            }
            TouchContact[] frame = touch.Update(contacts);
            if (frame.Length == 0 || Touchpad.Inject(frame, touch.Time(time))) return;
            // For example while a lock screen is up. Start over with a clean device.
            touch.Clear();
            padOpen = Touchpad.Open();
            padRetry = clock.ElapsedMilliseconds + 1000;
        }

        void Handle(byte[] m)
        {
            if (m[0] == Msg.Clip) { ClipReceived(Encoding.UTF8.GetString(m, 1, m.Length - 1)); return; }
            lock (gate)
            {
                long now = clock.ElapsedMilliseconds;
                switch (m[0])
                {
                    case Msg.Ping: channel.Send(Msg.Make(Msg.Pong)); return;
                    case Msg.Enter:
                        mapper.ReleaseAll();
                        LiftFingers();
                        epoch = Msg.GetU32(m, 1);
                        edge = m[5];
                        pos = Edges.EntryPoint(pointer.Screens(), edge, Msg.GetU16(m, 6));
                        pointer.MoveTo(pos);
                        lastMove = now; restX = restY = 0; active = true;
                        return;
                    case Msg.Leave:
                        bool was = active;
                        active = false;
                        mapper.ReleaseAll();
                        LiftFingers();
                        if (was) LeftWindows();
                        return;
                }
                if (!active) return;
                switch (m[0])
                {
                    case Msg.Move: Move(Msg.GetI16(m, 1), Msg.GetI16(m, 3), now); break;
                    case Msg.Button: mapper.Button(m[1], m[2] != 0); break;
                    case Msg.Media: if (m.Length == 3) mapper.Media(m[1], m[2] != 0); break;
                    case Msg.Touch:
                        uint time;
                        System.Collections.Generic.List<int[]> contacts = TouchState.Parse(m, out time);
                        if (contacts != null) Inject(contacts, time);
                        break;
                    case Msg.Wheel: mapper.Wheel(Msg.GetI16(m, 1), Msg.GetI16(m, 3)); break;
                    case Msg.Key: mapper.Key(Msg.GetU16(m, 1), m[3] != 0, m[4] != 0, now); break;
                }
            }
        }

        void Move(int rawX, int rawY, long now)
        {
            restX += rawX * MouseSpeed; restY += rawY * MouseSpeed;
            int dx = (int)restX, dy = (int)restY;
            restX -= dx; restY -= dy;
            if (now - lastMove > 100) pos = pointer.Position();   // the PC's own mouse may have moved
            lastMove = now;
            Point to; int frac;
            bool exit = Edges.Step(pointer.Screens(), pos, dx, dy, edge, out to, out frac);
            if (exit && !mapper.AnyButton) { GoBack(frac); return; }
            pos = to;
            pointer.MoveTo(to);
        }
    }

    public sealed class Injector : IOutput, IPointer
    {
        [StructLayout(LayoutKind.Sequential)]
        struct MOUSEINPUT { public int dx, dy, mouseData; public uint flags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Sequential)]
        struct KEYBDINPUT { public ushort vk, scan; public uint flags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Explicit)]
        struct UNION { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
        [StructLayout(LayoutKind.Sequential)]
        struct INPUT { public uint type; public UNION u; }
        [StructLayout(LayoutKind.Sequential)]
        struct POINT { public int x, y; }

        [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, INPUT[] inputs, int size);
        [DllImport("user32.dll")] static extern bool GetCursorPos(out POINT p);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int i);
        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
        [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
        [DllImport("user32.dll")] static extern bool LockWorkStation();
        [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);

        public Action Locked = delegate { };
        readonly WindowArrangement windows = new WindowArrangement();

        static void SendOne(INPUT i) { InputDesktop.Attach(); SendInput(1, new INPUT[] { i }, Marshal.SizeOf(typeof(INPUT))); }

        public static void SendKey(ushort vk, ushort scan, uint flags)
        {
            INPUT i = new INPUT(); i.type = 1;
            i.u.ki.vk = vk; i.u.ki.scan = scan; i.u.ki.flags = flags;
            SendOne(i);
        }

        static void SendMouse(int dx, int dy, int data, uint flags)
        {
            INPUT i = new INPUT();
            i.u.mi.dx = dx; i.u.mi.dy = dy; i.u.mi.mouseData = data; i.u.mi.flags = flags;
            SendOne(i);
        }

        public void Key(WinKey k, bool down)
        {
            SendKey(0, k.Scan, 8u | (k.Ext ? 1u : 0u) | (down ? 0u : 2u));
        }

        public void Media(ushort vk, bool down) { SendKey(vk, 0, 1u | (down ? 0u : 2u)); }

        public void Hangul()
        {
            SendKey(0x15, 0x38, 1);
            SendKey(0x15, 0x38, 3);
        }

        public void Button(int b, bool down)
        {
            switch (b)
            {
                case 0: SendMouse(0, 0, 0, down ? 2u : 4u); break;
                case 1: SendMouse(0, 0, 0, down ? 8u : 0x10u); break;
                case 2: SendMouse(0, 0, 0, down ? 0x20u : 0x40u); break;
                case 3: SendMouse(0, 0, 1, down ? 0x80u : 0x100u); break;
                case 4: SendMouse(0, 0, 2, down ? 0x80u : 0x100u); break;
            }
        }

        public void Wheel(int h, int v)
        {
            if (v != 0) SendMouse(0, 0, v, 0x800);
            if (h != 0) SendMouse(0, 0, h, 0x1000);
        }

        public Point Position() { InputDesktop.Attach(); POINT p; GetCursorPos(out p); return new Point(p.x, p.y); }

        public void MoveTo(Point p)
        {
            InputDesktop.Attach();
            int vx = GetSystemMetrics(76), vy = GetSystemMetrics(77), w = GetSystemMetrics(78), h = GetSystemMetrics(79);
            int nx = (int)(((long)(p.X - vx) * 65536 + w - 1) / w), ny = (int)(((long)(p.Y - vy) * 65536 + h - 1) / h);
            SendMouse(nx, ny, 0, 1u | 0x8000u | 0x4000u);
        }

        public Rectangle[] Screens()
        {
            Screen[] all = Screen.AllScreens;
            Rectangle[] r = new Rectangle[all.Length];
            for (int i = 0; i < r.Length; i++) r[i] = all[i].Bounds;
            return r;
        }

        public void Minimize()
        {
            PostMessage(GetForegroundWindow(), 0x112, (IntPtr)0xF020, IntPtr.Zero);
        }

        public void ArrangeWindow(WindowAction action)
        {
            InputDesktop.Attach();
            windows.Apply(GetForegroundWindow(), action);
        }

        public void Lock()
        {
            LockWorkStation();
            ThreadPool.QueueUserWorkItem(delegate { Locked(); });
        }

        public string ForegroundExe()
        {
            InputDesktop.Attach();
            uint pid;
            GetWindowThreadProcessId(GetForegroundWindow(), out pid);
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                int n = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref n) ? Path.GetFileName(sb.ToString()) : null;
            }
            finally { CloseHandle(h); }
        }
    }
}
