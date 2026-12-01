using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace KeyBridge
{
    // Follows the desktop that has the keyboard: the normal one, UAC's, or the lock screen's.
    public static class InputDesktop
    {
        public static bool Follow;                     // only the agent may
        [ThreadStatic] static IntPtr current;
        [ThreadStatic] static string name;

        [DllImport("user32.dll", SetLastError = true)] static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
        [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr h);
        [DllImport("user32.dll", SetLastError = true)] static extern bool SetThreadDesktop(IntPtr h);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern bool GetUserObjectInformation(IntPtr h, int index, StringBuilder info, int bytes, out int needed);

        public static string NameOf(IntPtr h)
        {
            StringBuilder sb = new StringBuilder(256);
            int n;
            return GetUserObjectInformation(h, 2, sb, 512, out n) ? sb.ToString() : "";
        }

        public static void Attach()
        {
            if (!Follow) return;
            IntPtr h = OpenInputDesktop(0, false, 0x10000000);      // GENERIC_ALL
            if (h == IntPtr.Zero) return;
            string n = NameOf(h);
            if (n == name && current != IntPtr.Zero) { CloseDesktop(h); return; }
            if (!SetThreadDesktop(h)) { CloseDesktop(h); return; }
            if (current != IntPtr.Zero) CloseDesktop(current);
            current = h;
            name = n;
        }
    }

    // Runs as SYSTEM in the user's session. No windows, no files of the user, no clipboard.
    public sealed class Agent
    {
        public const int RestartCode = 77;
        readonly object gate = new object();
        readonly Settings settings;
        Client client;
        FramedPipe user, admin;
        IFrames files;
        int fileRun;
        string status = "시작하는 중";
        int updating;

        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int session, out IntPtr token);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);

        Agent(Settings s) { settings = s; }

        public static int Go()
        {
            using (WindowsIdentity me = WindowsIdentity.GetCurrent()) if (!me.IsSystem) return 5;
            try { SetProcessDpiAwarenessContext((IntPtr)(-4)); } catch (EntryPointNotFoundException) { }
            Settings.Dir = Installer.DataDir;
            InputDesktop.Follow = true;
            Agent a = new Agent(Settings.Load());
            a.Connect(false);
            Run(delegate { a.Serve(PipeNames.Admin, delegate { return new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null); }, a.AdminSession); });
            a.Serve(PipeNames.User, SessionUser, a.UserSession);
            return 0;
        }

        static void Run(ThreadStart f)
        {
            Thread t = new Thread(f);
            t.IsBackground = true;
            t.Start();
        }

        // null while nobody is logged on.
        static SecurityIdentifier SessionUser()
        {
            IntPtr token;
            if (!WTSQueryUserToken(System.Diagnostics.Process.GetCurrentProcess().SessionId, out token)) return null;
            try { using (WindowsIdentity w = new WindowsIdentity(token)) return w.User; }
            finally { CloseHandle(token); }
        }

        void Serve(string name, Func<SecurityIdentifier> who, Action<FramedPipe> session)
        {
            while (true)
            {
                try
                {
                    SecurityIdentifier sid = who();
                    if (sid != null)
                        using (NamedPipeServerStream s = FramedPipe.Listen(name, sid))
                        {
                            s.WaitForConnection();
                            using (FramedPipe p = new FramedPipe(s)) session(p);
                        }
                }
                catch (Exception) { }                  // also when something else took the name
                Thread.Sleep(500);
            }
        }

        // MARK: the Mac

        void Connect(bool asked)
        {
            Client c, old;
            IFrames stale;
            lock (gate)
            {
                old = client;
                if (settings.Id == null) settings.Save();
                Injector inj = new Injector();
                c = new Client(inj, inj, LoadMap());
                client = c;
                fileRun++;
                stale = files;
                files = null;
            }
            if (stale != null) stale.Close();
            if (old != null) old.Stop();
            Credentials cred = settings.Credentials();
            if (settings.Host.Length == 0 || (cred == null && !asked)) { SetStatus(c, "설정에서 연결을 눌러 주세요"); return; }
            c.MouseSpeed = settings.Speed;
            c.Touchpad = new Touchpad();
            c.DeviceId = settings.Id;
            c.Status = delegate(string s) { SetStatus(c, s); };
            c.ClipReceived = delegate(string s) { ToUser(PipeMsg.Clip, s); };
            c.LeftWindows = delegate { ToUser(PipeMsg.Left, ""); };
            c.Paired = delegate(byte[] key) { settings.Key = key; settings.Code = ""; settings.Save(); };
            c.PairNumber = delegate(string n) { ToAdmin(PipeMsg.Number, n ?? ""); };
            c.FileDial = delegate(Func<IFrames> dial) { Files(c, dial); };
            c.Start(settings.Host, settings.Port, cred, asked);
        }

        static KeyMap LoadMap()
        {
            string path = Path.Combine(Settings.Dir, "keymap.txt");
            try { if (File.Exists(path)) return KeyMap.Parse(File.ReadAllText(path, Encoding.UTF8)); }
            catch (IOException) { }
            return KeyMap.Parse(KeyMap.Default());
        }

        void SetStatus(Client c, string s)
        {
            lock (gate) { if (client != c) return; status = s; }
            ToUser(PipeMsg.Status, s);
            ToAdmin(PipeMsg.Status, s);
        }

        void ToUser(byte type, string s) { FramedPipe p; lock (gate) p = user; if (p != null) p.Send(type, s); }
        void ToAdmin(byte type, string s) { FramedPipe p; lock (gate) p = admin; if (p != null) p.Send(type, s); }

        // MARK: files, carried between the Mac and the tray without looking at them

        void Files(Client c, Func<IFrames> dial)
        {
            int run;
            IFrames old;
            lock (gate)
            {
                if (client != c) return;               // from a connection that was replaced
                run = ++fileRun;
                old = files;
                files = null;
            }
            if (old != null) old.Close();
            if (dial != null) Run(delegate { CarryFiles(run, dial); });
        }

        void CarryFiles(int run, Func<IFrames> dial)
        {
            while (true)
            {
                IFrames f = null;
                try
                {
                    f = dial();
                    FramedPipe p;
                    lock (gate)
                    {
                        if (run != fileRun) return;
                        files = f;
                        p = user;
                        if (p != null) p.Send(PipeMsg.FilesOpen, "");
                    }
                    while (true)
                    {
                        byte[] m = f.Receive();
                        lock (gate) p = user;
                        if (p != null) try { p.SendBulk(PipeMsg.File, m); } catch (InvalidOperationException) { }
                    }
                }
                catch (Exception) { }
                finally { if (f != null) f.Dispose(); }
                lock (gate)
                {
                    if (files == f) files = null;
                    if (user != null) user.Send(PipeMsg.FilesClosed, "");
                    if (run != fileRun) return;
                }
                Thread.Sleep(2000);
                lock (gate) if (run != fileRun) return;
            }
        }

        // MARK: pipes

        void UserSession(FramedPipe p)
        {
            lock (gate)
            {
                user = p;
                p.Send(PipeMsg.Version, Updater.Installed);
                p.Send(PipeMsg.Status, status);
                if (files != null) p.Send(PipeMsg.FilesOpen, "");
            }
            try
            {
                byte[] m;
                while ((m = p.Receive()) != null)
                    switch (m[0])
                    {
                        case PipeMsg.Clip:
                            Client c;
                            lock (gate) c = client;
                            if (c != null) c.SendClip(FramedPipe.Text(m));
                            break;
                        case PipeMsg.File:
                            IFrames f;
                            lock (gate) f = files;
                            byte[] body = FramedPipe.Body(m);
                            // Only file messages: the rest of the protocol is none of the user's business.
                            if (f != null && body.Length > 0 && body[0] >= Msg.FileOffer && body[0] <= Msg.FileStop)
                                try { f.Send(body); } catch (Exception) { f.Close(); }
                            break;
                        case PipeMsg.Update: Update(); break;
                        case PipeMsg.ReloadKeys:
                            Client k;
                            lock (gate) k = client;
                            if (k != null) k.SetMap(LoadMap());
                            break;
                    }
            }
            finally
            {
                IFrames f;
                lock (gate) { user = null; f = files; }
                if (f != null) f.Close();              // a half sent file must not stay half
            }
        }

        void AdminSession(FramedPipe p)
        {
            lock (gate)
            {
                admin = p;
                p.Send(PipeMsg.Current, settings.Host + "\n" + settings.Port + "\n" + settings.Speed.ToString(System.Globalization.CultureInfo.InvariantCulture));
                p.Send(PipeMsg.Status, status);
            }
            bool asking = false;
            try
            {
                byte[] m;
                while ((m = p.Receive()) != null)
                    switch (m[0])
                    {
                        case PipeMsg.Connect:
                            string[] v = FramedPipe.Text(m).Split('\n');
                            int port;
                            double speed;
                            if (v.Length != 3 || v[0].Length == 0 || v[0].Length > 255 || !int.TryParse(v[1], out port) || port < 1 || port > 65535 ||
                                !double.TryParse(v[2], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out speed) ||
                                !(speed >= 0.1 && speed <= 10)) break;
                            lock (gate)
                            {
                                // What another Mac gave is of no use here and must not be offered to this one.
                                if (settings.Host != v[0]) settings.Key = null;
                                settings.Host = v[0]; settings.Port = port; settings.Speed = speed;
                                settings.Save();
                            }
                            asking = true;
                            Connect(true);
                            break;
                        case PipeMsg.Confirm:
                            Client c;
                            lock (gate) c = client;
                            if (c != null) c.ConfirmNumber();
                            break;
                        case PipeMsg.Cancel: asking = false; Connect(false); break;
                    }
            }
            finally
            {
                lock (gate) admin = null;
                bool known;
                lock (gate) known = settings.Key != null;
                if (asking && !known) Connect(false);  // the window is gone, and with it the one who can confirm
            }
        }

        // The program itself decides what is new and checks the signature; the tray only says when.
        void Update()
        {
            if (Interlocked.Exchange(ref updating, 1) != 0) return;
            Run(delegate
            {
                try
                {
                    string v = Updater.VersionFrom(Encoding.UTF8.GetString(Updater.Download(Updater.Api)));
                    if (v == null || !Updater.IsNewer(v, Updater.Installed)) throw new IOException("최신 버전입니다");
                    Updater.Install(v, Installer.Exe, Updater.Installed, Updater.Download, Updater.FileVersion, Updater.Signed);
                    Environment.Exit(RestartCode);       // the service starts the new version
                }
                catch (Exception e) { ToUser(PipeMsg.Status, "업데이트하지 못했습니다: " + e.Message); }
                Interlocked.Exchange(ref updating, 0);
            });
        }
    }
}
