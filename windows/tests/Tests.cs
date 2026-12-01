using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using KeyBridge;

static class Tests
{
    static int failed, passed;

    static void Eq(string name, object expected, object actual)
    {
        if (object.Equals(expected, actual)) { passed++; return; }
        failed++;
        Console.WriteLine("FAIL " + name + "\n  expected: " + expected + "\n  actual:   " + actual);
    }

    sealed class Fake : IOutput, IPointer
    {
        public StringBuilder Log = new StringBuilder();
        public string Exe = "notepad.exe";
        public Point At;
        public Rectangle[] Mon = { new Rectangle(0, 0, 2560, 1440) };
        public HashSet<string> Down = new HashSet<string>();
        static string Name(WinKey k)
        {
            if (k.Scan == 0x1D) return "ctrl"; if (k.Scan == 0x38) return "alt";
            if (k.Scan == 0x2A) return "shift"; if (k.Scan == 0x5B) return "win"; if (k.Scan == 0x3A) return "caps";
            foreach (KeyValuePair<string, WinKey> p in Keys.WinByName) if (p.Value.Same(k)) return p.Key;
            return "?";
        }
        void Add(string s) { lock (Log) Log.Append(Log.Length > 0 ? " " : "").Append(s); }
        public void Key(WinKey k, bool d) { string n = Name(k); if (d) Down.Add(n); else Down.Remove(n); Add((d ? "+" : "-") + n); }
        public void Button(int b, bool d) { if (d) Down.Add("b" + b); else Down.Remove("b" + b); Add((d ? "+" : "-") + "b" + b); }
        public void Wheel(int h, int v) { Add("wheel" + v); }
        public void Hangul() { Add("hangul"); }
        public void Media(ushort vk, bool d) { if (d) Down.Add("m" + vk); else Down.Remove("m" + vk); Add((d ? "+m" : "-m") + vk.ToString("x2")); }
        public void Minimize() { Add("minimize"); }
        public void Lock() { Add("lock"); }
        public void ArrangeWindow(WindowAction action) { Add(action.ToString()); }
        public string ForegroundExe() { return Exe; }
        public Point Position() { return At; }
        public void MoveTo(Point p) { At = p; }
        public Rectangle[] Screens() { return Mon; }
        public string Take() { lock (Log) { string s = Log.ToString(); Log.Clear(); return s; } }
    }

    static int Code(string n)
    {
        switch (n) { case "cmd": return 55; case "shift": return 56; case "opt": return 58; case "ctrl": return 59; case "caps": return 79; }
        return Keys.MacByName[n];
    }

    static string Play(KeyMap map, string exe, string script)
    {
        Fake f = new Fake(); f.Exe = exe;
        Mapper m = new Mapper(f, map);
        foreach (string s in script.Split(' '))
        {
            if (s == "click") { m.Button(0, true); m.Button(0, false); continue; }
            if (s == "wheel") { m.Wheel(0, 120); continue; }
            string n = s.Substring(1);
            m.Key(Code(n), s[0] != '-', s[0] == '*', 0);
        }
        string log = f.Take();
        Eq("nothing left down: " + script, 0, f.Down.Count);
        return log;
    }

    static byte[] Hex(string s)
    {
        byte[] b = new byte[s.Length / 2];
        for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(2 * i, 2), 16);
        return b;
    }
    static string ToHex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }

    static void CryptoTests()
    {
        // NIST GCM test case 14: zero key, zero nonce, one zero block
        using (AesGcm g = new AesGcm(new byte[32]))
        {
            Eq("gcm vector", "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919", ToHex(g.Seal(new byte[12], new byte[16])));
            byte[] bad = g.Seal(new byte[12], new byte[16]); bad[0] ^= 1;
            bool threw = false;
            try { g.Open(new byte[12], bad); } catch (CryptographicException) { threw = true; }
            Eq("tampering rejected", true, threw);
        }
        // NIST CAVS P-256 ECDH, first vector
        ECParameters p = new ECParameters();
        p.Curve = ECCurve.NamedCurves.nistP256;
        p.D = Hex("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534");
        p.Q.X = Hex("ead218590119e8876b29146ff89ca61770c4edbbf97d38ce385ed281d8a6b230");
        p.Q.Y = Hex("28af61281fd35e2fa7002523acc85a429cb06ee6648325389f59edfce1405141");
        using (ECDiffieHellman ec = ECDiffieHellman.Create(p))
        {
            byte[] peer = Hex("700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac");
            byte[] z = Hex("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b");
            Eq("ecdh hash", ToHex(Kdf.Sha256(z)), ToHex(SecureChannel.SharedHash(ec, peer, 0)));
        }
        byte[][] k = Kdf.Derive(Kdf.Psk("abcde-fghij-klmno-pqrst"), Kdf.Sha256(new byte[32]), Encoding.ASCII.GetBytes("hello-c"), Encoding.ASCII.GetBytes("hello-s"));
        using (AesGcm g = new AesGcm(k[0]))
            Console.WriteLine("VECTOR kc=" + ToHex(k[0]) + " ks=" + ToHex(k[1]) + " sealed=" + ToHex(g.Seal(Kdf.Nonce(258), Encoding.ASCII.GetBytes("keybridge"))));
    }

    static void MapTests(KeyMap map)
    {
        Eq("default keymap has no errors", "", string.Join("; ", map.Errors.ToArray()));
        Eq("plain", "+a -a", Play(map, "notepad.exe", "+a -a"));
        Eq("shift", "+shift +a -a -shift", Play(map, "notepad.exe", "+shift +a -a -shift"));
        Eq("cmd+c", "+ctrl +c -c -ctrl", Play(map, "notepad.exe", "+cmd +c -c -cmd"));
        Eq("cmd up first", "+ctrl +c -c -ctrl", Play(map, "notepad.exe", "+cmd +c -cmd -c"));
        Eq("terminal copy", "+ctrl +shift +c -c -ctrl -shift", Play(map, "WindowsTerminal.exe", "+cmd +c -c -cmd"));
        Eq("terminal interrupt", "+ctrl +c -c -ctrl", Play(map, "WindowsTerminal.exe", "+ctrl +c -c -ctrl"));
        Eq("redo", "+shift -shift +ctrl +y -y -ctrl +shift -shift", Play(map, "notepad.exe", "+cmd +shift +z -z -shift -cmd"));
        Eq("app switch", "+alt +tab -tab +tab -tab -alt", Play(map, "notepad.exe", "+cmd +tab -tab +tab -tab -cmd"));
        Eq("app switch back", "+alt +tab -tab +shift +tab -tab -shift -alt", Play(map, "notepad.exe", "+cmd +tab -tab +shift +tab -tab -shift -cmd"));
        Eq("quit", "+alt +f4 -f4 -alt", Play(map, "notepad.exe", "+cmd +q -q -cmd"));
        Eq("home", "+home -home", Play(map, "notepad.exe", "+cmd +left -left -cmd"));
        Eq("select to home", "+shift +home -home -shift", Play(map, "notepad.exe", "+cmd +shift +left -left -shift -cmd"));
        Eq("word left repeat", "+ctrl +left +left -left -ctrl", Play(map, "notepad.exe", "+opt +left *left -left -opt"));
        Eq("delete line", "+shift +home -home -shift +delete -delete", Play(map, "notepad.exe", "+cmd +backspace -backspace -cmd"));
        Eq("explorer delete", "+delete -delete", Play(map, "explorer.exe", "+cmd +backspace -backspace -cmd"));
        Eq("search", "+win +s -s -win", Play(map, "notepad.exe", "+cmd +space -space -cmd"));
        Eq("minimize once", "minimize", Play(map, "notepad.exe", "+cmd +m *m -m -cmd"));
        Eq("lock", "lock", Play(map, "notepad.exe", "+ctrl +cmd +q -q -cmd -ctrl"));
        Eq("capture", "+shift +win +s -s -win -shift", Play(map, "notepad.exe", "+cmd +shift +4 -4 -shift -cmd"));
        Eq("cmd click", "+ctrl +b0 -b0 -ctrl", Play(map, "notepad.exe", "+cmd click -cmd"));
        Eq("cmd wheel", "+ctrl wheel120 -ctrl", Play(map, "notepad.exe", "+cmd wheel -cmd"));
        Eq("modifier alone does nothing", "", Play(map, "notepad.exe", "+opt -opt +cmd -cmd +ctrl -ctrl"));
        Eq("bad rule reported", 1, KeyMap.Parse("cmd+nokey = a").Errors.Count);

        Fake f = new Fake();
        Mapper m = new Mapper(f, map);
        m.Key(79, true, false, 1000); m.Tick(1200); m.Key(79, false, false, 1250);
        Eq("caps short", "hangul", f.Take());
        m.Key(79, true, false, 2000); m.Tick(2399); Eq("caps not yet", "", f.Take());
        m.Tick(2400); m.Key(79, true, true, 2500); m.Tick(2600); m.Key(79, false, false, 2700);
        Eq("caps long", "+caps -caps", f.Take());
        m.Key(55, true, false, 0); m.Key(48, true, false, 0); m.Button(0, true);
        m.ReleaseAll();
        Eq("release all", 0, f.Down.Count);
    }

    static void WindowTests()
    {
        KeyMap oldMap = KeyMap.Parse("cmd+opt+left = ctrl+shift+tab");
        Eq("Rectangle works with existing keymaps", "Left", Play(oldMap, "notepad.exe", "+ctrl +opt +left *left -opt *left -left -ctrl"));
        Eq("Rectangle preserves Cmd Option Left", "+ctrl +shift +tab -tab -ctrl -shift",
            Play(oldMap, "notepad.exe", "+cmd +opt +left -left -opt -cmd"));
        Eq("previous display avoids the Mac return shortcut", "+shift PreviousDisplay -shift",
            Play(oldMap, "notepad.exe", "+ctrl +opt +shift +left -left -shift -opt -ctrl"));
        Eq("next display", "NextDisplay", Play(oldMap, "notepad.exe", "+ctrl +opt +cmd +right -right -cmd -opt -ctrl"));
        Eq("restore uses Mac Delete", "Restore", Play(oldMap, "notepad.exe", "+ctrl +opt +backspace -backspace -opt -ctrl"));
        KeyMap custom = KeyMap.Parse("[app: notepad.exe]\nctrl+opt+left = @window-center");
        Eq("custom window action overrides Rectangle", "Center", Play(custom, "notepad.exe", "+ctrl +opt +left -left -opt -ctrl"));
        Eq("custom window action is scoped", "Left", Play(custom, "explorer.exe", "+ctrl +opt +left -left -opt -ctrl"));
        Eq("unknown window action rejected", 1, KeyMap.Parse("ctrl+opt+left = @window-unknown").Errors.Count);

        Rectangle work = new Rectangle(-1001, 40, 1001, 751);
        Rectangle window = new Rectangle(-501, 140, 300, 200);
        Eq("left half work area", new Rectangle(-1001, 40, 500, 751), WindowArrangement.Target(WindowAction.Left, window, work));
        Eq("bottom-right includes odd pixels", new Rectangle(-501, 415, 501, 376), WindowArrangement.Target(WindowAction.BottomRight, window, work));
        Eq("max height preserves horizontal position", new Rectangle(-501, 40, 300, 751), WindowArrangement.Target(WindowAction.MaximizeHeight, window, work));
        Rectangle portrait = new Rectangle(0, 0, 600, 900);
        Eq("portrait thirds run vertically", new Rectangle(0, 600, 600, 300), WindowArrangement.Target(WindowAction.LastThird, window, portrait));
    }

    static void EdgeTests()
    {
        Rectangle[] one = { new Rectangle(0, 0, 2560, 1440) };
        Rectangle[] two = { new Rectangle(0, 0, 2560, 1440), new Rectangle(-1920, 0, 1920, 1080) };
        Point to; int frac;
        Eq("entry", new Point(2, 719), Edges.EntryPoint(one, 1, 32768));
        Eq("exit left", true, Edges.Step(one, new Point(2, 1439), -9, 0, 1, out to, out frac));
        Eq("exit frac", 65535, frac);
        Eq("no exit right", false, Edges.Step(one, new Point(2558, 5), 9, 0, 1, out to, out frac));
        Eq("clamped", new Point(2559, 5), to);
        Eq("to second monitor", false, Edges.Step(two, new Point(2, 100), -9, 0, 1, out to, out frac));
        Eq("on second monitor", new Point(-7, 100), to);
        Eq("entry leftmost monitor", -1918, Edges.EntryPoint(two, 1, 0).X);
        Eq("other edge", true, Edges.Step(one, new Point(2558, 5), 9, 0, 0, out to, out frac));
    }

    static void Wait(string what, Func<bool> ok)
    {
        for (int i = 0; i < 150; i++) { if (ok()) { passed++; return; } Thread.Sleep(20); }
        failed++; Console.WriteLine("FAIL timeout: " + what);
    }

    static byte[] Offer(long total, uint count) { return Msg.Make(Msg.FileOffer, Msg.U32(9), Msg.U64(total), Msg.U32(count)); }

    static byte[] Entry(string path, long size)
    {
        return Msg.Make(Msg.FileEntry, Msg.U32(9), Msg.U8(0), Msg.U64(size), Encoding.UTF8.GetBytes(path));
    }

    static void Refused(string name, string root, params byte[][] messages)
    {
        FileReceiver r = new FileReceiver(root);
        bool threw = false;
        try { foreach (byte[] m in messages) r.Handle(m); } catch (FileProblem) { threw = true; }
        r.Reset();
        Eq("refused: " + name, true, threw);
    }

    static void FileTests(string work)
    {
        string root = Path.Combine(work, "in"), src = Path.Combine(work, "src");
        Directory.CreateDirectory(Path.Combine(src, "g", "d"));
        Directory.CreateDirectory(Path.Combine(src, "d", "empty"));

        // The same bytes are checked in mac/src/Files.swift.
        File.WriteAllText(Path.Combine(src, "g", "d", "한.txt"), "hi");
        long total;
        List<string> hex = new List<string>();
        List<FileItem> items = FileSender.Collect(new string[] { Path.Combine(src, "g", "d") }, delegate { return false; }, out total);
        FileSender.Run(7, items, total, delegate(byte[] m) { hex.Add(ToHex(m)); }, delegate { return false; }, delegate { });
        Eq("golden bytes", "1400000007000000000000000200000002 150000000701000000000000000064 " +
            "1500000007000000000000000002642fed959c2e747874 16000000076869 1700000007", string.Join(" ", hex.ToArray()));

        byte[] big = new byte[700000];
        for (int i = 0; i < big.Length; i++) big[i] = (byte)(i * 31);
        File.WriteAllBytes(Path.Combine(src, "d", "big.bin"), big);
        File.WriteAllText(Path.Combine(src, "zero"), "");
        File.WriteAllText(Path.Combine(src, "d", "zero"), "a");
        FileReceiver r = new FileReceiver(root);
        FileReceiver.Event last = FileReceiver.Event.None;
        items = FileSender.Collect(new string[] { Path.Combine(src, "d"), Path.Combine(src, "zero"), Path.Combine(src, "d", "zero") },
            delegate { return false; }, out total);
        FileSender.Run(1, items, total, delegate(byte[] m) { last = r.Handle(m); }, delegate { return false; }, delegate { });
        Eq("round trip", FileReceiver.Event.Finished, last);
        string[] got = r.Result;
        Eq("top names", "d|zero|zero (2)", string.Join("|", Array.ConvertAll(got, delegate(string s) { return Path.GetFileName(s); })));
        Eq("content", Convert.ToBase64String(Kdf.Sha256(big)), Convert.ToBase64String(Kdf.Sha256(File.ReadAllBytes(Path.Combine(got[0], "big.bin")))));
        Eq("empty file", 0L, new FileInfo(got[1]).Length);
        Eq("same name", "a", File.ReadAllText(got[2]));
        Eq("empty folder", true, Directory.Exists(Path.Combine(got[0], "empty")));

        foreach (string p in new string[] { "../x", "a/../../x", "/etc/x", "a//b", ".", "a/.", "x\0y", "a/" })
            Refused("path " + p, root, Offer(1, 1), Entry(p, 1));
        Refused("total over limit", root, Offer(FileLimit.Total + 1, 1));
        Refused("negative total", root, Offer(-1, 1));
        Refused("no entries", root, Offer(0, 0));
        Refused("too many entries", root, Offer(0, 20001));
        Refused("entry over total", root, Offer(1, 1), Entry("a", 2));
        Refused("data over entry", root, Offer(1, 1), Entry("a", 1), Msg.Make(Msg.FileData, Msg.U32(9), new byte[2]));
        Refused("data without entry", root, Offer(1, 1), Msg.Make(Msg.FileData, Msg.U32(9), new byte[1]));
        Refused("early end", root, Offer(1, 1), Msg.Make(Msg.FileEnd, Msg.U32(9)));
        Refused("extra entry", root, Offer(0, 1), Entry("a", 0), Entry("b", 0));
        Refused("short message", root, new byte[] { Msg.FileOffer, 1 });

        Eq("bad characters", "a_b_c", FileName.Safe("a:b\\c"));
        Eq("dots and spaces", "a", FileName.Safe("a. ."));
        Eq("only dots", "_", FileName.Safe("..."));
        Eq("device name", "_con.txt", FileName.Safe("con.txt"));
        Eq("device port", "_COM1", FileName.Safe("COM1"));
        Eq("not a device", "console", FileName.Safe("console"));
        r.Handle(Offer(0, 2)); r.Handle(Entry("..\\evil", 0)); r.Handle(Entry("C:\\x", 0));
        r.Handle(Msg.Make(Msg.FileEnd, Msg.U32(9)));
        foreach (string s in r.Result) Eq("stays inside: " + s, true, Path.GetFullPath(s).StartsWith(Path.GetFullPath(root) + "\\"));

        int before = Directory.GetDirectories(root).Length;
        r.Handle(Offer(5, 1)); r.Handle(Entry("a", 5));
        Eq("stale id ignored", FileReceiver.Event.None, r.Handle(Msg.Make(Msg.FileEnd, Msg.U32(8))));
        Eq("abort", FileReceiver.Event.Aborted, r.Handle(Msg.Make(Msg.FileAbort, Msg.U32(9), Msg.U8(3))));
        Eq("abort removes files", before, Directory.GetDirectories(root).Length);

        string old = Path.Combine(root, Guid.NewGuid().ToString("N")), mine = Path.Combine(root, "keep me");
        Directory.CreateDirectory(old); Directory.CreateDirectory(mine);
        Directory.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddDays(-8));
        Directory.SetLastWriteTimeUtc(mine, DateTime.UtcNow.AddDays(-8));
        FileReceiver.Clean(root);
        Eq("old folder removed", false, Directory.Exists(old));
        Eq("other folder kept", true, Directory.Exists(mine));
        Eq("recent folder kept", before + 1, Directory.GetDirectories(root).Length);

        string quotaRoot = Path.Combine(work, "quota");
        FileReceiver first = new FileReceiver(quotaRoot, 5), next = new FileReceiver(quotaRoot, 5);
        Func<long, byte> quotaReason = delegate(long size)
        {
            try { next.Handle(Offer(size, 1)); return 0; }
            catch (FileProblem problem) { return problem.Reason; }
        };
        try
        {
            first.Handle(Offer(3, 1));
            Eq("active transfer reserves the receive directory", FileProblem.StorageLimit, quotaReason(1));
            first.Reset();
            Eq("cancellation releases the reservation", (byte)0, quotaReason(3));
            next.Handle(Entry("stored", 3));
            next.Handle(Msg.Make(Msg.FileData, Msg.U32(9), new byte[3]));
            Eq("quota transfer finished", FileReceiver.Event.Finished, next.Handle(Msg.Make(Msg.FileEnd, Msg.U32(9))));
            string stored = next.Result[0];
            Eq("counts completed bytes against quota", FileProblem.StorageLimit, quotaReason(3));
            Eq("can use remaining quota", (byte)0, quotaReason(2));
            next.Reset();
            Directory.SetLastWriteTimeUtc(Path.GetDirectoryName(stored), DateTime.UtcNow.AddDays(-8));
            Eq("expired transfers free quota", (byte)0, quotaReason(5));
            Eq("expired transfer removed", false, File.Exists(stored));
        }
        finally { first.Reset(); next.Reset(); }

        string huge = Path.Combine(work, "huge");
        using (FileStream f = File.Create(huge)) f.SetLength(FileLimit.Total + 1);
        byte reason = 0;
        try { FileSender.Collect(new string[] { huge }, delegate { return false; }, out total); } catch (FileProblem e) { reason = e.Reason; }
        Eq("too big", FileProblem.TooBig, reason);
        File.Delete(huge);
    }

    // Plays the Mac: control connection first, then the file connection that Windows opens.
    static void FileNetworkTests(KeyMap map, string work)
    {
        const string code = "ABCDEFGHIJKLMNOPQRST";
        TcpListener l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        string[] got = null; string notice = null; int left = 0; FileLink link = null;
        Fake f = new Fake();
        Client c = new Client(f, f, map);
        c.FileRoot = Path.Combine(work, "netin");
        c.LeftWindows = delegate { left++; };
        c.FilesConnecting = delegate(FileLink x)
        {
            link = x;
            x.Received = delegate(string[] p) { got = p; };
            x.Notice = delegate(string s) { notice = s; };
        };
        c.Start("127.0.0.1", ((IPEndPoint)l.LocalEndpoint).Port, code);
        byte[] token = new byte[16];
        for (int i = 0; i < 16; i++) token[i] = (byte)(i + 1);
        using (TcpClient t = l.AcceptTcpClient())
        {
            SecureChannel s = SecureChannel.Accept(t.GetStream(), code);
            s.Receive();
            s.Send(Msg.Make(Msg.HelloOk, Msg.U8(1), Msg.U8(Msg.CanShareFiles), token));
            using (TcpClient t2 = l.AcceptTcpClient())
            {
                t2.ReceiveTimeout = 10000;
                SecureChannel fs = SecureChannel.Accept(t2.GetStream(), code);
                Eq("file hello", ToHex(Msg.Make(Msg.FileHello, Msg.U8(1), token)), ToHex(fs.Receive()));
                fs.Send(Msg.Make(Msg.FileOk));
                Wait("link ready", delegate { return link != null && link.Ready; });
                fs.Send(Offer(3, 1)); fs.Send(Entry("한글.txt", 3));
                fs.Send(Msg.Make(Msg.FileData, Msg.U32(9), Encoding.ASCII.GetBytes("abc")));
                fs.Send(Msg.Make(Msg.FileEnd, Msg.U32(9)));
                Wait("file from Mac", delegate { return got != null; });
                Eq("its content", "abc", File.ReadAllText(got[0]));
                fs.Send(Offer(1, 1)); fs.Send(Entry("../x", 1));
                Eq("bad path answered with stop", ToHex(Msg.Make(Msg.FileStop, Msg.U32(9), Msg.U8(4))), ToHex(fs.Receive()));
                Wait("and a notice", delegate { return notice != null; });

                bool? lost = null;
                string big = Path.Combine(work, "big");
                using (FileStream x = File.Create(big)) x.SetLength(20 << 20);
                Eq("send starts", true, link.Send(new string[] { big }, delegate(bool b) { lost = b; }));
                FileReceiver r = new FileReceiver(Path.Combine(work, "macin"));
                FileReceiver.Event e = FileReceiver.Event.None;
                while (e != FileReceiver.Event.Finished) e = r.Handle(fs.Receive());
                Eq("file to Mac", (long)(20 << 20), new FileInfo(r.Result[0]).Length);
                Wait("sent", delegate { return lost == false; });

                lost = null;
                link.Send(new string[] { big }, delegate(bool b) { lost = b; });
                Eq("offer", Msg.FileOffer, fs.Receive()[0]);
                link.Cancel();
                byte[] m;
                do m = fs.Receive(); while (m[0] != Msg.FileAbort);
                Eq("cancelled", FileProblem.Cancelled, m[5]);
                Wait("cancel is not a loss", delegate { return lost == false; });

                fs.Send(Offer(10, 1)); fs.Send(Entry("part", 10));
                Wait("receiving", delegate { return link.Status != null; });
                link.Cancel();
                Eq("stop sent", Msg.FileStop, fs.Receive()[0]);
                fs.Send(Msg.Make(Msg.FileAbort, Msg.U32(9), Msg.U8(3)));
                Wait("receive dropped", delegate { return link.Status == null; });
                Eq("only the finished file is left", 1, Directory.GetDirectories(c.FileRoot).Length);

                s.Send(Msg.Make(Msg.Enter, Msg.U32(1), Msg.U8(1), Msg.U16(0)));
                s.Send(Msg.Make(Msg.Leave));
                Wait("leaving Windows is reported", delegate { return left == 1; });
                s.Send(Msg.Make(Msg.Enter, Msg.U32(2), Msg.U8(1), Msg.U16(0)));
                s.Send(Msg.Make(Msg.Move, Msg.U16(-500 & 0xFFFF), Msg.U16(0)));
                s.Send(Msg.Make(Msg.Leave));
                Wait("only once per visit", delegate { return left == 2; });

                lost = null;
                link.Send(new string[] { big }, delegate(bool b) { lost = b; });
                fs.Receive();
            }
            Wait("link gone", delegate { return !link.Ready; });
        }
        c.Stop();
        l.Stop();
    }

    sealed class FakePad : ITouchpad
    {
        public bool Works = true, Fail;
        public int Opened, Closed;
        public string Log = "";
        public uint Last;
        public bool Backwards;
        public bool Open() { Opened++; return Works; }
        public void Close() { Closed++; }
        public bool Inject(TouchContact[] f, uint time)
        {
            if (Fail) { Fail = false; return false; }
            if (time <= Last) Backwards = true;
            Last = time;
            string s = "";
            foreach (TouchContact c in f) s += c.Slot + (c.Down ? "" : "^") + "@" + c.X + "," + c.Y + " ";
            lock (this) Log += s.Trim() + ";";
            return true;
        }
        public string Take() { lock (this) { string s = Log; Log = ""; return s; } }
    }

    static byte[] TouchMsg(uint time, params int[] v)
    {
        List<byte[]> p = new List<byte[]>();
        p.Add(Msg.U32(time)); p.Add(Msg.U8(v.Length / 3));
        for (int i = 0; i < v.Length; i += 3) p.Add(Kdf.Concat(Msg.U8(v[i]), Msg.U16(v[i + 1]), Msg.U16(v[i + 2])));
        return Msg.Make(Msg.Touch, p.ToArray());
    }

    static void TouchTests(KeyMap map)
    {
        Eq("native layout", true, Touchpad.LayoutOk);
        uint time;
        // The same bytes are checked in mac/src/Touch.swift.
        List<int[]> got = TouchState.Parse(Kdf.Concat(new byte[] { Msg.Touch }, Hex("000005dc020104d20000023e802cec")), out time);
        Eq("golden time", 1500u, time);
        Eq("golden contacts", "1,1234,0 2,16000,11500", string.Join(" ", got.ConvertAll(delegate(int[] c) { return c[0] + "," + c[1] + "," + c[2]; }).ToArray()));
        Eq("too many refused", true, TouchState.Parse(TouchMsg(0, 1, 0, 0, 2, 0, 0, 3, 0, 0, 4, 0, 0, 5, 0, 0, 6, 0, 0), out time) == null);
        Eq("same finger twice refused", true, TouchState.Parse(TouchMsg(0, 1, 0, 0, 1, 0, 0), out time) == null);
        Eq("short refused", true, TouchState.Parse(new byte[] { Msg.Touch, 0, 0, 0, 0, 1 }, out time) == null);

        TouchState s = new TouchState();
        Eq("time moves forward", "10 11 20", s.Time(10) + " " + s.Time(5) + " " + s.Time(20));
        s.Update(new List<int[]> { new int[] { 7, 1, 1 }, new int[] { 9, 2, 2 } });
        TouchContact[] f = s.Update(new List<int[]> { new int[] { 9, 3, 3 }, new int[] { 4, 5, 5 } });
        Eq("keeps slot, lifts, takes a fresh slot", "1True3 2True5 0False1", string.Join(" ", Array.ConvertAll(f, delegate(TouchContact c) { return c.Slot + "" + c.Down + c.X; })));
        f = s.Update(new List<int[]> { new int[] { 9, 99999, 3 } });
        Eq("clamped to the pad", Touchpad.Width - 1, f[0].X);
        Eq("nothing to do", 0, new TouchState().Update(new List<int[]>()).Length);

        const string code = "ABCDEFGHIJKLMNOPQRST";
        TcpListener l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        Fake fake = new Fake();
        FakePad pad = new FakePad();
        Client cl = new Client(fake, fake, map);
        cl.Touchpad = pad;
        cl.Start("127.0.0.1", ((IPEndPoint)l.LocalEndpoint).Port, code);
        using (TcpClient t = l.AcceptTcpClient())
        {
            t.ReceiveTimeout = 5000;
            SecureChannel ch = SecureChannel.Accept(t.GetStream(), code);
            ch.Receive();
            ch.Send(Msg.Make(Msg.HelloOk, Msg.U8(1)));
            Eq("media first", Msg.MediaReady, ch.Receive()[0]);
            Eq("says it is ready", Msg.TouchReady, ch.Receive()[0]);
            ch.Send(TouchMsg(1, 1, 10, 10, 2, 20, 20));       // not entered yet
            ch.Send(Msg.Make(Msg.Enter, Msg.U32(1), Msg.U8(1), Msg.U16(0)));
            ch.Send(TouchMsg(2, 1, 100, 10, 2, 200, 20));
            ch.Send(TouchMsg(3, 1, 110, 10, 2, 210, 20));
            Wait("fingers move", delegate { return pad.Log == "0@100,10 1@200,20;0@110,10 1@210,20;"; });
            pad.Take();
            ch.Send(TouchMsg(4));
            Wait("fingers lift", delegate { return pad.Log == "0^@110,10 1^@210,20;"; });
            pad.Take();
            ch.Send(TouchMsg(5, 1, 100, 10, 2, 200, 20));
            ch.Send(Msg.Make(Msg.Leave));
            Wait("leaving lifts them", delegate { return pad.Log.EndsWith("0^@100,10 1^@200,20;"); });
            pad.Take();
            ch.Send(Msg.Make(Msg.Enter, Msg.U32(2), Msg.U8(1), Msg.U16(0)));
            ch.Send(TouchMsg(1, 1, 100, 10, 2, 200, 20));
            Wait("second visit", delegate { return pad.Log.Length > 0; });
            ch.Send(Msg.Make(Msg.Move, Msg.U16(-500 & 0xFFFF), Msg.U16(0)));
            Eq("goes back", Msg.Return, ch.Receive()[0]);
            Wait("going back lifts them", delegate { return pad.Log.EndsWith("^@200,20;"); });
            pad.Take();
            ch.Send(Msg.Make(Msg.Enter, Msg.U32(3), Msg.U8(1), Msg.U16(0)));
            int opened = pad.Opened;
            pad.Fail = true;
            ch.Send(TouchMsg(9, 1, 100, 10, 2, 200, 20));
            Wait("a failure opens a new device", delegate { return pad.Opened == opened + 1; });
            ch.Send(TouchMsg(10, 1, 100, 10, 2, 200, 20));
            Wait("and works again", delegate { return pad.Log == "0@100,10 1@200,20;"; });
            pad.Take();
            pad.Works = false; pad.Fail = true;
            opened = pad.Opened;
            ch.Send(TouchMsg(11, 1, 100, 10, 2, 200, 20));
            Wait("device gone", delegate { return pad.Opened == opened + 1; });
            pad.Works = true;
            Thread.Sleep(1200);
            ch.Send(TouchMsg(12, 1, 100, 10, 2, 200, 20));
            Wait("comes back later by itself", delegate { return pad.Log == "0@100,10 1@200,20;"; });
            Eq("time never went back", false, pad.Backwards);
            pad.Works = false;
        }
        Wait("closed on disconnect", delegate { return pad.Closed > 0; });
        using (TcpClient t = l.AcceptTcpClient())      // reconnects; this Windows cannot do it
        {
            SecureChannel ch = SecureChannel.Accept(t.GetStream(), code);
            ch.Receive();
            ch.Send(Msg.Make(Msg.HelloOk, Msg.U8(1)));
            ch.Send(Msg.Make(Msg.Ping));
            Eq("media only", Msg.MediaReady, ch.Receive()[0]);
            Eq("stays quiet when unsupported", Msg.Pong, ch.Receive()[0]);
            pad.Take();
            ch.Send(Msg.Make(Msg.Enter, Msg.U32(1), Msg.U8(1), Msg.U16(0)));
            ch.Send(TouchMsg(2, 1, 100, 10, 2, 200, 20));
            ch.Send(Msg.Make(Msg.Ping));
            ch.Receive();
            Eq("ignored when unsupported", "", pad.Take());
        }
        cl.Stop();
        l.Stop();
    }

    static string Reason(Action a) { try { a(); return "ok"; } catch (IOException e) { return e.Message; } }

    static void UpdateTests(string work)
    {
        Eq("version of this build", File.ReadAllText(Path.Combine("mac", "VERSION")).Trim(), Updater.Installed);
        Eq("tag", "0.6.10", Updater.VersionFrom("{\"a\":1, \"tag_name\": \"v0.6.10\",\"b\":2}"));
        Eq("odd tag", null, Updater.VersionFrom("{\"tag_name\":\"v1.0/../../x\"}"));
        Eq("numeric compare", true, Updater.IsNewer("0.10.0", "0.9.9"));
        Eq("same", false, Updater.IsNewer("0.5.0", "0.5.0"));
        string hex = string.Concat(System.Linq.Enumerable.Repeat("Ab", 32));
        Eq("digest", hex.ToLowerInvariant(), Updater.Digest("KeyBridge.exe", "x\r\n" + hex + "  KeyBridge.exe\r\n"));
        Eq("digest of another file", null, Updater.Digest("KeyBridge.exe", hex + "  xKeyBridge.exe"));
        Eq("short digest", null, Updater.Digest("KeyBridge.exe", "abcd  KeyBridge.exe"));

        string exe = Path.Combine(work, "app.exe");
        byte[] fresh = Encoding.ASCII.GetBytes("new program");
        string good = ToHex(Kdf.Sha256(fresh)) + "  KeyBridge.exe\n", sums = good, asked = "";
        Func<string, byte[]> get = delegate(string url) { asked = url; return url.EndsWith("SHA256SUMS") ? Encoding.ASCII.GetBytes(sums) : url.EndsWith(".sig") ? new byte[0] : fresh; };
        Func<string, string> ver = delegate { return "0.6.0"; };
        bool signed = true;
        Func<byte[], byte[], bool> sig = delegate { return signed; };
        File.WriteAllText(exe, "old program");
        Eq("older refused", "더 새로운 버전이 아닙니다", Reason(delegate { Updater.Install("0.4.0", exe, "0.5.0", get, ver, sig); }));
        signed = false; sums = good;
        Eq("unsigned refused", "릴리스 서명이 올바르지 않습니다", Reason(delegate { Updater.Install("0.6.0", exe, "0.5.0", get, ver, sig); }));
        signed = true; sums = "";
        Eq("no checksum refused", "릴리스에 검사값이 없습니다", Reason(delegate { Updater.Install("0.6.0", exe, "0.5.0", get, ver, sig); }));
        sums = hex + "  KeyBridge.exe";
        Eq("damaged refused", "받은 파일이 손상됐습니다", Reason(delegate { Updater.Install("0.6.0", exe, "0.5.0", get, ver, sig); }));
        sums = good;
        Eq("wrong version refused", "받은 프로그램의 버전이 다릅니다", Reason(delegate { Updater.Install("0.6.0", exe, "0.5.0", get, delegate { return "0.5.0"; }, sig); }));
        Eq("still the old program", "old program", File.ReadAllText(exe));
        Eq("nothing left behind", false, File.Exists(exe + ".new"));
        using (new FileStream(exe, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))   // as if running
            Eq("installed", "ok", Reason(delegate { Updater.Install("0.6.0", exe, "0.5.0", get, ver, sig); }));
        Eq("url", "https://github.com/alpha216/keybridge/releases/download/v0.6.0/KeyBridge.exe", asked);
        Eq("now the new program", "new program", File.ReadAllText(exe));
        string[] olds = Directory.GetFiles(work, "app.exe.old*");
        Eq("the old one is kept until the restart", "old program", olds.Length == 1 ? File.ReadAllText(olds[0]) : "none");
        Updater.CleanUp(exe);
        Eq("then removed", 0, Directory.GetFiles(work, "app.exe.old*").Length);
        using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider(2048))
        {
            rsa.PersistKeyInCsp = false;
            byte[] list = Encoding.ASCII.GetBytes("list"), s = rsa.SignData(list, "SHA256");
            Eq("signature", true, Updater.Verify(rsa.ToXmlString(false), list, s));
            Eq("other data", false, Updater.Verify(rsa.ToXmlString(false), Encoding.ASCII.GetBytes("lisT"), s));
            Eq("other signer", false, Updater.Signed(list, s));
            Eq("empty signature", false, Updater.Verify(rsa.ToXmlString(false), list, new byte[0]));
        }
        Eq("reads a program's version", Updater.Installed, Updater.FileVersion(System.Reflection.Assembly.GetExecutingAssembly().Location));
    }

    static void PairTests(KeyMap map)
    {
        byte[] z = Kdf.Sha256(new byte[32]);
        // The same values are checked in mac/src/Pairing.swift.
        Eq("number", "147731", Pairing.Number(z, Encoding.ASCII.GetBytes("hello-c"), Encoding.ASCII.GetBytes("hello-s")));
        Eq("commit", "dbc87a334b18ef363ae042c76933642a119cfe07c24b23a44d452cd8a88c3db4", ToHex(Pairing.Commit(Encoding.ASCII.GetBytes("reveal"))));
        Eq("pretty", "012 345", Pairing.Pretty("012345"));

        TcpListener l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        byte[] id = new byte[16], key = new byte[32], saved = null;
        for (int i = 0; i < 16; i++) id[i] = (byte)(i + 1);
        for (int i = 0; i < 32; i++) key[i] = (byte)(200 - i);
        string shown = null, status = "";
        int shows = 0, closes = 0;
        Fake f = new Fake();
        Func<Client> fresh = delegate
        {
            Client n = new Client(f, f, map);
            n.DeviceId = id;
            n.MachineName = "테스트 PC";
            n.Paired = delegate(byte[] k) { saved = k; };
            n.PairNumber = delegate(string s) { if (s == null) closes++; else { shown = s; shows++; } };
            n.Status = delegate(string s) { status = s; };
            return n;
        };
        Func<byte[], byte[]> known = delegate(byte[] i) { return ToHex(i) == ToHex(id) ? key : null; };

        // Allowed: shows the Mac's number, keeps the key, comes back with it.
        Client c = fresh();
        c.Start("127.0.0.1", port, null, true);
        using (TcpClient t = l.AcceptTcpClient())
        {
            t.ReceiveTimeout = 5000;
            string number;
            SecureChannel s = SecureChannel.AcceptPair(t.GetStream(), out number);
            byte[] m = s.Receive();
            Eq("asks with id and name", ToHex(Msg.Make(Msg.PairHello, Msg.U8(1), id, Encoding.UTF8.GetBytes("테스트 PC"))), ToHex(m));
            Wait("same number", delegate { return shown == Pairing.Pretty(number); });
            s.Send(Msg.Make(Msg.PairOk, Msg.U8(1), key));
            Wait("waits for this side", delegate { return status.Contains("확인을 눌러"); });
            Thread.Sleep(400);
            Eq("the Mac's yes is not enough", null, saved);
            Eq("no connection yet", false, l.Pending());
            c.ConfirmNumber();
            using (TcpClient t2 = l.AcceptTcpClient())
            {
                Eq("key kept first", ToHex(key), ToHex(saved));
                SecureChannel s2 = SecureChannel.Accept(t2.GetStream(), known);
                Eq("comes back", Msg.Hello, s2.Receive()[0]);
                s2.Send(Msg.Make(Msg.HelloOk, Msg.U8(1)));
                Wait("connected", delegate { return status.StartsWith("연결됨"); });
                Eq("number closed", shows, closes);
            }
            c.Stop();
        }

        // Confirmed before the Mac answers.
        saved = null;
        c = fresh();
        c.Start("127.0.0.1", port, null, true);
        using (TcpClient t = l.AcceptTcpClient())
        {
            string number;
            SecureChannel s = SecureChannel.AcceptPair(t.GetStream(), out number);
            s.Receive();
            c.ConfirmNumber();
            s.Send(Msg.Make(Msg.PairOk, Msg.U8(1), key));
            Wait("either order", delegate { return saved != null; });
            c.Stop();
        }
        Thread.Sleep(500);                           // it may already have come back with the key
        while (l.Pending()) l.AcceptTcpClient().Close();

        // Never confirmed here, as when a machine plays the Mac: nothing is kept.
        saved = null;
        c = fresh();
        c.ConfirmMs = 300;
        c.Start("127.0.0.1", port, null, true);
        using (TcpClient t = l.AcceptTcpClient())
        {
            string number;
            SecureChannel s = SecureChannel.AcceptPair(t.GetStream(), out number);
            s.Receive();
            s.Send(Msg.Make(Msg.PairOk, Msg.U8(1), key));
            Wait("gives up", delegate { return status.Contains("확인하지 않아"); });
        }
        Eq("nothing kept unconfirmed", null, saved);
        Eq("and never connects", false, l.Pending());

        // Cancelled here after the Mac said yes.
        c = fresh();
        c.Start("127.0.0.1", port, null, true);
        using (TcpClient t = l.AcceptTcpClient())
        {
            string number;
            SecureChannel s = SecureChannel.AcceptPair(t.GetStream(), out number);
            s.Receive();
            s.Send(Msg.Make(Msg.PairOk, Msg.U8(1), key));
            Thread.Sleep(200);
            c.Stop();
            Thread.Sleep(300);
        }
        Eq("nothing kept when cancelled", null, saved);

        // With the key it does not ask at all.
        int before = shows;
        c = fresh();
        c.Start("127.0.0.1", port, Credentials.FromKey(id, key), false);
        using (TcpClient t = l.AcceptTcpClient())
        {
            Eq("known PC", Msg.Hello, SecureChannel.Accept(t.GetStream(), known).Receive()[0]);
            c.Stop();
        }
        Eq("no question", before, shows);

        // The Mac took it back: stop, and do not ask unless the user pressed connect.
        c = fresh();
        c.Start("127.0.0.1", port, Credentials.FromKey(id, key), false);
        using (TcpClient t = l.AcceptTcpClient())
            try { SecureChannel.Accept(t.GetStream(), delegate { return null; }); } catch (UnknownDeviceException) { }
        Wait("says so", delegate { return status.Contains("해제"); });
        Thread.Sleep(2500);
        Eq("does not try again", false, l.Pending());
        Eq("does not ask by itself", before, shows);
        c = fresh();
        c.Start("127.0.0.1", port, Credentials.FromKey(id, key), true);
        using (TcpClient t = l.AcceptTcpClient())
            try { SecureChannel.Accept(t.GetStream(), delegate { return null; }); } catch (UnknownDeviceException) { }
        using (TcpClient t = l.AcceptTcpClient())
        {
            string number;
            SecureChannel s = SecureChannel.AcceptPair(t.GetStream(), out number);
            s.Receive();
            saved = null;
            s.Send(Msg.Make(Msg.PairNo, Msg.U8(Pairing.Denied)));
            Wait("refused", delegate { return status.Contains("거부"); });
        }
        Eq("nothing kept", null, saved);
        Thread.Sleep(2500);
        Eq("does not ask again", false, l.Pending());

        // An old Mac closes the connection on the unknown greeting.
        c = fresh();
        c.Start("127.0.0.1", port, null, true);
        using (TcpClient t = l.AcceptTcpClient()) { byte[] b = new byte[36]; t.GetStream().Read(b, 0, 36); }
        Wait("says to update", delegate { return status.Contains("0.6.0"); });

        // Someone in between with keys of their own: the two numbers differ.
        string real = null, seen = null;
        int other = shows;
        c = fresh();
        c.Start("127.0.0.1", port, null, true);
        using (TcpClient t = l.AcceptTcpClient())
        {
            SecureChannel.AcceptPair(t.GetStream(), out seen);
            TcpListener mac = new TcpListener(IPAddress.Loopback, 0);
            mac.Start();
            Thread toMac = new Thread(delegate ()
            {
                using (TcpClient x = new TcpClient("127.0.0.1", ((IPEndPoint)mac.LocalEndpoint).Port)) { string n; SecureChannel.Pair(x.GetStream(), out n); }
            });
            toMac.Start();
            using (TcpClient x = mac.AcceptTcpClient()) SecureChannel.AcceptPair(x.GetStream(), out real);
            toMac.Join();
            mac.Stop();
            Wait("the PC shows one", delegate { return shows > other; });
        }
        Eq("numbers differ in the middle", true, seen != real);
        c.Stop();

        // PCs paired before 0.6.0 keep their code.
        c = fresh();
        c.Start("127.0.0.1", port, Credentials.FromCode("ABCDEFGHIJKLMNOPQRST"), false);
        using (TcpClient t = l.AcceptTcpClient())
        {
            Eq("old code still works", Msg.Hello, SecureChannel.Accept(t.GetStream(), "ABCDEFGHIJKLMNOPQRST").Receive()[0]);
            c.Stop();
        }
        l.Stop();
    }

    // Plays the agent on the user pipe.
    static void PipeTests(string work)
    {
        System.Security.Principal.SecurityIdentifier me = System.Security.Principal.WindowsIdentity.GetCurrent().User;
        string pipeName = "KeyBridge.Test." + Guid.NewGuid().ToString("N");
        string status = null, clip = null, version = null;
        string[] got = null;
        int left = 0;
        AgentLink link = new AgentLink(Path.Combine(work, "relay"), delegate { return FramedPipe.Dial(pipeName, 2000, me); });
        link.Status = delegate(string s) { status = s; };
        link.ClipReceived = delegate(string s) { clip = s; };
        link.AgentVersion = delegate(string s) { version = s; };
        link.LeftWindows = delegate { left++; };
        link.FilesConnecting = delegate(FileLink l) { l.Received = delegate(string[] p) { got = p; }; };
        using (System.IO.Pipes.NamedPipeServerStream server = FramedPipe.Listen(pipeName, me))
        {
            bool second = false;
            try { FramedPipe.Listen(pipeName, me).Dispose(); } catch (Exception) { second = true; }
            Eq("the name cannot be shared", true, second);
            link.Start();
            server.WaitForConnection();
            using (FramedPipe p = new FramedPipe(server))
            {
                p.Send(PipeMsg.Version, "9.9.9");
                p.Send(PipeMsg.Status, "연결됨: 맥");
                p.Send(PipeMsg.Clip, "안녕");
                p.Send(PipeMsg.Left, "");
                Wait("agent messages", delegate { return version == "9.9.9" && status == "연결됨: 맥" && clip == "안녕" && left == 1; });
                link.SendClip("트레이에서");
                byte[] m = p.Receive();
                Eq("clipboard to the agent", "C트레이에서", (char)m[0] + FramedPipe.Text(m));
                link.Update();
                Eq("update request", PipeMsg.Update, p.Receive()[0]);

                Eq("no files yet", false, link.Files.Ready);
                p.Send(PipeMsg.FilesOpen, "");
                Wait("files open", delegate { return link.Files.Ready; });
                foreach (byte[] f in new byte[][] { Offer(3, 1), Entry("r.txt", 3), Msg.Make(Msg.FileData, Msg.U32(9), Encoding.ASCII.GetBytes("abc")), Msg.Make(Msg.FileEnd, Msg.U32(9)) })
                    p.SendBulk(PipeMsg.File, f);
                Wait("file from the Mac", delegate { return got != null; });
                Eq("its content", "abc", File.ReadAllText(got[0]));
                string src = Path.Combine(work, "relay-src");
                File.WriteAllBytes(src, new byte[3000000]);
                link.Files.Send(new string[] { src }, delegate { });
                FileReceiver r = new FileReceiver(Path.Combine(work, "relay-mac"));
                FileReceiver.Event e = FileReceiver.Event.None;
                while (e != FileReceiver.Event.Finished)
                {
                    m = p.Receive();
                    Eq("only file messages", true, m[0] == PipeMsg.File && m[1] >= Msg.FileOffer && m[1] <= Msg.FileStop);
                    e = r.Handle(FramedPipe.Body(m));
                }
                Eq("file to the Mac", 3000000L, new FileInfo(r.Result[0]).Length);
                p.Send(PipeMsg.FilesClosed, "");
                Wait("files closed", delegate { return !link.Files.Ready; });
            }
        }
        Wait("notices that the agent is gone", delegate { return status == "서비스에 연결하는 중"; });
        using (System.IO.Pipes.NamedPipeServerStream server = FramedPipe.Listen(pipeName, me))
        {
            server.WaitForConnection();
            using (FramedPipe p = new FramedPipe(server))
            {
                p.Send(PipeMsg.Status, "다시");
                Wait("comes back", delegate { return status == "다시"; });
            }
        }
        link.Stop();

        // A reader that does nothing must not hold up the sender of short messages.
        using (System.IO.Pipes.NamedPipeServerStream server = FramedPipe.Listen(pipeName, me))
        using (FramedPipe c = FramedPipe.Dial(pipeName, 2000, me))
        {
            server.WaitForConnection();
            using (FramedPipe p = new FramedPipe(server))
            {
                System.Diagnostics.Stopwatch w = System.Diagnostics.Stopwatch.StartNew();
                for (int i = 0; i < 5000; i++) p.Send(PipeMsg.Clip, new byte[1000]);
                Eq("never blocks", true, w.ElapsedMilliseconds < 2000);
            }
        }

        // The isolated fixture is owned by this test account rather than the expected identity.
        System.Security.Principal.SecurityIdentifier other = new System.Security.Principal.SecurityIdentifier(
            System.Security.Principal.WellKnownSidType.NullSid, null);
        using (System.IO.Pipes.NamedPipeServerStream server = FramedPipe.Listen(pipeName, me))
        {
            bool rejected = false;
            try { FramedPipe.Dial(pipeName, 2000, other).Dispose(); }
            catch (UnauthorizedAccessException) { rejected = true; }
            Eq("rejects a pipe with the wrong owner", true, rejected);
        }
    }

    // The real service, after KeyBridge.exe --install --local. Plays the Mac and an administrator.
    static void ServiceTests()
    {
        using (System.ServiceProcess.ServiceController c = new System.ServiceProcess.ServiceController("KeyBridge"))
            Eq("service runs", System.ServiceProcess.ServiceControllerStatus.Running, c.Status);
        Eq("console session", true, AgentProcess.ActiveSession() >= 0);
        System.Security.AccessControl.DirectorySecurity ds = Directory.GetAccessControl(Installer.DataDir);
        Eq("data inherits nothing", true, ds.AreAccessRulesProtected);
        foreach (System.Security.AccessControl.FileSystemAccessRule r in ds.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)))
            Eq("data only for SYSTEM and administrators: " + r.IdentityReference, true, r.IdentityReference.Value == "S-1-5-18" || r.IdentityReference.Value == "S-1-5-32-544");

        TcpListener l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        byte[] key = new byte[32];
        key[0] = 42;
        string number = null, status = "";
        using (FramedPipe admin = FramedPipe.Dial(PipeNames.Admin, 15000))
        {
            Thread reader = new Thread(delegate ()
            {
                byte[] m;
                while ((m = admin.Receive()) != null)
                {
                    if (m[0] == PipeMsg.Number && m.Length > 1) number = FramedPipe.Text(m);
                    if (m[0] == PipeMsg.Status) status = FramedPipe.Text(m);
                }
            });
            reader.IsBackground = true;
            reader.Start();
            admin.Send(PipeMsg.Connect, "127.0.0.1\n" + ((IPEndPoint)l.LocalEndpoint).Port + "\n1");
            byte[] id = new byte[16];
            using (TcpClient t = l.AcceptTcpClient())
            {
                string mine;
                SecureChannel s = SecureChannel.AcceptPair(t.GetStream(), out mine);
                Buffer.BlockCopy(s.Receive(), 2, id, 0, 16);
                Wait("number reaches the administrator", delegate { return number == Pairing.Pretty(mine); });
                s.Send(Msg.Make(Msg.PairOk, Msg.U8(1), key));
                Wait("waits for the administrator", delegate { return status.Contains("확인을 눌러"); });
                admin.Send(PipeMsg.Confirm, "");
                using (TcpClient t2 = l.AcceptTcpClient())
                {
                    SecureChannel ch = SecureChannel.Accept(t2.GetStream(), delegate(byte[] i) { return ToHex(i) == ToHex(id) ? key : null; });
                    Eq("agent connects", Msg.Hello, ch.Receive()[0]);
                    ch.Send(Msg.Make(Msg.HelloOk, Msg.U8(1), Msg.U8(0), new byte[16]));
                    Wait("connected", delegate { return status.StartsWith("연결됨"); });
                    ch.Send(Msg.Make(Msg.Enter, Msg.U32(1), Msg.U8(1), Msg.U16(32768)));
                    ch.Send(Msg.Make(Msg.Move, Msg.U16(200), Msg.U16(50)));
                    Thread.Sleep(1000);
                    Injector inj = new Injector();
                    Console.WriteLine("cursor seen from this session (" + System.Diagnostics.Process.GetCurrentProcess().SessionId + "): " + inj.Position());
                    ch.Send(Msg.Make(Msg.Leave));
                    ch.Send(Msg.Make(Msg.Ping));
                }
            }
        }
        string file = Path.Combine(Installer.DataDir, "settings.txt");
        Eq("key stored encrypted", true, File.ReadAllText(file).Contains("key=") && !File.ReadAllText(file).Contains(Convert.ToBase64String(key)));
        l.Stop();

        // An ordinary program gets no further than the user pipe, and cannot pretend to be the administrator there.
        System.Diagnostics.ProcessStartInfo a = new System.Diagnostics.ProcessStartInfo(Installer.Exe, "--agent");
        a.UseShellExecute = false;
        using (System.Diagnostics.Process p = System.Diagnostics.Process.Start(a)) { p.WaitForExit(10000); Eq("agent refuses to run as a user", 5, p.HasExited ? p.ExitCode : -1); }
    }

    static System.Windows.Forms.Button FindButton(System.Windows.Forms.Control c, string text)
    {
        foreach (System.Windows.Forms.Control x in c.Controls)
        {
            System.Windows.Forms.Button b = x as System.Windows.Forms.Button;
            if (b != null && b.Text == text) return b;
            b = FindButton(x, text);
            if (b != null) return b;
        }
        return null;
    }

    // Shows the real windows. With KB_UI_DIR set it also saves pictures of them.
    static void DialogTests()
    {
        string problem = null;
        Thread t = new Thread(delegate ()
        {
            try
            {
                System.Windows.Forms.Application.EnableVisualStyles();
                int confirms = 0, cancels = 0;
                NumberForm n = new NumberForm("123 456", delegate { confirms++; }, delegate { cancels++; });
                n.Show();
                System.Windows.Forms.Application.DoEvents();
                System.Windows.Forms.Button yes = FindButton(n, "번호가 같음, 확인"), no = FindButton(n, "취소");
                Eq("number window has both buttons", true, yes != null && no != null);
                foreach (System.Windows.Forms.Button b in new System.Windows.Forms.Button[] { yes, no })
                {
                    Rectangle r = n.RectangleToClient(b.RectangleToScreen(b.ClientRectangle));
                    Eq("button can be seen: " + b.Text, true, b.Visible && b.Enabled && r.Width > 20 && n.ClientRectangle.Contains(r));
                }
                Eq("Enter does not confirm", true, n.ActiveControl == no);
                Save(n, "number");
                yes.PerformClick();
                Eq("confirm is reported", 1, confirms);
                Eq("and cannot be pressed twice", false, yes.Enabled);
                no.PerformClick();
                System.Windows.Forms.Application.DoEvents();
                Eq("cancel is reported", 1, cancels);
                Eq("and closes the window", false, n.Visible);

                SettingsForm s = new SettingsForm(new Settings(), false);
                s.Show();
                System.Windows.Forms.Application.DoEvents();
                System.Windows.Forms.Button go = FindButton(s, "연결");
                Eq("settings window has its button", true, go != null && go.Visible);
                Save(s, "settings");
                s.Close();
            }
            catch (Exception e) { problem = e.ToString(); }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        if (!t.Join(30000)) problem = "the windows hang";
        Eq("windows open", null, problem);
    }

    static void Save(System.Windows.Forms.Form f, string name)
    {
        string dir = Environment.GetEnvironmentVariable("KB_UI_DIR");
        if (string.IsNullOrEmpty(dir)) return;
        Directory.CreateDirectory(dir);
        using (Bitmap b = new Bitmap(f.Width, f.Height))
        {
            f.DrawToBitmap(b, new Rectangle(0, 0, b.Width, b.Height));
            b.Save(Path.Combine(dir, name + ".png"), System.Drawing.Imaging.ImageFormat.Png);
        }
    }

    static void NetworkTests(KeyMap map)
    {
        const string code = "ABCDEFGHIJKLMNOPQRST";
        TcpListener l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        Fake f = new Fake();
        string clip = null, status = "";
        Client c = new Client(f, f, map);
        c.ClipReceived = delegate(string s) { clip = s; };
        c.Status = delegate(string s) { status = s; };
        c.Start("127.0.0.1", port, code);
        using (TcpClient t = l.AcceptTcpClient())
        {
            SecureChannel s = SecureChannel.Accept(t.GetStream(), code);
            Eq("hello", Msg.Hello, s.Receive()[0]);
            s.Send(Msg.Make(Msg.HelloOk, Msg.U8(1)));
            Eq("media ready", Msg.MediaReady, s.Receive()[0]);
            s.Send(Msg.Make(Msg.Move, Msg.U16(50), Msg.U16(0)));   // ignored: not entered yet
            s.Send(Msg.Make(Msg.Enter, Msg.U32(7), Msg.U8(1), Msg.U16(32768)));
            s.Send(Msg.Make(Msg.Move, Msg.U16(100), Msg.U16(-19 & 0xFFFF)));
            Wait("moved", delegate { return f.At == new Point(102, 700); });
            foreach (int[] k in new int[][] { new int[] { 55, 1 }, new int[] { 8, 1 }, new int[] { 8, 0 }, new int[] { 55, 0 } })
                s.Send(Msg.Make(Msg.Key, Msg.U16(k[0]), Msg.U8(k[1]), Msg.U8(0)));
            Wait("cmd+c over network", delegate { lock (f.Log) return f.Log.ToString() == "+ctrl +c -c -ctrl"; });
            f.Take();
            foreach (int[] k in new int[][] { new int[] { 1, 1 }, new int[] { 1, 1 }, new int[] { 1, 0 }, new int[] { 9, 1 }, new int[] { 3, 0 }, new int[] { 4, 1 }, new int[] { 4, 0 } })
                s.Send(Msg.Make(Msg.Media, Msg.U8(k[0]), Msg.U8(k[1])));
            Wait("media keys", delegate { lock (f.Log) return f.Log.ToString() == "+maf +maf -maf +mb3 -mb3"; });
            s.Send(Msg.Make(Msg.Media, Msg.U8(1)));       // malformed, ignored
            s.Send(Msg.Make(Msg.Clip, Encoding.UTF8.GetBytes("안녕 hello")));
            Wait("clipboard to Windows", delegate { return clip == "안녕 hello"; });
            c.SendClip("윈도우에서");
            byte[] m = s.Receive();
            Eq("clipboard to Mac", "윈도우에서", Encoding.UTF8.GetString(m, 1, m.Length - 1));
            s.Send(Msg.Make(Msg.Ping));
            Eq("pong", Msg.Pong, s.Receive()[0]);
            s.Send(Msg.Make(Msg.Move, Msg.U16(-500 & 0xFFFF), Msg.U16(0)));
            m = s.Receive();
            Eq("return", Msg.Return, m[0]);
            Eq("return epoch", 7u, Msg.GetU32(m, 1));
            s.Send(Msg.Make(Msg.Enter, Msg.U32(8), Msg.U8(1), Msg.U16(0)));
            s.Send(Msg.Make(Msg.Button, Msg.U8(0), Msg.U8(1)));
            s.Send(Msg.Make(Msg.Key, Msg.U16(56), Msg.U8(1), Msg.U8(0)));
            s.Send(Msg.Make(Msg.Media, Msg.U8(2), Msg.U8(1)));
            Wait("held", delegate { return f.Down.Count == 3; });
        }
        Wait("everything released on disconnect", delegate { return f.Down.Count == 0; });
        using (TcpClient t = l.AcceptTcpClient())   // reconnects by itself; now the code is wrong
        {
            SecureChannel s = SecureChannel.Accept(t.GetStream(), "ZZZZZZZZZZZZZZZZZZZZ");
            bool threw = false;
            try { s.Receive(); } catch (CryptographicException) { threw = true; }
            Eq("wrong code rejected", true, threw);
        }
        Wait("wrong code status", delegate { return status.Contains("페어링 코드"); });
        c.Stop();
        l.Stop();
    }

    [DllImport("user32.dll")] static extern short GetAsyncKeyState(int vk);
    [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);

    // Real injection, kept harmless: nudges the pointer and puts it back, taps F24.
    static void RealTests()
    {
        Injector i = new Injector();
        Point start = i.Position();
        int bad = 0;
        foreach (int x in new int[] { 101, 1000, 1777, 2559 })
        {
            // Read back at once: someone may be using the mouse while the tests run.
            bool hit = false;
            Point before = i.Position();
            i.MoveTo(new Point(x, 333));
            System.Diagnostics.Stopwatch w = System.Diagnostics.Stopwatch.StartNew();
            while (!hit && w.ElapsedMilliseconds < 30) hit = i.Position() == new Point(x, 333);
            if (!hit) { bad++; Console.WriteLine("  wanted " + x + ",333 from " + before + " now " + i.Position()); }
        }
        i.MoveTo(start);
        Eq("real pointer lands exactly", 0, bad);
        i.Key(new WinKey(0x76, false), true); Thread.Sleep(30);   // F24
        bool down = (GetAsyncKeyState(0x87) & 0x8000) != 0;
        i.Key(new WinKey(0x76, false), false); Thread.Sleep(30);
        Eq("real key down", true, down);
        Eq("real key up", false, (GetAsyncKeyState(0x87) & 0x8000) != 0);
        Eq("foreground exe found", true, (i.ForegroundExe() ?? "").EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
    }

    static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        SetProcessDpiAwarenessContext((IntPtr)(-4));
        KeyMap map = KeyMap.Parse(File.ReadAllText(args[0], Encoding.UTF8));
        if (args.Length > 1 && args[1] == "service")
        {
            ServiceTests();
            Console.WriteLine(passed + " passed, " + failed + " failed");
            return failed == 0 ? 0 : 1;
        }
        CryptoTests(); MapTests(map); WindowTests(); EdgeTests(); NetworkTests(map);
        string work = Path.Combine(Path.GetTempPath(), "kbtest" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(work);
        try { FileTests(work); FileNetworkTests(map, work); TouchTests(map); UpdateTests(work); PairTests(map); PipeTests(work); DialogTests(); }
        finally { try { Directory.Delete(work, true); } catch (IOException) { } }
        if (args.Length > 1 && args[1] == "real") RealTests();
        Console.WriteLine(passed + " passed, " + failed + " failed");
        return failed == 0 ? 0 : 1;
    }
}
