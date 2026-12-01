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
        public void Minimize() { Add("minimize"); }
        public void Lock() { Add("lock"); }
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
            s.Send(Msg.Make(Msg.Move, Msg.U16(50), Msg.U16(0)));   // ignored: not entered yet
            s.Send(Msg.Make(Msg.Enter, Msg.U32(7), Msg.U8(1), Msg.U16(32768)));
            s.Send(Msg.Make(Msg.Move, Msg.U16(100), Msg.U16(-19 & 0xFFFF)));
            Wait("moved", delegate { return f.At == new Point(102, 700); });
            foreach (int[] k in new int[][] { new int[] { 55, 1 }, new int[] { 8, 1 }, new int[] { 8, 0 }, new int[] { 55, 0 } })
                s.Send(Msg.Make(Msg.Key, Msg.U16(k[0]), Msg.U8(k[1]), Msg.U8(0)));
            Wait("cmd+c over network", delegate { lock (f.Log) return f.Log.ToString() == "+ctrl +c -c -ctrl"; });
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
            Wait("held", delegate { return f.Down.Count == 2; });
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
        CryptoTests(); MapTests(map); EdgeTests(); NetworkTests(map);
        if (args.Length > 1 && args[1] == "real") RealTests();
        Console.WriteLine(passed + " passed, " + failed + " failed");
        return failed == 0 ? 0 : 1;
    }
}
