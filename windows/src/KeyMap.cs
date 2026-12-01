using System;
using System.Collections.Generic;

namespace KeyBridge
{
    [Flags]
    public enum Mods { None = 0, Shift = 1, Ctrl = 2, Alt = 4, Win = 8, Cmd = 16 }

    // A Windows key as a set-1 scan code, so the physical position is what counts.
    public struct WinKey
    {
        public ushort Scan; public bool Ext;
        public WinKey(int scan, bool ext) { Scan = (ushort)scan; Ext = ext; }
        public bool Same(WinKey o) { return Scan == o.Scan && Ext == o.Ext; }
    }

    public interface IOutput
    {
        void Key(WinKey key, bool down);
        void Button(int button, bool down);
        void Wheel(int horizontal, int vertical);
        void Media(ushort vk, bool down);
        void Hangul();
        void Minimize();
        void Lock();
        void ArrangeWindow(WindowAction action);
        string ForegroundExe();
    }

    public static class Keys
    {
        public static readonly Dictionary<string, int> MacByName = new Dictionary<string, int>();
        public static readonly Dictionary<string, WinKey> WinByName = new Dictionary<string, WinKey>();
        public static readonly Dictionary<int, WinKey> WinByMac = new Dictionary<int, WinKey>();

        // name, mac virtual key code, scan code (hex, + = extended)
        const string Table =
            "a 0 1E;s 1 1F;d 2 20;f 3 21;h 4 23;g 5 22;z 6 2C;x 7 2D;c 8 2E;v 9 2F;iso 10 56;b 11 30;" +
            "q 12 10;w 13 11;e 14 12;r 15 13;y 16 15;t 17 14;1 18 02;2 19 03;3 20 04;4 21 05;6 22 07;5 23 06;" +
            "equal 24 0D;9 25 0A;7 26 08;minus 27 0C;8 28 09;0 29 0B;rbracket 30 1B;o 31 18;u 32 16;lbracket 33 1A;" +
            "i 34 17;p 35 19;enter 36 1C;l 37 26;j 38 24;quote 39 28;k 40 25;semicolon 41 27;backslash 42 2B;" +
            "comma 43 33;slash 44 35;n 45 31;m 46 32;period 47 34;tab 48 0F;space 49 39;grave 50 29;" +
            "backspace 51 0E;esc 53 01;numdecimal 65 53;nummul 67 37;numadd 69 4E;numlock 71 45;numdiv 75 35+;" +
            "numenter 76 1C+;numsub 78 4A;num0 82 52;num1 83 4F;num2 84 50;num3 85 51;num4 86 4B;num5 87 4C;" +
            "num6 88 4D;num7 89 47;num8 91 48;num9 92 49;f5 96 3F;f6 97 40;f7 98 41;f3 99 3D;f8 100 42;f9 101 43;" +
            "f11 103 57;f10 109 44;f12 111 58;insert 114 52+;home 115 47+;pageup 116 49+;delete 117 53+;f4 118 3E;" +
            "end 119 4F+;f2 120 3C;pagedown 121 51+;f1 122 3B;left 123 4B+;right 124 4D+;down 125 50+;up 126 48+;" +
            "printscreen -1 37+;apps -1 5D+";

        static Keys()
        {
            foreach (string row in Table.Split(';'))
            {
                string[] p = row.Split(' ');
                int mac = int.Parse(p[1]);
                WinKey w = new WinKey(Convert.ToInt32(p[2].TrimEnd('+'), 16), p[2].EndsWith("+"));
                WinByName[p[0]] = w;
                if (mac >= 0) { MacByName[p[0]] = mac; WinByMac[mac] = w; }
            }
        }

        public static Mods ModOf(int mac)
        {
            switch (mac)
            {
                case 54: case 55: return Mods.Cmd;
                case 56: case 60: return Mods.Shift;
                case 58: case 61: return Mods.Alt;
                case 59: case 62: return Mods.Ctrl;
            }
            return Mods.None;
        }

        public static Mods ParseMod(string s)
        {
            switch (s)
            {
                case "cmd": return Mods.Cmd;
                case "shift": return Mods.Shift;
                case "opt": case "alt": return Mods.Alt;
                case "ctrl": return Mods.Ctrl;
                case "win": return Mods.Win;
            }
            return Mods.None;
        }
    }

    public struct Chord { public Mods Mods; public WinKey Key; }

    public sealed class Rule
    {
        public bool PassShift;
        public string Action;                       // "@..." or null
        public WindowAction WindowAction;
        public List<Chord> Chords = new List<Chord>();
    }

    public sealed class KeyMap
    {
        readonly Dictionary<int, Rule> global = new Dictionary<int, Rule>();
        readonly Dictionary<string, Dictionary<int, Rule>> apps = new Dictionary<string, Dictionary<int, Rule>>();
        public readonly List<string> Errors = new List<string>();
        static readonly string[] Actions = { "@apptab", "@minimize", "@lock", "@hangul", "@capslock" };

        static int Id(Mods m, int mac) { return ((int)m << 16) | mac; }

        // The one built into the program.
        public static string Default()
        {
            return ReadResource("keymap.txt");
        }

        static string ReadResource(string name)
        {
            using (System.IO.Stream s = typeof(KeyMap).Assembly.GetManifestResourceStream(name))
            using (System.IO.StreamReader r = new System.IO.StreamReader(s, System.Text.Encoding.UTF8)) return r.ReadToEnd();
        }

        static class BuiltIn
        {
            internal static readonly KeyMap Rectangle = Parse(ReadResource("rectangle-keymap.txt"));
        }

        public static KeyMap Parse(string text)
        {
            KeyMap map = new KeyMap();
            List<Dictionary<int, Rule>> targets = new List<Dictionary<int, Rule>>();
            targets.Add(map.global);
            string[] lines = text.Replace("\r", "").Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim().TrimStart('﻿').ToLowerInvariant();
                if (line.Length == 0 || line[0] == '#') continue;
                try
                {
                    if (line[0] == '[') targets = map.Section(line);
                    else map.AddRule(line, targets);
                }
                catch (FormatException e) { map.Errors.Add((i + 1) + "행: " + e.Message); }
            }
            return map;
        }

        List<Dictionary<int, Rule>> Section(string line)
        {
            List<Dictionary<int, Rule>> r = new List<Dictionary<int, Rule>>();
            string s = line.Trim('[', ']').Trim();
            if (s == "global") { r.Add(global); return r; }
            if (!s.StartsWith("app:")) throw new FormatException("알 수 없는 구역 " + line);
            foreach (string exe in s.Substring(4).Split(','))
            {
                string k = exe.Trim();
                if (!apps.ContainsKey(k)) apps[k] = new Dictionary<int, Rule>();
                r.Add(apps[k]);
            }
            return r;
        }

        void AddRule(string line, List<Dictionary<int, Rule>> targets)
        {
            int eq = line.IndexOf('=');
            if (eq < 0) throw new FormatException("= 이 없습니다");
            Rule rule = new Rule();
            string left = line.Substring(0, eq).Trim(), right = line.Substring(eq + 1).Trim();
            if (left.StartsWith("~")) { rule.PassShift = true; left = left.Substring(1).Trim(); }
            string[] lp = left.Split('+');
            Mods mods = ParseMods(lp);
            int mac;
            if (!Keys.MacByName.TryGetValue(lp[lp.Length - 1].Trim(), out mac)) throw new FormatException("모르는 맥 키: " + left);
            if (right.StartsWith("@"))
            {
                if (Array.IndexOf(Actions, right) >= 0) rule.Action = right;
                else if (!WindowArrangement.TryParseAction(right, out rule.WindowAction))
                    throw new FormatException("모르는 동작: " + right);
            }
            else
                foreach (string part in right.Split(','))
                {
                    string[] rp = part.Trim().Split('+');
                    Chord c = new Chord();
                    c.Mods = ParseMods(rp);
                    if ((c.Mods & Mods.Cmd) != 0) throw new FormatException("윈도우 쪽에는 cmd를 쓸 수 없습니다");
                    if (!Keys.WinByName.TryGetValue(rp[rp.Length - 1].Trim(), out c.Key)) throw new FormatException("모르는 윈도우 키: " + part);
                    rule.Chords.Add(c);
                }
            foreach (Dictionary<int, Rule> t in targets) t[Id(mods, mac)] = rule;
        }

        static Mods ParseMods(string[] parts)
        {
            Mods m = Mods.None;
            for (int i = 0; i < parts.Length - 1; i++)
            {
                Mods one = Keys.ParseMod(parts[i].Trim());
                if (one == Mods.None) throw new FormatException("모르는 조합키: " + parts[i]);
                m |= one;
            }
            return m;
        }

        public Rule Find(Mods mods, int mac, string exe)
        {
            Dictionary<int, Rule> app;
            if (exe != null && apps.TryGetValue(exe.ToLowerInvariant(), out app))
            {
                Rule r = FindIn(app, mods, mac);
                if (r != null) return r;
            }
            return FindIn(global, mods, mac) ?? FindIn(BuiltIn.Rectangle.global, mods, mac);
        }

        static Rule FindIn(Dictionary<int, Rule> d, Mods mods, int mac)
        {
            Rule r;
            if (d.TryGetValue(Id(mods, mac), out r)) return r;
            if ((mods & Mods.Shift) != 0 && d.TryGetValue(Id(mods & ~Mods.Shift, mac), out r) && r.PassShift) return r;
            return null;
        }
    }

    // Turns Mac key events into Windows input. Not thread safe; the caller locks.
    public sealed class Mapper
    {
        public const int CapsHoldMs = 400;
        static readonly Mods[] Order = { Mods.Ctrl, Mods.Alt, Mods.Shift, Mods.Win };

        sealed class Active { public WinKey Key; public bool Chord; }

        readonly IOutput o;
        public KeyMap Map;
        readonly HashSet<int> held = new HashSet<int>();      // Mac modifier key codes
        readonly Dictionary<int, Active> active = new Dictionary<int, Active>();
        readonly HashSet<int> windowKeys = new HashSet<int>();
        readonly HashSet<int> buttons = new HashSet<int>();
        readonly HashSet<ushort> media = new HashSet<ushort>();
        Mods injected;
        bool appTab, capsDown, capsFired;
        long capsAt;

        public Mapper(IOutput output, KeyMap map) { o = output; Map = map; }

        Mods Held()
        {
            Mods m = Mods.None;
            foreach (int c in held) m |= Keys.ModOf(c);
            return m;
        }

        static Mods Translate(Mods m)
        {
            Mods r = m & (Mods.Shift | Mods.Ctrl | Mods.Alt);
            if ((m & Mods.Cmd) != 0) r |= Mods.Ctrl;
            return r;
        }

        static WinKey ModKey(Mods m)
        {
            switch (m)
            {
                case Mods.Ctrl: return new WinKey(0x1D, false);
                case Mods.Alt: return new WinKey(0x38, false);
                case Mods.Shift: return new WinKey(0x2A, false);
                default: return new WinKey(0x5B, true);
            }
        }

        void SetMods(Mods target)
        {
            foreach (Mods m in Order)
                if ((injected & m) != 0 && (target & m) == 0) o.Key(ModKey(m), false);
            foreach (Mods m in Order)
                if ((injected & m) == 0 && (target & m) != 0) o.Key(ModKey(m), true);
            injected = target;
        }

        bool ChordActive()
        {
            foreach (Active a in active.Values) if (a.Chord) return true;
            return false;
        }

        // Modifiers that should be down when nothing special is going on.
        void Restore()
        {
            Mods h = Held();
            if (appTab) SetMods(Mods.Alt | (h & Mods.Shift));
            else if (buttons.Count > 0) SetMods(Translate(h));
            else SetMods(h & Mods.Shift);
        }

        void ReleaseKey(int mac)
        {
            Active a;
            if (!active.TryGetValue(mac, out a)) return;
            active.Remove(mac);
            o.Key(a.Key, false);
        }

        void ReleaseChords()
        {
            List<int> codes = new List<int>();
            foreach (KeyValuePair<int, Active> p in active) if (p.Value.Chord) codes.Add(p.Key);
            foreach (int c in codes) ReleaseKey(c);
        }

        void Press(int mac, WinKey key, Mods mods, bool chord)
        {
            Active a;
            if (active.TryGetValue(mac, out a) && !a.Key.Same(key)) ReleaseKey(mac);
            SetMods(mods);
            o.Key(key, true);
            a = new Active(); a.Key = key; a.Chord = chord;
            active[mac] = a;
        }

        void Tap(WinKey k) { o.Key(k, true); o.Key(k, false); }

        public void Key(int mac, bool down, bool repeat, long now)
        {
            if (mac == 57 || mac == 79) { Caps(down, repeat, now); return; }   // 79 = F18, the Mac side's stand-in
            if (Keys.ModOf(mac) != Mods.None) { Modifier(mac, down); return; }
            if (!down)
            {
                windowKeys.Remove(mac);
                ReleaseKey(mac);
                if (!ChordActive()) Restore();
                return;
            }
            if (repeat && windowKeys.Contains(mac)) return;

            Mods h = Held();
            WinKey plain;
            bool known = Keys.WinByMac.TryGetValue(mac, out plain);
            if (appTab)
            {
                if (known) Press(mac, plain, Mods.Alt | (h & Mods.Shift), false);
                return;
            }
            Rule rule = (h & (Mods.Cmd | Mods.Ctrl | Mods.Alt)) == 0
                ? Map.Find(h, mac, null) : Map.Find(h, mac, o.ForegroundExe());
            if (rule == null)
            {
                Mods t = Translate(h);
                if (known) Press(mac, plain, t, (t & ~Mods.Shift) != 0);
                return;
            }
            if (rule.Action != null) { if (!repeat) Act(rule.Action, mac, h); return; }
            if (rule.WindowAction != WindowAction.None)
            {
                if (!repeat)
                {
                    windowKeys.Add(mac);
                    o.ArrangeWindow(rule.WindowAction);
                }
                return;
            }
            Mods extra = rule.PassShift ? (h & Mods.Shift) : Mods.None;
            if (rule.Chords.Count == 1)
            {
                Press(mac, rule.Chords[0].Key, rule.Chords[0].Mods | extra, true);
                return;
            }
            foreach (Chord c in rule.Chords) { SetMods(c.Mods | extra); Tap(c.Key); }
            Restore();
        }

        void Act(string action, int mac, Mods h)
        {
            switch (action)
            {
                case "@apptab":
                    appTab = true;
                    Press(mac, Keys.WinByName["tab"], Mods.Alt | (h & Mods.Shift), false);
                    break;
                case "@minimize": o.Minimize(); break;
                case "@lock": o.Lock(); break;
                case "@hangul": o.Hangul(); break;
                case "@capslock": Tap(new WinKey(0x3A, false)); break;
            }
        }

        void Modifier(int mac, bool down)
        {
            if (down)
            {
                held.Add(mac);
                if (!ChordActive()) Restore();
                return;
            }
            held.Remove(mac);
            ReleaseChords();
            if (appTab && (Held() & Mods.Cmd) == 0) appTab = false;
            Restore();
        }

        void Caps(bool down, bool repeat, long now)
        {
            if (down)
            {
                if (repeat || capsDown) return;
                capsDown = true; capsFired = false; capsAt = now;
                return;
            }
            if (!capsDown) return;
            Tick(now);
            capsDown = false;
            if (!capsFired) o.Hangul();
        }

        public void Tick(long now)
        {
            if (capsDown && !capsFired && now - capsAt >= CapsHoldMs)
            {
                capsFired = true;
                Tap(new WinKey(0x3A, false));
            }
        }

        // Codes from MediaKey in mac/src/Media.swift; the virtual key, or 0 when unknown.
        public static ushort MediaKey(int code)
        {
            switch (code)
            {
                case 1: return 0xAF;     // volume up
                case 2: return 0xAE;     // volume down
                case 3: return 0xAD;     // mute
                case 4: return 0xB3;     // play, pause
                case 5: return 0xB0;     // next
                case 6: return 0xB1;     // previous
                default: return 0;
            }
        }

        // Pressing again while held is a repeat, which keeps changing the volume.
        public void Media(int code, bool down)
        {
            ushort vk = MediaKey(code);
            if (vk == 0 || (!down && !media.Remove(vk))) return;
            if (down) media.Add(vk);
            o.Media(vk, down);
        }

        public bool AnyButton { get { return buttons.Count > 0; } }

        public void Button(int b, bool down)
        {
            if (down)
            {
                buttons.Add(b);
                if (!ChordActive()) Restore();
                o.Button(b, true);
                return;
            }
            if (!buttons.Remove(b)) return;
            o.Button(b, false);
            if (!ChordActive()) Restore();
        }

        public void Wheel(int h, int v)
        {
            Mods t = Translate(Held());
            bool change = !ChordActive() && !appTab && t != injected;
            if (change) SetMods(t);
            o.Wheel(h, v);
            if (change) Restore();
        }

        public void ReleaseAll()
        {
            foreach (int c in new List<int>(active.Keys)) ReleaseKey(c);
            foreach (int b in new List<int>(buttons)) o.Button(b, false);
            foreach (ushort vk in new List<ushort>(media)) o.Media(vk, false);
            buttons.Clear(); held.Clear(); media.Clear(); windowKeys.Clear();
            appTab = false; capsDown = false;
            SetMods(Mods.None);
        }
    }
}
