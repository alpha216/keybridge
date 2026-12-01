using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace KeyBridge
{
    public struct TouchContact
    {
        public uint Slot;
        public int X, Y;             // 1/100 mm
        public bool Down;
    }

    public interface ITouchpad
    {
        bool Open();                 // false when this Windows cannot do it
        bool Inject(TouchContact[] frame, uint time);
        void Close();
    }

    // Turns what the Mac sends into complete frames: every finger that is down, plus those just lifted.
    public sealed class TouchState
    {
        public const int Max = 5;
        readonly Dictionary<int, TouchContact> down = new Dictionary<int, TouchContact>();
        uint time;

        // Same layout as TouchMessage in mac/src/Touch.swift. null when it is malformed.
        public static List<int[]> Parse(byte[] m, out uint time)
        {
            time = 0;
            if (m.Length < 6 || m[5] > Max || m.Length != 6 + 5 * m[5]) return null;
            time = Msg.GetU32(m, 1);
            List<int[]> list = new List<int[]>();
            for (int o = 6; o < m.Length; o += 5)
            {
                foreach (int[] c in list) if (c[0] == m[o]) return null;
                list.Add(new int[] { m[o], Msg.GetU16(m, o + 1), Msg.GetU16(m, o + 3) });
            }
            return list;
        }

        // Windows wants time to move forward.
        public uint Time(uint sent)
        {
            time = sent > time ? sent : time + 1;
            return time;
        }

        public TouchContact[] Update(List<int[]> contacts)
        {
            List<TouchContact> frame = new List<TouchContact>();
            bool[] busy = new bool[Max];             // a slot is free again only in the next frame
            foreach (TouchContact c in down.Values) busy[c.Slot] = true;
            Dictionary<int, TouchContact> next = new Dictionary<int, TouchContact>();
            foreach (int[] c in contacts)
            {
                TouchContact t;
                if (!down.TryGetValue(c[0], out t))
                {
                    int free = Array.IndexOf(busy, false);
                    if (free < 0) continue;
                    busy[free] = true;
                    t.Slot = (uint)free;
                }
                t.X = Math.Min(c[1], Touchpad.Width - 1); t.Y = Math.Min(c[2], Touchpad.Height - 1); t.Down = true;
                next[c[0]] = t;
                frame.Add(t);
            }
            foreach (KeyValuePair<int, TouchContact> p in down)
            {
                if (next.ContainsKey(p.Key)) continue;
                TouchContact t = p.Value;
                t.Down = false;
                frame.Add(t);
            }
            down.Clear();
            foreach (KeyValuePair<int, TouchContact> p in next) down[p.Key] = p.Value;
            return frame.ToArray();
        }

        public void Clear() { down.Clear(); }
    }

    // A virtual precision touchpad (Windows 11). Gesture only: it never moves the pointer or clicks.
    public sealed class Touchpad : ITouchpad
    {
        public const int Width = 16000, Height = 11500;
        const uint PT_TOUCHPAD = 5, FEEDBACK_NONE = 3, PHYSICAL_SIZE = 1, GESTURE_ONLY = 2;
        const uint IN_RANGE = 2, IN_CONTACT = 4, CONFIDENCE = 0x4000;

        [StructLayout(LayoutKind.Sequential)] struct POINT { public int x, y; }
        [StructLayout(LayoutKind.Sequential)] struct RECT { public int l, t, r, b; }
        [StructLayout(LayoutKind.Sequential)]
        struct PARAMS { public uint type, maxCount, feedback; public IntPtr monitor; public uint width, height, options; }
        [StructLayout(LayoutKind.Sequential)]
        struct POINTER_INFO
        {
            public uint pointerType, pointerId, frameId, flags;
            public IntPtr source, hwnd;
            public POINT pixel, himetric, pixelRaw, himetricRaw;
            public uint time, history;
            public int inputData;
            public uint keys;
            public ulong perf;
            public int change;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct TOUCH_INFO
        {
            public POINTER_INFO p;
            public uint touchFlags, touchMask;
            public RECT rc, rcRaw;
            public uint orientation, pressure;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct TYPE_INFO { public uint type; public TOUCH_INFO touch; }      // the union's largest member

        [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
        delegate IntPtr CreateDevice(ref PARAMS p);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandle(string n);
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)] static extern IntPtr GetProcAddress(IntPtr m, string n);
        [DllImport("user32.dll", SetLastError = true)]
        static extern bool InjectSyntheticPointerInput(IntPtr device, [In] TYPE_INFO[] p, uint n);
        [DllImport("user32.dll")] static extern void DestroySyntheticPointerDevice(IntPtr device);

        IntPtr device;

        public static bool LayoutOk
        {
            get
            {
                return IntPtr.Size == 8 && Marshal.SizeOf(typeof(POINTER_INFO)) == 96 &&
                    Marshal.SizeOf(typeof(TYPE_INFO)) == 152 && Marshal.SizeOf(typeof(PARAMS)) == 40;
            }
        }

        public bool Open()
        {
            Close();
            InputDesktop.Attach();
            if (!LayoutOk) return false;
            // Missing before Windows 11 24H2, so it cannot be imported directly.
            IntPtr f = GetProcAddress(GetModuleHandle("user32.dll"), "CreateSyntheticPointerDevice2");
            if (f == IntPtr.Zero) return false;
            PARAMS p = new PARAMS();
            p.type = PT_TOUCHPAD; p.maxCount = TouchState.Max; p.feedback = FEEDBACK_NONE;
            p.width = Width; p.height = Height; p.options = PHYSICAL_SIZE | GESTURE_ONLY;
            device = ((CreateDevice)Marshal.GetDelegateForFunctionPointer(f, typeof(CreateDevice)))(ref p);
            return device != IntPtr.Zero;
        }

        public bool Inject(TouchContact[] frame, uint time)
        {
            if (device == IntPtr.Zero) return false;
            InputDesktop.Attach();
            TYPE_INFO[] t = new TYPE_INFO[frame.Length];
            for (int i = 0; i < t.Length; i++)
            {
                t[i].type = PT_TOUCHPAD;
                t[i].touch.p.pointerType = PT_TOUCHPAD;
                t[i].touch.p.pointerId = frame[i].Slot;
                t[i].touch.p.flags = CONFIDENCE | (frame[i].Down ? IN_RANGE | IN_CONTACT : 0);
                t[i].touch.p.himetric.x = frame[i].X;
                t[i].touch.p.himetric.y = frame[i].Y;
                t[i].touch.p.time = time;
            }
            return InjectSyntheticPointerInput(device, t, (uint)t.Length);
        }

        // Windows lifts whatever is still down.
        public void Close()
        {
            if (device != IntPtr.Zero) DestroySyntheticPointerDevice(device);
            device = IntPtr.Zero;
        }
    }
}
