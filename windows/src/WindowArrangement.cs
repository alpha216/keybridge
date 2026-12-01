using System;
using System.Collections.Generic;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace KeyBridge
{
    public enum WindowAction
    {
        None, Left, Right, Top, Bottom, TopLeft, TopRight, BottomLeft, BottomRight,
        Maximize, MaximizeHeight, Restore, Center, Larger, Smaller,
        FirstThird, CenterThird, LastThird, FirstTwoThirds, CenterTwoThirds, LastTwoThirds,
        PreviousDisplay, NextDisplay
    }

    sealed class WindowArrangement
    {
        const int Caption = 0x00C00000, ThickFrame = 0x00040000, ToolWindow = 0x80;
        const uint KeepZOrder = 0x0004, NoActivate = 0x0010;
        const int ShowMaximized = 3, ShowRestore = 9;

        [StructLayout(LayoutKind.Sequential)]
        struct Rect
        {
            public int Left, Top, Right, Bottom;
            public Rectangle Bounds { get { return Rectangle.FromLTRB(Left, Top, Right, Bottom); } }
            public Rect(Rectangle r) { Left = r.Left; Top = r.Top; Right = r.Right; Bottom = r.Bottom; }
        }

        [StructLayout(LayoutKind.Sequential)]
        struct Placement
        {
            public int Length, Flags, Show;
            public int MinX, MinY, MaxX, MaxY;
            public Rect Normal;
        }

        sealed class History
        {
            public uint Thread, Process;
            public Placement Original;
            public Rectangle OriginalBounds;
            public bool OriginallyMaximized;
            public Rectangle Arranged;
            public bool Maximized;
        }

        readonly Dictionary<IntPtr, History> history = new Dictionary<IntPtr, History>();

        [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr window, int index);
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] static extern bool IsIconic(IntPtr window);
        [DllImport("user32.dll")] static extern bool IsZoomed(IntPtr window);
        [DllImport("user32.dll")] static extern bool IsHungAppWindow(IntPtr window);
        [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window, out Rect rect);
        [DllImport("user32.dll")] static extern bool GetWindowPlacement(IntPtr window, ref Placement placement);
        [DllImport("user32.dll")] static extern bool SetWindowPlacement(IntPtr window, ref Placement placement);
        [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr window, int command);
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int width, int height, uint flags);
        [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out Rect rect, int size);

        static readonly Dictionary<string, WindowAction> Actions = new Dictionary<string, WindowAction>();

        static WindowArrangement()
        {
            foreach (WindowAction action in Enum.GetValues(typeof(WindowAction)))
            {
                if (action == WindowAction.None) continue;
                string name = System.Text.RegularExpressions.Regex.Replace(action.ToString(), "(?<!^)[A-Z]", "-$0");
                Actions.Add("@window-" + name.ToLowerInvariant(), action);
            }
        }

        public static bool TryParseAction(string name, out WindowAction action) { return Actions.TryGetValue(name, out action); }

        public void Apply(IntPtr window, WindowAction action)
        {
            if (window == IntPtr.Zero || !IsWindowVisible(window) || IsIconic(window) || IsHungAppWindow(window)) return;
            int style = GetWindowLong(window, -16);
            bool resizable = (style & ThickFrame) != 0;
            // An app can draw its own title bar and retain the native sizing border.
            if ((!resizable && (style & Caption) != Caption) || (GetWindowLong(window, -20) & ToolWindow) != 0) return;
            bool moveDisplay = action == WindowAction.NextDisplay || action == WindowAction.PreviousDisplay;
            if (!resizable && action != WindowAction.Center && action != WindowAction.Restore && !moveDisplay) return;

            uint process;
            uint thread = GetWindowThreadProcessId(window, out process);
            Placement original = new Placement { Length = Marshal.SizeOf(typeof(Placement)) };
            Rect bounds;
            if (thread == 0 || !GetWindowPlacement(window, ref original) || !GetWindowRect(window, out bounds)) return;
            Rectangle originalBounds = bounds.Bounds;
            bool maximized = IsZoomed(window);
            History saved;
            if (history.TryGetValue(window, out saved) &&
                (saved.Thread != thread || saved.Process != process || saved.Maximized != maximized || saved.Arranged != bounds.Bounds))
            {
                history.Remove(window);
                saved = null;
            }
            if (action == WindowAction.Restore)
            {
                if (saved == null) return;
                bool restored;
                if (saved.OriginallyMaximized) restored = SetWindowPlacement(window, ref saved.Original);
                else
                {
                    // Windows snap can leave the placement pointing at the unsnapped bounds.
                    if (maximized) ShowWindow(window, ShowRestore);
                    restored = PositionWindow(window, saved.OriginalBounds);
                }
                if (restored) history.Remove(window);
                return;
            }

            Screen source = Screen.FromHandle(window);
            Screen destination = moveDisplay ? AdjacentScreen(source, action == WindowAction.NextDisplay ? 1 : -1) : source;
            if (moveDisplay && source.DeviceName == destination.DeviceName) return;
            if (action == WindowAction.Maximize)
            {
                if (maximized) return;
                Placement placement = original;
                placement.Show = ShowMaximized;
                if (!SetWindowPlacement(window, ref placement)) return;
            }
            else if (moveDisplay && maximized)
            {
                Placement placement = original;
                Rectangle normal = placement.Normal.Bounds;
                normal.Offset(source.WorkingArea.Left - source.Bounds.Left, source.WorkingArea.Top - source.Bounds.Top);
                normal = MoveBetween(normal, source.WorkingArea, destination.WorkingArea);
                normal.Offset(destination.Bounds.Left - destination.WorkingArea.Left, destination.Bounds.Top - destination.WorkingArea.Top);
                placement.Normal = new Rect(normal);
                placement.MaxX = placement.MaxY = -1;
                placement.Show = ShowMaximized;
                if (!SetWindowPlacement(window, ref placement)) return;
            }
            else
            {
                if (maximized) ShowWindow(window, ShowRestore);
                if (!GetWindowRect(window, out bounds)) return;
                Rect frame;
                if (DwmGetWindowAttribute(window, 9, out frame, Marshal.SizeOf(typeof(Rect))) != 0 ||
                    !bounds.Bounds.Contains(frame.Bounds) || frame.Bounds.IsEmpty) frame = bounds;
                Rectangle target = moveDisplay
                    ? MoveBetween(frame.Bounds, source.WorkingArea, destination.WorkingArea, resizable)
                    : Target(action, frame.Bounds, source.WorkingArea);
                Rectangle outer = Rectangle.FromLTRB(target.Left + bounds.Left - frame.Left, target.Top + bounds.Top - frame.Top,
                    target.Right + bounds.Right - frame.Right, target.Bottom + bounds.Bottom - frame.Bottom);
                if (!PositionWindow(window, outer))
                {
                    if (maximized) SetWindowPlacement(window, ref original);
                    return;
                }
            }

            if (!GetWindowRect(window, out bounds)) return;
            if (saved == null)
            {
                if (history.Count >= 256)
                {
                    IntPtr entry;
                    using (var entries = history.Keys.GetEnumerator()) { entries.MoveNext(); entry = entries.Current; }
                    history.Remove(entry);
                }
                saved = new History
                {
                    Thread = thread, Process = process, Original = original,
                    OriginalBounds = originalBounds, OriginallyMaximized = maximized
                };
                history[window] = saved;
            }
            saved.Arranged = bounds.Bounds;
            saved.Maximized = IsZoomed(window);
        }

        static bool PositionWindow(IntPtr window, Rectangle bounds)
        {
            return SetWindowPos(window, IntPtr.Zero, bounds.X, bounds.Y, bounds.Width, bounds.Height, KeepZOrder | NoActivate);
        }

        static Screen AdjacentScreen(Screen source, int step)
        {
            Screen[] screens = Screen.AllScreens;
            Array.Sort(screens, delegate(Screen a, Screen b)
            {
                int row = a.Bounds.Top.CompareTo(b.Bounds.Top);
                return row != 0 ? row : a.Bounds.Left.CompareTo(b.Bounds.Left);
            });
            int index = Array.FindIndex(screens, delegate(Screen s) { return s.DeviceName == source.DeviceName; });
            return index < 0 ? source : screens[(index + step + screens.Length) % screens.Length];
        }

        static Rectangle MoveBetween(Rectangle window, Rectangle source, Rectangle destination, bool resize = true)
        {
            int width = resize ? Math.Min(window.Width, destination.Width) : window.Width;
            int height = resize ? Math.Min(window.Height, destination.Height) : window.Height;
            return new Rectangle(
                destination.Left + ScaleOffset(window.Left - source.Left, source.Width - window.Width, destination.Width - width),
                destination.Top + ScaleOffset(window.Top - source.Top, source.Height - window.Height, destination.Height - height),
                width, height);
        }

        static int ScaleOffset(int offset, int sourceSpace, int destinationSpace)
        {
            if (sourceSpace <= 0 || destinationSpace <= 0) return 0;
            return (int)((long)Math.Max(0, Math.Min(sourceSpace, offset)) * destinationSpace / sourceSpace);
        }

        internal static Rectangle Target(WindowAction action, Rectangle window, Rectangle work)
        {
            switch (action)
            {
                case WindowAction.Left: return Grid(work, 0, 0, 1, 2, 2);
                case WindowAction.Right: return Grid(work, 1, 0, 2, 2, 2);
                case WindowAction.Top: return Grid(work, 0, 0, 2, 1, 2);
                case WindowAction.Bottom: return Grid(work, 0, 1, 2, 2, 2);
                case WindowAction.TopLeft: return Grid(work, 0, 0, 1, 1, 2);
                case WindowAction.TopRight: return Grid(work, 1, 0, 2, 1, 2);
                case WindowAction.BottomLeft: return Grid(work, 0, 1, 1, 2, 2);
                case WindowAction.BottomRight: return Grid(work, 1, 1, 2, 2, 2);
                case WindowAction.FirstThird: return Thirds(work, 0, 2);
                case WindowAction.CenterThird: return Thirds(work, 2, 4);
                case WindowAction.LastThird: return Thirds(work, 4, 6);
                case WindowAction.FirstTwoThirds: return Thirds(work, 0, 4);
                case WindowAction.CenterTwoThirds: return Thirds(work, 1, 5);
                case WindowAction.LastTwoThirds: return Thirds(work, 2, 6);
                case WindowAction.Center: return new Rectangle(work.X + (work.Width - window.Width) / 2, work.Y + (work.Height - window.Height) / 2, window.Width, window.Height);
                case WindowAction.MaximizeHeight: return new Rectangle(window.X, work.Y, window.Width, work.Height);
                case WindowAction.Larger: return Resize(window, work, 1);
                case WindowAction.Smaller: return Resize(window, work, -1);
                default: return window;
            }
        }

        static Rectangle Thirds(Rectangle work, int start, int end)
        {
            return work.Width >= work.Height ? Grid(work, start, 0, end, 6, 6) : Grid(work, 0, start, 6, end, 6);
        }

        static Rectangle Grid(Rectangle area, int left, int top, int right, int bottom, int parts)
        {
            return Rectangle.FromLTRB(area.Left + area.Width * left / parts, area.Top + area.Height * top / parts,
                area.Left + area.Width * right / parts, area.Top + area.Height * bottom / parts);
        }

        static Rectangle Resize(Rectangle window, Rectangle work, int direction)
        {
            int width = Math.Max(1, Math.Min(work.Width, window.Width + Math.Max(1, work.Width / 10) * direction));
            int height = Math.Max(1, Math.Min(work.Height, window.Height + Math.Max(1, work.Height / 10) * direction));
            int x = window.Left <= work.Left ? work.Left : window.Right >= work.Right ? work.Right - width : window.X + (window.Width - width) / 2;
            int y = window.Top <= work.Top ? work.Top : window.Bottom >= work.Bottom ? work.Bottom - height : window.Y + (window.Height - height) / 2;
            return new Rectangle(Math.Max(work.Left, Math.Min(work.Right - width, x)),
                Math.Max(work.Top, Math.Min(work.Bottom - height, y)), width, height);
        }
    }
}
