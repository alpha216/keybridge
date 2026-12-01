using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace KeyBridge
{
    public sealed class Settings
    {
        public string Host = "", Code = "";
        public int Port = 24900;
        public double Speed = 1.0;

        public static string Dir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "KeyBridge"); }
        }
        static string FilePath { get { return Path.Combine(Dir, "settings.txt"); } }

        public static Settings Load()
        {
            Settings s = new Settings();
            if (!File.Exists(FilePath)) return s;
            foreach (string line in File.ReadAllLines(FilePath))
            {
                int eq = line.IndexOf('=');
                if (eq < 0) continue;
                string k = line.Substring(0, eq), v = line.Substring(eq + 1);
                try
                {
                    if (k == "host") s.Host = v;
                    else if (k == "port") s.Port = int.Parse(v);
                    else if (k == "speed") s.Speed = double.Parse(v, CultureInfo.InvariantCulture);
                    else if (k == "code") s.Code = Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(v), null, DataProtectionScope.CurrentUser));
                }
                catch (FormatException) { }
                catch (CryptographicException) { }
            }
            return s;
        }

        public void Save()
        {
            Directory.CreateDirectory(Dir);
            byte[] c = ProtectedData.Protect(Encoding.UTF8.GetBytes(Code), null, DataProtectionScope.CurrentUser);
            File.WriteAllLines(FilePath, new string[] {
                "host=" + Host, "port=" + Port, "speed=" + Speed.ToString(CultureInfo.InvariantCulture),
                "code=" + Convert.ToBase64String(c) });
        }
    }

    sealed class SettingsForm : Form
    {
        readonly TextBox host = new TextBox(), port = new TextBox(), code = new TextBox(), speed = new TextBox();
        readonly Settings s;

        public SettingsForm(Settings settings)
        {
            s = settings;
            Text = "KeyBridge 설정";
            Font = new Font("Malgun Gothic", 10f);
            AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            AutoSize = true; AutoSizeMode = AutoSizeMode.GrowAndShrink;
            TableLayoutPanel t = new TableLayoutPanel();
            t.ColumnCount = 2; t.AutoSize = true; t.Padding = new Padding(12);
            Row(t, "맥 주소", host, s.Host);
            Row(t, "페어링 코드", code, s.Code);
            Row(t, "포트", port, s.Port.ToString());
            Row(t, "마우스 속도", speed, s.Speed.ToString(CultureInfo.InvariantCulture));
            Button ok = new Button();
            ok.Text = "저장하고 연결"; ok.AutoSize = true; ok.Anchor = AnchorStyles.Right;
            ok.Click += delegate { SaveAndClose(); };
            t.Controls.Add(ok); t.SetColumnSpan(ok, 2);
            AcceptButton = ok;
            Controls.Add(t);
        }

        static void Row(TableLayoutPanel t, string label, TextBox box, string value)
        {
            Label l = new Label();
            l.Text = label; l.AutoSize = true; l.Anchor = AnchorStyles.Left;
            box.Text = value; box.Width = 320;
            t.Controls.Add(l); t.Controls.Add(box);
        }

        void SaveAndClose()
        {
            int p; double v;
            string error = null;
            if (host.Text.Trim().Length == 0) error = "맥 주소를 입력하세요.";
            else if (Kdf.NormalizeCode(code.Text).Length != 20) error = "페어링 코드는 20자리입니다. 맥 메뉴 막대에서 확인하세요.";
            else if (!int.TryParse(port.Text, out p) || p < 1 || p > 65535) error = "포트 번호를 확인하세요.";
            else if (!double.TryParse(speed.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out v) || !(v >= 0.1 && v <= 10)) error = "마우스 속도는 0.1~10 사이입니다.";
            if (error != null) { MessageBox.Show(this, error, Text); return; }
            s.Host = host.Text.Trim();
            s.Code = Kdf.NormalizeCode(code.Text);
            s.Port = int.Parse(port.Text);
            s.Speed = double.Parse(speed.Text, CultureInfo.InvariantCulture);
            s.Save();
            DialogResult = DialogResult.OK;
            Close();
        }
    }

    sealed class TrayApp : Form
    {
        [DllImport("user32.dll")] static extern bool AddClipboardFormatListener(IntPtr h);
        [DllImport("user32.dll")] static extern bool RemoveClipboardFormatListener(IntPtr h);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern uint RegisterClipboardFormat(string name);
        [DllImport("user32.dll")] static extern bool IsClipboardFormatAvailable(uint f);

        readonly NotifyIcon tray = new NotifyIcon();
        readonly ToolStripMenuItem status = new ToolStripMenuItem("시작하는 중");
        readonly uint excludeFormat = RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing");
        Settings settings = Settings.Load();
        Client client;
        string lastClip;

        static string MapPath { get { return Path.Combine(Settings.Dir, "keymap.txt"); } }

        public TrayApp()
        {
            ShowInTaskbar = false;
            ContextMenuStrip menu = new ContextMenuStrip();
            status.Enabled = false;
            menu.Items.Add(status);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("설정...", null, delegate { OpenSettings(); });
            menu.Items.Add("키 매핑 편집", null, delegate { Process.Start("notepad.exe", "\"" + MapPath + "\""); });
            menu.Items.Add("키 매핑 다시 읽기", null, delegate { if (client != null) client.SetMap(LoadMap()); else LoadMap(); });
            menu.Items.Add("종료", null, delegate { Application.Exit(); });
            tray.Icon = SystemIcons.Application;
            tray.Text = "KeyBridge";
            tray.ContextMenuStrip = menu;
            tray.Visible = true;
            IntPtr h = Handle;                       // creates the hidden window
            AddClipboardFormatListener(h);
            Application.ApplicationExit += delegate { Shutdown(); };
            BeginInvoke((Action)delegate
            {
                if (settings.Host.Length == 0 || settings.Code.Length == 0) OpenSettings();
                else Connect();
            });
        }

        protected override void SetVisibleCore(bool value) { base.SetVisibleCore(false); }

        static string DefaultMap()
        {
            using (Stream s = typeof(TrayApp).Assembly.GetManifestResourceStream("keymap.txt"))
            using (StreamReader r = new StreamReader(s, Encoding.UTF8)) return r.ReadToEnd();
        }

        KeyMap LoadMap()
        {
            Directory.CreateDirectory(Settings.Dir);
            if (!File.Exists(MapPath)) File.WriteAllText(MapPath, DefaultMap(), Encoding.UTF8);
            KeyMap m = KeyMap.Parse(File.ReadAllText(MapPath, Encoding.UTF8));
            if (m.Errors.Count > 0) MessageBox.Show(string.Join("\n", m.Errors.ToArray()), "키 매핑 오류 (해당 줄은 무시됨)");
            return m;
        }

        void OpenSettings()
        {
            using (SettingsForm f = new SettingsForm(settings))
                if (f.ShowDialog() == DialogResult.OK) Connect();
        }

        void Connect()
        {
            if (client != null) client.Stop();
            Injector inj = new Injector();
            Client c = new Client(inj, inj, LoadMap());
            client = c;
            inj.Locked = delegate { c.ReturnToMac(); };
            c.MouseSpeed = settings.Speed;
            c.Status = delegate(string s) { Ui(delegate { if (client == c) SetStatus(s); }); };
            c.ClipReceived = delegate(string s) { Ui(delegate { SetClip(s); }); };
            c.Start(settings.Host, settings.Port, settings.Code);
        }

        void Ui(Action a)
        {
            try { if (IsHandleCreated) BeginInvoke(a); } catch (InvalidOperationException) { }
        }

        void SetStatus(string s)
        {
            status.Text = s;
            string t = "KeyBridge: " + s;
            tray.Text = t.Length > 63 ? t.Substring(0, 63) : t;
        }

        static string Lf(string s) { return s.Replace("\r\n", "\n"); }

        void SetClip(string text)
        {
            lastClip = Lf(text);
            try { Clipboard.SetDataObject(lastClip.Replace("\n", "\r\n"), true, 5, 60); }
            catch (ExternalException) { }
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x031D) ClipChanged();
            base.WndProc(ref m);
        }

        void ClipChanged()
        {
            if (client == null || IsClipboardFormatAvailable(excludeFormat)) return;   // password managers opt out
            try
            {
                if (!Clipboard.ContainsText()) return;
                string t = Lf(Clipboard.GetText());
                if (t.Length == 0 || t == lastClip) return;
                lastClip = t;
                client.SendClip(t);
            }
            catch (ExternalException) { }
        }

        void Shutdown()
        {
            RemoveClipboardFormatListener(Handle);
            tray.Visible = false;
            if (client != null) client.Stop();
        }
    }

    static class Program
    {
        [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);

        [STAThread]
        static void Main()
        {
            bool first;
            using (Mutex mutex = new Mutex(true, "KeyBridge.Client", out first))
            {
                if (!first) { MessageBox.Show("KeyBridge가 이미 실행 중입니다. 작업 표시줄의 알림 영역을 확인하세요."); return; }
                try { SetProcessDpiAwarenessContext((IntPtr)(-4)); } catch (EntryPointNotFoundException) { }
                Application.EnableVisualStyles();
                TrayApp app = new TrayApp();
                Application.Run();
                GC.KeepAlive(app);
            }
        }
    }
}
