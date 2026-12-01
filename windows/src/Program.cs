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
        public string Host = "", Code = "";          // Code: paired before 0.6.0
        public byte[] Id, Key;                        // this PC, and what the Mac gave it
        public int Port = 24900;
        public double Speed = 1.0;

        public static string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "KeyBridge");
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
                    else if (k == "code") s.Code = Encoding.UTF8.GetString(Unprotect(v));
                    else if (k == "id") s.Id = Convert.FromBase64String(v);
                    else if (k == "key") s.Key = Unprotect(v);
                }
                catch (FormatException) { }
                catch (CryptographicException) { }
            }
            if (s.Id != null && s.Id.Length != 16) s.Id = null;
            if (s.Id == null || (s.Key != null && s.Key.Length != 32)) s.Key = null;
            return s;
        }

        static byte[] Unprotect(string v) { return ProtectedData.Unprotect(Convert.FromBase64String(v), null, DataProtectionScope.CurrentUser); }
        static string Protect(byte[] b) { return Convert.ToBase64String(ProtectedData.Protect(b, null, DataProtectionScope.CurrentUser)); }

        // null: this PC was never allowed by a Mac.
        public Credentials Credentials()
        {
            if (Key != null) return KeyBridge.Credentials.FromKey(Id, Key);
            return Kdf.NormalizeCode(Code).Length == 20 ? KeyBridge.Credentials.FromCode(Code) : null;
        }

        public void Save()
        {
            lock (this)
            {
                Directory.CreateDirectory(Dir);
                if (Id == null)
                {
                    Id = new byte[16];
                    using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) rng.GetBytes(Id);
                }
                List<string> lines = new List<string> {
                    "host=" + Host, "port=" + Port, "speed=" + Speed.ToString(CultureInfo.InvariantCulture),
                    "id=" + Convert.ToBase64String(Id) };
                if (Code.Length > 0) lines.Add("code=" + Protect(Encoding.UTF8.GetBytes(Code)));
                if (Key != null) lines.Add("key=" + Protect(Key));
                File.WriteAllLines(FilePath, lines.ToArray());
            }
        }
    }

    sealed class SettingsForm : Form
    {
        readonly TextBox host = new TextBox(), port = new TextBox(), speed = new TextBox();
        readonly Settings s;

        readonly bool keep;

        // keep false: the caller passes the settings on instead.
        public SettingsForm(Settings settings, bool keep)
        {
            this.keep = keep;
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
            Row(t, "포트", port, s.Port.ToString());
            Row(t, "마우스 속도", speed, s.Speed.ToString(CultureInfo.InvariantCulture));
            Button ok = new Button();
            ok.Text = "연결"; ok.AutoSize = true; ok.Anchor = AnchorStyles.Right;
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
            else if (!int.TryParse(port.Text, out p) || p < 1 || p > 65535) error = "포트 번호를 확인하세요.";
            else if (!double.TryParse(speed.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out v) || !(v >= 0.1 && v <= 10)) error = "마우스 속도는 0.1~10 사이입니다.";
            if (error != null) { MessageBox.Show(this, error, Text); return; }
            s.Host = host.Text.Trim();
            s.Port = int.Parse(port.Text);
            s.Speed = double.Parse(speed.Text, CultureInfo.InvariantCulture);
            if (keep) s.Save();
            DialogResult = DialogResult.OK;
            Close();
        }
    }

    // The number to compare with the one on the Mac.
    sealed class NumberForm : Form
    {
        public NumberForm(string number, Action confirm, Action cancel)
        {
            Text = "KeyBridge 연결";
            Font = new Font("Malgun Gothic", 10f);
            AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            TopMost = true;
            StartPosition = FormStartPosition.CenterScreen;
            AutoSize = true; AutoSizeMode = AutoSizeMode.GrowAndShrink;
            TableLayoutPanel t = new TableLayoutPanel();
            t.ColumnCount = 1; t.AutoSize = true; t.Padding = new Padding(16);
            t.Controls.Add(Line("맥에 같은 번호가 보일 때만 맥에서 허용, 여기서 확인을 누르세요.\n맥에 요청 창이 없거나 번호가 다르면 취소하세요.", 10f));
            t.Controls.Add(Line(number, 24f));
            Button b = new Button();
            b.Text = "취소"; b.AutoSize = true; b.Anchor = AnchorStyles.Right;
            b.Click += delegate { Close(); };
            Button yes = new Button();
            yes.Text = "번호가 같음, 확인"; yes.AutoSize = true; yes.Anchor = AnchorStyles.Right;
            yes.Click += delegate { yes.Enabled = false; yes.Text = "맥에서 허용을 기다리는 중"; confirm(); };
            t.Controls.Add(yes);
            t.Controls.Add(b);
            Controls.Add(t);
            ActiveControl = b;                       // Enter must not confirm by accident; only once it is in the window
            FormClosed += delegate { if (cancel != null) cancel(); };
        }

        static Label Line(string s, float size)
        {
            Label l = new Label();
            l.Text = s; l.AutoSize = true; l.Anchor = AnchorStyles.None;
            l.Font = new Font("Malgun Gothic", size);
            l.Margin = new Padding(4, 4, 4, 8);
            return l;
        }
    }

    sealed class TrayApp : Form
    {
        [DllImport("user32.dll")] static extern bool AddClipboardFormatListener(IntPtr h);
        [DllImport("user32.dll")] static extern bool RemoveClipboardFormatListener(IntPtr h);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern uint RegisterClipboardFormat(string name);
        [DllImport("user32.dll")] static extern bool IsClipboardFormatAvailable(uint f);
        [DllImport("user32.dll")] static extern uint GetClipboardSequenceNumber();

        readonly NotifyIcon tray = new NotifyIcon();
        readonly ToolStripMenuItem status = new ToolStripMenuItem("시작하는 중");
        readonly ToolStripMenuItem fileStatus = new ToolStripMenuItem();
        readonly ToolStripMenuItem update = new ToolStripMenuItem(), service = new ToolStripMenuItem();
        readonly System.Windows.Forms.Timer updateTimer = new System.Windows.Forms.Timer();
        string newVersion;
        bool updating;
        readonly uint excludeFormat = RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing");
        Settings settings = Settings.Load();
        Client client;                           // without the service
        AgentLink agent;                         // with it
        NumberForm numberForm;
        string lastClip;
        string[] pendingFiles, lastFiles;        // copied here and not sent yet; received from the Mac
        uint pendingSeq;
        int seqAtOffer;

        static string MapPath { get { return Path.Combine(Settings.Dir, "keymap.txt"); } }

        public TrayApp()
        {
            ShowInTaskbar = false;
            ContextMenuStrip menu = new ContextMenuStrip();
            status.Enabled = false;
            menu.Items.Add(status);
            fileStatus.Visible = false;
            fileStatus.Click += delegate { FileLink l = CurrentFiles; if (l != null) l.Cancel(); };
            menu.Items.Add(fileStatus);
            update.Text = "버전 " + Updater.Installed + ", 업데이트 확인";
            update.Click += delegate { if (newVersion == null) CheckUpdate(true); else if (agent != null) { agent.Update(); Balloon("업데이트하는 중입니다. 잠시 뒤 다시 시작됩니다."); } else InstallUpdate(); };
            menu.Items.Add(update);
            updateTimer.Interval = 6 * 3600 * 1000;
            updateTimer.Tick += delegate { CheckUpdate(false); };
            updateTimer.Start();
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("설정...", null, delegate { if (Installer.Installed) Elevate("--settings"); else OpenSettings(); });
            service.Text = Installer.Installed ? "팝업과 잠금 화면 지원 제거..." : "팝업과 잠금 화면에서도 사용...";
            service.Click += delegate { ToggleService(); };
            menu.Items.Add(service);
            menu.Items.Add("키 매핑 편집", null, delegate { EditMap(); });
            menu.Items.Add("키 매핑 다시 읽기", null, delegate { if (agent != null) agent.ReloadKeys(); else if (client != null) client.SetMap(LoadMap()); else LoadMap(); });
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
                CheckUpdate(false);
                if (Installer.Installed) UseAgent();
                else if (settings.Host.Length == 0 || settings.Credentials() == null) OpenSettings();
                else Connect(false);
            });
        }

        protected override void SetVisibleCore(bool value) { base.SetVisibleCore(false); }

        KeyMap LoadMap()
        {
            Directory.CreateDirectory(Settings.Dir);
            if (!File.Exists(MapPath)) File.WriteAllText(MapPath, KeyMap.Default(), Encoding.UTF8);
            KeyMap m = KeyMap.Parse(File.ReadAllText(MapPath, Encoding.UTF8));
            if (m.Errors.Count > 0) MessageBox.Show(string.Join("\n", m.Errors.ToArray()), "키 매핑 오류 (해당 줄은 무시됨)");
            return m;
        }

        void OpenSettings()
        {
            using (SettingsForm f = new SettingsForm(settings, true))
                if (f.ShowDialog() == DialogResult.OK) Connect(true);
        }

        // number null closes it.
        void ShowNumber(Client c, string number)
        {
            NumberForm open = numberForm;
            numberForm = null;
            if (open != null) open.Close();
            if (number == null || client != c) return;
            NumberForm f = null;
            f = new NumberForm(number, c.ConfirmNumber, delegate
            {
                if (numberForm != f) return;         // closed by us
                numberForm = null;
                c.Stop();
                SetStatus("연결을 취소했습니다");
            });
            numberForm = f;
            f.Show();
            f.Activate();
        }

        // asked: the user pressed connect, so the Mac may be asked.
        void Connect(bool asked)
        {
            if (client != null) client.Stop();
            ShowNumber(null, null);
            if (settings.Id == null) settings.Save();
            Injector inj = new Injector();
            Client c = new Client(inj, inj, LoadMap());
            client = c;
            inj.Locked = delegate { c.ReturnToMac(); };
            c.MouseSpeed = settings.Speed;
            c.DeviceId = settings.Id;
            c.Paired = delegate(byte[] key) { settings.Key = key; settings.Code = ""; settings.Save(); };
            c.PairNumber = delegate(string n) { Ui(delegate { ShowNumber(c, n); }); };
            c.Touchpad = new Touchpad();
            c.Status = delegate(string s) { Ui(delegate { if (client == c) SetStatus(s); }); };
            c.ClipReceived = delegate(string s) { Ui(delegate { SetClip(s); }); };
            c.FileRoot = FileRoot;
            c.LeftWindows = delegate { Ui(delegate { if (client == c) SendFiles(); }); };
            c.FilesConnecting = delegate(FileLink l) { Wire(l, delegate { return client == c; }); };
            c.Start(settings.Host, settings.Port, settings.Credentials(), asked);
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

        void CheckUpdate(bool asked)
        {
            if (updating) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                string version = null;
                try { version = Updater.VersionFrom(Encoding.UTF8.GetString(Updater.Download(Updater.Api))); }
                catch (Exception) { }                        // offline, for example
                Ui(delegate
                {
                    if (version != null && Updater.IsNewer(version, Updater.Installed))
                    {
                        if (newVersion != version) Balloon(version + " 버전이 있습니다. 트레이 메뉴에서 업데이트할 수 있습니다.");
                        newVersion = version;
                        update.Text = version + " 버전으로 업데이트하고 다시 시작";
                    }
                    else if (asked) Balloon(version == null ? "업데이트를 확인하지 못했습니다" : "최신 버전입니다");
                });
            });
        }

        void InstallUpdate()
        {
            if (updating) return;
            updating = true;
            update.Enabled = false;
            string version = newVersion, exe = Application.ExecutablePath;
            update.Text = version + " 버전 설치 중";
            ThreadPool.QueueUserWorkItem(delegate
            {
                string problem = null;
                try { Updater.Install(version, exe, Updater.Installed, Updater.Download, Updater.FileVersion, Updater.Signed); }
                catch (Exception e) { problem = e.Message; }
                Ui(delegate
                {
                    if (problem == null)
                    {
                        Process.Start(exe, "--updated");
                        Application.Exit();
                        return;
                    }
                    updating = false;
                    update.Enabled = true;
                    update.Text = version + " 버전으로 업데이트하고 다시 시작";
                    MessageBox.Show("업데이트하지 못했습니다.\n" + problem, "KeyBridge");
                });
            });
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

        static string FileRoot
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KeyBridge", "Received"); }
        }

        FileLink CurrentFiles { get { return agent != null ? agent.Files : client == null ? null : client.Files; } }

        void Wire(FileLink l, Func<bool> mine)
        {
            l.Changed = delegate { Ui(delegate { if (mine()) ShowFiles(); }); };
            l.Started = delegate { seqAtOffer = (int)GetClipboardSequenceNumber(); };
            l.Received = delegate(string[] paths) { Ui(delegate { if (mine()) SetFiles(paths); }); };
            l.Notice = delegate(string s) { Ui(delegate { Balloon(s); }); };
        }

        // The service does the rest; this program keeps the clipboard and the files.
        void UseAgent()
        {
            AgentLink a = new AgentLink(FileRoot);
            agent = a;
            a.Status = delegate(string s) { Ui(delegate { SetStatus(s); if (s.StartsWith("업데이트")) Balloon(s); }); };
            a.ClipReceived = delegate(string s) { Ui(delegate { SetClip(s); }); };
            a.LeftWindows = delegate { Ui(SendFiles); };
            a.AgentVersion = delegate(string v) { if (v != Updater.Installed) Ui(Restart); };
            a.FilesConnecting = delegate(FileLink l) { Wire(l, delegate { return agent == a; }); };
            a.Start();
        }

        void Restart()
        {
            Process.Start(File.Exists(Installer.Exe) && Installer.Installed ? Installer.Exe : Application.ExecutablePath, "--updated");
            Application.Exit();
        }

        // Asks Windows for an administrator's consent.
        static Process Elevate(string args)
        {
            ProcessStartInfo i = new ProcessStartInfo(Installer.Installed ? Installer.Exe : Application.ExecutablePath, args);
            i.Verb = "runas";
            i.UseShellExecute = true;
            try { return Process.Start(i); }
            catch (System.ComponentModel.Win32Exception) { return null; }      // declined
        }

        void ToggleService()
        {
            bool remove = Installer.Installed;
            string question = remove ? "팝업과 잠금 화면 지원을 제거할까요? 맥과 다시 연결해야 합니다."
                : "UAC 창과 잠금 화면에서도 맥으로 조작할 수 있게 Windows 서비스를 설치합니다.\n\n연결된 맥이 이 PC의 관리자 승인과 잠금 해제를 할 수 있게 됩니다. 맥을 믿을 수 있을 때만 사용하세요.\n\n설치 뒤 맥과 다시 연결합니다. 계속할까요?";
            if (MessageBox.Show(question, "KeyBridge", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            Process p = Elevate(remove ? "--uninstall" : "--install");
            if (p == null) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                p.WaitForExit();
                if (p.ExitCode == 0) Ui(Restart);
            });
        }

        void EditMap()
        {
            if (agent == null) { Process.Start("notepad.exe", "\"" + MapPath + "\""); return; }
            Elevate("--keymap");
        }

        void ShowFiles()
        {
            FileLink l = CurrentFiles;
            string s = l == null ? null : l.Status;
            fileStatus.Visible = s != null;
            if (s != null) fileStatus.Text = s + " (누르면 취소)";
        }

        void Balloon(string s) { tray.ShowBalloonTip(4000, "KeyBridge", s, ToolTipIcon.Info); }

        void SendFiles()
        {
            string[] paths = pendingFiles;
            uint seq = pendingSeq;
            FileLink l = CurrentFiles;
            if (paths == null || l == null) return;
            bool started = l.Send(paths, delegate(bool lost)
            {
                // Try again next time, unless something else was copied since.
                if (lost) Ui(delegate { if (pendingFiles == null && GetClipboardSequenceNumber() == seq) { pendingFiles = paths; pendingSeq = seq; } });
            });
            if (started) pendingFiles = null;            // each copy is sent once
        }

        void SetFiles(string[] paths)
        {
            if (GetClipboardSequenceNumber() != (uint)seqAtOffer)
            {
                // Something newer was copied while the files were on their way: leave it alone.
                Balloon("받은 파일: " + Path.GetDirectoryName(paths[0]));
                return;
            }
            System.Collections.Specialized.StringCollection list = new System.Collections.Specialized.StringCollection();
            list.AddRange(paths);
            DataObject data = new DataObject();
            data.SetFileDropList(list);
            data.SetData("Preferred DropEffect", new MemoryStream(new byte[] { 1, 0, 0, 0 }));   // copy, not move
            lastFiles = paths;
            try { Clipboard.SetDataObject(data, true, 5, 60); }
            catch (ExternalException) { Balloon("클립보드를 쓰지 못했습니다. 받은 파일: " + Path.GetDirectoryName(paths[0])); return; }
            Balloon("파일 " + paths.Length + "개를 받았습니다. 붙여넣을 수 있습니다.");
        }

        static bool Same(string[] a, string[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }

        void ClipChanged()
        {
            pendingFiles = null;
            if ((client == null && agent == null) || IsClipboardFormatAvailable(excludeFormat)) return;   // password managers opt out
            try
            {
                if (Clipboard.ContainsFileDropList())
                {
                    System.Collections.Specialized.StringCollection list = Clipboard.GetFileDropList();
                    string[] paths = new string[list.Count];
                    list.CopyTo(paths, 0);
                    if (paths.Length > 0 && !Same(paths, lastFiles)) { pendingFiles = paths; pendingSeq = GetClipboardSequenceNumber(); }
                    return;
                }
                if (!Clipboard.ContainsText()) return;
                string t = Lf(Clipboard.GetText());
                if (t.Length == 0 || t == lastClip) return;
                lastClip = t;
                if (agent != null) agent.SendClip(t); else client.SendClip(t);
            }
            catch (ExternalException) { }
        }

        void Shutdown()
        {
            RemoveClipboardFormatListener(Handle);
            tray.Visible = false;
            if (client != null) client.Stop();
            if (agent != null) agent.Stop();
        }
    }

    static class Program
    {
        [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);

        [STAThread]
        static int Main(string[] args)
        {
            string mode = args.Length > 0 ? args[0] : "";
            if (mode == "--service") { System.ServiceProcess.ServiceBase.Run(new Service()); return 0; }
            if (mode == "--agent") return Agent.Go();
            if (mode == "--install" || mode == "--uninstall" || mode == "--settings" || mode == "--keymap") return AdminUi.Run(args);
            Tray(args);
            return 0;
        }

        static void Tray(string[] args)
        {
            bool first;
            using (Mutex mutex = new Mutex(true, "KeyBridge.Client", out first))
            {
                if (!first && args.Length > 0 && args[0] == "--updated")
                {
                    // The old version is still on its way out.
                    try { first = mutex.WaitOne(15000); } catch (AbandonedMutexException) { first = true; }
                }
                if (!first) { MessageBox.Show("KeyBridge가 이미 실행 중입니다. 작업 표시줄의 알림 영역을 확인하세요."); return; }
                try { SetProcessDpiAwarenessContext((IntPtr)(-4)); } catch (EntryPointNotFoundException) { }
                Application.EnableVisualStyles();
                string exe = Application.ExecutablePath;
                ThreadPool.QueueUserWorkItem(delegate { Updater.CleanUp(exe); });
                TrayApp app = new TrayApp();
                Application.Run();
                GC.KeepAlive(app);
            }
        }
    }
}
