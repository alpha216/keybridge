using System;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace KeyBridge
{
    // What needs an administrator: installing, and choosing which Mac may control this PC.
    static class AdminUi
    {
        public static int Run(string[] args)
        {
            bool quiet = Array.IndexOf(args, "--quiet") >= 0;
            try
            {
                if (!Installer.Elevated) throw new InvalidOperationException("관리자 권한이 필요합니다");
                Application.EnableVisualStyles();
                switch (args[0])
                {
                    case "--install":
                        Installer.Install(Application.ExecutablePath, Array.IndexOf(args, "--local") >= 0);
                        if (!quiet) Application.Run(new AdminForm());
                        return 0;
                    case "--uninstall": Installer.Uninstall(); return 0;
                    case "--settings": Application.Run(new AdminForm()); return 0;
                    default: EditMap(); return 0;
                }
            }
            catch (Exception e)
            {
                if (quiet) Console.Error.WriteLine(e.Message);
                else MessageBox.Show(e.Message, "KeyBridge", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }

        static void EditMap()
        {
            string path = Path.Combine(Installer.DataDir, "keymap.txt");
            if (!File.Exists(path)) File.WriteAllText(path, KeyMap.Default(), Encoding.UTF8);
            using (Process p = Process.Start(Path.Combine(Environment.SystemDirectory, "notepad.exe"), "\"" + path + "\"")) p.WaitForExit();
            KeyMap m = KeyMap.Parse(File.ReadAllText(path, Encoding.UTF8));
            if (m.Errors.Count > 0) MessageBox.Show(string.Join("\n", m.Errors.ToArray()), "키 매핑 오류 (해당 줄은 무시됨)");
        }
    }

    // Talks to the agent over the pipe that only administrators can open.
    sealed class AdminForm : Form
    {
        readonly Label label = new Label();
        FramedPipe pipe;
        NumberForm number;
        bool asked;

        public AdminForm()
        {
            Text = "KeyBridge 설정";
            Font = new Font("Malgun Gothic", 10f);
            AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(420, 110);
            label.Dock = DockStyle.Fill;
            label.TextAlign = ContentAlignment.MiddleCenter;
            label.Text = "서비스에 연결하는 중";
            Controls.Add(label);
            FormClosed += delegate { if (pipe != null) pipe.Close(); };
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            Thread t = new Thread(Talk);
            t.IsBackground = true;
            t.Start();
        }

        void Ui(Action a)
        {
            try { if (IsHandleCreated) BeginInvoke(a); } catch (InvalidOperationException) { }
        }

        void Talk()
        {
            for (int i = 0; i < 30 && pipe == null; i++)
            {
                try { pipe = FramedPipe.Dial(PipeNames.Admin, 1000); }
                catch (Exception) { Thread.Sleep(500); }
            }
            if (pipe == null) { Ui(delegate { label.Text = "서비스에 연결하지 못했습니다"; }); return; }
            byte[] m;
            while ((m = pipe.Receive()) != null)
            {
                byte type = m[0];
                string s = FramedPipe.Text(m);
                Ui(delegate { Handle(type, s); });
            }
            Ui(delegate { if (number != null) number.Close(); Close(); });
        }

        void Handle(byte type, string s)
        {
            if (type == PipeMsg.Status)
            {
                label.Text = s;
                if (asked && s.StartsWith("연결됨")) { MessageBox.Show(this, s, "KeyBridge"); Close(); }
            }
            else if (type == PipeMsg.Number) ShowNumber(s);
            else if (type == PipeMsg.Current)
            {
                string[] v = s.Split('\n');
                Settings now = new Settings();
                if (v.Length == 3)
                {
                    now.Host = v[0];
                    int.TryParse(v[1], out now.Port);
                    double.TryParse(v[2], NumberStyles.Float, CultureInfo.InvariantCulture, out now.Speed);
                }
                using (SettingsForm f = new SettingsForm(now, false))
                    if (f.ShowDialog(this) != DialogResult.OK) { Close(); return; }
                asked = true;
                pipe.Send(PipeMsg.Connect, now.Host + "\n" + now.Port + "\n" + now.Speed.ToString(CultureInfo.InvariantCulture));
            }
        }

        void ShowNumber(string s)
        {
            NumberForm open = number;
            number = null;
            if (open != null) open.Close();
            if (s.Length == 0) return;
            NumberForm f = null;
            f = new NumberForm(s, delegate { pipe.Send(PipeMsg.Confirm, ""); }, delegate
            {
                if (number != f) return;
                number = null;
                pipe.Send(PipeMsg.Cancel, "");
            });
            number = f;
            f.Show(this);
        }
    }
}
