using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using Microsoft.Win32;

namespace KeyBridge
{
    // Keeps one agent running, as SYSTEM, in the session that has the screen.
    public sealed class Service : ServiceBase
    {
        public const string Name = "KeyBridge";
        readonly ManualResetEvent stopping = new ManualResetEvent(false);
        Thread thread;

        public Service() { ServiceName = Name; CanStop = true; CanShutdown = true; }

        protected override void OnStart(string[] args)
        {
            thread = new Thread(Watch);
            thread.Start();
        }

        protected override void OnStop() { stopping.Set(); thread.Join(10000); }
        protected override void OnShutdown() { OnStop(); }

        void Watch()
        {
            Updater.CleanUp(Installer.Exe);
            using (AgentProcess agent = new AgentProcess())
            {
                int session = -1;
                while (!stopping.WaitOne(1000))
                {
                    try
                    {
                        int now = AgentProcess.ActiveSession();
                        if (agent.Running && now == session) continue;
                        // A new version is in place. Failing lets Windows start it.
                        if (session != -1 && !agent.Running && agent.ExitCode == Agent.RestartCode) Environment.Exit(1);
                        agent.Stop();
                        session = now;
                        if (now >= 0) agent.Start(Installer.Exe, now);
                    }
                    catch (Exception) { }
                    if (stopping.WaitOne(2000)) break;       // not in a tight loop when it keeps failing
                }
            }
        }
    }

    public sealed class AgentProcess : IDisposable
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct STARTUPINFO
        {
            public int cb;
            public string reserved, desktop, title;
            public int x, y, xSize, ySize, xChars, yChars, fill, flags;
            public short show, reserved2;
            public IntPtr reserved3, stdIn, stdOut, stdErr;
        }
        [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr process, thread; public int pid, tid; }
        [StructLayout(LayoutKind.Sequential)]
        struct JOB_BASIC { public long perProcess, perJob; public uint flags; public UIntPtr min, max; public uint active; public UIntPtr affinity; public uint priority, scheduling; }
        [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong a, b, c, d, e, f; }
        [StructLayout(LayoutKind.Sequential)]
        struct JOB_EXTENDED { public JOB_BASIC basic; public IO_COUNTERS io; public UIntPtr processMemory, jobMemory, peakProcess, peakJob; }

        [DllImport("kernel32.dll")] static extern int WTSGetActiveConsoleSessionId();
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);
        [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
        [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out int code);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr a, string name);
        [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job, int kind, ref JOB_EXTENDED info, int size);
        [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr thread);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool DuplicateTokenEx(IntPtr t, uint access, IntPtr attr, int level, int type, out IntPtr copy);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr t, int kind, ref int value, int size);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CreateProcessAsUser(IntPtr token, string app, System.Text.StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit,
            uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

        IntPtr process, job;

        // -1 while there is none.
        public static int ActiveSession() { return WTSGetActiveConsoleSessionId(); }

        public bool Running { get { return process != IntPtr.Zero && WaitForSingleObject(process, 0) == 258; } }

        public int ExitCode
        {
            get { int c; return process != IntPtr.Zero && GetExitCodeProcess(process, out c) ? c : 0; }
        }

        static void Check(bool ok) { if (!ok) throw new System.ComponentModel.Win32Exception(); }

        public void Start(string exe, int session)
        {
            IntPtr own, token;
            Check(OpenProcessToken(GetCurrentProcess(), 0x000F01FF, out own));
            try { Check(DuplicateTokenEx(own, 0x000F01FF, IntPtr.Zero, 2, 1, out token)); }
            finally { CloseHandle(own); }
            try
            {
                int one = 1;
                Check(SetTokenInformation(token, 12, ref session, 4));          // TokenSessionId
                SetTokenInformation(token, 26, ref one, 4);                     // TokenUIAccess
                STARTUPINFO si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.desktop = "winsta0\\default";
                PROCESS_INFORMATION pi;
                // Suspended until it is in the job, so that it can never outlive the service.
                Check(CreateProcessAsUser(token, exe, new System.Text.StringBuilder("\"" + exe + "\" --agent"), IntPtr.Zero, IntPtr.Zero, false,
                    0x08000000 | 0x4, IntPtr.Zero, Path.GetDirectoryName(exe), ref si, out pi));
                process = pi.process;
                job = CreateJobObject(IntPtr.Zero, null);
                JOB_EXTENDED j = new JOB_EXTENDED();
                j.basic.flags = 0x2000;                                         // kill on close
                SetInformationJobObject(job, 9, ref j, Marshal.SizeOf(typeof(JOB_EXTENDED)));
                AssignProcessToJobObject(job, process);
                ResumeThread(pi.thread);
                CloseHandle(pi.thread);
            }
            finally { CloseHandle(token); }
        }

        public void Stop()
        {
            if (process != IntPtr.Zero)
            {
                TerminateProcess(process, 1);
                WaitForSingleObject(process, 5000);
                CloseHandle(process);
            }
            if (job != IntPtr.Zero) CloseHandle(job);
            process = job = IntPtr.Zero;
        }

        public void Dispose() { Stop(); }
    }

    // Needs an administrator. Everything that runs as SYSTEM lives where only administrators can write.
    public static class Installer
    {
        const string Run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        public static string Dir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "KeyBridge"); } }
        public static string Exe { get { return Path.Combine(Dir, "KeyBridge.exe"); } }
        public static string DataDir { get { return Path.Combine(Dir, "data"); } }

        public static bool Installed
        {
            get { using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Service.Name)) return k != null && File.Exists(Exe); }
        }

        public static bool Elevated
        {
            get { using (WindowsIdentity w = WindowsIdentity.GetCurrent()) return new WindowsPrincipal(w).IsInRole(WindowsBuiltInRole.Administrator); }
        }

        static int Sc(string args)
        {
            ProcessStartInfo i = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"), args);
            i.UseShellExecute = false;
            i.CreateNoWindow = true;
            using (Process p = Process.Start(i)) { p.WaitForExit(); return p.ExitCode; }
        }

        static void StopService()
        {
            Sc("stop " + Service.Name);
            for (int i = 0; i < 40; i++)
            {
                try { using (ServiceController c = new ServiceController(Service.Name)) if (c.Status == ServiceControllerStatus.Stopped) return; }
                catch (InvalidOperationException) { return; }
                Thread.Sleep(250);
            }
        }

        // SYSTEM and administrators only: the key of the Mac is in there.
        public static void Protect(string dir)
        {
            DirectorySecurity s = new DirectorySecurity();
            s.SetAccessRuleProtection(true, false);
            foreach (WellKnownSidType t in new WellKnownSidType[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(t, null), FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            s.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            Directory.CreateDirectory(dir);
            Directory.SetAccessControl(dir, s);
        }

        // local: a build of one's own, which cannot be compared with a release.
        public static void Install(string from, bool local)
        {
            if (!Elevated) throw new InvalidOperationException("관리자 권한이 필요합니다");
            byte[] program = File.ReadAllBytes(from);          // once: what is checked is what is installed
            if (!local && !Updater.IsRelease(program, Updater.Installed)) throw new InvalidOperationException("릴리스와 다른 파일이라 설치하지 않습니다");
            if (Installed) StopService();
            Directory.CreateDirectory(Dir);
            Protect(DataDir);
            if (File.Exists(Exe)) File.Move(Exe, Exe + ".old-" + Guid.NewGuid().ToString("N"));      // a tray may be running it
            File.WriteAllBytes(Exe, program);
            if (!Installed || Sc("query " + Service.Name) != 0)
                if (Sc("create " + Service.Name + " binPath= \"\\\"" + Exe + "\\\" --service\" start= auto DisplayName= KeyBridge") != 0)
                    throw new InvalidOperationException("서비스를 만들지 못했습니다");
            Sc("failure " + Service.Name + " reset= 60 actions= restart/1000/restart/5000/restart/30000");
            Sc("description " + Service.Name + " \"KeyBridge: UAC and lock screen input\"");
            using (RegistryKey k = Registry.LocalMachine.CreateSubKey(Run)) k.SetValue("KeyBridge", "\"" + Exe + "\"");
            if (Sc("start " + Service.Name) != 0) throw new InvalidOperationException("서비스를 시작하지 못했습니다");
        }

        public static void Uninstall()
        {
            if (!Elevated) throw new InvalidOperationException("관리자 권한이 필요합니다");
            StopService();
            Sc("delete " + Service.Name);
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(Run, true)) if (k != null) k.DeleteValue("KeyBridge", false);
            if (Directory.Exists(DataDir)) Directory.Delete(DataDir, true);
            foreach (string f in Directory.Exists(Dir) ? Directory.GetFiles(Dir) : new string[0])
            {
                try { File.Delete(f); }
                catch (UnauthorizedAccessException) { MoveFileEx(f, null, 4); }      // still running: at the next start
                catch (IOException) { MoveFileEx(f, null, 4); }
            }
            try { Directory.Delete(Dir); } catch (IOException) { MoveFileEx(Dir, null, 4); }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool MoveFileEx(string from, string to, int flags);
    }
}
