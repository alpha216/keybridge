using System;
using System.Collections.Concurrent;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace KeyBridge
{
    // Between the agent, which runs as SYSTEM and talks to the Mac, and programs of the user.
    //
    // The user pipe carries only what the user's own programs could do anyway: clipboard, files, "update now".
    // Choosing the Mac and confirming its number is on the admin pipe. Otherwise any program of the user could
    // make the agent obey a server of its own, and so press the buttons of UAC.
    public static class PipeNames
    {
        public const string User = "KeyBridge.User", Admin = "KeyBridge.Admin";
    }

    public static class PipeMsg
    {
        // both ways
        public const byte Clip = (byte)'C', File = (byte)'f';
        // agent to tray
        public const byte Version = (byte)'V', Status = (byte)'S', Left = (byte)'L', FilesOpen = (byte)'O', FilesClosed = (byte)'o';
        // tray to agent
        public const byte Update = (byte)'U', ReloadKeys = (byte)'K';
        // admin
        public const byte Current = (byte)'G', Number = (byte)'P', Connect = (byte)'H', Confirm = (byte)'N', Cancel = (byte)'X';
    }

    public sealed class FramedPipe : IDisposable
    {
        const int Limit = 2 * 1024 * 1024;
        static readonly SecurityIdentifier SystemOwner = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        const PipeAccessRights ClientAccess = PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions;
        readonly PipeStream pipe;
        // Short messages never wait for files, and a stuck reader never blocks the thread that moves the pointer.
        readonly BlockingCollection<byte[]> urgent = new BlockingCollection<byte[]>(1000), bulk = new BlockingCollection<byte[]>(16);

        public FramedPipe(PipeStream p)
        {
            pipe = p;
            Thread t = new Thread(Writer);
            t.IsBackground = true;
            t.Start();
        }

        static byte[] Frame(byte type, byte[] body)
        {
            byte[] f = new byte[5 + body.Length];
            int n = body.Length + 1;
            f[0] = (byte)(n >> 24); f[1] = (byte)(n >> 16); f[2] = (byte)(n >> 8); f[3] = (byte)n; f[4] = type;
            Buffer.BlockCopy(body, 0, f, 5, body.Length);
            return f;
        }

        public void Send(byte type, byte[] body)
        {
            try { urgent.TryAdd(Frame(type, body)); } catch (InvalidOperationException) { }
        }

        public void Send(byte type, string s) { Send(type, Encoding.UTF8.GetBytes(s)); }

        // Waits while the other side is slow. Throws when the pipe is gone.
        public void SendBulk(byte type, byte[] body) { bulk.Add(Frame(type, body)); }

        void Writer()
        {
            BlockingCollection<byte[]>[] both = { urgent, bulk };
            try
            {
                while (true)
                {
                    byte[] f;
                    if (!urgent.TryTake(out f)) BlockingCollection<byte[]>.TakeFromAny(both, out f);
                    pipe.Write(f, 0, f.Length);
                }
            }
            catch (Exception) { Close(); }
        }

        // The type comes first. null when the other side is gone.
        public byte[] Receive()
        {
            byte[] h = Exact(4);
            if (h == null) return null;
            int n = (h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3];
            return n < 1 || n > Limit ? null : Exact(n);
        }

        byte[] Exact(int n)
        {
            byte[] b = new byte[n];
            for (int got = 0; got < n; )
            {
                int r;
                try { r = pipe.Read(b, got, n - got); }
                catch (IOException) { return null; }
                catch (ObjectDisposedException) { return null; }
                catch (InvalidOperationException) { return null; }
                if (r <= 0) return null;
                got += r;
            }
            return b;
        }

        public static byte[] Body(byte[] m)
        {
            byte[] b = new byte[m.Length - 1];
            Buffer.BlockCopy(m, 1, b, 0, b.Length);
            return b;
        }

        public static string Text(byte[] m) { return Encoding.UTF8.GetString(m, 1, m.Length - 1); }

        public void Close()
        {
            urgent.CompleteAdding();
            bulk.CompleteAdding();
            pipe.Dispose();
        }

        public void Dispose() { Close(); }

        // who may connect besides SYSTEM. Nobody from the network; nobody else may add an instance of the name.
        public static NamedPipeServerStream Listen(string name, SecurityIdentifier who)
        {
            PipeSecurity s = new PipeSecurity();
            // The production listener runs as SYSTEM. Set the owner explicitly for the client to verify.
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent()) s.SetOwner(identity.User);
            s.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
            s.AddAccessRule(new PipeAccessRule(SystemOwner, PipeAccessRights.FullControl, AccessControlType.Allow));
            s.AddAccessRule(new PipeAccessRule(who, ClientAccess, AccessControlType.Allow));
            return new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 65536, 65536, s);
        }

        // The other side learns who this is but cannot act as this user.
        public static FramedPipe Dial(string name, int ms) { return Dial(name, ms, SystemOwner); }

        internal static FramedPipe Dial(string name, int ms, SecurityIdentifier expectedOwner)
        {
            NamedPipeClientStream p = new NamedPipeClientStream(".", name, ClientAccess | PipeAccessRights.Synchronize,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
            try
            {
                p.Connect(ms);
                // Check the connected handle before a FramedPipe can read or write any messages.
                if (!expectedOwner.Equals(p.GetAccessControl().GetOwner(typeof(SecurityIdentifier))))
                    throw new UnauthorizedAccessException("KeyBridge pipe is not owned by the expected account");
                return new FramedPipe(p);
            }
            catch (Exception) { p.Dispose(); throw; }
        }
    }

    // The tray's half of the file connection; the agent carries it on to the Mac.
    public sealed class RelayFrames : IFrames
    {
        readonly FramedPipe pipe;
        readonly BlockingCollection<byte[]> incoming = new BlockingCollection<byte[]>(64);
        public RelayFrames(FramedPipe p) { pipe = p; }
        public void Deliver(byte[] m) { try { incoming.Add(m); } catch (InvalidOperationException) { } }
        public void Send(byte[] m) { pipe.SendBulk(PipeMsg.File, m); }
        public byte[] Receive()
        {
            try { return incoming.Take(); }
            catch (InvalidOperationException) { throw new EndOfStreamException(); }
        }
        public void Close() { incoming.CompleteAdding(); }
        public void Dispose() { Close(); }
    }

    // The tray's connection to the agent.
    public sealed class AgentLink
    {
        readonly object gate = new object();
        readonly string root;
        readonly Func<FramedPipe> dial;
        FramedPipe pipe;
        RelayFrames relay;
        bool relayTaken;
        volatile bool stop;
        public FileLink Files { get; private set; }
        public Action<string> Status = delegate { }, ClipReceived = delegate { }, AgentVersion = delegate { };
        public Action LeftWindows = delegate { };
        public Action<FileLink> FilesConnecting = delegate { };

        public AgentLink(string root) : this(root, delegate { return FramedPipe.Dial(PipeNames.User, 2000); }) { }

        internal AgentLink(string root, Func<FramedPipe> dial)
        {
            this.root = root;
            this.dial = dial;
        }

        public void Start()
        {
            Files = new FileLink(Take, root);
            FilesConnecting(Files);
            Files.Start();
            Thread t = new Thread(Loop);
            t.IsBackground = true;
            t.Start();
        }

        public void Stop()
        {
            stop = true;
            Files.Stop();
            lock (gate) if (pipe != null) pipe.Close();
        }

        IFrames Take()
        {
            lock (gate)
            {
                if (relay == null || relayTaken) throw new IOException("no file connection");
                relayTaken = true;
                return relay;
            }
        }

        public void SendClip(string text)
        {
            byte[] b = Encoding.UTF8.GetBytes(text);
            if (b.Length == 0 || b.Length > 1024 * 1024) return;
            Send(PipeMsg.Clip, b);
        }

        public void Update() { Send(PipeMsg.Update, new byte[0]); }
        public void ReloadKeys() { Send(PipeMsg.ReloadKeys, new byte[0]); }

        void Send(byte type, byte[] body)
        {
            FramedPipe p;
            lock (gate) p = pipe;
            if (p != null) p.Send(type, body);
        }

        void EndFiles() { lock (gate) { if (relay != null) relay.Close(); relay = null; relayTaken = false; } }

        void Loop()
        {
            while (!stop)
            {
                FramedPipe p = null;
                try
                {
                    p = dial();
                    lock (gate) pipe = p;
                    byte[] m;
                    while (!stop && (m = p.Receive()) != null) Handle(p, m);
                }
                catch (Exception) { }
                lock (gate) pipe = null;
                EndFiles();
                if (p != null) p.Close();
                if (!stop) Status("서비스에 연결하는 중");
                for (int i = 0; i < 20 && !stop; i++) Thread.Sleep(100);
            }
        }

        void Handle(FramedPipe p, byte[] m)
        {
            switch (m[0])
            {
                case PipeMsg.Version: AgentVersion(FramedPipe.Text(m)); break;
                case PipeMsg.Status: Status(FramedPipe.Text(m)); break;
                case PipeMsg.Clip: ClipReceived(FramedPipe.Text(m)); break;
                case PipeMsg.Left: LeftWindows(); break;
                case PipeMsg.FilesOpen: EndFiles(); lock (gate) relay = new RelayFrames(p); break;
                case PipeMsg.FilesClosed: EndFiles(); break;
                case PipeMsg.File:
                    RelayFrames r;
                    lock (gate) r = relay;
                    if (r != null) r.Deliver(FramedPipe.Body(m));
                    break;
            }
        }
    }
}
