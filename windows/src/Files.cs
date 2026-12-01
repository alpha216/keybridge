using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace KeyBridge
{
    // Must stay compatible with mac/src/Files.swift.
    public static class FileLimit
    {
        public const long Total = 2L << 30;
        public const long Received = 8L << 30, FreeSpace = 1L << 30;
        public const int ReceivedTransfers = 128;
        public const int Entries = 20000, Path = 1024, Chunk = 256 * 1024;
        public static readonly TimeSpan Keep = TimeSpan.FromDays(7);
    }

    public sealed class FileProblem : Exception
    {
        public const byte TooBig = 1, Unreadable = 2, Cancelled = 3, BadData = 4, TooMany = 5, StorageLimit = 6;
        public readonly byte Reason;
        public FileProblem(byte reason) { Reason = reason; }

        public static string Text(byte reason)
        {
            switch (reason)
            {
                case TooBig: return "파일이 2GB를 넘어 보내지 않았습니다";
                case Unreadable: return "파일을 읽지 못해 보내지 않았습니다";
                case Cancelled: return "파일 전송을 취소했습니다";
                case TooMany: return "파일이 너무 많거나 경로가 길어 보내지 않았습니다";
                case StorageLimit: return "파일 수신 저장 공간 한도에 도달했습니다";
                default: return "파일을 저장하지 못했습니다";
            }
        }
    }

    public sealed class FileItem
    {
        public string Full, Rel;
        public bool Dir;
        public long Size;
    }

    public static class FileName
    {
        static readonly char[] invalid = Path.GetInvalidFileNameChars();
        static readonly string[] reserved = { "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$" };

        // null when the path could leave the folder it is meant for.
        public static string[] Parts(string rel)
        {
            if (rel.Length == 0 || Encoding.UTF8.GetByteCount(rel) > FileLimit.Path || rel.IndexOf('\0') >= 0) return null;
            string[] parts = rel.Split('/');
            foreach (string p in parts) if (p.Length == 0 || p == "." || p == "..") return null;
            return parts;
        }

        // Mac names may hold characters that Windows does not allow.
        public static string Safe(string name)
        {
            StringBuilder sb = new StringBuilder();
            foreach (char c in name) sb.Append(Array.IndexOf(invalid, c) >= 0 ? '_' : c);
            string s = sb.ToString().TrimEnd(' ', '.');
            if (s.Length == 0) return "_";
            int dot = s.IndexOf('.');
            string stem = (dot < 0 ? s : s.Substring(0, dot)).TrimEnd(' ').ToUpperInvariant();
            bool port = stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) &&
                "0123456789¹²³".IndexOf(stem[3]) >= 0;
            return port || Array.IndexOf(reserved, stem) >= 0 ? "_" + s : s;
        }

        public static string Numbered(string name, int n)
        {
            return Path.GetFileNameWithoutExtension(name) + " (" + n + ")" + Path.GetExtension(name);
        }
    }

    public static class FileSender
    {
        // Links are left out: following them could send something the user never selected.
        public static List<FileItem> Collect(string[] paths, Func<bool> cancelled, out long total)
        {
            List<FileItem> items = new List<FileItem>();
            HashSet<string> names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            long sum = 0;
            try
            {
                foreach (string p in paths)
                {
                    string name = Path.GetFileName(p.TrimEnd('\\', '/'));
                    if (name.Length == 0 || name.IndexOf(':') >= 0) throw new FileProblem(FileProblem.Unreadable);
                    string unique = name;
                    for (int n = 2; !names.Add(unique); n++) unique = FileName.Numbered(name, n);
                    Add(items, p, unique, cancelled, ref sum);
                }
            }
            catch (IOException) { throw new FileProblem(FileProblem.Unreadable); }
            catch (UnauthorizedAccessException) { throw new FileProblem(FileProblem.Unreadable); }
            if (items.Count == 0) throw new FileProblem(FileProblem.Unreadable);
            total = sum;
            return items;
        }

        static void Add(List<FileItem> items, string path, string rel, Func<bool> cancelled, ref long sum)
        {
            if (cancelled()) throw new FileProblem(FileProblem.Cancelled);
            FileAttributes a = File.GetAttributes(path);
            if ((a & FileAttributes.ReparsePoint) != 0) return;
            if (items.Count >= FileLimit.Entries || Encoding.UTF8.GetByteCount(rel) > FileLimit.Path)
                throw new FileProblem(FileProblem.TooMany);
            FileItem item = new FileItem();
            item.Full = path; item.Rel = rel;
            item.Dir = (a & FileAttributes.Directory) != 0;
            if (!item.Dir)
            {
                item.Size = new FileInfo(path).Length;
                sum += item.Size;
                if (sum > FileLimit.Total) throw new FileProblem(FileProblem.TooBig);
            }
            items.Add(item);
            if (!item.Dir) return;
            string[] children = Directory.GetFileSystemEntries(path);
            Array.Sort(children, StringComparer.Ordinal);
            foreach (string c in children)
            {
                string name = Path.GetFileName(c);
                if (!name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) Add(items, c, rel + "/" + name, cancelled, ref sum);
            }
        }

        public static void Run(uint id, List<FileItem> items, long total, Action<byte[]> emit, Func<bool> cancelled, Action<long> progress)
        {
            byte[] head = Msg.U32(id);
            emit(Msg.Make(Msg.FileOffer, head, Msg.U64(total), Msg.U32((uint)items.Count)));
            long sent = 0;
            byte[] buffer = new byte[FileLimit.Chunk];
            foreach (FileItem item in items)
            {
                if (cancelled()) throw new FileProblem(FileProblem.Cancelled);
                emit(Msg.Make(Msg.FileEntry, head, Msg.U8(item.Dir ? 1 : 0), Msg.U64(item.Size), Encoding.UTF8.GetBytes(item.Rel)));
                if (item.Dir) continue;
                using (FileStream f = OpenForRead(item.Full))
                {
                    long left = item.Size;
                    while (left > 0)
                    {
                        if (cancelled()) throw new FileProblem(FileProblem.Cancelled);
                        int n;
                        try { n = f.Read(buffer, 0, (int)Math.Min(buffer.Length, left)); }
                        catch (IOException) { throw new FileProblem(FileProblem.Unreadable); }
                        if (n <= 0) throw new FileProblem(FileProblem.Unreadable);     // it shrank
                        byte[] part = new byte[n];
                        Buffer.BlockCopy(buffer, 0, part, 0, n);
                        emit(Msg.Make(Msg.FileData, head, part));
                        left -= n; sent += n;
                        progress(sent);
                    }
                }
            }
            emit(Msg.Make(Msg.FileEnd, head));
        }

        static FileStream OpenForRead(string path)
        {
            try { return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan); }
            catch (IOException) { throw new FileProblem(FileProblem.Unreadable); }
            catch (UnauthorizedAccessException) { throw new FileProblem(FileProblem.Unreadable); }
        }
    }

    // Writes one incoming transfer at a time into a fresh folder. Trusts nothing about the sender.
    public sealed class FileReceiver
    {
        public enum Event { None, Started, Finished, Aborted }

        readonly string root;
        readonly long storageLimit;
        string folder;
        FileStream file, reservation;
        long left, declared;
        int count, seen;
        List<string> tops = new List<string>();

        public bool Active { get; private set; }
        public uint Id { get; private set; }
        public long Total { get; private set; }
        public long Got { get; private set; }
        public string[] Result { get; private set; }
        public byte Reason { get; private set; }

        public FileReceiver(string root) : this(root, FileLimit.Received) { }

        internal FileReceiver(string root, long storageLimit)
        {
            this.root = Path.GetFullPath(root);
            this.storageLimit = storageLimit;
        }

        // Drops an unfinished transfer and what it wrote.
        public void Reset()
        {
            try { if (file != null) file.Dispose(); } catch (IOException) { }
            if (folder != null) Delete(folder);
            Clear();
        }

        void Clear()
        {
            file = null; folder = null; Active = false;
            left = declared = Total = Got = 0;
            count = seen = 0;
            tops = new List<string>();
            if (reservation != null) { reservation.Dispose(); reservation = null; }
        }

        static void Delete(string dir)
        {
            try { Directory.Delete(dir, true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        // Throws FileProblem when the transfer must not go on.
        public Event Handle(byte[] m)
        {
            try { return Run(m); }
            catch (IOException) { throw new FileProblem(FileProblem.BadData); }       // disk full, path too long
            catch (UnauthorizedAccessException) { throw new FileProblem(FileProblem.BadData); }
            catch (ArgumentException) { throw new FileProblem(FileProblem.BadData); }
            catch (NotSupportedException) { throw new FileProblem(FileProblem.BadData); }
        }

        Event Run(byte[] m)
        {
            if (m.Length < 5) throw new FileProblem(FileProblem.BadData);
            uint from = Msg.GetU32(m, 1);
            if (m[0] == Msg.FileOffer) { Offer(from, m); return Event.Started; }
            if (m[0] == Msg.FileAbort)
            {
                Reason = m.Length > 5 ? m[5] : FileProblem.BadData;
                if (Active && from == Id) Reset();
                return Event.Aborted;
            }
            if (!Active || from != Id) return Event.None;        // left over from a transfer that was stopped
            switch (m[0])
            {
                case Msg.FileEntry: Entry(m); break;
                case Msg.FileData: Data(m); break;
                case Msg.FileEnd:
                    if (file != null || seen != count || Got != Total) throw new FileProblem(FileProblem.BadData);
                    Result = tops.ToArray();
                    Clear();                                     // keeps the files
                    return Event.Finished;
            }
            return Event.None;
        }

        void Offer(uint from, byte[] m)
        {
            Reset();
            if (m.Length != 17) throw new FileProblem(FileProblem.BadData);
            long size = Msg.GetI64(m, 5);
            uint entries = Msg.GetU32(m, 13);
            if (size < 0 || size > FileLimit.Total) throw new FileProblem(FileProblem.TooBig);
            if (entries < 1 || entries > FileLimit.Entries) throw new FileProblem(FileProblem.TooMany);
            Directory.CreateDirectory(root);
            reservation = LockStorage(root);
            try
            {
                CheckSpace(size, ReceivedFolders(root));
                string target = Path.Combine(root, Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(target);
                folder = target;
            }
            catch { Clear(); throw; }
            Id = from; Total = size; count = (int)entries; Active = true;
        }

        void Entry(byte[] m)
        {
            if (file != null || seen >= count || m.Length <= 14 || m[5] > 1) throw new FileProblem(FileProblem.BadData);
            long size = Msg.GetI64(m, 6);
            string[] parts = FileName.Parts(new UTF8Encoding(false, true).GetString(m, 14, m.Length - 14));
            if (parts == null || size < 0 || (m[5] == 1 && size != 0) || size > Total - declared) throw new FileProblem(FileProblem.BadData);
            seen++;
            declared += size;
            string parent = folder;
            for (int i = 0; i < parts.Length; i++) parts[i] = FileName.Safe(parts[i]);
            for (int i = 0; i < parts.Length - 1; i++) parent = Path.Combine(parent, parts[i]);
            string name = parts[parts.Length - 1], target = Path.Combine(parent, name);
            if (!Path.GetFullPath(target).StartsWith(folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                throw new FileProblem(FileProblem.BadData);
            Directory.CreateDirectory(parent);
            if (m[5] == 1) Directory.CreateDirectory(target);
            else
            {
                for (int n = 2; File.Exists(target) || Directory.Exists(target); n++)
                {
                    if (n > 100) throw new FileProblem(FileProblem.BadData);
                    target = Path.Combine(parent, FileName.Numbered(name, n));
                }
                file = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536);
                left = size;
                if (left == 0) FinishFile();
            }
            string top = parts.Length == 1 ? target : Path.Combine(folder, parts[0]);
            if (!tops.Contains(top)) tops.Add(top);
        }

        void Data(byte[] m)
        {
            int n = m.Length - 5;
            if (file == null || n <= 0 || n > left) throw new FileProblem(FileProblem.BadData);
            file.Write(m, 5, n);
            left -= n; Got += n;
            if (left == 0) FinishFile();
        }

        void FinishFile()
        {
            FileStream f = file;
            file = null;
            f.Dispose();
        }

        // Hold the lock through the transfer, including cleanup, across receivers and processes.
        static FileStream LockStorage(string root)
        {
            try { return new FileStream(Path.Combine(root, ".receive.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException e)
            {
                if ((e.HResult & 0xffff) == 32) throw new FileProblem(FileProblem.StorageLimit);
                throw;
            }
        }

        public static void Clean(string root)
        {
            if (!Directory.Exists(root)) return;
            try { using (LockStorage(root)) ReceivedFolders(root); }
            catch (FileProblem) { }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        // Only touches folders this class made.
        static List<string> ReceivedFolders(string root)
        {
            List<string> kept = new List<string>();
            DateTime expiry = DateTime.UtcNow - FileLimit.Keep;
            foreach (string d in Directory.EnumerateDirectories(root))
            {
                Guid g;
                if (!Guid.TryParseExact(Path.GetFileName(d), "N", out g) ||
                    (File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue;
                if (Directory.GetLastWriteTimeUtc(d) < expiry)
                {
                    Delete(d);
                    if (!Directory.Exists(d)) continue;
                }
                kept.Add(d);
            }
            return kept;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool GetDiskFreeSpaceEx(string path, out ulong available, out ulong capacity, out ulong free);

        void CheckSpace(long size, List<string> folders)
        {
            if (size > storageLimit || folders.Count >= FileLimit.ReceivedTransfers)
                throw new FileProblem(FileProblem.StorageLimit);
            ulong available, capacity, free;
            string volumePath = root.EndsWith(Path.DirectorySeparatorChar.ToString()) ? root : root + Path.DirectorySeparatorChar;
            if (!GetDiskFreeSpaceEx(volumePath, out available, out capacity, out free)) throw new FileProblem(FileProblem.BadData);
            if (available < (ulong)(FileLimit.FreeSpace + size)) throw new FileProblem(FileProblem.StorageLimit);

            long remaining = storageLimit - size;
            Stack<string> pending = new Stack<string>(folders);
            while (pending.Count > 0)
            {
                foreach (string entry in Directory.EnumerateFileSystemEntries(pending.Pop()))
                {
                    FileAttributes attributes = File.GetAttributes(entry);
                    if ((attributes & FileAttributes.ReparsePoint) != 0) continue;
                    if ((attributes & FileAttributes.Directory) != 0) { pending.Push(entry); continue; }
                    long bytes = new FileInfo(entry).Length;
                    if (bytes > remaining) throw new FileProblem(FileProblem.StorageLimit);
                    remaining -= bytes;
                }
            }
        }
    }

    // Whole messages both ways. Close may be called from any thread, Dispose only by the one that receives.
    public interface IFrames : IDisposable
    {
        void Send(byte[] m);
        byte[] Receive();
        void Close();
    }

    public sealed class TcpFrames : IFrames
    {
        readonly TcpClient tcp;
        readonly SecureChannel channel;
        TcpFrames(TcpClient t, SecureChannel c) { tcp = t; channel = c; }

        public static IFrames Dial(string host, int port, Credentials credentials, byte[] token)
        {
            TcpClient c = new TcpClient();
            SecureChannel ch = null;
            try
            {
                IAsyncResult ar = c.BeginConnect(host, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(5000)) throw new IOException("timeout");
                c.EndConnect(ar);
                c.NoDelay = true;
                c.ReceiveTimeout = 5000;
                c.SendTimeout = 60000;
                ch = SecureChannel.Connect(c.GetStream(), credentials);
                ch.Send(Msg.Make(Msg.FileHello, Msg.U8(Msg.Version), token));
                if (ch.Receive()[0] != Msg.FileOk) throw new IOException("refused");
                c.ReceiveTimeout = 0;                // idle most of the time; closed with the control connection
                return new TcpFrames(c, ch);
            }
            catch (Exception)
            {
                c.Close();
                if (ch != null) ch.Dispose();
                throw;
            }
        }

        public void Send(byte[] m) { channel.Send(m); }
        public byte[] Receive() { return channel.Receive(); }
        public void Close() { tcp.Close(); }
        public void Dispose() { tcp.Close(); channel.Dispose(); }      // closing also unblocks a sender, which Dispose waits for
    }

    // The second connection to the Mac, for files only, so that a large one never delays the pointer.
    public sealed class FileLink
    {
        sealed class Job
        {
            public uint Id;
            public volatile bool Stopped;
        }

        readonly object gate = new object();
        readonly string root;
        readonly Func<IFrames> dial;
        IFrames channel;
        Job job;
        uint nextId = 1;
        bool receiving, dropIncoming;
        uint incomingId;
        int sendPercent, receivePercent;
        volatile bool stop;

        // Called on background threads.
        public Action Changed = delegate { };
        public Action Started = delegate { };
        public Action<string[]> Received = delegate { };
        public Action<string> Notice = delegate { };

        public FileLink(Func<IFrames> dial, string root) { this.dial = dial; this.root = root; }

        public bool Ready { get { lock (gate) return channel != null; } }

        public string Status
        {
            get
            {
                lock (gate)
                {
                    if (job != null) return "파일 보내는 중 " + sendPercent + "%";
                    return receiving ? "파일 받는 중 " + receivePercent + "%" : null;
                }
            }
        }

        public void Start()
        {
            Thread t = new Thread(Loop);
            t.IsBackground = true;
            t.Start();
        }

        public void Stop()
        {
            stop = true;
            lock (gate) { if (job != null) job.Stopped = true; if (channel != null) channel.Close(); }
        }

        void Loop()
        {
            while (!stop)
            {
                try { RunOnce(); }
                catch (Exception) { }                // the control connection reports problems
                Changed();
                for (int i = 0; i < 20 && !stop; i++) Thread.Sleep(100);
            }
        }

        void RunOnce()
        {
            FileReceiver receiver = new FileReceiver(root);
            IFrames ch = null;
            try
            {
                ch = dial();
                lock (gate) { if (stop) return; channel = ch; }
                Changed();
                FileReceiver.Clean(root);
                while (!stop) Handle(ch, receiver, ch.Receive());
            }
            finally
            {
                lock (gate)
                {
                    channel = null; receiving = false;
                    if (job != null) job.Stopped = true;
                }
                receiver.Reset();
                if (ch != null) ch.Dispose();
            }
        }

        void Handle(IFrames ch, FileReceiver receiver, byte[] m)
        {
            if (m.Length < 5) return;
            if (m[0] == Msg.FileStop)
            {
                bool mine;
                lock (gate)
                {
                    mine = job != null && job.Id == Msg.GetU32(m, 1);
                    if (mine) job.Stopped = true;
                }
                byte why = m.Length > 5 ? m[5] : FileProblem.BadData;
                if (mine && why != FileProblem.Cancelled) Notice(FileProblem.Text(why));
                return;
            }
            bool drop;
            lock (gate) { drop = dropIncoming; dropIncoming = false; }
            if (drop && receiver.Active) { StopIncoming(ch, receiver, receiver.Id, FileProblem.Cancelled); return; }
            try
            {
                switch (receiver.Handle(m))
                {
                    case FileReceiver.Event.Started:
                        lock (gate) { receiving = true; receivePercent = 0; incomingId = receiver.Id; }
                        Started(); Changed();
                        break;
                    case FileReceiver.Event.Finished:
                        lock (gate) receiving = false;
                        Received(receiver.Result); Changed();
                        break;
                    case FileReceiver.Event.Aborted:
                        lock (gate) receiving = receiver.Active;
                        if (receiver.Reason != FileProblem.Cancelled) Notice(FileProblem.Text(receiver.Reason));
                        Changed();
                        break;
                    default:
                        if (receiver.Total == 0) break;
                        int p = (int)(receiver.Got * 100 / receiver.Total);
                        bool changed;
                        lock (gate) { changed = p != receivePercent; receivePercent = p; }
                        if (changed) Changed();
                        break;
                }
            }
            catch (FileProblem e)
            {
                StopIncoming(ch, receiver, Msg.GetU32(m, 1), e.Reason);
                Notice(FileProblem.Text(e.Reason));
            }
        }

        void StopIncoming(IFrames ch, FileReceiver receiver, uint id, byte reason)
        {
            receiver.Reset();
            lock (gate) receiving = false;
            ch.Send(Msg.Make(Msg.FileStop, Msg.U32(id), Msg.U8(reason)));
            Changed();
        }

        // done(true) means the connection was lost and it is worth trying again.
        public bool Send(string[] paths, Action<bool> done)
        {
            Job j = new Job();
            IFrames ch;
            lock (gate)
            {
                ch = channel;
                if (ch == null) return false;
                if (job != null) job.Stopped = true;
                j.Id = nextId++;
                job = j;
                sendPercent = 0;
            }
            Thread t = new Thread(delegate () { Work(ch, j, paths, done); });
            t.IsBackground = true;
            t.Start();
            Changed();
            return true;
        }

        readonly object sending = new object();          // one transfer at a time, in order

        void Work(IFrames ch, Job j, string[] paths, Action<bool> done)
        {
            bool lost = false;
            byte reason = 0;
            lock (sending)
            {
                try
                {
                    long total;
                    List<FileItem> items = FileSender.Collect(paths, delegate { return j.Stopped; }, out total);
                    FileSender.Run(j.Id, items, total, ch.Send, delegate { return j.Stopped; }, delegate (long sent)
                    {
                        int p = (int)(sent * 100 / Math.Max(total, 1));
                        bool changed;
                        lock (gate) { changed = job == j && p != sendPercent; if (changed) sendPercent = p; }
                        if (changed) Changed();
                    });
                }
                catch (FileProblem e)
                {
                    reason = e.Reason;
                    try { ch.Send(Msg.Make(Msg.FileAbort, Msg.U32(j.Id), Msg.U8(reason))); }
                    catch (Exception) { lost = true; }
                }
                catch (Exception) { lost = true; }
            }
            lock (gate) if (job == j) job = null;
            if (reason != 0 && reason != FileProblem.Cancelled) Notice(FileProblem.Text(reason));
            done(lost);
            Changed();
        }

        // From the tray menu.
        public void Cancel()
        {
            IFrames ch = null;
            uint id = 0;
            lock (gate)
            {
                if (job != null) job.Stopped = true;
                if (receiving) { dropIncoming = true; ch = channel; id = incomingId; }
            }
            if (ch != null)
                ThreadPool.QueueUserWorkItem(delegate
                {
                    // The next message from the Mac, at the latest its abort, drops the partial files.
                    try { ch.Send(Msg.Make(Msg.FileStop, Msg.U32(id), Msg.U8(FileProblem.Cancelled))); } catch (Exception) { }
                });
        }
    }
}
