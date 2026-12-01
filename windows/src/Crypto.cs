using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace KeyBridge
{
    // AES-256-GCM through Windows CNG (.NET Framework has no managed AES-GCM).
    public sealed class AesGcm : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        struct AuthInfo
        {
            public int cbSize, dwInfoVersion;
            public IntPtr pbNonce; public int cbNonce;
            public IntPtr pbAuthData; public int cbAuthData;
            public IntPtr pbTag; public int cbTag;
            public IntPtr pbMacContext; public int cbMacContext;
            public int cbAAD; public long cbData; public int dwFlags;
        }

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern int BCryptOpenAlgorithmProvider(out IntPtr h, string alg, string impl, int flags);
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern int BCryptSetProperty(IntPtr h, string prop, byte[] val, int len, int flags);
        [DllImport("bcrypt.dll")]
        static extern int BCryptGenerateSymmetricKey(IntPtr alg, out IntPtr key, IntPtr obj, int objLen, byte[] secret, int len, int flags);
        [DllImport("bcrypt.dll")]
        static extern int BCryptEncrypt(IntPtr key, byte[] input, int inLen, ref AuthInfo info, IntPtr iv, int ivLen, byte[] output, int outLen, out int result, int flags);
        [DllImport("bcrypt.dll")]
        static extern int BCryptDecrypt(IntPtr key, byte[] input, int inLen, ref AuthInfo info, IntPtr iv, int ivLen, byte[] output, int outLen, out int result, int flags);
        [DllImport("bcrypt.dll")]
        static extern int BCryptDestroyKey(IntPtr key);
        [DllImport("bcrypt.dll")]
        static extern int BCryptCloseAlgorithmProvider(IntPtr h, int flags);

        IntPtr alg, key;

        static void Check(int status)
        {
            if (status != 0) throw new CryptographicException("CNG error 0x" + status.ToString("X8"));
        }

        public AesGcm(byte[] secret)
        {
            Check(BCryptOpenAlgorithmProvider(out alg, "AES", null, 0));
            byte[] mode = Encoding.Unicode.GetBytes("ChainingModeGCM\0");
            Check(BCryptSetProperty(alg, "ChainingMode", mode, mode.Length, 0));
            Check(BCryptGenerateSymmetricKey(alg, out key, IntPtr.Zero, 0, secret, secret.Length, 0));
        }

        // Returns ciphertext followed by the 16 byte tag.
        public byte[] Seal(byte[] nonce, byte[] plain)
        {
            byte[] tag = new byte[16];
            byte[] output = new byte[plain.Length];
            Run(true, nonce, plain, output, tag);
            byte[] all = new byte[output.Length + 16];
            Buffer.BlockCopy(output, 0, all, 0, output.Length);
            Buffer.BlockCopy(tag, 0, all, output.Length, 16);
            return all;
        }

        public byte[] Open(byte[] nonce, byte[] sealedData)
        {
            if (sealedData.Length < 16) throw new CryptographicException("short frame");
            byte[] tag = new byte[16];
            byte[] cipher = new byte[sealedData.Length - 16];
            Buffer.BlockCopy(sealedData, 0, cipher, 0, cipher.Length);
            Buffer.BlockCopy(sealedData, cipher.Length, tag, 0, 16);
            byte[] plain = new byte[cipher.Length];
            Run(false, nonce, cipher, plain, tag);
            return plain;
        }

        void Run(bool encrypt, byte[] nonce, byte[] input, byte[] output, byte[] tag)
        {
            GCHandle hn = GCHandle.Alloc(nonce, GCHandleType.Pinned);
            GCHandle ht = GCHandle.Alloc(tag, GCHandleType.Pinned);
            try
            {
                AuthInfo info = new AuthInfo();
                info.cbSize = Marshal.SizeOf(typeof(AuthInfo));
                info.dwInfoVersion = 1;
                info.pbNonce = hn.AddrOfPinnedObject(); info.cbNonce = nonce.Length;
                info.pbTag = ht.AddrOfPinnedObject(); info.cbTag = tag.Length;
                int n;
                if (encrypt) Check(BCryptEncrypt(key, input, input.Length, ref info, IntPtr.Zero, 0, output, output.Length, out n, 0));
                else Check(BCryptDecrypt(key, input, input.Length, ref info, IntPtr.Zero, 0, output, output.Length, out n, 0));
            }
            finally { hn.Free(); ht.Free(); }
        }

        public void Dispose()
        {
            if (key != IntPtr.Zero) { BCryptDestroyKey(key); key = IntPtr.Zero; }
            if (alg != IntPtr.Zero) { BCryptCloseAlgorithmProvider(alg, 0); alg = IntPtr.Zero; }
        }
    }

    public static class Kdf
    {
        public static string NormalizeCode(string code)
        {
            StringBuilder sb = new StringBuilder();
            foreach (char c in code.ToUpperInvariant())
                if ((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')) sb.Append(c);
            return sb.ToString();
        }

        public static byte[] Sha256(byte[] d) { using (SHA256 s = SHA256.Create()) return s.ComputeHash(d); }
        public static byte[] Hmac(byte[] k, byte[] d) { using (HMACSHA256 h = new HMACSHA256(k)) return h.ComputeHash(d); }

        public static byte[] Psk(string code)
        {
            return Sha256(Encoding.ASCII.GetBytes("keybridge-psk-v1" + NormalizeCode(code)));
        }

        public static byte[] Concat(params byte[][] parts)
        {
            MemoryStream m = new MemoryStream();
            foreach (byte[] p in parts) m.Write(p, 0, p.Length);
            return m.ToArray();
        }

        // result[0] = client to server key, result[1] = server to client key
        public static byte[][] Derive(byte[] psk, byte[] zHash, byte[] clientHello, byte[] serverHello)
        {
            byte[] th = Sha256(Concat(clientHello, serverHello));
            byte[] prk = Hmac(psk, Concat(zHash, th));
            return new byte[][] {
                Hmac(prk, Concat(Encoding.ASCII.GetBytes("client"), new byte[] { 1 })),
                Hmac(prk, Concat(Encoding.ASCII.GetBytes("server"), new byte[] { 1 }))
            };
        }

        public static byte[] Nonce(ulong counter)
        {
            byte[] n = new byte[12];
            for (int i = 0; i < 8; i++) n[11 - i] = (byte)(counter >> (8 * i));
            return n;
        }
    }

    // Ephemeral P-256 + pairing code (pre-shared key), then AES-GCM frames with counter nonces.
    public sealed class SecureChannel : IDisposable
    {
        public const int MaxFrame = 2 * 1024 * 1024;
        const int HelloLen = 4 + 65 + 16;
        readonly Stream stream;
        readonly object sendLock = new object();
        AesGcm tx, rx;
        ulong txN, rxN;

        SecureChannel(Stream s) { stream = s; }

        public static SecureChannel Connect(Stream s, string code) { return Handshake(s, code, true); }
        public static SecureChannel Accept(Stream s, string code) { return Handshake(s, code, false); }

        static SecureChannel Handshake(Stream s, string code, bool client)
        {
            using (ECDiffieHellman ec = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
            {
                ECParameters p = ec.ExportParameters(false);
                byte[] nonce = new byte[16];
                using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) rng.GetBytes(nonce);
                byte[] mine = Kdf.Concat(Encoding.ASCII.GetBytes("KBR1"), new byte[] { 4 }, p.Q.X, p.Q.Y, nonce);
                byte[] theirs;
                if (client) { s.Write(mine, 0, mine.Length); theirs = ReadExact(s, HelloLen); }
                else { theirs = ReadExact(s, HelloLen); s.Write(mine, 0, mine.Length); }
                if (Encoding.ASCII.GetString(theirs, 0, 4) != "KBR1" || theirs[4] != 4) throw new IOException("KeyBridge 서버가 아닙니다");
                byte[] z = SharedHash(ec, theirs, 5);
                byte[][] k = Kdf.Derive(Kdf.Psk(code), z, client ? mine : theirs, client ? theirs : mine);
                SecureChannel ch = new SecureChannel(s);
                ch.tx = new AesGcm(client ? k[0] : k[1]);
                ch.rx = new AesGcm(client ? k[1] : k[0]);
                return ch;
            }
        }

        // SHA-256 of the raw shared secret.
        public static byte[] SharedHash(ECDiffieHellman ec, byte[] xy, int offset)
        {
            ECParameters q = new ECParameters();
            q.Curve = ECCurve.NamedCurves.nistP256;
            q.Q.X = new byte[32]; q.Q.Y = new byte[32];
            Buffer.BlockCopy(xy, offset, q.Q.X, 0, 32);
            Buffer.BlockCopy(xy, offset + 32, q.Q.Y, 0, 32);
            using (ECDiffieHellman other = ECDiffieHellman.Create(q))
            using (ECDiffieHellmanPublicKey pub = other.PublicKey)
                return ec.DeriveKeyFromHash(pub, HashAlgorithmName.SHA256);
        }

        public void Send(byte[] msg)
        {
            lock (sendLock)
            {
                byte[] body = tx.Seal(Kdf.Nonce(txN++), msg);
                byte[] frame = new byte[4 + body.Length];
                frame[0] = (byte)(body.Length >> 24); frame[1] = (byte)(body.Length >> 16);
                frame[2] = (byte)(body.Length >> 8); frame[3] = (byte)body.Length;
                Buffer.BlockCopy(body, 0, frame, 4, body.Length);
                stream.Write(frame, 0, frame.Length);
            }
        }

        public byte[] Receive()
        {
            byte[] h = ReadExact(stream, 4);
            int len = (h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3];
            if (len < 17 || len > MaxFrame) throw new IOException("bad frame length");
            return rx.Open(Kdf.Nonce(rxN++), ReadExact(stream, len));
        }

        static byte[] ReadExact(Stream s, int n)
        {
            byte[] b = new byte[n];
            int got = 0;
            while (got < n)
            {
                int r = s.Read(b, got, n - got);
                if (r <= 0) throw new EndOfStreamException("연결이 끊어졌습니다");
                got += r;
            }
            return b;
        }

        public void Dispose() { lock (sendLock) { tx.Dispose(); rx.Dispose(); } }
    }

    public static class Msg
    {
        public const byte Hello = 1, HelloOk = 2, Enter = 3, Leave = 4, Move = 5, Button = 6,
            Wheel = 7, Key = 8, Clip = 9, Ping = 10, Pong = 11, Return = 12, FileHello = 13, FileOk = 14, TouchReady = 15, Touch = 16, Media = 17, MediaReady = 18,
            FileOffer = 20, FileEntry = 21, FileData = 22, FileEnd = 23, FileAbort = 24, FileStop = 25;
        public const byte Version = 1, CanShareFiles = 1;

        public static byte[] Make(byte type, params byte[][] parts)
        {
            List<byte[]> l = new List<byte[]>();
            l.Add(new byte[] { type });
            l.AddRange(parts);
            return Kdf.Concat(l.ToArray());
        }
        public static byte[] U8(int v) { return new byte[] { (byte)v }; }
        public static byte[] U16(int v) { return new byte[] { (byte)(v >> 8), (byte)v }; }
        public static byte[] U32(uint v) { return new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v }; }
        public static byte[] U64(long v) { return Kdf.Concat(U32((uint)(v >> 32)), U32((uint)v)); }
        public static long GetI64(byte[] b, int o) { return ((long)GetU32(b, o) << 32) | GetU32(b, o + 4); }
        public static int GetU16(byte[] b, int o) { return (b[o] << 8) | b[o + 1]; }
        public static int GetI16(byte[] b, int o) { return (short)GetU16(b, o); }
        public static uint GetU32(byte[] b, int o) { return ((uint)GetU16(b, o) << 16) | (uint)GetU16(b, o + 2); }
    }
}
