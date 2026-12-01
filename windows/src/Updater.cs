using System;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace KeyBridge
{
    // Finds a newer release on GitHub and, when the user says so, swaps it in for this program.
    public static class Updater
    {
        public const string Page = "https://github.com/alpha216/keybridge/releases/latest";
        public const string Api = "https://api.github.com/repos/alpha216/keybridge/releases/latest";
        const string Files = "https://github.com/alpha216/keybridge/releases/download/v";
        const string Asset = "KeyBridge.exe", Sums = "SHA256SUMS", Signature = "SHA256SUMS.sig";
        // Public half of the certificate that releases are signed with.
        const string Modulus = "mDBBxWforB4WBrrgWFzSnYuuPsDsc6YhGTkGwAlmwknXXZ0iVMv9W8V4zZQiESXNEQuITMtpbQZLHYo0kR2aW4DWVVvyPBJiG8uQSLcupOz2LQedWXyuxTc5al7wPZMaqSc9CiVAnfYZu99A5F4D9wuDuNvLjicg288AOWpoA9ophA+jiWb6nLoyV2nXQ9MDnfmHhVh9IuC7w40MeDOXfD7dmuIWnqwXuoFooVidm2d+GqQ1oF4UeIsldZuLXUHFHkzLTI0a7WsZomoRddNyXPbaN1aK7ausDi0iGueq6NvAhm6T3t87xKwwcnBn1HLxm8QREY2hLsi3rqexCIX3pl3NHTd9mPFPtJrOwNufOQJ2C/i8P0NJnWoKS3QM8CTeXW/J8SbdH0AfUlrnKKKqPyAd6HPxcB0ORRWmSYoUb8AYfyzxGKcuBaYZSgXWeg1i9mzHg96hmpWEyDNpsGXfCNchMzZHwWSmhKcT7kCt2ZdDPU/VAFCCPyxRxPlDnMJr";
        const int Limit = 100 * 1024 * 1024;

        public static string Installed { get { return Short(Assembly.GetExecutingAssembly().GetName().Version); } }

        public static string Short(Version v) { return v.Major + "." + v.Minor + "." + Math.Max(v.Build, 0); }

        // null when the answer does not hold a plain version.
        public static string VersionFrom(string json)
        {
            Match m = Regex.Match(json, "\"tag_name\"\\s*:\\s*\"v([0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4})\"");
            return m.Success ? m.Groups[1].Value : null;
        }

        public static bool IsNewer(string a, string b) { return new Version(a) > new Version(b); }

        // Lines as sha256sum writes them.
        public static string Digest(string name, string list)
        {
            foreach (string line in list.Split('\n'))
            {
                Match m = Regex.Match(line.Trim(), "^([0-9a-fA-F]{64}) [ *](.+)$");
                if (m.Success && m.Groups[2].Value == name) return m.Groups[1].Value.ToLowerInvariant();
            }
            return null;
        }

        public static byte[] Download(string url)
        {
            ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072;      // TLS 1.2
            HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url);
            r.UserAgent = "KeyBridge";
            r.Timeout = r.ReadWriteTimeout = 60000;
            using (WebResponse a = r.GetResponse())
            using (Stream s = a.GetResponseStream())
            using (MemoryStream m = new MemoryStream())
            {
                byte[] b = new byte[65536];
                int n;
                while ((n = s.Read(b, 0, b.Length)) > 0)
                {
                    m.Write(b, 0, n);
                    if (m.Length > Limit) throw new IOException("too big");
                }
                return m.ToArray();
            }
        }

        // RSA, SHA-256, PKCS#1 v1.5 over the list of digests.
        public static bool Signed(byte[] data, byte[] signature)
        {
            return Verify("<RSAKeyValue><Modulus>" + Modulus + "</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>", data, signature);
        }

        public static bool Verify(string publicKey, byte[] data, byte[] signature)
        {
            using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider())
            {
                rsa.PersistKeyInCsp = false;
                rsa.FromXmlString(publicKey);
                return rsa.VerifyData(data, "SHA256", signature);
            }
        }

        // For the installer: is this file exactly what was released under its version?
        public static bool IsRelease(byte[] file, string version)
        {
            byte[] list = Download(Files + version + "/" + Sums);
            if (!Signed(list, Download(Files + version + "/" + Signature))) return false;
            using (SHA256 s = SHA256.Create()) return Digest(Asset, Encoding.UTF8.GetString(list)) == Hex(s.ComputeHash(file));
        }

        static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }

        // Throws with a reason the user can read. get, versionOf and signed are only different in tests.
        public static void Install(string version, string exe, string installed, Func<string, byte[]> get, Func<string, string> versionOf,
            Func<byte[], byte[], bool> signed)
        {
            if (!IsNewer(version, installed)) throw new IOException("더 새로운 버전이 아닙니다");
            byte[] list = get(Files + version + "/" + Sums);
            if (!signed(list, get(Files + version + "/" + Signature))) throw new IOException("릴리스 서명이 올바르지 않습니다");
            string wanted = Digest(Asset, Encoding.UTF8.GetString(list));
            if (wanted == null) throw new IOException("릴리스에 검사값이 없습니다");
            byte[] data = get(Files + version + "/" + Asset);
            using (SHA256 s = SHA256.Create())
                if (Hex(s.ComputeHash(data)) != wanted) throw new IOException("받은 파일이 손상됐습니다");
            string fresh = exe + ".new", old = exe + ".old-" + Guid.NewGuid().ToString("N");     // an earlier one may still be running
            File.WriteAllBytes(fresh, data);
            try
            {
                if (versionOf(fresh) != version) throw new IOException("받은 프로그램의 버전이 다릅니다");
                File.Move(exe, old);                 // a running program can be renamed, not overwritten
                try { File.Move(fresh, exe); }
                catch (Exception) { File.Move(old, exe); throw; }
            }
            catch (Exception) { try { File.Delete(fresh); } catch (IOException) { } throw; }
        }

        public static string FileVersion(string path) { return Short(AssemblyName.GetAssemblyName(path).Version); }

        // After a restart.
        public static void CleanUp(string exe)
        {
            for (int i = 0; i < 20; i++)
            {
                bool left = false;
                foreach (string f in Directory.GetFiles(Path.GetDirectoryName(Path.GetFullPath(exe)), Path.GetFileName(exe) + ".old*"))
                {
                    try { File.Delete(f); }
                    catch (IOException) { left = true; }
                    catch (UnauthorizedAccessException) { left = true; }
                }
                if (!left) return;
                System.Threading.Thread.Sleep(250);
            }
        }
    }
}
