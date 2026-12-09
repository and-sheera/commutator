using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Commutator
{
    internal sealed class WindowsRelease
    {
        internal const string Repository = "and-sheera/commutator";
        internal const string PackageName = "Commutator-Setup-x64.exe";
        internal const long MaxPackageBytes = 256L * 1024 * 1024;
        public readonly Version Version;
        public readonly Uri Download;
        public readonly long Length;
        public readonly string Sha256;

        private WindowsRelease(Version version, Uri download, long length, string sha256)
        {
            Version = version;
            Download = download;
            Length = length;
            Sha256 = sha256;
        }

        internal static Version Normalize(Version version)
        {
            return new Version(version.Major, version.Minor, Math.Max(version.Build, 0), Math.Max(version.Revision, 0));
        }

        public static WindowsRelease Find(string json, Version installed)
        {
            var releases = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 }.Deserialize<Release[]>(json);
            Version newest = Normalize(installed);
            WindowsRelease result = null;
            foreach (var release in releases)
            {
                string tag = release.tag_name ?? "";
                Version version;
                if (release.draft || release.prerelease || release.assets == null ||
                    !Regex.IsMatch(tag, @"\Av?[0-9]+(?:\.[0-9]+){1,3}\z") ||
                    !Version.TryParse(tag.TrimStart('v'), out version))
                    continue;
                version = Normalize(version);
                if (!RoutingCore.IsNewer(tag, newest.ToString()))
                    continue;
                string expected = "https://github.com/" + Repository + "/releases/download/" + tag + "/" + PackageName;
                foreach (var asset in release.assets)
                {
                    if (asset.name != PackageName || asset.browser_download_url != expected ||
                        asset.size <= 0 || asset.size > MaxPackageBytes ||
                        !Regex.IsMatch(asset.digest ?? "", @"\Asha256:[a-f0-9]{64}\z"))
                        continue;
                    newest = version;
                    result = new WindowsRelease(version, new Uri(expected), asset.size, asset.digest.Substring(7));
                    break;
                }
            }
            return result;
        }

        private sealed class Release
        {
            public string tag_name { get; set; }
            public bool draft { get; set; }
            public bool prerelease { get; set; }
            public Asset[] assets { get; set; }
        }

        private sealed class Asset
        {
            public string name { get; set; }
            public string browser_download_url { get; set; }
            public long size { get; set; }
            public string digest { get; set; }
        }
    }

    // Updates run in the interactive client. Only the installed maintenance script runs elevated.
    internal sealed class WindowsUpdater
    {
        private const string PackageKey = @"SOFTWARE\Commutator";
        private readonly Version installed = Assembly.GetExecutingAssembly().GetName().Version;
        private WindowsRelease release;
        private string downloaded;

        internal sealed class Status
        {
            public string message { get; set; }
            public bool can_download { get; set; }
            public bool can_install { get; set; }
            // The release found, for «Доступна версия» in the window's title bar.
            public string version { get; set; }
        }

        public Status Current(string message)
        {
            return new Status { message = message, can_download = release != null && downloaded == null,
                can_install = downloaded != null, version = release == null ? "" : DisplayVersion };
        }

        public string Check()
        {
            release = null;
            downloaded = null;
            using (var record = Registry.LocalMachine.OpenSubKey(PackageKey))
            {
                Version version;
                if (record == null ||
                    !String.Equals(record.GetValue("InstallLocation") as string,
                        AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) ||
                    !Version.TryParse(record.GetValue("DisplayVersion") as string, out version) ||
                    WindowsRelease.Normalize(version) != installed)
                    return "Обновление из окна доступно для установки из официального пакета Windows.";
                if (String.IsNullOrEmpty(record.GetValue("UpdatePublisher") as string))
                    return "Для обновления из окна сначала установите подписанный пакет Коммутатора.";
            }
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            using (var data = new MemoryStream())
            {
                var endpoint = new Uri("https://api.github.com/repos/" + WindowsRelease.Repository + "/releases?per_page=30");
                Receive(endpoint, data, 8 * 1024 * 1024, TimeSpan.FromSeconds(30), package: false);
                release = WindowsRelease.Find(Encoding.UTF8.GetString(data.ToArray()), installed);
            }
            return release == null ? "Более новой версии для Windows нет." :
                "Доступна версия " + DisplayVersion + ".";
        }

        public string Download()
        {
            if (release == null)
                throw new OpenVpnSessionException("Сначала проверьте наличие обновления.");
            downloaded = null;
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Commutator", "Updates");
            Directory.CreateDirectory(directory);
            string final = Path.Combine(directory, WindowsRelease.PackageName);
            string temporary = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".exe");
            try
            {
                using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
                using (var sha = SHA256.Create())
                {
                    Receive(release.Download, file, release.Length, TimeSpan.FromMinutes(10), package: true);
                    file.Position = 0;
                    string digest = BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "");
                    if (file.Length != release.Length || !String.Equals(digest, release.Sha256, StringComparison.OrdinalIgnoreCase))
                        throw new OpenVpnSessionException("Загруженный пакет повреждён. Скачайте его заново.");
                }
                // Antivirus scans a new executable longer than a small settings file; the user already waits for the download.
                AtomicFile.Commit(temporary, final, File.Exists(final), TimeSpan.FromSeconds(10));
                // UAC can run the installer as a different administrator.
                var access = File.GetAccessControl(final);
                access.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    FileSystemRights.Read, AccessControlType.Allow));
                File.SetAccessControl(final, access);
                Verify(final);
                downloaded = final;
                return "Пакет версии " + DisplayVersion + " готов к установке.";
            }
            finally { File.Delete(temporary); }
        }

        public bool Install(IWin32Window owner, int parentId)
        {
            if (downloaded == null)
                throw new OpenVpnSessionException("Сначала скачайте обновление.");
            if (MessageBox.Show(owner, "Установить версию " + DisplayVersion +
                "? Окно закроется, а маршрутизация на время обновления остановится.",
                "Обновление Коммутатора", MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return false;
            using (var current = Process.GetCurrentProcess())
            {
                string arguments = "-ApplyUpdate" + PackageArguments(downloaded) +
                    " -DesktopProcess " + parentId +
                    " -ClientProcess " + current.Id;
                var start = Maintenance(arguments);
                start.UseShellExecute = true;
                start.Verb = "runas";
                try
                {
                    using (var installer = Process.Start(start))
                        return installer != null;
                }
                catch (Win32Exception error)
                {
                    if (error.NativeErrorCode != 1223)
                        throw;
                    return false;
                }
            }
        }

        private string DisplayVersion { get { return release.Version.ToString(release.Version.Revision == 0 ? 3 : 4); } }

        private string PackageArguments(string path)
        {
            return " -UpdatePath \"" + path + "\" -UpdateVersion " + release.Version.ToString(4);
        }

        private static ProcessStartInfo Maintenance(string arguments)
        {
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Commutator Maintenance");
            return new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-WindowStyle Hidden -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" +
                Path.Combine(directory, "windows-package.ps1") + "\" " + arguments)
            {
                WorkingDirectory = directory, WindowStyle = ProcessWindowStyle.Hidden
            };
        }

        private void Verify(string path)
        {
            var start = Maintenance("-VerifyUpdate" + PackageArguments(path));
            start.UseShellExecute = false;
            start.CreateNoWindow = true;
            using (var verifier = Process.Start(start))
            {
                if (!verifier.WaitForExit(60000))
                {
                    verifier.Kill();
                    throw new OpenVpnSessionException("Проверка подписи пакета не завершилась. Повторите загрузку.");
                }
                if (verifier.ExitCode != 0)
                    throw new OpenVpnSessionException("Не удалось подтвердить подпись издателя или версию пакета.");
            }
        }

        private static void Receive(Uri uri, Stream output, long limit, TimeSpan timeout, bool package)
        {
            var deadline = Stopwatch.StartNew();
            for (int redirects = 0; redirects < 5; redirects++)
            {
                int remaining = (int)(timeout - deadline.Elapsed).TotalMilliseconds;
                if (remaining <= 0)
                    break;
                var request = (HttpWebRequest)WebRequest.Create(uri);
                request.AllowAutoRedirect = false;
                request.UserAgent = "Commutator-Windows";
                request.Accept = package ? "application/octet-stream" : "application/vnd.github+json";
                request.Timeout = request.ReadWriteTimeout = Math.Min(remaining, 30000);
                using (var timer = new System.Threading.Timer(_ => request.Abort(), null, remaining, Timeout.Infinite))
                using (var response = (HttpWebResponse)request.GetResponse())
                {
                    if (package && (int)response.StatusCode >= 300 && (int)response.StatusCode < 400)
                    {
                        Uri next;
                        if (!Uri.TryCreate(uri, response.Headers[HttpResponseHeader.Location], out next) ||
                            next.Scheme != Uri.UriSchemeHttps || !next.IsDefaultPort ||
                            (next.Host != "release-assets.githubusercontent.com" && next.Host != "objects.githubusercontent.com"))
                            throw new IOException("Unexpected redirect for the Windows package.");
                        uri = next;
                        continue;
                    }
                    if (response.StatusCode != HttpStatusCode.OK || response.ContentLength > limit)
                        throw new IOException("Unexpected response for the Windows update.");
                    using (var input = response.GetResponseStream())
                    {
                        byte[] buffer = new byte[65536];
                        int count;
                        while ((count = input.Read(buffer, 0, buffer.Length)) != 0)
                        {
                            if (output.Length + count > limit)
                                throw new IOException("The Windows update exceeded its size limit.");
                            output.Write(buffer, 0, count);
                        }
                    }
                    return;
                }
            }
            throw new IOException("The Windows update request did not complete.");
        }
    }
}
