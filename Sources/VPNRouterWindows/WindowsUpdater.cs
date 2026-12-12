using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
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
        // The release's description, for «Что нового».
        public readonly string Notes;

        private WindowsRelease(Version version, Uri download, long length, string sha256, string notes)
        {
            Version = version;
            Download = download;
            Length = length;
            Sha256 = sha256;
            Notes = notes;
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
                    result = new WindowsRelease(version, new Uri(expected), asset.size, asset.digest.Substring(7),
                        (release.body ?? "").Trim());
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
            public string body { get; set; }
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

    // «Удалить Коммутатор…»: the standard uninstaller of this installed copy, as Windows Settings
    // starts it. Inno writes unins000.exe at install time, so it carries no Authenticode signature
    // of its own: trust comes from the HKLM record and from a file and folder only administrators
    // can change, otherwise an operator could swap what UAC runs elevated.
    internal static class WindowsUninstaller
    {
        private const string PackageKey = @"SOFTWARE\Commutator";
        private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Commutator_is1";

        internal static string Find(string command, string installLocation, string baseDirectory, string programFiles)
        {
            if (String.IsNullOrWhiteSpace(command) || String.IsNullOrEmpty(installLocation) ||
                !String.Equals(installLocation.TrimEnd('\\'), baseDirectory.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                return null;
            string expected = Path.Combine(programFiles, "Commutator Uninstall", "unins000.exe");
            string quoted = "\"" + expected + "\"";
            return new[] { expected, quoted, quoted + " /SILENT /NORESTART /CONFIRM=1" }
                .Contains(command.Trim(), StringComparer.OrdinalIgnoreCase) ? expected : null;
        }

        // Null for a copy the package did not install, such as the stand's ZIP.
        internal static string Installed()
        {
            try
            {
                using (var package = Registry.LocalMachine.OpenSubKey(PackageKey))
                using (var record = Registry.LocalMachine.OpenSubKey(UninstallKey))
                {
                    if (package == null || record == null)
                        return null;
                    string path = Find(record.GetValue("UninstallString") as string, package.GetValue("InstallLocation") as string,
                        AppDomain.CurrentDomain.BaseDirectory,
                        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
                    return path != null && File.Exists(path) && AdministratorsOnly(path) &&
                        AdministratorsOnly(Path.GetDirectoryName(path)) ? path : null;
                }
            }
            catch (System.Security.SecurityException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        // No one but SYSTEM, TrustedInstaller and Administrators may write, delete or re-permit it.
        internal static bool AdministratorsOnly(string path)
        {
            const FileSystemRights changing = FileSystemRights.WriteData | FileSystemRights.AppendData |
                FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            var trusted = new[]
            {
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
            };
            FileSystemSecurity security = Directory.Exists(path)
                ? (FileSystemSecurity)Directory.GetAccessControl(path) : File.GetAccessControl(path);
            var owner = security.GetOwner(typeof(SecurityIdentifier));
            if (!trusted.Contains(owner))
                return false;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                // An inherit-only entry such as CREATOR OWNER does not apply to this object itself.
                if (rule.AccessControlType == AccessControlType.Allow &&
                    (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                    (rule.FileSystemRights & changing) != 0 && !trusted.Contains(rule.IdentityReference))
                    return false;
            }
            return true;
        }

        internal const string Question = "Удалить Коммутатор?";
        internal const string Consequences = "VPN отключится. Мастер удалит приложение и системную службу.\n\n" +
            "Вы потеряете профили VPN, сохранённые пароли, настройки и правила маршрутизации на этом компьютере.\n\n" +
            "Отменить удаление после запуска нельзя.";

        internal static Form Confirmation(string directory)
        {
            var dialog = new Form {
                Text = "Удаление — Коммутатор", FormBorderStyle = FormBorderStyle.FixedDialog,
                StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false,
                Font = SystemFonts.MessageBoxFont, AutoScaleMode = AutoScaleMode.Dpi,
                AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink
            };
            dialog.SuspendLayout();
            var layout = new TableLayoutPanel { AutoSize = true, ColumnCount = 2, RowCount = 2, Margin = Padding.Empty };
            var message = new TableLayoutPanel { AutoSize = true, Padding = new Padding(12, 16, 12, 16), ColumnCount = 1 };
            message.Controls.Add(new Label { AutoSize = true, Text = Question, Margin = new Padding(3, 0, 3, 20),
                Font = new Font(dialog.Font.FontFamily, dialog.Font.Size * 1.55f, FontStyle.Bold) });
            message.Controls.Add(new Label { AutoSize = true, MaximumSize = new Size(365, 0), Text = Consequences });
            layout.Controls.Add(message, 1, 0);
            // Older uninstallers have no wizard artwork. The warning must still be usable.
            bool dark = !SystemInformation.HighContrast && Object.Equals(Registry.GetValue(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1), 0);
            if (dark) { dialog.BackColor = Color.FromArgb(32, 32, 32); dialog.ForeColor = Color.White; }
            string image = Path.Combine(directory, dark ? "WizardDark-430.png" : "WizardLight-430.png");
            try
            {
                if (File.Exists(image))
                {
                    using (var source = Image.FromFile(image))
                    {
                        var picture = new Bitmap(source);
                        dialog.Disposed += delegate { picture.Dispose(); };
                        layout.Controls.Add(new PictureBox { Image = picture, Size = new Size(202, 387),
                            SizeMode = PictureBoxSizeMode.StretchImage, Margin = Padding.Empty }, 0, 0);
                    }
                }
            }
            catch (IOException) { }
            catch (ArgumentException) { }
            catch (OutOfMemoryException) { } // GDI+ reports invalid images this way.
            var actions = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true,
                Dock = DockStyle.Fill, Padding = new Padding(9) };
            var cancel = new Button { Text = "Отмена", DialogResult = DialogResult.Cancel, FlatStyle = FlatStyle.System, AutoSize = true, TabIndex = 0 };
            var remove = new Button { Text = "Удалить", DialogResult = DialogResult.OK, FlatStyle = FlatStyle.System, AutoSize = true, TabIndex = 1 };
            actions.Controls.AddRange(new Control[] { cancel, remove });
            layout.Controls.Add(actions, 0, 1);
            layout.SetColumnSpan(actions, 2);
            dialog.Controls.Add(layout);
            dialog.AcceptButton = dialog.CancelButton = cancel;
            dialog.ActiveControl = cancel;
            dialog.AutoScaleDimensions = new SizeF(96, 96);
            dialog.ResumeLayout(true);
            return dialog;
        }

        // True once the uninstaller runs: the window quits so its files can go.
        public static bool Start(IWin32Window owner)
        {
            string path = Installed();
            if (path == null)
                throw new OpenVpnSessionException("Удалить из окна можно копию, установленную пакетом. Откройте «Параметры» → «Приложения».");
            using (var dialog = Confirmation(Path.GetDirectoryName(path)))
                if (dialog.ShowDialog(owner) != DialogResult.OK)
                    return false;
            // The question was asked here: the uninstaller shows only its progress.
            var start = new ProcessStartInfo(path, "/SILENT") { UseShellExecute = true, Verb = "runas" };
            try
            {
                using (var uninstaller = Process.Start(start))
                    return uninstaller != null;
            }
            catch (Win32Exception error)
            {
                if (error.NativeErrorCode != 1223)
                    throw new OpenVpnSessionException("Не удалось запустить удаление. Откройте «Параметры» → «Приложения».");
                return false;
            }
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
            public bool notes { get; set; }
        }

        public Status Current(string message)
        {
            return new Status { message = message, can_download = release != null && downloaded == null,
                can_install = downloaded != null, version = release == null ? "" : DisplayVersion, notes = release != null };
        }

        // «Что нового в версии N», as AppModel.showReleaseNotes words it. Long notes are cut: a
        // message box does not scroll.
        public Tuple<string, string> ReleaseNotes()
        {
            if (release == null)
                throw new OpenVpnSessionException("Сначала проверьте наличие обновления.");
            return Notes(DisplayVersion, release.Notes);
        }

        internal static Tuple<string, string> Notes(string version, string notes)
        {
            string text = String.IsNullOrWhiteSpace(notes) ? "Описания нет." :
                notes.Length > 3000 ? notes.Substring(0, 3000).TrimEnd() + "…" : notes;
            return Tuple.Create("Что нового в версии " + version, text);
        }

        // What installing asks first, as AppModel.installUpdate: only while VPN is on, since the
        // install turns it off for up to a minute and the service turns it back on afterwards.
        internal static Tuple<string, string> InstallQuestion(bool routing)
        {
            return routing ? Tuple.Create("Выключить VPN и обновить?",
                "На время обновления трафик пойдёт без туннелей, обычно это до минуты. После перезапуска Коммутатор включит VPN снова.")
                : null;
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

        public bool Install(IWin32Window owner, int parentId, bool routing)
        {
            if (downloaded == null)
                throw new OpenVpnSessionException("Сначала скачайте обновление.");
            var question = InstallQuestion(routing);
            if (question != null && MessageBox.Show(owner, question.Item1 + "\n\n" + question.Item2, "Коммутатор",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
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
