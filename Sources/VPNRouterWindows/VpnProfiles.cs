using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Commutator
{
    internal sealed class VpnProfiles
    {
        // Leave room for the line ending and terminator in OpenVPN's 128-byte credential buffer.
        public const int MaxCredentialBytes = 126;
        private const int MaxProfiles = 128;
        private static readonly Regex ManagedId = new Regex(@"\Amanaged-[0-9a-f]{32}\.(ovpn|conf|xray)\z");
        private static readonly Regex RuntimeName = new Regex(@"\Arun-[0-9a-f]{32}\z");
        private static readonly Regex TrustedRemote = new Regex(
            @"^(?<prefix>[ \t]*(?:--)?remote[ \t]+)(?<host>[a-zA-Z0-9._-]+)(?<suffix>[ \t][^\r\n]*)?(?=\r?$)",
            RegexOptions.Multiline | RegexOptions.CultureInvariant);
        private static readonly Regex TrustedRemoteDirective = new Regex(@"^[ \t]*(?:--)?remote[ \t]+",
            RegexOptions.Multiline | RegexOptions.CultureInvariant);
        private const string RuntimeConfigFile = "client.ovpn";
        private const string RuntimeLogFile = "openvpn.log";
        private static readonly string[] RuntimeFiles = { OpenVpnProfile.AuthFile, OpenVpnProfile.KeyFile, RuntimeConfigFile, RuntimeLogFile, XrayTunnel.RuntimeConfigFile };
        private readonly string catalog;

        public VpnProfiles(string catalog)
        {
            this.catalog = catalog;
        }

        public IEnumerable<string> Ids()
        {
            return Directory.EnumerateFiles(catalog, "managed-*")
                .Where(path => (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0)
                .Select(path => IdForFile(Path.GetFileName(path))).Where(id => id != null && ManagedId.IsMatch(id))
                .OrderBy(id => id, StringComparer.Ordinal);
        }

        private static string IdForFile(string name)
        {
            switch (Path.GetExtension(name))
            {
                case ".profile": return Path.ChangeExtension(name, ".ovpn");
                case ".wgprofile": return Path.ChangeExtension(name, ".conf");
                case ".xrayprofile": return Path.ChangeExtension(name, ".xray");
                default: return null;
            }
        }

        public static bool IsWireGuard(string id)
        {
            return id.EndsWith(".conf", StringComparison.Ordinal) && ManagedId.IsMatch(id);
        }

        public static bool IsXray(string id)
        {
            return id.EndsWith(".xray", StringComparison.Ordinal) && ManagedId.IsMatch(id);
        }

        public string Name(string id)
        {
            try { return Read(id).Name; }
            catch (OpenVpnSessionException) { return "Профиль не читается (" + id.Substring("managed-".Length, 8) + ")"; }
        }

        public static string[] Inspect(string source)
        {
            if (XrayProfile.Recognizes(source))
            {
                var profile = XrayProfile.Parse(source);
                return Describe(profile, profile.Name);
            }
            return WireGuardProfile.Recognizes(source) ? Describe(WireGuardProfile.Parse(source), "") :
                Describe(OpenVpnProfile.Parse(source), "", 0);
        }

        public string[] Details(string id)
        {
            var profile = Read(id);
            if (IsXray(id))
                return Describe(XrayProfile.Parse(profile.Source), profile.Name);
            return IsWireGuard(id) ? Describe(WireGuardProfile.Parse(profile.Source), profile.Name) :
                Describe(OpenVpnProfile.Parse(profile.Source), profile.Name, profile.Server);
        }

        public string Import(string name, string source, string server, string username, string password, string keyPassword)
        {
            if (Ids().Count() >= MaxProfiles)
                throw new OpenVpnSessionException("Можно сохранить до 128 профилей VPN.");
            string extension = XrayProfile.Recognizes(source) ? ".xray" : WireGuardProfile.Recognizes(source) ? ".conf" : ".ovpn";
            string id = "managed-" + Guid.NewGuid().ToString("N") + extension;
            Save(id, new SavedProfile { Source = source }, name, server, username, password, keyPassword, replacing: false);
            return id;
        }

        public void Update(string id, string name, string server, string username, string password, string keyPassword)
        {
            Save(id, Read(id), name, server, username, password, keyPassword, replacing: true);
        }

        public void Delete(string id)
        {
            File.Delete(ExistingPath(id));
        }

        public WireGuardProfile ReadWireGuard(string id)
        {
            return WireGuardProfile.Parse(Read(id).Source);
        }

        public XrayProfile ReadXray(string id)
        {
            return XrayProfile.Parse(Read(id).Source);
        }

        public string Prepare(string id, ICollection<string> runtimeDirectories, Func<string, IPAddress[]> resolve)
        {
            IPv4Network[] unused;
            return Prepare(id, runtimeDirectories, resolve, out unused);
        }

        public string Prepare(string id, ICollection<string> runtimeDirectories, Func<string, IPAddress[]> resolve,
            out IPv4Network[] networks)
        {
            var saved = Read(id);
            var profile = OpenVpnProfile.Parse(saved.Source);
            networks = profile.Networks;
            var endpoints = resolve(profile.Servers[saved.Server].Split(' ')[0]);
            string directory = CreateRuntimeDirectory(runtimeDirectories);
            string path = Path.Combine(directory, RuntimeConfigFile);
            File.WriteAllText(path, profile.RuntimeConfig(saved.Server, endpoints), OpenVpnProfile.Utf8);
            if (profile.NeedsLogin)
                File.WriteAllText(Path.Combine(directory, OpenVpnProfile.AuthFile), saved.Username + "\n" + saved.Password + "\n", OpenVpnProfile.Utf8);
            if (profile.NeedsKeyPassword)
                File.WriteAllText(Path.Combine(directory, OpenVpnProfile.KeyFile), saved.KeyPassword + "\n", OpenVpnProfile.Utf8);
            return path;
        }

        public string PrepareTrusted(string path, ICollection<string> runtimeDirectories, Func<string, IPAddress[]> resolve,
            out IPv4Network[] networks)
        {
            networks = Array.Empty<IPv4Network>();
            // Keep advanced administrator configurations intact. For ordinary remote lines, use the same
            // transport path as imported profiles, without changing the trusted file or its working directory.
            if (new FileInfo(path).Length > OpenVpnProfile.MaxBytes)
                return path;
            string source;
            try { source = OpenVpnProfile.ReadSource(path); }
            catch (DecoderFallbackException) { return path; }
            networks = OpenVpnRuleReader.ProfileNetworks(source);
            var remotes = TrustedRemote.Matches(source);
            int remoteCount = TrustedRemoteDirective.Matches(source).Count;
            if (remoteCount == 0 || remotes.Count != remoteCount ||
                source.IndexOf("<connection>", StringComparison.OrdinalIgnoreCase) >= 0 ||
                Regex.IsMatch(source, @"(?m)^[ \t]*(?:--)?config[ \t]+", RegexOptions.CultureInvariant))
            {
                // Preserve connection blocks while recognizing their DNS names through NRPT.
                foreach (string host in remotes.Cast<Match>().Select(match => match.Groups["host"].Value)
                    .Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    try { resolve(host); }
                    catch (OpenVpnSessionException) { /* OpenVPN can pick another configured remote. */ }
                }
                return path;
            }

            string prepared = TrustedRemote.Replace(source, match =>
                string.Join("\n", resolve(match.Groups["host"].Value).Select(endpoint =>
                    match.Groups["prefix"].Value + endpoint + match.Groups["suffix"].Value)));
            string runtime = Path.Combine(CreateRuntimeDirectory(runtimeDirectories), RuntimeConfigFile);
            File.WriteAllText(runtime, prepared, OpenVpnProfile.Utf8);
            return runtime;
        }

        public string CreateRuntimeLog(ICollection<string> runtimeDirectories)
        {
            return Path.Combine(CreateRuntimeDirectory(runtimeDirectories), RuntimeLogFile);
        }

        public string CreateRuntimeDirectory(ICollection<string> runtimeDirectories)
        {
            string directory = Path.Combine(catalog, "run-" + Guid.NewGuid().ToString("N"));
            runtimeDirectories.Add(directory);
            Directory.CreateDirectory(directory);
            return directory;
        }

        public void ClearStaleRuntimeFiles()
        {
            ClearRuntimeDirectories(Directory.GetDirectories(catalog, "run-*").Where(directory =>
                RuntimeName.IsMatch(Path.GetFileName(directory))));
            // Interrupted atomic saves leave only a DPAPI-protected temporary file.
            foreach (string path in Directory.EnumerateFiles(catalog, "managed-*.tmp"))
            {
                string id = IdForFile(Path.GetFileNameWithoutExtension(path));
                if (id != null && ManagedId.IsMatch(id))
                    File.Delete(path);
            }
        }

        public static void ClearRuntimeDirectories(IEnumerable<string> directories)
        {
            bool failed = false;
            foreach (string directory in directories)
            {
                try { ClearRuntimeDirectory(directory); }
                catch (IOException) { failed = true; }
                catch (UnauthorizedAccessException) { failed = true; }
            }
            if (failed)
                throw new OpenVpnSessionException("Не удалось удалить временные файлы профиля VPN. Повторите выключение.");
        }

        private static void ClearRuntimeDirectory(string directory)
        {
            if (!Directory.Exists(directory))
                return;
            if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                throw new IOException();
            bool failed = false;
            foreach (string file in RuntimeFiles)
            {
                try { File.Delete(Path.Combine(directory, file)); }
                catch (IOException) { failed = true; }
                catch (UnauthorizedAccessException) { failed = true; }
            }
            if (failed)
                throw new IOException();
            Directory.Delete(directory);
        }

        private static string[] Describe(OpenVpnProfile profile, string name, int server)
        {
            return new[] { "profile", profile.NeedsLogin ? "1" : "0", profile.NeedsKeyPassword ? "1" : "0", name }
                .Concat(profile.Servers).Concat(new[] { server.ToString(CultureInfo.InvariantCulture) }).ToArray();
        }

        private static string[] Describe(WireGuardProfile profile, string name)
        {
            return new[] { "wireguard-profile", "0", "0", name, profile.Protocol, profile.Endpoint };
        }

        private static string[] Describe(XrayProfile profile, string name)
        {
            return new[] { "xray-profile", "0", "0", name, profile.Protocol, profile.Endpoint };
        }

        private void Save(string id, SavedProfile saved, string name, string server, string username, string password,
            string keyPassword, bool replacing)
        {
            saved.Name = name.Trim();
            if (saved.Name.Length == 0 || saved.Name.Length > 80 || saved.Name.Any(char.IsControl))
                throw new OpenVpnSessionException("Укажите название профиля длиной до 80 символов.");
            if (IsXray(id))
            {
                XrayProfile.Parse(saved.Source);
                saved.Source = saved.Source.Trim();
                saved.Username = saved.Password = saved.KeyPassword = "";
            }
            else if (IsWireGuard(id))
            {
                saved.Source = WireGuardProfile.Parse(saved.Source).Source;
                saved.Username = saved.Password = saved.KeyPassword = "";
            }
            else
            {
                var profile = OpenVpnProfile.Parse(saved.Source);
                if (!int.TryParse(server, NumberStyles.None, CultureInfo.InvariantCulture, out saved.Server) ||
                    saved.Server >= profile.Servers.Length)
                    throw new OpenVpnSessionException("Выберите сервер OpenVPN из списка.");
                saved.Username = profile.NeedsLogin ? Credential(username, saved.Username, "логин") : "";
                saved.Password = profile.NeedsLogin ? Credential(password, saved.Password, "пароль учётной записи") : "";
                saved.KeyPassword = profile.NeedsKeyPassword ? Credential(keyPassword, saved.KeyPassword, "пароль ключа") : "";
            }

            string target = PathFor(id), temporary = target + ".tmp";
            byte[] data;
            using (var buffer = new MemoryStream())
            using (var writer = new BinaryWriter(buffer, OpenVpnProfile.Utf8))
            {
                writer.Write(saved.Name);
                writer.Write(saved.Server);
                writer.Write(saved.Username);
                writer.Write(saved.Password);
                writer.Write(saved.KeyPassword);
                writer.Write(saved.Source);
                data = buffer.ToArray();
                Array.Clear(buffer.GetBuffer(), 0, (int)buffer.Length);
            }
            try
            {
                byte[] encrypted = ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    stream.Write(encrypted, 0, encrypted.Length);
                    stream.Flush(true);
                }
                AtomicFile.Commit(temporary, target, replacing);
            }
            finally
            {
                Array.Clear(data, 0, data.Length);
                File.Delete(temporary);
            }
        }

        private static string Credential(string input, string previous, string label)
        {
            string value = input.Length == 0 ? previous : input;
            if (string.IsNullOrEmpty(value) || value.Any(char.IsControl) || OpenVpnProfile.Utf8.GetByteCount(value) > MaxCredentialBytes)
                throw new OpenVpnSessionException("Введите " + label + " OpenVPN (до " + MaxCredentialBytes + " байт, без управляющих символов).");
            return value;
        }

        private SavedProfile Read(string id)
        {
            try
            {
                byte[] encrypted = File.ReadAllBytes(ExistingPath(id));
                byte[] data = ProtectedData.Unprotect(encrypted, null, DataProtectionScope.CurrentUser);
                try
                {
                    using (var buffer = new MemoryStream(data))
                    using (var reader = new BinaryReader(buffer, OpenVpnProfile.Utf8))
                        return new SavedProfile
                        {
                            Name = reader.ReadString(), Server = reader.ReadInt32(), Username = reader.ReadString(),
                            Password = reader.ReadString(), KeyPassword = reader.ReadString(), Source = reader.ReadString()
                        };
                }
                finally { Array.Clear(data, 0, data.Length); }
            }
            catch (CryptographicException) { throw Unreadable(); }
            catch (IOException) { throw Unreadable(); }
        }

        private static OpenVpnSessionException Unreadable()
        {
            return new OpenVpnSessionException("Не удалось прочитать сохранённый профиль VPN.");
        }

        private string ExistingPath(string id)
        {
            string path = PathFor(id);
            if (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new OpenVpnSessionException("Сохранённый профиль VPN отсутствует.");
            return path;
        }

        private string PathFor(string id)
        {
            if (!ManagedId.IsMatch(id))
                throw new OpenVpnSessionException("Изменить можно только профиль, импортированный через окно Коммутатора.");
            string extension = IsXray(id) ? ".xrayprofile" : IsWireGuard(id) ? ".wgprofile" : ".profile";
            return Path.Combine(catalog, Path.ChangeExtension(id, extension));
        }

        private sealed class SavedProfile
        {
            public string Name, Source, Username, Password, KeyPassword;
            public int Server;
        }
    }
}
