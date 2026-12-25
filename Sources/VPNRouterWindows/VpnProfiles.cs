using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace Commutator
{
    internal sealed class VpnProfiles
    {
        // Leave room for the line ending and terminator in OpenVPN's 128-byte credential buffer.
        public const int MaxCredentialBytes = 126;
        private const int MaxProfiles = 128;
        private static readonly Regex ManagedId = new Regex(@"\Amanaged-[0-9a-f]{32}\.(ovpn|conf|xray|xsub)\z");
        private static readonly Regex SubscriptionServerId = new Regex(@"\A(managed-[0-9a-f]{32})-([0-9a-f]{32})\.xray\z");
        private static readonly Regex RuntimeName = new Regex(@"\Arun-[0-9a-f]{32}\z");
#if MIHOMO_TEST
        private static readonly Regex TrustedRemote = new Regex(
            @"^(?<prefix>[ \t]*(?:--)?remote[ \t]+)(?<host>[a-zA-Z0-9._-]+)(?<suffix>[ \t][^\r\n]*)?(?=\r?$)",
            RegexOptions.Multiline | RegexOptions.CultureInvariant);
        private static readonly Regex TrustedRemoteDirective = new Regex(@"^[ \t]*(?:--)?remote[ \t]+",
            RegexOptions.Multiline | RegexOptions.CultureInvariant);
        private static readonly Regex SingleConnection = new Regex(
            @"^[ \t]*<connection>[ \t]*\r?\n[ \t]*(?:--)?remote[ \t]+[^\r\n]+\r?\n[ \t]*</connection>[ \t]*\r?$",
            RegexOptions.Multiline | RegexOptions.CultureInvariant);
#endif
        private const string RuntimeConfigFile = "client.ovpn";
        private const string RuntimeLogFile = "openvpn.log";
        internal const string RuntimeStatusFile = "openvpn.status";
        internal const string XrayRuntimeConfigFile = "xray.json";
        private static readonly string[] RuntimeFiles = { OpenVpnProfile.AuthFile, OpenVpnProfile.KeyFile, RuntimeConfigFile, RuntimeLogFile, RuntimeStatusFile,
            OpenVpnTapDns.FileName, OpenVpnTapDns.FileName + ".tmp", XrayRuntimeConfigFile,
            "sing-box.exe", "libcronet.dll", "sing-box.json",
            "mihomo.exe", "mihomo.json", "work-routes.txt", "work-routes.tmp", "work-domains.txt", "work-domains.tmp", "cache.db", "cache.db.tmp" };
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
                case ".xsubprofile": return Path.ChangeExtension(name, ".xsub");
                default: return null;
            }
        }

        public static bool IsWireGuard(string id)
        {
            return id.EndsWith(".conf", StringComparison.Ordinal) && ManagedId.IsMatch(id);
        }

        public static bool IsXray(string id)
        {
            return (id.EndsWith(".xray", StringComparison.Ordinal) && ManagedId.IsMatch(id)) || SubscriptionServerId.IsMatch(id);
        }

        public static bool IsSubscription(string id)
        {
            return id.EndsWith(".xsub", StringComparison.Ordinal) && ManagedId.IsMatch(id);
        }

        public static bool IsSubscriptionServer(string id)
        {
            return SubscriptionServerId.IsMatch(id);
        }

        public static string ServerId(string subscriptionId, string serverKey)
        {
            return Path.GetFileNameWithoutExtension(subscriptionId) + "-" + serverKey + ".xray";
        }

        public static bool BelongsToSubscription(string serverId, string subscriptionId)
        {
            var match = SubscriptionServerId.Match(serverId.ToLowerInvariant());
            return match.Success && match.Groups[1].Value + ".xsub" == subscriptionId;
        }

        public string Name(string id)
        {
            try { return Read(id, nameOnly: true).Name; }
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
            if (IsSubscription(id))
                throw new OpenVpnSessionException("Откройте настройки подписки Xray.");
            var profile = Read(id);
            if (IsXray(id))
                return Describe(XrayProfile.Parse(profile.Source), profile.Name);
            return IsWireGuard(id) ? Describe(WireGuardProfile.Parse(profile.Source), profile.Name) :
                Describe(OpenVpnProfile.Parse(profile.Source), profile.Name, profile.Server);
        }

        // Whether a login is stored, never the login itself: the operator learns only what to ask for.
        public string[] LoginState(string id)
        {
            if (IsSubscription(id) || IsXray(id) || IsWireGuard(id))
                return new[] { "login", "0", "0", "0" };
            var saved = Read(id);
            return new[] { "login", saved.Username.Length > 0 ? "1" : "0", saved.Password.Length > 0 ? "1" : "0",
                saved.KeyPassword.Length > 0 ? "1" : "0" };
        }

        public string Import(string name, string source, string server, string username, string password, string keyPassword)
        {
            CheckCapacity();
            string extension = XrayProfile.Recognizes(source) ? ".xray" : WireGuardProfile.Recognizes(source) ? ".conf" : ".ovpn";
            string id = "managed-" + Guid.NewGuid().ToString("N") + extension;
            Save(id, new SavedProfile { Source = source }, name, server, username, password, keyPassword, replacing: false);
            return id;
        }

        public void Update(string id, string name, string server, string username, string password, string keyPassword)
        {
            if (IsSubscription(id))
                throw new OpenVpnSessionException("Откройте настройки подписки Xray.");
            Save(id, Read(id), name, server, username, password, keyPassword, replacing: true);
        }

        public void Delete(string id)
        {
            File.Delete(ExistingPath(id));
        }

        /// <summary>
        /// «Заменить профиль…»: a new text for the same VPN, checked as an import. The name, the
        /// login and the directions stay; so does the server tried first while the new profile has it.
        /// </summary>
        public void Replace(string id, string source)
        {
            if (IsSubscription(id) || IsXray(id))
                throw new OpenVpnSessionException("Xray меняется только новой ссылкой: добавьте её как новый VPN.");
            source = source ?? "";
            bool wireGuard = WireGuardProfile.Recognizes(source);
            if (XrayProfile.Recognizes(source) || wireGuard != IsWireGuard(id))
                throw new OpenVpnSessionException(IsWireGuard(id)
                    ? "Вставьте профиль AmneziaWG или WireGuard: файл .conf или ссылку vpn://."
                    : "Вставьте профиль OpenVPN: файл .ovpn.");
            var saved = Read(id);
            int server = 0;
            if (!wireGuard)
            {
                var profile = OpenVpnProfile.Parse(source);
                if (saved.Server < profile.Servers.Length)
                    server = saved.Server;
            }
            saved.Source = source;
            // Empty credentials keep the stored ones, as «Сохранить» on the page does.
            Save(id, saved, saved.Name, server.ToString(CultureInfo.InvariantCulture), "", "", "", replacing: true);
        }

        /// <summary>
        /// What a running tunnel of a saved profile was started with: its server, login and
        /// configuration, not its name. A changed fingerprint means the tunnel must restart.
        /// Trusted files and subscription servers have none here.
        /// </summary>
        public string Fingerprint(string id)
        {
            if (!ManagedId.IsMatch(id) || IsSubscription(id))
                return null;
            try
            {
                var saved = Read(id);
                // Only a digest, kept in the service's memory, so the secrets themselves are not held twice.
                using (var hash = SHA256.Create())
                using (var buffer = new MemoryStream())
                using (var writer = new BinaryWriter(buffer, OpenVpnProfile.Utf8))
                {
                    writer.Write(saved.Server);
                    writer.Write(saved.Username);
                    writer.Write(saved.Password);
                    writer.Write(saved.KeyPassword);
                    writer.Write(saved.Source);
                    string digest = BitConverter.ToString(hash.ComputeHash(buffer.GetBuffer(), 0, (int)buffer.Length));
                    Array.Clear(buffer.GetBuffer(), 0, (int)buffer.Length);
                    return digest;
                }
            }
            catch (OpenVpnSessionException) { return null; }
        }

        /// <summary>
        /// The running tunnels whose saved profile changed since they started. A profile that is
        /// gone keeps its tunnel until the directions drop it.
        /// </summary>
        public static HashSet<string> Changed(IEnumerable<string> running, IDictionary<string, string> started,
            Func<string, string> fingerprint)
        {
            var changed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string profile in running)
            {
                string before;
                if (!started.TryGetValue(profile, out before) || before == null)
                    continue;
                string now = fingerprint(profile);
                if (now != null && now != before)
                    changed.Add(profile);
            }
            return changed;
        }

        public WireGuardProfile ReadWireGuard(string id)
        {
            return WireGuardProfile.Parse(Read(id).Source);
        }

        public XrayProfile ReadXray(string id, IDictionary<string, XraySubscription> subscriptions = null)
        {
            var match = SubscriptionServerId.Match(id);
            if (match.Success)
                return ReadSubscriptionServer(match, subscriptions).ReadProfile();
            return XrayProfile.Parse(Read(id).Source);
        }

        public string ResolveServerId(string id, IDictionary<string, XraySubscription> subscriptions)
        {
            string canonical = id.ToLowerInvariant();
            var match = SubscriptionServerId.Match(canonical);
            if (!match.Success)
                return null;
            ReadSubscriptionServer(match, subscriptions);
            return canonical;
        }

        private XraySubscriptionServer ReadSubscriptionServer(Match match, IDictionary<string, XraySubscription> subscriptions = null)
        {
            string id = match.Groups[1].Value + ".xsub";
            XraySubscription subscription;
            if (subscriptions == null || !subscriptions.TryGetValue(id, out subscription))
            {
                string name;
                subscription = ReadSubscription(id, out name);
                if (subscriptions != null)
                    subscriptions.Add(id, subscription);
            }
            var server = subscription.Snapshot.Servers.FirstOrDefault(item => item.Key == match.Groups[2].Value);
            if (server == null)
                throw new OpenVpnSessionException("Сервер подписки Xray отсутствует.");
            return server;
        }

        public string AddSubscription(string name, string address, string userAgent)
        {
            CheckCapacity();
            var subscription = new XraySubscription
            {
                Address = XraySubscription.HttpsAddress(address.Trim()).AbsoluteUri,
                UserAgent = XraySubscription.ValidateUserAgent(userAgent)
            };
            string id = "managed-" + Guid.NewGuid().ToString("N") + ".xsub";
            SaveSubscription(id, name, subscription, replacing: false);
            return id;
        }

        public XraySubscription ReadSubscription(string id, out string name)
        {
            if (!IsSubscription(id))
                throw new OpenVpnSessionException("Выберите сохранённую подписку Xray.");
            var saved = Read(id);
            name = saved.Name;
            try { return XraySubscriptionSnapshot.Serializer().Deserialize<XraySubscription>(saved.Source); }
            catch (ArgumentException) { throw Unreadable(); }
            catch (InvalidOperationException) { throw Unreadable(); }
        }

        public void SaveSubscription(string id, string name, XraySubscription subscription, bool replacing = true)
        {
            Write(id, new SavedProfile
            {
                Name = ProfileName(name), Source = XraySubscriptionSnapshot.Serializer().Serialize(subscription),
                Username = "", Password = "", KeyPassword = ""
            }, replacing);
        }

        private void CheckCapacity()
        {
            if (Ids().Count() >= MaxProfiles)
                throw new OpenVpnSessionException("Можно сохранить до 128 профилей VPN.");
        }

        public string Prepare(string id, ICollection<string> runtimeDirectories, Func<string, IPAddress[]> resolve,
            out IPv4Network[] networks, out IPAddress[] staticDns, Action<IPAddress> reserve)
        {
            var saved = Read(id);
            var profile = OpenVpnProfile.Parse(saved.Source);
            networks = profile.Networks;
            staticDns = profile.StaticDns;
            // A login left for later stops this profile alone, with words that say where to give it.
            if (profile.NeedsLogin && (saved.Username.Length == 0 || saved.Password.Length == 0))
                throw new OpenVpnSessionException("Укажите логин и пароль OpenVPN «" + saved.Name + "» на странице «VPN».");
            if (profile.NeedsKeyPassword && saved.KeyPassword.Length == 0)
                throw new OpenVpnSessionException("Укажите пароль ключа OpenVPN «" + saved.Name + "» на странице «VPN».");
            var endpoints = ReserveEndpoints(resolve(profile.Servers[saved.Server].Split(' ')[0]), reserve);
            string directory = CreateRuntimeDirectory(runtimeDirectories);
            string path = Path.Combine(directory, RuntimeConfigFile);
            File.WriteAllText(path, profile.RuntimeConfig(saved.Server, endpoints), OpenVpnProfile.Utf8);
            if (profile.NeedsLogin)
                File.WriteAllText(Path.Combine(directory, OpenVpnProfile.AuthFile), saved.Username + "\n" + saved.Password + "\n", OpenVpnProfile.Utf8);
            if (profile.NeedsKeyPassword)
                File.WriteAllText(Path.Combine(directory, OpenVpnProfile.KeyFile), saved.KeyPassword + "\n", OpenVpnProfile.Utf8);
            return path;
        }

        private static IPAddress[] ReserveEndpoints(IPAddress[] endpoints, Action<IPAddress> reserve)
        {
            foreach (var endpoint in endpoints) reserve(endpoint);
            return endpoints;
        }

#if MIHOMO_TEST
        public string PrepareTrusted(string path, ICollection<string> runtimeDirectories, Func<string, IPAddress[]> lookup,
            out IPv4Network[] networks, Action<IPAddress> reserve)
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
            int connection = source.IndexOf("<connection>", StringComparison.OrdinalIgnoreCase);
            bool includes = Regex.IsMatch(source, @"(?m)^[ \t]*(?:--)?config[ \t]+", RegexOptions.CultureInvariant);
            // OpenVPN cannot resolve the name itself until NRPT starts, but NRPT waits
            // for this tunnel. A connection block cannot contain a list of remote lines.
            if (connection >= 0 && !includes && remoteCount == 1 && remotes.Count == 1 &&
                source.LastIndexOf("<connection>", StringComparison.OrdinalIgnoreCase) == connection &&
                SingleConnection.IsMatch(source) && !Regex.IsMatch(source,
                    @"(?m)^[ \t]*(?:--)?(?:http-proxy|socks-proxy|remote-random-hostname)\b", RegexOptions.CultureInvariant))
            {
                var host = remotes[0].Groups["host"];
                IPAddress[] addresses;
                bool pin = false;
                try
                {
                    addresses = lookup(host.Value);
                    pin = addresses.Length == 1 && addresses[0].ToString() != host.Value;
                    ReserveEndpoints(addresses, reserve);
                }
                catch (VpnEndpointDnsException) { throw; }
                catch (VpnEndpointRoutePendingException)
                {
                    // Retry only when the runtime copy needs this exact route.
                    if (pin) throw;
                    return path;
                }
                catch (OpenVpnSessionException) { return path; }
                if (!pin) return path;
                return WriteRuntimeConfig(runtimeDirectories,
                    source.Remove(host.Index, host.Length).Insert(host.Index, addresses[0].ToString()));
            }
            Func<string, IPAddress[]> resolve = name => ReserveEndpoints(lookup(name), reserve);
            if (remoteCount == 0 || remotes.Count != remoteCount || connection >= 0 || includes)
            {
                // Preserve advanced configurations while recognizing their DNS names through NRPT.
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
            return WriteRuntimeConfig(runtimeDirectories, prepared);
        }

        private string WriteRuntimeConfig(ICollection<string> runtimeDirectories, string prepared)
        {
            string runtime = Path.Combine(CreateRuntimeDirectory(runtimeDirectories), RuntimeConfigFile);
            File.WriteAllText(runtime, prepared, OpenVpnProfile.Utf8);
            return runtime;
        }

#endif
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

        public static string OpenVpnStopEvent(string log)
        {
            // The protected log directory survives a service crash and is unique to this tunnel.
            return "Commutator-" + Path.GetFileName(Path.GetDirectoryName(log));
        }

        private static bool TryStopPreviousTunnel(string directory)
        {
            if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                throw new OpenVpnSessionException("Недопустимый временный каталог профиля VPN.");

            string log = Path.Combine(directory, RuntimeLogFile);
            EventWaitHandle exit;
            if (EventWaitHandle.TryOpenExisting(OpenVpnStopEvent(log), out exit))
            {
                using (exit) exit.Set();
                return false;
            }

            // OpenVPN can close the stop event before releasing its log.
            try { File.Delete(log); }
            catch (IOException error)
            {
                const int SharingViolation = unchecked((int)0x80070020);
                if (error.HResult != SharingViolation) throw;
                return false;
            }
            return true;
        }

        public void ClearStaleRuntimeFiles()
        {
            string[] directories = Directory.GetDirectories(catalog, "run-*").Where(directory =>
                RuntimeName.IsMatch(Path.GetFileName(directory))).ToArray();
            // Interactive Service can keep all tunnels alive. Signal them together under one deadline.
            bool privateEngines = File.Exists(Path.Combine(catalog, "private-engines"));
            var pending = directories.ToList();
            var elapsed = Stopwatch.StartNew();
            while (pending.Count != 0)
            {
                pending.RemoveAll(directory => TryStopPreviousTunnel(directory) &&
                    (!privateEngines || OpenVpnTapDns.TryRestore(directory)));
                if (pending.Count == 0) break;
                if (elapsed.ElapsedMilliseconds >= 10000)
                    throw new OpenVpnSessionException("Не удалось дождаться остановки предыдущего подключения OpenVPN.");
                Thread.Sleep(50);
            }
            ClearRuntimeDirectories(directories);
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
            saved.Name = ProfileName(name);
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

            Write(id, saved, replacing);
        }

        private static string ProfileName(string name)
        {
            name = name.Trim();
            if (name.Length == 0 || name.Length > 80 || name.Any(char.IsControl))
                throw new OpenVpnSessionException("Укажите название профиля длиной до 80 символов.");
            return name;
        }

        private void Write(string id, SavedProfile saved, bool replacing)
        {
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
            string value = input.Length == 0 ? previous ?? "" : input;
            // As on the Mac, a login may be given later: the profile is kept, and it does not start until then.
            if (value.Length == 0)
                return "";
            if (value.Any(char.IsControl) || OpenVpnProfile.Utf8.GetByteCount(value) > MaxCredentialBytes)
                throw new OpenVpnSessionException("Введите " + label + " OpenVPN (до " + MaxCredentialBytes + " байт, без управляющих символов).");
            return value;
        }

        private SavedProfile Read(string id, bool nameOnly = false)
        {
            try
            {
                byte[] encrypted;
                using (var stream = new FileStream(ExistingPath(id), FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                using (var reader = new BinaryReader(stream))
                    encrypted = reader.ReadBytes(checked((int)stream.Length));
                byte[] data = ProtectedData.Unprotect(encrypted, null, DataProtectionScope.CurrentUser);
                try
                {
                    using (var buffer = new MemoryStream(data))
                    using (var reader = new BinaryReader(buffer, OpenVpnProfile.Utf8))
                    {
                        string name = reader.ReadString();
                        if (nameOnly)
                            return new SavedProfile { Name = name };
                        return new SavedProfile
                        {
                            Name = name, Server = reader.ReadInt32(), Username = reader.ReadString(),
                            Password = reader.ReadString(), KeyPassword = reader.ReadString(), Source = reader.ReadString()
                        };
                    }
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
            string extension = IsSubscription(id) ? ".xsubprofile" :
                IsXray(id) ? ".xrayprofile" : IsWireGuard(id) ? ".wgprofile" : ".profile";
            return Path.Combine(catalog, Path.ChangeExtension(id, extension));
        }

        private sealed class SavedProfile
        {
            public string Name, Source, Username, Password, KeyPassword;
            public int Server;
        }
    }
}
