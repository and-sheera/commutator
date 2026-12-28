using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Commutator
{
    internal sealed class OpenVpnRuleReader
    {
        private readonly string path;
        private readonly IPv4Network[] profile;
        private readonly List<IPv4Network> networks = new List<IPv4Network>();
        private readonly List<string> domains = new List<string>();
        private readonly byte[] buffer = new byte[16384];
        private readonly StringBuilder line = new StringBuilder();
        private long offset;
        private bool continuing, discardLine;
        private byte[] pushDigest, lastPush;
        private IPAddress routeGateway, peerAddress;
        private readonly List<IPAddress> servers = new List<IPAddress>();
        internal IPAddress[] PushedDns = Array.Empty<IPAddress>();
        internal int PushRevision { get; private set; }
        internal DateTime RestartObservedUtc { get; private set; }
        internal int RestartCount { get; private set; }
        internal IPAddress RestartPeer { get; private set; }
        internal string LastRestart { get; private set; }
        internal bool PushComplete { get { return Connected && !continuing && received && !incomplete; } }
        private bool incomplete, received, initialized, readable;
        internal bool LogBusy { get; private set; }
        public bool Connected { get { return initialized && readable; } }
        private bool connectedOnce, reconnecting;
        internal bool Reconnecting
        {
            get { return reconnecting && readable && !incomplete && FailureMessage == null; }
        }
        private const string LoginFailure = "Сервер OpenVPN отклонил вход. Проверьте учётные данные или запросите новый профиль.";
        private bool tlsError;
        internal string LoginError { get; private set; }
        internal string TerminalFailure { get; private set; }
        public string FailureMessage
        {
            get { return TerminalFailure ?? LoginError ?? (tlsError ? "OpenVPN не завершил обмен TLS с сервером." : null); }
        }
        // Only fixed descriptions may leave the reader, never server-supplied log text.
        internal string WaitReason
        {
            get
            {
                if (!readable) return "журнал OpenVPN недоступен";
                if (FailureMessage != null) return FailureMessage;
                if (incomplete) return "неполная запись в журнале OpenVPN";
                if (continuing) return "ожидание продолжения PUSH";
                if (!received) return "ожидание PUSH от сервера";
                if (!initialized) return "PUSH получен · ожидание завершения подключения";
                return null;
            }
        }
        public IPAddress RemoteAddress { get; private set; }
        public IPAddress TunnelGateway { get { return routeGateway ?? peerAddress; } }
        public DirectionRules Rules { get; private set; }

        public OpenVpnRuleReader(string path, IPv4Network[] profile)
        {
            this.path = path;
            this.profile = profile;
            Rules = new DirectionRules(Array.Empty<string>(), profile);
        }

        public void Read()
        {
            // A missing or busy log cannot confirm the last PUSH. Keep the offset
            // so the next normal read sees any restart that happened in between.
            readable = false;
            LogBusy = false;
            FileStream stream;
            try { stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite); }
            catch (FileNotFoundException) { return; }
            catch (IOException error)
            {
                if (error.HResult == unchecked((int)0x80070020)) // ERROR_SHARING_VIOLATION
                {
                    LogBusy = true;
                    return;
                }
                throw;
            }
            using (stream)
            {
                if (stream.Length < offset) throw new InvalidDataException("Журнал OpenVPN был усечён.");
                stream.Position = offset;
                int count;
                while ((count = stream.Read(buffer, 0, buffer.Length)) != 0)
                {
                    offset += count;
                    for (int i = 0; i < count; i++)
                    {
                        if (buffer[i] == 10)
                        {
                            if (!discardLine)
                                ReadLine(line.ToString().TrimEnd('\r'));
                            line.Clear();
                            discardLine = false;
                        }
                        else if (line.Length == buffer.Length)
                        {
                            discardLine = true;
                            incomplete = true;
                        }
                        else if (!discardLine)
                            line.Append((char)buffer[i]);
                    }
                }
                readable = true;
            }
        }

        private void ReadLine(string value)
        {
            const string push = "PUSH: Received control message: 'PUSH_REPLY,";
            if (value.StartsWith(push, StringComparison.Ordinal) && value.EndsWith("'", StringComparison.Ordinal))
            {
                // Compare every part, without keeping the raw PUSH (it can
                // contain an auth-token). A partial PUSH never confirms a link.
                var bytes = Encoding.UTF8.GetBytes(value);
                using (var hash = SHA256.Create())
                    pushDigest = hash.ComputeHash(continuing ? pushDigest.Concat(bytes).ToArray() : bytes);
                received = true;
                if (!continuing)
                {
                    servers.Clear();
                    networks.Clear();
                    domains.Clear();
                    routeGateway = peerAddress = null;
                }
                // The shared core reads pushed options, as on the Mac.
                var pushed = (Dictionary<string, object>)RoutingCore.Call("openvpn_push", new { text = value });
                foreach (string text in (object[])pushed["dns"])
                {
                    IPAddress server;
                    if (IPAddress.TryParse(text, out server) && server.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                        !servers.Contains(server)) servers.Add(server);
                }
                foreach (string route in (object[])pushed["routes"])
                {
                    IPv4Network network;
                    if (IPv4Network.TryParse(route, out network) && !networks.Contains(network))
                        networks.Add(network);
                }
                foreach (string domain in (object[])pushed["domains"])
                    if (!domains.Contains(domain))
                        domains.Add(domain);
                // Individual messages were already checked by the core. Never
                // silently route the tail of a multipart PUSH via the fallback.
                if (domains.Count > DirectionRules.Limit || networks.Count > DirectionRules.Limit ||
                    servers.Count > DirectionRules.Limit)
                {
                    incomplete = true;
                    throw new OpenVpnSessionException("Слишком много правил сервера OpenVPN.");
                }
                continuing = (bool)pushed["continuation"];
                if (!continuing)
                {
                    if (!initialized || lastPush == null || !lastPush.SequenceEqual(pushDigest))
                    {
                        PushRevision++;
                        initialized = false;
                    }
                    lastPush = pushDigest;
                }
                var gateway = pushed["route_gateway"] as string;
                if (gateway != null)
                    routeGateway = TunnelAddress(gateway);
                var ifconfig = pushed["ifconfig"] as object[];
                if (ifconfig != null)
                    peerAddress = TunnelAddress((string)ifconfig[1]);
            }
            else if (value == "Initialization Sequence Completed")
            {
                PushedDns = servers.ToArray();
                initialized = connectedOnce = true;
                reconnecting = false;
                TerminalFailure = null;
                LoginError = null;
                tlsError = false;
                var next = new DirectionRules(domains, profile.Concat(networks));
                // Order matters between directions, not within a single server's rules.
                if (!new HashSet<string>(Rules.Domains, StringComparer.OrdinalIgnoreCase).SetEquals(next.Domains) ||
                    !new HashSet<IPv4Network>(Rules.Networks).SetEquals(next.Networks))
                    Rules = next;
            }
            else if (value.StartsWith("SIGUSR1[", StringComparison.Ordinal) ||
                value.StartsWith("SIGHUP[", StringComparison.Ordinal) || value.StartsWith("SIGTERM[", StringComparison.Ordinal))
            {
                // OpenVPN decides whether a rejected token warrants a fresh login.
                bool stopping = value.StartsWith("SIGTERM[", StringComparison.Ordinal);
                if (LoginError != null && stopping)
                    TerminalFailure = LoginError;
                reconnecting = connectedOnce && !stopping;
                LoginError = null;
                RestartObservedUtc = DateTime.UtcNow;
                RestartCount++;
                RestartPeer = RemoteAddress;
                RemoteAddress = null;
                lastPush = null;
                // Expose a fixed reason only, never raw OpenVPN output.
                LastRestart = value.Contains("ping-restart") ? "тайм-аут keepalive" :
                    value.Contains("auth-temp-failure") ? "временный отказ сервера" :
                    value.Contains("connection-reset") ? "соединение сброшено" :
                    value.Contains("tls-error") ? "сбой TLS" : "перезапуск OpenVPN";
                initialized = continuing = false;
                received = false;
                PushRevision++;
                servers.Clear();
                PushedDns = Array.Empty<IPAddress>();
                networks.Clear();
                domains.Clear();
                routeGateway = peerAddress = null;
            }
            else if (value.StartsWith("UDPv4 link remote: [AF_INET]", StringComparison.Ordinal) ||
                value.StartsWith("Attempting to establish TCP connection with [AF_INET]", StringComparison.Ordinal) ||
                value.StartsWith("TCPv4_CLIENT link remote: [AF_INET]", StringComparison.Ordinal))
            {
                int start = value.IndexOf("[AF_INET]", StringComparison.Ordinal) + "[AF_INET]".Length;
                int end = value.IndexOf(':', start);
                uint address;
                if (end > start && IPv4Network.TryAddress(value.Substring(start, end - start), out address))
                {
                    var remote = new IPv4Network(address, 32).Address;
                    if (!remote.Equals(RemoteAddress))
                    {
                        lastPush = null;
                        if (RemoteAddress != null) initialized = received = continuing = false;
                    }
                    RemoteAddress = remote;
                }
            }
            // Return fixed messages only. The log can contain credentials, paths and server-supplied text.
            else if (value.StartsWith("OPTIONS ERROR: failed to negotiate cipher", StringComparison.OrdinalIgnoreCase) ||
                value.StartsWith("AUTH: Received control message: AUTH_FAILED,Data channel cipher negotiation failed", StringComparison.Ordinal))
                TerminalFailure = "OpenVPN и сервер не согласовали алгоритм шифрования. Запросите актуальный профиль у администратора VPN.";
            else if (value.StartsWith("AUTH: Received control message: AUTH_FAILED", StringComparison.Ordinal))
            {
                // Revoke immediately, even when the signal is in the next log read.
                initialized = false;
                LoginError = value.StartsWith("AUTH: Received control message: AUTH_FAILED,TEMP", StringComparison.Ordinal)
                    ? null : LoginFailure;
            }
            else if (value.StartsWith("Options error:", StringComparison.OrdinalIgnoreCase))
                TerminalFailure = "OpenVPN не смог применить настройки подключения. Проверьте совместимость профиля с OpenVPN 2.6.";
            else if (value.StartsWith("VERIFY ERROR:", StringComparison.Ordinal) ||
                value.StartsWith("VERIFY X509NAME ERROR:", StringComparison.Ordinal))
                TerminalFailure = "OpenVPN не прошёл проверку сертификата сервера. Проверьте дату и время Windows и актуальность профиля.";
            else if (value.StartsWith("Cannot load private key", StringComparison.Ordinal) ||
                value.StartsWith("Error: private key password verification failed", StringComparison.OrdinalIgnoreCase) ||
                value.StartsWith("Private key does not match the certificate", StringComparison.Ordinal))
                TerminalFailure = "OpenVPN не смог загрузить закрытый ключ профиля. Проверьте пароль ключа, если он задан.";
            else if (value.StartsWith("All tap-windows6 adapters", StringComparison.Ordinal) ||
                value.StartsWith("All wintun adapters", StringComparison.Ordinal) ||
                value.StartsWith("Cannot open TUN/TAP", StringComparison.Ordinal))
                TerminalFailure = "OpenVPN не смог открыть сетевой адаптер. Проверьте, что адаптер Коммутатора включён и свободен.";
            else if (value.StartsWith("TLS Error:", StringComparison.Ordinal))
                tlsError = true;
        }

        private static IPAddress TunnelAddress(string text)
        {
            uint address;
            // In subnet topology the second ifconfig parameter is a netmask, not a peer.
            if (!IPv4Network.TryAddress(text, out address) || !IPv4Network.IsUnicast(address))
                return null;
            return new IPv4Network(address, 32).Address;
        }

        private static string[] Fields(string text)
        {
            return text.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        }

        public static IPv4Network[] ProfileNetworks(string source)
        {
            var routes = new List<IPv4Network>();
            string blockEnd = null;
            using (var reader = new StringReader(source))
            {
                string line;
                while ((line = reader.ReadLine()) != null && routes.Count < DirectionRules.Limit)
                {
                    string trimmed = line.Trim();
                    if (blockEnd != null)
                    {
                        if (trimmed == blockEnd)
                            blockEnd = null;
                        continue;
                    }
                    if (trimmed.StartsWith("<", StringComparison.Ordinal) && trimmed.EndsWith(">", StringComparison.Ordinal))
                    {
                        blockEnd = "</" + trimmed.Substring(1);
                        continue;
                    }
                    var fields = Fields(trimmed.Split('#', ';')[0]);
                    IPv4Network network;
                    if (fields.Length > 0 && (fields[0] == "route" || fields[0] == "--route") &&
                        IPv4Network.TryOpenVpnRoute(fields, out network))
                        routes.Add(network);
                }
            }
            return routes.Distinct().ToArray();
        }
    }
}
