using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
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
        private IPAddress routeGateway, peerAddress;
        public bool Connected { get; private set; }
        public string FailureMessage { get; private set; }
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
            if (!File.Exists(path))
                return;
            // Read only from the service-owned runtime directory. Raw OpenVPN output never reaches the UI.
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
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
                            discardLine = true;
                        else if (!discardLine)
                            line.Append((char)buffer[i]);
                    }
                }
            }
        }

        private void ReadLine(string value)
        {
            const string push = "PUSH: Received control message: 'PUSH_REPLY,";
            if (value.StartsWith(push, StringComparison.Ordinal) && value.EndsWith("'", StringComparison.Ordinal))
            {
                if (!continuing)
                {
                    networks.Clear();
                    domains.Clear();
                    routeGateway = peerAddress = null;
                }
                continuing = false;
                foreach (string option in value.Substring(push.Length, value.Length - push.Length - 1).Split(','))
                {
                    var fields = Fields(option);
                    if (fields.Length == 0)
                        continue;
                    IPv4Network network;
                    if (fields[0] == "route" && networks.Count < DirectionRules.Limit &&
                        IPv4Network.TryOpenVpnRoute(fields, out network))
                        networks.Add(network);
                    else if (fields.Length == 3 && fields[0] == "dhcp-option" &&
                        (fields[1] == "DOMAIN" || fields[1] == "DOMAIN-SEARCH") && domains.Count < DirectionRules.Limit)
                    {
                        try { domains.Add(DomainRules.Normalize(fields[2])); }
                        catch (OpenVpnSessionException) { }
                    }
                    else if (fields.Length == 2 && fields[0] == "push-continuation")
                        continuing = fields[1] == "2";
                    else if (fields.Length == 2 && fields[0] == "route-gateway")
                        routeGateway = TunnelAddress(fields[1]);
                    else if (fields.Length == 3 && fields[0] == "ifconfig")
                        peerAddress = TunnelAddress(fields[2]);
                }
            }
            else if (value == "Initialization Sequence Completed")
            {
                Connected = true;
                FailureMessage = null;
                var next = new DirectionRules(domains, profile.Concat(networks));
                if (!Rules.Domains.SequenceEqual(next.Domains) || !Rules.Networks.SequenceEqual(next.Networks))
                    Rules = next;
            }
            else if (value.StartsWith("SIGUSR1[", StringComparison.Ordinal) ||
                value.StartsWith("SIGHUP[", StringComparison.Ordinal) || value.StartsWith("SIGTERM[", StringComparison.Ordinal))
            {
                Connected = continuing = false;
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
                    RemoteAddress = new IPv4Network(address, 32).Address;
            }
            // Return fixed messages only. The log can contain credentials, paths and server-supplied text.
            else if (value.StartsWith("OPTIONS ERROR: failed to negotiate cipher", StringComparison.OrdinalIgnoreCase) ||
                value.StartsWith("AUTH: Received control message: AUTH_FAILED,Data channel cipher negotiation failed", StringComparison.Ordinal))
                FailureMessage = "OpenVPN и сервер не согласовали алгоритм шифрования. Запросите актуальный профиль у администратора VPN.";
            else if (value.StartsWith("AUTH: Received control message: AUTH_FAILED", StringComparison.Ordinal))
                FailureMessage = "Сервер OpenVPN отклонил вход. Проверьте учётные данные или запросите новый профиль.";
            else if (value.StartsWith("Options error:", StringComparison.OrdinalIgnoreCase))
                FailureMessage = "OpenVPN не смог применить настройки подключения. Проверьте совместимость профиля с OpenVPN 2.6.";
            else if (value.StartsWith("VERIFY ERROR:", StringComparison.Ordinal) ||
                value.StartsWith("VERIFY X509NAME ERROR:", StringComparison.Ordinal))
                FailureMessage = "OpenVPN не прошёл проверку сертификата сервера. Проверьте дату и время Windows и актуальность профиля.";
            else if (value.StartsWith("Cannot load private key", StringComparison.Ordinal) ||
                value.StartsWith("Error: private key password verification failed", StringComparison.OrdinalIgnoreCase) ||
                value.StartsWith("Private key does not match the certificate", StringComparison.Ordinal))
                FailureMessage = "OpenVPN не смог загрузить закрытый ключ профиля. Проверьте пароль ключа, если он задан.";
            else if (value.StartsWith("All tap-windows6 adapters", StringComparison.Ordinal) ||
                value.StartsWith("All wintun adapters", StringComparison.Ordinal) ||
                value.StartsWith("Cannot open TUN/TAP", StringComparison.Ordinal))
                FailureMessage = "OpenVPN не смог открыть сетевой адаптер. Проверьте, что адаптер Коммутатора включён и свободен.";
            else if (FailureMessage == null && value.StartsWith("TLS Error:", StringComparison.Ordinal))
                FailureMessage = "OpenVPN не завершил обмен TLS с сервером.";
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
