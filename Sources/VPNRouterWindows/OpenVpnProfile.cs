using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Commutator
{
    internal sealed class OpenVpnProfile
    {
        public const int MaxBytes = 256 * 1024;
        public const string AuthFile = "auth.txt";
        public const string KeyFile = "key.txt";
        public static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        // The imported profile runs as LocalSystem. Only these options can reach OpenVPN.
        private static readonly HashSet<string> Options = new HashSet<string>((
            "nobind disable-dco proto port rport float remote-random-hostname resolv-retry connect-retry connect-retry-max " +
            "connect-timeout server-poll-timeout explicit-exit-notify tun-mtu tun-mtu-extra mssfix topology " +
            "rcvbuf sndbuf socket-flags replay-window mute-replay-warnings " +
            "ping ping-restart ping-exit keepalive session-timeout reneg-sec reneg-bytes reneg-pkts " +
            "cipher data-ciphers data-ciphers-fallback auth auth-nocache auth-retry tls-version-min tls-version-max " +
            "tls-cipher tls-ciphersuites tls-groups tls-cert-profile tls-timeout tls-exit hand-window tran-window " +
            "remote-cert-tls remote-cert-ku remote-cert-eku verify-x509-name " +
            "peer-fingerprint key-direction allow-compression compress comp-lzo").Split(' '));
        private static readonly HashSet<string> Inline = new HashSet<string>(
            "ca cert key tls-auth tls-crypt tls-crypt-v2 crl-verify extra-certs peer-fingerprint".Split(' '));
        private static readonly HashSet<string> Protocols = new HashSet<string>(
            "udp udp4 tcp tcp4 tcp-client tcp4-client".Split(' '));
        private static readonly Regex Token = new Regex("\\G[ \\t]*(?:\"([^\"\\\\]+)\"|'([^'\\\\]+)'|([^ \\t\"'\\\\#;]+))(?=[ \\t]|$)");
        private static readonly Regex Host = new Regex(@"\A[A-Za-z0-9][A-Za-z0-9.-]*\z");
        private static readonly Regex Tun = new Regex(@"\Atun[0-9]*\z");
        private readonly string options;
        public string[] Servers { get; private set; }
        public bool NeedsLogin { get; private set; }
        public bool NeedsKeyPassword { get; private set; }
        public IPv4Network[] Networks { get; private set; }

        private OpenVpnProfile(string options, string[] servers, bool needsLogin, bool needsKeyPassword, IPv4Network[] networks)
        {
            this.options = options;
            Servers = servers;
            NeedsLogin = needsLogin;
            NeedsKeyPassword = needsKeyPassword;
            Networks = networks;
        }

        public static string ReadSource(string path)
        {
            using (var stream = File.OpenRead(path))
            {
                if (stream.Length > MaxBytes)
                    throw TooLarge();
                int length = (int)stream.Length;
                using (var reader = new BinaryReader(stream))
                {
                    byte[] bytes = reader.ReadBytes(length);
                    if (bytes.Length != length || stream.ReadByte() != -1)
                        throw new OpenVpnSessionException("Файл профиля изменился при чтении. Выберите его ещё раз.");
                    return Utf8.GetString(bytes).TrimStart('\uFEFF');
                }
            }
        }

        public static OpenVpnProfile Parse(string source)
        {
            if (Utf8.GetByteCount(source) > MaxBytes)
                throw TooLarge();
            // Reuse the loaded key on soft restart. OpenVPN reads askpass from its file only at startup.
            var canonical = new StringBuilder("client\ndev tun\nproto udp4\npersist-key\npull-filter ignore persist-tun\n");
            var servers = new List<string>();
            var networks = new List<IPv4Network>();
            string block = null;
            bool needsLogin = false, needsKeyPassword = false;
            bool hasPeerTimeout = false;
            int number = 0;
            using (var reader = new StringReader(source.TrimStart('\uFEFF')))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    number++;
                    string trimmed = line.Trim(' ', '\t');
                    if (block == null && (trimmed.Length == 0 || trimmed[0] == '#' || trimmed[0] == ';'))
                        continue;
                    if (line.Length > 240 || line.Any(ch => ch != '\t' && (ch < 32 || ch > 126)))
                        throw Unsupported(number);
                    if (block != null)
                    {
                        if (trimmed == "</" + block + ">")
                            block = null;
                        else if (trimmed.IndexOfAny(new[] { '<', '>' }) >= 0)
                            throw Unsupported(number);
                        else if (block == "key" && (trimmed == "-----BEGIN ENCRYPTED PRIVATE KEY-----" ||
                            trimmed == "Proc-Type: 4,ENCRYPTED"))
                            needsKeyPassword = true;
                        canonical.Append(trimmed).Append('\n');
                        continue;
                    }
                    if (trimmed[0] == '<' && trimmed.EndsWith(">", StringComparison.Ordinal))
                    {
                        block = trimmed.Substring(1, trimmed.Length - 2);
                        if (!Inline.Contains(block))
                            throw Unsupported(number);
                        canonical.Append(trimmed).Append('\n');
                        continue;
                    }
                    string[] fields = Fields(trimmed, number);
                    // The pinned engine knows our options. Validate optional ones through the same rules.
                    if (fields[0] == "setenv" && fields.Length >= 3 && fields[1] == "opt")
                        fields = fields.Skip(2).ToArray();
                    string option = fields[0];
                    switch (option)
                    {
                        case "dev":
                            if (fields.Length != 2 || !Tun.IsMatch(fields[1]))
                                throw new OpenVpnSessionException("Поддерживаются только профили OpenVPN TUN.");
                            break;
                        case "dev-type":
                            if (fields.Length != 2 || fields[1] != "tun")
                                throw new OpenVpnSessionException("Поддерживаются только профили OpenVPN TUN.");
                            break;
                        case "client":
                        case "pull":
                        case "tls-client":
                        case "remote-random":
                        case "block-outside-dns":
                        case "persist-key":
                            RequireFlag(fields, number);
                            break;
                        case "persist-tun":
                            // Closing the adapter on a soft restart lets routing observe the outage.
                            RequireFlag(fields, number);
                            break;
                        case "auth-user-pass":
                            RequireFlag(fields, number);
                            needsLogin = true;
                            break;
                        case "askpass":
                            RequireFlag(fields, number);
                            needsKeyPassword = true;
                            break;
                        case "inactive":
                            int seconds;
                            long bytes;
                            if (fields.Length < 2 || fields.Length > 3 ||
                                !int.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out seconds) ||
                                (fields.Length == 3 && !long.TryParse(fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out bytes)))
                                throw Unsupported(number);
                            canonical.Append(string.Join(" ", fields)).Append('\n');
                            break;
                        case "route":
                            IPv4Network network;
                            if (!IPv4Network.TryOpenVpnRoute(fields, out network) || networks.Count == DirectionRules.Limit)
                                throw Unsupported(number);
                            // The service owns this route and applies the direction's priority and outage policy.
                            networks.Add(network);
                            break;
                        case "remote":
                            ushort port;
                            if (fields.Length < 2 || fields.Length > 4 || !Host.IsMatch(fields[1]) ||
                                (fields.Length >= 3 && (!ushort.TryParse(fields[2], out port) || port == 0)) ||
                                (fields.Length == 4 && !Protocols.Contains(fields[3])) || servers.Count == 64)
                                throw Unsupported(number);
                            if (fields.Length == 4)
                                fields[3] = IPv4Protocol(fields[3]);
                            servers.Add(string.Join(" ", fields.Skip(1)));
                            break;
                        case "verb":
                        case "mute":
                            // Logging is configured by the service.
                            if (fields.Length != 2 || !fields[1].All(ch => ch >= '0' && ch <= '9'))
                                throw Unsupported(number);
                            break;
                        default:
                            if (!Options.Contains(option))
                                throw Unsupported(number);
                            if (option == "proto")
                            {
                                if (fields.Length != 2 || !Protocols.Contains(fields[1]))
                                    throw Unsupported(number);
                                fields[1] = IPv4Protocol(fields[1]);
                            }
                            // The service supplies saved credentials and cannot prompt from OpenVPN.
                            if (option == "auth-retry" && (fields.Length != 2 || (fields[1] != "none" && fields[1] != "nointeract")))
                                throw Unsupported(number);
                            string normalized = option + string.Concat(fields.Skip(1).Select(value => " \"" + value + "\""));
                            if (normalized.Length > 240)
                                throw Unsupported(number);
                            if (option == "keepalive" || option == "ping-restart" || option == "ping-exit")
                                hasPeerTimeout = true;
                            canonical.Append(normalized).Append('\n');
                            break;
                    }
                }
            }
            if (block != null)
                throw Unsupported(number);
            if (servers.Count == 0)
                throw new OpenVpnSessionException("В профиле OpenVPN нет сервера (remote).");
            // OpenVPN expands keepalive into its own ping and restart timers.
            if (!hasPeerTimeout)
                canonical.Append("ping-restart 30\n");
            return new OpenVpnProfile(canonical.ToString(), servers.ToArray(), needsLogin, needsKeyPassword, networks.Distinct().ToArray());
        }

        private static string IPv4Protocol(string protocol)
        {
            return protocol.StartsWith("tcp", StringComparison.Ordinal) ? "tcp4-client" : "udp4";
        }

        public string RuntimeConfig(int selectedServer, IEnumerable<IPAddress> endpoints = null)
        {
            var config = new StringBuilder(options);
            // A soft restart must reuse the selected endpoint while protected DNS is unavailable.
            string server = Servers[selectedServer];
            int separator = server.IndexOf(' ');
            if (endpoints == null)
                config.Append("remote ").Append(server).Append('\n');
            else
                foreach (var endpoint in endpoints)
                    config.Append("remote ").Append(endpoint).Append(separator < 0 ? "" : server.Substring(separator)).Append('\n');
            if (NeedsLogin)
                config.Append("auth-user-pass ").Append(AuthFile).Append('\n');
            if (NeedsKeyPassword)
                config.Append("askpass ").Append(KeyFile).Append('\n');
            // Standalone uses stay quiet. The service overrides this to observe connection state.
            return config.Append("verb 0\n").ToString();
        }

        private static string[] Fields(string line, int number)
        {
            if (line.StartsWith("--", StringComparison.Ordinal))
                line = line.Substring(2);
            var fields = new List<string>();
            int offset = 0;
            while (offset < line.Length)
            {
                string rest = line.Substring(offset).TrimStart(' ', '\t');
                if (rest.Length == 0 || rest[0] == '#' || rest[0] == ';')
                    break;
                Match match = Token.Match(line, offset);
                if (!match.Success || fields.Count == 15)
                    throw Unsupported(number);
                string value = match.Groups.Cast<Group>().Skip(1).Single(group => group.Success).Value;
                // Emit only tokens that can be quoted without escaping in OpenVPN's parser.
                if (value.IndexOfAny(new[] { '"', '\\', '\t' }) >= 0)
                    throw Unsupported(number);
                fields.Add(value);
                offset += match.Length;
            }
            if (fields.Count == 0)
                throw Unsupported(number);
            return fields.ToArray();
        }

        private static void RequireFlag(string[] fields, int number)
        {
            if (fields.Length != 1)
                throw Unsupported(number);
        }

        private static OpenVpnSessionException Unsupported(int number)
        {
            return new OpenVpnSessionException("Строка " + number + ": неподдерживаемая настройка OpenVPN. " +
                "Нужен автономный профиль TUN без внешних файлов, скриптов и плагинов.");
        }

        private static OpenVpnSessionException TooLarge()
        {
            return new OpenVpnSessionException("Файл профиля OpenVPN превышает 256 КиБ.");
        }
    }
}
