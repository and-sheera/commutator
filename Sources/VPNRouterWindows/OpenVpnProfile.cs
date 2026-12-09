using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace Commutator
{
    internal sealed class OpenVpnProfile
    {
        public const int MaxBytes = 256 * 1024;
        public const string AuthFile = "auth.txt";
        public const string KeyFile = "key.txt";
        public static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        // Options the service writes itself, or keeps from OpenVPN: the adapter closes on a soft restart
        // so routing sees the outage, and the service owns DNS policy.
        private static readonly HashSet<string> Owned = new HashSet<string>("persist-key persist-tun block-outside-dns".Split(' '));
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
                    throw new OpenVpnSessionException("Файл профиля OpenVPN превышает 256 КиБ.");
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

        // The shared core checks the profile, as on the Mac: it runs as LocalSystem, and only the
        // options the core lists reach OpenVPN.
        public static OpenVpnProfile Parse(string source)
        {
            var parsed = (Dictionary<string, object>)RoutingCore.Call("parse_openvpn", new { text = source });
            // Reuse the loaded key on soft restart. OpenVPN reads askpass from its file only at startup.
            var canonical = new StringBuilder("client\ndev tun\nproto udp4\npersist-key\npull-filter ignore persist-tun\n");
            bool hasPeerTimeout = false;
            foreach (string[] option in Lists(parsed["options"]))
            {
                if (Owned.Contains(option[0]))
                    continue;
                // IPv6 stays blocked until the service routes it (windows-parity №31).
                if (option[0] == "proto")
                    option[1] = IPv4Protocol(option[1]);
                if (option[0] == "keepalive" || option[0] == "ping-restart" || option[0] == "ping-exit")
                    hasPeerTimeout = true;
                // The core allows only digits in inactive, written as before.
                if (option[0] == "inactive")
                    canonical.Append(string.Join(" ", option)).Append('\n');
                else
                    canonical.Append(option[0]).Append(string.Concat(option.Skip(1).Select(value => " \"" + value + "\""))).Append('\n');
            }
            foreach (Dictionary<string, object> block in (object[])parsed["blocks"])
            {
                string tag = (string)block["tag"];
                canonical.Append('<').Append(tag).Append(">\n");
                foreach (string line in (object[])block["lines"])
                    canonical.Append(line).Append('\n');
                canonical.Append("</").Append(tag).Append(">\n");
            }
            // OpenVPN expands keepalive into its own ping and restart timers.
            if (!hasPeerTimeout)
                canonical.Append("ping-restart 30\n");
            var servers = ((object[])parsed["remotes"]).Cast<Dictionary<string, object>>().Select(remote =>
                string.Join(" ", new[] { (string)remote["host"], remote["port"] as string,
                    remote["proto"] == null ? null : IPv4Protocol((string)remote["proto"]) }.Where(field => field != null))).ToArray();
            var networks = new List<IPv4Network>();
            foreach (string route in (object[])parsed["routes"])
            {
                IPv4Network network;
                if (IPv4Network.TryParse(route, out network))
                    networks.Add(network);
            }
            return new OpenVpnProfile(canonical.ToString(), servers, (bool)parsed["needs_login"], (bool)parsed["needs_key_password"],
                networks.ToArray());
        }

        private static IEnumerable<string[]> Lists(object value)
        {
            return ((object[])value).Select(item => ((object[])item).Cast<string>().ToArray());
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
    }
}
