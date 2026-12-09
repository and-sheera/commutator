using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Commutator
{
    // The shared core checks AmneziaWG and WireGuard profiles and unpacks vpn:// links, so Windows
    // and macOS take the same ones. This side renders the engine's configuration and keeps
    // addresses, DNS and routes to the service.
    internal sealed class WireGuardProfile
    {
        private const string LinkPrefix = "vpn://";
        private readonly string[][] device, peer;
        private readonly string[] allowedIps;
        private readonly int port, keepalive;
        private readonly int? mtu;
        // IPv4 only: the service blocks IPv6 until Windows routes it (windows-parity №31).
        public readonly IPAddress[] Addresses, Dns;
        public readonly string Host, Endpoint, Protocol, Source;

        private WireGuardProfile(Dictionary<string, object> fields)
        {
            Protocol = (string)fields["protocol"];
            Source = (string)fields["source"];
            device = Pairs(fields["interface"]);
            peer = Pairs(fields["peer"]);
            Addresses = Strings(fields["addresses"]).Select(item => IPAddress.Parse(item.Substring(0, item.IndexOf('/'))))
                .Where(address => address.AddressFamily == AddressFamily.InterNetwork).ToArray();
            Dns = Strings(fields["dns"]).Select(IPAddress.Parse).ToArray();
            allowedIps = Strings(fields["allowed_ips"]).Where(network => network.IndexOf(':') < 0).ToArray();
            Host = (string)fields["host"];
            port = Convert.ToInt32(fields["port"], CultureInfo.InvariantCulture);
            Endpoint = (string)fields["endpoint"];
            keepalive = Convert.ToInt32(fields["keepalive"], CultureInfo.InvariantCulture);
            mtu = fields["mtu"] == null ? (int?)null : Convert.ToInt32(fields["mtu"], CultureInfo.InvariantCulture);
        }

        public static bool Recognizes(string source)
        {
            if (source.TrimStart().StartsWith(LinkPrefix, StringComparison.OrdinalIgnoreCase))
                return true;
            using (var reader = new StringReader(source))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    int comment = line.IndexOf('#');
                    line = (comment < 0 ? line : line.Substring(0, comment)).Trim();
                    if (line.Length != 0 && !line.StartsWith(";", StringComparison.Ordinal))
                        return line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase);
                }
            }
            return false;
        }

        public static WireGuardProfile Parse(string source)
        {
            return new WireGuardProfile((Dictionary<string, object>)RoutingCore.Call("parse_wireguard", new { text = source }));
        }

        public string RuntimeConfig(IPAddress endpoint)
        {
            // Host addresses avoid connected subnet routes that would outrank the direction policy.
            var result = new StringBuilder("[Interface]\nTable = off\nAddress = ");
            result.Append(string.Join(", ", Addresses.Select(address => address + "/32"))).Append('\n');
            if (mtu.HasValue)
                result.Append("MTU = ").Append(mtu.Value.ToString(CultureInfo.InvariantCulture)).Append('\n');
            foreach (var setting in device)
                result.Append(setting[0]).Append(" = ").Append(setting[1]).Append('\n');
            result.Append("[Peer]\n");
            foreach (var setting in peer)
                result.Append(setting[0]).Append(" = ").Append(setting[1]).Append('\n');
            result.Append("AllowedIPs = ").Append(string.Join(", ", allowedIps)).Append('\n');
            result.Append("PersistentKeepalive = ").Append(keepalive.ToString(CultureInfo.InvariantCulture)).Append('\n');
            string server = endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? "[" + endpoint + "]" : endpoint.ToString();
            result.Append("Endpoint = ").Append(server).Append(':').Append(port.ToString(CultureInfo.InvariantCulture)).Append('\n');
            return result.ToString();
        }

        private static IEnumerable<string> Strings(object value)
        {
            return ((object[])value).Cast<string>();
        }

        private static string[][] Pairs(object value)
        {
            return ((object[])value).Select(pair => Strings(pair).ToArray()).ToArray();
        }
    }
}
