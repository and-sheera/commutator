using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;

namespace Commutator
{
    internal struct IPv4Network : IEquatable<IPv4Network>
    {
        public readonly uint Value;
        public readonly byte Prefix;
        public uint Mask { get { return Prefix == 0 ? 0u : uint.MaxValue << (32 - Prefix); } }
        public IPAddress Address { get { return new IPAddress(unchecked((uint)IPAddress.HostToNetworkOrder((int)Value))); } }

        public IPv4Network(uint value, byte prefix)
        {
            Prefix = prefix;
            Value = prefix == 0 ? 0u : value & (uint.MaxValue << (32 - prefix));
        }

        public static uint Number(IPAddress address)
        {
            return unchecked((uint)IPAddress.NetworkToHostOrder(BitConverter.ToInt32(address.GetAddressBytes(), 0)));
        }

        public static bool IsUnicast(uint address)
        {
            uint first = address >> 24;
            return first != 0 && first != 127 && first < 224;
        }

        public static bool TryAddress(string text, out uint value)
        {
            value = 0;
            var parts = text.Split('.');
            if (parts.Length != 4)
                return false;
            foreach (string part in parts)
            {
                byte octet;
                if (!byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out octet))
                    return false;
                value = (value << 8) | octet;
            }
            return true;
        }

        public static bool TryParse(string text, out IPv4Network network)
        {
            network = default(IPv4Network);
            var parts = text.Split('/');
            uint value;
            byte prefix = 32;
            if (parts.Length > 2 || !TryAddress(parts[0], out value) ||
                (parts.Length == 2 && (!byte.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > 32)))
                return false;
            network = new IPv4Network(value, prefix);
            return true;
        }

        public static bool TryOpenVpnRoute(string[] fields, out IPv4Network network)
        {
            network = default(IPv4Network);
            uint value, mask = uint.MaxValue, metric;
            if (fields.Length < 2 || fields.Length > 5 || !TryAddress(fields[1], out value) ||
                (fields.Length >= 3 && !TryAddress(fields[2], out mask)) ||
                (fields.Length >= 4 && fields[3] != "vpn_gateway") ||
                (fields.Length == 5 && !uint.TryParse(fields[4], NumberStyles.None, CultureInfo.InvariantCulture, out metric)))
                return false;
            for (byte prefix = 2; prefix <= 32; prefix++)
            {
                var candidate = new IPv4Network(value, prefix);
                if (candidate.Mask == mask)
                {
                    network = candidate;
                    return true;
                }
            }
            return false;
        }

        public bool Contains(uint address) { return (address & Mask) == Value; }

        public bool Equals(IPv4Network other) { return Value == other.Value && Prefix == other.Prefix; }
        public override bool Equals(object other) { return other is IPv4Network && Equals((IPv4Network)other); }
        public override int GetHashCode() { return unchecked((int)Value) ^ Prefix; }
        public override string ToString() { return Prefix == 32 ? Address.ToString() : Address + "/" + Prefix; }
    }

    internal sealed class DirectionRules
    {
        public const int Limit = 500;
        public static readonly DirectionRules Empty = new DirectionRules(Array.Empty<string>(), Array.Empty<IPv4Network>());
        public readonly string[] Domains;
        public readonly IPv4Network[] Networks;
        /// Every rule the user wrote, IPv6 ones included, for the shared limit.
        public readonly int Count;
        private readonly string text;

        public DirectionRules(IEnumerable<string> domains, IEnumerable<IPv4Network> networks)
        {
            Domains = domains.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            Networks = networks.Distinct().ToArray();
            Count = Domains.Length + Networks.Length;
        }

        private DirectionRules(IEnumerable<string> domains, IEnumerable<IPv4Network> networks, int count, string text)
            : this(domains, networks)
        {
            Count = count;
            this.text = text;
        }

        // The core reads a list the way the Mac does. IPv6 rules are kept but not applied: Windows
        // blocks outgoing IPv6 while routing is on.
        public static DirectionRules Parse(string text, string directionName = null)
        {
            object[] rules;
            try { rules = (object[])RoutingCore.Call("parse_rules", new { text = text }); }
            catch (OpenVpnSessionException error)
            {
                if (directionName == null)
                    throw;
                throw new OpenVpnSessionException("«" + directionName + "»: " + error.Message);
            }
            var domains = new List<string>();
            var networks = new List<IPv4Network>();
            var values = new List<string>();
            foreach (Dictionary<string, object> rule in rules)
            {
                string normalized = (string)rule["normalized"];
                IPv4Network network;
                values.Add((string)rule["value"]);
                if ((string)rule["kind"] == "domain")
                    domains.Add(normalized);
                else if (rule.ContainsKey("family") && Convert.ToInt32(rule["family"]) == 4 &&
                    IPv4Network.TryParse(normalized, out network))
                    networks.Add(network);
            }
            return new DirectionRules(domains, networks, rules.Length, string.Join("\n", values));
        }

        public override string ToString()
        {
            return text ?? string.Join("\n", Domains.Concat(Networks.Select(network => network.ToString())));
        }
    }
}
