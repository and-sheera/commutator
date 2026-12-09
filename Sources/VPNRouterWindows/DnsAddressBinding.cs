using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace Commutator
{
    internal sealed class DnsAddressBinding
    {
        public const byte Lifetime = 60;
        private readonly Dictionary<string, DateTime> names = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        public bool IsEmpty { get { return names.Count == 0; } }
        public bool HasLiveNames { get { return names.Values.Any(expiry => expiry != DateTime.MinValue); } }
        public bool HasOtherLiveName(string host)
        {
            return names.Any(entry => entry.Value != DateTime.MinValue &&
                !String.Equals(entry.Key, host, StringComparison.OrdinalIgnoreCase));
        }

        // The name last answered for this address, for «Трафик»: a live one before an expired one.
        public string Latest
        {
            get { return names.Count == 0 ? null : names.OrderByDescending(entry => entry.Value).First().Key; }
        }

        public void Observe(string name, DateTime now)
        {
            names[name] = now.AddSeconds(Lifetime);
        }

        public bool Maintain(DateTime now, bool inUse)
        {
            var affected = names.Where(entry => entry.Value != DateTime.MinValue &&
                (inUse || entry.Value <= now)).Select(entry => entry.Key).ToArray();
            foreach (string name in affected)
            {
                // Retain expired names for outage protection without a live routing claim.
                names[name] = inUse ? now.AddSeconds(Lifetime) : DateTime.MinValue;
            }
            return !inUse && affected.Length != 0;
        }

        public RoutingDirection DirectionFor(uint address, RoutingPolicy policy, Func<string, bool> connected, out bool named)
        {
            return DirectionFor(new IPv4Network(address, 32).Address, policy, connected, out named);
        }

        public RoutingDirection DirectionFor(IPAddress address, RoutingPolicy policy, Func<string, bool> connected, out bool named)
        {
            var live = names.Where(entry => entry.Value != DateTime.MinValue).Select(entry => entry.Key).ToArray();
            var expired = names.Where(entry => entry.Value == DateTime.MinValue).Select(entry => entry.Key);
            return policy.ForKnownAddress(address, live, expired, connected, out named);
        }
    }
}
