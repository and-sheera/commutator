using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace Commutator
{
    internal sealed class RoutingPolicy
    {
        private readonly RoutingDirection[] active;
        private readonly DirectionRules[] user, server;
        private readonly RoutingCore core;
        public readonly RoutingDirection Fallback;

        public RoutingPolicy(RoutingDirections settings, Func<string, DirectionRules> serverRules)
        {
            active = settings.Items.Where(item => item.Enabled).ToArray();
            core = RoutingCore.Create(active.Length, Array.FindIndex(active, item => item.Id == settings.Fallback));
            Fallback = DirectionAt(core.Select(-1));
            user = active.Select(item => item == Fallback ? DirectionRules.Empty : DirectionRules.Parse(item.RuleText)).ToArray();
            server = active.Select(item => serverRules(item.Profile)).ToArray();
            for (int i = 0; i < active.Length; i++)
            {
                foreach (string domain in user[i].Domains.Concat(server[i].Domains))
                    core.AddDomain(i, domain);
                foreach (var network in user[i].Networks.Concat(server[i].Networks))
                    core.AddNetwork(i, network);
                foreach (var network in user[i].Networks6.Concat(server[i].Networks6))
                    core.AddNetwork(i, network);
            }
        }

        public RoutingDirection ForName(string name)
        {
            return DirectionAt(core.Select(core.MatchDomain(name)));
        }

        public static string TrafficProfile(RoutingDirection direction, Func<string, bool> connected)
        {
            bool direct = direction == null || direction.Profile == RoutingDirections.Direct;
            bool assigned = direct || direction.Profile.Length != 0;
            switch (RoutingCore.Evaluate(direct, assigned, !direct && assigned && connected(direction.Profile),
                !direct && direction.BlockWhenDown))
            {
                case RoutingCore.Traffic.Direct: return RoutingDirections.Direct;
                case RoutingCore.Traffic.Tunnel: return direction.Profile;
                default: return null;
            }
        }

        // The core picks the resolver as the Mac does: a tunnel's own, or the network's.
        public static string ResolverProfile(string trafficProfile, Func<string, bool> hasOwnDns)
        {
            string traffic = trafficProfile == null ? "blocked" : trafficProfile == RoutingDirections.Direct ? "direct" : "tunnel";
            switch ((string)RoutingCore.Call("dns_upstream", new { traffic = traffic, own_dns = traffic == "tunnel" && hasOwnDns(trafficProfile) }))
            {
                case "tunnel": return trafficProfile;
                case "network": return RoutingDirections.Direct;
                default: return null;
            }
        }

        public RoutingDirection ForAddress(uint address, IEnumerable<string> names)
        {
            return ForAddress(new IPv4Network(address, 32).Address, names);
        }

        public RoutingDirection ForAddress(IPAddress address, IEnumerable<string> names)
        {
            return DirectionAt(core.Select(MatchAddressRank(address, names)));
        }

        public RoutingDirection ForKnownAddress(uint address, string[] names, IEnumerable<string> expired,
            Func<string, bool> connected, out bool named)
        {
            return ForKnownAddress(new IPv4Network(address, 32).Address, names, expired, connected, out named);
        }

        public RoutingDirection ForKnownAddress(IPAddress address, string[] names, IEnumerable<string> expired,
            Func<string, bool> connected, out bool named)
        {
            named = names.Length != 0;
            int winner = MatchAddressRank(address, names);
            if (named || winner >= 0)
                return DirectionAt(core.Select(winner));

            // Only use history when there is no current claim on the address.
            var duringOutage = expired.Where(name =>
            {
                var direction = ForName(name);
                return direction != null && direction.Profile != RoutingDirections.Direct && !connected(direction.Profile);
            }).ToArray();
            named = duringOutage.Length != 0;
            return ForAddress(address, duringOutage);
        }

        private int MatchAddressRank(IPAddress address, IEnumerable<string> names)
        {
            int rank = -1;
            foreach (string name in names)
            {
                int candidate = core.MatchDomain(name);
                if (candidate >= 0 && (rank < 0 || candidate < rank))
                    rank = candidate;
            }
            return core.MatchAddress(address, rank);
        }

        private RoutingDirection DirectionAt(int rank)
        {
            return rank < 0 ? null : active[rank];
        }

        /// Networks of each active direction, IPv4 and IPv6, cut so that none overlaps an exception
        /// or a network of a higher direction: WFP filters need exact ranges.
        public IEnumerable<KeyValuePair<IPPrefix, RoutingDirection>> Networks(IEnumerable<IPPrefix> exceptions)
        {
            var lanes = Enumerable.Range(0, active.Length)
                .Select(i => user[i].Networks.Concat(server[i].Networks).Select(IPPrefix.From)
                    .Concat(user[i].Networks6).Concat(server[i].Networks6).Select(network => network.ToString()).ToArray())
                .ToArray();
            var laid = (object[])RoutingCore.Call("layout_networks",
                new { exceptions = exceptions.Select(network => network.ToString()).ToArray(), lanes = lanes });
            foreach (Dictionary<string, object> item in laid)
            {
                IPPrefix network;
                if (!IPPrefix.TryParse((string)item["network"], out network))
                    throw new System.IO.InvalidDataException();
                yield return new KeyValuePair<IPPrefix, RoutingDirection>(network, active[Convert.ToInt32(item["lane"])]);
            }
        }
    }
}
