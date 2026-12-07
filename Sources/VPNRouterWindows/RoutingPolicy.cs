using System;
using System.Collections.Generic;
using System.Linq;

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
            }
        }

        public RoutingDirection ForName(string name)
        {
            return DirectionAt(core.Select(core.MatchDomain(name)));
        }

        public static string TrafficProfile(RoutingDirection direction, Func<string, bool> connected)
        {
            bool direct = direction == null || direction.Profile == RoutingDirections.Direct;
            switch (RoutingCore.Evaluate(direct, !direct && connected(direction.Profile), !direct && direction.BlockWhenDown))
            {
                case RoutingCore.Traffic.Direct: return RoutingDirections.Direct;
                case RoutingCore.Traffic.Tunnel: return direction.Profile;
                default: return null;
            }
        }

        public static string ResolverProfile(string trafficProfile, Func<string, bool> hasOwnDns)
        {
            return trafficProfile == null || trafficProfile == RoutingDirections.Direct || hasOwnDns(trafficProfile)
                ? trafficProfile : RoutingDirections.Direct;
        }

        public RoutingDirection ForAddress(uint address, IEnumerable<string> names)
        {
            return DirectionAt(core.Select(MatchAddressRank(address, names)));
        }

        public RoutingDirection ForKnownAddress(uint address, string[] names, IEnumerable<string> expired,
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

        private int MatchAddressRank(uint address, IEnumerable<string> names)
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

        public IEnumerable<KeyValuePair<IPv4Network, RoutingDirection>> Networks(IEnumerable<IPv4Network> exceptions)
        {
            var covered = exceptions.ToList();
            for (int i = 0; i < active.Length; i++)
            {
                foreach (var network in user[i].Networks.Concat(server[i].Networks))
                {
                    IEnumerable<IPv4Network> remaining = new[] { network };
                    foreach (var previous in covered)
                    {
                        if (previous.Prefix <= network.Prefix && previous.Contains(network.Value))
                        {
                            remaining = Array.Empty<IPv4Network>();
                            break;
                        }
                        if (network.Contains(previous.Value))
                        {
                            var cut = previous;
                            remaining = remaining.SelectMany(part => part.Excluding(cut)).ToArray();
                        }
                    }
                    foreach (var part in remaining)
                        yield return new KeyValuePair<IPv4Network, RoutingDirection>(part, active[i]);
                    covered.Add(network);
                }
            }
        }
    }
}
