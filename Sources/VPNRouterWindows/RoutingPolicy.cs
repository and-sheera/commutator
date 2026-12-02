using System;
using System.Collections.Generic;
using System.Linq;

namespace Commutator
{
    internal sealed class RoutingPolicy
    {
        private readonly RoutingDirection[] active;
        private readonly DirectionRules[] user, server;
        public readonly RoutingDirection Fallback;

        public RoutingPolicy(RoutingDirections settings, Func<string, DirectionRules> serverRules)
        {
            active = settings.Items.Where(item => item.Enabled).ToArray();
            Fallback = active.FirstOrDefault(item => item.Id == settings.Fallback);
            user = active.Select(item => item == Fallback ? DirectionRules.Empty : DirectionRules.Parse(item.RuleText)).ToArray();
            server = active.Select(item => serverRules(item.Profile)).ToArray();
        }

        private int DomainRank(string name)
        {
            for (int i = 0; i < active.Length; i++)
                if (user[i].Matches(name) || server[i].Matches(name))
                    return i;
            return active.Length;
        }

        public RoutingDirection ForName(string name)
        {
            int rank = DomainRank(name);
            return rank == active.Length ? Fallback : active[rank];
        }

        public static string TrafficProfile(RoutingDirection direction, Func<string, bool> connected)
        {
            if (direction == null || direction.Profile == RoutingDirections.Direct)
                return RoutingDirections.Direct;
            if (connected(direction.Profile))
                return direction.Profile;
            return direction.BlockWhenDown ? null : RoutingDirections.Direct;
        }

        public static string ResolverProfile(string trafficProfile, Func<string, bool> hasOwnDns)
        {
            return trafficProfile == null || trafficProfile == RoutingDirections.Direct || hasOwnDns(trafficProfile)
                ? trafficProfile : RoutingDirections.Direct;
        }

        public RoutingDirection ForAddress(uint address, IEnumerable<string> names)
        {
            return MatchAddress(address, names) ?? Fallback;
        }

        public RoutingDirection ForKnownAddress(uint address, string[] names, IEnumerable<string> expired,
            Func<string, bool> connected, out bool named)
        {
            named = names.Length != 0;
            var winner = MatchAddress(address, names);
            if (named || winner != null)
                return winner ?? Fallback;

            // Only use history when there is no current claim on the address.
            var duringOutage = expired.Where(name =>
            {
                var direction = ForName(name);
                return direction != null && direction.Profile != RoutingDirections.Direct && !connected(direction.Profile);
            }).ToArray();
            named = duringOutage.Length != 0;
            return ForAddress(address, duringOutage);
        }

        private RoutingDirection MatchAddress(uint address, IEnumerable<string> names)
        {
            int rank = active.Length;
            foreach (string name in names)
                rank = Math.Min(rank, DomainRank(name));
            for (int i = 0; i < rank; i++)
                if (user[i].Networks.Any(network => network.Contains(address)) ||
                    server[i].Networks.Any(network => network.Contains(address)))
                    return active[i];
            return rank == active.Length ? null : active[rank];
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
