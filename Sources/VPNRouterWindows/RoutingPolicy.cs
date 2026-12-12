using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;

namespace Commutator
{
    internal sealed class RoutingDecision
    {
        public readonly string Profile, Resolver, Reason;
        public static readonly RoutingDecision Failed = new RoutingDecision(null, null, "core_error");

        private RoutingDecision(string profile, string resolver, string reason)
        {
            Profile = profile;
            Resolver = resolver;
            Reason = reason;
        }

        public DirectionHealth Health(bool dnsReady)
        {
            if (Profile == null) return DirectionHealth.Blocked;
            if (Reason == "outage") return DirectionHealth.DirectFallback;
            return dnsReady ? DirectionHealth.Ready : DirectionHealth.DnsUnavailable;
        }

        public static RoutingDecision Evaluate(RoutingDirection direction, DnsUpstream tunnel, int family,
            Func<string, object, object> call)
        {
            string profile = direction == null ? RoutingDirections.Direct : direction.Profile;
            string path = profile == RoutingDirections.Direct ? "direct" : profile.Length == 0 ? "unavailable" :
                tunnel != null && tunnel.Connected ? "tunnel_up" : "tunnel_down";
            bool block = direction == null || direction.BlockWhenDown;
            var input = new { path, family, block, ipv6 = tunnel != null && tunnel.SupportsIPv6,
                own_dns = tunnel != null && tunnel.HasOwnDns };
            Dictionary<string, object> reply;
            try { reply = call("route_decision", input) as Dictionary<string, object>; }
            catch (OpenVpnSessionException) { return Failed; }
            catch (InvalidDataException) { return Failed; }
            catch (ArgumentException) { return Failed; }
            catch (InvalidOperationException) { return Failed; }

            // A missing, old or malformed reply cannot grant an ordinary exit to a VPN.
            object traffic, resolver, reason;
            if (reply == null || !reply.TryGetValue("traffic", out traffic) ||
                !reply.TryGetValue("resolver", out resolver) || !reply.TryGetValue("reason", out reason))
                return Failed;
            string why = reason as string;
            if (Equals(traffic, "blocked") && Equals(resolver, "none") &&
                (why == "outage" || why == "unassigned" || why == "no_ipv6" || why == "unsupported_family"))
                return new RoutingDecision(null, null, why);
            if (family != 4 && family != 6) return Failed;
            if (Equals(traffic, "direct") && Equals(resolver, "network") &&
                ((path == "direct" && why == "normal") || (path == "tunnel_down" && !block && why == "outage")))
                return new RoutingDecision(RoutingDirections.Direct, RoutingDirections.Direct, why);
            if (Equals(traffic, "tunnel") && why == "normal" && path == "tunnel_up" && tunnel.Index != 0 &&
                (family == 4 || input.ipv6) && Equals(resolver, input.own_dns ? "tunnel" : "network"))
                return new RoutingDecision(profile, Equals(resolver, "tunnel") ? profile : RoutingDirections.Direct, why);
            return Failed;
        }
    }

    internal sealed class RoutingPolicy
    {
        private readonly RoutingDirection[] active;
        private readonly DirectionRules[] user, server;
        private readonly RoutingCore core;
        private readonly Func<string, object, object> call;
        private readonly Dictionary<string, RoutingDecision> ipv4 = new Dictionary<string, RoutingDecision>();
        private readonly Dictionary<string, RoutingDecision> ipv6 = new Dictionary<string, RoutingDecision>();
        public readonly RoutingDirection Fallback;

        public RoutingPolicy(RoutingDirections settings, Func<string, DirectionRules> serverRules,
            IDictionary<string, DnsUpstream> tunnels = null, Func<string, object, object> call = null)
        {
            this.call = call ?? RoutingCore.Call;
            active = settings.Items.Where(item => item.Enabled).ToArray();
            core = RoutingCore.Create(active.Length, Array.FindIndex(active, item => item.Id == settings.Fallback));
            if (core == null || core.IsInvalid) throw new InvalidDataException();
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
            // A saved draft only needs matching. A running session freezes both families
            // before publishing the policy, even when two directions share a mutable tunnel.
            if (tunnels == null) return;
            foreach (var direction in active.Concat(new RoutingDirection[] { null }))
            {
                string id = direction == null ? "" : direction.Id;
                DnsUpstream tunnel = null;
                if (direction != null) tunnels.TryGetValue(direction.Profile, out tunnel);
                var v4 = RoutingDecision.Evaluate(direction, tunnel, 4, this.call);
                var v6 = RoutingDecision.Evaluate(direction, tunnel, 6, this.call);
                if (v4 == RoutingDecision.Failed || v6 == RoutingDecision.Failed)
                    v4 = v6 = RoutingDecision.Failed;
                ipv4.Add(id, v4);
                ipv6.Add(id, v6);
            }
        }

        public RoutingDirection ForName(string name)
        {
            return DirectionAt(core.Select(core.MatchDomain(name)));
        }

        public RoutingDecision DecisionFor(RoutingDirection direction, bool isIPv6 = false)
        {
            RoutingDecision decision;
            return (isIPv6 ? ipv6 : ipv4).TryGetValue(direction == null ? "" : direction.Id, out decision)
                ? decision : RoutingDecision.Failed;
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
            if (rank == -1) return null;
            if (rank < 0 || rank >= active.Length) throw new InvalidDataException();
            return active[rank];
        }

        /// Networks of each active direction, IPv4 and IPv6, cut so that none overlaps an exception
        /// or a network of a higher direction: WFP filters need exact ranges.
        public IEnumerable<KeyValuePair<IPPrefix, RoutingDirection>> Networks(IEnumerable<IPPrefix> exceptions)
        {
            var lanes = Enumerable.Range(0, active.Length)
                .Select(i => user[i].Networks.Concat(server[i].Networks).Select(IPPrefix.From)
                    .Concat(user[i].Networks6).Concat(server[i].Networks6).Select(network => network.ToString()).ToArray())
                .ToArray();
            var laid = call("layout_networks",
                new { exceptions = exceptions.Select(network => network.ToString()).ToArray(), lanes = lanes }) as object[];
            if (laid == null) throw new InvalidDataException();
            foreach (var row in laid)
            {
                var item = row as Dictionary<string, object>;
                IPPrefix network;
                object prefix, lane;
                if (item == null || !item.TryGetValue("network", out prefix) || !(prefix is string) ||
                    !IPPrefix.TryParse((string)prefix, out network) || !item.TryGetValue("lane", out lane) ||
                    !(lane is int) || (int)lane < 0 || (int)lane >= active.Length)
                    throw new InvalidDataException();
                yield return new KeyValuePair<IPPrefix, RoutingDirection>(network, active[(int)lane]);
            }
        }
    }
}
