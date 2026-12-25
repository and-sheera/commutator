using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;

namespace Commutator
{
#if MIHOMO_TEST
    internal enum RouteReason { Normal, Outage, Unassigned, NoIPv6, UnsupportedFamily, CoreError, Conflict }

    internal sealed class RoutingDecision
    {
        public readonly string Profile, Resolver;
        public readonly RouteReason Reason;
        public static readonly RoutingDecision Failed = new RoutingDecision(null, null, RouteReason.CoreError);
        public static readonly RoutingDecision Conflict = new RoutingDecision(null, null, RouteReason.Conflict);

        private RoutingDecision(string profile, string resolver, RouteReason reason)
        {
            Profile = profile;
            Resolver = resolver;
            Reason = reason;
        }

        public DirectionHealth Health(bool dnsReady)
        {
            if (Profile == null) return DirectionHealth.Blocked;
            if (Reason == RouteReason.Outage) return DirectionHealth.DirectFallback;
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
                own_dns = tunnel != null && tunnel.HasTunnelDns };
            var reply = RoutingPolicy.TryDecision(call, "route_decision", input) as Dictionary<string, object>;

            // A missing, old or malformed reply cannot grant an ordinary exit to a VPN.
            object traffic, resolver, reason;
            if (reply == null || !reply.TryGetValue("traffic", out traffic) ||
                !reply.TryGetValue("resolver", out resolver) || !reply.TryGetValue("reason", out reason))
                return Failed;
            string why = reason as string;
            bool blocked = Equals(traffic, "blocked") && Equals(resolver, "none");
            if (family != 4 && family != 6)
                return blocked && why == "unsupported_family"
                    ? new RoutingDecision(null, null, RouteReason.UnsupportedFamily) : Failed;
            if (blocked)
            {
                if (why == "outage" && path == "tunnel_down" && block)
                    return new RoutingDecision(null, null, RouteReason.Outage);
                if (why == "unassigned" && path == "unavailable")
                    return new RoutingDecision(null, null, RouteReason.Unassigned);
                if (why == "no_ipv6" && family == 6 && path == "tunnel_up" && !input.ipv6)
                    return new RoutingDecision(null, null, RouteReason.NoIPv6);
                return Failed;
            }
            if (Equals(traffic, "direct") && Equals(resolver, "network"))
            {
                if (path == "direct" && why == "normal")
                    return new RoutingDecision(RoutingDirections.Direct, RoutingDirections.Direct, RouteReason.Normal);
                if (path == "tunnel_down" && !block && why == "outage")
                    return new RoutingDecision(RoutingDirections.Direct, RoutingDirections.Direct, RouteReason.Outage);
                return Failed;
            }
            if (Equals(traffic, "tunnel") && why == "normal" && path == "tunnel_up" && tunnel.Index != 0 &&
                (family == 4 || input.ipv6) && Equals(resolver, input.own_dns ? "tunnel" : "none"))
                return new RoutingDecision(profile, input.own_dns ? profile : null, RouteReason.Normal);
            return Failed;
        }
    }

    internal sealed class AddressMatch
    {
        public readonly RoutingDirection Direction;
        public readonly RoutingDecision Decision;
        public readonly bool Named;

        public AddressMatch(RoutingDirection direction, RoutingDecision decision, bool named)
        {
            Direction = direction;
            Decision = decision;
            Named = named;
        }
    }

#endif
    internal sealed class RoutingPolicy
    {
        private readonly RoutingDirection[] active;
        private readonly DirectionRules[] user, server;
        private readonly RoutingCore core;
        public readonly RoutingDirection Fallback;
        internal readonly RoutingDirection LocalNames;

        public RoutingPolicy(RoutingDirections settings, Func<string, DirectionRules> serverRules)
        {
            active = settings.Items.Where(item => item.Enabled).ToArray();
            // A final explicit lane outranks only the catch-all. It is never persisted.
            var local = new RoutingDirection("builtin.local", "Локальные имена", true, RoutingDirections.Direct,
                string.Join("\n", (object[])RoutingCore.Call("local_domains", new { })));
            active = active.Concat(new[] { local }).ToArray();
            LocalNames = local;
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
        }

#if MIHOMO_TEST
        private readonly Func<string, object, object> call = RoutingCore.Call;
        private readonly Dictionary<string, RoutingDecision> ipv4 = new Dictionary<string, RoutingDecision>();
        private readonly Dictionary<string, RoutingDecision> ipv6 = new Dictionary<string, RoutingDecision>();

        public RoutingPolicy(RoutingDirections settings, Func<string, DirectionRules> serverRules,
            IDictionary<string, DnsUpstream> tunnels, Func<string, object, object> call = null,
            IEnumerable<uint> rejectedAdapters = null) : this(settings, serverRules)
        {
            if (call != null) this.call = call;
            // A saved draft only needs matching. A running session freezes both families
            // before publishing the policy, even when two directions share a mutable tunnel.
            if (tunnels == null) return;
            // A recycled adapter number must never turn a tunnel decision into
            // a direct exit, even for directions that allow fallback on outage.
            var ambiguous = new HashSet<uint>(tunnels.Values.Where(tunnel => tunnel.Connected)
                .GroupBy(tunnel => tunnel.Index).Where(group => group.Count() > 1).Select(group => group.Key));
            if (rejectedAdapters != null) ambiguous.UnionWith(rejectedAdapters);
            foreach (var direction in active.Concat(new RoutingDirection[] { null }))
            {
                string id = direction == null ? "" : direction.Id;
                DnsUpstream tunnel = null;
                if (direction != null) tunnels.TryGetValue(direction.Profile, out tunnel);
                var v4 = RoutingDecision.Evaluate(direction, tunnel, 4, this.call);
                var v6 = RoutingDecision.Evaluate(direction, tunnel, 6, this.call);
                if (v4 == RoutingDecision.Failed || v6 == RoutingDecision.Failed ||
                    (tunnel != null && tunnel.Connected && ambiguous.Contains(tunnel.Index)))
                    v4 = v6 = RoutingDecision.Failed;
                ipv4.Add(id, v4);
                ipv6.Add(id, v6);
            }
        }

#endif

        // Use the original order, including pushed OpenVPN rules.
        internal IEnumerable<RoutingDirection> EngineLanes { get { return active; } }

        internal DirectionRules EngineRules(RoutingDirection direction)
        {
            int rank = Array.IndexOf(active, direction);
            if (server[rank].Count == 0) return user[rank];
            if (user[rank].Count == 0) return server[rank];
            return new DirectionRules(user[rank].Domains.Concat(server[rank].Domains),
                user[rank].Networks.Concat(server[rank].Networks),
                user[rank].Networks6.Concat(server[rank].Networks6));
        }

        public RoutingDirection ForName(string name)
        {
            return DirectionAt(core.Select(core.MatchDomain(name)));
        }

        public RoutingDirection ForAddress(IPAddress address, string name = null)
        {
            return DirectionAt(AddressRank(address, name));
        }

        private int AddressRank(IPAddress address, string name)
        {
            return core.Select(core.MatchAddress(address, name == null ? -1 : core.MatchDomain(name)));
        }

        private RoutingDirection DirectionAt(int rank)
        {
            if (rank == -1) return null;
            if (rank < 0 || rank >= active.Length) throw new InvalidDataException();
            return active[rank];
        }

#if MIHOMO_TEST
        // A missing decision is never an implicit direct exit.
        internal static object TryDecision(Func<string, object, object> call, string operation, object input)
        {
            try { return call(operation, input); }
            catch (OpenVpnSessionException) { return null; }
            catch (InvalidDataException) { return null; }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
        }

        // A shared-address diagnostic may describe the match, but never the matching text.
        public string RuleKind(IPAddress address, string name)
        {
            int domain = core.MatchDomain(name);
            int match = core.MatchAddress(address, domain);
            return match < 0 ? "fallback" : match == domain ? "domain" : "network";
        }


        // Explain only the winner chosen by the core. Never look up or print
        // another site's domain to explain a shared address.
        public string DescribeRule(RoutingDirection direction, string host, IPAddress address, bool named)
        {
            if (direction == null) return "остальной трафик";
            int rank = Array.IndexOf(active, direction);
            foreach (var rules in new[] { user[rank], server[rank] })
            {
                string source = rules == server[rank] ? "OpenVPN · " : "";
                if (named)
                    foreach (var domain in rules.Domains)
                        if (host == domain || host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
                            return source + domain;
                if (address != null)
                    foreach (var network in rules.Networks.Select(IPPrefix.From).Concat(rules.Networks6))
                        if (network.Contains(address))
                            return source + network;
            }
            return direction == Fallback ? "остальной трафик" : "DNS-привязка адреса";
        }

        public RoutingDecision DecisionFor(RoutingDirection direction, bool isIPv6 = false)
        {
            RoutingDecision decision;
            return (isIPv6 ? ipv6 : ipv4).TryGetValue(direction == null ? "" : direction.Id, out decision)
                ? decision : RoutingDecision.Failed;
        }

        public RoutingDirection ForAddress(uint address, string name = null)
        {
            return ForAddress(new IPv4Network(address, 32).Address, name);
        }

        public AddressMatch ForKnownAddress(IPAddress address, IEnumerable<string> live, IEnumerable<string> expired)
        {
            bool ipv6 = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
            // Each name competes with the network rules independently. The implicit direct
            // exit needs a rank of its own when there is no configured fallback.
            var ranks = new HashSet<int>();
            foreach (string name in live)
            {
                int rank = AddressRank(address, name);
                ranks.Add(rank < 0 ? active.Length : rank);
            }
            int network = core.MatchAddress(address, -1);
            bool unclaimed = ranks.Count == 0 && network < 0;
            foreach (string name in expired)
            {
                int rank = AddressRank(address, name);
                var decision = DecisionFor(DirectionAt(rank), ipv6);
                // A remembered block must survive a new answer for a different site.
                if (rank >= 0 && decision.Reason == RouteReason.Outage && (unclaimed || decision.Profile == null))
                    ranks.Add(rank);
            }
            if (ranks.Count == 0)
            {
                var direction = DirectionAt(core.Select(network));
                return new AddressMatch(direction, DecisionFor(direction, ipv6), false);
            }
            Func<int, RoutingDirection> owner = rank => rank == active.Length ? null : DirectionAt(rank);
            int winner = ranks.First();
            if (ranks.Count > 1)
            {
                var claims = ranks.Select(rank =>
                {
                    string profile = DecisionFor(owner(rank), ipv6).Profile;
                    return new { rank, path = profile == null ? null : profile.ToUpperInvariant() };
                }).ToArray();
                object result = TryDecision(call, "address_owner", claims);
                if (Equals(result, "conflict"))
                    return new AddressMatch(null, RoutingDecision.Conflict, true);
                if (!(result is int) || (int)result != ranks.Min() || claims.Any(claim => claim.path != claims[0].path))
                    return new AddressMatch(null, RoutingDecision.Failed, true);
                winner = (int)result;
            }
            var selected = owner(winner);
            return new AddressMatch(selected, DecisionFor(selected, ipv6), true);
        }

        /// Networks of each active direction, IPv4 and IPv6, cut so that none overlaps an exception
        /// or a network of a higher direction: WFP filters need exact ranges.
        public IEnumerable<KeyValuePair<IPPrefix, RoutingDirection>> Networks(IEnumerable<IPPrefix> exceptions)
        {
            var rules = Enumerable.Range(0, active.Length)
                .Select(i => user[i].Networks.Concat(server[i].Networks).Select(IPPrefix.From)
                    .Concat(user[i].Networks6).Concat(server[i].Networks6).ToArray())
                .ToArray();
            var excluded = exceptions.ToArray();
            var laid = call("layout_networks",
                new { exceptions = excluded.Select(network => network.ToString()).ToArray(),
                    lanes = rules.Select(lane => lane.Select(network => network.ToString()).ToArray()).ToArray() }) as object[];
            if (laid == null) throw new InvalidDataException();
            var result = new Dictionary<IPPrefix, RoutingDirection>();
            foreach (var row in laid)
            {
                var item = row as Dictionary<string, object>;
                IPPrefix network;
                object prefix, lane;
                if (item == null || !item.TryGetValue("network", out prefix) || !(prefix is string) ||
                    !IPPrefix.TryParse((string)prefix, out network) || !item.TryGetValue("lane", out lane) ||
                    !(lane is int) || (int)lane < 0 || (int)lane >= active.Length ||
                    core.MatchAddress(network.Address, -1) != (int)lane || result.ContainsKey(network))
                    throw new InvalidDataException();
                result.Add(network, active[(int)lane]);
            }
            // WFP must never receive overlapping permissions, even if the first address
            // of each returned range has the correct owner.
            var seen = new HashSet<IPPrefix>();
            foreach (var prefix in result.Keys.OrderBy(network => network.Prefix))
            {
                if (Covers(seen, prefix)) throw new InvalidDataException();
                seen.Add(prefix);
            }
            if (excluded.Any(prefix => Covers(seen, prefix))) throw new InvalidDataException();
            var byDirection = result.ToLookup(pair => pair.Value, pair => pair.Key);
            var covered = new HashSet<IPPrefix>();
            foreach (var prefix in excluded) Cover(covered, prefix);
            for (int i = 0; i < active.Length; i++)
            {
                var declared = new HashSet<IPPrefix>(rules[i]);
                foreach (var prefix in byDirection[active[i]])
                {
                    if (!Covers(declared, prefix) || Covers(covered, prefix)) throw new InvalidDataException();
                    Cover(covered, prefix);
                }
                // A lower direction or the fallback must never fill a hole in a higher one.
                if (declared.Any(rule => !Covers(covered, rule))) throw new InvalidDataException();
            }
            return result;
        }

        // Fold sibling prefixes to prove coverage even when an exception splits a rule.
        private static void Cover(HashSet<IPPrefix> covered, IPPrefix part)
        {
            while (covered.Add(part) && part.Prefix != 0)
            {
                int bit = part.Prefix - 1;
                var bytes = part.Address.GetAddressBytes();
                bytes[bit / 8] ^= (byte)(0x80 >> (bit % 8));
                if (!covered.Contains(new IPPrefix(new IPAddress(bytes), part.Prefix))) break;
                part = new IPPrefix(part.Address, (byte)bit);
            }
        }

        private static bool Covers(HashSet<IPPrefix> covered, IPPrefix part)
        {
            while (!covered.Contains(part))
            {
                if (part.Prefix == 0) return false;
                part = new IPPrefix(part.Address, (byte)(part.Prefix - 1));
            }
            return true;
        }
#endif
    }
}
