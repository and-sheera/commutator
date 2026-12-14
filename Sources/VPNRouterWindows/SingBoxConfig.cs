#if SINGBOX
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Web.Script.Serialization;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        // Compile immutable, ordered rules before allocating any ephemeral ports.
        internal Dictionary<string, object>[] EnginePlan()
        {
            var lanes = policy.EngineLanes.Concat(new[] { policy.Fallback }).Select(lane =>
            {
                var rules = lane == null ? DirectionRules.Empty : policy.EngineRules(lane);
                var decision = policy.DecisionFor(lane);
                uint index = PathIndex(decision);
                var resolver = Upstream(decision.Resolver);
                return new {
                    domains = rules.Domains,
                    networks = rules.Networks.Select(IPPrefix.From).Concat(rules.Networks6).Select(net => net.ToString()).ToArray(),
                    @interface = index == 0 ? null : index.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    direct = index == direct.Index,
                    dns = resolver != null && resolver.Index == index,
                    ipv6 = index != 0 && PathIndex(policy.DecisionFor(lane, true)) == index &&
                        (index != direct.Index || !gateway6.Missing)
                };
            }).ToArray();
            var plan = ((object[])RoutingCore.Call("engine_plan", lanes)).Cast<Dictionary<string, object>>().ToArray();
            if (plan.Length != lanes.Length) throw new InvalidDataException();
            for (int i = 0; i < lanes.Length; i++)
            {
                var expected = lanes[i].dns ? lanes[i].@interface : null;
                if (!Equals(plan[i]["resolver"], expected) || !Equals(plan[i]["exit4"], expected) ||
                    !Equals(plan[i]["exit6"], lanes[i].ipv6 ? expected : null)) throw new InvalidDataException();
            }
            return plan;
        }

        internal sealed partial class VirtualAdapter
        {
            private readonly Dictionary<uint, TcpListener> resolvers = new Dictionary<uint, TcpListener>();
            private readonly Dictionary<uint, string> exits = new Dictionary<uint, string>();
            private int dnsPort;

            private string ResolverTag(uint index)
            {
#if SINGBOX_TEST
                if (TestExchange != null)
                {
                    TestPorts[index] = 55000 + (int)index;
                    return "resolver-" + index;
                }
#endif
                if (!resolvers.ContainsKey(index))
                {
                    var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
                    resolvers.Add(index, listener);
                    listener.Start(128);
                }
                return "resolver-" + index;
            }

            private string Outbound(uint index, bool ipv6)
            {
                if (index == 0) return null;
#if SINGBOX_TEST
                if (TestExchange != null) exits[index] = "test-" + index;
#endif
                if (!exits.ContainsKey(index))
                {
                    if (!owner.protection.IsCurrentAdapter(index)) throw new IOException();
                    var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(n =>
                        n.OperationalStatus == OperationalStatus.Up && (ipv6
                        ? n.Supports(NetworkInterfaceComponent.IPv6) && n.GetIPProperties().GetIPv6Properties().Index == index
                        : n.Supports(NetworkInterfaceComponent.IPv4) && n.GetIPProperties().GetIPv4Properties().Index == index));
                    exits.Add(index, adapter.Name);
                }
                return "exit-" + index;
            }

            private void AddRoute(List<object> rules, IPPrefix pool, Dictionary<string, object> lane,
                object[] domains, bool last)
            {
                var networks = (object[])lane[pool.IsIPv6 ? "networks6" : "networks4"];
                if (!last && networks.Length == 0 && domains.Length == 0) return;
                // The original destination is a domain after FakeIP reverse lookup.
                // The TUN source still identifies the requested address family.
                var rule = new Dictionary<string, object> { { "inbound", "aliases" },
                    { "source_ip_cidr", new[] { pool.ToString() } } };
                if (domains.Length > 0) rule.Add("domain_suffix", domains);
                if (networks.Length > 0) rule.Add("ip_cidr", networks);
                string outbound = Outbound(Convert.ToUInt32(lane[pool.IsIPv6 ? "exit6" : "exit4"]), pool.IsIPv6);
                rule.Add("action", outbound == null ? "reject" : "route");
                if (outbound != null)
                {
                    rule.Add("outbound", outbound);
                    rule.Add("udp_connect", true);
                }
                rules.Add(rule);
            }

            private string Configuration(IPPrefix[] pools)
            {
                var endpoint = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
                try
                {
                    endpoint.Start();
                    dnsPort = ((IPEndPoint)endpoint.LocalEndpoint).Port;
                    return ConfigurationWithPort(pools);
                }
                finally { endpoint.Stop(); }
            }

            private string ConfigurationWithPort(IPPrefix[] pools)
            {
                var dnsRules = new List<object>();
                var routes = new List<object>();
                var plan = owner.EnginePlan();
                foreach (var lane in plan)
                {
                    var domains = (object[])lane["domains"];
                    if (domains.Length != 0)
                        dnsRules.Add(new { domain_suffix = domains, action = "route",
                            server = ResolverTag(Convert.ToUInt32(lane["resolver"])) });
                    foreach (var pool in pools) AddRoute(routes, pool, lane, domains, lane == plan.Last());
                }
                var finalDns = ResolverTag(Convert.ToUInt32(plan.Last()["resolver"]));
                var ports = resolvers.ToDictionary(pair => pair.Key, pair => ((IPEndPoint)pair.Value.LocalEndpoint).Port);
#if SINGBOX_TEST
                if (TestExchange != null) ports = TestPorts;
#endif
                return RenderConfiguration(name, dnsPort, pools, ports, exits, finalDns, dnsRules, routes);
            }

            private const string ProbeAddress = "192.0.2.17";
            private static string ProbeHost(string adapter) { return adapter + ".commutator.test"; }

            // Keep the wire document independent of live listeners, adapters and
            // VPN profiles so the packager can validate it with the pinned engine.
            private static string RenderConfiguration(string name, int dnsPort, IPPrefix[] pools,
                Dictionary<uint, int> ports, Dictionary<uint, string> exits, string finalDns,
                List<object> laneDns, List<object> laneRoutes)
            {
                var tun = new
                {
                    type = "tun", tag = "aliases", interface_name = name,
                    address = pools.Select(p => p.Address + (p.IsIPv6 ? "/128" : "/32")).ToArray(),
                    mtu = 1500, auto_route = false, dns_mode = "disabled", stack = "gvisor"
                };
                var front = new { type = "direct", tag = "system-dns", listen = "127.0.0.1",
                    listen_port = dnsPort, network = "tcp", override_address = "127.0.0.1", override_port = 53 };
                var fake = new Dictionary<string, object> { { "type", "fakeip" }, { "tag", "synthetic" } };
                string probe = ProbeHost(name);
                var dnsRules = new List<object> {
                    new { inbound = "system-dns", domain = new[] { probe }, query_type = new[] { "A" },
                        action = "predefined", rcode = "NOERROR", answer = new[] { probe + ". 0 IN A " + ProbeAddress } },
                    new { inbound = "system-dns", query_type = new[] { "A", "AAAA" },
                        action = "route", server = "synthetic", rewrite_ttl = 1 }
                };
                var routes = new List<object> {
                    new { inbound = "system-dns", action = "hijack-dns" },
                    new { inbound = "aliases", port = 53, action = "reject" }
                };
                foreach (var pool in pools)
                {
                    fake.Add(pool.IsIPv6 ? "inet6_range" : "inet4_range", pool.ToString());
                    routes.Add(new { inbound = "aliases", source_ip_cidr = new[] { pool.ToString() },
                        action = "resolve", strategy = pool.IsIPv6 ? "ipv6_only" : "ipv4_only" });
                }
                dnsRules.AddRange(laneDns);
                routes.AddRange(laneRoutes);
                routes.Add(new { inbound = "aliases", action = "reject" });
                var servers = new List<object>();
                foreach (var pair in ports)
                    servers.Add(new { type = "tcp", tag = "resolver-" + pair.Key, server = "127.0.0.1",
                        server_port = pair.Value });
                servers.Add(fake);
                var outputs = exits.Select(pair => new { type = "direct", tag = "exit-" + pair.Key,
                    bind_interface = pair.Value }).ToArray();
                if (outputs.Length == 0) throw new InvalidOperationException();
                return new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 }.Serialize(new
                {
                    log = new { disabled = true },
                    dns = new { servers, rules = dnsRules, final = finalDns, cache_capacity = 4096, timeout = "4s" },
                    inbounds = new object[] { front, tun }, outbounds = outputs,
                    // 1.14 requires an explicit resolver for dialers. Only the
                    // checked loopback backend may resolve, never the FakeIP server.
                    route = new { default_domain_resolver = finalDns, rules = routes }
                });
            }
        }
    }
}
#endif
