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
        internal sealed partial class VirtualAdapter
        {
            private readonly Dictionary<uint, TcpListener> resolvers = new Dictionary<uint, TcpListener>();
            private readonly Dictionary<uint, string> exits = new Dictionary<uint, string>();
            private int dnsPort;

            private string ResolverTag(RoutingDirection lane)
            {
                var upstream = owner.Upstream(owner.policy.DecisionFor(lane).Resolver);
                uint index = upstream == null ? 0 : upstream.Index;
                if (!resolvers.ContainsKey(index))
                {
                    var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
                    resolvers.Add(index, listener);
                    listener.Start(128);
                }
                return "resolver-" + index;
            }

            private string Outbound(RoutingDirection lane, bool ipv6)
            {
                uint index = owner.PathIndex(owner.policy.DecisionFor(lane, ipv6));
                if (index == 0 || (ipv6 && index == owner.direct.Index && owner.gateway6.Missing)) return null;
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

            private void AddRoute(List<object> rules, IPPrefix pool, RoutingDirection lane, DirectionRules match)
            {
                string[] networks = match == null ? new string[0] : pool.IsIPv6
                    ? match.Networks6.Select(prefix => prefix.ToString()).ToArray()
                    : match.Networks.Select(net => IPPrefix.From(net).ToString()).ToArray();
                if (match != null && networks.Length == 0 && match.Domains.Length == 0) return;
                // The original destination is a domain after FakeIP reverse lookup.
                // The TUN source still identifies the requested address family.
                var rule = new Dictionary<string, object> { { "inbound", "aliases" },
                    { "source_ip_cidr", new[] { pool.ToString() } } };
                if (match != null && match.Domains.Length > 0) rule.Add("domain_suffix", match.Domains);
                if (networks.Length > 0) rule.Add("ip_cidr", networks);
                string outbound = Outbound(lane, pool.IsIPv6);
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
                var tun = new
                {
                    type = "tun", tag = "aliases", interface_name = name,
                    address = pools.Select(p => p.Address + (p.IsIPv6 ? "/128" : "/32")).ToArray(),
                    mtu = 1500, auto_route = false, dns_mode = "disabled", stack = "gvisor"
                };
                var front = new { type = "direct", tag = "system-dns", listen = "127.0.0.1",
                    listen_port = dnsPort, network = "tcp", override_address = "127.0.0.1", override_port = 53 };
                var fake = new Dictionary<string, object> { { "type", "fakeip" }, { "tag", "synthetic" } };
                var dnsRules = new List<object> {
                    new { inbound = "system-dns", query_type = new[] { "A", "AAAA" },
                        action = "route", server = "synthetic" }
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
                foreach (var lane in owner.policy.EngineLanes)
                {
                    var match = owner.policy.EngineRules(lane);
                    if (match.Domains.Length != 0)
                        dnsRules.Add(new { domain_suffix = match.Domains, action = "route", server = ResolverTag(lane) });
                    foreach (var pool in pools) AddRoute(routes, pool, lane, match);
                }
                foreach (var pool in pools) AddRoute(routes, pool, owner.policy.Fallback, null);
                routes.Add(new { inbound = "aliases", action = "reject" });
                var finalDns = ResolverTag(owner.policy.Fallback);
                var servers = new List<object>();
                foreach (var pair in resolvers)
                    servers.Add(new { type = "tcp", tag = "resolver-" + pair.Key, server = "127.0.0.1",
                        server_port = ((IPEndPoint)pair.Value.LocalEndpoint).Port });
                servers.Add(fake);
                var outputs = exits.Select(pair => new { type = "direct", tag = "exit-" + pair.Key,
                    bind_interface = pair.Value }).ToArray();
                if (outputs.Length == 0) throw new InvalidOperationException();
                return new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 }.Serialize(new
                {
                    log = new { disabled = true },
                    dns = new { servers, rules = dnsRules, final = finalDns, cache_capacity = 4096, timeout = "4s" },
                    inbounds = new object[] { front, tun }, outbounds = outputs, route = new { rules = routes }
                });
            }
        }
    }
}
#endif
