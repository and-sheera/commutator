#if FAKEIP_TEST
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using Adapter = Commutator.SplitRoutingSession.VirtualAdapter;

namespace Commutator
{
    internal static partial class ServiceTests
    {
        private static void CheckStats(RoutingTrial trial, string stage, params string[] fields)
        {
            var entries = trial.Diagnostics.Snapshot().Where(line => line.Contains(" UTC " + stage + " ")).ToArray();
            if (!entries.Any(entry => fields.All(field => entry.Split(' ').Contains(field))))
                throw new Exception("Missing " + stage + " " + String.Join(" ", fields) + " in " + String.Join(" | ", entries));
            if (entries.Any(entry => entry.Contains(".test") || entry.Contains("203.0.113.") ||
                entry.Contains("192.0.2.") || entry.Contains(".ovpn")))
                throw new Exception("Private fields in traffic diagnostics");
        }

        private static void ChecksVirtualPoolStartup()
        {
            var pools = new[] { new IPPrefix(IPAddress.Parse("198.19.0.0"), 16),
                new IPPrefix(IPAddress.Parse("fd00:face::"), 112) };
            int started = 0, waits = 0, published = 0;
            WindowsIPv4.ConfigureVirtualPools(pools, pool =>
            {
                int start = waits;
                started++;
                return () => waits - start >= (pool.IsIPv6 ? 4 : 2);
            }, pool =>
            {
                Equal("4", waits.ToString());
                published++;
            }, () => { Equal("2", started.ToString()); waits++; }, CancellationToken.None);
            Equal("2", published.ToString());
            foreach (bool cancel in new[] { false, true })
            using (var source = new CancellationTokenSource())
            {
                waits = 0;
                try
                {
                    WindowsIPv4.ConfigureVirtualPools(pools, pool => () => !pool.IsIPv6,
                        pool => published++, () => { waits++; if (cancel) source.Cancel(); }, source.Token);
                    throw new Exception("Unconfirmed address accepted");
                }
                catch (InvalidOperationException) { if (cancel) throw; }
                catch (OperationCanceledException) { if (!cancel) throw; }
                Equal(cancel ? "1" : "50", waits.ToString());
                Equal("2", published.ToString());
            }
        }

        private static void ChecksAdapterRuntime()
        {
            ChecksVirtualPoolStartup();
            byte[] saved = null;
            var checkpoint = new RoutingCheckpoint(() => saved, value => saved = value);
            var real = IPAddress.Parse("203.0.113.42");
            var client = IPAddress.Parse("192.0.2.1");
            using (var wire = new LoopbackTransport(real, false))
            using (var cancellation = new CancellationTokenSource())
            using (var trial = new RoutingTrial(memory: checkpoint.Open("boot", "owner", false),
                socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, real)))
            {
                var ring = new TestRing();
                Func<Adapter> factory = () =>
                {
                    trial.Session.AttachVirtualAdapter((address, index) => address.Equals(real));
                    return new Adapter(trial.Session, new VirtualWintun(ring), wire, client);
                };
                trial.Configure(11);
                var token = cancellation.Token;
                var first = trial.Session.StartVirtualReader(token, factory);
                if (first != trial.Session.StartVirtualReader(token, () => { throw new Exception("Duplicate worker"); }))
                    throw new Exception("Worker was not reused");
                CheckStats(trial, "FakeIpStats", "state=ready");
                VirtualQuery(trial, RoutingTrial.Direct, false);
                var alias = VirtualQuery(trial, RoutingTrial.Personal, false);
                var packet = VirtualDatagram(alias, false);
                trial.Configure(11);
                if (!first.Wait(3000) || ring.Stops != 1) throw new Exception("Policy did not retire the worker");
                Equal("0", trial.Session.VirtualPacket(packet, (ep, tcp, idx) => true).ToString());
                trial.Advance(10);
                trial.Restart(checkpoint.Open("boot", "owner", true));
                trial.Configure(11);
                ring = new TestRing();
                ring.Input.Enqueue(Datagram(new IPEndPoint(client, 49152), new IPEndPoint(alias, 443), 42));
                var resumed = trial.Session.StartVirtualReader(token, factory);
                if (!SpinWait.SpinUntil(() => trial.Diagnostics.Snapshot().Any(s => s.Contains(" udp=1")), 3000))
                    throw new Exception("Cached alias failed before the next DNS request");
                wire.CheckRequest(0, 12, 42);
                cancellation.Cancel();
                if (!resumed.Wait(3000) || ring.Stops != 1 || wire.Reserved != 0)
                    throw new Exception("Cancellation left a worker or socket alive");
                CheckStats(trial, "FakeIpStats", "state=off");
                ring = new TestRing();
                ring.Input.Enqueue(new byte[65536]);
                var failed = trial.Session.StartVirtualReader(CancellationToken.None, factory);
                if (!failed.Wait(3000) || ring.Stops != 1) throw new Exception("Device failure ignored");
                CheckStats(trial, "FakeIpStats", "state=failed");
                Equal("0", trial.Session.VirtualPacket(packet, (ep, tcp, idx) => true).ToString());
                try
                {
                    trial.Session.StartVirtualReader(CancellationToken.None, factory);
                    throw new Exception("A failed worker silently restarted");
                }
                catch (OpenVpnSessionException) { }
            }
        }

        private static void ChecksSharedReplies()
        {
            var a = IPAddress.Parse("203.0.113.42");
            var b = IPAddress.Parse("203.0.113.43");
            var answer = a;
            using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, answer)))
            {
                trial.Configure(11);
                trial.Session.AttachVirtualAdapter((ip, selected) => true);
                // Reproduce the two shared destinations and the three names in
                // the report using reserved addresses and unrelated test names.
                if (VirtualQuery(trial, RoutingTrial.Direct, false).Equals(a)) throw new Exception("First A exposed");
                var first = VirtualQuery(trial, RoutingTrial.Personal, false);
                Equal(first.ToString(), VirtualQuery(trial, RoutingTrial.Personal, false).ToString());
                answer = b;
                if (VirtualQuery(trial, "b.direct.test", false).Equals(b)) throw new Exception("First B exposed");
                var second = VirtualQuery(trial, "b.test", false);
                var third = VirtualQuery(trial, "c.test", false);
                var direct = VirtualQuery(trial, "b.direct.test", false);
                if (new[] { first, second, third, direct }.Distinct().Count() != 4)
                    throw new Exception("Three names shared a virtual address");
                for (int i = 0; i < 2; i++) VirtualQuery(trial, "b.test", false);
                trial.Advance(189);
                trial.Session.MaintainBindings();
                if (VirtualQuery(trial, "b.test", false).Equals(b)) throw new Exception("Real address after expiry");
                for (int i = 0; i < 8; i++)
                {
                    trial.Advance(5);
                    var mapped = VirtualQuery(trial, i % 2 == 0 ? "b.direct.test" : "b.test", false);
                    if (mapped.Equals(b) || mapped.Equals(second) || mapped.Equals(direct))
                        throw new Exception("Old shared destination reused");
                }
                Equal("0", trial.Network.Paths[b]);
                CheckStats(trial, "FakeIpStats", "issued=18", "refused=0");
            }
        }

        private static void ChecksWorkVirtualPath()
        {
            foreach (bool ipv6 in new[] { false, true })
            foreach (string kind in new[] { "host", "network", "domain" })
            foreach (bool pushed in new[] { false, true })
            {
                bool domain = kind == "domain";
                if (domain && pushed) continue;
                var real = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
                int width = ipv6 ? 128 : 32;
                int prefix = kind == "network" ? width - 1 : width;
                string rule = domain ? RoutingTrial.Work : real + "/" + prefix;
                using (var trial = new RoutingTrial(memory: new RoutingMemory(value => { }),
                    socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, real)))
                {
                    var work = new DnsUpstream(3) { Connected = true, SupportsIPv6 = true,
                        AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } };
                    if (pushed) work.ServerRules = DirectionRules.Parse(rule);
                    var settings = new RoutingDirections("personal", new[] {
                        new RoutingDirection("work", "Работа", true, "work.ovpn", pushed ? "" : rule),
                        new RoutingDirection("personal", "Личный", true, "personal.ovpn", "")
                    });
                    var paths = new Dictionary<string, DnsUpstream> {
                        { "work.ovpn", work },
                        { "personal.ovpn", new DnsUpstream(65) { Connected = true, SupportsIPv6 = true,
                            AdapterDns = new[] { IPAddress.Parse("198.51.100.54") } } }
                    };
                    var session = trial.Session;
                    session.Configure(settings, paths);
                    // Do not stub the egress as always available. Split OpenVPN
                    // has no default route and needs its own row for this IP.
                    Func<IPAddress, uint, bool> available = (ip, index) =>
                        trial.Network.BestRouteOnInterface(ip, index).UsesAdapter(index);
                    session.AttachVirtualAdapter(available);
                    Func<IPAddress, uint> send = alias => session.VirtualPacket(VirtualDatagram(alias, true),
                        (ep, tcp, index) => tcp && ep.Address.Equals(real));
                    IPAddress other = null;
                    if (domain)
                    {
                        other = VirtualQuery(trial, RoutingTrial.Personal, ipv6);
                        Equal("65", send(other).ToString());
                        trial.Network.FailNextAdd = real;
                        VirtualQuery(trial, RoutingTrial.Work, ipv6, true);
                        CheckStats(trial, "FakeIpStats", "lastRefusal=path");
                        Equal("0", trial.Network.Paths[real]);
                        Equal("65", send(other).ToString());
                    }
                    else Equal(prefix.ToString(), trial.Network.BestRouteOnInterface(real, 3).Prefix.ToString());

                    var name = domain ? RoutingTrial.Work : RoutingTrial.Personal;
                    Equal(domain ? "3" : "65", session.SelectUpstream(name).Index.ToString());
                    var first = VirtualQuery(trial, name, ipv6);
                    Equal("0", trial.Network.Paths[real]);
                    Equal(prefix.ToString(), trial.Network.BestRouteOnInterface(real, 3).Prefix.ToString());
                    Equal("3", send(first).ToString());
                    Equal("0", send(real).ToString());
                    if (other != null) Equal("65", send(other).ToString());

                    session.Configure(settings, paths);
                    session.AttachVirtualAdapter(available);
                    Equal("3", send(first).ToString());
                    Equal("0", trial.Network.Paths[real]);
                    if (other != null) Equal("65", send(other).ToString());
                    trial.Advance(61);
                    session.MaintainBindings();
                    Equal("0", send(first).ToString());
                    Equal(domain ? "-1" : prefix.ToString(), trial.Network.BestRouteOnInterface(real, 3).Prefix.ToString());
                }
            }
        }

        private static void ChecksTcpReasons()
        {
            ChecksWorkVirtualPath();
            foreach (bool pushed in new[] { false, true })
            using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, IPAddress.Parse("203.0.113.42"))))
            {
                var work = new DnsUpstream(3) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } };
                string network = "203.0.113.42/31";
                if (pushed) work.ServerRules = DirectionRules.Parse(network);
                var settings = new RoutingDirections("personal", new[] {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", pushed ? "" : network),
                    new RoutingDirection("personal", "Личный", true, "personal.ovpn", "")
                });
                var paths = new Dictionary<string, DnsUpstream> {
                    { "work.ovpn", work },
                    { "personal.ovpn", new DnsUpstream(71) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.54") } } }
                };
                trial.Session.Configure(settings, paths);
                trial.Session.AttachVirtualAdapter((ip, selected) => true);
                var local = IPAddress.Parse("192.0.2.2");
                var other = IPAddress.Parse("203.0.113.43");
                var index = new Dictionary<IPAddress, uint> { { local, 3 } };
                VirtualQuery(trial, RoutingTrial.Personal, false);
                int known = pushed ? 204 : 4;
                int count = pushed ? 234 : 8;
                var rows = Enumerable.Range(0, count).Select(i => Tuple.Create(new IPEndPoint(local, 49000 + i),
                    new IPEndPoint(i < known ? trial.Site : other, 443))).ToArray();
                var session = trial.Session;
                session.ObserveTcp(rows, index, trial.Network.Clock);
                session.ObserveTcp(rows, index, trial.Network.Clock);
                CheckStats(trial, "TcpStats", "interface=3", "connections=" + count, "dnsOther=" + known,
                    "dnsUnknown=" + (count - known));
                CheckStats(trial, "TcpPaths", (pushed ? "openvpn=" : "network=") + count, "otherNetwork=" + known,
                    "missing=" + (count - known), "dnsMismatch=0", "matched=" + count);
                VirtualQuery(trial, "another.test", false);
                var next = Tuple.Create(new IPEndPoint(local, 50000), new IPEndPoint(trial.Site, 443));
                session.ObserveTcp(new[] { next }, index, trial.Network.Clock);
                CheckStats(trial, "TcpPaths", "ambiguous=1", "uncertain=1");
                trial.Session.Configure(settings, paths);
                index[local] = 71;
                session.ObserveTcp(rows.Skip(known), index, trial.Network.Clock);
                session.ObserveTcp(rows.Skip(known + 1), index, trial.Network.Clock);
                session.ObserveTcp(rows.Skip(known), index, trial.Network.Clock);
                CheckStats(trial, "TcpPaths", "generation=2", "interface=71", "initialMismatch=" + (count - known),
                    "newMismatch=1", "otherNetwork=0", "initialExpected=3", "initialFamily=IPv4",
                    pushed ? "initialRule=openvpn" : "initialRule=network");
            }
        }

        private static void ChecksAdapterBurst()
        {
            var real = IPAddress.Parse("203.0.113.42");
            var client = IPAddress.Parse("192.0.2.1");
            var ring = new TestRing();
            using (var wire = new LoopbackTransport(real, false))
            using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, real)))
            {
                trial.Configure(11);
                var session = trial.Session;
                session.AttachVirtualAdapter((ip, index) => ip.Equals(real));
                var reader = new Adapter(session, new VirtualWintun(ring), wire, client);
                VirtualQuery(trial, RoutingTrial.Direct, false);
                var alias = new IPEndPoint(VirtualQuery(trial, RoutingTrial.Personal, false), 443);
                for (int i = 0; i < 1025; i++)
                    ring.Input.Enqueue(Datagram(new IPEndPoint(client, 49000 + i), alias, 42));
                reader.Poll();
                Equal("32", ring.Releases.ToString());
                if (!reader.MoreWork) throw new Exception("Full input burst stalled");
                while (ring.Input.Count != 0)
                    if (!reader.Poll()) throw new Exception("Reader stopped under load");
                Equal("1024", wire.Reserved.ToString());
                Equal("1025", ring.Releases.ToString());
                CheckStats(trial, "FakeIpStats", "udpLimited=1", "tcpLimited=0");
                trial.Advance(120);
                reader.Poll();
                Equal("0", wire.Reserved.ToString());
                Equal("0", trial.Network.Paths[real]);
            }
        }
    }
}
#endif
