using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed partial class LeakProtection
    {
        internal static void CheckResolverDrops()
        {
            var resolvers = new[] { IPAddress.Parse("192.0.2.1") };
            var drop = new NetEvent { Protocol = 17, RemotePort = 53, Remote = 0xc0000201 };
            if (!ResolverDrop(drop, resolvers)) throw new Exception("Missing physical UDP DNS");
            if (ResolverDrop(drop, resolvers, 6) || !ResolverDrop(drop, resolvers, 17))
                throw new Exception("Mixed TCP and UDP startup drops");
            drop.Protocol = 6;
            if (!ResolverDrop(drop, resolvers)) throw new Exception("Missing physical TCP DNS");
            drop.RemotePort = 80;
            if (ResolverDrop(drop, resolvers)) throw new Exception("HTTP counted as DNS");
            drop.RemotePort = 53;
            drop.Remote++;
            if (ResolverDrop(drop, resolvers)) throw new Exception("Wrong resolver matched");
            var totals = new VpnDrops();
            totals.Add(17, 53, "commutator-base");
            totals.Add(6, 53, "commutator-policy");
            totals.Add(17, 53, "other");
            totals.Add(17, 53, "unknown-removed");
            if (totals.Summary(true, true) != "отказов=4, фильтры Коммутатора=2, другие=1, владелец неизвестен=1 (выборка может быть неполной)")
                throw new Exception("Misattributed DNS drops");
        }

        internal static void TestOpenVpnDropLines(List<string> lines, DateTime at)
        {
            var item = new NetEvent { Time = at.ToFileTimeUtc(), Protocol = 17, RemotePort = 1194,
                Remote = 0xc0000201, LocalPort = 45678 };
            var guard = new GuardRule(Connect, GuardRuleKind.BlockAll);
            var filter = new Filter { Layer = guard.Layer, Key = guard.Key, Sublayer = sublayer,
                Action = new FilterAction { Type = Block }, Display = new DisplayData { Name = Name } };
            var owner = ClassifyFilter(filter.Sublayer, filter.Key, filter.Layer, filter.Action.Type, filter.Display.Name);
            lines.Add(DropLine(item, 354842, 48, new DropFilter { Owner = owner, Rule = DropRule(filter, owner) }));

            var conditions = new[] { Scalar(RemotePort, UInt16, DnsPort) };
            var pinned = GCHandle.Alloc(conditions, GCHandleType.Pinned);
            try
            {
                filter.Key = Guid.Empty;
                filter.ConditionCount = 1;
                filter.Conditions = pinned.AddrOfPinnedObject();
                filter.Weight = new Value { Type = UInt8, Data = new IntPtr(DnsBlockWeight) };
                if (DropRule(filter, "commutator-policy") != "запрет внешнего DNS" ||
                    DropRule(filter, "other") != null) throw new Exception("Wrong DNS drop owner");
                conditions[0] = Scalar(RemotePort, UInt16, 443);
                if (DropRule(filter, "commutator-policy") != null) throw new Exception("Guessed unrelated rule");
            }
            finally { pinned.Free(); }
            item.Time = at.AddMilliseconds(-1).ToFileTimeUtc();
            item.Protocol = 6;
            item.RemotePort = 443;
            lines.Add(DropLine(item, 42, 48, new DropFilter { Owner = UnknownOwner(FilterMissing) }));
        }
    }

    internal sealed partial class SplitRoutingSession
    {
        internal void CheckTransportSnapshot(IPAddress server, uint tun, string expected)
        {
            string snapshot = OpenVpnRouteSnapshot(server, tun);
            if (!snapshot.Contains(expected) || snapshot.Contains(server.ToString()))
                throw new Exception("Invalid OpenVPN route snapshot: " + snapshot);
        }

        internal void TestEarlierSessionStart() { dropWindowStart = DateTime.UtcNow.AddMinutes(-3); }
        internal void TestNextWindow() { nextDropCheck = 0; }

        internal void CheckServerPriority()
        {
            var settings = new RoutingDirections("work", new[] {
                new RoutingDirection("work", "Work", true, "work.ovpn", "paused.test"),
                new RoutingDirection("direct", "Direct", true, "direct", "corp.internal\n10.20.0.0/16")
            });
            taps["work.ovpn"] = new TapPath { Adapter = "Commutator TAP",
                Rules = DirectionRules.Parse("corp.internal\n10.20.0.0/16"),
                Dns = new[] { IPAddress.Parse("10.1.0.53") } };
            var lanes = Inputs(new VpnProfiles(catalog), settings, CancellationToken.None);
            var plan = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                physical = "Ethernet", device = "cmip-test", generation = 0, port = 1053,
                probe = "sample.commutator.test", independent = true, lanes
            });
            var config = (string)plan["config"];
            if (policy.ForName("mail.corp.internal") != policy.Fallback || config.Contains("paused.test") ||
                !config.Contains("DOMAIN-SUFFIX,corp.internal,guard-lane-0") ||
                !config.Contains("IP-CIDR,10.20.0.0/16,guard-lane-0") ||
                !config.Contains("udp://10.1.0.53:53#guard-lane-0") || !config.Contains("MATCH,guard-lane-0") ||
                ((object[])plan["checks"]).Length != 1)
                throw new Exception("Default tunnel lost PUSH priority or started twice");
        }

        internal void CheckSharedGrant()
        {
            var a = new RoutingDirection("first", "First", true, "first.conf", "first.test");
            var b = new RoutingDirection("copy", "Copy", true, "copy.conf", "");
            monitorRoutes["lane-0"] = a;
            monitorRoutes["lane-1"] = b;
            BindExits(new object[] { "lane-0", "lane-0" });
            var open = new ClientAccess(null, null, new HashSet<string> { a.Profile }, canonicalProfiles);
            var closed = new ClientAccess(null, open, new HashSet<string>(), canonicalProfiles);
            var again = new ClientAccess(null, closed, new HashSet<string> { a.Profile }, canonicalProfiles);
            if (open.Grant(a) == null || open.Grant(a) != open.Grant(b) || closed.Grant(b) != null ||
                again.Grant(b) == null || again.Grant(b) == open.Grant(b))
                throw new Exception("Duplicate profile did not follow its canonical grant");
        }

        internal void CheckDialDropWindow(RoutingDirections settings)
        {
            LeakProtection.CheckResolverDrops();
            var monitor = new EngineMonitor(new Dictionary<string, RoutingDirection> {
                { "lane-1", settings.Items[2] }, { "lane-3", settings.Items[1] }
            }, policy);
            var lines = new List<string>();
            var updates = new RoutingUpdates(settings) { Probe = lines.Add };
            const string dial = "[TCP] dial lane-1 (match DomainSuffix/test) 127.0.0.1:8080 --> private.test:443 error: ";
            const string timeout = dial + "dns resolve failed: context deadline exceeded";
            int reads = 0;
            DateTime last = DateTime.MinValue;
            TestVpnDrops = (exe, from, to, stop, details) =>
            {
                if (exe != Path.Combine(catalog, "mihomo.exe") || from >= to || to > DateTime.UtcNow ||
                    from < last || to - from > TimeSpan.FromSeconds(15))
                    throw new Exception("Invalid WFP dial window");
                last = to;
                Interlocked.Increment(ref reads);
                return "нет записей об отказах";
            };
            Action<long> tick = now => ObserveDialDrops(monitor, updates, now, CancellationToken.None);
            monitor.Failed(timeout);
            tick(0);
            updates.DiagnosticsRequested = () => true;
            monitor.Failed(dial + "i/o timeout");
            monitor.Failed(dial + "dns resolve failed: couldn't find ip");
            monitor.Failed(timeout.Replace("lane-1", "lane-3"));
            tick(1);
            if (dialDrops != null) throw new Exception("Unrelated dial or closed diagnostics triggered a WFP read");
            for (int i = 0; i < 36; ++i) monitor.Failed(timeout);
            if (!SpinWait.SpinUntil(() => { tick(10); return lines.Count != 0; }, 1200))
                throw new Exception("No WFP evidence during client DNS timeouts with healthy startup probes");
            if (reads != 1 || !lines.Single().Contains("DNS обычной сети") || lines[0].Contains("private.test"))
                throw new Exception("Wrong client DNS WFP report");
            monitor.Failed(timeout);
            tick(1000);
            if (dialDrops != null || reads != 1) throw new Exception("WFP requested for every retry");
            if (!SpinWait.SpinUntil(() => { tick(5100); return lines.Count == 2; }, 1200) || reads != 2)
                throw new Exception("Lost next WFP window");
        }

        internal void CheckIndependentDiagnostics(RoutingDirections settings)
        {
            var lines = new List<string>();
            var updates = new RoutingUpdates(settings) { Probe = lines.Add };
            var at = DateTime.UtcNow;
            for (int i = 0; i < 10; i++)
                ReportIndependentProbes(updates, "work", new[] { "a" }, new[] { "timeout" }, at, at, i);
            ReportIndependentProbes(updates, "personal", new[] { "b" }, new[] { "timeout" }, at, at.AddMilliseconds(10), 11);
            if (lines.Count != 9 || !lines.Last().Contains("personal") || failedRound != 11)
                throw new Exception("First failure on another lane was throttled");
            var reader = new VirtualAdapter(this, null);
            reader.TestCommit = (a, b) => { };
            reader.TestPool(0, "198.19.0.1/18");
            reader.RecordCheck(updates, 0, 0, false, false);
            reader.TestPool(0, "198.19.0.1/18", 42);
            if (!MihomoSummary().Contains("адресов=42/")) throw new Exception("Stale pool summary");
        }

        internal void CheckBlockedPush(string log, string push)
        {
            File.WriteAllText(log, push.Replace(",dhcp-option DNS 10.55.0.53", ""));
            var a = IPAddress.Parse("192.0.2.11");
            var b = IPAddress.Parse("192.0.2.12");
            var summary = PushDnsSummary(new[] { a }, new[] { b });
            if (summary.Contains("192.0.2") || !summary.Contains("адреса изменились") ||
                !PushDnsSummary(new[] { a, b }, new[] { b, a }).Contains("только порядок"))
                throw new Exception("DNS change classification or privacy");
            var reader = new VirtualAdapter(this, null);
            reader.BindTestOpenVpn(new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17));
            if (taps["test"].Dns.Length != 0) throw new Exception("Expected a TAP without DNS");
            InspectBlockedTaps();
            File.AppendAllText(log, "SIGUSR1[soft,ping-restart] received, process restarting\n" +
                push.Replace("PUSH_REPLY,", "PUSH_REPLY,dhcp-option DOMAIN new.test,"));
            try { InspectBlockedTaps(); }
            catch (TapPolicyChange change)
            {
                var tunnel = tapProcesses["test"];
                var updates = new RoutingUpdates(RoutingDirections.Default());
                ApplyTapPolicy(change, updates);
                if (tapProcesses["test"] != tunnel || tunnel.HasExited || taps["test"].Dns.Length != 1 ||
                    !updates.ServerRules["test"].Domains.Contains("new.test") || MihomoPublished)
                    throw new Exception("Changed PUSH did not preserve the OpenVPN session under guard");
                File.AppendAllText(log, "SIGUSR1[soft,ping-restart] received, process restarting\n" +
                    push.Replace("PUSH_REPLY,", "PUSH_REPLY,route 10.77.0.0 255.255.0.0,"));
                try { IndependentTapWait(taps["test"], tunnel, false, true); }
                catch (TapPolicyChange routes)
                {
                    ApplyTapPolicy(routes, updates);
                    if (tapProcesses["test"] != tunnel || tunnel.HasExited || MihomoPublished ||
                        updates.ServerRules["test"].Networks.Length != 1 || updates.ServerRules["test"].Domains.Length != 0)
                        throw new Exception("Route replacement lost OpenVPN or retained obsolete policy");
                    updates.RequiredTaps.Add("test");
                    independentRetries["personal"] = 5000;
                    File.AppendAllText(log, "SIGUSR1[soft,ping-restart] received, process restarting\n" +
                        push.Replace(",dhcp-option DNS 10.55.0.53", ""));
                    try { IndependentTapWait(taps["test"], tunnel, false, true); }
                    catch (TapPolicyChange missing)
                    {
                        ApplyTapPolicy(missing, updates);
                        if (!LostTapDns(updates)) throw new Exception("Required DNS silently discarded");
                        using (var stop = new CancellationTokenSource(3000))
                        {
                            File.AppendAllText(log, "SIGUSR1[soft,ping-restart] received, process restarting\n" + push);
                            WaitForRequiredTapDns(updates, updates.Current, stop.Token).GetAwaiter().GetResult();
                        }
                        if (LostTapDns(updates) || tapProcesses["test"] != tunnel || tunnel.HasExited ||
                            independentRetries["personal"] != 5000 || MihomoPublished)
                            throw new Exception("Required DNS recovery lost isolation or restarted OpenVPN");
                        return;
                    }
                    throw new Exception("Missing DNS kept stale rules");
                }
                throw new Exception("New routes did not invalidate Mihomo");
            }
            throw new Exception("Changed PUSH on a blocked TAP failed to invalidate plan");
        }

        internal sealed partial class VirtualAdapter
        {
            internal async Task TestProbeEgress(EngineMonitor monitor, VpnProcess child, int listener, int upstream,
                CancellationToken stop)
            {
                Telemetry = monitor;
                process = child;
                dnsPort = listener;
                probeServerPort = upstream;
                using (var sink = new UdpClient(new IPEndPoint(IPAddress.Loopback, upstream)))
                {
                    var probe = ProbeIndependent(new[] { "lane-0" }, stop, () => true);
                    IPEndPoint remote = null;
                    sink.Client.ReceiveTimeout = 2500;
                    var packet = sink.Receive(ref remote);
                    if (DnsQuestion.Read(packet).QueryType != 16) throw new Exception("Missing TXT in UDP sink");
                    if ((await probe)[0] != TimeoutReason ||
                        !ProbeDetails.Contains("выход UDP · отправлено=" + packet.Length + " Б · получено=0 Б") ||
                        ProbeDetails.Contains("127.0.") || ProbeDetails.Contains(".test"))
                        throw new Exception("Missing VPN egress for silent DNS: " + ProbeDetails);
                    sink.Receive(ref remote); // Second TXT from the timed-out round.
                    var privateProbe = ProbeIndependent(new[] { "lane-0" }, stop, () => false);
                    sink.Receive(ref remote);
                    if ((await privateProbe)[0] != TimeoutReason || !ProbeDetails.Contains("нет снимка Mihomo"))
                        throw new Exception("Read controller with diagnostics closed");
                }
            }

            internal async Task TestIndependentDns(CancellationToken stop)
            {
                var socket = new TcpListener(IPAddress.Loopback, 0);
                try
                {
                    socket.Start();
                    dnsPort = ((IPEndPoint)socket.LocalEndpoint).Port;
                    var clock = Stopwatch.StartNew();
                    var check = ProbeIndependent(new[] { "lane-0", "lane-1" }, stop);
                    using (stop.Register(socket.Stop))
                    using (var first = await socket.AcceptTcpClientAsync())
                    using (var second = await socket.AcceptTcpClientAsync())
                    {
                        var packet = await SplitDnsProxy.ReadFrameAsync(first.GetStream(), stop);
                        var slow = DnsQuestion.Read(packet);
                        var silent = DnsQuestion.Read(await SplitDnsProxy.ReadFrameAsync(second.GetStream(), stop));
                        int index = slow.Name.Contains(".lane-0.") ? 0 : 1;
                        if (slow.QueryType != 16 || silent.QueryType != 16 || !silent.Name.Contains(".lane-" + (1 - index) + "."))
                            throw new Exception("Expected parallel TXT probes on distinct VPNs");
                        using (var extra = await socket.AcceptTcpClientAsync())
                        using (var another = await socket.AcceptTcpClientAsync())
                        {
                            var names = new HashSet<string> { slow.Name, silent.Name };
                            var lanes = new HashSet<int>();
                            foreach (var client in new[] { extra, another })
                            {
                                var q = DnsQuestion.Read(await SplitDnsProxy.ReadFrameAsync(client.GetStream(), stop));
                                if (q.QueryType != 16 || !names.Add(q.Name)) throw new Exception("Expected a fresh TXT");
                                if (q.Name.Contains(".lane-0.")) lanes.Add(0);
                                if (q.Name.Contains(".lane-1.")) lanes.Add(1);
                            }
                            if (lanes.Count != 2 || clock.ElapsedMilliseconds < 700 || clock.ElapsedMilliseconds > 1600)
                                throw new Exception("Expected one delayed TXT per pending VPN");
                            await SplitDnsProxy.WriteFrameAsync(first.GetStream(), slow.NoData(packet), stop);
                            await check;
                        }
                        var results = await check;
                        if (results[index] != null || results[1 - index] != TimeoutReason ||
                            clock.ElapsedMilliseconds < 1900 || clock.ElapsedMilliseconds > 2600 ||
                            socket.Pending() || ProbeRetries != 2 ||
                            !ProbeDetails.Contains("lane-" + (1 - index) + " тайм-аут после отправки") ||
                            !ProbeDetails.Contains("lane-" + index + " ответ за") || ProbeDetails.Contains(".test"))
                            throw new Exception("Both attempts must share the original deadline and accept a slow first reply");
                    }
                    clock.Restart();
                    var rescue = ProbeIndependent(new[] { "lane-1" }, stop);
                    using (var lost = await socket.AcceptTcpClientAsync())
                    using (var backup = await socket.AcceptTcpClientAsync())
                    {
                        var packet = await SplitDnsProxy.ReadFrameAsync(backup.GetStream(), stop);
                        var question = DnsQuestion.Read(packet);
                        await SplitDnsProxy.WriteFrameAsync(backup.GetStream(), question.NoData(packet), stop);
                        if ((await rescue)[0] != null || ProbeRetries != 1 || clock.ElapsedMilliseconds >= 1900 ||
                            !ProbeDetails.Contains("отмена после ответа / ответ за") || socket.Pending())
                            throw new Exception("Second reply must cancel the silent first attempt");
                    }
                    var fast = ProbeIndependent(new[] { "lane-0" }, stop);
                    using (var client = await socket.AcceptTcpClientAsync())
                    {
                        var packet = await SplitDnsProxy.ReadFrameAsync(client.GetStream(), stop);
                        await SplitDnsProxy.WriteFrameAsync(client.GetStream(), DnsQuestion.Read(packet).NoData(packet), stop);
                        if ((await fast)[0] != null || ProbeRetries != 0 || socket.Pending())
                            throw new Exception("Fast answer must not trigger another TXT");
                    }
                    var both = await ProbeIndependent(new[] { "lane-0", "lane-1" }, stop);
                    if (both.Any(result => result != TimeoutReason) ||
                        !ProbeDetails.Contains("lane-0 тайм-аут после отправки") ||
                        !ProbeDetails.Contains("lane-1 тайм-аут после отправки"))
                        throw new Exception("Both timeouts must retain their socket stage");
                }
                finally { socket.Stop(); }
            }

            internal Action<DirectionRules, DirectionRules> TestRoutes;
            internal Func<IPv4Network[], Action> TestBlockRoutes;

            internal Task TestIndependent(RoutingUpdates updates, Action<string, string[]> report, CancellationToken stop)
            {
                checks = new[] { "lane-0", "lane-1" };
                hasDirect = updates.Current.Items.Any(d => d.Enabled && d.Profile == RoutingDirections.Direct);
                owner.policy = new RoutingPolicy(updates.Current, key => owner.taps.ContainsKey(key)
                    ? owner.taps[key].Rules : DirectionRules.Empty);
                owner.monitorRoutes["lane-0"] = updates.Current.Items[0];
                owner.monitorRoutes["lane-1"] = updates.Current.Items[1];
                if (TestRoutes != null)
                {
                    Work = updates.Current.Items[0];
                    Telemetry = new EngineMonitor(owner.monitorRoutes, owner.policy);
                }
                TestPublish = () => { throw new Exception("Global grant"); };
                return owner.MonitorIndependent(this, 20, updates, updates.Current, report, stop);
            }
        }
    }

    internal static partial class ServiceTests
    {
        private static void CheckStartupDns(RoutingDns dns, RoutingController service, DesktopClient client)
        {
            Action<RoutingDns, string, byte, bool> send = (target, host, type, tcp) =>
            {
                var packet = DnsQuestion.AddressQuery(host);
                packet[packet.Length - 3] = type;
                var reply = target.ResolveAsync(null, packet, tcp).GetAwaiter().GetResult();
                if ((reply[3] & 15) != 2) throw new Exception("Expected local SERVFAIL");
            };
            const string first = "private.work.test", second = "probe.test";
            for (int i = 0; i < 14; i++) send(dns, first, 1, false);
            send(dns, first, 28, false);
            send(dns, first, 1, true);
            send(dns, second, 65, false);
            var trace = new ConnectivityTrace(new[] { second }, delegate { });
            var anonymous = dns.StartupReport(false, trace).Single();
            if (!anonymous.Contains("SERVFAIL=17 · групп=4") || !anonymous.Contains("№1 · A/UDP ×14") ||
                !anonymous.Contains("№1 · AAAA/UDP ×1") || !anonymous.Contains("№1 · A/TCP ×1") ||
                !anonymous.Contains("№2 · HTTPS/UDP ×1 · совпадение с целью NCSI"))
                throw new Exception("Incorrect startup DNS groups");
            var request = new[] { "directions.diagnostic-report", "startup-dns" };
            foreach (var lines in new[] { service.Dispatch(new[] { request[0] }), service.Dispatch(request, Bob) })
                if (!lines.Any(s => s.Contains("SERVFAIL=17")) ||
                    lines.Any(s => s.Contains(first) || s.Contains(second) || s.StartsWith("StartupDnsLocal ")))
                    throw new Exception("Private startup names in a shared report");
            var json = new System.Web.Script.Serialization.JavaScriptSerializer();
            var replyData = json.Deserialize<Dictionary<string, object>>(client.Reply("{\"op\":\"poll\",\"view_log\":true}"));
            var log = (Dictionary<string, object>)replyData["log"];
            string details = (string)log["startup_dns"];
            if (!details.Contains(first) || !details.Contains(second)) throw new Exception("Missing private DNS details");
            var safe = ((System.Collections.IEnumerable)log["lines"]).Cast<string>().ToArray();
            var copied = client.LogReport((string)log["summary"], safe);
            if (safe.Any(s => s.Contains(first) || s.Contains(second)) || copied.Contains(first) ||
                copied.Contains(second) || !copied.Contains("A/UDP ×14"))
                throw new Exception("Incorrect startup DNS export");

            var listener = new TestDns();
            var limited = new RoutingDns(listener, listener.Open);
            limited.PrepareAsync().GetAwaiter().GetResult();
            for (int i = 0; i < 70; i++) send(limited, "name" + i + ".test", 1, false);
            send(limited, "name0.test", 1, false);
            var rows = limited.StartupReport(true, null);
            if (!rows[0].Contains("SERVFAIL=71 · групп=64 · без детализации=6") ||
                !rows[1].Contains("name0.test · A/UDP ×2") || rows[1].Contains("name64.test"))
                throw new Exception("Startup DNS limit");
            limited.StopAsync().GetAwaiter().GetResult();
            if (limited.StartupReport(true, null).Length != 0) throw new Exception("DNS names survived stop");
            Console.WriteLine("Startup DNS: 17 local failures, grouping, operator isolation, export, limit and stop passed.");
        }

        // The real engine, two IPv4 loopback inbounds, no TUN and no VPN.
        // Only the first port should lose its existing TCP and UDP flows.
        private sealed class IndependentLoopback
        {
            private readonly int[] ports = new int[15];

            internal void CheckDns(SplitRoutingSession.EngineMonitor monitor, VpnProcess child, CancellationToken stop)
            {
                var reader = new SplitRoutingSession.VirtualAdapter(null, null);
                reader.TestProbeEgress(monitor, child, ports[4], ports[5], stop).GetAwaiter().GetResult();
                var now = DateTime.UtcNow;
                var flow = new SplitRoutingSession.EngineMonitor.Flow {
                    start = now.ToString("o"), chains = new[] { "lane-0" }, upload = 82,
                    metadata = new SplitRoutingSession.EngineMonitor.Metadata {
                        type = "Inner", network = "udp", destinationPort = 53, specialProxy = "guard-lane-0"
                    }
                };
                var batch = new SplitRoutingSession.EngineMonitor.Batch { connections = new[] { flow } };
                Func<string> describe = () => SplitRoutingSession.EngineMonitor.ProbeTransfer(batch,
                    "lane-0", 53, 82, now.AddSeconds(-1), now);
                if (describe().Contains("отправлено=")) throw new Exception("Client DNS counted as a probe");
                flow.metadata.specialProxy = "lane-0";
                flow.start = now.AddSeconds(-2).ToString("o");
                if (describe().Contains("отправлено=")) throw new Exception("Stale DNS counted as a probe");
                flow.start = now.ToString("o");
                flow.upload = 0;
                if (!describe().Contains("отправлено=0 Б")) throw new Exception("Missing empty DNS socket");
                batch.connections = new[] { flow, flow };
                if (!describe().Contains("неоднозначный")) throw new Exception("Ambiguous probe attribution");
                Console.WriteLine("Independent: DNS probe matched real UDP sink, client and stale traffic excluded.");
            }

            internal string Configuration()
            {
                var reserved = new List<TcpListener>();
                try
                {
                    for (int i = 0; i < ports.Length; i++)
                    {
                        var socket = new TcpListener(IPAddress.Loopback, 0);
                        reserved.Add(socket);
                        socket.Start();
                        ports[i] = ((IPEndPoint)socket.LocalEndpoint).Port;
                    }
                }
                finally { foreach (var socket in reserved) socket.Stop(); }
                var config = new Dictionary<string, object> {
                    { "external-controller", "" }, { "log-level", "silent" }, { "geo-auto-update", false },
                    { "dns", new Dictionary<string, object> {
                        { "enable", true }, { "listen", "127.0.0.1:" + ports[4] },
                        { "nameserver", new[] { "udp://127.0.0.1:" + ports[5] + "#lane-0" } },
                        { "nameserver-policy", new Dictionary<string, object> {
                            { "rule-set:work-domains", new[] { "udp://127.0.0.1:" + ports[10] + "#guard-lane-0" } },
                            { "+.sub.corp.test", new[] { "udp://127.0.0.1:" + ports[11] + "#lane-3" } }
                        } }
                    } },
                    { "profile", new Dictionary<string, bool> { { "store-selected", false } } },
                    { "rule-providers", new Dictionary<string, object> {
                        { "work-domains", new { type = "file", behavior = "domain", format = "text", path = "./work-domains.txt" } },
                        { "work-routes", new {
                        type = "file", behavior = "ipcidr", format = "text", path = "./work-routes.txt" } } } },
                    { "hosts", new Dictionary<string, string> { { "stream.corp.test", "127.0.0.1" } } },
                    { "listeners", new[] { 0, 1, 6, 7, 12 }.Select(i => new {
                        name = "test-" + i, type = "tunnel", listen = "127.0.0.1", port = ports[i],
                        network = new[] { "tcp", "udp" }, target = (i == 12 ? "stream.corp.test:" : i == 6 ? "127.0.0.2:" : "127.0.0.1:") + ports[2 + i] }).ToArray() },
                    { "proxies", new[] { new { name = "lane-0", type = "direct", udp = true },
                        new { name = "lane-3", type = "direct", udp = true } } },
                    { "proxy-groups", new[] { new { name = "guard-lane-0", type = "select",
                        proxies = new[] { "REJECT", "lane-0" } } } },
                    { "rules", new[] { "DST-PORT," + ports[2] + ",guard-lane-0",
                        "DST-PORT," + ports[2] + ",REJECT", "RULE-SET,work-domains,guard-lane-0",
                        "RULE-SET,work-domains,REJECT", "RULE-SET,work-routes,guard-lane-0",
                        "RULE-SET,work-routes,REJECT", "DST-PORT," + ports[14] + ",lane-3",
                        "DST-PORT," + ports[9] + ",lane-3",
                        "DST-PORT," + ports[8] + ",DIRECT", "DST-PORT," + ports[3] + ",DIRECT", "MATCH,REJECT" } }
                };
                return new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(config);
            }

            private static void Send(TcpClient client, TcpClient peer)
            {
                peer.ReceiveTimeout = 2000;
                client.GetStream().WriteByte(42);
                if (peer.GetStream().ReadByte() != 42) throw new Exception("Loopback TCP data missing");
            }

            private static TcpClient Accept(TcpListener server, TcpClient client)
            {
                client.GetStream().WriteByte(42);
                if (!SpinWait.SpinUntil(server.Pending, 2500)) throw new Exception("Loopback TCP not admitted");
                var peer = server.AcceptTcpClient();
                peer.ReceiveTimeout = 2000;
                if (peer.GetStream().ReadByte() != 42) throw new Exception("Loopback TCP byte missing");
                return peer;
            }

            private void CheckWorkDomains(string folder, SplitRoutingSession.EngineMonitor monitor,
                VpnProcess child, CancellationToken stop)
            {
                var none = Array.Empty<IPv4Network>();
                using (var work = new UdpClient(new IPEndPoint(IPAddress.Loopback, ports[10])))
                using (var other = new UdpClient(new IPEndPoint(IPAddress.Loopback, ports[11])))
                using (var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
                {
                    Action<bool> check = claimed =>
                    {
                        var query = DnsQuestion.AddressQuery("service.sub.corp.test");
                        client.Send(query, query.Length, new IPEndPoint(IPAddress.Loopback, ports[4]));
                        var expected = claimed ? work : other;
                        var wrong = claimed ? other : work;
                        if (!expected.Client.Poll(2500000, SelectMode.SelectRead) || wrong.Available != 0)
                            throw new Exception("Stale DNS or wrong provider after domain update, Work=" + claimed);
                        IPEndPoint source = null;
                        var request = expected.Receive(ref source);
                        var answer = AnswerA(request, claimed ? "192.0.2.7" : "192.0.2.8");
                        expected.Send(answer, answer.Length, source);
                        if (!client.Client.Poll(2500000, SelectMode.SelectRead) ||
                            !DnsQuestion.Read(query).ValidateResponse(query, client.Receive(ref source)).Single().Equals(
                                IPAddress.Parse(claimed ? "192.0.2.7" : "192.0.2.8")))
                            throw new Exception("DNS reply after provider update");
                    };
                    monitor.SelectLane(child.ProcessId, () => !child.WaitForExit(0), "lane-0", true, stop);
                    check(false);
                    var server = new TcpListener(IPAddress.Loopback, ports[14]);
                    server.Start();
                    try
                    {
                        bool wasWork = false;
                        foreach (var names in new[] { new[] { "corp.test" }, new[] { "elsewhere.test" }, Array.Empty<string>() })
                        using (var stream = new TcpClient("127.0.0.1", ports[12]))
                        using (var peer = Accept(server, stream))
                        {
                            var flow = monitor.ProbeSnapshot(child, stop).connections.Single(f =>
                                f.metadata.destinationPort == ports[14] && f.metadata.host == "stream.corp.test");
                            if (!flow.chains.Contains(wasWork ? "guard-lane-0" : "lane-3"))
                                throw new Exception("Stale domain routing after provider refresh");
                            bool isWork = names.Contains("corp.test");
                            SplitRoutingSession.VirtualAdapter.WriteWorkDomains(folder, names, true);
                            monitor.UpdateWorkRoutes(child, none, none, stop,
                                name => wasWork != isWork && name.EndsWith(".corp.test", StringComparison.Ordinal), names.Length);
                            if (isWork == wasWork) Send(stream, peer);
                            else if (!peer.Client.Poll(2000000, SelectMode.SelectRead) || peer.Available != 0)
                                throw new Exception("Stale domain TCP session after provider refresh");
                            check(isWork);
                            wasWork = isWork;
                        }
                    }
                    finally { server.Stop(); }
                    monitor.SelectLane(child.ProcessId, () => !child.WaitForExit(0), "lane-0", false, stop);
                }
                Console.WriteLine("Live domains: cached subdomain moved to Work DNS and back on the same engine.");
            }

            internal void CheckWorkRoutes(string folder, SplitRoutingSession.EngineMonitor monitor,
                VpnProcess child, CancellationToken stop)
            {
                var ip = IPAddress.Parse("127.0.0.2");
                var moved = new TcpListener(ip, ports[8]);
                var direct = new TcpListener(IPAddress.Loopback, ports[3]);
                var personal = new TcpListener(IPAddress.Loopback, ports[9]);
                var empty = Array.Empty<IPv4Network>();
                var original = Enumerable.Range(0, 29).Select(i => new IPv4Network(0x0a000000u + (uint)i, 32)).ToArray();
                var claimed = original.Concat(new[] { new IPv4Network(IPv4Network.Number(ip), 32),
                    new IPv4Network(0x0a000000u, 24) }).ToArray();
                monitor.VerifyWorkRoutes(child, 0, stop);
                SplitRoutingSession.VirtualAdapter.WriteWorkRoutes(folder, original, true);
                monitor.UpdateWorkRoutes(child, empty, original, stop);
                try
                {
                    moved.Start();
                    direct.Start();
                    personal.Start();
                    using (var a = new TcpClient("127.0.0.1", ports[1]))
                    using (var b = new TcpClient("127.0.0.1", ports[7]))
                    using (var c = new TcpClient("127.0.0.1", ports[6]))
                    using (var directPeer = Accept(direct, a))
                    using (var personalPeer = Accept(personal, b))
                    using (var movedPeer = Accept(moved, c))
                    using (var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
                    using (var target = new UdpClient(new IPEndPoint(ip, ports[8])))
                    {
                        Action<bool> datagram = admitted =>
                        {
                            udp.Send(new byte[] { 42 }, 1, new IPEndPoint(IPAddress.Loopback, ports[6]));
                            if (target.Client.Poll(admitted ? 2000000 : 350000, SelectMode.SelectRead) != admitted)
                                throw new Exception("Stale UDP after rule update");
                            IPEndPoint sender = null;
                            if (admitted) target.Receive(ref sender);
                        };
                        datagram(true);
                        SplitRoutingSession.VirtualAdapter.WriteWorkRoutes(folder, claimed, true);
                        monitor.UpdateWorkRoutes(child, original, claimed, stop);
                        if (!movedPeer.Client.Poll(2000000, SelectMode.SelectRead) || movedPeer.Available != 0)
                            throw new Exception("Stale TCP after rule update");
                        datagram(false);
                        Send(a, directPeer);
                        Send(b, personalPeer);
                        var sameSize = claimed.Select(n => n.Address.Equals(ip) ? new IPv4Network(0x0b000000u, 24) : n).ToArray();
                        SplitRoutingSession.VirtualAdapter.WriteWorkRoutes(folder, sameSize, true);
                        monitor.UpdateWorkRoutes(child, claimed, sameSize, stop);
                        datagram(true);
                        SplitRoutingSession.VirtualAdapter.WriteWorkRoutes(folder, empty, true);
                        monitor.UpdateWorkRoutes(child, sameSize, empty, stop);
                        CheckWorkDomains(folder, monitor, child, stop);
                        datagram(true);
                        Send(a, directPeer);
                        Send(b, personalPeer);
                    }
                }
                finally { moved.Stop(); direct.Stop(); personal.Stop(); }
                Console.WriteLine("Live PUSH: same Mihomo, TCP/UDP reassigned, direct and personal streams survived.");
            }

            internal void Check(Action<bool> select)
            {
                var work = new TcpListener(IPAddress.Loopback, ports[2]);
                var direct = new TcpListener(IPAddress.Loopback, ports[3]);
                try
                {
                    work.Start();
                    direct.Start();
                    using (var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
                    using (var target = new UdpClient(new IPEndPoint(IPAddress.Loopback, ports[2])))
                    using (var other = new TcpClient("127.0.0.1", ports[1]))
                    using (var otherPeer = Accept(direct, other))
                    {
                        Action<bool> probe = allowed =>
                        {
                            udp.Send(new byte[] { 42 }, 1, new IPEndPoint(IPAddress.Loopback, ports[0]));
                            if (target.Client.Poll(allowed ? 2000000 : 300000, SelectMode.SelectRead) != allowed)
                                throw new Exception("Unexpected UDP selection, expected " + allowed);
                            IPEndPoint sender = null;
                            if (allowed) target.Receive(ref sender);
                        };
                        probe(false);
                        select(true);
                        using (var client = new TcpClient("127.0.0.1", ports[0]))
                        using (var peer = Accept(work, client))
                        {
                            probe(true);
                            select(false);
                            if (!peer.Client.Poll(2000000, SelectMode.SelectRead) || peer.Available != 0)
                                throw new Exception("Old TCP flow survived REJECT");
                            probe(false);
                            Send(other, otherPeer);
                            select(true);
                            probe(true);
                            Send(other, otherPeer);
                        }
                    }
                }
                finally { work.Stop(); direct.Stop(); }
                Console.WriteLine("Independent: loopback TCP/UDP closed, unrelated stream survived and UDP resumed.");
            }
        }

        private static RoutingDirections IndependentDirections()
        {
            return new RoutingDirections("home", new[] {
                new RoutingDirection("work", "Work", true, "test", "work.test", false),
                new RoutingDirection("home", "Personal", true, "wg", ""),
                new RoutingDirection("direct", "Direct", true, "direct", "direct.test")
            });
        }

        private static void CheckIndependentSleep()
        {
            using (var trial = new OperatorTrial())
            {
                var listener = new TestDns();
                var dns = new RoutingDns(listener, listener.Open);
                var net = trial.Network;
                var pin = IPAddress.Parse("192.0.2.9");
                var log = Path.Combine(trial.Folder, "sleep-openvpn.log");
                File.WriteAllText(log, TapPush);
                int runs = 0, grants = 0, revoked = 0, probes = 0;
                Action interrupt = null;
                bool failProbe = false;
                OpenVpnSession.Tunnel tunnel = null;
                RoutingUpdates active = null;
                trial.Run = async (updates, stop, status) =>
                {
                    if (++runs != 1) throw new Exception("Replaced a live engine");
                    await updates.DnsReady;
                    updates.Current = IndependentDirections();
                    active = updates;
                    var gateway = new IPv4Route { InterfaceIndex = net.Physical, NextHop = 0x0100000A };
                    var session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(null),
                        new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, net);
                    updates.BeginSession(session);
                    try
                    {
                        session.ReserveEndpoint(pin);
                        var reader = new SplitRoutingSession.VirtualAdapter(session, null);
                        tunnel = new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17);
                        reader.BindTestOpenVpn(tunnel);
                        reader.TestIndependentPublish = paths =>
                        {
                            if (net.Guard == GuardMode.Off || session.PowerPaused || !dns.Ready)
                                throw new Exception("Unsafe admission");
                            grants++;
                            return () => revoked++;
                        };
                        reader.TestSelect = delegate { };
                        reader.TestExchange = packet =>
                        {
                            var q = DnsQuestion.Read(packet);
                            if (q.Name.EndsWith(".commutator.test"))
                            {
                                probes++;
                                var action = Interlocked.Exchange(ref interrupt, null);
                                if (action != null) action();
                                if (failProbe) return Task.FromResult(q.Failure(packet));
                            }
                            return Task.FromResult(q.Name == "fail.home.test" ? q.Failure(packet) : q.NoData(packet));
                        };
                        await reader.TestIndependent(updates, status, stop);
                    }
                    finally
                    {
                        SplitRoutingSession.FinishUnified(updates, null, () => Task.FromResult(0)).GetAwaiter().GetResult();
                    }
                };
                var service = trial.Restart(dns: dns);
                if (!service.StartSavedDirections(Alice).Result || probes != 0) throw new Exception("Startup failed");
                var original = active.Session;
                var binding = dns.Current;
                var first = original.Publication;
                Action blocked = () =>
                {
                    if (original.MihomoPublished || active.Session != original || net.Guard == GuardMode.Off ||
                        dns.Current != binding || listener.Installs != 1 || listener.Restores != 0 ||
                        LeakProtection.GuardRules().Where(rule => rule.Blocks).Any(rule => !net.BaseFilters.ContainsKey(rule.Key)) ||
                        (dns.ResolveAsync(binding, DnsQuestion.AddressQuery("direct.test"), false).Result[3] & 15) != 2)
                        throw new Exception("Missing guard or stale DNS during sleep");
                };
                // A server route can disappear before Windows reports a missing gateway.
                net.RedirectedHost = pin;
                net.Routes.RemoveWhere(route => route.Address.Equals(pin));
                active.RequestWakeCheck();
                WaitUntil(() => revoked == 1 && active.Health.Values.All(h => h == DirectionHealth.Guarded));
                blocked();
                net.RedirectedHost = null;
                WaitUntil(() => original.MihomoPublished);
                if (original.Publication == first || probes != 0) throw new Exception("Missing route revalidation");

                // Suspend in a probe. Neither its reply nor delayed power events may reopen WFP.
                interrupt = () => service.SetSuspended(true);
                FailClientDns(original, "fail.home.test");
                WaitUntil(() => original.PowerPaused);
                service.EndModernStandby();
                service.NetworkChanged();
                blocked();
                var desktop = service.Dispatch(new[] { "directions.desktop-status" }, Alice);
                if (desktop.Contains("Ready") || desktop.Last() != "blocked" ||
                    !service.Dispatch(new[] { "directions.diagnostic-report" }, Alice)[2].Contains("заблокирован"))
                    throw new Exception("Stale connected status during Suspend");
                if (grants != 2 || revoked != 2) throw new Exception("Stale admission during Suspend");
                File.AppendAllText(log, TapRestart.Replace("received", "secret.test received"));
                trial.Identity = null;
                service.SetSuspended(false);
                WaitUntil(() => active.Health.Values.All(h => h == DirectionHealth.Guarded));
                blocked();
                trial.Identity = "ethernet";
                service.NetworkChanged();
                WaitUntil(() => active.Health["home"] == DirectionHealth.Ready);
                if (active.Health["work"] != DirectionHealth.Blocked || active.Health["direct"] != DirectionHealth.Ready)
                    throw new Exception("Wake waited for the disconnected TAP");
                Func<string[]> report = () => service.Dispatch(new[] { "directions.diagnostic-report" }, Alice);
                Func<bool> recovering = () =>
                {
                    var snapshot = service.Dispatch(new[] { "directions.desktop-status" }, Alice);
                    return snapshot[Array.IndexOf(snapshot, "@publication") + 2] == "wake" &&
                        report()[2].StartsWith("Маршрутизация: восстановление соединения ·") &&
                        report()[2].Contains("трафик заблокирован");
                };
                if (!recovering() || !report().Any(s => s.Contains("Маршрутизация: восстановление соединения ·")))
                    throw new Exception("Missing wake status while waiting for PUSH");
                var waiting = report().Single(s => s.Contains("OpenVPN переподключается"));
                if (!waiting.Contains("ожидание PUSH") || !waiting.Contains("тайм-аут keepalive") ||
                    !waiting.Contains("lane-0") || !waiting.Contains("PUSH=2"))
                    throw new Exception("Missing restart reason after global suspension");
                WaitUntil(() => report().Any(s => s.Contains("OpenVPN · маршрут сервера") && s.Contains("выбор Windows")));
                WaitUntil(() => report().Count(s => s.Contains("90 с до обрыва")) == 3);
                int init = TapPush.IndexOf("Initialization", StringComparison.Ordinal);
                File.AppendAllText(log, TapPush.Substring(0, init));
                active.RequestWakeCheck();
                WaitUntil(() => report().Any(s => s.Contains("PUSH получен · ожидание завершения подключения")));
                net.ReusedIndex = 17;
                File.AppendAllText(log, TapPush.Substring(init));
                active.RequestWakeCheck();
                WaitUntil(() => report().Any(s => s.Contains("не подтверждён прежний адаптер TAP")));
                net.ReusedIndex = 0;
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Ready);
                if (runs != 1 || original != active.Session || listener.Installs != 1 || listener.Restores != 0 ||
                    binding != dns.Current || !original.MihomoPublished) throw new Exception("Replaced VPN or DNS on wake");
                if (!report().Any(s => s.Contains("OpenVPN подключён") && s.Contains("PUSH=3")))
                    throw new Exception("Missing TAP recovery");

                // Only the failed client request above needed a probe, even across a
                // route loss, a wake, a delayed TAP and a second suspend/resume.
                if (recovering()) throw new Exception("Stale recovery after TAP became ready");
                if (probes != 1) throw new Exception("Unexpected DNS on wake or TAP recovery");
                service.SetSuspended(true);
                blocked();
                service.SetSuspended(false);
                WaitUntil(() => active.Health.Values.All(h => h == DirectionHealth.Ready) && original.MihomoPublished);
                if (probes != 1 || runs != 1 || active.Session != original || dns.Current != binding)
                    throw new Exception("Replaced session or probed DNS on clean wake");

                // The old TAP can look healthy briefly before OpenVPN reports ping-restart.
                File.AppendAllText(log, TapRestart);
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Blocked);
                if (!recovering()) throw new Exception("Delayed ping-restart lost wake status");
                File.AppendAllText(log, TapPush);
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Ready);
                if (recovering()) throw new Exception("Stale status after delayed ping-restart");

                failProbe = true;
                FailClientDns(original, "fail.home.test");
                WaitUntil(() => active.Health["home"] == DirectionHealth.Blocked);
                service.SetSuspended(true);
                blocked();
                failProbe = false;
                service.SetSuspended(false);
                WaitUntil(() => original.MihomoPublished && active.Health["work"] == DirectionHealth.Ready);
                if (recovering()) throw new Exception("Wake hid a DNS outage");
                if (active.Health["home"] != DirectionHealth.Blocked || probes != 2 ||
                    active.Health["direct"] != DirectionHealth.Ready)
                    throw new Exception("Wake bypassed DNS quarantine or held back an unrelated exit");
                if (!SpinWait.SpinUntil(() => active.Health["home"] == DirectionHealth.Ready, 8000) || probes != 3)
                    throw new Exception("Only the previously failed VPN should retry DNS");
                trial.Identity = null;
                service.NetworkChanged();
                int beforeExit = report().Count(s => s.Contains("90 с до обрыва"));
                tunnel.TestProcessExit();
                trial.Identity = "ethernet";
                service.NetworkChanged();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Blocked);
                WaitUntil(() => report().Count(s => s.Contains("90 с до обрыва")) == beforeExit + 3);
                if (recovering()) throw new Exception("Wake hid an exited OpenVPN process");
                if (!report().Any(s => s.Contains("OpenVPN · процесс завершился")) ||
                    report().Any(s => s.Contains("secret.test") || s.Contains(log)) ||
                    active.Health["home"] != DirectionHealth.Ready || runs != 1)
                    throw new Exception("Missing or unsafe OpenVPN exit report");
                service.SetSuspended(true);
                blocked();
                service.Dispatch(new[] { "directions.stop" }, Alice);
                WaitUntil(() => net.Guard == GuardMode.Off);
                service.SetSuspended(false);
                if (listener.Restores != 1 || dns.Owned || service.ResumeIfWanted().Result)
                    throw new Exception("Manual stop during sleep was not final");
            }
            Console.WriteLine("Independent: route loss, Suspend during DNS, same engines, separate wake and manual stop passed.");
        }

        private static void FailClientDns(SplitRoutingSession session, string name)
        {
            var packet = DnsQuestion.AddressQuery(name);
            packet[packet.Length - 3] = 16;
            var reply = session.UnifiedDns(DnsQuestion.Read(packet), packet, CancellationToken.None).GetAwaiter().GetResult();
            if ((reply[3] & 15) != 2) throw new Exception("Expected a client DNS failure");
        }

        private static void CheckIndependentReactiveDns()
        {
            using (var trial = new OperatorTrial())
            using (var stop = new CancellationTokenSource(30000))
            {
                var listener = new TestDns();
                var updates = new RoutingUpdates(IndependentDirections()) {
                    Dns = new RoutingDns(listener, listener.Open), GuardConfirmed = true
                };
                var log = new List<string>();
                updates.Probe = log.Add;
                updates.Trace = log.Add;
                updates.Dns.PrepareAsync().GetAwaiter().GetResult();
                trial.Network.SetGuard(GuardMode.UntilReboot);
                var gateway = new IPv4Route { InterfaceIndex = trial.Network.Physical, NextHop = 0x0100000A };
                var session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(null),
                    new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, trial.Network);
                updates.BeginSession(session);
                try
                {
                    var reader = new SplitRoutingSession.VirtualAdapter(session, null);
                    var path = Path.Combine(trial.Folder, "diagnostic-tap.log");
                    File.WriteAllText(path, TapPush);
                    reader.BindTestOpenVpn(new OpenVpnSession.Tunnel(new OpenVpnRuleReader(path, Array.Empty<IPv4Network>()), 17));
                    reader.TestIndependentPublish = paths => delegate { };
                    reader.TestSelect = delegate { };
                    var calls = new int[2];
                    var firstPublication = DateTime.MinValue;
                    int samples = 0;
                    session.TestVpnDrops = (exe, start, end, token, details) =>
                    {
                        if (exe != Path.Combine(trial.Folder, "mihomo.exe")) return "нет записей об отказах";
                        if (details != null || start >= end || (++samples == 1 && end > firstPublication) ||
                            end - start > TimeSpan.FromSeconds(20))
                            throw new Exception("WFP sample extended past the probe");
                        var drops = new LeakProtection.VpnDrops();
                        drops.Add(17, 53, "commutator-base");
                        return drops.Summary(false);
                    };
                    reader.TestExchange = async packet =>
                    {
                        var question = DnsQuestion.Read(packet);
                        if (!question.Name.EndsWith(".commutator.test")) return question.Failure(packet);
                        int lane = question.Name.Contains(".lane-0.") ? 0 : 1;
                        await Task.Delay(15, stop.Token);
                        if (++calls[lane] != 4) throw new TimeoutException();
                        return question.NoData(packet);
                    };
                    // Admission issues no external requests. Fail both clients, then
                    // exercise three failed rounds and independent recovery on round four.
                    int reports = 0;
                    reader.TestIndependent(updates, (text, states) =>
                    {
                        if (reports == 0)
                        {
                            if (calls.Any(c => c != 0) || updates.Health.Values.Any(h => h != DirectionHealth.Ready) ||
                                !session.MihomoSummary().Contains("проверок=0") ||
                                log.Any(line => line.Contains("пробы DNS")))
                                throw new Exception("Admission required an external DNS probe");
                            reports++;
                            FailClientDns(session, "work.test");
                            FailClientDns(session, "home.test");
                            return;
                        }
                        // Round four may publish the two positive replies separately.
                        if (reports == 2 && (updates.Health["work"] == DirectionHealth.Ready) !=
                            (updates.Health["home"] == DirectionHealth.Ready))
                        {
                            if (updates.Health["direct"] != DirectionHealth.Ready ||
                                calls[updates.Health["work"] == DirectionHealth.Ready ? 0 : 1] != 4)
                                throw new Exception("Premature partial admission");
                            return;
                        }
                        bool opened = ++reports == 3;
                        if (updates.Health["direct"] != DirectionHealth.Ready ||
                            (updates.Health["work"] == DirectionHealth.Ready) != opened ||
                            (updates.Health["home"] == DirectionHealth.Ready) != opened)
                            throw new Exception("Unexpected access during reactive DNS timeouts");
                        if (reports == 2)
                        {
                            firstPublication = DateTime.UtcNow;
                            // Open diagnostics after the failed check, as on the desktop.
                            updates.DiagnosticsRequested = () => true;
                        }
                        if (opened)
                        {
                            FailClientDns(session, "work.test");
                            FailClientDns(session, "home.test");
                        }
                        if (reports == 4)
                        {
                            var before = session.MihomoSummary();
                            if (!before.Contains("проверок=4 неудачных=3 повторов DNS=0 блокировок после подключения=1"))
                                throw new Exception("Repeated failures counted as new outages: " + before);
                            updates.Stopping = true;
                        }
                    }, stop.Token).GetAwaiter().GetResult();
                    if (reports != 4 || calls.Any(c => c != 5) ||
                        !session.MihomoSummary().Contains("проверок=5 неудачных=4 повторов DNS=0 блокировок после подключения=2"))
                        throw new Exception("Expected two distinct withdrawals");
                    if (samples != 3 || log.Count(line => line.Contains("Mihomo · пробы DNS №")) != 5 ||
                        !log.Any(line => line.Contains("пробы DNS №4") && line.Contains("lane-0 ответ") && line.Contains("lane-1 ответ")) ||
                        !log.Any(line => line.Contains("WFP · Mihomo · во время проверки DNS №1") && line.Contains("порт 53=1")) ||
                        log.Any(line => line.Contains(".test") || line.Contains(trial.Folder)))
                        throw new Exception("Missing or unsafe DNS diagnostics");
                    Console.WriteLine("Independent DNS: no startup probes, three reactive failures, recovery and second withdrawal.");
                }
                finally
                {
                    updates.EndSession();
                    updates.Dns.StopAsync().GetAwaiter().GetResult();
                }
            }
        }

        private static void CheckIndependent()
        {
            using (var trial = new RoutingTrial()) trial.Session.CheckDialDropWindow(IndependentDirections());
            using (var trial = new RoutingTrial()) trial.Session.CheckServerPriority();
            using (var trial = new RoutingTrial()) trial.Session.CheckSharedGrant();
            using (var trial = new RoutingTrial()) trial.Session.CheckIndependentDiagnostics(IndependentDirections());
            using (var trial = new RoutingTrial())
            {
                string path = Path.Combine(trial.folder, "blocked.log");
                trial.Session.CheckBlockedPush(path, TapPush);
                var reader = new OpenVpnRuleReader(path, Array.Empty<IPv4Network>());
                File.WriteAllLines(path, new[] { 0, 1 }.Select(n =>
                    "PUSH: Received control message: 'PUSH_REPLY," + string.Join(",",
                        Enumerable.Range(n * 250, 251).Select(i => "dhcp-option DOMAIN host" + i + ".test")) +
                    ",push-continuation " + (2 - n) + "'"));
                bool refused = false;
                try { reader.Read(); } catch (OpenVpnSessionException) { refused = true; }
                if (!refused || reader.PushComplete) throw new Exception("Truncated multipart PUSH accepted");
            }
            CheckIndependentReactiveDns();
            CheckIndependentSleep();
            using (var trial = new OperatorTrial())
            using (var stop = new CancellationTokenSource(15000))
            {
                string log = Path.Combine(trial.Folder, "synthetic-openvpn.log");
                string push = TapPush.Replace("PUSH_REPLY", "PUSH_REPLY,dhcp-option DOMAIN pushed.test,route 10.1.0.0 255.255.0.0");
                File.WriteAllText(log, push);
                var tunnel = new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17);
                var settings = IndependentDirections();
                var listener = new TestDns();
                var updates = new RoutingUpdates(settings) {
                    Dns = new RoutingDns(listener, listener.Open), GuardConfirmed = true
                };
                updates.Dns.PrepareAsync().GetAwaiter().GetResult();
                trial.Network.SetGuard(GuardMode.UntilReboot);
                var gateway = new IPv4Route { InterfaceIndex = trial.Network.Physical, NextHop = 0x0100000A };
                var session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(null),
                    new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, trial.Network);
                updates.BeginSession(session);
                var reader = new SplitRoutingSession.VirtualAdapter(session, null);
                reader.BindTestOpenVpn(tunnel);
                var retryClock = new Stopwatch();
                int wgProbes = 0;
                var pushLog = new List<string>();
                updates.Trace = pushLog.Add;
                int samples = 0;
                var diagnostics = new List<string>();
                updates.Probe = diagnostics.Add;
                var endpoint = tunnel.Endpoints.Keys.Single();
                session.CheckTransportSnapshot(endpoint, 25, "/32 отсутствует");
                trial.Network.RedirectedHost = endpoint;
                session.CheckTransportSnapshot(endpoint, 25, "TUN Mihomo");
                trial.Network.RedirectedHost = null;
                trial.Network.Unreachable = endpoint;
                session.CheckTransportSnapshot(endpoint, 25, "код=1231");
                trial.Network.Unreachable = null;
                var pinned = new ManagedRoute { Address = endpoint, Index = gateway.InterfaceIndex,
                    NextHop = IPAddress.Parse("10.0.0.1"), Prefix = 32 };
                trial.Network.Routes.Add(pinned);
                session.CheckTransportSnapshot(endpoint, 25, "/32 есть");
                trial.Network.Routes.Remove(pinned);
                var stats = new OpenVpnSession.TransportHistory();
                var stamp = DateTime.UtcNow;
                string file = Path.Combine(trial.Folder, "synthetic-status");
                File.WriteAllText(file, "OpenVPN STATISTICS\nUpdated,1\nTCP/UDP read bytes,123\nTCP/UDP write bytes,234\nEND\n");
                stats.Sample(file, stamp);
                stats.Sample(file, stamp.AddSeconds(5));
                File.WriteAllText(file, "OpenVPN STATISTICS\nUpdated,2\nTCP/UDP read bytes,456\nTCP/UDP write bytes,567\n");
                stats.Sample(file, stamp.AddSeconds(10));
                if (stats.LastGrowth != null) throw new Exception("Stale or partial OpenVPN status");
                File.AppendAllText(file, "END\n");
                stats.Sample(file, stamp.AddSeconds(15));
                if (stats.LastGrowth != stamp.AddSeconds(15)) throw new Exception("Missing OpenVPN receive");
                if (!stats.Describe(stamp.AddSeconds(90)).Contains("333/333") ||
                    stats.Describe(stamp.AddSeconds(91)).Contains("333/333") ||
                    stats.Describe(stamp.AddSeconds(15)).Contains("333/333"))
                    throw new Exception("Traffic outside the diagnostic window");
                File.WriteAllText(file, "OpenVPN STATISTICS\nUpdated,3\nTCP/UDP read bytes,456\nTCP/UDP write bytes,600\nEND\n");
                stats.Sample(file, stamp.AddSeconds(18));
                if (!stats.Describe(stamp.AddSeconds(19)).Contains("0/33") || stats.LastGrowth != stamp.AddSeconds(15))
                    throw new Exception("Lost outgoing-only traffic");
                stats.Reset();
                stats.Sample(file, stamp.AddSeconds(20));
                if (stats.LastGrowth != null) throw new Exception("Receive survived reconnect");
                if (stats.LastSample != null) throw new Exception("Stale status survived restart");
                File.WriteAllText(file, "OpenVPN STATISTICS\nUpdated,4\nTCP/UDP read bytes,1\nTCP/UDP write bytes,2\nEND\n");
                stats.Sample(file, stamp.AddSeconds(25));
                if (!stats.Describe(stamp.AddSeconds(26)).EndsWith("начало"))
                    throw new Exception("Counted bytes across a reconnect");
                var window = new TransportWindow();
                window.Add(stamp.AddSeconds(-91), "old");
                window.Add(stamp.AddSeconds(-90), "permit");
                window.Add(stamp.AddMilliseconds(-1), "block");
                window.Add(stamp, "withdraw");
                var changes = window.Describe(stamp, false);
                if (changes.Contains("old") || !changes.Contains("permit") || !changes.Contains("block") ||
                    changes.Contains("withdraw")) throw new Exception("Wrong pre-restart WFP history");
                window.Add(stamp.AddSeconds(1), "other");
                window.Add(stamp.AddSeconds(3), "other");
                var routes = window.Describe(stamp.AddSeconds(4), true);
                if (routes.IndexOf("other") != routes.LastIndexOf("other") || !routes.Contains("–"))
                    throw new Exception("Repeated identical route");
                session.TestEarlierSessionStart();
                DateTime lastEnd = DateTime.MinValue;
                string dropStamp = null;
                session.TestVpnDrops = (exe, since, end, token, details) =>
                {
                    if (exe == Path.Combine(trial.Folder, "mihomo.exe")) return "нет записей об отказах";
                    if (exe != Path.Combine(trial.Folder, "OpenVPN", "openvpn.exe") || end <= since ||
                        (samples == 0 ? end - since != TimeSpan.FromSeconds(90) : since != lastEnd) ||
                        end > DateTime.UtcNow || token.IsCancellationRequested)
                        throw new Exception("Bad OpenVPN drop window");
                    lastEnd = end;
                    if (Interlocked.Increment(ref samples) > 1) return "нет записей об отказах";
                    var at = end.AddSeconds(-61);
                    dropStamp = at.ToString("o", System.Globalization.CultureInfo.InvariantCulture);
                    LeakProtection.TestOpenVpnDropLines(details, at);
                    var drops = new LeakProtection.VpnDrops();
                    drops.Add(17, 1194, "commutator-base");
                    drops.Add(6, 443, "unknown-removed");
                    return drops.Summary(false);
                };
                bool wgFailure = false, tapped = false, revoked = false, failController = false;
                int phase = 0;
                var selected = new HashSet<string>();
                var delayed = new Dictionary<string, TaskCompletionSource<byte[]>>();
                var queries = new Dictionary<string, byte[]>();
                var replies = new Dictionary<string, Task<byte[]>>();
                reader.TestIndependentPublish = paths =>
                {
                    if (trial.Network.Guard == GuardMode.Off) throw new Exception("No base guard");
                    tapped = paths.Contains("test");
                    return () => { revoked = true; tapped = false; };
                };
                reader.TestSelect = (key, allow) =>
                {
                    if (failController) throw new IOException("Synthetic controller failure");
                    if (allow) selected.Add(key);
                    else selected.Remove(key);
                };
                reader.TestExchange = packet =>
                {
                    var q = DnsQuestion.Read(packet);
                    if (delayed.ContainsKey(q.Name)) return delayed[q.Name].Task;
                    if (q.Name.Contains(".lane-1."))
                    {
                        wgProbes++;
                        if (wgFailure)
                        {
                            if (!retryClock.IsRunning) retryClock.Start();
                            return Task.FromResult(q.Failure(packet));
                        }
                    }
                    if (q.Name == "fail.home.test" && wgFailure) return Task.FromResult(q.Failure(packet));
                    return Task.FromResult(q.NoData(packet));
                };
                Func<string, Task<byte[]>> query = name =>
                {
                    byte[] packet = DnsQuestion.AddressQuery(name);
                    packet[packet.Length - 3] = 16;
                    queries[name] = packet;
                    return session.UnifiedDns(DnsQuestion.Read(packet), packet, stop.Token);
                };
                Action<bool, bool> expect = (work, personal) =>
                {
                    if (tapped != work || selected.Contains("lane-0") != work || selected.Contains("lane-1") != personal ||
                        (updates.Health["work"] == DirectionHealth.Ready) != work ||
                        (updates.Health["home"] == DirectionHealth.Ready) != personal ||
                        updates.Health["direct"] != DirectionHealth.Ready || !session.MihomoPublished || revoked)
                        throw new Exception("Incorrect independent state " + phase);
                    foreach (var name in new[] { "work.test", "pushed.test", "other.test", "direct.test" })
                    {
                        bool ok = name == "direct.test" || (name == "other.test" ? personal : work);
                        if ((query(name).Result[3] & 15) != (ok ? 0 : 2)) throw new Exception("DNS " + name);
                    }
                };
                try
                {
                    var sockets = new SplitRoutingSession.VirtualAdapter(session, null);
                    sockets.TestIndependentDns(stop.Token).GetAwaiter().GetResult();
                    bool changing = false, changed = false;
                    int routeStep = 0;
                    reader.TestBlockRoutes = delta =>
                    {
                        if (delta.Length != 1 || changing || changed) throw new Exception("Bad WFP transition");
                        changing = true;
                        return () =>
                        {
                            if (!changed) throw new Exception("Temporary packet block removed too early");
                            changing = false;
                        };
                    };
                    reader.TestRoutes = (before, after) =>
                    {
                        if (before.Networks.Length != 1 || after.Networks.Length != 2 || !changing || !session.MihomoPublished ||
                            !selected.SetEquals(new[] { "lane-1" }) || tapped || revoked)
                            throw new Exception("Route refresh disturbed a healthy lane");
                        changed = true;
                    };
                    reader.TestIndependent(updates, (text, states) =>
                    {
                        if (routeStep++ == 0)
                        {
                            expect(true, true);
                            delayed["late.corp.test"] = new TaskCompletionSource<byte[]>();
                            replies["late.corp.test"] = query("late.corp.test");
                            push = push.Replace("PUSH_REPLY,", "PUSH_REPLY,dhcp-option DOMAIN corp.test,route 10.77.0.0 255.255.0.0,");
                            File.AppendAllText(log, TapRestart + push);
                            updates.RequestWakeCheck();
                            return;
                        }
                        if (routeStep == 2)
                        {
                            expect(false, true);
                            if (!changing || changed) throw new Exception("Work was not closed before rule update");
                            return;
                        }
                        if (!changed || changing || updates.ServerRules["test"].Networks.Length != 2 || tunnel.HasExited)
                            throw new Exception("Live PUSH discarded the tunnel or the new networks");
                        if (routeStep == 3)
                        {
                            var late = queries["late.corp.test"];
                            delayed["late.corp.test"].SetResult(DnsQuestion.Read(late).NoData(late));
                            if ((replies["late.corp.test"].Result[3] & 15) != 2 ||
                                !updates.ServerRules["test"].Domains.Contains("corp.test") ||
                                !pushLog.Any(line => line.Contains("адреса не изменились")))
                                throw new Exception("Stale domain DNS accepted or missing PUSH diagnostics");
                            delayed.Remove("late.corp.test");
                        }
                        switch (++phase)
                        {
                            case 1:
                                expect(true, true);
                                foreach (var name in new[] { "slow.work.test", "slow.home.test", "live.home.test" })
                                {
                                    delayed[name] = new TaskCompletionSource<byte[]>();
                                    replies[name] = query(name);
                                }
                                File.AppendAllText(log, TapRestart);
                                trial.Network.ReusedIndex = 17;
                                break;
                            case 2:
                                expect(false, true);
                                if (samples != 0) throw new Exception("Read WFP outside diagnostics");
                                updates.DiagnosticsRequested = () => true;
                                var live = queries["live.home.test"];
                                delayed["live.home.test"].SetResult(DnsQuestion.Read(live).NoData(live));
                                if ((replies["live.home.test"].Result[3] & 15) != 0)
                                    throw new Exception("Unrelated DNS reply lost");
                                delayed.Remove("live.home.test");
                                wgFailure = true;
                                if ((query("fail.home.test").Result[3] & 15) != 2)
                                    throw new Exception("DNS failure swallowed");
                                break;
                            case 3:
                                expect(false, false);
                                if (wgProbes != 1) throw new Exception("Immediate retry after SERVFAIL");
                                trial.Network.ReusedIndex = 0;
                                File.AppendAllText(log, push);
                                updates.RequestWakeCheck();
                                break;
                            case 4:
                                expect(true, false);
                                foreach (var name in delayed.Keys)
                                {
                                    var packet = queries[name];
                                    delayed[name].SetResult(DnsQuestion.Read(packet).NoData(packet));
                                    if ((replies[name].Result[3] & 15) != 2) throw new Exception("Stale DNS accepted");
                                }
                                wgFailure = false;
                                break;
                            case 5:
                                expect(true, true);
                                if (samples != 1 || !diagnostics.Any(s => s.Contains("WFP · OpenVPN") &&
                                    s.Contains("90000 мс") && s.Contains("фильтры Коммутатора=1")) ||
                                    !diagnostics.Any(s => s.Contains("WFP · OpenVPN · отказ utc=" + dropStamp) &&
                                        s.Contains("UDP port=1194 filter=354842 layer=48 owner=commutator-base") &&
                                        s.Contains("базовый запрет · подключение IPv4")) ||
                                    !diagnostics.Any(s => s.Contains("TCP port=443 filter=42") && s.Contains("фильтр удалён")) ||
                                    diagnostics.Any(s => s.Contains(trial.Folder) || s.Contains("openvpn.exe") ||
                                        s.Contains("192.0.2.1") || s.Contains("port=45678")))
                                    throw new Exception("Missing 90-second OpenVPN WFP summary or unsafe data");
                                if (wgProbes != 2 || retryClock.ElapsedMilliseconds < 5000 ||
                                    retryClock.ElapsedMilliseconds > 6500)
                                    throw new Exception("Expected one automatic retry after five seconds");
                                session.TestNextWindow();
                                trial.Network.ReusedIndex = 17;
                                updates.RequestWakeCheck();
                                break;
                            case 6:
                                expect(false, true);
                                trial.Network.ReusedIndex = 0;
                                updates.RequestWakeCheck();
                                break;
                            case 7:
                                expect(true, true);
                                delayed["old.direct.test"] = new TaskCompletionSource<byte[]>();
                                replies["old.direct.test"] = query("old.direct.test");
                                if (!session.KeepNetwork(false) || !revoked || tapped || session.MihomoPublished ||
                                    (query("direct.test").Result[3] & 15) != 2)
                                    throw new Exception("Network loss did not close the whole session");
                                break;
                            case 8:
                                if (selected.Count != 0 || !updates.Health.Values.All(h => h == DirectionHealth.Guarded))
                                    throw new Exception("Network loss retained selectors");
                                revoked = false;
                                if (!session.KeepNetwork(true)) throw new Exception("Network did not return");
                                break;
                            case 9:
                                expect(true, true);
                                if (samples != 2 || diagnostics.Count(s => s.Contains("filter=354842")) != 1)
                                    throw new Exception("Lost or repeated OpenVPN drop window");
                                var old = queries["old.direct.test"];
                                delayed["old.direct.test"].SetResult(DnsQuestion.Read(old).NoData(old));
                                if ((replies["old.direct.test"].Result[3] & 15) != 2)
                                    throw new Exception("DNS answer from the previous network accepted");
                                failController = true;
                                File.AppendAllText(log, TapRestart);
                                break;
                            default: throw new Exception("Unexpected transition");
                        }
                    }, stop.Token).GetAwaiter().GetResult();
                    throw new Exception("Controller error ignored");
                }
                catch (IOException error)
                {
                    if (!failController || error.Message != "Synthetic controller failure" || session.MihomoPublished ||
                        !revoked || tapped || phase != 9 || listener.Installs != 1) throw;
                }
                finally
                {
                    updates.EndSession();
                    updates.Dns.StopAsync().GetAwaiter().GetResult();
                }
            }
            Console.WriteLine("Independent: conditional second TXT at 750 ms, two-second timeout, five-second retry, OpenVPN, WG, both down, direct, PUSH, recovery and controller failure passed.");
        }
    }
}
