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
        // Exercise the same admission and lease replacement as MonitorIndependent.
        // Only the engine socket, adapter identities and WFP transaction are simulated.
        internal bool PublishTestPaths(VirtualAdapter reader, RoutingUpdates updates, RoutingDirections settings,
            IEnumerable<string> profiles, CancellationToken stop)
        {
            return PublishIndependent(reader, 20, updates, settings, 0,
                new HashSet<string>(profiles, StringComparer.OrdinalIgnoreCase), stop);
        }

        internal void SetTestRules(RoutingDirections settings)
        {
            policy = new RoutingPolicy(settings, key => DirectionRules.Empty);
            monitorRoutes.Clear();
            foreach (var pair in settings.Items.Where(item => item.Enabled).Select((item, index) => new { item, index }))
                monitorRoutes["lane-" + pair.index] = pair.item;
        }

        internal void CheckTransportSnapshot(IPAddress server, uint tun, string expected)
        {
            string snapshot = OpenVpnRouteSnapshot(server, tun);
            if (!snapshot.Contains(expected) || snapshot.Contains(server.ToString()))
                throw new Exception("Invalid OpenVPN route snapshot: " + snapshot);
        }

        internal void TestPersonalEndpoint(IPAddress pin)
        {
            ReserveEndpoint(pin);
            personalEndpoint = pin;
        }

        internal void TestEarlierSessionStart() { dropWindowStart = DateTime.UtcNow.AddMinutes(-3); }
        internal void TestNextWindow() { nextDropCheck = 0; }

        internal object[] TestTapInputs(RoutingDirections settings, params IPAddress[] servers)
        {
            taps["work.ovpn"] = new TapPath { Adapter = "Commutator TAP",
                Rules = DirectionRules.Empty, Dns = servers };
            return Inputs(new VpnProfiles(catalog), settings, CancellationToken.None);
        }

        internal void CheckDisabledWorkPlan()
        {
            var settings = new RoutingDirections("c0de0000-0000-4000-8000-000000000013", new[] {
                new RoutingDirection("c0de0000-0000-4000-8000-000000000013", "Personal", true, "home.ovpn", ""),
                new RoutingDirection("c0de0000-0000-4000-8000-000000000012", "Direct", true, "direct", "corp.test"),
                new RoutingDirection("c0de0000-0000-4000-8000-000000000011", "Work", false, "work.ovpn", "corp.test")
            });
            var updates = new RoutingUpdates(settings);
            updates.ServerRules = new Dictionary<string, DirectionRules> {
                { "work.ovpn", DirectionRules.Parse("pushed.test\n10.20.0.0/16") }
            };
            taps["home.ovpn"] = new TapPath { Adapter = "Commutator TAP", Rules = DirectionRules.Empty,
                Dns = new[] { IPAddress.Parse("10.1.0.53") } };
            var lanes = Inputs(new VpnProfiles(catalog), settings, CancellationToken.None, updates);
            var plan = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                physical = "Ethernet", device = "cmip-test", generation = 0, port = 1053,
                probe = "sample.commutator.test", independent = true, lanes
            });
            var config = (string)plan["config"];
            if (settings.TunnelProfiles.Single() != "home.ovpn" || policy.ForName("mail.corp.test").Profile != "direct" ||
                policy.ForName("pushed.test") != policy.Fallback || policy.ForAddress(IPAddress.Parse("10.20.1.1")) != policy.Fallback ||
                !config.Contains("DOMAIN-SUFFIX,corp.test,lane-0") || config.Contains("pushed.test") ||
                config.Contains("10.20.0.0/16") || ((object[])plan["checks"]).Length != 1)
                throw new Exception("Disabled Work retained rules after a plan replacement");
        }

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
            // The test advances the scheduler in milliseconds. The drop windows
            // use UTC, which may still be on the very same Windows clock tick.
            dialWindowStart = DateTime.UtcNow.AddSeconds(-30);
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
            if (reads != 1 || !lines.Single().Contains("DNS обычной сети") || lines[0].Contains("private.test") ||
                !lines[0].Contains("нет записей об отказах"))
                throw new Exception("Wrong client DNS WFP report");
            monitor.Failed(timeout);
            tick(1000);
            if (dialDrops != null || reads != 1) throw new Exception("WFP requested for every retry");
            if (!SpinWait.SpinUntil(() => DateTime.UtcNow > last, 1200))
                throw new TimeoutException("UTC did not advance between WFP samples.");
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
            reader.TestPool(0, "198.19.0.1/18");
            reader.RecordCheck(updates, 0, 0, false, false);
            reader.TestPool(0, "198.19.0.1/18", 42);
            if (!MihomoSummary().Contains("адресов=42/")) throw new Exception("Stale pool summary");
        }

        internal void CheckBlockedPush(string log, string push, Action losePin, Func<bool> pinRestored)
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
                        // The next PUSH itself needs the OpenVPN transport, even with no plan.
                        File.AppendAllText(log, "SIGUSR1[soft,ping-restart] received, process restarting\n");
                        losePin();
                        using (var stop = new CancellationTokenSource(3000))
                        {
                            var pending = WaitForRequiredTapDns(updates, updates.Current, stop.Token);
                            if (!pinRestored() || pending.IsCompleted || MihomoPublished)
                                throw new Exception("Missing DNS stalled endpoint repair or opened clients");
                            File.AppendAllText(log, "SIGUSR1[soft,ping-restart] received, process restarting\n" + push);
                            pending.GetAwaiter().GetResult();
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

            private static async Task AnswerProbe(TcpListener socket, CancellationToken stop)
            {
                using (var peer = await socket.AcceptTcpClientAsync())
                using (stop.Register(peer.Close))
                {
                    var stream = peer.GetStream();
                    var packet = await SplitDnsProxy.ReadFrameAsync(stream, stop);
                    await SplitDnsProxy.WriteFrameAsync(stream, DnsQuestion.Read(packet).NoData(packet), stop);
                }
            }

            private async Task PrepareProbeSockets(TcpListener socket, CancellationToken stop)
            {
                // First use of async TCP can consume the whole probe budget on a busy runner.
                // Finish a loopback exchange before starting either lane's deadline.
                using (var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true })
                using (stop.Register(client.Close))
                {
                    var reply = AnswerProbe(socket, stop);
                    await client.ConnectAsync(IPAddress.Loopback, dnsPort);
                    var query = DnsQuestion.AddressQuery(ProbeHost(name));
                    var stream = client.GetStream();
                    await SplitDnsProxy.WriteFrameAsync(stream, query, stop);
                    var answer = await SplitDnsProxy.ReadFrameAsync(stream, stop);
                    await reply;
                    DnsQuestion.Read(query).ValidateResponse(query, answer);
                }

                // Have the responder waiting before starting the fast probe's retry timer.
                var ready = AnswerProbe(socket, stop);
                var fast = await ProbeIndependent(new[] { "lane-0" }, stop);
                await ready;
                if (fast[0] != null || ProbeRetries != 0 || socket.Pending())
                    throw new Exception("Fast answer must not trigger another TXT");
            }

            internal async Task TestIndependentDns(CancellationToken stop)
            {
                var socket = new TcpListener(IPAddress.Loopback, 0);
                socket.Start();
                using (stop.Register(socket.Stop))
                try
                {
                    dnsPort = ((IPEndPoint)socket.LocalEndpoint).Port;
                    await PrepareProbeSockets(socket, stop);
                    var clock = Stopwatch.StartNew();
                    var check = ProbeIndependent(new[] { "lane-0", "lane-1" }, stop);
                    using (var first = await socket.AcceptTcpClientAsync())
                    using (var second = await socket.AcceptTcpClientAsync())
                    {
                        var packet = await SplitDnsProxy.ReadFrameAsync(first.GetStream(), stop);
                        var slow = DnsQuestion.Read(packet);
                        var silent = DnsQuestion.Read(await SplitDnsProxy.ReadFrameAsync(second.GetStream(), stop));
                        int index = slow.Name.Contains(".lane-0.") ? 0 : 1;
                        if (slow.QueryType != 16 || silent.QueryType != 16 || !silent.Name.Contains(".lane-" + (1 - index) + "."))
                            throw new Exception("Expected parallel TXT probes on distinct VPNs");
                        var answer = slow.NoData(packet);
                        string[] results;
                        using (var extra = await socket.AcceptTcpClientAsync())
                        using (var another = await socket.AcceptTcpClientAsync())
                        {
                            // Time receipt of both frames, not parsing them in the test server.
                            var retry = await SplitDnsProxy.ReadFrameAsync(extra.GetStream(), stop);
                            var other = await SplitDnsProxy.ReadFrameAsync(another.GetStream(), stop);
                            var retryMs = clock.ElapsedMilliseconds;
                            await SplitDnsProxy.WriteFrameAsync(first.GetStream(), answer, stop);
                            results = await check;
                            clock.Stop();

                            var names = new HashSet<string> { slow.Name, silent.Name };
                            var lanes = new HashSet<int>();
                            foreach (var frame in new[] { retry, other })
                            {
                                var q = DnsQuestion.Read(frame);
                                if (q.QueryType != 16 || !names.Add(q.Name)) throw new Exception("Expected a fresh TXT");
                                if (q.Name.Contains(".lane-0.")) lanes.Add(0);
                                if (q.Name.Contains(".lane-1.")) lanes.Add(1);
                            }
                            if (lanes.Count != 2 || retryMs < 700 || retryMs > 1600)
                                throw new Exception("Expected one delayed TXT per pending VPN, received after " + retryMs + " ms");
                        }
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
                owner.monitorRoutes["lane-1"] = updates.Current.Items.First(d => d.Id == updates.Current.Fallback);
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
        private static RoutingDns TestListener()
        {
            var listener = new TestDns();
            return new RoutingDns(listener, listener.Open);
        }

        private static SplitRoutingSession.VirtualAdapter TestReader(RoutingUpdates updates, string folder,
            FakeRouting network, IPv4Route gateway, CancellationToken stop)
        {
            var session = new SplitRoutingSession(folder, gateway, new IPv6Gateway(null),
                new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, network);
            updates.BeginSession(session);
            session.SetTestRules(updates.Current);
            var reader = new SplitRoutingSession.VirtualAdapter(session, null) {
                TestExchange = q => Task.FromResult(AnswerA(q, "198.19.0.4")),
                TestIndependentPublish = paths => {
                    if (network.Guard == GuardMode.Off || !updates.Dns.Ready || stop.IsCancellationRequested)
                        throw new Exception("Client permission before guard or DNS readiness.");
                    return delegate { };
                }
            };
            reader.TestPool(0, "198.19.0.1/18");
            if (updates.DeferDns)
            {
                RoutingController.PrepareDns(updates);
                updates.DeferDns = false;
            }
            updates.DnsReady.GetAwaiter().GetResult();
            return reader;
        }

        private static SplitRoutingSession.VirtualAdapter PublishTestSession(RoutingUpdates updates, string folder, FakeRouting network,
            CancellationToken stop)
        {
            var gateway = new IPv4Route { InterfaceIndex = network.Physical, NextHop = 0x0100000A };
            var settings = updates.Current;
            var reader = TestReader(updates, folder, network, gateway, stop);
            if (!updates.Session.PublishTestPaths(reader, updates, settings, settings.TunnelProfiles, stop))
                throw new Exception("Test session could not publish client permissions.");
            return reader;
        }

        // No real TUN, system DNS policy, persistent FakeIP cursor or outbound sockets.
        private sealed class MihomoTrial : IDisposable
        {
            private readonly OperatorTrial trial = new OperatorTrial();
            public string Folder { get { return trial.Folder; } }
            public readonly RoutingUpdates Updates;
            public readonly SplitRoutingSession.VirtualAdapter Reader;
            public SplitRoutingSession Session { get { return Updates.Session; } }
            public FakeRouting Network { get { return trial.Network; } }
            public int Calls;
            public Func<byte[], Task<byte[]>> Exchange = q => Task.FromResult(AnswerA(q, "198.19.0.4"));

            public MihomoTrial(bool publish = true, RoutingDirections settings = null)
            {
                Network.SetGuard(GuardMode.UntilReboot);
                Updates = new RoutingUpdates(settings ?? IndependentDirections()) {
                    Dns = TestListener(), GuardConfirmed = true
                };
                RoutingController.PrepareDns(Updates);
                Reader = TestReader(Updates, trial.Folder, Network,
                    new IPv4Route { InterfaceIndex = Network.Physical, NextHop = 0x0100000A }, CancellationToken.None);
                Reader.TestExchange = packet => {
                    Interlocked.Increment(ref Calls);
                    return Exchange(packet);
                };
                if (publish) Publish(Updates.Current.TunnelProfiles.ToArray());
            }

            public void Publish(params string[] profiles)
            {
                if (!Session.PublishTestPaths(Reader, Updates, Updates.Current, profiles, CancellationToken.None))
                    throw new Exception("Failed to publish test paths.");
            }

            public Task<byte[]> Ask(byte[] query, bool tcp = false)
            {
                return Updates.Dns.ResolveAsync(Updates.Dns.Current, query, tcp);
            }

            public void Expect(string name, string address, bool tcp = false)
            {
                var query = DnsQuestion.AddressQuery(name);
                CheckAnswer(query, Ask(query, tcp).GetAwaiter().GetResult(), address);
            }

            public void Dispose()
            {
                var session = Session;
                Updates.EndSession();
                session.StopAsync().GetAwaiter().GetResult();
                Updates.Dns.StopAsync().GetAwaiter().GetResult();
                trial.Dispose();
            }
        }

        private static void CheckAnswer(byte[] query, byte[] result, string address)
        {
            var question = DnsQuestion.Read(query);
            if (address == null)
            {
                if (!question.Failure(query).SequenceEqual(result)) throw new Exception("Expected DNS SERVFAIL.");
            }
            else Equal(address, question.ValidateResponse(query, result).Single().ToString());
        }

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
                    { "proxy-groups", new[] { "lane-0", "lane-3" }.Select(lane =>
                        new { name = "guard-" + lane, type = "select", proxies = new[] { "REJECT", lane } }).ToArray() },
                    { "rules", new[] { "DST-PORT," + ports[2] + ",guard-lane-0",
                        "DST-PORT," + ports[2] + ",REJECT", "RULE-SET,work-domains,guard-lane-0",
                        "RULE-SET,work-domains,REJECT", "RULE-SET,work-routes,guard-lane-0",
                        "RULE-SET,work-routes,REJECT", "DST-PORT," + ports[14] + ",lane-3",
                        "DST-PORT," + ports[8] + ",DIRECT", "DST-PORT," + ports[3] + ",DIRECT",
                        "MATCH,guard-lane-3", "MATCH,REJECT" } }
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
                Action<bool> selectPersonal = allow =>
                    monitor.SelectLane(child.ProcessId, () => !child.WaitForExit(0), "lane-3", allow, stop);
                selectPersonal(true);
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
                        var work = new TcpListener(IPAddress.Loopback, ports[2]);
                        work.Start();
                        try
                        {
                            monitor.SelectLane(child.ProcessId, () => !child.WaitForExit(0), "lane-0", true, stop);
                            using (var client = new TcpClient("127.0.0.1", ports[0]))
                            using (var peer = Accept(work, client))
                            using (var source = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
                            using (var sink = new UdpClient(new IPEndPoint(IPAddress.Loopback, ports[9])))
                            {
                                Action<bool> check = enabled =>
                                {
                                    source.Send(new byte[] { 42 }, 1, new IPEndPoint(IPAddress.Loopback, ports[7]));
                                    if (sink.Client.Poll(enabled ? 2000000 : 350000, SelectMode.SelectRead) != enabled)
                                        throw new Exception("Wrong UDP fallback selection");
                                    IPEndPoint sender = null;
                                    if (enabled) sink.Receive(ref sender);
                                    Send(client, peer);
                                    Send(a, directPeer);
                                };
                                check(true);
                                selectPersonal(false);
                                if (!personalPeer.Client.Poll(2000000, SelectMode.SelectRead) || personalPeer.Available != 0)
                                    throw new Exception("Personal TCP survived manual stop");
                                check(false);
                                selectPersonal(true);
                                check(true);
                            }
                            monitor.SelectLane(child.ProcessId, () => !child.WaitForExit(0), "lane-0", false, stop);
                        }
                        finally { work.Stop(); }
                        Console.WriteLine("Personal MATCH: TCP/UDP closed, Work and Direct streams survived.");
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

        private static void CheckRepeatedPush()
        {
            using (var trial = new RoutingTrial())
            {
                string path = Path.Combine(trial.folder, "repeat.log");
                var reader = new OpenVpnRuleReader(path, Array.Empty<IPv4Network>());
                string multi = TapPush.Replace(",dhcp-option DNS", ",push-continuation 2'\n" +
                    "PUSH: Received control message: 'PUSH_REPLY,push-continuation 1,dhcp-option DNS");
                File.WriteAllText(path, multi);
                reader.Read();
                int first = reader.PushRevision;
                File.AppendAllText(path, multi);
                reader.Read();
                if (!reader.PushComplete || reader.PushRevision != first || reader.PushedDns.Length != 1)
                    throw new Exception("Repeated multipart PUSH revoked an unchanged session");
                File.AppendAllText(path, multi.Replace("10.55.0.53", "10.55.0.54"));
                reader.Read();
                if (!reader.PushComplete || reader.PushRevision == first || !reader.PushedDns[0].Equals(IPAddress.Parse("10.55.0.54")))
                    throw new Exception("Changed multipart PUSH was discarded");
                int second = reader.PushRevision;
                File.AppendAllText(path, TapRestart + multi.Replace("10.55.0.53", "10.55.0.54"));
                reader.Read();
                if (!reader.PushComplete || reader.PushRevision == second)
                    throw new Exception("A restart with the same PUSH must invalidate the old session");
            }
        }

        private static void CheckIndependentSleep()
        {
            CheckRepeatedPush();
            using (var trial = new OperatorTrial())
            {
                var listener = new TestDns();
                var dns = new RoutingDns(listener, listener.Open);
                var net = trial.Network;
                var pin = IPAddress.Parse("192.0.2.9");
                var workPin = IPAddress.Parse("192.0.2.8");
                var spare = IPAddress.Parse("192.0.2.10");
                const string link = "UDPv4 link remote: [AF_INET]192.0.2.8:1194\n";
                var log = Path.Combine(trial.Folder, "sleep-openvpn.log");
                File.WriteAllText(log, link + TapPush);
                int rejects = 0;
                bool workAllowed = false;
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
                        session.ReserveEndpoint(workPin);
                        session.ReserveEndpoint(spare);
                        var reader = new SplitRoutingSession.VirtualAdapter(session, null);
                        reader.TestPool(0, "198.19.0.1/18");
                        tunnel = new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17);
                        tunnel.Endpoints.Add(spare, () => { });
                        reader.BindTestOpenVpn(tunnel);
                        reader.TestIndependentPublish = paths =>
                        {
                            if (net.Guard == GuardMode.Off || session.PowerPaused || !dns.Ready)
                                throw new Exception("Unsafe admission");
                            workAllowed = paths.Contains("test");
                            grants++;
                            return () => revoked++;
                        };
                        reader.TestSelect = (lane, allow) => { if (!allow && lane == "lane-0") rejects++; };
                        reader.TestExchange = packet =>
                        {
                            var q = DnsQuestion.Read(packet);
                            if (q.Name == "direct.test") return Task.FromResult(AnswerA(packet, "198.19.0.4"));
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
                Action<bool> checkDns = allowed =>
                {
                    if (binding == null || dns.Current != binding || !dns.Ready || !listener.IsRunning ||
                        listener.Opens != 1 || listener.Installs != 1 || listener.Restores != 0 || listener.Closes != 0)
                        throw new Exception("Published session replaced DNS during sleep or wake");
                    foreach (bool tcp in new[] { false, true })
                    {
                        var query = DnsQuestion.AddressQuery("direct.test");
                        var reply = dns.ResolveAsync(binding, query, tcp).Result;
                        var question = DnsQuestion.Read(query);
                        if (allowed ? question.ValidateResponse(query, reply).Single().ToString() != "198.19.0.4" :
                            !reply.SequenceEqual(question.Failure(query)))
                            throw new Exception("Unexpected DNS result during sleep or wake, TCP=" + tcp);
                    }
                };
                checkDns(true);
                Action blocked = () =>
                {
                    if (original.MihomoPublished || active.Session != original || net.Guard == GuardMode.Off ||
                        LeakProtection.GuardRules().Where(rule => rule.Blocks).Any(rule => !net.BaseFilters.ContainsKey(rule.Key)))
                        throw new Exception("Missing guard or active client paths during sleep");
                    checkDns(false);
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
                if (service.Dispatch(new[] { "directions.desktop-status" }, Alice).Contains("wake"))
                    throw new Exception("No network was presented as an OpenVPN reconnect");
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
                if (recovering()) throw new Exception("OpenVPN recovery hid a TAP failure");
                net.ReusedIndex = 0;
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Ready);
                checkDns(true);
                if (runs != 1 || original != active.Session || !original.MihomoPublished)
                    throw new Exception("Replaced VPN or failed to publish client paths on wake");
                if (!report().Any(s => s.Contains("OpenVPN подключён") && s.Contains("PUSH=3")))
                    throw new Exception("Missing TAP recovery");

                // Only the failed client request above needed a probe, even across a
                // route loss, a wake, a delayed TAP and a second suspend/resume.
                if (recovering()) throw new Exception("Stale recovery after TAP became ready");
                if (probes != 1) throw new Exception("Unexpected DNS on wake or TAP recovery");
                service.SetSuspended(true);
                blocked();
                service.SetSuspended(false);
                WaitUntil(() => active.Health["home"] == DirectionHealth.Ready && original.MihomoPublished);
                Action checkConnected = () =>
                {
                    var snapshot = service.Dispatch(new[] { "directions.desktop-status" }, Alice);
                    if (!workAllowed || active.Health["work"] != DirectionHealth.Ready ||
                        snapshot.Contains("wake") || snapshot.Contains("Recovering") ||
                        !report()[2].StartsWith("Маршрутизация: подключена ·") ||
                        report().Any(s => s.Contains("OpenVPN · восстановление соединения после сна")))
                        throw new Exception("Wake alone reported a reconnect on a healthy OpenVPN tunnel");
                };
                checkConnected();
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

                // A short lid close has no Suspend, new PUSH or traffic samples.
                // Wait for a second pass so the first one has published any status change.
                var confirm = active.ConfirmWake;
                int checks = 0;
                active.ConfirmWake = () => { Interlocked.Increment(ref checks); return confirm(); };
                int priorGrants = grants;
                service.EndModernStandby();
                service.NetworkChanged();
                WaitUntil(() => Volatile.Read(ref checks) > 0);
                active.RequestWakeCheck();
                WaitUntil(() => Volatile.Read(ref checks) > 1);
                active.ConfirmWake = confirm;
                checkConnected();
                if (grants != priorGrants || probes != 1 || runs != 1)
                    throw new Exception("507 replaced a grant, probed DNS or restarted a healthy tunnel");

                File.AppendAllText(log, TapRestart.Replace("ping-restart", "connection-reset"));
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Blocked);
                if (workAllowed || !recovering()) throw new Exception("Missing real OpenVPN reconnect after 507");
                File.AppendAllText(log, TapPush);
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Ready);
                checkConnected();
                trial.Identity = null;
                service.NetworkChanged();
                WaitUntil(() => !original.MihomoPublished && active.Health["home"] == DirectionHealth.Guarded);
                trial.Identity = "ethernet";
                service.NetworkChanged();
                active.RequestWakeCheck();
                WaitUntil(() => original.MihomoPublished && active.Health["home"] == DirectionHealth.Ready);
                checkConnected();

                // Only the OpenVPN server is unreachable. The physical gateway and TUN are healthy.
                service.SetSuspended(true);
                net.Unreachable = workPin;
                service.SetSuspended(false);
                WaitUntil(() => original.MihomoPublished && active.Health["home"] == DirectionHealth.Ready &&
                    active.Health["work"] == DirectionHealth.Blocked);
                if (active.Health["work"] != DirectionHealth.Blocked || active.Health["direct"] != DirectionHealth.Ready ||
                    !net.Routes.Any(r => r.Address.Equals(workPin) && r.Prefix == 32) || runs != 1 ||
                    net.Guard == GuardMode.Off || probes != 1 || !original.MihomoPublished)
                    throw new Exception("Unreachable OpenVPN /32 disrupted another exit or admitted Work");
                net.Unreachable = null;
                File.AppendAllText(log, TapRestart + link + TapPush);
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Ready);

                int before = rejects;
                var publication = original.Publication;
                net.RedirectedHost = spare;
                net.Routes.RemoveWhere(r => r.Address.Equals(spare));
                File.AppendAllText(log, TapPush);
                active.RequestWakeCheck();
                WaitUntil(() => net.Routes.Any(r => r.Address.Equals(spare) && r.Prefix == 32));
                if (!workAllowed || rejects != before || original.Publication != publication ||
                    !workPin.Equals(tunnel.CurrentPeer) || active.Health["work"] != DirectionHealth.Ready)
                    throw new Exception("Backup route or repeated PUSH interrupted the active peer");
                service.SetSuspended(true);
                service.SetSuspended(false);
                WaitUntil(() => original.MihomoPublished && active.Health["home"] == DirectionHealth.Ready);
                if (!workAllowed || active.Health["work"] != DirectionHealth.Ready || recovering())
                    throw new Exception("Backup lookup denied the selected server after wake");
                // A former backup becomes mandatory as soon as the engine uses it.
                File.AppendAllText(log, TapRestart + link.Replace("192.0.2.8", "192.0.2.10") + TapPush);
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Blocked);
                if (workAllowed || active.Health["home"] != DirectionHealth.Ready)
                    throw new Exception("Unreachable new peer admitted or affected Home");
                net.RedirectedHost = null;
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Ready);

                before = rejects;
                using (var busy = new FileStream(log, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    active.RequestWakeCheck();
                    WaitUntil(() => !workAllowed);
                    if (net.Guard == GuardMode.Off) throw new Exception("Busy log lost the guard");
                }
                WaitUntil(() => workAllowed);
                if (rejects != before) throw new Exception("Brief log lock closed client connections");
                using (var busy = new FileStream(log, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    active.RequestWakeCheck();
                    WaitUntil(() => !workAllowed);
                    busy.Seek(0, SeekOrigin.End);
                    var restart = System.Text.Encoding.ASCII.GetBytes(TapRestart + link + TapPush);
                    busy.Write(restart, 0, restart.Length);
                }
                WaitUntil(() => rejects > before && workAllowed);
                if (!workPin.Equals(tunnel.CurrentPeer)) throw new Exception("Restart hidden by log lock");
                before = rejects;
                using (var busy = new FileStream(log, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    active.RequestWakeCheck();
                    WaitUntil(() => rejects > before && active.Health["work"] == DirectionHealth.Blocked);
                    if (workAllowed || active.Health["home"] != DirectionHealth.Ready)
                        throw new Exception("Persistent log lock did not isolate Work");
                }
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Ready);

                // The selected peer can lose its route without any OpenVPN signal.
                net.RedirectedHost = workPin;
                net.Routes.RemoveWhere(r => r.Address.Equals(workPin));
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Blocked);
                if (workAllowed || active.Health["home"] != DirectionHealth.Ready ||
                    active.Health["direct"] != DirectionHealth.Ready)
                    throw new Exception("Active endpoint loss was treated as a backup");
                net.RedirectedHost = null;
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Ready);

                // A missing exclusive /32 must be repaired even before the next PUSH.
                File.AppendAllText(log, TapRestart);
                net.RedirectedHost = workPin;
                net.Routes.RemoveWhere(route => route.Address.Equals(workPin));
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Blocked);
                if (active.Health["home"] != DirectionHealth.Ready || active.Health["direct"] != DirectionHealth.Ready)
                    throw new Exception("Missing Work endpoint revoked unrelated access");
                net.RedirectedHost = null;
                active.RequestWakeCheck();
                WaitUntil(() => net.Routes.Any(r => r.Address.Equals(workPin) && r.Prefix == 32));
                File.AppendAllText(log, TapPush);
                active.RequestWakeCheck();
                WaitUntil(() => active.Health["work"] == DirectionHealth.Ready);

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
                checkConnected();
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
                if (listener.Restores != 1 || listener.Closes != 1 || listener.IsRunning || dns.Owned ||
                    service.ResumeIfWanted().Result)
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
                var settings = IndependentDirections();
                settings.Items[0] = new RoutingDirection("work", "Work", true, "work.ovpn", "work.test");
                var updates = new RoutingUpdates(settings) {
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
                    reader.BindTestOpenVpn(new OpenVpnSession.Tunnel(new OpenVpnRuleReader(path, Array.Empty<IPv4Network>()), 17), "work.ovpn");
                    reader.TestBlockRoutes = delta => delegate { };
                    reader.TestRoutes = delegate { };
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
                        CheckPreliminaryRule(session, "work.test", "", opened ? "Work" : "Personal");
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

        private static void CheckWorkProviderReplacement()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-rules-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                Action<string, string, Action<bool>> check = (provider, expected, write) =>
                {
                    string path = Path.Combine(folder, provider + ".txt");
                    write(false);
                    Equal("# Commutator", File.ReadAllLines(path).Single());
                    // A reader without delete sharing gives a repeatable sharing violation.
                    var reader = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    var release = Task.Delay(150).ContinueWith(_ => reader.Dispose(), TaskScheduler.Default);
                    try { write(true); }
                    finally { release.GetAwaiter().GetResult(); }
                    Equal("# Commutator|" + expected, string.Join("|", File.ReadAllLines(path)));
                    if (File.Exists(Path.ChangeExtension(path, ".tmp")))
                        throw new Exception("Staged rules left after replacing " + provider);
                };
                check("work-domains", "+.corp.test", replace => SplitRoutingSession.VirtualAdapter.WriteWorkDomains(
                    folder, replace ? new[] { "corp.test" } : Array.Empty<string>(), replace));
                check("work-routes", "10.0.0.0/24", replace => SplitRoutingSession.VirtualAdapter.WriteWorkRoutes(
                    folder, replace ? new[] { new IPv4Network(0x0a000000u, 24) } : Array.Empty<IPv4Network>(), replace));
            }
            finally { Directory.Delete(folder, true); }
        }

        private static void CheckWorkSwitch()
        {
            using (var cold = new RoutingTrial()) cold.Session.CheckDisabledWorkPlan();
            const string profile = "work.ovpn";
            Func<bool, RoutingDirections> directions = on =>
            {
                var result = IndependentDirections();
                result.Items[0] = new RoutingDirection("work", "Work", on, profile, "work.test");
                return result;
            };
            var settings = directions(true);
            using (var trial = new MihomoTrial(false, settings))
            using (var stop = new CancellationTokenSource(10000))
            {
                var reader = trial.Reader;
                var session = trial.Session;
                var updates = trial.Updates;
                string path = Path.Combine(trial.Folder, "switch.log");
                string push = TapPush.Replace("PUSH_REPLY,", "PUSH_REPLY,dhcp-option DOMAIN pushed.test,route 203.0.113.42 255.255.255.255,");
                File.WriteAllText(path, push);
                Func<OpenVpnSession.Tunnel> create = () =>
                    new OpenVpnSession.Tunnel(new OpenVpnRuleReader(path, Array.Empty<IPv4Network>()), 17);
                var tunnel = create();
                reader.BindTestOpenVpn(tunnel, profile);
                bool tap = false, work = false, home = false, revoked = false;
                int launches = 0, stops = 0;
                var peer = tunnel.Endpoints.Keys.Single();
                Action reserve = () =>
                {
                    session.ReserveEndpoint(peer);
                    tunnel.Endpoints[peer] = () =>
                    {
                        if (tap || work || !home || revoked) throw new Exception("Stop before isolated withdrawal");
                        session.ReleaseEndpoint(peer);
                        stops++;
                    };
                };
                reserve();
                session.TestWorkLaunch = () =>
                {
                    if (stops != ++launches || tunnel.Endpoints.Count != 0) throw new Exception("Overlapping processes");
                    File.WriteAllText(path, "");
                    tunnel = create();
                    reserve();
                    return tunnel;
                };
                reader.TestIndependentPublish = paths =>
                {
                    if (trial.Network.Guard == GuardMode.Off) throw new Exception("Lost base WFP guard");
                    tap = paths.Contains(profile);
                    return () => revoked = true;
                };
                reader.TestSelect = (key, allow) =>
                {
                    if (key == "lane-0") work = allow;
                    else if (!allow || home) throw new Exception("Personal selector changed");
                    else home = true;
                };
                bool providers = true;
                reader.TestRoutes = (before, after) =>
                {
                    if (tap || work || !home || providers != before.Domains.Contains("work.test"))
                        throw new Exception("Unprotected work rule transition");
                    providers = after.Domains.Contains("work.test");
                    if (providers != after.Domains.Contains("pushed.test") ||
                        providers != after.Networks.Any(n => n.ToString() == "203.0.113.42"))
                        throw new Exception("Incomplete work providers");
                };
                reader.TestBlockRoutes = delta => delegate { };
                var pending = new TaskCompletionSource<bool>();
                reader.TestExchange = async packet =>
                {
                    var q = DnsQuestion.Read(packet);
                    if (q.Name.StartsWith("slow.")) await pending.Task;
                    return q.NoData(packet);
                };
                Func<string, Task<byte[]>> query = name =>
                {
                    var packet = DnsQuestion.AddressQuery(name);
                    packet[packet.Length - 3] = 16;
                    return session.UnifiedDns(DnsQuestion.Read(packet), packet, stop.Token);
                };
                Action<bool> expect = enabled =>
                {
                    if (updates.Current != settings || !session.MihomoPublished || revoked || !home ||
                        work != enabled || tap != enabled || updates.Health["home"] != DirectionHealth.Ready ||
                        updates.Health["direct"] != DirectionHealth.Ready) throw new Exception("Wrong switch state");
                    foreach (var name in new[] { "work.test", "pushed.test", "direct.test", "other.test" })
                    {
                        if ((query(name).Result[3] & 15) != 0) throw new Exception("Bad switch DNS " + name);
                    }
                    if (providers != enabled) throw new Exception("Work providers out of sync");
                    CheckPreliminaryRule(session, "", "203.0.113.42", enabled ? "Work" : "Personal");
                    CheckPreliminaryRule(session, "pushed.test", "", enabled ? "Work" : "Personal");
                };
                int step = 0;
                reader.TestIndependent(updates, (status, rows) =>
                {
                    switch (++step)
                    {
                        case 1:
                            expect(true);
                            var late = query("slow.work.test");
                            var other = query("slow.other.test");
                            updates.ApplyDirections(directions(false));
                            if (tap || !home || revoked || settings.Visible.Items[0].Enabled)
                                throw new Exception("Switch acknowledged before WFP");
                            pending.SetResult(true);
                            if ((late.Result[3] & 15) != 2 || (other.Result[3] & 15) != 0)
                                throw new Exception("Wrong in-flight DNS invalidated");
                            break;
                        case 2:
                            expect(false);
                            if (stops != 1 || updates.Health.ContainsKey("work") || updates.Degraded ||
                                trial.Network.Routes.Any(r => r.Index == 17 && r.Prefix == 1))
                                throw new Exception("Work retained after stop");
                            updates.ApplyDirections(directions(true));
                            break;
                        case 3:
                        case 6:
                        case 9:
                            expect(false);
                            if (updates.Health["work"] != DirectionHealth.Opening || status != "Подключение направления")
                                throw new Exception("Old PUSH reused or false alarm before new PUSH");
                            if (step == 6) tunnel.TestProcessExit();
                            else File.AppendAllText(path, push);
                            break;
                        case 4:
                            expect(true);
                            updates.ApplyDirections(directions(false));
                            updates.ApplyDirections(directions(true));
                            break;
                        case 5:
                            expect(false);
                            if (stops != 2 || updates.Health["work"] != DirectionHealth.Opening)
                                throw new Exception("Rapid switch skipped stop or reused old health");
                            break;
                        case 7:
                            expect(false);
                            if (updates.Health["work"] != DirectionHealth.OtherRules)
                                throw new Exception("OpenVPN exit hidden by manual start");
                            updates.ApplyDirections(directions(false));
                            break;
                        case 8:
                            expect(false);
                            updates.ApplyDirections(directions(true));
                            break;
                        case 10:
                            expect(true);
                            File.AppendAllText(path, TapRestart);
                            updates.RequestWakeCheck();
                            break;
                        case 11:
                            expect(false);
                            if (updates.Health["work"] != DirectionHealth.OtherRules || stops != 3)
                                throw new Exception("Unavailable TAP retained Work rules");
                            File.AppendAllText(path, push);
                            updates.RequestWakeCheck();
                            break;
                        case 12:
                            expect(true);
                            reader.TestIndependentPublish = paths => { throw new GuardReadbackException(); };
                            updates.ApplyDirections(directions(false));
                            if (updates.GuardConfirmed || !revoked || updates.Current == settings || session.MihomoPublished)
                                throw new Exception("Retained publication after failed WFP readback");
                            break;
                    }
                }, stop.Token).GetAwaiter().GetResult();
                if (step != 12 || launches != 3) throw new Exception("Work switch replaced the monitor");
                Console.WriteLine("Work: isolated stop, DNS and host fallback, fresh PUSH, rapid switch and guard failure passed.");
            }
        }

        private static void CheckPersonalConnectivity()
        {
            var state = new SplitRoutingSession.PersonalConnectivity();
            if (state.Observe(false, false, true) || state.Observe(false, false, true))
                throw new Exception("No baseline at startup");
            if (state.Observe(true, true, false) || state.Observe(true, false, false) ||
                state.Observe(false, false, false) || state.Observe(false, false, false))
                throw new Exception("Stale physical NCSI failure treated as a new uplink loss");
            if (state.Observe(false, false, true) || state.Observe(null, false, true) ||
                state.Observe(false, false, true) || state.Observe(true, true, true) || state.Recovering)
                throw new Exception("Unknown hint or a single missed sample caused a false loss");
            if (state.Observe(false, false, false) || !state.Observe(false, false, false) ||
                !state.Recovering || state.Observe(null, true, false) || !state.Recovering ||
                !state.Observe(true, true, false) || state.Recovering)
                throw new Exception("Loss on both previously connected interfaces or recovery was missed");

            using (var trial = new MihomoTrial(false))
            using (var stop = new CancellationTokenSource(12000))
            {
                var pin = IPAddress.Parse("192.0.2.9");
                var network = trial.Network;
                var updates = trial.Updates;
                int sample = 0, reports = 0, selects = 0, grants = 0;
                trial.Session.TestPersonalEndpoint(pin);
                network.Connectivity = index =>
                {
                    if (index == network.Physical) return false; // NCSI filtered even when online.
                    if (index != 20) throw new Exception("Expected the published TUN");
                    sample++;
                    network.RedirectedHost = sample == 2 || sample == 3 ? pin : null;
                    return network.RedirectedHost == null;
                };
                trial.Reader.TestSelect = (key, allow) =>
                {
                    if (!allow || ++selects > 2) throw new Exception("Connectivity hints changed selectors");
                };
                trial.Reader.TestIndependentPublish = paths =>
                {
                    if (++grants > 1) throw new Exception("Connectivity hints replaced WFP permissions");
                    return delegate { };
                };
                trial.Reader.TestIndependent(updates, (status, rows) =>
                {
                    bool lost = ++reports == 2;
                    if (sample != (reports == 1 ? 0 : lost ? 3 : 4) ||
                        updates.Health["home"] != (lost ? DirectionHealth.Recovering : DirectionHealth.Ready) ||
                        updates.Health["work"] != DirectionHealth.Ready || updates.Health["direct"] != DirectionHealth.Ready ||
                        updates.Degraded != lost || !trial.Session.MihomoPublished || trial.Session.RecoveringAfterSleep ||
                        status.Contains("заблокирован") || trial.Calls != 0 || !updates.GuardConfirmed ||
                        !network.Routes.Any(r => r.Address.Equals(pin) && r.Prefix == 32))
                        throw new Exception("Wrong Personal status or protection during uplink loss");
                    if (reports == 3) updates.Current = IndependentDirections();
                }, stop.Token).GetAwaiter().GetResult();
                if (reports != 3 || grants != 1 || selects != 2) throw new Exception("Missing Personal recovery");
            }
            Console.WriteLine("Personal: Internet loss with live Wi-Fi and /32, recovery without DNS or WFP changes passed.");
        }

        private static void CheckPersonalSwitch()
        {
            const string work = "c0de0000-0000-4000-8000-000000000011";
            const string direct = "c0de0000-0000-4000-8000-000000000012";
            const string personal = "c0de0000-0000-4000-8000-000000000013";
            Func<bool, RoutingDirections> directions = on => new RoutingDirections(personal, new[] {
                new RoutingDirection(work, "Work", true, "work.ovpn", "work.test"),
                new RoutingDirection(direct, "Direct", true, "direct", "direct.test"),
                new RoutingDirection(personal, "Personal", on, "home.conf", "")
            });
            using (var cold = new RoutingTrial())
            {
                var lanes = cold.Session.TestTapInputs(directions(false), IPAddress.Parse("10.55.0.53"));
                var plan = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    physical = "Ethernet", device = "cmip-test", generation = 0, port = 1053,
                    probe = "sample.commutator.test", independent = true, live_routes = true, lanes
                });
                var config = (string)plan["config"];
                if (!config.Contains("DOMAIN-SUFFIX,direct.test,lane-1") || config.Contains("MATCH,lane-") ||
                    config.Contains("MATCH,guard-") || !config.Contains("MATCH,REJECT") ||
                    ((object[])plan["checks"]).Length != 1)
                    throw new Exception("Cold start bypassed disabled Personal");
            }
            var settings = directions(true);
            using (var trial = new MihomoTrial(false, settings))
            using (var stop = new CancellationTokenSource(10000))
            {
                var reader = trial.Reader;
                var session = trial.Session;
                var updates = trial.Updates;
                var path = Path.Combine(trial.Folder, "personal-switch.log");
                File.WriteAllText(path, TapPush);
                var tunnel = new OpenVpnSession.Tunnel(new OpenVpnRuleReader(path, Array.Empty<IPv4Network>()), 17);
                session.ReserveEndpoint(tunnel.Endpoints.Keys.Single());
                reader.BindTestOpenVpn(tunnel, "work.ovpn");
                bool open = false, revoked = false, fail = false;
                int workOpens = 0, step = 0;
                reader.TestIndependentPublish = paths =>
                {
                    if (trial.Network.Guard == GuardMode.Off || paths.Single() != "work.ovpn")
                        throw new Exception("Personal switch withdrew TAP");
                    return () => revoked = true;
                };
                reader.TestSelect = (key, allow) =>
                {
                    if (key == "lane-0")
                    {
                        if (!allow || ++workOpens > 1) throw new Exception("Work selector changed");
                        return;
                    }
                    if (fail) throw new IOException("Synthetic controller failure");
                    open = allow;
                };
                var delayed = new TaskCompletionSource<bool>();
                reader.TestExchange = async packet =>
                {
                    var q = DnsQuestion.Read(packet);
                    if (q.Name.StartsWith("slow.")) await delayed.Task;
                    return q.NoData(packet);
                };
                Func<string, Task<byte[]>> query = name =>
                {
                    var packet = DnsQuestion.AddressQuery(name);
                    packet[packet.Length - 3] = 16;
                    return session.UnifiedDns(DnsQuestion.Read(packet), packet, stop.Token);
                };
                Action<bool> expect = enabled =>
                {
                    if (revoked || updates.Current != settings || workOpens != 1 || open != enabled ||
                        tunnel.Endpoints.Count != 1 || updates.Health[work] != DirectionHealth.Ready ||
                        updates.Health[direct] != DirectionHealth.Ready || !session.MihomoPublished ||
                        (query("work.test").Result[3] & 15) != 0 || (query("direct.test").Result[3] & 15) != 0 ||
                        (query("other.test").Result[3] & 15) != (enabled ? 0 : 2))
                        throw new Exception("Wrong Personal switch state " + step);
                };
                reader.TestIndependent(updates, (status, rows) =>
                {
                    if (step == 0)
                    {
                        expect(true);
                        var old = query("slow.other.test");
                        var live = query("slow.work.test");
                        updates.ApplyDirections(directions(false));
                        expect(false);
                        delayed.SetResult(true);
                        if ((old.Result[3] & 15) != 2 || (live.Result[3] & 15) != 0)
                            throw new Exception("Personal retained stale DNS or invalidated Work DNS");
                        step++;
                    }
                    else if (step == 1)
                    {
                        expect(false);
                        if (updates.Degraded || updates.Health.ContainsKey(personal)) throw new Exception("Wrong active rows");
                        updates.ApplyDirections(directions(true));
                        step++;
                    }
                    else if (!open)
                    {
                        expect(false);
                        if (updates.Health[personal] != DirectionHealth.Opening) throw new Exception("False Personal outage");
                    }
                    else
                    {
                        expect(true);
                        fail = true;
                        updates.ApplyDirections(directions(false));
                        if (!revoked || session.MihomoPublished || updates.Current == settings)
                            throw new Exception("Selector failure left access open");
                        step++;
                    }
                }, stop.Token).GetAwaiter().GetResult();
                if (step != 3) throw new Exception("Personal switch restarted the monitor");
                Console.WriteLine("Personal: same TAP and engine, DNS isolation, cold start and controller failure passed.");
            }
        }

        private static void CheckManualOpeningStatus()
        {
            const string work = "c0de0000-0000-4000-8000-000000000011";
            const string direct = "c0de0000-0000-4000-8000-000000000012";
            const string home = "c0de0000-0000-4000-8000-000000000013";
            using (var trial = new OperatorTrial())
            {
                string office = "managed-" + Guid.NewGuid().ToString("N");
                string personal = "managed-" + Guid.NewGuid().ToString("N");
                File.WriteAllText(Path.Combine(trial.Folder, office + ".profile"), "");
                File.WriteAllText(Path.Combine(trial.Folder, personal + ".wgprofile"), "");
                string log = Path.Combine(trial.Folder, "manual.log");
                File.WriteAllText(log, TapPush);
                Func<OpenVpnSession.Tunnel> create = () =>
                    new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17);
                int runs = 0, launches = 0;
                var dns = TestListener();
                trial.Run = async (updates, stop, report) =>
                {
                    if (Interlocked.Increment(ref runs) != 1) throw new Exception("Engine replaced");
                    try
                    {
                        var reader = TestReader(updates, trial.Folder, trial.Network,
                            new IPv4Route { InterfaceIndex = trial.Network.Physical, NextHop = 0x0100000A }, stop);
                        var tunnel = create();
                        var peer = tunnel.Endpoints.Keys.Single();
                        updates.Session.ReserveEndpoint(peer);
                        tunnel.Endpoints[peer] = () => updates.Session.ReleaseEndpoint(peer);
                        reader.BindTestOpenVpn(tunnel, office + ".ovpn");
                        reader.TestSelect = delegate { };
                        reader.TestBlockRoutes = delta => delegate { };
                        reader.TestRoutes = delegate { };
                        updates.Session.TestWorkLaunch = () =>
                        {
                            if (Interlocked.Increment(ref launches) > 1) throw new IOException("Test launch failed");
                            return create();
                        };
                        await reader.TestIndependent(updates, report, stop);
                    }
                    finally
                    {
                        SplitRoutingSession.FinishUnified(updates, null, () => Task.FromResult(0)).GetAwaiter().GetResult();
                    }
                };
                var service = trial.Restart(dns: dns);
                var settings = new RoutingDirections(home, new[] {
                    new RoutingDirection(work, "Work", true, office + ".ovpn", "corp.test"),
                    new RoutingDirection(direct, "Direct", false, "direct", "direct.test"),
                    new RoutingDirection(home, "Personal", true, personal + ".conf", "")
                });
                service.Dispatch(settings.Fields("directions.apply.v2"));
                if (!service.StartSavedDirections(Alice).Result) throw new Exception("Start failed");
                var binding = dns.Current;
                Func<string[]> read = () => service.Dispatch(new[] { "directions.desktop-status" });
                Action<string, bool> toggle = (id, on) =>
                    service.Dispatch(new[] { "directions.set-enabled.v2", id, on ? "1" : "0" });
                toggle(home, false);
                toggle(work, false);
                if (read().Contains("Ready") || !read().Contains("@blocked-fallback"))
                    throw new Exception("Incorrect status with all directions disabled");
                File.WriteAllText(log, "");
                toggle(work, true);
                Func<bool> opening = () =>
                {
                    var state = read();
                    return state[2] == "Partial" && state[4] == work && state[6] == "Opening" && state.Last() == "partial";
                };
                if (!opening()) throw new Exception("False global outage before first report");
                WaitUntil(() => launches == 1 && opening());
                service.SetSuspended(true);
                if (read().Last() != "blocked") throw new Exception("Sleep guard hidden");
                service.SetSuspended(false);
                WaitUntil(opening);
                File.AppendAllText(log, TapPush);
                WaitUntil(() => read()[6] == "Ready");
                toggle(work, false);
                toggle(home, true);
                WaitUntil(() => read()[4] == home && read()[6] == "Ready");
                toggle(work, true);
                WaitUntil(() => read()[6] == "OtherRules");
                if (read()[9] != "Ready" || launches != 2 || runs != 1 || dns.Current != binding)
                    throw new Exception("Launch failure not isolated");
            }
        }

        private static void CheckIndependent()
        {
            CheckPersonalConnectivity();
            CheckPersonalSwitch();
            CheckWorkSwitch();
            CheckManualOpeningStatus();
            CheckWorkProviderReplacement();
            using (var trial = new RoutingTrial()) trial.Session.CheckDialDropWindow(IndependentDirections());
            using (var trial = new RoutingTrial()) trial.Session.CheckServerPriority();
            using (var trial = new RoutingTrial()) trial.Session.CheckSharedGrant();
            using (var trial = new RoutingTrial()) trial.Session.CheckIndependentDiagnostics(IndependentDirections());
            using (var trial = new RoutingTrial())
            {
                string path = Path.Combine(trial.folder, "blocked.log");
                var pin = IPAddress.Parse("192.0.2.8");
                trial.Session.ReserveEndpoint(pin);
                trial.Session.CheckBlockedPush(path, TapPush,
                    () => trial.Network.Routes.RemoveWhere(r => r.Address.Equals(pin)),
                    () => trial.Network.Routes.Any(r => r.Address.Equals(pin) && r.Prefix == 32));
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
