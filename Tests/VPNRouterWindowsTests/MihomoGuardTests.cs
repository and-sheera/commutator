using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        internal sealed partial class VirtualAdapter
        {
            internal void CheckEarlyExit(RoutingUpdates updates)
            {
                StartupStage = "ожидание адаптера TUN";
                var invalid = StartupFailure(new InvalidDataException("private.test"));
                if (invalid is VpnEndpointPendingException || invalid.Message.Contains("private.test"))
                    throw new Exception("Retried invalid input or leaked parser details");
                var tun = RoutingJournal.Error(StartupFailure(new TimeoutException("private.test")));
                StartupStage = "ожидание локального DNS";
                var dns = RoutingJournal.Error(StartupFailure(new TimeoutException("private.test")));
                if (!tun.Contains("TUN") || !dns.Contains("DNS") || (tun + dns).Contains("private.test") ||
                    RoutingJournal.Error(new MihomoStartupPendingException("private.test")).Contains("private.test"))
                    throw new Exception("Startup retry reasons lost or raw error disclosed");
                StartupStage = "ожидание адаптера TUN";
                using (process = VpnProcess.Start(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                    "/d /c exit 17", Environment.SystemDirectory))
                {
                    if (!process.WaitForExit(5000)) throw new Exception("Synthetic child did not exit");
                    try { Poll(); throw new Exception("Dead child reported ready"); }
                    catch (IOException error)
                    {
                        var pending = StartupFailure(error);
                        if (!(pending is VpnEndpointPendingException))
                            throw new Exception("Mihomo exit before TUN bypassed protected retry");
                        if (!RoutingJournal.Error(pending).Contains("процесс завершился"))
                            throw new Exception("Lost startup exit reason");
                        // The same exit can first be observed by the monitor, after TUN is ready.
                        try
                        {
                            owner.MonitorUnified(this, 7, updates, updates.Current, _ => { }, CancellationToken.None)
                                .GetAwaiter().GetResult();
                            throw new Exception("Exit before first publication was ignored");
                        }
                        catch (MihomoStartupPendingException failure)
                        {
                            if (!failure.Message.Contains("exit=17")) throw;
                        }
                        owner.publishedOnce = true;
                        bool routeFailed;
                        try { CheckTunnels(updates, true, out routeFailed); throw new Exception("Lost process was ignored"); }
                        catch (MihomoStartupPendingException) { }
                    }
                }
                process = null;
            }
        }
    }

    internal sealed partial class LeakProtection
    {
        // Inspect the conditions sent to Add, without opening the real BFE.
        private LeakProtection() { networkIndex = 7; networkLuid = 107; }

        internal static void CheckMihomoFilters()
        {
            var blocks = GuardRules().Where(r => r.Blocks).ToArray();
            if (blocks.Length != 6 || GuardRules().Count() != 15 ||
                GuardRules().Count(r => r.Kind == GuardRuleKind.Loopback) != 6 ||
                GuardRules().Count(r => r.Kind == GuardRuleKind.Dhcp) != 3)
                throw new Exception("Unexpected base guard exceptions");
            if (!new HashSet<Guid>(blocks.Select(r => r.Layer)).SetEquals(
                new[] { Connect, Receive, Connect6, Receive6, OutboundPacketV4, OutboundPacketV6 }))
                throw new Exception("Incomplete base guard");
            foreach (var rule in blocks)
            {
                var filter = new Filter { Key = rule.Key, Layer = rule.Layer, Sublayer = sublayer,
                    Display = new DisplayData { Name = Name }, Flags = ClearActionRight,
                    Action = new FilterAction { Type = Block } };
                if (!BaseBlock(rule, filter)) throw new Exception("Missing UntilReboot block");
                filter.Flags |= Persistent;
                if (!BaseBlock(rule, filter)) throw new Exception("Missing RestoreAtBoot block");
                filter.ConditionCount = 1;
                if (BaseBlock(rule, filter)) throw new Exception("Conditional guard accepted");
                filter.ConditionCount = 0;
                filter.Action.Type = Permit;
                if (BaseBlock(rule, filter)) throw new Exception("Permit accepted as guard");
            }
            var filters = new LeakProtection();
            var lan = new IPPrefix(IPAddress.Parse("192.168.10.0"), 24);
            if (!PrivateLan(lan) || PrivateLan(new IPPrefix(lan.Address, 15)) ||
                PrivateLan(new IPPrefix(IPAddress.Parse("172.32.0.0"), 16)) ||
                PrivateLan(new IPPrefix(IPAddress.Parse("198.18.0.0"), 15)))
                throw new Exception("Invalid LAN scope");
            foreach (var direct in new[] { false, true })
            foreach (uint activeTap in new uint[] { 11, 0, 13 })
            {
                // The old TAP loses DNS before a replacement becomes available.
                // Only the confirmed interface may get engine and packet permissions.
                var taps = new uint[] { 11, 12, 13 }.Select(index => new SplitRoutingSession.TapPath {
                    Index = index, Dns = index == activeTap ? new[] { IPAddress.Parse("10.1.0.53") } : Array.Empty<IPAddress>()
                });
                var app = new IntPtr(direct ? 222 : 111);
                var packets = new HashSet<long>();
                var aliases = new HashSet<long>();
                var grants = new HashSet<string>();
                var localProtocols = new HashSet<int>();
                bool localPackets = false;
                filters.MihomoPaths(20, direct, taps, app, index => index + 100, (layer, weight, action, conditions) =>
                {
                    try
                    {
                        if (layer == Connect6 || layer == Receive6 || layer == OutboundPacketV6)
                            throw new Exception("IPv4-only Mihomo paths must leave the IPv6 base blocks in force");
                        var fields = conditions.ToDictionary(c => c.Key);
                        long luid = fields[LocalInterface].Value.Data.ToInt64();
                        if (!direct && luid == 107)
                        {
                            // Before AddFilter, FWP_V4_ADDR_AND_MASK is packed inline, address first.
                            var remote = fields[RemoteAddress];
                            ulong packed = unchecked((ulong)remote.Value.Data.ToInt64());
                            if (action != Permit || remote.Match != Equal || remote.Value.Type != V4Mask ||
                                (packed & uint.MaxValue) != IPv4Network.Number(lan.Address) ||
                                (packed >> 32) != (uint.MaxValue << (32 - lan.Prefix)))
                                throw new Exception("LAN permission outside " + lan);
                            if (layer == Connect)
                            {
                                if (fields[AppId].Value.Data != app || fields[UserId].Value.Type != SecurityDescriptor ||
                                    fields[RemotePort].Match != NotEqual || fields[RemotePort].Value.Data.ToInt32() != 53 ||
                                    fields[Protocol].Match != Equal || !localProtocols.Add(fields[Protocol].Value.Data.ToInt32()))
                                    throw new Exception("Unexpected LAN connection grant");
                            }
                            else if (layer == OutboundPacketV4 && !localPackets && fields[InterfaceIndex].Value.Data.ToInt32() == 7)
                                localPackets = true;
                            else throw new Exception("Unexpected LAN packet grant");
                            return;
                        }
                        if (layer == OutboundPacketV4)
                        {
                            if (action == Permit && fields[InterfaceIndex].Value.Data.ToInt64() + 100 == luid)
                                packets.Add(luid);
                            else if (action == Block && weight > 3 && fields[RemoteAddress].Value.Type == V4Mask)
                                aliases.Add(luid);
                            else throw new Exception("Unbound packet grant");
                            return;
                        }
                        if (!AleLayers.Contains(layer)) throw new Exception("Unexpected IPv6 or transport grant");
                        if (action == Block)
                        {
                            if (luid != 120 || weight <= 3 || (!fields.ContainsKey(RemotePort) && fields[AppId].Value.Data != app))
                                throw new Exception("Invalid TUN guard");
                            return;
                        }
                        if (fields[RemotePort].Match != NotEqual || fields[RemotePort].Value.Data.ToInt32() != 53)
                            throw new Exception("Unrestricted DNS");
                        if (luid != 120 && (layer != Connect || fields[AppId].Value.Data != app ||
                            fields[UserId].Value.Type != SecurityDescriptor))
                            throw new Exception("Old engine or ordinary user permitted");
                        grants.Add(luid + "/" + (layer == Connect ? "out" : "in") + "/" + fields[Protocol].Value.Data);
                    }
                    finally
                    {
                        foreach (var buffer in filters.buffers) Marshal.FreeHGlobal(buffer);
                        filters.buffers.Clear();
                    }
                }, new[] { lan });
                if (!direct && (!localPackets || !localProtocols.SetEquals(new[] { 6, 17 })))
                    throw new Exception("Missing LAN packet or TCP/UDP permission");
                var exits = new List<long>();
                if (direct) exits.Add(107);
                if (activeTap != 0) exits.Add(100L + activeTap);
                var expected = exits.Select(x => x + "/out").Concat(new[] { "120/out", "120/in" });
                if (!packets.SetEquals(exits.Concat(new long[] { 120 })) || !aliases.SetEquals(exits) ||
                    !grants.SetEquals(expected.SelectMany(s => new[] { s + "/6", s + "/17" })))
                    throw new Exception("Wrong TCP/UDP paths with direct=" + direct + ", TAP=" + activeTap);
            }
        }
    }

    internal sealed partial class SplitRoutingSession
    {
        internal void ReportGuardReady(RoutingUpdates updates, Action<string, string[]> report)
        {
            ReportUnified(updates, updates.Current, true, report);
        }

        internal object[] GuardInputs(RoutingDirections settings, bool workDns, out bool blocked)
        {
            taps["work.ovpn"] = new TapPath { Adapter = "Commutator TAP", Rules = DirectionRules.Empty,
                Dns = workDns ? new[] { IPAddress.Parse("10.1.0.53") } : Array.Empty<IPAddress>() };
            taps["other.ovpn"] = new TapPath { Adapter = "Commutator TAP 2", Rules = DirectionRules.Empty,
                Dns = new[] { IPAddress.Parse("10.2.0.53") } };
            var lanes = Inputs(new VpnProfiles(catalog), settings, CancellationToken.None);
            blocked = BlockedName(policy, blockedIds, "mail.shared.test");
            return lanes;
        }

        internal sealed partial class VirtualAdapter
        {
            internal Func<Action> TestPublish;
            internal Task MonitorTestSession(RoutingUpdates updates, Action<bool> report, CancellationToken stop,
                params string[] lanes)
            {
                checks = lanes.Length == 0 ? new[] { "lane-0" } : lanes;
                Telemetry = new EngineMonitor(owner.monitorRoutes, owner.policy);
                return owner.MonitorUnified(this, 20, updates, updates.Current, report, stop);
            }

            internal void TestTap(uint index, bool dns = true)
            {
                owner.taps["test"] = new TapPath { Index = index,
                    Dns = dns ? new[] { IPAddress.Parse("10.1.0.53") } : Array.Empty<IPAddress>() };
            }

            internal void BindTestOpenVpn(OpenVpnSession.Tunnel tunnel, string profile = "test")
            {
                tunnel.Refresh(ip => { throw new Exception("Unreserved endpoint"); });
                // Windows may report TAP DNS later than OpenVPN's PUSH.
                tunnel.Upstream.AdapterDns = Array.Empty<IPAddress>();
                owner.tapProcesses.Add(profile, tunnel);
                var tap = new TapPath { Index = tunnel.Index, Dns = tunnel.PushedDns,
                    PushedDns = tunnel.PushedDns,
                    Revision = tunnel.PushRevision, NextHop = tunnel.Upstream.NextHop, Rules = tunnel.Upstream.ServerRules };
                owner.taps.Add(profile, tap);
            }

            internal Action<int, int> TestCommit;

            internal void TestAccess() { owner.access = new ClientAccess(this); }

            internal void TestPool(int block, string pool, int used = 0, bool legacy = true)
            {
                if (!IPPrefix.TryParse(pool, out activePool)) throw new Exception();
                capacity = PoolCapacity(block, activePool, legacy);
                startBlock = reservedUntil = block;
                highest = used;
                CommitPool(block);
            }
        }
    }

    internal static partial class ServiceTests
    {
        private sealed class GuardExamples
        {
            public sealed class Plan
            {
                public string[] Order { get; set; }
                public bool WorkDns { get; set; }
                public string Target { get; set; }
            }

            public sealed class Step
            {
                public string Event { get; set; }
                public bool Intent { get; set; }
                public bool Guard { get; set; }
                public bool Clients { get; set; }
                public bool RevokePending { get; set; }
            }

            public Plan[] Plans { get; set; }
            public Step[] Transitions { get; set; }

            internal static GuardExamples Read()
            {
                using (var stream = typeof(ServiceTests).Assembly.GetManifestResourceStream("mihomo_guard.json"))
                using (var reader = new StreamReader(stream))
                    return new JavaScriptSerializer().Deserialize<GuardExamples>(reader.ReadToEnd());
            }
        }

        private static void CheckGuardPlans(GuardExamples examples)
        {
            // Both the domain and the network overlap. A saved opt-out must not
            // turn an unavailable OpenVPN into a physical exit.
            const string shared = "shared.test\n10.44.0.0/16";
            var directions = new Dictionary<string, RoutingDirection> {
                { "work", new RoutingDirection("work", "Work", true, "work.ovpn", shared, false) },
                { "direct", new RoutingDirection("direct", "Direct", true, "direct", shared) },
                { "other", new RoutingDirection("other", "Other", true, "other.ovpn", "other.test") }
            };
            foreach (var example in examples.Plans)
            using (var trial = new RoutingTrial())
            {
                var settings = new RoutingDirections(example.Order.Last(), example.Order.Select(id => directions[id]).ToArray());
                bool blocked;
                if (example.Target == null)
                {
                    try { trial.Session.GuardInputs(settings, example.WorkDns, out blocked); }
                    catch (OpenVpnSessionException e)
                    {
                        Equal(SplitRoutingSession.NoOpenVpnDns, e.Message);
                        continue;
                    }
                    throw new Exception("Missing default VPN DNS accepted");
                }
                var lanes = trial.Session.GuardInputs(settings, example.WorkDns, out blocked);
                var result = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    physical = "Ethernet", device = "cmip-test", generation = 0, port = 53001,
                    probe = "probe.commutator.test", lanes
                });
                var config = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject((string)result["config"]);
                var rules = ((object[])config["rules"]).Cast<string>().ToArray();
                foreach (string selector in new[] { "DOMAIN-SUFFIX,shared.test", "IP-CIDR,10.44.0.0/16" })
                {
                    int i = Array.FindIndex(rules, rule => rule.StartsWith(selector + ",", StringComparison.Ordinal));
                    if (i < 0 || rules[i] != selector + "," + example.Target ||
                        (example.Target != "REJECT" && rules[i + 1] != selector + ",REJECT"))
                        throw new Exception("Invalid TCP/UDP order: " + selector);
                }
                if (blocked != (example.Target == "REJECT"))
                    throw new Exception("System DNS and Mihomo disagree");
            }
            using (var trial = new RoutingTrial())
            {
                var settings = new RoutingDirections("other", new[] { directions["other"] });
                bool blocked;
                var lanes = trial.Session.GuardInputs(settings, true, out blocked);
                var plan = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    physical = "Ethernet", device = "cmip-test", generation = 0, port = 53001,
                    probe = "probe.commutator.test", lanes
                });
                if ((bool)plan["direct"] || !(bool)plan["local"] || ((object[])plan["checks"]).Length != 1)
                    throw new Exception("Built-in suffixes granted physical DIRECT");
            }
        }

        private static void CheckPoolProgress(RoutingUpdates updates)
        {
            var session = updates.Session;
            int boundary = 0;
            var full = new SplitRoutingSession.VirtualAdapter(session, null) {
                TestCommit = (previous, next) => {
                    if (previous != boundary || next < previous) throw new Exception("Stale /15 boundary");
                    boundary = next;
                },
                TestExchange = q => Task.FromResult(AnswerA(q, "198.18.255.255"))
            };
            full.TestPool(0, "198.18.0.1/15", legacy: false);
            if (!full.OpenClients(updates, updates.Current, CancellationToken.None, () => () => { }))
                throw new Exception("Cannot publish /15");
            var client = DnsQuestion.AddressQuery("cache.test");
            Func<int> ask = () => updates.Dns.ResolveAsync(updates.Dns.Current, client, false).Result[3] & 15;
            if (ask() != 0 || boundary != 32) throw new Exception("First half not reserved");
            full.TestExchange = q => Task.FromResult(AnswerA(q, "198.19.0.0"));
            if (ask() != 0 || boundary != 33) throw new Exception("Second half not reserved");
            full.TestExchange = q => Task.FromResult(AnswerA(q, "198.19.255.254"));
            if (ask() != 0 || boundary != 64 || ask() != 2 || !full.Exhausted)
                throw new Exception("Wrapped /15");
            int cursor = SplitRoutingSession.PoolCursor(7, 0), writes = 0;
            bool fail = false;
            var reader = new SplitRoutingSession.VirtualAdapter(session, null) {
                TestCommit = (previous, next) => {
                    if (previous != cursor || next < previous) throw new Exception("Stale cursor");
                    if (next == previous) return;
                    if (fail) throw new IOException();
                    cursor = next;
                    writes++;
                }
            };
            reader.TestPool(56, "198.18.192.1/18");
            reader.TestExchange = q => Task.FromResult(AnswerA(q, "198.18.192.4"));
            if (writes != 0 || !reader.OpenClients(updates, updates.Current, CancellationToken.None, () => () => { }))
                throw new Exception("Empty session spent FakeIP space");
            var query = DnsQuestion.AddressQuery("progress.test");
            Func<int> resolve = () => updates.Dns.ResolveAsync(updates.Dns.Current, query, false).Result[3] & 15;
            fail = true;
            if (resolve() != 2 || cursor != 56) throw new Exception("Unrecorded address escaped after write failure");
            fail = false;
            for (int i = 0; i < 50; i++)
                if (resolve() != 0 || cursor != 57 || writes != 1) throw new Exception("Repeated alias spent a block");
            var delayed = new TaskCompletionSource<byte[]>();
            reader.TestExchange = q => delayed.Task;
            var earlier = updates.Dns.ResolveAsync(updates.Dns.Current, query, false);
            reader.TestExchange = q => Task.FromResult(AnswerA(q, "198.18.200.0"));
            if (earlier.IsCompleted || resolve() != 0 || cursor != 58 || writes != 2)
                throw new Exception("Next block not durable before DNS reply");
            delayed.SetResult(AnswerA(query, "198.18.199.255"));
            if ((earlier.Result[3] & 15) != 0 || cursor != 58 || writes != 2)
                throw new Exception("Late answer moved the cursor backwards");
            session.CloseClients();
            reader = new SplitRoutingSession.VirtualAdapter(session, null) { TestCommit = reader.TestCommit };
            reader.TestPool(SplitRoutingSession.PoolCursor(8, cursor), "198.18.208.1/20");
            reader.TestExchange = q => Task.FromResult(AnswerA(q, "198.18.200.4"));
            if (!reader.OpenClients(updates, updates.Current, CancellationToken.None, () => () => { }))
                throw new Exception("Cannot resume after an update");
            if (resolve() != 2 || cursor != 58) throw new Exception("Old pool accepted after update");
            reader.TestExchange = q => Task.FromResult(AnswerA(q, "198.18.208.4"));
            if (resolve() != 0 || cursor != 59) throw new Exception("New pool unusable after update");
            reader.TestExchange = q => Task.FromResult(AnswerA(q, "198.18.223.254"));
            if (resolve() != 0 || cursor != 60 || resolve() != 2 || !reader.Exhausted || session.DnsPathsReady ||
                RoutingJournal.Error(reader.PoolFailure()) != MihomoStartupPendingException.PoolFull)
                throw new Exception("Did not request a guarded restart with the next free block");
        }

        private static void CheckGuardPoolLimit(RoutingUpdates updates)
        {
            var session = updates.Session;
            int calls = 0, revoked = 0, cursor = 63;
            var reader = new SplitRoutingSession.VirtualAdapter(session, null) {
                TestCommit = (previous, next) => {
                    if (previous != cursor || next > 64) throw new Exception("Wrong cursor");
                    cursor = next;
                },
                TestExchange = q => { calls++; return Task.FromResult(AnswerA(q, "198.18.255.254")); }
            };
            reader.TestPool(63, "198.18.248.1/21", 2042);
            if (cursor != 63) throw new Exception("Startup consumed the last block");
            if (!reader.OpenClients(updates, updates.Current, CancellationToken.None, () => () => revoked++))
                throw new Exception("Cannot test live pool");
            var query = DnsQuestion.AddressQuery("pool.test");
            foreach (byte type in new byte[] { 28, 64, 65 })
            {
                var request = DnsQuestion.AddressQuery("pool.test");
                request[request.Length - 3] = type;
                var reply = updates.Dns.ResolveAsync(updates.Dns.Current, request, false).Result;
                if (calls != 0 || !reply.SequenceEqual(DnsQuestion.Read(request).NoData(request)))
                    throw new Exception("IPv6 or service hints escaped the guarded DNS entry");
            }
            Func<int> resolve = () => updates.Dns.ResolveAsync(updates.Dns.Current, query, false).Result[3] & 15;
            if (resolve() != 0 || cursor != 64 || reader.Exhausted || revoked != 0 ||
                resolve() != 2 || !reader.Exhausted || calls != 1 || revoked != 1 || session.DnsPathsReady ||
                (updates.Dns.ResolveAsync(updates.Dns.Current, DnsQuestion.AddressQuery("localhost"), false).Result[3] & 15) != 2)
                throw new Exception("FakeIP exhausted without immediate revocation");
            if (reader.PoolFailure() is VpnEndpointPendingException ||
                !reader.PoolUsage.Contains("адресов=2043/2043 · запросов A=1"))
                throw new Exception("A refused request counted as a FakeIP allocation");

            // A timed-out lookup may have allocated an address. The last slot
            // must also stay reserved while another DNS exchange is in flight.
            var delayed = new TaskCompletionSource<byte[]>();
            calls = 0;
            reader = new SplitRoutingSession.VirtualAdapter(session, null) {
                TestCommit = (previous, next) => { if (next != previous) throw new Exception("Late commit"); },
                TestExchange = q => { if (++calls == 1) throw new TimeoutException(); return delayed.Task; }
            };
            reader.TestPool(63, "198.18.248.1/21", 2041);
            if (!reader.OpenClients(updates, updates.Current, CancellationToken.None, () => () => revoked++) || resolve() != 2)
                throw new Exception("Missing DNS timeout");
            var pending = updates.Dns.ResolveAsync(updates.Dns.Current, query, false);
            if (pending.IsCompleted || resolve() != 2 || calls != 2 || revoked != 2)
                throw new Exception("Concurrent queries exceeded the pool");
            delayed.SetResult(AnswerA(query, "198.18.255.254"));
            if ((pending.Result[3] & 15) != 2) throw new Exception("Late alias escaped after withdrawal");
        }

        private enum DuringProbe { Edit, NetworkLoss, Disable, SuspendOffline, StopOffline, WithdrawalFailure }

        private static void CheckMihomoTransitions()
        {
            foreach (DuringProbe action in Enum.GetValues(typeof(DuringProbe)))
                CheckMihomoTransition(action);
        }

        private static void CheckMihomoTransition(DuringProbe action)
        {
            using (var trial = new OperatorTrial())
            {
                var listener = new TestDns();
                var dns = new RoutingDns(listener, listener.Open);
                var delayed = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                var finish = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                RoutingUpdates updates = null;
                SplitRoutingSession.VirtualAdapter reader = null;
                trial.Run = async (state, stop, report) =>
                {
                    updates = state;
                    state.Dns = dns;
                    await dns.PrepareAsync();
                    var gateway = new IPv4Route { InterfaceIndex = trial.Network.Physical, NextHop = 0x0100000A };
                    var session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(null),
                        new[] { IPAddress.Parse("192.0.2.53") }, state.Diagnostics, trial.Network);
                    state.BeginSession(session);
                    reader = new SplitRoutingSession.VirtualAdapter(session, null) { TestExchange = q => delayed.Task };
                    if (action == DuringProbe.NetworkLoss) session.ReportGuardReady(state, report);
                    state.InitialPolicy.TrySetResult(true);
                    await finish.Task;
                    state.EndSession();
                    await dns.StopAsync();
                };
                var service = trial.Restart();
                try
                {
                    if (!service.StartSavedDirections(Alice).Result) throw new Exception("Start failed");
                    var old = updates.Current;
                    int revoked = 0;
                    bool failOnce = action == DuringProbe.WithdrawalFailure;
                    if (!reader.OpenClients(updates, old, CancellationToken.None, () => () => {
                        if (failOnce) { failOnce = false; throw new OpenVpnSessionException("synthetic WFP failure"); }
                        revoked++;
                    }))
                        throw new Exception("Cannot publish");
                    var original = updates.Session;
                    using (var events = new WindowsNetworkEvents(service, service.NetworkChanged))
                    {
                        events.Receive(WindowsNetworkEvents.Power, 506, null, 12);
                        if (updates.TakeWakeCheck() || !original.DnsPathsReady) throw new Exception("506 stopped clients");
                        ExhaustMihomoRestarts(updates);
                        updates.Restarts.Verified(0);
                        var waking = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                        byte[] packet = null;
                        reader.TestExchange = q => { packet = q; return waking.Task; };
                        var ordinary = reader.TestHealth(new[] { "lane-0" }, () => null, CancellationToken.None);
                        events.Receive(WindowsNetworkEvents.Power, 507, null, 1);
                        waking.SetResult(DnsQuestion.Read(packet).NoData(packet));
                        if (ordinary.Result != null) throw new Exception("Wake probe failed");
                        updates.Restarts.Verified(300000);
                        if (updates.Restarts.TryRestart()) throw new Exception("Wake renewed the pre-sleep retry budget");
                        reader.TestExchange = q => Task.FromResult(DnsQuestion.Read(q).NoData(q));
                        if (!updates.TakeWakeCheck() || !updates.ConfirmWake() ||
                            reader.TestHealth(new[] { "lane-0" }, () => null, CancellationToken.None).Result != null ||
                            updates.Session != original || !original.DnsPathsReady || revoked != 0)
                            throw new Exception("Healthy wake replaced Mihomo");
                    }
                    byte[] probe = null;
                    reader.TestExchange = q => { probe = q; return delayed.Task; };
                    var health = reader.TestHealth(new[] { "lane-0" }, () => null, CancellationToken.None);
                    if (probe == null || health.IsCompleted) throw new Exception("Missing in-flight probe");
                    var control = Task.Run(() =>
                    {
                        if (action == DuringProbe.Edit) updates.Current = new RoutingDirections(old.Fallback, old.Items);
                        else if (action == DuringProbe.Disable) service.Dispatch(new[] { "directions.stop" }, Alice);
                        else
                        {
                            trial.Identity = null;
                            if (action == DuringProbe.NetworkLoss)
                            {
                                if (updates.ConfirmStartup()) throw new Exception("Stale network admitted a replacement process");
                            }
                            else
                            {
                                service.NetworkChanged();
                                if (action == DuringProbe.SuspendOffline) service.SetSuspended(true);
                                if (action == DuringProbe.StopOffline) service.Dispatch(new[] { "directions.stop" }, Alice);
                                if (!updates.Stopping) throw new Exception("Network wait survived " + action);
                            }
                        }
                        service.Dispatch(new[] { "directions.desktop-status" }, Alice);
                    });
                    if (!control.Wait(1500)) throw new Exception("Probe blocked control");
                    if (revoked != 1 || original.DnsPathsReady ||
                        (dns.ResolveAsync(dns.Current, DnsQuestion.AddressQuery("localhost"), false).Result[3] & 15) != 2)
                        throw new Exception("Old access survived " + action + " during DNS");
                    delayed.SetResult(DnsQuestion.Read(probe).NoData(probe));
                    if (health.Result != null || reader.OpenClients(updates, old, CancellationToken.None, () => null))
                        throw new Exception("Old probe reopened clients");
                    if (trial.Network.Guard == GuardMode.Off) throw new Exception("Early guard removal");
                    if (action != DuringProbe.Edit) return;
                    CheckPoolProgress(updates);
                    CheckGuardPoolLimit(updates);
                    if (!reader.OpenClients(updates, updates.Current, CancellationToken.None,
                        () => () => { throw new OpenVpnSessionException("synthetic WFP failure"); }))
                        throw new Exception("Cannot republish");
                    updates.Current = new RoutingDirections(old.Fallback, old.Items);
                    var status = service.Dispatch(new[] { "directions.desktop-status" }, Alice);
                    if (status[2] != "Failed" || !status[1].Contains("Защита не подтверждена"))
                        throw new Exception("Failed withdrawal reported as protected");
                    var session = updates.Session;
                    // Releasing the last transport drops its reference count,
                    // but the address rule lives until the dynamic session closes.
                    var pin = IPAddress.Parse("192.0.2.147");
                    session.ReserveEndpoint(pin);
                    session.ReleaseEndpoint(pin);
                    if (trial.Network.Paths[pin].Index != trial.Network.Physical || !trial.Network.Paths[pin].ControlOnly)
                        throw new Exception("Missing transport-only endpoint rule");
                    trial.Network.FailNextClose = true;
                    int stops = 0, taps = 0;
                    Func<Task> retry = null;
                    try
                    {
                        SplitRoutingSession.FinishUnified(updates, () => stops++, () =>
                        {
                            if (updates.Session != null || stops != 1) throw new Exception("Wrong stop order");
                            taps++;
                            return Task.CompletedTask;
                        }).GetAwaiter().GetResult();
                    }
                    catch (OpenVpnSessionException error) { retry = error.RetryCleanup; }
                    if (retry == null || stops != 0 || taps != 0 || updates.Session != session ||
                        trial.Network.Guard == GuardMode.Off)
                        throw new Exception("Lost handle, stopped engine or dropped base guard during cleanup");
                    if (trial.Network.Paths[pin].Index != 0)
                        throw new Exception("Released endpoint not blocked after failed WFP close");
                    retry().GetAwaiter().GetResult();
                    if (updates.Session != null || trial.Network.Guard == GuardMode.Off || stops != 1 || taps != 1 ||
                        trial.Network.Paths.ContainsKey(pin))
                        throw new Exception("Failed to close dynamic filters under guard");
                }
                finally
                {
                    delayed.TrySetCanceled();
                    finish.TrySetResult(true);
                    if (!SpinWait.SpinUntil(() => !dns.Owned, 5000)) throw new Exception("DNS not stopped");
                }
            }
        }

        private static void CheckMihomoCrash()
        {
            foreach (var wanted in new[] { GuardMode.UntilReboot, GuardMode.RestoreAtBoot })
            using (var trial = new OperatorTrial())
            {
                var service = trial.Restart();
                if (wanted == GuardMode.RestoreAtBoot)
                    service.Dispatch(new[] { "routing.launch-at-login", "1" }, Alice);
                if (!service.StartSavedDirections(Alice).Result) throw new Exception("Start failed");
                var network = trial.Network;
                var keys = network.BaseFilters.Keys.ToArray();
                // Simulate RPC rundown, without calling the controller's stop
                // or shutdown path. The replacement only sees the durable intent.
                network.Close();
                if (network.Guard != wanted || keys.Length == 0 || !keys.All(network.BaseFilters.ContainsKey))
                    throw new Exception("Dynamic close removed the base guard");
                var boot = File.ReadAllLines(Path.Combine(trial.Folder, "routing-enabled"))[0];
                var replacement = new RoutingController(trial.Folder, (state, stop, report) =>
                {
                    throw new Exception("Engine started during guard recovery");
                }, bootId: () => boot, setGuard: network.SetGuard);
                int start = network.History.Count;
                replacement.RestoreNetwork(user => user == Alice, () =>
                {
                    if (network.History.Count != start + 1 || network.History.Last().Operation != "guard" ||
                        network.Guard != wanted || keys.Length != network.BaseFilters.Count ||
                        !keys.All(network.BaseFilters.ContainsKey))
                        throw new Exception("Cleanup preceded guard recovery or changed its keys");
                    network.ExpectExit(0);
                });
            }
        }

        private static void CheckMihomoEdits()
        {
            using (var trial = new OperatorTrial())
            {
                RoutingUpdates state = null;
                trial.Run = (updates, stop, report) =>
                {
                    state = updates;
                    updates.InitialPolicy.TrySetResult(true);
                    return Task.Delay(Timeout.Infinite, stop);
                };
                var service = trial.Restart();
                var profiles = new VpnProfiles(trial.Folder);
                const string source = "client\ndev tun\nremote 192.0.2.1 1194 udp\n";
                string used = profiles.Import("Used", source, "0", "", "", "");
                string idle = profiles.Import("Idle", source.Replace(".1 ", ".2 "), "0", "", "", "");
                Func<string, string, string[]> edit = (name, rule) => new RoutingDirections("", new[] {
                    new RoutingDirection("work", name, true, used, rule)
                }).Fields("directions.apply.v2");
                service.Dispatch(edit("Work", "work.test"));
                if (!service.StartSavedDirections(Alice).Result) throw new Exception("Start failed");
                var original = state.Current;
                service.Dispatch(edit("New name", "work.test"));
                service.Dispatch(new[] { "profile.update", idle, "Idle 2", "0", "", "", "" });
                service.Dispatch(new[] { "profile.replace", idle, source });
                service.Dispatch(new[] { "profile.update", used, "Renamed", "0", "", "", "" });
                service.Dispatch(new[] { "profile.replace", used, source });
                if (original != state.Current || original.Items[0].Name != "New name")
                    throw new Exception("Unrelated edits restarted a session");
                service.Dispatch(edit("New name", "new.test"));
                if (original == state.Current) throw new Exception("Changed rule kept stale session");
                var next = state.Current;
                service.Dispatch(new[] { "profile.replace", used, source.Replace(".1 ", ".3 ") });
                if (next == state.Current) throw new Exception("Changed VPN kept stale session");
            }
        }

        private static void CheckMihomoPlanChange()
        {
            var next = new RoutingDirections("", Array.Empty<RoutingDirection>());
            RoutingUpdates state = null;
            bool edit = false;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                if (edit) state.Current = next;
                return AnswerWithAddress(request, IPAddress.Parse("10.1.0.53"));
            }))
            {
                var store = new VpnProfiles(trial.folder);
                var wg = store.Import("Synthetic", "[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n" +
                    "Address = 10.77.0.2/32\nDNS = 10.77.0.1\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\n" +
                    "AllowedIPs = 0.0.0.0/0\nEndpoint = example.test:51820\n", "0", "", "", "");
                var old = new RoutingDirections("other", new[] {
                    new RoutingDirection("work", "Work", true, "work.ovpn", "work.test"),
                    new RoutingDirection("other", "Other", true, wg, "")
                });
                bool applied = false;
                RunDirections run = (updates, stop, report) =>
                {
                    if (updates.Current == next) applied = true;
                    else
                    {
                        bool blocked;
                        trial.Session.GuardInputs(old, true, out blocked);
                        throw new Exception("Conflicting VPN endpoint accepted");
                    }
                    return Task.FromResult(0);
                };
                state = new RoutingUpdates(old);
                Reject(() => state.Restarts.Run(state, CancellationToken.None, null, run).GetAwaiter().GetResult());
                edit = true;
                state = new RoutingUpdates(old);
                state.Restarts.Run(state, CancellationToken.None, null, run).GetAwaiter().GetResult();
                if (!applied) throw new Exception("A stale endpoint conflict stopped the edited plan");

                var reader = new SplitRoutingSession.VirtualAdapter(trial.Session, null);
                foreach (var fail in new Action[] {
                    () => {
                        var log = Path.Combine(trial.folder, "rejected.log");
                        File.WriteAllText(log, "AUTH: Received control message: AUTH_FAILED\nSIGTERM[soft,auth-failure] received\n");
                        var invalid = new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17);
                        OpenVpnSession.PrepareTunnelsAsync(new[] { invalid }, null, () => true,
                            CancellationToken.None, Timeout.Infinite).GetAwaiter().GetResult();
                    },
                    () => { throw reader.PoolFailure(); },
                    () => { throw MihomoStartupPendingException.TapLost("TAP"); },
                    () => { throw reader.StartupFailure(new TimeoutException()); },
                    () => {
                        var tap = new StartingTunnel(17, 0, "192.0.2.1");
                        SplitRoutingSession.CheckTapEndpoints(new[] { tap }, new HashSet<IPAddress>(tap.Upstream.AdapterDns));
                    }
                })
                {
                    state = new RoutingUpdates(old);
                    applied = false;
                    state.Restarts.Run(state, CancellationToken.None, null, (updates, stop, report) =>
                    {
                        if (updates.Current == next) return run(updates, stop, report);
                        try { fail(); throw new Exception("Invalid startup accepted"); }
                        finally { updates.Current = next; }
                    }).GetAwaiter().GetResult();
                    if (!applied) throw new Exception("Failed attempt discarded the edit during cleanup");
                }

                foreach (var fatal in new OpenVpnSessionException[] { new GuardReadbackException(),
                    new OpenVpnSessionException("WFP"), new OpenVpnSessionException("Cleanup", () => Task.FromResult(0)) })
                {
                    state = new RoutingUpdates(old);
                    try
                    {
                        state.Restarts.Run(state, CancellationToken.None, null, (updates, stop, report) =>
                        {
                            if (updates.Current == next) throw new Exception("Restarted after unsafe cleanup");
                            updates.Current = next;
                            throw fatal;
                        }).GetAwaiter().GetResult();
                        throw new Exception("Plan change hid a protection failure");
                    }
                    catch (OpenVpnSessionException error) { if (error != fatal) throw; }
                }
            }
        }

        private static void CheckLateMihomoEdit()
        {
            foreach (bool deferred in new[] { false, true })
            using (var trial = new OperatorTrial())
            {
                var store = new VpnProfiles(trial.Folder);
                var id = store.Import("Synthetic", "client\ndev tun\nremote 192.0.2.1 1194 udp\n", "0", "", "", "");
                var finish = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                var applied = new TaskCompletionSource<string>();
                int runs = 0;
                trial.Run = (updates, stop, report) =>
                {
                    if (Interlocked.Increment(ref runs) == 1)
                    {
                        if (deferred)
                        {
                            updates.DnsReady.GetAwaiter().GetResult();
                            updates.Dns.StopAsync().GetAwaiter().GetResult();
                            updates.DeferDns = true;
                        }
                        updates.DnsReady = finish.Task;
                        throw new MihomoPlanException(MihomoPlanException.DnsConflict);
                    }
                    applied.TrySetResult(updates.Current.Items[0].RuleText);
                    return Task.Delay(Timeout.Infinite, stop);
                };
                var listener = new TestDns();
                var service = trial.Restart(dns: new RoutingDns(listener, listener.Open));
                var first = service.StartSavedDirections(Alice);
                try
                {
                    WaitUntil(() => service.Dispatch(new[] { "directions.diagnostic-report" })
                        .Any(line => line.Contains("Ошибка сеанса")));
                    service.Dispatch(new RoutingDirections("", new[] {
                        new RoutingDirection("work", "Work", true, id, "late.test")
                    }).Fields("directions.apply.v2"), Alice);
                }
                finally { finish.TrySetResult(true); }
                if (first.Result || !applied.Task.Wait(3000) || applied.Task.Result != "late.test" ||
                    runs != 2 || trial.Network.Guard == GuardMode.Off)
                    throw new Exception("Lost the edit accepted after rejection and before controller cleanup");
            }
        }

        private static void ExhaustMihomoRestarts(RoutingUpdates updates)
        {
            if (!updates.Restarts.TryRestart() || !updates.Restarts.TryRestart())
                throw new Exception("Missing restart budget");
        }

        private static void CheckMihomoEndpointRetry()
        {
            using (var trial = new OperatorTrial())
            {
                var previous = trial.Restart();
                var profiles = new VpnProfiles(trial.Folder);
                var id = profiles.Import("Synthetic", "client\ndev tun\nremote 192.0.2.1 1194 udp\n", "0", "", "", "");
                Func<string, string[]> edit = domain => new RoutingDirections("", new[] {
                    new RoutingDirection("work", "Work", true, id, domain)
                }).Fields("directions.apply.v2");
                previous.Dispatch(edit("old.test"), Alice);
                if (!previous.StartSavedDirections(Alice).Result) throw new Exception("Missing startup intent");
                RoutingController current = null;
                int attempts = 0;
                trial.Run = (updates, stop, report) =>
                {
                    if (updates.Current.Items[0].RuleText == "old.test")
                    {
                        ExhaustMihomoRestarts(updates);
                        current.Dispatch(edit("current.test"), Alice);
                        throw new VpnEndpointDnsException();
                    }
                    if (++attempts <= 2) throw new VpnEndpointDnsException();
                    updates.InitialPolicy.TrySetResult(true);
                    return Task.Delay(Timeout.Infinite, stop);
                };
                current = trial.Restart();
                if (!current.ResumeIfWanted().Result || attempts != 3 || trial.Network.Guard == GuardMode.Off)
                    throw new Exception("A stale DNS failure spent a retry of the edited plan");
            }

            using (var trial = new OperatorTrial())
            {
                if (!trial.Restart().StartSavedDirections(Alice).Result) throw new Exception("Start failed");
                RoutingUpdates original = null;
                var recovered = new TaskCompletionSource<RoutingUpdates>(TaskCreationOptions.RunContinuationsAsynchronously);
                int runs = 0;
                trial.Run = (updates, stop, report) =>
                {
                    int attempt = Interlocked.Increment(ref runs);
                    if (attempt == 1)
                    {
                        original = updates;
                        updates.InitialPolicy.TrySetResult(true);
                        throw new MihomoStartupPendingException(MihomoStartupPendingException.TunnelLost);
                    }
                    // The running process was lost. Resolving its VPN failed during replacement.
                    if (attempt == 2) throw new VpnEndpointDnsException();
                    recovered.TrySetResult(updates);
                    return Task.Delay(Timeout.Infinite, stop);
                };
                var service = trial.Restart();
                if (!service.ResumeIfWanted().Result || !recovered.Task.Wait(6000) || recovered.Task.Result != original ||
                    original.Restarts.TryRestart() || trial.Network.Guard == GuardMode.Off)
                    throw new Exception("Endpoint retry after resume lost the guard or the shared restart limit");
                service.NetworkChanged();
                Equal(RoutingController.Active, service.Dispatch(new[] { "directions.status" })[0]);
                trial.Network.ExpectExit(0);
                service.Dispatch(new[] { "directions.stop" }, Alice);
                WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == RoutingController.Off);
                if (runs != 3 || trial.Network.Guard != GuardMode.Off)
                    throw new Exception("Explicit stop did not finish the recovered session");
            }

            foreach (bool routeFailure in new[] { true, false })
            using (var trial = new OperatorTrial())
            {
                int runs = 0;
                trial.Run = (updates, stop, report) =>
                {
                    if (Interlocked.Increment(ref runs) == 1)
                    {
                        ExhaustMihomoRestarts(updates);
                        if (!routeFailure)
                        {
                            using (var routing = new RoutingTrial())
                                throw new SplitRoutingSession.VirtualAdapter(routing.Session, null).StartupFailure(new TimeoutException());
                        }
                        throw new VpnEndpointRoutePendingException();
                    }
                    updates.InitialPolicy.TrySetResult(true);
                    return Task.Delay(Timeout.Infinite, stop);
                };
                var service = trial.Restart();
                if (service.StartSavedDirections(Alice).Result) throw new Exception("Route retry exceeded restart limit");
                service.NetworkChanged();
                if (service.ResumeIfWanted().Result || runs != 1 || trial.Network.Guard == GuardMode.Off)
                    throw new Exception("TUN removal bypassed the restart limit on the same network");
                trial.Network.ExpectExit(0);
                trial.Identity = "wifi";
                service.NetworkChanged();
                WaitUntil(() => Volatile.Read(ref runs) == 2);
                Equal(RoutingController.Active, service.Dispatch(new[] { "directions.status" })[0]);
            }

            using (var trial = new OperatorTrial())
            {
                var pending = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                int runs = 0;
                trial.Run = (updates, stop, report) =>
                {
                    Interlocked.Increment(ref runs);
                    // Observe the retry decision before cancelling its delay.
                    updates.Trace += _ => pending.TrySetResult(true);
                    throw new VpnEndpointRoutePendingException();
                };
                var service = trial.Restart();
                var startup = service.StartSavedDirections(Alice);
                if (!pending.Task.Wait(3000) || startup.IsCompleted || trial.Network.Guard == GuardMode.Off)
                    throw new Exception("Missing guarded route retry");
                service.Dispatch(new[] { "directions.stop" }, Alice);
                if (!startup.Wait(1500) || startup.Result || runs != 1 || trial.Network.Guard != GuardMode.Off)
                    throw new Exception("Stop did not cancel the pending route retry");
            }
        }

        private static void CheckMihomoWifiReturn()
        {
            using (var trial = new OperatorTrial())
            {
                var adapter = Guid.NewGuid();
                trial.Identity = adapter.ToString("B") + " 7 1";
                var pending = new Queue<Action>();
                int runs = 0;
                var service = new RoutingController(trial.Folder, (updates, stop, report) =>
                {
                    if (Interlocked.Increment(ref runs) <= 2) throw new OpenVpnSessionException("Startup failed");
                    updates.InitialPolicy.TrySetResult(true);
                    return Task.Delay(Timeout.Infinite, stop);
                }, bootId: () => "boot", networkIdentity: () => trial.Identity, setGuard: trial.Network.SetGuard,
                    scheduleRecovery: (ms, check) => pending.Enqueue(check));
                try
                {
                    if (service.StartSavedDirections(Alice).Result) throw new Exception("Expected guarded failure");
                    var events = new WindowsNetworkEvents(service, service.QueueNetworkChange, () => true);
                    Action<int, DateTime> receive = (id, time) =>
                        events.Receive(WindowsNetworkEvents.Wifi, id, time, null, adapter: adapter);
                    Action<int> unchanged = count =>
                    {
                        pending.Dequeue()();
                        if (pending.Count != 0 || runs != count || trial.Network.Guard == GuardMode.Off)
                            throw new Exception("Unrelated notification renewed the Mihomo retry budget");
                    };
                    service.QueueNetworkChange(); // Own TUN disappeared.
                    unchanged(1);
                    var stale = DateTime.UtcNow.AddMinutes(-1);
                    receive(8003, stale);
                    receive(8001, stale.AddSeconds(1));
                    unchanged(1);
                    var start = DateTime.UtcNow;
                    WaitUntil(() => DateTime.UtcNow > start.AddTicks(10));
                    receive(8002, start.AddTicks(1));
                    receive(8001, start.AddTicks(2));
                    unchanged(1);
                    var other = Guid.NewGuid();
                    events.Receive(WindowsNetworkEvents.Wifi, 8003, start.AddTicks(3), null, adapter: other);
                    events.Receive(WindowsNetworkEvents.Wifi, 8001, start.AddTicks(4), null, adapter: other);
                    unchanged(1);
                    receive(8003, start.AddTicks(6));
                    receive(8001, start.AddTicks(5)); // Late reply predating the disconnect.
                    events.Receive(WindowsNetworkEvents.Wifi, 8001, start.AddTicks(7), null, adapter: other);
                    unchanged(1);

                    // Both events arrive before the first poll. Even the gateway and DNS are unchanged.
                    Action<DateTime> reconnect = when =>
                    {
                        receive(8003, when);
                        receive(8001, when.AddTicks(1));
                    };
                    var first = start.AddTicks(8);
                    reconnect(first);
                    pending.Dequeue()();
                    if (pending.Count != 1 || runs != 1 || trial.Network.Guard == GuardMode.Off)
                        throw new Exception("Fast Wi-Fi return missed the guarded stability check");
                    pending.Dequeue()();
                    WaitUntil(() => runs == 2 && service.Dispatch(new[] { "directions.status" })[0] == RoutingController.CleanupRequired);
                    reconnect(first); // Delayed duplicate after the second failure.
                    unchanged(2);
                    var retry = DateTime.UtcNow;
                    WaitUntil(() => DateTime.UtcNow > retry.AddTicks(2));
                    reconnect(retry.AddTicks(1));
                    pending.Dequeue()();
                    pending.Dequeue()();
                    WaitUntil(() => runs == 3);
                    reconnect(DateTime.UtcNow);
                    unchanged(3);
                }
                finally { service.BeginShutdown().GetAwaiter().GetResult(); }
            }
        }

        private const string TapPush = "PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.55.0.2 10.55.0.1,dhcp-option DNS 10.55.0.53'\nInitialization Sequence Completed\n";
        private const string TapRestart = "SIGUSR1[soft,ping-restart] received, process restarting\n";

        private static void CheckOpenVpnPaths()
        {
            using (var trial = new RoutingTrial())
            {
                var log = Path.Combine(trial.folder, "recovery.log");
                var tunnel = new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17);
                var reader = new SplitRoutingSession.VirtualAdapter(trial.Session, null) {
                    TestExchange = q => { throw new Exception("Probe before route confirmation"); }
                };
                var updates = new RoutingUpdates(RoutingDirections.Default());
                var endpoint = tunnel.Endpoints.Keys.Single();
                trial.Session.ReserveEndpoint(endpoint);
                File.WriteAllText(log, "UDPv4 link remote: [AF_INET]192.0.2.8:1194\n" + TapPush);
                reader.BindTestOpenVpn(tunnel);
                bool routeFailed;
                Func<bool, string> check = repair => reader.CheckTunnels(updates, true, out routeFailed, repair);
                var net = trial.Network;
                net.FailNextAdd = IPAddress.Any;
                net.AddError = 1232;
                if (check(true) == null || check(true) != null || net.Routes.Count(r => r.Prefix == 1) != 2)
                    throw new Exception("Initial TAP routes must be confirmed before probing");
                reader.TestAccess();
                net.StartingResolver = endpoint;
                net.HostUnreachableLookups = 1;
                if (check(false) != null || !trial.Session.MihomoPublished || net.HostUnreachableLookups != 1)
                    throw new Exception("A live VPN used an unbound route lookup for an intact server pin");
                trial.Session.CloseClients();
                string reason = check(false);
                if (reason == null || !reason.Contains("OpenVPN") || !reason.Contains("1232") ||
                    !reason.Contains("/32") || reason.Contains(endpoint.ToString()) || check(true) != null)
                    throw new Exception("Recovery did not verify or privately describe the failed pin");
                net.StartingResolver = null;
                using (File.Open(log, FileMode.Open, FileAccess.Read, FileShare.None))
                    if (check(false) == null || tunnel.TapConnected)
                        throw new Exception("An inaccessible log must not confirm the previous TAP state");
                if (check(true) != null) throw new Exception("Temporary log lock replaced the tunnel");
                File.Move(log, log + ".held");
                if (check(false) == null) throw new Exception("Missing log confirmed stale PUSH");
                File.Move(log + ".held", log);
                if (check(true) != null) throw new Exception("Returning log replaced the tunnel");
                net.Routes.RemoveWhere(r => r.Prefix == 1);
                if (check(false) == null || net.Routes.Any(r => r.Prefix == 1))
                    throw new Exception("Must revoke clients before restoring routes");
                net.FailNextAdd = IPAddress.Any;
                if (check(true) == null || check(true) != null || net.Routes.Count(r => r.Prefix == 1) != 2)
                    throw new Exception("Temporary TAP loss without a new PUSH restarted the engine");

                net.Routes.RemoveWhere(r => r.IsHost && r.Address.Equals(endpoint));
                reader.TestAccess();
                if (check(false) == null || trial.Session.MihomoPublished ||
                    net.Routes.Any(r => r.IsHost && r.Address.Equals(endpoint)))
                    throw new Exception("A missing server pin must close access before repair");
                File.AppendAllText(log, "AUTH: Received control message: AUTH_FAILED,TEMP[backoff 10]:private.test\n" +
                    "SIGUSR1[soft,auth-temp-failure (server temporary reject)] received\n");
                if (check(false) == null || check(true) == null || !net.BestRoute(endpoint).UsesAdapter(net.Physical, 32))
                    throw new Exception("OpenVPN cannot reach its server during native retry");
                net.RedirectedHost = endpoint;
                File.AppendAllText(log, TapPush.Replace("10.55.0.2 10.55.0.1", "10.55.0.6 10.55.0.5"));
                if (check(true) == null) throw new Exception("Accepted a pinned endpoint on the wrong interface");
                net.RedirectedHost = null;
                if (check(true) != null || net.Routes.Count(r => r.Prefix == 1) != 2 ||
                    net.Routes.Any(r => r.Prefix == 1 && !r.NextHop.Equals(IPAddress.Parse("10.55.0.5"))))
                    throw new Exception("Same TAP and DNS with new peer did not restore the two routes");
                File.AppendAllText(log, "AUTH: Received control message: AUTH_FAILED\n");
                if (check(false) == null) throw new Exception("Stale access after token rejection");
                File.AppendAllText(log, "SIGUSR1[soft,auth-failure (auth-token)] received\n");
                if (check(true) == null) throw new Exception("Token retry must await a new PUSH");
                File.AppendAllText(log, TapPush);
                if (check(true) != null || net.Guard == GuardMode.Off)
                    throw new Exception("OpenVPN did not retain the session after renewing its token");
                foreach (string rule in new[] { "dhcp-option DOMAIN new.test", "route 10.8.0.0 255.255.0.0" })
                {
                    File.AppendAllText(log, TapRestart + TapPush.Replace("PUSH_REPLY", "PUSH_REPLY," + rule));
                    try
                    {
                        check(true);
                        throw new Exception("A changed PUSH reused the old plan");
                    }
                    catch (MihomoStartupPendingException error)
                    {
                        if (error.Reason != MihomoStartupPendingException.TunnelLost || net.Guard == GuardMode.Off) throw;
                    }
                }
                tunnel.CheckTapIdentity(null, 17);
                foreach (var index in new uint[] { 17, 18 })
                {
                    try
                    {
                        tunnel.CheckTapIdentity(index == 17 ? "replacement" : null, index);
                        throw new Exception("A replacement TAP was mistaken for a delayed IPv4 address");
                    }
                    catch (MihomoStartupPendingException error)
                    {
                        if (error.Reason != MihomoStartupPendingException.TunnelLost) throw;
                    }
                }
            }
        }

        private static void CheckPersistentServerRouteFailure()
        {
            using (var trial = new OperatorTrial())
            using (var stop = new CancellationTokenSource(20000))
            {
                var listener = new TestDns();
                var log = new List<string>();
                var updates = new RoutingUpdates(RoutingDirections.Default()) {
                    Dns = new RoutingDns(listener, listener.Open), GuardConfirmed = true, Trace = log.Add
                };
                var net = trial.Network;
                var gateway = new IPv4Route { InterfaceIndex = net.Physical, NextHop = 0x0100000A };
                var session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(null),
                    new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, net);
                var pin = IPAddress.Parse("192.0.2.9");
                var reader = new SplitRoutingSession.VirtualAdapter(session, null);
                int grants = 0, revoked = 0, probes = 0;
                reader.TestPublish = () => { grants++; return () => revoked++; };
                reader.TestExchange = packet => {
                    probes++;
                    return Task.FromResult(DnsQuestion.Read(packet).NoData(packet));
                };
                net.SetGuard(GuardMode.UntilReboot);
                updates.Dns.PrepareAsync().GetAwaiter().GetResult();
                updates.BeginSession(session);
                try
                {
                    session.ReserveEndpoint(pin);
                    reader.MonitorTestSession(updates, ready =>
                    {
                        if (!ready) return;
                        if (grants != 1) throw new Exception("Clients reopened on the wrong path");
                        session.KeepNetwork(false);
                        net.RedirectedHost = pin;
                        session.KeepNetwork(true);
                    }, stop.Token).GetAwaiter().GetResult();
                    throw new Exception("A stale server route did not reach guarded recovery");
                }
                catch (MihomoStartupPendingException error)
                {
                    if (error.Reason != MihomoStartupPendingException.RouteLost || net.Guard == GuardMode.Off ||
                        grants != 1 || revoked != 1 || probes != 1 || session.MihomoPublished ||
                        log.Any(line => line.Contains(pin.ToString())) ||
                        log.Count(line => line.Contains("Mihomo · маршрут /32 не выбран") && line.Contains("if=25")) != 1)
                        throw new Exception("Wrong recovery or log for an unselected /32: " + string.Join(" | ", log));
                }
                finally
                {
                    updates.EndSession();
                    updates.Dns.StopAsync().GetAwaiter().GetResult();
                }
            }
        }

        private static void CheckOpenVpnSoftRestart()
        {
            bool slow = Environment.GetEnvironmentVariable("COMMUTATOR_TEST_OPENVPN_DELAY") == "1";
            using (var trial = new OperatorTrial())
            using (var stop = new CancellationTokenSource(slow ? 160000 : 7000))
            {
                var log = Path.Combine(trial.Folder, "synthetic-openvpn.log");
                const string first = ",dhcp-option DOMAIN a.test,route 10.1.0.0 255.255.0.0";
                const string second = ",dhcp-option DOMAIN b.test,route 10.2.0.0 255.255.0.0";
                string push = TapPush.Replace("PUSH_REPLY", "PUSH_REPLY" + first + second);
                string reordered = push.Replace(first + second, second + first);
                const string restart = TapRestart;
                File.WriteAllText(log, "TLS Error: TLS handshake failed\nSIGUSR1[soft,tls-error] received\n");
                var tunnel = new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17);
                var start = OpenVpnSession.PrepareTunnelsAsync(new[] { tunnel }, null, () => true, stop.Token, Timeout.Infinite);
                if (start.IsCompleted) throw new Exception("OpenVPN was not allowed to retry its TLS handshake");
                if (slow) Thread.Sleep(31000);
                File.AppendAllText(log, push);
                if (!start.GetAwaiter().GetResult() || !tunnel.Upstream.Connected)
                    throw new Exception("OpenVPN could not finish its own startup");
                var listener = new TestDns();
                var updates = new RoutingUpdates(RoutingDirections.Default()) {
                    Dns = new RoutingDns(listener, listener.Open), GuardConfirmed = true
                };
                updates.Dns.PrepareAsync().GetAwaiter().GetResult();
                var gateway = new IPv4Route { InterfaceIndex = trial.Network.Physical, NextHop = 0x0100000A };
                trial.Network.SetGuard(GuardMode.UntilReboot);
                var session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(null),
                    new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, trial.Network);
                updates.BeginSession(session);
                int grants = 0, revoked = 0, probes = 0, linkChecks = 0;
                updates.ConfirmWake = () => { if (revoked == 2 && grants == 2 && probes == 4) linkChecks++; return true; };
                var reader = new SplitRoutingSession.VirtualAdapter(session, null);
                reader.TestPublish = () => { grants++; return () => revoked++; };
                reader.TestExchange = packet => {
                    if (Interlocked.Increment(ref probes) == 5 && !slow) File.AppendAllText(log, restart + push);
                    return Task.FromResult(DnsQuestion.Read(packet).NoData(packet));
                };
                try
                {
                    reader.BindTestOpenVpn(tunnel);
                    reader.MonitorTestSession(updates, ready =>
                    {
                        if (!ready)
                        {
                            if (session.DnsPathsReady || grants != revoked || trial.Network.Guard == GuardMode.Off)
                                throw new Exception("Access open while OpenVPN reconnects");
                            if (revoked == 1)
                            {
                                trial.Network.Routes.RemoveWhere(route => route.Index == tunnel.Index && route.Prefix == 1);
                                File.AppendAllText(log, reordered);
                            }
                            return;
                        }
                        if (grants == 1) File.AppendAllText(log, restart);
                        if (grants == 2)
                        {
                            if (!slow) File.AppendAllText(log, restart + push);
                            else Task.Run(async () => {
                                await Task.Delay(79410, stop.Token);
                                File.AppendAllText(log, restart);
                                await Task.Delay(31000, stop.Token);
                                File.AppendAllText(log, push);
                            });
                        }
                        // A different resolver cannot reuse the published Mihomo configuration.
                        if (grants == 3) File.AppendAllText(log, restart + push.Replace("10.55.0.53", "10.55.0.54"));
                    }, stop.Token, "lane-0", "lane-1").GetAwaiter().GetResult();
                    throw new Exception("Stale OpenVPN DNS accepted");
                }
                catch (MihomoStartupPendingException error)
                {
                    if (error.Reason != MihomoStartupPendingException.TunnelLost || grants != revoked ||
                        session.DnsPathsReady || trial.Network.Guard == GuardMode.Off) throw;
                }
                finally
                {
                    updates.EndSession();
                    updates.Dns.StopAsync().GetAwaiter().GetResult();
                }
                if (grants != 3 || revoked != 3 || probes != (slow ? 6 : 8) || listener.Installs != 1)
                    throw new Exception("Expected two OpenVPN recoveries on one session with fresh DNS probes");
                if (slow && (linkChecks < 3 || linkChecks > 6))
                    throw new Exception("Physical network checks while waiting for TAP: " + linkChecks);
                File.AppendAllText(log, restart);
                using (var cancel = new CancellationTokenSource())
                {
                    var waiting = OpenVpnSession.PrepareTunnelsAsync(new[] { tunnel }, null, () => true, cancel.Token, Timeout.Infinite);
                    cancel.Cancel();
                    try { waiting.GetAwaiter().GetResult(); throw new Exception("Ignored OpenVPN stop"); }
                    catch (OperationCanceledException) { }
                }
                foreach (string error in new[] { "AUTH: Received control message: AUTH_FAILED,private.test\nSIGTERM[soft,auth-failure] received",
                    "Options error: private.test", "VERIFY ERROR: private.test", "Initialization Sequence Completed" })
                {
                    File.WriteAllText(log, error + "\n");
                    var invalid = new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17);
                    var trace = new List<string>();
                    try
                    {
                        OpenVpnSession.PrepareTunnelsAsync(new[] { invalid }, null, () => true, stop.Token, Timeout.Infinite, trace.Add)
                            .GetAwaiter().GetResult();
                        throw new Exception("Ignored permanent OpenVPN failure");
                    }
                    catch (MihomoPlanException e)
                    {
                        if (e.Message.Contains("private.test") || trace.Single() != "OpenVPN · " + e.Message) throw;
                    }
                }
                Console.WriteLine("OpenVPN: startup, two reconnects and fresh probes on both lanes passed (delay={0}).", slow);
            }
        }

        private static void CheckLiveMihomoRecovery()
        {
            using (var trial = new OperatorTrial())
            {
                var listener = new TestDns();
                var dns = new RoutingDns(listener, listener.Open);
                int runs = 0, grants = 0, revoked = 0, queries = 0;
                Action interruptProbe = null;
                Action checkGuard = () =>
                {
                    if (trial.Network.Guard == GuardMode.Off || LeakProtection.GuardRules()
                        .Where(rule => rule.Blocks).Any(rule => !trial.Network.BaseFilters.ContainsKey(rule.Key)))
                        throw new Exception("DNS recovery lost a base kill switch filter");
                };
                var query = DnsQuestion.AddressQuery("slow.private.test");
                bool refused = false;
                var opened = new TaskCompletionSource<RoutingUpdates>(TaskCreationOptions.RunContinuationsAsynchronously);
                var restored = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                var service = new RoutingController(trial.Folder, async (updates, stop, status) =>
                {
                    await updates.DnsReady;
                    bool recovery = ++runs > 1;
                    var gateway = new IPv4Route { InterfaceIndex = trial.Network.Physical, NextHop = 0x0100000A };
                    var session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(null),
                        new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, trial.Network);
                    updates.BeginSession(session);
                    var reader = new SplitRoutingSession.VirtualAdapter(session, null);
                    reader.TestCommit = (previous, next) => { };
                    reader.TestPool(0, "198.19.0.1/18");
                    if (trial.Network.DnsDeferred != recovery || !updates.TryCommitMihomo(session, updates.Current, stop, () => { }, pool: true))
                        throw new Exception("Unexpected DNS interception at engine launch");
                    checkGuard();
                    var resolver = IPAddress.Parse("192.0.2.53");
                    if (trial.Network.BootstrapAllowed("browser.exe", resolver, 53, true) ||
                        trial.Network.BootstrapAllowed("browser.exe", resolver, 53, false))
                        throw new Exception("DNS interception delay granted direct access");
                    if (recovery)
                    {
                        try
                        {
                            updates.TryOpenMihomo(session, updates.Current, stop, () => { grants++; });
                            throw new Exception("Opened clients before Windows DNS was ready");
                        }
                        catch (OpenVpnSessionException) { }
                    }
                    reader.TestPublish = () =>
                    {
                        if (!dns.Ready || dns.Current == null || listener.Installs != runs)
                            throw new Exception("Access published before system DNS");
                        grants++;
                        return () => revoked++;
                    };
                    reader.TestExchange = packet =>
                    {
                        var q = DnsQuestion.Read(packet);
                        if (q.Name == "slow.private.test") throw new TimeoutException("private.test");
                        if (q.QueryType != 16) throw new Exception("Unexpected local DNS fallback probe");
                        if (recovery)
                        {
                            if (listener.Installs != runs - 1 || dns.Owned || dns.Current != null)
                                throw new Exception("System DNS intercepted before recovery probes");
                            return Task.FromResult(q.NoData(packet));
                        }
                        // Neither a timer nor a wake check may send a TXT probe on live tunnels.
                        queries++;
                        if (session.DnsPathsReady) throw new TimeoutException();
                        if (queries > 2 && (grants != revoked || trial.Network.Guard == GuardMode.Off))
                            throw new Exception("Guard opened during recovery");
                        var interrupt = Interlocked.Exchange(ref interruptProbe, null);
                        if (interrupt != null) interrupt();
                        // After an actual path loss, require both resolvers before reopening.
                        return Task.FromResult(queries <= 5 && queries > 2 && q.Name.Contains(".lane-0.")
                            ? q.Failure(packet) : q.NoData(packet));
                    };
                    try
                    {
                        await reader.MonitorTestSession(updates, ready =>
                        {
                            if (!ready)
                            {
                                trial.Network.ReusedIndex = 0;
                                if (!refused) refused = (dns.ResolveAsync(dns.Current, query, false).Result[3] & 15) == 2;
                            }
                            else if (grants == 1) opened.TrySetResult(updates);
                            else restored.TrySetResult(session.DnsPathsReady);
                        }, stop, "lane-0", "lane-3");
                    }
                    finally
                    {
                        SplitRoutingSession.FinishUnified(updates, null, () => Task.FromResult(0)).GetAwaiter().GetResult();
                    }
                }, bootId: () => "one", networkIdentity: () => trial.Identity, setGuard: trial.Network.SetGuard,
                    scheduleRecovery: (ms, check) => { }, dns: dns);
                try
                {
                    Func<string[]> report = () => service.Dispatch(new[] { "directions.diagnostic-report" }, Alice);
                    if (!service.StartSavedDirections(Alice).Result || !opened.Task.Wait(5000) || queries != 2)
                        throw new Exception("Both VPNs must pass DNS before publication");
                    var active = opened.Task.Result;
                    string publication = active.Session.Publication;
                    active.RequestWakeCheck();
                    // Observe the wake and a real periodic check through the service report.
                    if (!SpinWait.SpinUntil(() => { Thread.Sleep(100); return queries != 2 ||
                        report().Any(s => s.Contains("проверок=3 ")); }, 18000) ||
                        queries != 2 || revoked != 0 || !active.Session.DnsPathsReady || publication != active.Session.Publication)
                        throw new Exception("Periodic or wake TXT probes interrupted a working VPN");
                    if ((dns.ResolveAsync(dns.Current, query, false).Result[3] & 15) != 2)
                        throw new Exception("Client timeout did not fail closed");
                    if (revoked != 0 || !active.Session.DnsPathsReady || publication != active.Session.Publication)
                        throw new Exception("A client DNS timeout revoked the working VPN");
                    checkGuard();
                    trial.Network.ReusedIndex = trial.Network.Physical;
                    active.RequestWakeCheck();
                    if (!restored.Task.Wait(6000) || !restored.Task.Result || !refused ||
                        runs != 1 || grants != 2 || revoked != 1 || queries != 7)
                        throw new Exception("Live engine did not recover under the same guard");
                    var log = report();
                    var summary = log.Single(line => line.Contains("Mihomo · сводка с запуска"));
                    if (!summary.Contains("проверок=6 неудачных=2 повторов DNS=1 блокировок после подключения=1") ||
                        !summary.Contains("успешных проверок с повтором=0") ||
                        !summary.Contains("входящих=2 отклонено=1 сбоев=1 из них тайм-аутов=1") ||
                        !log.Any(s => s.Contains("доступ восстановлен без перезапуска · блокировка=")) ||
                        !log.Any(s => s.Contains("первые пробы DNS · lane-0")) ||
                        log.Any(s => s.Contains("private.test") || s.Contains("commutator.test")))
                        throw new Exception("Incomplete or unsafe live report: " + summary);
                    var client = new DesktopClient(fields => service.Dispatch(fields, Alice), uri => null);
                    var copy = client.LogReport(log[2], log.Skip(3).ToArray());
                    if (queries != 7 || !copy.Contains(summary) || copy.Contains("private.test"))
                        throw new Exception("Copy changed the diagnostic snapshot or sent another DNS probe");
                    if (listener.Restores != 0 || !dns.Ready)
                        throw new Exception("Transient engine failure released system DNS");
                    var original = active.Session;
                    string network = trial.Identity;
                    foreach (bool notify in new[] { true, false })
                    {
                        int before = grants, sent = queries;
                        publication = original.Publication;
                        trial.Identity = null;
                        if (notify) service.NetworkChanged();
                        else active.RequestWakeCheck();
                        WaitUntil(() => revoked == before);
                        if (!notify && SpinWait.SpinUntil(() => active.Stopping || original.DnsPathsReady, 4100))
                            throw new Exception("Missing gateway must not expire or reopen a running VPN");
                        service.NetworkChanged();
                        if (active.Stopping || original.DnsPathsReady || !dns.Ready ||
                            (dns.ResolveAsync(dns.Current, query, false).Result[3] & 15) != 2)
                            throw new Exception("Network loss must block clients and keep the live engines");
                        checkGuard();
                        // A second interruption inside the probe invalidates both DNS replies.
                        if (!notify) interruptProbe = () => {
                            trial.Identity = null;
                            service.NetworkChanged();
                            trial.Identity = network;
                            service.NetworkChanged();
                        };
                        trial.Identity = network;
                        if (notify) service.NetworkChanged();
                        WaitUntil(() => original.DnsPathsReady);
                        if (runs != 1 || active.Session != original || publication == original.Publication ||
                            grants != before + 1 || queries != sent + (notify ? 2 : 4) || listener.Installs != 1 || listener.Restores != 0)
                            throw new Exception("Same network must reopen after two fresh probes without replacing DNS or VPN");
                    }
                    trial.Identity = "wifi";
                    service.NetworkChanged();
                    WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == RoutingController.CleanupRequired);
                    if (revoked != grants || trial.Network.Guard == GuardMode.Off || listener.Restores != 1 || listener.Closes != 1 || dns.Owned)
                        throw new Exception("Network change did not release system DNS");
                    checkGuard();
                    if (!report().Single(s => s.Contains("Mihomo · сводка с запуска")).EndsWith("конец сеанса"))
                        throw new Exception("Lost or duplicated final summary on network loss");
                    if (!service.ResumeIfWanted().Result || runs != 2 || grants != 5 || !dns.Ready || listener.Checks != 0)
                        throw new Exception("Recovery did not reclaim DNS after checking VPNs");
                    trial.Identity = null;
                    service.NetworkChanged();
                    trial.Identity = "wifi2";
                    service.NetworkChanged();
                    WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == RoutingController.CleanupRequired);
                    var writer = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    listener.Installation = writer.Task;
                    var pending = service.ResumeIfWanted();
                    try
                    {
                        WaitUntil(() => listener.Installs == 3);
                        checkGuard();
                        if (dns.Ready || dns.Current != null || grants != 5)
                            throw new Exception("Stale grant while Windows was applying DNS");
                        service.SetSuspended(true);
                    }
                    finally { writer.TrySetResult(true); }
                    if (pending.Result) throw new Exception("New suspend did not cancel DNS recovery");
                    WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == RoutingController.CleanupRequired);
                    if (dns.Owned || grants != 5 || listener.Restores != 3)
                        throw new Exception("Cancelled recovery kept the DNS rule or published access");
                    checkGuard();
                    service.Dispatch(new[] { "directions.stop" }, Alice);
                    WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == RoutingController.Off);
                    if (listener.Restores != 3 || listener.Closes != 3 || revoked != grants)
                        throw new Exception("Unexpected DNS cleanup after recovery");
                    if (trial.Network.Guard != GuardMode.Off || trial.Network.BaseFilters.Count != 0)
                        throw new Exception("User stop left the kill switch installed");
                }
                finally { service.BeginShutdown().GetAwaiter().GetResult(); }
            }
        }

        private static void CheckMihomoPhysicalDns()
        {
            var network = new FakeRouting { Physical = 7 };
            var resolver = IPAddress.Parse("10.77.0.53");
            var servers = new[] { resolver, IPAddress.Loopback, resolver };
            if (!SystemNetwork.PhysicalDns(servers).SequenceEqual(new[] { resolver }))
                throw new Exception("Duplicate or loopback DNS changed the physical network");
            var ready = DuplicateAddressDetectionState.Preferred;
            if (!SystemNetwork.PreferredIPv4(IPAddress.Parse("169.254.1.2"), ready) ||
                !SystemNetwork.PreferredIPv4(IPAddress.Parse("192.0.2.3"), ready) ||
                SystemNetwork.PreferredIPv4(IPAddress.Loopback, ready) ||
                SystemNetwork.PreferredIPv4(IPAddress.Parse("2001:db8::1"), ready))
                throw new Exception("The network identity must cover all usable IPv4 LAN prefixes");
            foreach (DuplicateAddressDetectionState state in Enum.GetValues(typeof(DuplicateAddressDetectionState)))
                if (state != ready && SystemNetwork.PreferredIPv4(IPAddress.Parse("192.0.2.4"), state))
                    throw new Exception("An unconfirmed secondary address changed the network");
            var gateway = new ManagedRoute { Address = IPAddress.Any, Prefix = 0, Index = 7,
                NextHop = IPAddress.Parse("192.0.2.1") };
            network.Routes.Add(gateway);
            network.Routes.Add(new ManagedRoute { Address = IPAddress.Parse("10.77.0.0"), Prefix = 24,
                Index = 11, NextHop = IPAddress.Any });
            if (SplitRoutingSession.SelectNetworkDns(7, servers, network, session: false).Length != 0)
                throw new Exception("Legacy rollback used DNS routed via TAP");
            if (!SplitRoutingSession.SelectNetworkDns(7, servers, network, session: true).SequenceEqual(new[] { resolver }))
                throw new Exception("Retained TAP hid physical DNS");
            network.Routes.Remove(gateway);
            if (SplitRoutingSession.SelectNetworkDns(7, servers, network, session: true).Length != 0)
                throw new Exception("Accepted a resolver reachable only on TAP");
            var replacement = IPAddress.Parse("10.77.0.54");
            if (!SystemNetwork.PhysicalDns(new[] { resolver, replacement }).SequenceEqual(new[] { resolver, replacement }))
                throw new Exception("A new physical DNS server was ignored");
            network.Routes.Add(new ManagedRoute { Address = replacement, Prefix = 32, Index = 7, NextHop = gateway.NextHop });
            if (!SplitRoutingSession.SelectNetworkDns(7, new[] { resolver, replacement }, network, session: true)
                .SequenceEqual(new[] { replacement }))
                throw new Exception("Reused the old physical resolver after handoff");
        }

        private static void CheckMihomoGuard()
        {
            using (var trial = new RoutingTrial())
            {
                var listener = new TestDns();
                var dns = new RoutingDns(listener, listener.Open);
                dns.PrepareAsync().GetAwaiter().GetResult();
                var updates = new RoutingUpdates(new RoutingDirections("", Array.Empty<RoutingDirection>())) { Dns = dns };
                try { new SplitRoutingSession.VirtualAdapter(trial.Session, null).CheckEarlyExit(updates); }
                finally { dns.StopAsync().GetAwaiter().GetResult(); }
            }
            CheckOpenVpnPaths();
            CheckPersistentServerRouteFailure();
            CheckMihomoPlanChange();
            CheckLateMihomoEdit();
            CheckMihomoPhysicalDns();
            LeakProtection.CheckMihomoFilters();
            RestrictsBootstrapTraffic();
            CheckMihomoEdits();
            CheckMihomoCrash();
            CheckMihomoEndpointRetry();
            CheckMihomoWifiReturn();
            CheckOpenVpnSoftRestart();
            CheckLiveMihomoRecovery();
            var examples = GuardExamples.Read();
            CheckGuardPlans(examples);
            using (var trial = new OperatorTrial())
            {
                var listener = new TestDns();
                var dns = new RoutingDns(listener, listener.Open);
                TaskCompletionSource<bool> cleanup = null;
                Action<string, string[]> reportStatus = null;
                RoutingUpdates updates = null;
                SplitRoutingSession session = null;
                SplitRoutingSession.VirtualAdapter reader = null;
                var lanes = new[] { "lane-0", "lane-1" };
                Action begin = () =>
                {
                    var gateway = new IPv4Route { InterfaceIndex = trial.Network.Physical, NextHop = 0x0100000A };
                    session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(null),
                        new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, trial.Network);
                    updates.BeginSession(session);
                    reader = new SplitRoutingSession.VirtualAdapter(session, null) {
                        TestExchange = q => Task.FromResult(DnsQuestion.Read(q).NoData(q))
                    };
                };
                trial.Run = async (state, stop, report) =>
                {
                    cleanup = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    reportStatus = report;
                    updates = state;
                    updates.Dns = dns;
                    await dns.PrepareAsync();
                    begin();
                    updates.InitialPolicy.TrySetResult(true);
                    await cleanup.Task;
                    updates.EndSession();
                    await dns.StopAsync();
                };
                var controller = trial.Restart();
                bool granted = false, failRevoke = false;
                int installs = 0;
                Func<Action> install = () =>
                {
                    installs++;
                    if (granted || trial.Network.Guard == GuardMode.Off || dns.Current == null || session.DnsPathsReady)
                        throw new Exception("Invalid WFP publication order");
                    granted = true;
                    return () =>
                    {
                        if (failRevoke) throw new OpenVpnSessionException("synthetic revoke failure");
                        granted = false;
                    };
                };
                var local = DnsQuestion.AddressQuery("localhost");
                var publications = new HashSet<string>();
                SplitRoutingSession.VirtualAdapter publishedReader = null;
                Task<byte[]> pending = null;
                var delayed = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                var query = DnsQuestion.AddressQuery("slow.test");
                query[query.Length - 3] = 16;
                try
                {
                    foreach (var step in examples.Transitions)
                    {
                        var before = installs;
                        var settings = updates == null ? null : updates.Current;
                        switch (step.Event)
                        {
                            case "initial": break;
                            case "start":
                                if (!controller.StartSavedDirections(Alice).Result) throw new Exception("Start failed");
                                break;
                            case "guardUnconfirmed":
                                if (!updates.GuardConfirmed) throw new Exception("Missing base guard confirmation");
                                Reject(() => reader.OpenClients(updates, settings, CancellationToken.None,
                                    () => { throw new GuardReadbackException(); }));
                                var failure = controller.Dispatch(new[] { "directions.desktop-status" }, Alice);
                                if (updates.GuardConfirmed || failure[1] != GuardReadbackException.Warning || failure[2] != "Failed")
                                    throw new Exception("Guard readback failure reported as a block");
                                Reject(() => reader.OpenClients(updates, settings, CancellationToken.None, install));
                                updates.GuardConfirmed = true;
                                break;
                            case "dnsNotReady":
                                dns.StopAsync().GetAwaiter().GetResult();
                                Reject(() => reader.OpenClients(updates, settings, CancellationToken.None, install));
                                dns.PrepareAsync().GetAwaiter().GetResult();
                                break;
                            case "settingsChanged":
                                if (reader.TestHealth(lanes, () => null, CancellationToken.None).Result != null)
                                    throw new Exception("Synthetic probe failed");
                                int pools = 0;
                                if (!updates.TryCommitMihomo(session, settings, CancellationToken.None, () => pools++))
                                    throw new Exception("Current plan could not reserve FakeIP");
                                updates.Current = new RoutingDirections(settings.Fallback, settings.Items);
                                if (updates.TryCommitMihomo(session, settings, CancellationToken.None, () => pools++) || pools != 1)
                                    throw new Exception("Stale settings consumed a FakeIP pool");
                                if (reader.OpenClients(updates, settings, CancellationToken.None, install))
                                    throw new Exception("Stale settings opened");
                                break;
                            case "sessionReplaced":
                                var previous = reader;
                                updates.EndSession();
                                begin();
                                if (previous.OpenClients(updates, settings, CancellationToken.None, install))
                                    throw new Exception("Retired generation opened");
                                break;
                            case "cancelledProbe":
                                if (reader.OpenClients(updates, settings, new CancellationToken(true), install))
                                    throw new Exception("Cancelled generation opened");
                                break;
                            case "filterInstallFailed":
                                Reject(() => reader.OpenClients(updates, settings, CancellationToken.None,
                                    () => { throw new OpenVpnSessionException("synthetic install failure"); }));
                                break;
                            case "verified":
                                reader.TestTap(11);
                                if (reader.TestHealth(lanes, () => null, CancellationToken.None).Result != null ||
                                    !reader.OpenClients(updates, settings, CancellationToken.None, install))
                                    throw new Exception("Verified generation did not open");
                                session.ReportGuardReady(updates, reportStatus);
                                if (pending != null)
                                {
                                    if (reader != publishedReader) throw new Exception("Recovery replaced Mihomo");
                                    delayed.SetResult(DnsQuestion.Read(query).NoData(query));
                                    if (!pending.Wait(2000) || (pending.Result[3] & 15) != 2)
                                        throw new Exception("Old DNS response survived recovery");
                                    reader.RecordCheck(updates, 1000, 100, false, false);
                                    if (!session.MihomoSummary().Contains("запоздалых ответов=1"))
                                        throw new Exception("Rejected stale DNS reply missing from diagnostics");
                                    pending = null;
                                }
                                break;
                            case "vpnLost":
                                reader.TestExchange = q => delayed.Task;
                                pending = dns.ResolveAsync(dns.Current, query, false);
                                if (pending.IsCompleted || reader.TestHealth(lanes, () => "TAP", CancellationToken.None).Result == null)
                                    throw new Exception("Missing failed VPN");
                                reader.TestTap(11, false);
                                if (!session.LostTapDns(updates)) throw new Exception("Lost an active TAP without DNS");
                                Reject(() => reader.OpenClients(updates, settings, CancellationToken.None, install));
                                if (granted || installs != before) throw new Exception("Partial reconnect reopened other VPNs");
                                reader.TestExchange = q => Task.FromResult(DnsQuestion.Read(q).NoData(q));
                                break;
                            case "filterRevokeFailed":
                                failRevoke = true;
                                Reject(() => reader.TestHealth(lanes, () => "TUN", CancellationToken.None).GetAwaiter().GetResult());
                                failRevoke = false;
                                break;
                            case "retryRevoke":
                                reader.TestHealth(lanes, () => "TUN", CancellationToken.None).GetAwaiter().GetResult();
                                break;
                            case "wake":
                                controller.SetSuspended(false);
                                if (!controller.ResumeIfWanted().Result) throw new Exception("Wake did not start verification");
                                reader.TestTap(11, false);
                                if (!session.LostTapDns(updates)) throw new Exception("Wake forgot the required TAP");
                                break;
                            case "suspend":
                            case "stop":
                                if (step.Event == "suspend") controller.SetSuspended(true);
                                else controller.Dispatch(new[] { "directions.stop" }, Alice);
                                if (granted || trial.Network.History.Last().Operation != "close")
                                    throw new Exception("EndSession did not revoke grants and close WFP");
                                if (reader.OpenClients(updates, settings, CancellationToken.None, install))
                                    throw new Exception("Stopped generation reopened");
                                if (step.Event == "suspend")
                                {
                                    cleanup.SetResult(true);
                                    WaitUntil(() => controller.Dispatch(new[] { "directions.status" })[0] == "cleanup");
                                    if (controller.ResumeIfWanted().Result) throw new Exception("Resumed while asleep");
                                }
                                break;
                            case "cleanupComplete":
                                cleanup.SetResult(true);
                                if (!SpinWait.SpinUntil(() => controller.Dispatch(new[] { "directions.status" })[0] == "off", 5000))
                                    throw new Exception("Guard not released");
                                break;
                            default: throw new InvalidDataException(step.Event);
                        }
                        if (File.Exists(Path.Combine(trial.Folder, "routing-enabled")) != step.Intent ||
                            (trial.Network.Guard != GuardMode.Off) != step.Guard ||
                            (session != null && session.DnsPathsReady) != step.Clients ||
                            granted != (step.Clients || step.RevokePending) ||
                            installs - before != (step.Event == "verified" ? 1 : 0))
                            throw new Exception("Wrong protection state after " + step.Event);
                        if (step.Guard && (dns.ResolveAsync(dns.Current, local, false).Result[3] & 15) != (step.Clients ? 0 : 2))
                            throw new Exception("Wrong DNS state after " + step.Event);
                        var status = controller.Dispatch(new[] { "directions.desktop-status" }, Alice);
                        int marker = Array.IndexOf(status, "@publication");
                        if (marker < 4 || (marker - 4) % 3 != 0 || marker + 2 >= status.Length || status[marker + 2] != "")
                            throw new Exception("Missing publication triple after " + step.Event);
                        string publication = status[marker + 1];
                        if (step.Clients)
                        {
                            Equal("Connected", status[2]);
                            if (string.IsNullOrEmpty(publication) || publication != session.Publication || !publications.Add(publication))
                                throw new Exception("Missing, stale or reused desktop publication");
                            publishedReader = reader;
                        }
                        else
                        {
                            Equal("", publication);
                            if (step.Event == "vpnLost") Equal("Disconnected", status[2]);
                        }
                    }
                }
                finally { delayed.TrySetCanceled(); if (cleanup != null) cleanup.TrySetResult(true); }
                Console.WriteLine("Mihomo guard: intent, filters, stale probes, DNS recovery and stop passed.");
            }
        }
    }
}
