#if SINGBOX_TEST
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        internal sealed partial class VirtualAdapter
        {
            internal bool TestExit;
            internal readonly Dictionary<uint, int> TestPorts = new Dictionary<uint, int>();
            internal string TestConfig()
            {
                dnsPort = 56001;
                return ConfigurationWithPort(owner.virtualPools.Select(p => p.Value).ToArray());
            }
        }

        internal void TestCrash()
        {
            lock (gate)
            {
                virtualAdapter.TestExit = true;
                NativeWorkerFailed(virtualAdapter, CancellationToken.None);
                if (virtualAdapter != null || restartAt == 0 || virtualFault) throw new Exception("Recovery not scheduled");
            }
        }

        // Use the real policy, proxy, lease and recovery code. Substitute only
        // the two OS boundaries, the engine socket and privileged filters.
        internal VirtualAdapter TestNative(Func<byte[], Task<byte[]>> exchange,
            Func<IPAddress, uint, bool> grant, Func<IPAddress, uint, bool> check = null)
        {
            RefreshVirtualAdapter(check ?? ((ip, index) => true), () => new IPPrefix[0], VirtualAddress);
            var reader = virtualAdapter = new VirtualAdapter(this, null) { TestExchange = exchange, TestGrant = grant };
            try { reader.RestoreAliases(CancellationToken.None); }
            catch { DetachVirtualAdapter(); throw; }
            return reader;
        }
    }

    internal static partial class ServiceTests
    {
        private sealed class SyntheticEngine
        {
            private readonly Dictionary<string, IPAddress>[] assigned = {
                new Dictionary<string, IPAddress>(), new Dictionary<string, IPAddress>()
            };
            public TaskCompletionSource<bool> Pause;
            public bool Wrong;
            public async Task<byte[]> Exchange(byte[] query)
            {
                var question = DnsQuestion.Read(query);
                bool v6 = question.QueryType == 28;
                if (Pause != null && !v6) await Pause.Task.ConfigureAwait(false);
                var leases = assigned[v6 ? 1 : 0];
                IPAddress address;
                if (!leases.TryGetValue(question.Name, out address))
                {
                    int n = leases.Count + (Wrong ? 3 : 2);
                    address = IPAddress.Parse(v6 ? "fd00:face::" + n.ToString("x") : "198.19." + n / 256 + "." + n % 256);
                    leases.Add(question.Name, address);
                }
                return AnswerWithAddress(query, address);
            }
        }

        private static byte[] NativeQuery(string host, bool v6 = false)
        {
            var query = DnsQuestion.AddressQuery(host);
            if (v6) query[query.Length - 3] = 28;
            return query;
        }

        private static string NativeTestConfiguration()
        {
            using (var trial = new RoutingTrial(memory: new RoutingMemory(_ => { })))
            {
                trial.Configure(11);
                return trial.Session.TestNative(new SyntheticEngine().Exchange, (ip, index) => false).TestConfig();
            }
        }

        private static void ChecksSingBox()
        {
            foreach (bool reverse in new[] { false, true })
            foreach (bool v6 in new[] { false, true })
                CheckNativeShared(reverse, v6);
            CheckNativeChanges();
            CheckSharedAdapter();
            CheckLegacyLeases();
            CheckLeaseWriteFailure();
            CheckNativeQueue();
            ChecksWakeStability();
            var budget = new NativeExitBudget();
            Equal("1000,2000,-1,1000", string.Join(",", new long[] { 0, 1, 200, 61000 }.Select(budget.Delay)));
        }

        private static void CheckNativeShared(bool reverse, bool v6)
        {
            var real = IPAddress.Parse(v6 ? "2001:db8::42" : "203.0.113.42");
            var grants = new List<uint>();
            bool valid = true;
            using (var trial = new RoutingTrial(memory: new RoutingMemory(_ => { }),
                socketQuery: (ip, index, request, tcp, stop, progress) => AnswerWithAddress(request, real)))
            {
                trial.Configure(11);
                var reader = trial.Session.TestNative(new SyntheticEngine().Exchange, (ip, index) =>
                {
                    if (!ip.Equals(real)) throw new Exception("Unexpected destination");
                    grants.Add(index);
                    return true;
                }, (ip, index) => valid);
                var hosts = new[] { RoutingTrial.Direct, RoutingTrial.Personal };
                if (reverse) Array.Reverse(hosts);
                var forward = trial.Session.Forwarder;
                var aliases = new HashSet<IPAddress>();
                foreach (var host in hosts)
                {
                    uint expected = host == RoutingTrial.Direct ? 7u : 12u;
                    var query = NativeQuery(host, v6);
                    var answer = forward.Resolve(query, false, CancellationToken.None);
                    var question = DnsQuestion.Read(query);
                    question.ValidateResponse(query, answer);
                    var alias = question.Answers(answer).Single();
                    if (!aliases.Add(alias) || !reader.OwnsAlias(alias, host)) throw new Exception("Lease collision");
                    var reply = forward.ResolveEngineAsync(expected, query, CancellationToken.None).GetAwaiter().GetResult();
                    Equal("0", (reply[3] & 15).ToString());
                    Equal(expected.ToString(), grants.Last().ToString());
                    Equal("0", trial.Network.Paths[real]);
                }
                Equal("2", grants.Count.ToString());
                foreach (var line in trial.Diagnostics.Snapshot(true))
                    if (hosts.Any(line.Contains) || line.Contains(real.ToString())) throw new Exception("Unredacted DNS");
                var stats = trial.Diagnostics.Snapshot().Where(line => line.Contains("DnsStats") &&
                    line.Contains("received=1 ") && line.Contains("engineQueries=1 ") &&
                    line.Contains("fakeIssued=1 ") && line.Contains("queries=1 ")).ToArray();
                Equal("2", stats.Length.ToString());
                valid = false;
                var rejected = forward.ResolveEngineAsync(12, NativeQuery(RoutingTrial.Personal, v6),
                    CancellationToken.None).GetAwaiter().GetResult();
                Equal("2", (rejected[3] & 15).ToString());
                Equal("2", grants.Count.ToString());
            }
        }

        private static void CheckNativeChanges()
        {
            using (var trial = new RoutingTrial(memory: new RoutingMemory(_ => { }),
                socketQuery: (ip, index, request, tcp, stop, progress) => AnswerWithAddress(request, IPAddress.Parse("203.0.113.42"))))
            {
                var session = trial.Session;
                var upstream = new DnsUpstream(11) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } };
                var paths = new Dictionary<string, DnsUpstream> { { "work.ovpn", upstream } };
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn", "203.0.113.0/24\nwork.test");
                var direct = new RoutingDirection("direct", "Выход", true, "direct", "direct.test");
                var settings = new RoutingDirections("", new[] { work, direct });
                session.Configure(settings, paths);
                var plan = session.EnginePlan();
                Equal("11", (string)plan[0]["resolver"]);
                if (plan[0]["exit6"] != null) throw new Exception("Unsupported family allowed");
                var reader = session.TestNative(new SyntheticEngine().Exchange, (ip, index) => index == 11);
                session.Configure(settings, paths);
                if (!reader.Alive) throw new Exception("Restart for unchanged policy");
                foreach (byte type in new byte[] { 64, 65 })
                {
                    var hints = NativeQuery(RoutingTrial.Direct);
                    hints[hints.Length - 3] = type;
                    var empty = session.Forwarder.Resolve(hints, false, CancellationToken.None);
                    if ((empty[3] & 15) != 0 || empty[7] != 0) throw new Exception("Address hint escaped");
                }
                var query = NativeQuery(RoutingTrial.Direct);
                var f = session.Forwarder;
                Equal("0", (f.Resolve(query, false, CancellationToken.None)[3] & 15).ToString());
                Equal("0", (f.ResolveEngineAsync(7, query, CancellationToken.None).Result[3] & 15).ToString());
                Equal("2", (f.ResolveEngineAsync(11, query, CancellationToken.None).Result[3] & 15).ToString());
                var v6 = NativeQuery(RoutingTrial.Work, true);
                Equal("0", DnsQuestion.Read(v6).Answers(f.Resolve(v6, false, CancellationToken.None)).Length.ToString());
                session.TestCrash();
                if (reader.Alive) throw new Exception("Old generation survived");
                Equal("2", (f.Resolve(query, false, CancellationToken.None)[3] & 15).ToString());
                reader = session.TestNative(new SyntheticEngine().Exchange, (ip, index) => index == 11);
                if (!reader.OwnsAlias(IPAddress.Parse("198.19.0.2"), RoutingTrial.Direct)) throw new Exception("Recovery failed");
                upstream.AdapterDns = new IPAddress[0];
                session.Configure(settings, paths);
                if (reader.Alive || session.EnginePlan()[0]["resolver"] != null) throw new Exception("Stale DNS permitted");
                session.TestNative(new SyntheticEngine().Exchange, (ip, index) => false);
                Equal("2", (f.Resolve(NativeQuery(RoutingTrial.Work), false, CancellationToken.None)[3] & 15).ToString());
                upstream.AdapterDns = new[] { IPAddress.Parse("198.51.100.53") };
                session.Configure(settings, paths);
                session.TestNative(new SyntheticEngine().Exchange, (ip, index) => false);
                Equal("0", (f.Resolve(NativeQuery(RoutingTrial.Work), false, CancellationToken.None)[3] & 15).ToString());
                if (!trial.Diagnostics.Snapshot().Any(line => line.Contains("fakeRecovered=1")))
                    throw new Exception("Missing recovery");
            }
        }

        private static void CheckSharedAdapter()
        {
            using (var trial = new RoutingTrial(memory: new RoutingMemory(_ => { })))
            {
                var a = new RoutingDirection("a", "Первое", true, "direct", "a.test");
                var b = new RoutingDirection("b", "Второе", true, "direct", "b.test");
                var session = trial.Session;
                var paths = new Dictionary<string, DnsUpstream>();
                session.Configure(new RoutingDirections("", new[] { a, b }), paths);
                var reader = session.TestNative(new SyntheticEngine().Exchange, (ip, index) => false);
                foreach (var host in new[] { "a.test", "b.test", "a.test" })
                    Equal("0", (session.Forwarder.Resolve(NativeQuery(host), false, CancellationToken.None)[3] & 15).ToString());
                var lines = trial.Diagnostics.Snapshot();
                if (!lines.Any(s => s.Contains("lane=a received=2 fakeIssued=2")) ||
                    !lines.Any(s => s.Contains("lane=b received=1 fakeIssued=1"))) throw new Exception("Mixed DNS lanes");
                session.Configure(new RoutingDirections("", new[] { b, a }), paths);
                if (reader.Alive) throw new Exception("Stale priority");
                var restored = session.TestNative(new SyntheticEngine().Exchange, (ip, index) => false);
                if (!restored.OwnsAlias(IPAddress.Parse("198.19.0.2"), "a.test")) throw new Exception("Stale cache");
                try
                {
                    var invalid = new RoutingDirection("a", "Первое", true, "direct", "192.0.2.1/99");
                    session.Configure(new RoutingDirections("", new[] { invalid, b }), paths);
                    throw new Exception("Invalid plan accepted");
                }
                catch (OpenVpnSessionException) { }
                if (restored.Alive || session.SelectUpstream("a.test") != null) throw new Exception("Old path remained open");
                session.Configure(new RoutingDirections("", new[] { a, b }), paths);
                var rollback = session.TestNative(new SyntheticEngine().Exchange, (ip, index) => false);
                if (!rollback.OwnsAlias(IPAddress.Parse("198.19.0.2"), "a.test")) throw new Exception("Rollback failed");
            }
        }

        private static void CheckLeaseWriteFailure()
        {
            bool reject = false;
            var checkpoint = new RoutingCheckpoint(() => null, bytes => { if (reject) throw new IOException(); });
            using (var trial = new RoutingTrial(memory: checkpoint.Open("boot", "owner", false)))
            {
                trial.Configure(11);
                var reader = trial.Session.TestNative(new SyntheticEngine().Exchange, (ip, index) => false);
                var forward = trial.Session.Forwarder;
                var invalid = NativeQuery("d.test");
                invalid[13] = (byte)'.';
                Equal("2", (forward.Resolve(invalid, false, CancellationToken.None)[3] & 15).ToString());
                Equal("0", reader.LeaseCount.ToString());
                reject = true;
                var response = forward.Resolve(NativeQuery("d.test"), false, CancellationToken.None);
                Equal("2", (response[3] & 15).ToString());
                if (reader.Alive) throw new Exception("Uncommitted generation survived");
                reject = false;
            }
        }

        private static void CheckLegacyLeases()
        {
            var scope = System.Text.Encoding.UTF8.GetBytes("Commutator.Routing.v1/boot/owner");
            byte[] data;
            using (var bytes = new MemoryStream())
            using (var writer = new BinaryWriter(bytes))
            {
                writer.Write(-2);
                writer.Write("new\n198.19.0.2 a.test");
                writer.Write("new");
                writer.Write(0);
                data = System.Security.Cryptography.ProtectedData.Protect(bytes.ToArray(), scope,
                    System.Security.Cryptography.DataProtectionScope.CurrentUser);
            }
            var checkpoint = new RoutingCheckpoint(() => data, bytes => data = bytes);
            var memory = checkpoint.Open("boot", "owner", true);
            memory.Save();
            Equal("-3", BitConverter.ToInt32(data, 0).ToString());
            Equal("new\n198.19.0.2 a.test", checkpoint.Open("boot", "owner", true).Leases[0].ToString());
        }

        private static void CheckNativeQueue()
        {
            byte[] data = null;
            int writes = 0;
            var checkpoint = new RoutingCheckpoint(() => data, bytes => { data = bytes; writes++; });
            using (var trial = new RoutingTrial(memory: checkpoint.Open("boot", "owner", false)))
            {
                trial.Configure(11);
                var engine = new SyntheticEngine();
                var reader = trial.Session.TestNative(engine.Exchange, (ip, index) => false);
                int issued = 0;
                foreach (int count in new[] { 100, 1000 })
                {
                    engine.Pause = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    var start = Stopwatch.StartNew();
                    int before = writes;
                    var pending = Enumerable.Range(issued, count).Select(i => trial.Session.Forwarder.ResolveAsync(
                        NativeQuery("d" + i + ".test"), false, CancellationToken.None)).ToArray();
                    var independent = trial.Session.Forwarder.ResolveAsync(NativeQuery("other.test", true),
                        false, CancellationToken.None);
                    if (!independent.Wait(2000) || (independent.Result[3] & 15) != 0)
                        throw new Exception("IPv4 queue stalled IPv6");
                    engine.Pause.SetResult(true);
                    var results = Task.WhenAll(pending).GetAwaiter().GetResult();
                    int failures = results.Count(reply => (reply[3] & 15) != 0);
                    Console.WriteLine("Synthetic FakeIP clients={0} failures={1} writes={2} elapsedMs={3}",
                        count, failures, writes - before, start.ElapsedMilliseconds);
                    Equal("0", failures.ToString());
                    issued += count;
                }
                if (!trial.Diagnostics.Snapshot().Any(line => line.Contains("fakeWaits=") && !line.Contains("fakeWaits=0 ")))
                    throw new Exception("Missing queue");
                while (issued < 9999)
                {
                    int count = Math.Min(250, 9999 - issued);
                    var batch = Enumerable.Range(issued, count).Select(i => trial.Session.Forwarder.ResolveAsync(
                        NativeQuery("d" + i + ".test"), false, CancellationToken.None)).ToArray();
                    if (Task.WhenAll(batch).Result.Any(reply => (reply[3] & 15) != 0)) throw new Exception("Lease failed");
                    issued += count;
                }
                Equal("10000", reader.LeaseCount.ToString());
                if (System.Text.Encoding.UTF8.GetString(data).Contains("d999.test")) throw new Exception("Plaintext checkpoint");
                trial.Restart(checkpoint.Open("boot", "owner", true));
                trial.Configure(13);
                var timer = Stopwatch.StartNew();
                var restored = trial.Session.TestNative(new SyntheticEngine().Exchange, (ip, index) => false);
                Equal("10000", restored.LeaseCount.ToString());
                if (!restored.OwnsAlias(IPAddress.Parse("198.19.0.2"), "d0.test")) throw new Exception("Old owner lost");
                Console.WriteLine("Synthetic replay leases=10000 elapsedMs={0} bytes={1}", timer.ElapsedMilliseconds, data.Length);
                try
                {
                    trial.Session.TestNative(new SyntheticEngine { Wrong = true }.Exchange, (ip, index) => true);
                    throw new Exception("Reassigned cached alias");
                }
                catch (InvalidDataException) { }
                Equal("2", (trial.Session.Forwarder.Resolve(NativeQuery("other.test"), false, CancellationToken.None)[3] & 15).ToString());
                foreach (var failure in new[] { "owner", "boot", "corrupt" })
                {
                    if (failure == "corrupt") data[data.Length - 1] ^= 1;
                    try
                    {
                        checkpoint.Open(failure == "boot" ? "x" : "boot", failure == "owner" ? "x" : "owner", true);
                        throw new Exception("Invalid checkpoint accepted");
                    }
                    catch (OpenVpnSessionException) { }
                }
            }
        }
    }
}
#endif
