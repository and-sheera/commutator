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
            internal void TestPublication(Action revoke) { owner.unpublish = revoke; }
            internal Task<string> TestHealth(string[] lanes, Func<string> path, CancellationToken stop)
            {
                return VerifyOrClose(lanes, path, stop);
            }

            internal async Task TestProbeSockets(Func<byte[], string, byte[]> answer)
            {
                var socket = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
                var saved = TestExchange;
                try
                {
                    socket.Start();
                    dnsPort = ((IPEndPoint)socket.LocalEndpoint).Port;
                    var stalled = new TaskCompletionSource<byte[]>();
                    TestExchange = q => stalled.Task;
                    try { DnsReady(CancellationToken.None); throw new Exception("Stalled listener accepted"); }
                    catch (TimeoutException) { }
                    finally { stalled.TrySetCanceled(); }
                    TestExchange = q =>
                    {
                        var reply = answer(q, ProbeAddress);
                        reply[0] ^= 1;
                        return Task.FromResult(reply);
                    };
                    try { DnsReady(CancellationToken.None); throw new Exception("Mismatched DNS ID accepted at startup"); }
                    catch (InvalidDataException) { }
                    TestExchange = null;
                    var startup = Task.Run(() => DnsReady(CancellationToken.None));
                    using (var first = await socket.AcceptTcpClientAsync())
                    {
                        var query = await SplitDnsProxy.ReadFrameAsync(first.GetStream(), CancellationToken.None);
                        if (DnsQuestion.Read(query).Name != ProbeHost(name)) throw new Exception("Wrong local DNS probe");
                        await SplitDnsProxy.WriteFrameAsync(first.GetStream(), answer(query, ProbeAddress), CancellationToken.None);
                        if (!await startup || socket.Pending()) throw new Exception("Redundant DNS connection at startup");
                    }
                    var lanes = new[] { "lane-0" };
                    var check = VerifyPaths(lanes, () => null, CancellationToken.None);
                    using (var slow = await socket.AcceptTcpClientAsync())
                    using (var fast = await socket.AcceptTcpClientAsync())
                    {
                        var first = await SplitDnsProxy.ReadFrameAsync(slow.GetStream(), CancellationToken.None);
                        var second = await SplitDnsProxy.ReadFrameAsync(fast.GetStream(), CancellationToken.None);
                        var q = DnsQuestion.Read(second);
                        if (q.QueryType != 16 || q.Name == DnsQuestion.Read(first).Name || !q.Name.Contains(".lane-0."))
                            throw new Exception("Stalled resolver did not get an independent TXT probe");
                        await SplitDnsProxy.WriteFrameAsync(fast.GetStream(), q.NoData(second), CancellationToken.None);
                        if (await check != null) throw new Exception("Slow first socket blocked valid second response");
                        if (!ProbeDetails.Contains("отмена после ответа / ответ за ") || ProbeDetails.Contains(".test"))
                            throw new Exception("Cancelled socket misreported as a failed probe");
                    }
                    var clock = Stopwatch.StartNew();
                    int revoked = 0;
                    TestPublication(() => revoked++);
                    var timeout = await VerifyOrClose(new[] { "lane-0", "lane-3" }, () => null, CancellationToken.None);
                    if (timeout != "DNS · lane-0 · тайм-аут, lane-3 · тайм-аут" || clock.ElapsedMilliseconds > 3200 ||
                        revoked != 1 || !ProbeDetails.Contains("lane-0 тайм-аут после отправки") ||
                        !ProbeDetails.Contains("lane-3 тайм-аут после отправки") ||
                        ProbeDetails.Split(new[] { "тайм-аут после отправки" }, StringSplitOptions.None).Length != 5)
                        throw new Exception("DNS attempts did not share the deadline");
                    using (var stop = new CancellationTokenSource())
                    {
                        var cancelled = VerifyPaths(lanes, () => null, stop.Token);
                        stop.Cancel();
                        try { await cancelled; throw new Exception("Cancelled session accepted a probe"); }
                        catch (OperationCanceledException) { }
                    }
                }
                finally
                {
                    TestExchange = saved;
                    socket.Stop();
                }
            }
        }

        internal void TestTapRoutes(TapPath tap) { if (!TapRoutesReady(tap, true, tap.NextHop)) throw new Exception("TAP routes"); }
        internal bool TestTapReady(TapPath tap) { return TapRoutesReady(tap, false, tap.NextHop); }
        internal object[] TestPartialInputs(VpnProfiles profiles, RoutingUpdates updates, string id, OpenVpnRuleReader reader)
        {
            if (!reader.PushComplete) throw new Exception("Incomplete PUSH");
            blockedIds.Clear();
            taps[id] = new TapPath { Adapter = "Commutator TAP", Rules = reader.Rules, Dns = reader.PushedDns };
            var lanes = Inputs(profiles, updates.Current, CancellationToken.None);
            if (reader.PushedDns.Length != 0)
            {
                unavailableDns.Add(id);
                ReportUnified(updates, updates.Current, false, (text, states) => { });
                if (updates.Health["work"] != DirectionHealth.DnsUnavailable ||
                    updates.Health["other"] != DirectionHealth.Guarded || updates.Health["direct"] != DirectionHealth.Guarded)
                    throw new Exception("Failed DNS and collateral guard not distinguished");
                unavailableDns.Clear();
            }
            ReportUnified(updates, updates.Current, true, (text, states) =>
            {
                if (text.Contains("частично") != (reader.PushedDns.Length == 0) ||
                    states.Contains("Действуют остальные правила") != (reader.PushedDns.Length == 0))
                    throw new Exception("Missing partial status");
            });
            return lanes;
        }
    }

    internal static partial class ServiceTests
    {
        private static void CheckDialWarnings(Dictionary<string, RoutingDirection> lanes, RoutingPolicy policy)
        {
            var monitor = new SplitRoutingSession.EngineMonitor(lanes, policy);
            monitor.Reset(1, true);
            const string dial = "[TCP] dial guard-lane-0 (match Match/) 127.0.0.1:8000 --> private.test:443 error: ";
            const string resolve = "dns resolve failed: ";
            const string server = resolve + "all DNS requests failed, first error: server failure: ";
            // Same warnings as the packaged engine against loopback DNS.
            foreach (var sample in new Dictionary<string, string> {
                { server + "REFUSED", "DNS · запрос отклонён (REFUSED)" },
                { server + "SERVFAIL", "DNS · ошибка сервера (SERVFAIL)" },
                { server + "NXDOMAIN", "DNS · NXDOMAIN" },
                { server + "NODATA", "DNS · NODATA" },
                { resolve + "NODATA", "DNS · NODATA" },
                { resolve + "couldn't find ip", "DNS · нет IP-адреса" },
                { resolve + "context deadline exceeded", "DNS · тайм-аут" },
                { "lookup private.test: no such host", "DNS · имя не найдено" },
                { "dial tcp: lookup private.test: no such host", "DNS · имя не найдено" },
                { "dial tcp: lookup private.test: i/o timeout", "DNS · тайм-аут" },
                { "dial udp: lookup private.test: permission denied", "DNS · доступ запрещён" },
                { "dial tcp: lookup private.test: connection refused", "DNS · соединение отклонено" },
                { "lookup private.nxdomain", "DNS · причина не уточнена" },
                { "lookup private.nodata", "DNS · причина не уточнена" },
                { resolve + "lookup refused.test", "DNS · причина не уточнена" },
                { resolve + "server failure: servfail.test", "DNS · причина не уточнена" },
                { resolve + "read udp 127.0.0.1:53: i/o timeout", "DNS · тайм-аут" },
                { resolve + "dial udp: permission denied", "DNS · доступ запрещён" },
                { resolve + "dial tcp: connection refused", "DNS · соединение отклонено" },
                { resolve + "unknown timeout.test secret", "DNS · причина не уточнена" },
                { "connectex: An attempt was made to access a socket in a way forbidden by its access permissions.",
                    "Доступ запрещён" },
                { "dial tcp: connection refused", "Соединение отклонено" },
                { "refused", "Соединение отклонено" },
                { "dial tcp: i/o timeout", "Нет ответа" },
                { "unknown secret", "Не удалось подключиться" }
            })
            {
                monitor.Failed(dial + sample.Key);
                var line = monitor.DialReport(7).First();
                if (!line.Contains(" UTC Сеанс 7 · Подключения Mihomo · lane-0 · " + sample.Value + " ·") ||
                    !line.Contains(" · первое=") || line.Contains("WFP") ||
                    line.Contains("доменов=") != sample.Value.StartsWith("DNS · ", StringComparison.Ordinal))
                    throw new Exception("Wrong Mihomo warning category: " + line);
            }
            monitor.Failed(dial + server + "REFUSED");
            monitor.Failed("[UDP] dial lane-0 source --> other.test:53 error: " + server + "REFUSED");
            monitor.Failed("[TCP] dial lane-1 source --> private.test:443 error: " + server + "REFUSED");
            monitor.Failed("[UDP] dial lane-9 source --> private.test:53 error: " + server + "REFUSED");
            var report = monitor.DialReport(7);
            if (!report[0].Contains("lane-1") || !report[0].Contains("TCP=1 UDP=0") ||
                !report[0].EndsWith(" · доменов=1 · повторов=0 · неучтено=0", StringComparison.Ordinal) ||
                !report[1].Contains("lane-0") || !report[1].Contains("TCP=2 UDP=1") ||
                !report[1].EndsWith(" · доменов=2 · повторов=1 · неучтено=0 · по-доменам=1:2", StringComparison.Ordinal) ||
                report.Any(line => line.Contains(".test") || line.Contains("127.0.0.1") || line.Contains("secret") ||
                    line.Contains("Work") || line.Contains("Rest") || line.Contains("lane-9")))
                throw new Exception("Wrong warning aggregation or private data in report");

            var json = new System.Web.Script.Serialization.JavaScriptSerializer();
            Func<string, Dictionary<string, object>[]> issues = payload =>
                ((System.Collections.IEnumerable)json.Deserialize<Dictionary<string, object>>(payload)["dns_issues"])
                    .Cast<Dictionary<string, object>>().ToArray();
            var replies = issues(monitor.Reply(false, true)[2]);
            if ((string)replies[0]["lane"] != "Rest" || (string)replies[1]["lane"] != "Work" ||
                (string)replies[1]["reason"] != "DNS · запрос отклонён (REFUSED)" ||
                (int)replies[1]["count"] != 3 || (int)replies[1]["domains"] != 2 ||
                (int)replies[1]["repeats"] != 1 || (int)replies[1]["unattributed"] != 0 ||
                (string)replies[0]["by_domain"] != "" || (string)replies[1]["by_domain"] != "1:2" ||
                replies.Any(row => row.Count != 7 || !((string)row["reason"]).StartsWith("DNS · ", StringComparison.Ordinal)) ||
                json.Serialize(replies).Contains(".test"))
                throw new Exception("Wrong DNS totals or per-site history exposed in DNS summary");
            monitor.Reset(2, false);
            if (!report.SequenceEqual(monitor.DialReport(7)) ||
                json.Serialize(replies) != json.Serialize(issues(monitor.Reply(false, false)[2])))
                throw new Exception("Recording toggle changed anonymous counters");

            // A new engine generation gets its own bounded set, even without site recording.
            monitor = new SplitRoutingSession.EngineMonitor(lanes, policy);
            monitor.Reset(3, false);
            Action<string> warn = target => monitor.Failed(dial.Replace("private.test", target) + resolve + "couldn't find ip");
            warn("private.test");
            monitor.Failed("[UDP] dial lane-0 source --> PRIVATE.Test.:53 error: " + resolve + "couldn't find ip");
            var unknown = new[] { "192.0.2.1", "[::1]", "", "-a.test", "a..test", "a.test..",
                "secret@test", "a_.test", new string('x', 64) + ".test" };
            foreach (var invalid in unknown) warn(invalid);
            for (int i = 1; i < 1024; i++) warn("other" + i + ".test");
            warn("overflow.test");
            warn("overflow.test");
            warn("private.test");
            var header = monitor.Reply(false, false)[2];
            var group = issues(header).Single();
            if (header.Contains(".test") || header.Contains("192.0.") || header.Contains("secret") ||
                (int)group["domains"] != 1024 || (int)group["repeats"] != 2 || (string)group["by_domain"] != "1:3" ||
                (int)group["unattributed"] != unknown.Length + 2 || (int)group["count"] != 1028 + unknown.Length)
                throw new Exception("DNS domain normalization, bound, generation or privacy failed");

            // Keep each ordinal when a later repeat changes the order. The
            // breakdown is bounded, but every tracked repeat stays in the totals.
            for (int i = 9; i > 0; i--) warn("other" + i + ".test");
            if (!monitor.DialReport(7).Single().EndsWith(" · по-доменам=1:3,2:2,3:2,4:2,5:2,6:2,7:2,8:2",
                StringComparison.Ordinal)) throw new Exception("DNS ties must use first appearance");
            warn("other9.test");
            warn("other9.test");
            const string ranked = "10:4,1:3,2:2,3:2,4:2,5:2,6:2,7:2";
            group = issues(monitor.Reply(false, false)[2]).Single();
            if ((int)group["repeats"] != 13 || (string)group["by_domain"] != ranked ||
                !monitor.DialReport(7).Single().EndsWith(" · по-доменам=" + ranked, StringComparison.Ordinal))
                throw new Exception("DNS top domains lost a repeat or reused stale counts");
        }

        private static void CheckMihomoMonitor()
        {
            var schedule = new RoutingController.MonitorSchedule();
            if (!SplitRoutingSession.EngineMonitor.FreshSample(3500) ||
                SplitRoutingSession.EngineMonitor.FreshSample(5000) || SplitRoutingSession.EngineMonitor.FreshSample(-1))
                throw new Exception("Wrong monitor snapshot lifetime");
            long second = System.Diagnostics.Stopwatch.Frequency;
            if (schedule.Requested(0)) throw new Exception("Diagnostics active before first request");
            schedule.Request(10 * second);
            if (!schedule.Requested(12 * second) || !schedule.Requested(16 * second) || schedule.Requested(18 * second))
                throw new Exception("Diagnostics must expire after losing the desktop");
            long now = 12 * second;
            var updates = new RoutingUpdates(null) { DiagnosticsRequested = () => schedule.Requested(now) };
            var trace = new ConnectivityTrace(Array.Empty<string>(), s => { });
            if (!trace.Collecting(updates) || updates.Diagnostics.Connectivity != trace)
                throw new Exception("Missing WFP/NCSI observation");
            now = 18 * second;
            if (trace.Collecting(updates) || updates.Diagnostics.Connectivity != null)
                throw new Exception("WFP/NCSI observation outlived diagnostics");
            var lanes = new Dictionary<string, RoutingDirection> {
                { "lane-0", new RoutingDirection("work", "Work", true, "work.ovpn", "work.test") },
                { "lane-1", new RoutingDirection("rest", "Rest", true, "rest.ovpn", "") }
            };
            var policy = new RoutingPolicy(new RoutingDirections("rest", lanes.Values.ToArray()), _ => DirectionRules.Empty);
            CheckDialWarnings(lanes, policy);
            var monitor = new SplitRoutingSession.EngineMonitor(lanes, policy);
            var flows = new[] { "work.test", "rest.test", "unknown.test", "mismatch.test" }.Select((name, i) =>
                new SplitRoutingSession.EngineMonitor.Flow {
                    id = Guid.NewGuid().ToString(), chains = new[] { "lane-" + (i == 3 ? 0 : i) },
                    metadata = new SplitRoutingSession.EngineMonitor.Metadata {
                        host = name, sourceIP = "192.0.2.1", destinationIP = "192.0.2.4", type = "Tun",
                        network = i == 1 ? "udp" : "tcp", destinationPort = 443
                    }
                }).ToArray();
            var batch = new SplitRoutingSession.EngineMonitor.Batch { connections = flows };
            int scans = 0;
            Func<TcpSample> sockets = () => { scans++; return new TcpSample(); };
            monitor.Reset(1, true);
            monitor.Accept(batch, sockets, true, 1);
            if (scans != 1 || monitor.FlowActivity() != null)
                throw new Exception("First sample must share one TCP scan and establish an activity baseline");
            flows[0].download = 123;
            flows[1].upload = 456;
            flows[2].download = 789;
            monitor.Accept(batch, sockets, true, 1);
            var activity = monitor.FlowActivity();
            if (!System.Text.RegularExpressions.Regex.IsMatch(activity, @"lane-0 \d+/— · lane-1 —/\d+$") ||
                activity.Contains(".test") || activity.Contains("192.0.2.") || activity.Contains("Work"))
                throw new Exception("Unexpected or private connection diagnostics: " + activity);
            var passive = new SplitRoutingSession.EngineMonitor(lanes, policy);
            if (passive.FlowActivity() != null)
                throw new Exception("Activity survived engine replacement");
            passive.Reset(1, false);
            passive.Accept(batch, sockets, false, 1);
            flows[0].download++;
            passive.Accept(batch, sockets, false, 1);
            if (!System.Text.RegularExpressions.Regex.IsMatch(passive.FlowActivity(), @"lane-0 \d+/— · lane-1 —/—$") ||
                passive.Reply(true, false)[3] != "[]")
                throw new Exception("Passive diagnostic requires recording or recorded a private flow");
            passive.Reset(2, true);
            passive.Accept(new SplitRoutingSession.EngineMonitor.Batch { connections = new[] { flows[1] } }, sockets, true, 2);
            if (scans != 1) throw new Exception("Repeated, passive or UDP rows caused an extra TCP scan");
            passive.Accept(batch, sockets, true, 2);
            if (scans != 2) throw new Exception("Recording resumed without TCP ownership");
            var snapshot = monitor.Reply(true, true);
            var json = new System.Web.Script.Serialization.JavaScriptSerializer();
            var rows = json.Deserialize<Dictionary<string, object>[]>(snapshot[3]);
            if (rows.Length != 4 || (string)rows[0]["via"] != "Work" || (string)rows[1]["via"] != "Rest" ||
                (string)rows[1]["proto"] != "udp" || (string)rows[2]["via"] != "Не подтверждён" ||
                !(bool)rows[3]["mismatch"] || snapshot[2].Contains(".test"))
                throw new Exception("Wrong observed exits or privacy boundary");
            monitor.Failed("[TCP] dial lane-0 (match DomainSuffix/work.test) 127.0.0.1:3012 --> work.test:443 error: timeout secret");
            var issue = monitor.Reply(false, true)[2];
            if (!issue.Contains("Нет ответа") || issue.Contains("secret")) throw new Exception("Unsanitized failure");
            var stale = monitor.Reply(true, false, 2);
            if (stale[2] != "null" || stale[3] != "[]") throw new Exception("Stale monitor epoch");
            monitor.Reset(2, false);
            var cleared = monitor.Reply(false, false)[2];
            if (!cleared.Contains("\"problems\":[]") || !cleared.Contains("\"other_issues\":[{") ||
                !cleared.Contains("Нет ответа") || cleared.Contains("work.test"))
                throw new Exception("Reset lost the anonymous reason behind the lifetime failure count");
            monitor.Accept(batch, sockets, true, 1);
            monitor.Failed("[TCP] dial lane-1 source --> private.test:443 error: refused");
            if (monitor.Reply(true, true)[3] != "[]" || monitor.Reply(false, false)[2].Contains(".test"))
                throw new Exception("Old traffic crossed recording generation");
            // Exercise the packaged controller without TUN, DNS, a proxy port or external routes.
            var folder = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "commutator-monitor-" + Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(folder);
            try
            {
                var invalid = Path.Combine(folder, "mihomo.exe");
                try
                {
                    using (SplitRoutingSession.VirtualAdapter.OpenMihomo(folder)) throw new Exception("Missing engine accepted");
                }
                catch (FileNotFoundException) { }
                File.WriteAllText(invalid, "wrong release");
                try
                {
                    using (SplitRoutingSession.VirtualAdapter.OpenMihomo(folder)) throw new Exception("Wrong engine accepted");
                }
                catch (InvalidDataException) { }
                File.Delete(invalid);
                var installed = AppDomain.CurrentDomain.BaseDirectory;
                var elapsed = Stopwatch.StartNew();
                using (var verified = SplitRoutingSession.VirtualAdapter.OpenMihomo(installed))
                {
                    try
                    {
                        using (File.Open(verified.Name, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
                            throw new Exception("Verified engine can be overwritten before launch");
                    }
                    catch (IOException error) { if ((error.HResult & 0xffff) != 32) throw; }
                    var checkedMs = elapsed.ElapsedMilliseconds;
                    using (var version = VpnProcess.Start(verified.Name, "-v", folder))
                    {
                        Console.WriteLine("Mihomo: verified in {0} ms, process created in {1} ms",
                            checkedMs, elapsed.ElapsedMilliseconds - checkedMs);
                        if (!version.WaitForExit(5000) || version.ExitCode != 0)
                            throw new Exception("Installed Mihomo did not return its version");
                    }
                }
                var loopback = new IndependentLoopback();
                SplitRoutingSession.VirtualAdapter.WriteWorkRoutes(folder, Array.Empty<IPv4Network>(), false);
                SplitRoutingSession.VirtualAdapter.WriteWorkDomains(folder, Array.Empty<string>(), false);
                string config = monitor.Configure(loopback.Configuration(), 53);
                System.IO.File.WriteAllText(System.IO.Path.Combine(folder, "test.json"), config);
                using (var stop = new CancellationTokenSource())
                using (var image = SplitRoutingSession.VirtualAdapter.OpenMihomo(installed))
                using (var child = VpnProcess.Start(image.Name, "-d . -f test.json", folder))
                {
                    try
                    {
                        for (int i = 0; ; ++i)
                        {
                            try { monitor.Sample(child.ProcessId, () => !child.WaitForExit(0), false, 2, stop.Token); break; }
                            catch (Exception) { if (i > 30 || child.WaitForExit(0)) throw; Thread.Sleep(100); }
                        }
                        if (!monitor.Reply(false, false)[2].Contains("\"active\":0"))
                            throw new Exception("Missing live controller result");
                        loopback.CheckDns(monitor, child, stop.Token);
                        loopback.CheckWorkRoutes(folder, monitor, child, stop.Token);
                        loopback.Check(allow => monitor.SelectLane(child.ProcessId, () => !child.WaitForExit(0),
                            "lane-0", allow, stop.Token));
                        try { monitor.SelectLane(-1, () => true, "lane-0", true, stop.Token); throw new Exception("Wrong selector PID accepted"); }
                        catch (IOException) { }
                        try { monitor.Sample(-1, () => true, false, 2, stop.Token); throw new Exception("Wrong PID accepted"); }
                        catch (System.IO.IOException) { }
                    }
                    finally
                    {
                        stop.Cancel();
                        if (!child.WaitForExit(0)) child.Terminate();
                        if (!child.WaitForExit(5000)) throw new Exception("Mihomo did not stop");
                    }
                }
            }
            finally { System.IO.Directory.Delete(folder, true); }
            Console.WriteLine("Mihomo monitor: installed engine, hash, lock, peer PID, shared IP, UDP, mismatch, privacy and reset passed.");
        }

        internal static void CheckStockCache(int starts)
        {
            var folder = Path.Combine(Path.GetTempPath(), "commutator-cache-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                var config = Path.Combine(folder, "test.json");
                var path = Path.Combine(folder, "cache.db");
                using (var verified = SplitRoutingSession.VirtualAdapter.OpenMihomo(AppDomain.CurrentDomain.BaseDirectory))
                for (int i = -1; i < starts; ++i)
                {
                    var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
                    listener.Start();
                    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                    listener.Stop();
                    File.WriteAllText(config, @"{""rules"":[""MATCH,REJECT""],""profile"":{""store-fake-ip"":true},
                        ""dns"":{""enable"":true,""listen"":""127.0.0.1:" + port + @""",""enhanced-mode"":""fake-ip"",
                        ""fake-ip-range"":""198.18.0.1/" + (i < 0 ? 28 : 15) + @""",""nameserver"":[""rcode://refused""],
                        ""default-nameserver"":[""udp://127.0.0.1:9#REJECT""]}}");
                    using (var process = VpnProcess.Start(verified.Name, "-d . -f test.json", folder))
                    using (var limit = new CancellationTokenSource(i < 0 ? 30000 : 10000))
                    {
                        Func<string, string> ask = name => {
                            var q = DnsQuestion.AddressQuery(name);
                            while (true)
                            {
                                limit.Token.ThrowIfCancellationRequested();
                                using (var client = new System.Net.Sockets.TcpClient())
                                using (limit.Token.Register(client.Close))
                                {
                                    try { client.Connect(IPAddress.Loopback, port); }
                                    catch (System.Net.Sockets.SocketException)
                                    {
                                        if (process.WaitForExit(20)) throw;
                                        continue;
                                    }
                                    var stream = client.GetStream();
                                    SplitDnsProxy.WriteFrameAsync(stream, q, limit.Token).Wait();
                                    var packet = SplitDnsProxy.ReadFrameAsync(stream, limit.Token).Result;
                                    return DnsQuestion.Read(q).ValidateResponse(q, packet).Single().ToString();
                                }
                            }
                        };
                        if (i < 0)
                        {
                            if (ask("warmup.slot.commutator.test") != "198.18.0.4") throw new Exception("Fresh pool expected");
                            using (var trial = new MihomoTrial())
                            {
                                trial.Reader.TestCycle(1, port);
                                var names = new[] { "work.test", "personal.test", "direct.test" };
                                var seen = new Dictionary<int, int>();
                                for (int j = 0; j < 42; ++j)
                                {
                                    int role = (j * 2) % 3;
                                    var query = DnsQuestion.AddressQuery("n" + j + "." + names[role]);
                                    var reply = trial.Ask(query, j % 2 == 0).GetAwaiter().GetResult();
                                    var address = DnsQuestion.Read(query).ValidateResponse(query, reply).Single();
                                    int slot = address.GetAddressBytes()[3] - 4;
                                    if (slot < 0 || slot >= 11 || slot % 3 != role ||
                                        (seen.ContainsKey(slot) && seen[slot] != role))
                                        throw new Exception("Cross-direction reuse on the stock engine.");
                                    seen[slot] = role;
                                }
                                if (!trial.Session.MihomoPublished || seen.Count < 3) throw new Exception("Cycle stopped the session.");
                                Console.WriteLine("Stock /28: 42 TCP/UDP client lookups, no cross-direction assignments.");
                            }
                        }
                        else if (ask("n" + i + ".test") != "198.18.0." + (4+i) || ask("n0.test") != "198.18.0.4")
                            throw new Exception("Stock cache lost an address or recycled it on launch " + i);
                        process.SignalStop();
                        if (!process.WaitForExit(2500) || process.ExitCode != 0) throw new Exception("Mihomo did not stop cleanly");
                    }
                    if (i < 0) { File.Delete(path); continue; }
                    string digest;
                    using (var sha = System.Security.Cryptography.SHA256.Create())
                        digest = Convert.ToBase64String(sha.ComputeHash(File.ReadAllBytes(path)));
                    var marker = "A:0:" + digest;
                    if (!SplitRoutingSession.VirtualAdapter.RestoreCheckpoint(marker, path, 0, false) ||
                        SplitRoutingSession.VirtualAdapter.RestoreCheckpoint(marker, path, 1, false) ||
                        SplitRoutingSession.VirtualAdapter.RestoreCheckpoint(marker, path, 0, true))
                        throw new Exception("Invalid cache boundary");
                    if (i + 1 == starts)
                    {
                        File.AppendAllText(path, "corruption");
                        if (SplitRoutingSession.VirtualAdapter.RestoreCheckpoint(marker, path, 0, false))
                            throw new Exception("Damaged cache accepted");
                    }
                }
            }
            finally { Directory.Delete(folder, true); }
            Console.WriteLine("Stock Mihomo: {0} starts, stable aliases, monotonic cursor and corruption fallback passed.", starts);
        }

        private static void CheckUnifiedBlockedStatus()
        {
            using (var trial = new RoutingTrial())
            {
                var settings = new RoutingDirections("rest", new[] {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test"),
                    new RoutingDirection("rest", "Напрямую", true, "direct", "") });
                File.WriteAllText(Path.Combine(trial.folder, "work.ovpn"), "");
                var started = new TaskCompletionSource<Action<DirectionHealth, DirectionHealth>>();
                var listener = new TestDns();
                var dns = new RoutingDns(listener, listener.Open);
                SplitRoutingSession session = null;
                RoutingUpdates stateUnderTest = null;
                var service = new RoutingController(trial.folder, (updates, stop, status) =>
                {
                    stateUnderTest = updates;
                    updates.DnsReady.GetAwaiter().GetResult();
                    session = new SplitRoutingSession(trial.folder,
                        new IPv4Route { InterfaceIndex = trial.Network.Physical, NextHop = 0x0100000A },
                        new IPv6Gateway(null), new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics,
                        trial.Network);
                    updates.BeginSession(session);
                    var reader = new SplitRoutingSession.VirtualAdapter(session, null) {
                        TestExchange = q => Task.FromResult(DnsQuestion.Read(q).NoData(q))
                    };
                    started.SetResult((work, rest) =>
                    {
                        if (rest == DirectionHealth.Ready && !session.MihomoPublished)
                            reader.OpenClients(updates, updates.Current, stop, () => () => { });
                        updates.Applied = updates.Current;
                        updates.Health = new Dictionary<string, DirectionHealth> { { "work", work }, { "rest", rest } };
                        status("State", new[] { "work", "", "rest", "" });
                    });
                    return Task.Delay(Timeout.Infinite, stop);
                }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: trial.Network.SetGuard, dns: dns);
                try
                {
                    service.Dispatch(settings.Fields("directions.apply.v2"));
                    service.Dispatch(new[] { "directions.start" });
                    var report = started.Task.GetAwaiter().GetResult();
                    var client = new DesktopClient(fields => service.Dispatch(fields), uri => null);
                    Func<string, string> phase = result =>
                    {
                        var reply = new System.Web.Script.Serialization.JavaScriptSerializer()
                            .Deserialize<Dictionary<string, object>>(client.Reply("{\"op\":\"poll\"}"));
                        var state = (Dictionary<string, object>)reply["state"];
                        var protection = (Dictionary<string, object>)state["protection"];
                        Equal("mihomo_independent", (string)protection["mode"]);
                        Equal(result, (string)protection["result"]);
                        return (string)state["phase"];
                    };
                    Equal("starting", phase("waiting"));
                    CheckStartupDns(dns, service, client);
                    report(DirectionHealth.Ready, DirectionHealth.Ready);
                    dns.ResolveAsync(null, DnsQuestion.AddressQuery("late.test"), false).GetAwaiter().GetResult();
                    if (dns.StartupReport(true, null).Any(line => line.Contains("late.test")))
                        throw new Exception("Stale packet changed startup data");
                    Equal("protected", phase("active"));
                    Equal("traffic|1", string.Join("|", service.Dispatch(new[] { "traffic.watch", "1" })));
                    Equal("traffic|1", string.Join("|", service.Dispatch(new[] { "traffic.clear" })));
                    Equal("traffic|0", string.Join("|", service.Dispatch(new[] { "traffic.watch", "0" })));
                    var checks = service.Dispatch(new[] { "directions.dns-check" });
                    Equal("dns-check|Проверка DNS: Работа · Mihomo · маршрут открыт. Доступность DNS при открытии не проверяется.|" +
                        "Проверка DNS: Напрямую · Mihomo · прямой DNS отдельно не проверялся.", string.Join("|", checks));
                    Equal(checks[1].Substring("Проверка DNS: ".Length),
                        service.Dispatch(new[] { "directions.check-connection", "work" }).Single());
                    stateUnderTest.Applied = new RoutingDirections("", Array.Empty<RoutingDirection>());
                    Equal("Работа · Ожидание Mihomo.", service.Dispatch(new[] { "directions.check-connection", "work" }).Single());
                    stateUnderTest.Applied = stateUnderTest.Current;
                    session.CloseClients();
                    if (service.Dispatch(new[] { "directions.dns-check" }).Skip(1).Any(s => !s.EndsWith("Ожидание Mihomo.")))
                        throw new Exception("DNS report reused a closed session");
                    Equal("blocked", phase("blocked"));
                    report(DirectionHealth.DnsUnavailable, DirectionHealth.Guarded);
                    Equal("Disconnected", service.Dispatch(new[] { "directions.desktop-status" })[2]);
                    Equal("blocked", phase("blocked"));
                    report(DirectionHealth.Guarded, DirectionHealth.Guarded);
                    Equal("blocked", phase("blocked"));
                    report(DirectionHealth.Blocked, DirectionHealth.Ready);
                    Equal("degraded", phase("partial"));
                    session.WithdrawalFailed = true;
                    Equal("error", phase("unconfirmed"));
                    var legacy = new DesktopClient(fields =>
                    {
                        var response = service.Dispatch(fields);
                        return fields[0] == "directions.desktop-status"
                            ? response.Take(response.Length - 3).ToArray() : response;
                    }, uri => null);
                    if (!legacy.Reply("{\"op\":\"poll\"}").Contains("\"mode\":\"unknown\""))
                        throw new Exception("Protection inferred for an old service");
                }
                finally { service.BeginShutdown().GetAwaiter().GetResult(); dns.StopAsync().GetAwaiter().GetResult(); }
            }
        }

        private static void CheckUnifiedHealth()
        {
            int configured = 0;
            Action<MihomoServiceRecovery.Policy> configure = policy =>
            {
                var actions = new int[6];
                System.Runtime.InteropServices.Marshal.Copy(policy.Actions, actions, 0, actions.Length);
                if (policy.Count != 3 || policy.ResetSeconds != 86400 ||
                    !actions.SequenceEqual(new[] { 1, 5000, 1, 30000, 0, 0 }) ||
                    policy.Command != IntPtr.Zero || policy.RebootMessage != IntPtr.Zero)
                    throw new Exception("Unbounded or invalid service restart policy");
                configured++;
            };
            MihomoServiceRecovery.SetIfMissing(0, configure);
            MihomoServiceRecovery.SetIfMissing(1, configure);
            if (configured != 1) throw new Exception("Existing recovery policy replaced");
            RefreshesDesktopOverviewChecks();
            CheckTunCapture();
            using (var trial = new OperatorTrial())
            {
                ReadsOpenVpnRulesAcrossReconnects(trial.Folder);
                ImportsCompatibleOpenVpnClientOptions();
                SharesOneUserAgentAcrossSubscriptions(trial.Folder);
                AuthenticatesPipeAndRecoversAfterStalledClient(trial.Folder).GetAwaiter().GetResult();
            }
            SelectsOnlyNewerWindowsReleaseAssets();
            AsksBeforeUpdatingAndUninstallingLikeTheMac();
            CheckTapEndpointConflicts();
            CheckUnifiedBlockedStatus();
            CheckMihomoMonitor();
            CheckIndependent();
            var drops = new LeakProtection.VpnDrops();
            Equal("нет записей об отказах", drops.Summary(false));
            drops.Add(17, 53, "commutator-policy");
            drops.Add(6, 443, "other");
            drops.Add(17, 23456, "unknown-removed");
            Equal("порт 53=1, прочие TCP=1, UDP=1, другие=0, из них фильтры Коммутатора=1, владелец неизвестен=1 (выборка может быть неполной)",
                drops.Summary(true));
            var restarts = new SplitRoutingSession.MihomoRestarts();
            var plan = new RoutingDirections("", Array.Empty<RoutingDirection>());
            restarts.SelectPlan(plan);
            if (!restarts.TryRestart() || !restarts.TryRestart()) throw new Exception("Missing restart budget");
            restarts.Verified(0);
            restarts.Verified(299999);
            if (restarts.TryRestart()) throw new Exception("Short recovery renewed the restart allowance");
            // A wake during the last in-flight probe invalidates its old interval.
            restarts.Interrupt();
            restarts.Verified(300000);
            restarts.Verified(599999);
            if (restarts.TryRestart()) throw new Exception("Standby credited unverified uptime");
            restarts.Verified(600000);
            if (!restarts.TryRestart() || !restarts.TryRestart() || restarts.TryRestart())
                throw new Exception("Wrong restart limit after recovery");
            restarts.SelectPlan(new RoutingDirections(plan.Fallback, plan.Items));
            if (!restarts.TryRestart()) throw new Exception("No restart for a new plan");
            using (var trial = new RoutingTrial(memory: new RoutingMemory(_ => { })))
            {
                trial.Configure(11);
                var names = new List<string>();
                var reader = new SplitRoutingSession.VirtualAdapter(trial.Session, null);
                reader.TestExchange = query =>
                {
                    var q = DnsQuestion.Read(query);
                    names.Add(q.Name);
                    if (names.Count == 1) return Task.FromResult(q.Failure(query));
                    return Task.FromResult(q.NoData(query));
                };
                int revoked = 0;
                reader.TestPublication(() => revoked++);
                if (reader.TestHealth(new[] { "lane-1" }, () => null, CancellationToken.None).GetAwaiter().GetResult() != null ||
                    revoked != 0)
                    throw new Exception("One transient DNS failure took down all Mihomo lanes");
                if (names.Count != 2 || names.Distinct().Count() != 2 || names.Any(n => !n.Contains(".lane-1.")))
                    throw new Exception("Retry must use a fresh name on the same lane");
                if (reader.ProbeRetries != 1 || !reader.ProbeDetails.Contains("lane-1 SERVFAIL за ") || !reader.ProbeDetails.Contains(" / ответ за ") ||
                    reader.ProbeDetails.Contains(".test"))
                    throw new Exception("Retry diagnostics lost the initial DNS result or exposed a name");
                var snapshots = new List<string>();
                var logging = new RoutingUpdates(plan) { Probe = snapshots.Add };
                reader.RecordCheck(logging, 1000, 100, false, false);
                if (snapshots.Count != 0) throw new Exception("Every verification wrote to the journal");
                reader.RecordCheck(logging, 900000, 300, false, false);
                reader.RecordCheck(logging, 910000, 200, false, true);
                var checkpoint = snapshots.Single();
                if (!checkpoint.Contains("проверок=2 неудачных=0 повторов DNS=2 блокировок после подключения=0") ||
                    !checkpoint.Contains("успешных проверок с повтором=2") ||
                    !checkpoint.Contains("последняя=300 средняя=200 максимум=300") ||
                    !checkpoint.Contains("начало=1/64 · циклическая выдача") || names.Count != 2)
                    throw new Exception("Wrong cumulative probe statistics: " + checkpoint);
                var day = new RoutingJournal(72);
                logging.Probe = day.Add;
                for (int i = 2; i <= 96; i++) reader.RecordCheck(logging, i * 900000L, 100, false, true);
                if (day.Snapshot().Length != 95 || names.Count != 2)
                    throw new Exception("A day of summaries exceeded the probe journal or issued DNS requests");

                var lanes = new[] { "lane-0", "lane-1" };
                int failures = 0, successes = 0;
                reader.TestExchange = query =>
                {
                    var q = DnsQuestion.Read(query);
                    if (q.Name.Contains(".lane-1."))
                    {
                        failures++;
                        return Task.FromResult(q.Failure(query));
                    }
                    successes++;
                    var answer = q.NoData(query);
                    answer[3] |= 3;
                    return Task.FromResult(answer);
                };
                var error = reader.TestHealth(lanes, () => null, CancellationToken.None).GetAwaiter().GetResult();
                if (error != "DNS · lane-1 · SERVFAIL" || failures != 2 || successes != 1 || revoked != 1)
                    throw new Exception("Failed lane masked, retried unrelated VPN or disclosed probe");
                if (!reader.ProbeDetails.StartsWith("lane-0 NXDOMAIN за ") || !reader.ProbeDetails.Contains("lane-1 SERVFAIL за "))
                    throw new Exception("Successful and failed lanes were not distinguished");
                var client = new DesktopClient(fields =>
                {
                    if (fields[0] == "directions.dns-check") return new[] { "dns-check" };
                    if (fields[0] == "profiles.list") return new[] { "profiles" };
                    throw new Exception("Unexpected report request");
                }, uri => null);
                var lines = new[] { "Mihomo · пробы DNS №1 · " + reader.ProbeDetails, "WFP · " + drops.Summary(false) };
                var copy = client.LogReport("Диагностика", lines);
                if (!lines.All(copy.Contains) || copy.Contains(".commutator.test") || copy.Contains("23456"))
                    throw new Exception("The diagnostic report lost results or included private probe details");
                var masked = client.LogReport("Диагностика", new[] { "DNS ip=203.0.113.42 ip=2001:db8::1 ip=203.0.113.42" });
                if (masked.Contains("203.0.113.42") || masked.Contains("2001:db8::1") ||
                    !masked.EndsWith("DNS ip=адрес#2 ip=адрес#1 ip=адрес#2"))
                    throw new Exception("Public diagnostic addresses must have stable aliases in the copied report");
                int calls = 0;
                reader.TestExchange = query =>
                {
                    calls++;
                    var answer = DnsQuestion.Read(query).NoData(query);
                    answer[0] ^= 1;
                    return Task.FromResult(answer);
                };
                if (reader.TestHealth(lanes, () => "TUN", CancellationToken.None).Result != "TUN" || calls != 0 ||
                    reader.ProbeDetails != null || reader.ProbeRetries != 0)
                    throw new Exception("Probed without capture");
                if (reader.TestHealth(lanes, () => null, CancellationToken.None).Result == null || calls != 2)
                    throw new Exception("Mismatched DNS was accepted or retried");
                reader.TestExchange = query => Task.FromResult(DnsQuestion.Read(query).NoData(query));
                int reads = 0;
                reader.TestPublication(() => revoked++);
                if (reader.TestHealth(lanes, () => ++reads == 1 ? null : "FakeIP", CancellationToken.None).Result != "FakeIP" ||
                    revoked != 2)
                    throw new Exception("Accepted stale DNS after route change");
                reader.TestTap(11);
                foreach (uint index in new uint[] { 11, 20, trial.Network.Physical })
                {
                    int closed = 0;
                    reader.TestPublication(() => closed++);
                    reader.TestExchange = query =>
                    {
                        trial.Network.ReusedIndex = index;
                        return Task.FromResult(DnsQuestion.Read(query).NoData(query));
                    };
                    try
                    {
                        if (reader.TestHealth(lanes, () => reader.AdapterFailure(20), CancellationToken.None)
                            .GetAwaiter().GetResult() == null || index == 20)
                            throw new Exception("Lost TUN did not end the session");
                    }
                    catch (MihomoStartupPendingException e)
                    {
                        if (index != 20 || e.Reason != MihomoStartupPendingException.TunnelLost) throw;
                    }
                    if (closed != 1 || trial.Network.ReusedIndex != index)
                        throw new Exception("Reused TAP, TUN or physical adapter accepted during a probe");
                    trial.Network.ReusedIndex = 0;
                }
                reader.TestPublication(() => revoked++);
                try
                {
                    reader.TestHealth(lanes, () => null, new CancellationToken(true)).GetAwaiter().GetResult();
                    throw new Exception("Cancelled probe accepted");
                }
                catch (OperationCanceledException) { }
                if (revoked != 3) throw new Exception("Cancelled probe retained permissions");
                var sockets = reader.TestProbeSockets(AnswerA);
                if (!sockets.Wait(10000)) throw new Exception("Probe socket did not drain");
                Console.WriteLine("Mihomo health: transient DNS, stalled socket, shared deadline, failed lane, route loss and cancellation passed.");
            }
        }

        private static void CheckUnifiedMihomoPlan()
        {
            CheckUnifiedHealth();
            Func<string[], Dictionary<string, object>> work = servers =>
                (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    physical = "fixture", device = "cmip-test", generation = 1, port = 55000,
                    probe = "unique.commutator.test",
                    lanes = new object[] {
                        new { domains = new[] { "internal.test" }, networks = new string[0], kind = "openvpn",
                            source = "client\ndev tun\nremote gateway.test 1194 udp\nremote-cert-tls server\nauth-user-pass\n<ca>\nfixture\n</ca>\n",
                            pin = "192.0.2.1", username = "fixture", password = "test-only", dns = servers },
                        new { domains = new string[0], networks = new string[0], kind = "direct", dns = new[] { "192.0.2.53" } }
                    }
                });
            try { work(new[] { "10.1.0.53" }); throw new Exception("Experimental OpenVPN converter shipped"); }
            catch (OpenVpnSessionException) { }
            if (RoutingJournal.Error(new OpenVpnSessionException("secret.test")).Contains("secret.test"))
                throw new Exception("Raw profile error in journal");
            if (SplitRoutingSession.PoolCursor(7, 0) != 56 || SplitRoutingSession.PoolCursor(8, 57) != 57 ||
                SplitRoutingSession.PoolCursor(8, 0) != 64 || SplitRoutingSession.PoolCursor(8, 56) != 64)
                throw new Exception("Unsafe upgrade, rollback or interrupted cursor write");
            try { SplitRoutingSession.PoolCursor(7, 57); throw new Exception(); }
            catch (InvalidDataException) { }
            const string sharedWg = "[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 0.0.0.0/0\nEndpoint = example.test:51820\n";
            var input = new {
                physical = "fixture", device = "cmip-test", generation = 1, port = 55000,
                probe = "unique.commutator.test",
                lanes = new object[] {
                    new { domains = new[] { "corp.test" }, networks = new[] { "10.0.0.0/8" },
                        kind = "wireguard", pin = "192.0.2.1", dns = new string[0],
                        source = sharedWg },
                    new { domains = new string[0], networks = new string[0], kind = "direct", dns = new[] { "192.0.2.53" } }
                }
            };
            var result = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", input);
            IPPrefix pool;
            var sizes = new[] { 16384, 2048, 4096, 2048, 8192, 2048, 4096, 2048 };
            for (int i = 0; i < 64; i++)
            {
                var part = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    input.physical, input.device, input.port, input.probe, input.lanes, generation = i / 8, block = i % 8
                });
                if (!IPPrefix.TryParse((string)part["pool"], out pool) ||
                    SplitRoutingSession.VirtualAdapter.PoolCapacity(i, pool) != sizes[i % 8] - 5 ||
                    !pool.Contains(SplitRoutingSession.VirtualAdapter.TunAddress(pool)) ||
                    !pool.Contains(SplitRoutingSession.VirtualAdapter.FirstAddress(pool)))
                    throw new Exception("Invalid TUN or capacity at block " + i);
            }
            var oldPool = new IPPrefix(IPAddress.Parse("198.18.192.0"), 18);
            try { SplitRoutingSession.VirtualAdapter.PoolCapacity(57, oldPool); throw new Exception("Stale pool accepted"); }
            catch (InvalidDataException) { }
            if (!IPPrefix.TryParse((string)result["pool"], out pool) ||
                SplitRoutingSession.VirtualAdapter.TunAddress(pool).ToString() != "198.19.64.1" ||
                SplitRoutingSession.VirtualAdapter.FirstAddress(pool).ToString() != "198.19.64.4" ||
                ((object[])result["checks"]).Length != 1 || ((object[])result["servers"])[0].ToString() != "192.0.2.1" ||
                !((string)result["config"]).Contains("DOMAIN-SUFFIX,corp.test,lane-0")) throw new Exception();
            // Replace the saved profile while the first lane is resolving its endpoint.
            Action replace = null;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                replace();
                return AnswerWithAddress(request, IPAddress.Parse("192.0.2.1"));
            }))
            {
                var store = new VpnProfiles(trial.folder);
                var id = store.Import("Shared", sharedWg, "0", "", "", "");
                replace = () => store.Replace(id, sharedWg.Replace("example.test", "192.0.2.2"));
                var shared = new RoutingDirections("other", new[] {
                    new RoutingDirection("first", "First", true, id, "corp.test"),
                    new RoutingDirection("other", "Other", true, id, "")
                });
                Func<string> endpoint = () => {
                    bool refused;
                    var lanes = trial.Session.GuardInputs(shared, true, out refused);
                    var plan = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                        input.physical, input.device, input.generation, input.port, input.probe, lanes
                    });
                    return ((object[])plan["servers"]).Single().ToString();
                };
                Equal("192.0.2.1", endpoint());
                Equal("192.0.2.2", endpoint());
            }
            const string workSource = "client\ndev tun\nremote gateway.test 1194 udp\nroute 10.44.0.0 255.255.0.0\n";
            var profile = OpenVpnProfile.Parse(workSource);
            if (profile.StaticDns.Length != 0 || OpenVpnProfile.Parse(workSource + "dhcp-option DNS 10.1.0.53\n").StaticDns.Length != 1)
                throw new Exception("OpenVPN DNS presence was lost");
            var unavailable = new { kind = "blocked", domains = new[] { "corp.test" }, dns = new string[0],
                networks = new[] { "10.44.0.0/16", "10.77.0.0/16" } };
            var partial = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                input.physical, input.device, input.generation, input.port, input.probe,
                lanes = new object[] { unavailable, input.lanes[1], input.lanes[0] }
            });
            var config = (string)partial["config"];
            foreach (var required in new[] { "DOMAIN-SUFFIX,corp.test,REJECT", "IP-CIDR,10.44.0.0/16,REJECT",
                "IP-CIDR,10.77.0.0/16,REJECT", "rcode://refused", "MATCH,lane-2" })
                if (!config.Contains(required)) throw new Exception("Missing " + required);
            if (config.Contains("gateway.test") || ((object[])partial["checks"]).Length != 1 ||
                ((object[])partial["servers"]).Length != 1) throw new Exception("Blocked VPN started");
            var settings = new RoutingDirections("other", new[] {
                new RoutingDirection("direct", "Direct", true, "direct", "first.corp.test"),
                new RoutingDirection("work", "Work", true, "work.ovpn", "corp.test", false),
                new RoutingDirection("other", "Other", true, "personal.conf", "")
            });
            var rules = new RoutingPolicy(settings, _ => DirectionRules.Empty);
            var blocked = new HashSet<string> { "work" };
            if (!SplitRoutingSession.BlockedName(rules, blocked, "mail.corp.test") ||
                !SplitRoutingSession.BlockedName(rules, blocked, "corp.test") ||
                SplitRoutingSession.BlockedName(rules, blocked, "first.corp.test") ||
                SplitRoutingSession.BlockedName(rules, blocked, "other.test"))
                throw new Exception("Blocked DNS bypasses direction order");
            using (var trial = new RoutingTrial())
            {
                var session = new SplitRoutingSession(trial.folder,
                    new IPv4Route { InterfaceIndex = trial.Network.Physical, NextHop = 0x0100000A },
                    new IPv6Gateway(null), Array.Empty<IPAddress>(), trial.Diagnostics, trial.Network);
                bool refused;
                var lanes = session.GuardInputs(new RoutingDirections("other", new[] {
                    new RoutingDirection("work", "Work", true, "work.ovpn", "corp.lan"),
                    new RoutingDirection("other", "Other", true, "other.ovpn", "")
                }), true, out refused);
                var plan = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    input.physical, input.device, input.generation, input.port, input.probe, lanes
                });
                if (refused || (bool)plan["direct"] || (bool)plan["local"] || ((object[])plan["checks"]).Length != 2)
                    throw new Exception("Missing physical DNS changed VPN readiness or granted a LAN exit");
                int forwarded = 0;
                var reader = new SplitRoutingSession.VirtualAdapter(session, null) {
                    TestExchange = q => { forwarded++; return Task.FromResult(AnswerA(q, "198.19.0.4")); }
                };
                reader.TestPool(0, "198.19.0.1/18");
                reader.TestAccess();
                Func<string, int> resolve = host =>
                {
                    var q = DnsQuestion.AddressQuery(host);
                    return reader.Forward(DnsQuestion.Read(q), q, CancellationToken.None).Result[3] & 15;
                };
                if (resolve("printer.lan") != 2 || resolve("app.localhost") != 0 || forwarded != 0 ||
                    resolve("mail.corp.lan") != 0 || forwarded != 1 || reader.InvalidPool)
                    throw new Exception("Missing physical DNS leaked a local name or shadowed a VPN rule");
            }
            using (var trial = new RoutingTrial())
            {
                var store = new VpnProfiles(trial.folder);
                var workId = store.Import("Work", workSource.Replace("gateway.test", "192.0.2.11"), "0", "", "", "");
                var wg = "[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\nJc = 4\nJmin = 40\nJmax = 80\nS1 = 21\nS2 = 22\nH1 = 101\nH2 = 102\nH3 = 103\nH4 = 104\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.12:51820\n";
                var otherId = store.Import("Personal", wg, "0", "", "", "");
                var state = new RoutingUpdates(new RoutingDirections("other", new[] {
                    new RoutingDirection("work", "Work", true, workId, "corp.test", false),
                    new RoutingDirection("other", "Other", true, otherId, ""),
                    new RoutingDirection("direct", "Direct", true, "direct", "direct.test")
                }));
                string log = Path.Combine(trial.folder, "synthetic.log");
                var reader = new OpenVpnRuleReader(log, profile.Networks);
                const string push = "PUSH: Received control message: 'PUSH_REPLY,";
                File.WriteAllText(log, push + "ifconfig 10.55.0.2 10.55.0.1'\nInitialization Sequence Completed\n");
                reader.Read();
                var lanes = trial.Session.TestPartialInputs(store, state, workId, reader);
                var actual = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    input.physical, input.device, input.generation, input.port, input.probe, lanes
                });
                var text = (string)actual["config"];
                if (!state.Degraded || state.Health["work"] != DirectionHealth.OtherRules ||
                    state.Health["other"] != DirectionHealth.Ready || state.Health["direct"] != DirectionHealth.Ready ||
                    text.Contains("DOMAIN-SUFFIX,corp.test,") || text.Contains("IP-CIDR,10.44.0.0/16,") ||
                    !text.Contains("amnezia-wg-option") || text.Contains("192.0.2.11") ||
                    !text.Contains("DOMAIN-SUFFIX,direct.test,lane-0") || !text.Contains("MATCH,lane-2"))
                    throw new Exception("Partial plan lost isolation");
                int revision = reader.PushRevision;
                File.AppendAllText(log, "SIGUSR1[soft,ping-restart]\n" + push +
                    "dhcp-option DNS 10.55.0.53,route 10.80.0.0 255.255.0.0,push-continuation 2'\n");
                reader.Read();
                if (reader.LastRestart != "тайм-аут keepalive") throw new Exception("Lost OpenVPN restart cause");
                if (reader.PushComplete || reader.PushedDns.Length != 0) throw new Exception("Partial PUSH published");
                File.AppendAllText(log, push + "dhcp-option DOMAIN-SEARCH pushed.test,push-continuation 1'\nInitialization Sequence Completed\n");
                reader.Read();
                lanes = trial.Session.TestPartialInputs(store, state, workId, reader);
                actual = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    input.physical, input.device, input.generation, input.port, input.probe, lanes
                });
                text = (string)actual["config"];
                if (state.Degraded || reader.PushRevision == revision || state.Health["work"] != DirectionHealth.Ready ||
                    ((object[])actual["checks"]).Length != 2 || ((object[])actual["servers"]).Length != 1 ||
                    text.Contains("192.0.2.11") || text.Contains("gateway.test")) throw new Exception("PUSH binding failed");
                foreach (var item in new[] { "DOMAIN-SUFFIX,pushed.test,lane-0", "DOMAIN-SUFFIX,corp.test,lane-0",
                    "IP-CIDR,10.80.0.0/16,lane-0", "IP-CIDR,10.44.0.0/16,lane-0", "udp://10.55.0.53:53#lane-0",
                    "Commutator TAP", "MATCH,lane-3" }) if (!text.Contains(item)) throw new Exception("Missing " + item);
                File.AppendAllText(log, "SIGUSR1[soft,restart]\n");
                reader.Read();
                if (reader.LastRestart != "перезапуск OpenVPN") throw new Exception("Lost OpenVPN restart cause");
                if (reader.PushComplete || reader.PushedDns.Length != 0) throw new Exception("Stale DNS survived reconnect");
                Console.WriteLine("OpenVPN: multipart PUSH, TAP binding, priority, partial DNS and reconnect passed.");
            }
            using (var trial = new RoutingTrial())
            {
                var tap = new SplitRoutingSession.TapPath { Index = 17, NextHop = 0x0100370a,
                    Dns = new[] { IPAddress.Parse("10.55.0.53") } };
                trial.Session.TestTapRoutes(tap);
                if (!trial.Session.TestTapReady(tap) || trial.Network.Routes.Count(r => r.Index == tap.Index && r.Prefix == 1) != 2)
                    throw new Exception("TAP half routes missing");
                var otherTap = new SplitRoutingSession.TapPath { Index = 18, NextHop = 0x0100380a,
                    Dns = new[] { IPAddress.Parse("10.56.0.53") } };
                trial.Session.TestTapRoutes(otherTap);
                if (!trial.Session.TestTapReady(tap) || !trial.Session.TestTapReady(otherTap))
                    throw new Exception("Bound /1s on different TAPs interfered");
                trial.Network.ReusedIndex = tap.Index;
                if (trial.Session.TestTapReady(tap)) throw new Exception("TAP identity changed");
                trial.Network.ReusedIndex = 0;
                trial.Network.Routes.RemoveWhere(r => r.Address.Equals(IPAddress.Parse("128.0.0.0")));
                if (trial.Session.TestTapReady(tap)) throw new Exception("Lost covering route accepted");
            }
            var updates = new RoutingUpdates(settings);
            updates.DiagnosticsRequested = () => true;
            try
            {
                ConnectivityTrace.ObserveAsync(updates, CancellationToken.None, () => {
                    throw new OpenVpnSessionException("synthetic");
                }).GetAwaiter().GetResult();
                throw new Exception("Lost failure");
            }
            catch (OpenVpnSessionException e) { Equal("synthetic", e.Message); }
            if (updates.Diagnostics.Connectivity != null) throw new Exception("Late NCSI observer");
            Console.WriteLine("Unified Mihomo: partial OpenVPN DNS, blocked rules, priority and NCSI teardown passed.");
            Console.WriteLine("Unified Mihomo: service ABI, endpoint pin, priority, TUN and boot limits passed.");
        }

        private static void CheckEndpointDiagnostics()
        {
            var lines = new List<string>();
            var updates = new RoutingUpdates(null) { Trace = lines.Add };
            int reads = 0, calls = 0;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                calls++;
                progress.Step = DnsStep.Receive;
                if (calls == 1) throw new OperationCanceledException();
                if (calls == 2) throw new System.Net.Sockets.SocketException(10013);
                var reply = (byte[])request.Clone();
                reply[2] = 0x81;
                reply[3] = (byte)(calls == 3 ? 0x82 : 0x80);
                return reply;
            }))
            {
                trial.Session.TestVpnDrops = (exe, start, end, stop, details) =>
                {
                    reads++;
                    if (start > end || exe.EndsWith("openvpn.exe")) throw new Exception("Wrong DNS window");
                    return "фильтры Коммутатора=1";
                };
                foreach (string reason in new[] { "тайм-аут", "10013", "SERVFAIL", "нет IPv4" })
                {
                    lines.Clear();
                    try
                    {
                        trial.Session.ResolveEndpoints("private.test", CancellationToken.None, startup: updates);
                        throw new Exception("Missing endpoint failure");
                    }
                    catch (VpnEndpointDnsException) { }
                    string report = string.Join(" ", lines);
                    if (!report.Contains(reason) || report.Contains("private.test") ||
                        report.Contains("фильтры Коммутатора=1") != (calls > 1) || reads != calls - 1)
                        throw new Exception("Wrong startup DNS evidence: " + report);
                    updates.DiagnosticsRequested = () => true;
                }
                if (calls != 4) throw new Exception("Extra DNS queries");
            }
        }

        private static void CheckTapEndpointConflicts()
        {
            var collision = IPAddress.Parse("10.1.0.53");
            var alternate = IPAddress.Parse("192.0.2.10");
            bool onlyCollision = false;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                var reply = AnswerWithAddress(request, collision);
                if (onlyCollision) return reply;
                reply[7] = 2;
                return reply.Concat(AnswerWithAddress(request, alternate).Skip(request.Length)).ToArray();
            }))
            {
                var store = new VpnProfiles(trial.folder);
                const string source = "client\ndev tun\nremote remote.test 1194 udp\n";
                string first = store.Import("Work", source + "dhcp-option DNS 10.1.0.53\n", "0", "", "", "");
                string second = store.Import("Other", source, "0", "", "", "");
                File.WriteAllText(Path.Combine(trial.folder, second + ".dns"), collision.ToString());
                IPv4Network[] networks;
                IPAddress[] staticDns;
                store.Prepare(first, new List<string>(), host => new[] { alternate }, out networks, out staticDns, ip => { });
                var excludedDns = new HashSet<IPAddress>(trial.Session.TapDns(first, Array.Empty<IPAddress>(), staticDns));
                if (!excludedDns.SetEquals(new[] { collision }) ||
                    !trial.Session.TapDns(first, new[] { alternate }, staticDns).SequenceEqual(new[] { alternate }) ||
                    !trial.Session.TapDns(second, Array.Empty<IPAddress>(), Array.Empty<IPAddress>()).SequenceEqual(new[] { collision }))
                    throw new Exception("Lost PUSH, profile or fallback DNS precedence during TAP setup");
                var restarting = new StartingTunnel(12, 0, "10.2.0.53");
                restarting.Endpoints.Clear();
                Func<string> prepare = () => store.Prepare(second, restarting.RuntimeDirectories,
                    host => trial.Session.ResolveEndpoints(host, CancellationToken.None, restarting, excludedDns),
                    out networks, out staticDns, ip => restarting.Endpoints.Add(ip, () => { }));
                string config = prepare();
                if (!restarting.Endpoints.Keys.SequenceEqual(new[] { alternate }) ||
                    !restarting.Hosts["remote.test"].SequenceEqual(new[] { alternate }) ||
                    !File.ReadLines(config).Where(line => line.StartsWith("remote ")).SequenceEqual(new[] { "remote 192.0.2.10 1194 udp4" }))
                    throw new Exception("OpenVPN pinned, cached or wrote the DNS address of a TAP");
                onlyCollision = true;
                restarting.Endpoints.Clear();
                restarting.Hosts.Clear();
                Reject(() => prepare());
                Reject(() => trial.Session.ReserveTapEndpoint("test.exe", restarting, collision, excludedDns));
                if (restarting.Endpoints.Count != 0 || restarting.Hosts.Count != 0 || restarting.RuntimeDirectories.Count != 1)
                    throw new Exception("A conflicting OpenVPN endpoint reached transport or runtime setup");

                // Only the fresh PUSH revealed a conflict. The old process must
                // finish before rebuilding remote lines with the safe address.
                onlyCollision = false;
                var plan = new RoutingDirections("", Array.Empty<RoutingDirection>());
                var state = new RoutingUpdates(plan);
                int runs = 0;
                state.Restarts.Run(state, CancellationToken.None, null, (updates, stop, report) =>
                {
                    excludedDns = updates.Restarts.ExcludedTapDns;
                    if (++runs == 2) throw new VpnEndpointRoutePendingException();
                    string path = prepare();
                    if (runs == 1)
                    {
                        if (restarting.Endpoints.Count != 2) throw new Exception("Missing original remote");
                        excludedDns.Add(collision);
                        try { SplitRoutingSession.CheckTapEndpoints(new[] { restarting }, excludedDns); }
                        finally { restarting.Endpoints.Clear(); restarting.Hosts.Clear(); }
                        throw new Exception("Late PUSH did not reject the original config");
                    }
                    if (!restarting.Endpoints.Keys.SequenceEqual(new[] { alternate }) ||
                        !restarting.Hosts["remote.test"].SequenceEqual(new[] { alternate }) ||
                        !File.ReadLines(path).Where(line => line.StartsWith("remote ")).SequenceEqual(new[] { "remote 192.0.2.10 1194 udp4" }))
                        throw new Exception("Late PUSH conflict survived a guarded restart");
                    return Task.FromResult(0);
                }).GetAwaiter().GetResult();
                if (runs != 3) throw new Exception("Missing retry after transient route failure");
                restarting.Endpoints.Add(collision, () => { });
                var fixedServer = new StartingTunnel(13, 0, "10.1.0.53");
                fixedServer.Endpoints.Add(collision, () => { });
                try
                {
                    SplitRoutingSession.CheckTapEndpoints(new[] { restarting, fixedServer }, excludedDns);
                    throw new Exception("Retried a group without an alternative for every TAP");
                }
                catch (MihomoPlanException) { }
                state.Restarts.SelectPlan(new RoutingDirections(plan.Fallback, plan.Items));
                if (state.Restarts.ExcludedTapDns.Count != 0) throw new Exception("Reused TAP exclusion after edit");
            }
            var replacement = IPAddress.Parse("192.0.2.9");
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
                MixedEndpointAnswer(request, replacement)))
                if (!trial.Session.ResolveEndpoints("changed.test", CancellationToken.None).Single().Equals(replacement))
                    throw new Exception("Startup lost the first IPv4 answer in a mixed response");
            CheckEndpointDiagnostics();
            bool retried = false;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                var answer = AnswerWithAddress(request, replacement);
                if (tcp) { retried = true; answer[13] ^= 1; }
                else answer[2] |= 2;
                return answer;
            }))
            {
                try { trial.Session.ResolveEndpoints("changed.test", CancellationToken.None); throw new Exception("Wrong TCP DNS name accepted"); }
                catch (VpnEndpointDnsException) { if (!retried) throw; }
            }
        }
    }
}
