using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        private Dictionary<string, RoutingDirection> monitorRoutes = new Dictionary<string, RoutingDirection>();

        internal EngineMonitor MonitorSource
        {
            get { var reader = unified; return reader == null ? null : reader.Telemetry; }
        }

        internal sealed partial class VirtualAdapter
        {
            internal EngineMonitor Telemetry;
            private void EnableMonitor()
            {
                Telemetry = new EngineMonitor(owner.monitorRoutes, owner.policy);
                unifiedPlan = Telemetry.Configure(unifiedPlan, dnsPort);
            }

            internal void SampleMonitor(bool record, int epoch, bool diagnostics)
            {
                var child = process;
                if (child != null && Telemetry != null && Alive)
                    Telemetry.Sample(child.ProcessId, () => !child.WaitForExit(0), record, epoch, lifetime.Token, diagnostics);
            }

            internal void ObserveWarnings()
            {
                var child = process;
                if (child != null && Telemetry != null && Alive)
                    Telemetry.ObserveWarnings(child.ProcessId, () => !child.WaitForExit(0), lifetime.Token);
            }
        }

        internal void RefreshMonitor(bool record, int epoch, bool diagnostics)
        {
            var reader = unified;
            if (reader != null) reader.SampleMonitor(record, epoch, diagnostics);
        }

        internal void ObserveWarnings()
        {
            // A concurrent engine shutdown must not prevent reading the journal.
            var reader = unified;
            try { if (reader != null) reader.ObserveWarnings(); }
            catch (Exception) { }
        }

        // One generation only. No raw controller response, token or warning is
        // ever sent to the desktop, to a report, or persisted as traffic history.
        internal sealed class EngineMonitor
        {
            private readonly Dictionary<string, RoutingDirection> routes;
            private volatile RoutingPolicy policy;
            internal void UpdatePolicy(RoutingPolicy next) { policy = next; }
            private readonly object sync = new object();
            private readonly string generation = Guid.NewGuid().ToString("N");
            private readonly List<Row> history = new List<Row>();
            private readonly List<Problem> problems = new List<Problem>();
            private readonly List<DialGroup> dialGroups = new List<DialGroup>();
            private readonly byte[] domainKey = new byte[32];
            private int directDnsIssue;
            internal bool TakeDirectDnsIssue() { return Interlocked.Exchange(ref directDnsIssue, 0) != 0; }
            private Dictionary<string, long[]> previous = new Dictionary<string, long[]>();
            private readonly Dictionary<string, int> observed = new Dictionary<string, int>();
            private readonly Dictionary<string, int> failures = new Dictionary<string, int>();
            private readonly Dictionary<string, long> lastIncoming = new Dictionary<string, long>();
            private readonly Dictionary<string, long> lastOutgoing = new Dictionary<string, long>();
            private long lastTicks, lastDown, lastUp, stamp;
            private int epoch = -1;
            private CancellationTokenSource warningStream;
            private bool recording;
            private bool includeActive;
            private volatile bool listening;
            private string token;
            internal int Port { get; private set; }
            private object snapshot;

            internal EngineMonitor(Dictionary<string, RoutingDirection> routes, RoutingPolicy policy)
            {
                this.routes = new Dictionary<string, RoutingDirection>(routes);
                this.policy = policy;
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(domainKey);
            }

            internal string Configure(string config, int dns)
            {
                // Both ports are guarded by WFP before the child starts. Port
                // reservation alone would not authenticate a replacement listener.
                do
                {
                    var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
                    try { listener.Start(); Port = ((IPEndPoint)listener.LocalEndpoint).Port; }
                    finally { listener.Stop(); }
                } while (Port == dns);
                var secret = new byte[32];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(secret);
                token = Convert.ToBase64String(secret);
                const string empty = "\"external-controller\":\"\"";
                if (config.IndexOf(empty, StringComparison.Ordinal) < 0 ||
                    config.IndexOf(empty, StringComparison.Ordinal) != config.LastIndexOf(empty, StringComparison.Ordinal) ||
                    config.Contains("\"secret\":")) throw new InvalidDataException();
                return config.Replace(empty, "\"external-controller\":\"127.0.0.1:" + Port + "\",\"secret\":\"" + token + "\"");
            }

            // No proxy discovery, redirects, externally supplied path or host.
            private Stream Open(TcpClient client, int pid, Func<bool> alive, bool warnings,
                string method = "GET", string target = null, string body = null)
            {
                client.Connect(IPAddress.Loopback, Port);
                int local = ((IPEndPoint)client.Client.LocalEndPoint).Port;
                if (!SystemTraffic.EnginePeer(pid, Port, local) || !alive()) throw new IOException();
                var stream = client.GetStream();
                string path = target ?? (warnings ? "/logs?level=warning" : "/connections");
                var bytes = Encoding.ASCII.GetBytes(method + " " + path + " HTTP/1.0\r\nHost: 127.0.0.1:" + Port +
                    "\r\nAuthorization: Bearer " + token + "\r\nConnection: close\r\n" +
                    (body == null ? "" : "Content-Type: application/json\r\nContent-Length: " + body.Length + "\r\n") +
                    "\r\n" + body);
                stream.Write(bytes, 0, bytes.Length);
                return stream;
            }

            private static void Header(StreamReader input, string expected = "200")
            {
                string status = input.ReadLine();
                if (status == null || (!status.StartsWith("HTTP/1.0 " + expected + " ") && !status.StartsWith("HTTP/1.1 " + expected + " ")))
                    throw new InvalidDataException();
                for (int i = 0; i < 64; i++)
                {
                    string line = input.ReadLine();
                    if (line == "") return;
                    if (line == null || line.StartsWith("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException();
                }
                throw new InvalidDataException();
            }

            private static JavaScriptSerializer Json()
            {
                return new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024, RecursionLimit = 24 };
            }

            private static Batch ReadBatch(StreamReader input) { return ReadJson<Batch>(input); }

            private static T ReadJson<T>(StreamReader input)
            {
                Header(input);
                var buf = new char[16384];
                var text = new StringBuilder();
                int n;
                while ((n = input.Read(buf, 0, buf.Length)) != 0)
                {
                    if (text.Length + n > 4194304) throw new InvalidDataException();
                    text.Append(buf, 0, n);
                }
                return Json().Deserialize<T>(text.ToString());
            }

            // Only the private TXT probe uses #lane-N directly. Client DNS uses
            // #guard-lane-N, even when both ultimately select the same adapter.
            internal static string ProbeTransfer(Batch batch, string lane, int port, int bytes,
                DateTime since, DateTime until)
            {
                if (batch == null) return "нет снимка Mihomo";
                Flow match = null;
                foreach (var flow in batch.connections ?? Array.Empty<Flow>())
                {
                    var m = flow == null ? null : flow.metadata;
                    DateTimeOffset start;
                    if (m == null || m.type != "Inner" || m.network != "udp" || m.destinationPort != port ||
                        m.specialProxy != lane || flow.chains == null || flow.chains.Length != 1 || flow.chains[0] != lane ||
                        !DateTimeOffset.TryParse(flow.start, CultureInfo.InvariantCulture, DateTimeStyles.None, out start) ||
                        start.UtcDateTime < since || start.UtcDateTime > until) continue;
                    if (match != null || (flow.upload != 0 && flow.upload != bytes) || flow.download < 0)
                        return "неоднозначный выход UDP";
                    match = flow;
                }
                return match == null ? "выход UDP не замечен" :
                    "выход UDP · отправлено=" + match.upload + " Б · получено=" + match.download + " Б";
            }

            internal Batch ProbeSnapshot(VpnProcess child, CancellationToken stop)
            {
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                using (stop.Register(client.Close))
                using (var input = new StreamReader(Open(client, child.ProcessId, () => !child.WaitForExit(0), false), Encoding.UTF8))
                {
                    var batch = ReadBatch(input);
                    return stop.IsCancellationRequested || child.WaitForExit(0) ? null : batch;
                }
            }

            private sealed class RuleProviders
            {
                public Dictionary<string, Provider> providers { get; set; }
            }
            private sealed class Provider
            {
                public int? ruleCount { get; set; }
            }

            internal static bool ChangedDestination(Metadata metadata, IPv4Network[] before, IPv4Network[] after)
            {
                if (metadata == null) throw new InvalidDataException();
                if (metadata.type == "Inner") return false;
                foreach (var value in new[] { metadata.destinationIP, metadata.remoteDestination })
                {
                    IPAddress address;
                    if (!IPAddress.TryParse(value, out address) || address.AddressFamily != AddressFamily.InterNetwork) continue;
                    uint ip = IPv4Network.Number(address);
                    if (before.Any(n => n.Contains(ip)) != after.Any(n => n.Contains(ip))) return true;
                }
                return false;
            }

            internal void VerifyWorkRoutes(VpnProcess child, int count, CancellationToken stop, int domains = 0)
            {
                Func<bool> alive = () => !child.WaitForExit(0);
                int pid = child.ProcessId;
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                using (stop.Register(client.Close))
                using (var input = new StreamReader(Open(client, pid, alive, false, "GET", "/providers/rules"), Encoding.UTF8))
                {
                    Provider provider;
                    var result = ReadJson<RuleProviders>(input);
                    if (result == null || result.providers == null ||
                        !result.providers.TryGetValue("work-routes", out provider) || provider == null ||
                        provider.ruleCount != count ||
                        !result.providers.TryGetValue("work-domains", out provider) || provider == null ||
                        provider.ruleCount != domains) throw new InvalidDataException();
                }
                stop.ThrowIfCancellationRequested();
                if (!alive()) throw new IOException();
            }

            internal void UpdateWorkRoutes(VpnProcess child, IPv4Network[] before, IPv4Network[] after,
                CancellationToken stop, Func<string, bool> moved = null, int domains = 0)
            {
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
                {
                    deadline.CancelAfter(5000);
                    Func<bool> alive = () => !child.WaitForExit(0);
                    int pid = child.ProcessId;
                    if (moved != null)
                        Change(pid, alive, deadline.Token, "PUT", "/providers/rules/work-domains", null);
                    if (!new HashSet<IPv4Network>(before).SetEquals(after))
                        Change(pid, alive, deadline.Token, "PUT", "/providers/rules/work-routes", null);
                    VerifyWorkRoutes(child, after.Length, deadline.Token, domains);
                    // Clear cached upstream replies only. FakeIP leases stay valid.
                    if (moved != null) Change(pid, alive, deadline.Token, "POST", "/cache/dns/flush", null);
                    var batch = ProbeSnapshot(child, deadline.Token);
                    if (batch == null) throw new IOException();
                    foreach (var flow in batch.connections ?? Array.Empty<Flow>())
                        if (ChangedDestination(flow.metadata, before, after) ||
                            (moved != null && flow.metadata.type != "Inner" && !String.IsNullOrEmpty(flow.metadata.host) &&
                                moved(flow.metadata.host.TrimEnd('.').ToLowerInvariant())))
                            CloseFlow(pid, alive, deadline.Token, flow);
                    deadline.Token.ThrowIfCancellationRequested();
                    if (!alive()) throw new IOException();
                }
            }

            private void Change(int pid, Func<bool> alive, CancellationToken stop, string method, string path, string body)
            {
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                using (stop.Register(client.Close))
                using (var input = new StreamReader(Open(client, pid, alive, false, method, path, body), Encoding.ASCII))
                    Header(input, "204");
            }

            private void CloseFlow(int pid, Func<bool> alive, CancellationToken stop, Flow flow)
            {
                Guid id;
                if (!Guid.TryParseExact(flow.id, "D", out id)) throw new InvalidDataException();
                Change(pid, alive, stop, "DELETE", "/connections/" + id.ToString("D"), null);
            }

            // Only generated selector names and validated connection UUIDs can
            // reach the controller. Never reset unrelated TCP or UDP sessions.
            internal void SelectLane(int pid, Func<bool> alive, string lane, bool allow, CancellationToken stop)
            {
                if (!Regex.IsMatch(lane, @"\Alane-[0-9]{1,3}\z")) throw new InvalidDataException();
                string group = "guard-" + lane;
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
                {
                    deadline.CancelAfter(3000);
                    Change(pid, alive, deadline.Token, "PUT", "/proxies/" + group, "{\"name\":\"" + (allow ? lane : "REJECT") + "\"}");
                    if (!allow)
                    {
                        Batch batch;
                        using (var client = new TcpClient(AddressFamily.InterNetwork))
                        using (deadline.Token.Register(client.Close))
                        using (var input = new StreamReader(Open(client, pid, alive, false), Encoding.UTF8))
                            batch = ReadBatch(input);
                        foreach (var flow in batch.connections ?? Array.Empty<Flow>())
                        {
                            if (flow.chains == null || !flow.chains.Contains(group)) continue;
                            CloseFlow(pid, alive, deadline.Token, flow);
                        }
                    }
                    deadline.Token.ThrowIfCancellationRequested();
                    if (!alive()) throw new IOException();
                }
            }

            // /logs carries dial failures even when nobody needs connection samples.
            internal void ObserveWarnings(int pid, Func<bool> alive, CancellationToken stop)
            {
                lock (sync)
                {
                    if (warningStream == null)
                    {
                        var stream = CancellationTokenSource.CreateLinkedTokenSource(stop);
                        warningStream = stream;
                        Task.Run(() => Warnings(pid, alive, stream));
                    }
                    // Bound the synchronous reader even when the desktop goes away.
                    warningStream.CancelAfter(5000);
                }
            }

            internal void Sample(int pid, Func<bool> alive, bool record, int version, CancellationToken stop, bool diagnostics = true)
            {
                lock (sync)
                {
                    if (version < epoch) return;
                    if (version != epoch || recording != record) Reset(version, record);
                }
                if (diagnostics) ObserveWarnings(pid, alive, stop);
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                using (deadline.Token.Register(client.Close))
                {
                    deadline.CancelAfter(1250);
                    using (var input = new StreamReader(Open(client, pid, alive, false), Encoding.UTF8))
                    {
                        var data = ReadBatch(input);
                        deadline.Token.ThrowIfCancellationRequested();
                        if (!alive()) throw new IOException();
                        Accept(data, SystemTraffic.Connections, record, version);
                    }
                }
            }

            private void Warnings(int pid, Func<bool> alive, CancellationTokenSource stream)
            {
                var stop = stream.Token;
                try
                {
                    using (var client = new TcpClient(AddressFamily.InterNetwork))
                    using (stop.Register(client.Close))
                    using (var input = new StreamReader(Open(client, pid, alive, true), Encoding.UTF8))
                    {
                        // Mihomo flushes the HTTP headers with its first event.
                        Header(input);
                        listening = true;
                        string line;
                        while (!stop.IsCancellationRequested && (line = input.ReadLine()) != null)
                        {
                            if (line.Length > 16384) continue;
                            var ev = Json().Deserialize<Warning>(line);
                            if (ev != null && ev.payload != null) Failed(ev.payload);
                        }
                    }
                }
                catch (Exception) { /* Observability must never restart a tunnel. */ }
                finally
                {
                    lock (sync) { listening = false; warningStream = null; }
                    stream.Dispose();
                }
            }

            private sealed class Warning { public string payload { get; set; } }
            internal sealed class Batch
            {
                public long downloadTotal { get; set; }
                public long uploadTotal { get; set; }
                public Flow[] connections { get; set; }
            }
            internal sealed class Flow
            {
                public string start { get; set; }
                public string id { get; set; }
                public Metadata metadata { get; set; }
                public string[] chains { get; set; }
                public long download { get; set; }
                public long upload { get; set; }
                public string rule { get; set; }
            }
            internal sealed class Metadata
            {
                public string specialProxy { get; set; }
                public string network { get; set; }
                public string type { get; set; }
                public string host { get; set; }
                public string sourceIP { get; set; }
                public string destinationIP { get; set; }
                public string remoteDestination { get; set; }
                public int sourcePort { get; set; }
                public int destinationPort { get; set; }
            }

            private sealed class Row
            {
                public string id, time, app, address, port, proto, name, via, planned, fake, rule;
                public string name_source = "mihomo";
                public double stamp;
                public bool component, system, mismatch;

                // Published rows never change. Keep the encoding on the row so clearing
                // or trimming history also releases it. Status-only polls never need it.
                private volatile string encoded;
                internal string Encode(JavaScriptSerializer json)
                {
                    return encoded ?? (encoded = json.Serialize(this));
                }
            }

            private sealed class Problem
            {
                public string lane, reason, host, time;
                public int count;
            }

            private static string Host(string value)
            {
                if (String.IsNullOrEmpty(value) || value.Length > 253 ||
                    !Regex.IsMatch(value, @"\A[A-Za-z0-9._-]+\z")) return "";
                return value.TrimEnd('.').ToLowerInvariant();
            }

            private static readonly Regex Dial = new Regex(
                @"\A\[(TCP|UDP)\] dial (?:guard-)?(lane-[0-9]+) [^\r\n]*? --> (\S*):\d+ error: (.+)",
                RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(25));

            private const string DnsTimeout = "DNS · тайм-аут";
            private const string DnsDenied = "DNS · доступ запрещён";
            private static string DialReason(string error, out bool resolverFailure)
            {
                // Only classify explicit evidence. Mihomo 1.19.35 reports both
                // NXDOMAIN and a successful empty answer as "couldn't find ip".
                resolverFailure = error.Contains("all dns requests failed") ||
                    error.StartsWith("lookup ", StringComparison.Ordinal) || error.Contains("resolve failed");
                // Nested lookups explain the dial failure, but need not have used
                // the ordinary network resolver observed by the WFP diagnostics.
                bool dns = resolverFailure || error.Contains(": lookup ");
                bool denied = error.Contains("permission denied") || error.Contains("access is denied") ||
                    error.Contains("forbidden by its access permissions") || error.Contains("wsaeacces");
                bool timeout = error == "timeout" || error.StartsWith("timeout ", StringComparison.Ordinal) ||
                    error.EndsWith(" timeout", StringComparison.Ordinal) || error.Contains("deadline exceeded") ||
                    error.Contains("timed out");
                // Match the explicit error, never a hostname suffix or a TCP refusal.
                bool dnsCode = dns || error.Contains("server failure: ");
                int separator = error.LastIndexOf(": ", StringComparison.Ordinal);
                string code = dnsCode && separator >= 0 ? error.Substring(separator + 2) : error;
                if (code == "servfail") return "DNS · ошибка сервера (SERVFAIL)";
                if (dnsCode && code == "refused") return "DNS · запрос отклонён (REFUSED)";
                if (code == "nxdomain") return "DNS · NXDOMAIN";
                if (code == "nodata") return "DNS · NODATA";
                if (code == "no such host") return "DNS · имя не найдено";
                if (error.Contains("couldn't find ip")) return "DNS · нет IP-адреса";
                if (denied) return dns ? DnsDenied : "Доступ запрещён";
                if (timeout) return dns ? DnsTimeout : "Нет ответа";
                if (error.Contains("connection refused") || error.Contains("actively refused") || error == "refused")
                    return dns ? "DNS · соединение отклонено" : "Соединение отклонено";
                return dns ? "DNS · причина не уточнена" : "Не удалось подключиться";
            }

            private sealed class DomainCount
            {
                internal int Number, Count = 1;
            }

            // Independent of per-site recording. A repeat is another warning for
            // the same name, lane and reason, regardless of protocol or port.
            private sealed class DialGroup
            {
                internal string Lane, Reason;
                internal DateTime First, Last;
                internal int Tcp, Udp;
                internal Dictionary<ulong, DomainCount> Domains;
                internal int Repeats;
                internal int Unattributed { get { return Tcp + Udp - Domains.Count - Repeats; } }

                // Only expose group-local ordinals. Share the cached breakdown
                // between the journal and monitor until a repeat changes it.
                private string byDomain = "";
                internal string ByDomain
                {
                    get
                    {
                        if (byDomain == null)
                            byDomain = string.Join(",", Domains.Values.Where(d => d.Count > 1)
                                .OrderByDescending(d => d.Count).ThenBy(d => d.Number).Take(8)
                                .Select(d => string.Format(CultureInfo.InvariantCulture, "{0}:{1}", d.Number, d.Count)));
                        return byDomain;
                    }
                }

                internal void ObserveDomain(string target, byte[] key)
                {
                    if (target.EndsWith(".", StringComparison.Ordinal))
                        target = target.Substring(0, target.Length - 1);
                    IPAddress ip;
                    if (target.Length > 253 || !Regex.IsMatch(target, @"\A[A-Za-z0-9.-]+\z") ||
                        !target.Any(Char.IsLetter) || IPAddress.TryParse(target, out ip) ||
                        target.Split('.').Any(part => part.Length == 0 || part.Length > 63 ||
                            part[0] == '-' || part[part.Length - 1] == '-')) return;

                    // Store only non-exported fingerprints keyed to this engine generation.
                    ulong id;
                    using (var hash = new HMACSHA256(key))
                        id = BitConverter.ToUInt64(hash.ComputeHash(Encoding.ASCII.GetBytes(target.ToLowerInvariant())), 0);
                    DomainCount domain;
                    if (Domains.TryGetValue(id, out domain))
                    {
                        domain.Count++;
                        Repeats++;
                        byDomain = null;
                    }
                    else if (Domains.Count < 1024)
                        Domains.Add(id, new DomainCount { Number = Domains.Count + 1 });
                }
            }

            internal string[] DialReport(int session)
            {
                lock (sync)
                    return dialGroups.Select(g => g.Last.ToString("yyyy-MM-dd HH:mm:ss.fff' UTC '", CultureInfo.InvariantCulture) +
                        "Сеанс " + session + " · Подключения Mihomo · " + g.Lane + " · " + g.Reason +
                        " · предупреждений TCP=" + g.Tcp + " UDP=" + g.Udp +
                        " · первое=" + g.First.ToString("yyyy-MM-dd HH:mm:ss.fff' UTC'", CultureInfo.InvariantCulture) +
                        (g.Domains == null ? "" : " · доменов=" + g.Domains.Count +
                            " · повторов=" + g.Repeats + " · неучтено=" + g.Unattributed +
                            (g.ByDomain.Length == 0 ? "" : " · по-доменам=" + g.ByDomain))).ToArray();
            }

            internal void Failed(string message)
            {
                var match = Dial.Match(message);
                if (!match.Success) return;
                string lane = match.Groups[2].Value;
                RoutingDirection route;
                if (!routes.TryGetValue(lane, out route)) return;
                bool resolverFailure;
                string reason = DialReason(match.Groups[4].Value.Trim().ToLowerInvariant(), out resolverFailure);
                if (resolverFailure && (route == null || route.Profile == RoutingDirections.Direct) &&
                    (reason == DnsTimeout || reason == DnsDenied))
                    Interlocked.Exchange(ref directDnsIssue, 1);
                lock (sync)
                {
                    var now = DateTime.UtcNow;
                    var group = dialGroups.FirstOrDefault(g => g.Lane == lane && g.Reason == reason);
                    if (group != null) dialGroups.Remove(group);
                    else group = new DialGroup { Lane = lane, Reason = reason, First = now,
                        Domains = reason.StartsWith("DNS · ", StringComparison.Ordinal) ? new Dictionary<ulong, DomainCount>() : null };
                    group.Last = now;
                    if (match.Groups[1].Value == "TCP") group.Tcp++; else group.Udp++;
                    if (group.Domains != null) group.ObserveDomain(match.Groups[3].Value, domainKey);
                    dialGroups.Insert(0, group);
                    if (dialGroups.Count > 24) dialGroups.RemoveAt(24);
                    string host = recording ? Host(match.Groups[3].Value) : "";
                    int count;
                    failures.TryGetValue(lane, out count);
                    failures[lane] = count + 1;
                    var item = problems.FirstOrDefault(x => x.lane == Label(lane) && x.reason == reason && x.host == host);
                    if (item != null) problems.Remove(item);
                    else item = new Problem { lane = Label(lane), reason = reason, host = host };
                    item.count++;
                    item.time = now.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
                    problems.Insert(0, item);
                    if (problems.Count > 24) problems.RemoveAt(24);
                }
            }

            private string Label(string key)
            {
                RoutingDirection dir;
                if (key == null || !routes.TryGetValue(key, out dir)) return "Не подтверждён";
                if (dir == null) return "Напрямую";
                // The Rust plan can deduplicate multiple directions on one profile.
                if (dir.Profile != RoutingDirections.Direct &&
                    routes.Values.Distinct().Count(d => d != null && String.Equals(d.Profile, dir.Profile, StringComparison.OrdinalIgnoreCase)) != 1)
                    return "Общий выход";
                return dir.Name;
            }

            private static IPAddress Destination(Metadata metadata)
            {
                IPAddress ip;
                // A proxy peer may differ from the requested destination.
                return IPAddress.TryParse(metadata.destinationIP, out ip) && ip.AddressFamily == AddressFamily.InterNetwork &&
                    IsUnicast(ip) && !ip.ToString().StartsWith("198.18.") && !ip.ToString().StartsWith("198.19.") ? ip : null;
            }

            internal void Accept(Batch batch, Func<TcpSample> sockets, bool record, int version)
            {
                if (batch == null || batch.downloadTotal < 0 || batch.uploadTotal < 0)
                    throw new InvalidDataException();
                var now = DateTimeOffset.UtcNow;
                var clock = Stopwatch.GetTimestamp();
                var current = new Dictionary<string, long[]>();
                var totals = routes.Keys.ToDictionary(k => k, k => new long[3]);
                ILookup<Tuple<IPAddress, int, int>, TrafficConnection> owners = null;
                var fresh = new List<Row>();
                var apps = new Dictionary<int, TrafficOwner>();
                var added = new List<string>();
                int unknown = 0;
                // The packaged engine returns null when no trackers are active.
                foreach (var flow in batch.connections ?? new Flow[0])
                {
                    if (flow == null || flow.metadata == null || flow.download < 0 || flow.upload < 0) continue;
                    var m = flow.metadata;
                    Guid uuid;
                    if (!Guid.TryParse(flow.id, out uuid) || current.ContainsKey(flow.id) ||
                        !String.Equals(m.type, "tun", StringComparison.OrdinalIgnoreCase) ||
                        (m.network != "tcp" && m.network != "udp") || m.destinationPort < 1 || m.destinationPort > 65535) continue;
                    var chain = (flow.chains ?? new string[0]).Where(c => c != null && routes.ContainsKey(c)).Distinct().ToArray();
                    string key = chain.Length == 1 ? chain[0] : null;
                    long[] old;
                    bool seen = previous.TryGetValue(flow.id, out old);
                    current[flow.id] = new[] { flow.download, flow.upload };
                    if (key != null)
                    {
                        var sum = totals[key];
                        sum[0]++;
                        sum[1] += Math.Max(0, flow.download - (seen ? old[0] : 0));
                        sum[2] += Math.Max(0, flow.upload - (seen ? old[1] : 0));
                        if (!seen) added.Add(key);
                    }
                    else unknown++;
                    if (!record || (seen && !includeActive) || fresh.Count >= SystemTraffic.HistoryLimit) continue;
                    var target = Destination(m);
                    string name = Host(m.host);
                    bool system = false;
                    string app = "Не определено", fake = "";
                    IPAddress local;
                    if (m.network == "tcp" && IPAddress.TryParse(m.sourceIP, out local))
                    {
                        if (owners == null) owners = sockets().Rows.Where(c => c.Established)
                            .ToLookup(c => Tuple.Create(c.Local, c.LocalPort, c.Port));
                        var matches = owners[Tuple.Create(local, m.sourcePort, m.destinationPort)].Take(2).ToArray();
                        if (matches.Length == 1)
                        {
                            var socket = matches[0];
                            TrafficOwner found;
                            if (!apps.TryGetValue(socket.Pid, out found)) apps[socket.Pid] = found = SystemTraffic.Owner(socket.Pid);
                            if (!String.IsNullOrEmpty(found.App)) app = found.App;
                            system = found.System;
                            if (socket.Remote.ToString().StartsWith("198.18.") || socket.Remote.ToString().StartsWith("198.19."))
                                fake = socket.Remote.ToString();
                        }
                    }
                    var expected = policy == null ? null : target != null ? policy.ForAddress(target, name == "" ? null : name)
                        : name != "" ? policy.ForName(name) : null;
                    string planned = policy == null || (name == "" && target == null) ? "" :
                        expected == null ? "Напрямую" : expected.Name;
                    if (target == null && planned != "") planned += " (только домен)";
                    string label = Label(key);
                    fresh.Add(new Row {
                        id = uuid.ToString("N"), stamp = now.ToUnixTimeMilliseconds() / 1000.0,
                        time = now.LocalDateTime.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
                        app = app, address = target == null ? "" : target.ToString(), fake = fake,
                        proto = m.network, port = m.destinationPort.ToString(CultureInfo.InvariantCulture),
                        name = name, via = label, planned = planned, component = false, system = system,
                        // Without the destination, a higher-priority CIDR match is unknowable.
                        mismatch = target != null && key != null && planned.Length != 0 && label != "Общий выход" && planned != label,
                        rule = flow.rule == "Match" ? "Остальной трафик" : flow.rule == "DomainSuffix" ? "Домен" :
                            flow.rule == "IPCIDR" ? "Сеть" : "Правило движка"
                    });
                }
                lock (sync)
                {
                    if (version != epoch) return;
                    double seconds = (clock - lastTicks) / (double)Stopwatch.Frequency;
                    bool valid = lastTicks != 0 && seconds > 0 && FreshSample(seconds * 1000) &&
                        batch.downloadTotal >= lastDown && batch.uploadTotal >= lastUp;
                    foreach (var key in added) observed[key] = (observed.ContainsKey(key) ? observed[key] : 0) + 1;
                    stamp = now.ToUnixTimeMilliseconds();
                    if (!valid)
                    {
                        lastIncoming.Clear();
                        lastOutgoing.Clear();
                    }
                    else
                        foreach (var lane in totals)
                        {
                            if (lane.Value[1] > 0) lastIncoming[lane.Key] = clock;
                            if (lane.Value[2] > 0) lastOutgoing[lane.Key] = clock;
                        }
                    snapshot = new {
                        generation, stamp, valid, unknown, active = current.Count,
                        down = valid ? (batch.downloadTotal - lastDown) / seconds : 0,
                        up = valid ? (batch.uploadTotal - lastUp) / seconds : 0,
                        lanes = totals.Select(pair => new {
                            name = Label(pair.Key), active = pair.Value[0],
                            down = valid ? pair.Value[1] / seconds : 0, up = valid ? pair.Value[2] / seconds : 0,
                            seen = observed.ContainsKey(pair.Key) ? observed[pair.Key] : 0,
                            failed = failures.ContainsKey(pair.Key) ? failures[pair.Key] : 0
                        }).ToArray()
                    };
                    previous = current;
                    lastTicks = clock;
                    lastDown = batch.downloadTotal;
                    lastUp = batch.uploadTotal;
                    if (record && recording)
                    {
                        includeActive = false;
                        history.InsertRange(0, fresh);
                        if (history.Count > SystemTraffic.HistoryLimit)
                            history.RemoveRange(SystemTraffic.HistoryLimit, history.Count - SystemTraffic.HistoryLimit);
                    }
                }
            }

            internal void Reset(int version, bool enabled)
            {
                lock (sync)
                {
                    includeActive = enabled && !recording;
                    epoch = version;
                    recording = enabled;
                    problems.Clear();
                    history.Clear();
                }
            }

            // Only confirmed chains of sampled TUN flows. Never label the
            // absence of an observed transfer as a failed tunnel.
            internal string FlowActivity()
            {
                lock (sync)
                {
                    if (!FreshSample(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - stamp) ||
                        (lastIncoming.Count == 0 && lastOutgoing.Count == 0)) return null;
                    long now = Stopwatch.GetTimestamp();
                    return "соединения TUN · давность приёма/отправки в мс (— нет замера) · " +
                        string.Join(" · ", routes.Keys.Select(key => key + " " +
                            Age(lastIncoming, key, now) + "/" + Age(lastOutgoing, key, now)));
                }
            }

            private static string Age(Dictionary<string, long> samples, string key, long now)
            {
                long at;
                return samples.TryGetValue(key, out at) && now >= at ?
                    ((now - at) * 1000 / Stopwatch.Frequency).ToString(CultureInfo.InvariantCulture) : "—";
            }

            internal static bool FreshSample(double ageMs) { return ageMs >= 0 && ageMs < 5000; }

            internal string[] Reply(bool detailed, bool watch, int? version = null)
            {
                object state;
                Row[] rows;
                lock (sync)
                {
                    if (version.HasValue && (version.Value != epoch || watch != recording))
                        return new[] { "monitor", watch ? "1" : "0", "null", "[]" };
                    state = new { sample = FreshSample(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - stamp) ? snapshot : null,
                        listening, problems = problems.ToArray(),
                        // The recent list is cleared with recording. Keep anonymous
                        // reasons behind the lifetime counters, including non-DNS dials.
                        other_issues = dialGroups.Where(g => g.Domains == null).Select(g => new {
                            lane = Label(g.Lane), reason = g.Reason, count = g.Tcp + g.Udp
                        }).ToArray(),
                        dns_issues = dialGroups.Where(g => g.Domains != null).Select(g => new {
                            lane = Label(g.Lane), reason = g.Reason, count = g.Tcp + g.Udp,
                            domains = g.Domains.Count, repeats = g.Repeats, unattributed = g.Unattributed,
                            by_domain = g.ByDomain
                        }).ToArray() };
                    rows = detailed && watch ? history.ToArray() : new Row[0];
                }
                var json = Json();
                string header = json.Serialize(state);
                // Keep the frame within the existing authenticated pipe limit.
                int budget = RoutingPipe.MaxFrame - Encoding.UTF8.GetByteCount(header) - 128;
                var items = new List<string>();
                foreach (var row in rows)
                {
                    string item = row.Encode(json);
                    if ((budget -= Encoding.UTF8.GetByteCount(item) + 1) < 0) break;
                    items.Add(item);
                }
                return new[] { "monitor", watch ? "1" : "0", header, "[" + String.Join(",", items) + "]" };
            }
        }
    }
}
