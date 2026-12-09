using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace Commutator
{
    // Ping on request, as the macOS window's PingRow: answers arrive in the window's next poll, so
    // a list of servers fills in one by one and «Проверено X из Y» counts them.
    internal sealed class DesktopPings
    {
        // A server's own port for a TCP connect, or none for ICMP: Hysteria speaks QUIC and many
        // hosts of AmneziaWG and OpenVPN take no TCP at all.
        public sealed class Target
        {
            public string key { get; set; }
            public string host { get; set; }
            public int port { get; set; }
            public bool udp { get; set; }
        }

        private const int Parallel = 5;
        private readonly object gate = new object();
        private readonly Dictionary<string, long?> results = new Dictionary<string, long?>(StringComparer.Ordinal);
        private readonly HashSet<string> running = new HashSet<string>(StringComparer.Ordinal);
        private readonly Func<Target, long?> probe;
        private string batch;
        private int done, total;

        public DesktopPings(Func<Target, long?> probe = null)
        {
            this.probe = probe ?? Probe;
        }

        // A batch is one VPN's list, run once at a time; single targets join whatever is running.
        public void Start(IEnumerable<Target> targets, string batchId)
        {
            Target[] fresh;
            lock (gate)
            {
                if (!String.IsNullOrEmpty(batchId) && batch != null)
                    return;
                fresh = (targets ?? Enumerable.Empty<Target>())
                    .Where(target => target != null && !String.IsNullOrEmpty(target.key) && !String.IsNullOrEmpty(target.host))
                    .GroupBy(target => target.key, StringComparer.Ordinal).Select(group => group.First())
                    .Where(target => !running.Contains(target.key)).ToArray();
                if (!String.IsNullOrEmpty(batchId))
                {
                    if (fresh.Length == 0)
                        return;
                    batch = batchId;
                    done = 0;
                    total = fresh.Length;
                }
                foreach (var target in fresh)
                {
                    results.Remove(target.key);
                    running.Add(target.key);
                }
            }
            if (fresh.Length == 0)
                return;
            Task.Run(() =>
            {
                System.Threading.Tasks.Parallel.ForEach(fresh, new ParallelOptions { MaxDegreeOfParallelism = Parallel }, target =>
                {
                    long? answer;
                    try { answer = probe(target); }
                    catch (Exception) { answer = null; }
                    lock (gate)
                    {
                        results[target.key] = answer;
                        running.Remove(target.key);
                        if (batch == batchId && !String.IsNullOrEmpty(batchId))
                            done++;
                    }
                });
                lock (gate)
                    if (batch == batchId)
                        batch = null;
            });
        }

        public Dictionary<string, long?> Results()
        {
            lock (gate)
                return new Dictionary<string, long?>(results, StringComparer.Ordinal);
        }

        public string[] Running()
        {
            lock (gate)
                return running.OrderBy(key => key, StringComparer.Ordinal).ToArray();
        }

        public object Batch()
        {
            lock (gate)
                return batch == null ? null : new { id = batch, done, total };
        }

        // Three ICMP packets, not one: a single lost reply would read as a server that is down.
        private static long? Probe(Target target)
        {
            if (target.udp || target.port <= 0)
            {
                var times = new List<long>();
                using (var ping = new Ping())
                    for (int i = 0; i < 3; i++)
                    {
                        try
                        {
                            var reply = ping.Send(target.host, 1000);
                            if (reply != null && reply.Status == IPStatus.Success)
                                times.Add(reply.RoundtripTime);
                        }
                        catch (PingException) { }
                    }
                return times.Count == 0 ? (long?)null : (long)Math.Round(times.Average());
            }
            // Resolved first, so the time is the server's and not the resolver's.
            IPAddress address;
            try { address = Dns.GetHostAddresses(target.host).FirstOrDefault(entry => entry.AddressFamily == AddressFamily.InterNetwork); }
            catch (SocketException) { return null; }
            if (address == null)
                return null;
            using (var connection = new TcpClient(AddressFamily.InterNetwork))
            {
                var watch = Stopwatch.StartNew();
                try
                {
                    var pending = connection.BeginConnect(address, target.port, null, null);
                    using (var ready = pending.AsyncWaitHandle)
                    {
                        if (!ready.WaitOne(3000))
                            return null;
                        connection.EndConnect(pending);
                    }
                    return watch.ElapsedMilliseconds;
                }
                catch (SocketException) { return null; }
            }
        }
    }
}
