using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace Commutator
{
    // Ping on request, as the macOS window's PingRow: answers arrive in the window's next poll, so
    // a list of servers fills in one by one and «Проверено X из Y» counts them.
    internal sealed class DesktopPings
    {
        internal static readonly IPAddress TunnelAddress = IPAddress.Parse("1.1.1.1");

        // A server's own port for a TCP connect, or none for ICMP: Hysteria speaks QUIC and many
        // hosts of AmneziaWG and OpenVPN take no TCP at all.
        public sealed class Target
        {
            public string key { get; set; }
            public string host { get; set; }
            public int port { get; set; }
            public bool udp { get; set; }
        }

        internal sealed class Result
        {
            public readonly long? Milliseconds;
            public readonly string Path;

            public Result(long? milliseconds, string path)
            {
                Milliseconds = milliseconds;
                Path = path;
            }
        }

        private const int Parallel = 5;
        private readonly object gate = new object();
        private readonly Dictionary<string, Result> results = new Dictionary<string, Result>(StringComparer.Ordinal);
        private readonly HashSet<string> running = new HashSet<string>(StringComparer.Ordinal);
        private readonly Func<Target, long?> probe;
        private readonly Func<string, uint?> tunnelInterface;
        private readonly Func<uint, long?> probeTunnel;
        private string batch;
        private int done, total;

        public DesktopPings(Func<Target, long?> probe = null, Func<string, uint?> tunnelInterface = null,
            Func<uint, long?> probeTunnel = null)
        {
            this.probe = probe ?? Probe;
            this.tunnelInterface = tunnelInterface;
            this.probeTunnel = probeTunnel ?? ProbeTunnel;
        }

        // A batch is one VPN's list, run once at a time; single targets join whatever is running.
        public void Start(IEnumerable<Target> targets, string batchId, string profile = null)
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
                    string path = "";
                    long? answer = null;
                    try
                    {
                        if (tunnelInterface != null && target.port <= 0 && !String.IsNullOrEmpty(profile))
                        {
                            path = "unavailable";
                            uint? index = tunnelInterface(profile);
                            if (!index.HasValue)
                                path = "";
                            else if (index.Value != 0)
                            {
                                path = "tunnel";
                                answer = probeTunnel(index.Value);
                            }
                        }
                        if (path.Length == 0)
                            answer = probe(target);
                    }
                    catch (Exception) { }
                    lock (gate)
                    {
                        results[target.key] = new Result(answer, path);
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

        public Dictionary<string, Result> Results()
        {
            lock (gate)
                return new Dictionary<string, Result>(results, StringComparer.Ordinal);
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

        private static long? ProbeTunnel(uint index)
        {
            var adapters = NetworkInterface.GetAllNetworkInterfaces().Select(adapter => adapter.GetIPProperties()).ToArray();
            var tunnel = adapters.FirstOrDefault(adapter => adapter.GetIPv4Properties() != null &&
                adapter.GetIPv4Properties().Index == index);
            if (tunnel == null)
                return null;
            var source = tunnel.UnicastAddresses.Select(entry => entry.Address).FirstOrDefault(address =>
                address.AddressFamily == AddressFamily.InterNetwork &&
                adapters.Count(adapter => adapter.UnicastAddresses.Any(entry => entry.Address.Equals(address))) == 1);
            if (source == null)
                return null;

            var handle = IcmpCreateFile();
            if (handle == new IntPtr(-1))
                return null;
            var times = new List<long>();
            var request = new byte[32];
            uint sourceAddress = BitConverter.ToUInt32(source.GetAddressBytes(), 0);
            uint destination = BitConverter.ToUInt32(TunnelAddress.GetAddressBytes(), 0);
            const int bufferSize = 256;
            var reply = Marshal.AllocHGlobal(bufferSize);
            try
            {
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    if (!WindowsIPv4.UsesAdapter(TunnelAddress, index))
                        return null;
                    // The source is owned by this adapter. The routing filters also reject
                    // packets that leave any other interface with the tunnel's source.
                    if (IcmpSendEcho2Ex(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, sourceAddress, destination,
                        request, (ushort)request.Length, IntPtr.Zero, reply, bufferSize, 1000) == 0)
                        continue;
                    var echo = Marshal.PtrToStructure<EchoReplyHeader>(reply);
                    if (echo.Address == destination && echo.Status == 0)
                        times.Add(echo.RoundTripTime);
                }
                return times.Count == 0 || !WindowsIPv4.UsesAdapter(TunnelAddress, index)
                    ? (long?)null : (long)Math.Round(times.Average());
            }
            finally
            {
                Marshal.FreeHGlobal(reply);
                IcmpCloseHandle(handle);
            }
        }

        // The fixed prefix of ICMP_ECHO_REPLY, before the pointer-sized fields.
        [StructLayout(LayoutKind.Sequential)]
        private struct EchoReplyHeader
        {
            public uint Address, Status, RoundTripTime;
        }

        [DllImport("iphlpapi.dll")]
        private static extern IntPtr IcmpCreateFile();

        [DllImport("iphlpapi.dll")]
        private static extern bool IcmpCloseHandle(IntPtr handle);

        [DllImport("iphlpapi.dll")]
        private static extern uint IcmpSendEcho2Ex(IntPtr handle, IntPtr eventHandle, IntPtr routine, IntPtr context,
            uint source, uint destination, byte[] request, ushort requestSize, IntPtr options, IntPtr reply,
            uint replySize, uint timeout);
    }
}
