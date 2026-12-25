using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace Commutator
{
    // One outbound TCP connection in a sample of the system's table.
    internal sealed class TrafficConnection
    {
        public int Pid;
        public IPAddress Local, Remote;
        public int Port, LocalPort;
        public bool Established;
    }

    internal sealed class TcpSample
    {
        public readonly List<TrafficConnection> Rows = new List<TrafficConnection>();
        public bool IPv4 = true, IPv6 = true;
    }

    internal sealed class TrafficOwner
    {
        public string App = "", Path = "";
        public bool System;
    }

#if MIHOMO_TEST
    // The interface a connection's local address belongs to.
    internal sealed class TrafficInterface
    {
        public uint Index;
        public string Name = "";
        public bool Tunnel;
    }

    // Both endpoints must be checked against the same snapshot of local addresses.
    internal sealed class TrafficAdapter
    {
        public IPAddress[] Addresses;
        public string Name = "";
        public bool Tunnel;
        public Func<NetworkInterfaceComponent, bool> Supports;
        public Func<int> IPv4Index, IPv6Index;
    }

    // What the routing session knows at a sample: the directions behind each tunnel interface,
    // the main interface, the names its DNS gave addresses, and whether any tunnel is up.
    internal sealed class TrafficRoutes
    {
        public IReadOnlyDictionary<uint, string> Tunnels = new Dictionary<uint, string>();
        public uint Direct;
        public Func<IPAddress, string> Name = address => null;
        public Func<IPAddress, uint> DnsInterface = address => 0;
        public bool Ready;
    }

    // One writer per routing session. Only the formatted totals leave this object.
    // The five-minute grouping used by the detailed view merges parallel sockets.
    internal sealed class TcpStatistics
    {
        private sealed class Totals
        {
            public long Connections, Other, Unknown;
            public readonly HashSet<IPAddress> Addresses = new HashSet<IPAddress>();
            public bool Truncated;
        }

        internal const int AddressLimit = 65536;
        private int addressCount;
        private readonly Dictionary<uint, Totals> counts = new Dictionary<uint, Totals>();
        private HashSet<Tuple<int, IPAddress, int, IPAddress, int>> previous =
            new HashSet<Tuple<int, IPAddress, int, IPAddress, int>>();

        public string[] Record(TcpSample sample, TrafficAdapter[] adapters, TrafficRoutes routes, int ownPid, DateTime now)
        {
            var interfaces = new HashSet<uint>(routes.Tunnels.Keys) { routes.Direct };
            foreach (uint index in interfaces)
                if (index != 0 && !counts.ContainsKey(index) && counts.Count < RoutingDirections.MaxDirections + 1)
                    counts.Add(index, new Totals());
            var local = new HashSet<IPAddress>(adapters.SelectMany(a => a.Addresses));
            var faces = new Dictionary<IPAddress, uint>();
            var current = new HashSet<Tuple<int, IPAddress, int, IPAddress, int>>();
            // A failed table read is not evidence that the sockets closed.
            if (!sample.IPv4 || !sample.IPv6)
                foreach (var key in previous)
                    if (key.Item2.AddressFamily == AddressFamily.InterNetwork ? !sample.IPv4 : !sample.IPv6)
                        current.Add(key);
            foreach (var row in sample.Rows)
            {
                if (!row.Established || row.Pid == ownPid || local.Contains(row.Remote)) continue;
                var key = Tuple.Create(row.Pid, row.Local, row.LocalPort, row.Remote, row.Port);
                if (previous.Contains(key))
                {
                    current.Add(key);
                    continue;
                }
                uint index;
                if (!faces.TryGetValue(row.Local, out index))
                {
                    // Duplicate source addresses on different adapters are ambiguous.
                    var face = adapters.Count(a => a.Addresses.Contains(row.Local)) == 1
                        ? SystemTraffic.InterfaceOf(row.Local, adapters) : null;
                    faces[row.Local] = index = face == null ? 0 : face.Index;
                }
                Totals total;
                if (!interfaces.Contains(index) || !counts.TryGetValue(index, out total) || !current.Add(key)) continue;
                total.Connections++;
                if (addressCount < AddressLimit)
                {
                    if (total.Addresses.Add(row.Remote)) addressCount++;
                }
                else if (!total.Addresses.Contains(row.Remote)) total.Truncated = true;
                uint dns = routes.DnsInterface(row.Remote);
                if (dns == 0) total.Unknown++;
                else if (dns != index) total.Other++;
            }
            previous = current;
            return counts.OrderBy(pair => pair.Key).Select(pair => string.Format(CultureInfo.InvariantCulture,
                "{0:yyyy-MM-dd HH:mm:ss.fff} UTC TcpStats interface={1} connections={2} unique={3}{4} dnsOther={5} dnsUnknown={6}",
                now, pair.Key, pair.Value.Connections, pair.Value.Addresses.Count, pair.Value.Truncated ? "+" : "",
                pair.Value.Other, pair.Value.Unknown)).ToArray();
        }
    }

    internal sealed class TrafficEntry
    {
        public string Id = Guid.NewGuid().ToString("N");
        public DateTime Time;
        public int Pid;
        public TrafficOwner Owner = new TrafficOwner();
        public bool Component;
        public string Address = "", Port = "", Name = "", NameSource = "", Via = "", Early = "";
        public uint Interface;
    }

    /// <summary>
    /// «Трафик» on Windows, as TrafficMonitor on the Mac: every new outbound connection with the
    /// way it leaves, from a snapshot of the system's TCP table every two seconds. Kept in the
    /// service's memory only, newest first and capped, and never written to the log.
    /// UDP is not here: the system's UDP table has no remote address.
    /// </summary>
    internal sealed class TrafficMonitor
    {
        private static readonly TimeSpan Quiet = TimeSpan.FromMinutes(5);
        private readonly object gate = new object();
        private readonly Func<int, TrafficOwner> owners;
        private readonly Func<IEnumerable<TrafficAdapter>> adapters;
        private readonly Action<IPAddress, Action<string>> lookupReverse;
        private readonly int ownPid;
        private readonly List<TrafficEntry> entries = new List<TrafficEntry>();
        private readonly Dictionary<string, DateTime> lastSeen = new Dictionary<string, DateTime>(StringComparer.Ordinal);
        // PTR names by address, "" while asked or when there is none.
        private readonly Dictionary<string, string> reverse = new Dictionary<string, string>(StringComparer.Ordinal);
        // Remembered rather than replaced: a sample mid-reconnect knows no tunnel, and forgetting
        // ours then labelled our own connections as another program's tunnel.
        private readonly Dictionary<uint, string> tunnels = new Dictionary<uint, string>();
        private bool firstSample = true;
        private int recordingEpoch;
        public int RecordingEpoch { get { lock (gate) return recordingEpoch; } }

        public TrafficMonitor(Func<int, TrafficOwner> owners, Func<IEnumerable<TrafficAdapter>> adapters,
            Action<IPAddress, Action<string>> lookupReverse, int ownPid)
        {
            this.owners = owners;
            this.adapters = adapters;
            this.lookupReverse = lookupReverse;
            this.ownPid = ownPid;
        }

        public static TrafficMonitor ForSystem()
        {
            return new TrafficMonitor(SystemTraffic.Owner, SystemTraffic.Adapters, SystemTraffic.LookupReverse,
                Process.GetCurrentProcess().Id);
        }

        public int Count { get { lock (gate) return entries.Count; } }

        public void Clear()
        {
            lock (gate)
            {
                recordingEpoch++;
                entries.Clear();
            }
        }

        // Recording paused: the next sample is the first again.
        public void Pause()
        {
            lock (gate)
            {
                recordingEpoch++;
                firstSample = true;
                tunnels.Clear();
            }
        }

        public void Record(IEnumerable<TrafficConnection> sample, TrafficRoutes routes, DateTime now)
        {
            Record(sample, routes, now, adapters().ToArray());
        }

        internal string[] Sample(TcpSample sample, TrafficRoutes routes, DateTime now,
            TcpStatistics statistics, int? detailedEpoch)
        {
            var snapshot = adapters().ToArray();
            string[] totals;
                totals = statistics.Record(sample, snapshot, routes, ownPid, now);
            // Aggregate diagnostics must never trigger owner or reverse DNS lookups.
            if (detailedEpoch.HasValue) Record(sample.Rows, routes, now, snapshot, detailedEpoch);
            return totals;
        }

        private void Record(IEnumerable<TrafficConnection> sample, TrafficRoutes routes, DateTime now,
            TrafficAdapter[] snapshot, int? detailedEpoch = null)
        {
            lock (gate)
            {
                // A slow table read must not undo Clear or resume a paused recording.
                if (detailedEpoch.HasValue && detailedEpoch.Value != recordingEpoch) return;
                foreach (var pair in routes.Tunnels)
                    tunnels[pair.Key] = pair.Value;
                // A fresh tunnel carries connections a sample before the session names it.
                foreach (var entry in entries.Where(entry => entry.Via.StartsWith("Чужой", StringComparison.Ordinal)))
                {
                    string label;
                    if (tunnels.TryGetValue(entry.Interface, out label))
                        entry.Via = label;
                }
                // Seen before any tunnel was up, it was opened before it could take it; seen in
                // the first sample, it was open before recording began.
                string early = !routes.Ready ? "before_tunnel" : firstSample ? "before_recording" : "";
                firstSample = false;
                var owned = new Dictionary<int, TrafficOwner>();
                var fresh = new List<TrafficEntry>();
                var faces = new Dictionary<IPAddress, TrafficInterface>();
                var localAddresses = new HashSet<IPAddress>(snapshot.SelectMany(adapter => adapter.Addresses));
                foreach (var connection in sample)
                {
                    if (localAddresses.Contains(connection.Remote))
                        continue;
                    string key = connection.Pid + "|" + connection.Remote + "|" + connection.Port + "|" + connection.Local;
                    // A long-lived connection is in every sample; it is news the first time, and
                    // again only after five quiet minutes.
                    DateTime seen;
                    bool known = lastSeen.TryGetValue(key, out seen);
                    lastSeen[key] = now;
                    if (known && now - seen < Quiet)
                        continue;
                    TrafficInterface face;
                    if (!faces.TryGetValue(connection.Local, out face))
                        faces[connection.Local] = face = SystemTraffic.InterfaceOf(connection.Local, snapshot);
                    TrafficOwner owner;
                    if (!owned.TryGetValue(connection.Pid, out owner))
                        owned[connection.Pid] = owner = owners(connection.Pid);
                    string via = Via(connection.Local, face, routes.Direct);
                    var entry = new TrafficEntry
                    {
                        Time = now,
                        Pid = connection.Pid,
                        Owner = owner,
                        Component = connection.Pid == ownPid,
                        Address = connection.Remote.ToString(),
                        Port = connection.Port.ToString(CultureInfo.InvariantCulture),
                        Via = via,
                        Early = via.StartsWith("Напрямую", StringComparison.Ordinal) ? early : "",
                        Interface = face == null ? 0 : face.Index
                    };
                    string name = routes.Name(connection.Remote);
                    if (!String.IsNullOrEmpty(name))
                    {
                        entry.Name = name;
                        entry.NameSource = "dns";
                    }
                    else if (reverse.TryGetValue(entry.Address, out name) && name.Length != 0)
                    {
                        entry.Name = name;
                        entry.NameSource = "reverse";
                    }
                    fresh.Add(entry);
                }
                if (lastSeen.Count > 10000)
                    foreach (var stale in lastSeen.Where(pair => now - pair.Value >= Quiet).Select(pair => pair.Key).ToArray())
                        lastSeen.Remove(stale);
                entries.InsertRange(0, fresh);
                if (entries.Count > SystemTraffic.HistoryLimit)
                    entries.RemoveRange(SystemTraffic.HistoryLimit, entries.Count - SystemTraffic.HistoryLimit);
                // The service never saw a DNS answer for connections opened before routing or
                // served from a cache; the PTR name is the next best thing.
                if (reverse.Count > 5000)
                    reverse.Clear();
                foreach (var address in fresh.Where(entry => entry.Name.Length == 0).Select(entry => entry.Address).Distinct().ToArray())
                {
                    if (reverse.ContainsKey(address))
                        continue;
                    reverse[address] = "";
                    string asked = address;
                    lookupReverse(IPAddress.Parse(address), found => Named(asked, found));
                }
            }
        }

        private string Via(IPAddress local, TrafficInterface face, uint direct)
        {
            if (face == null)
                return "Закрытый интерфейс (" + local + ")";
            string label;
            if (tunnels.TryGetValue(face.Index, out label))
                return label;
            if (face.Index != direct && face.Tunnel)
                return "Чужой туннель (" + face.Name + ")";
            return "Напрямую (" + face.Name + ")";
        }

        private void Named(string address, string name)
        {
            if (String.IsNullOrEmpty(name))
                return;
            lock (gate)
            {
                reverse[address] = name;
                foreach (var entry in entries.Where(entry => entry.Address == address && entry.Name.Length == 0))
                {
                    entry.Name = name;
                    entry.NameSource = "reverse";
                }
            }
        }

        // Thirteen fields an entry for the pipe: id, time in Unix milliseconds, process id, app,
        // path, system, component, address, port, name, its source, route and the early tag.
        public string[] Fields()
        {
            lock (gate)
                return entries.SelectMany(entry => new[]
                {
                    entry.Id,
                    new DateTimeOffset(entry.Time).ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture),
                    entry.Pid.ToString(CultureInfo.InvariantCulture),
                    entry.Owner.App, entry.Owner.Path, entry.Owner.System ? "1" : "0", entry.Component ? "1" : "0",
                    entry.Address, entry.Port, entry.Name, entry.NameSource, entry.Via, entry.Early
                }).ToArray();
        }
    }

#endif
    // The system's side of «Трафик»: the TCP table, the owner of a process and the interface of
    // an address.
    internal static class SystemTraffic
    {
        internal const int HistoryLimit = 1000;
        private const int AfInet = 2, AfInet6 = 23, TcpTableOwnerPidAll = 5, SynSent = 3, Established = 5;

        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref int size);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);

        internal delegate uint TcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);

        public static TcpSample Connections()
        {
            return Connections(GetExtendedTcpTable);
        }

        internal static TcpSample Connections(TcpTable read)
        {
            var found = new TcpSample();
            found.IPv4 = ReadConnections(read, AfInet, found.Rows);
            found.IPv6 = ReadConnections(read, AfInet6, found.Rows);
            return found;
        }

        internal static bool EnginePeer(int pid, int server, int client)
        {
            var rows = new List<TrafficConnection>();
            return ReadConnections(GetExtendedTcpTable, AfInet, rows, true) && rows.Any(row =>
                row.Established && row.Pid == pid && row.Port == client && row.LocalPort == server &&
                row.Remote.Equals(IPAddress.Loopback) && row.Local.Equals(IPAddress.Loopback));
        }
        private static bool ReadConnections(TcpTable read, int family, List<TrafficConnection> found, bool localOnly = false)
        {
            // A missing family must not hide connections in the other table.
            const uint insufficientBuffer = 122;
            int size = 0;
            if (read(IntPtr.Zero, ref size, false, family, TcpTableOwnerPidAll, 0) != insufficientBuffer)
                return false;
            bool v6 = family == AfInet6;
            int stride = v6 ? 56 : 24;
            for (int attempt = 0; attempt < 3 && size >= 4; attempt++)
            {
                int capacity = size;
                IntPtr table = Marshal.AllocHGlobal(capacity);
                try
                {
                    uint result = read(table, ref size, false, family, TcpTableOwnerPidAll, 0);
                    if (result == insufficientBuffer)
                        continue;
                    if (result != 0)
                        return false;
                    int count = Marshal.ReadInt32(table);
                    if (count < 0 || count > (capacity - 4) / stride)
                        return false;
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr row = table + 4 + i * stride;
                        var connection = v6 ? Tcp6Row(row) : Tcp4Row(row);
                        if (connection != null && (localOnly ? connection.Local.Equals(IPAddress.Loopback) :
                            SplitRoutingSession.IsUnicast(connection.Remote) && !connection.Local.Equals(connection.Remote)))
                            found.Add(connection);
                    }
                    return true;
                }
                finally
                {
                    Marshal.FreeHGlobal(table);
                }
            }
            return false;
        }

        // MIB_TCPROW_OWNER_PID starts with state.
        private static TrafficConnection Tcp4Row(IntPtr row)
        {
            int state = Marshal.ReadInt32(row);
            if (state != Established && state != SynSent)
                return null;
            return new TrafficConnection
            {
                Local = new IPAddress((uint)Marshal.ReadInt32(row + 4)),
                LocalPort = Port(row + 8),
                Established = state == Established,
                Remote = new IPAddress((uint)Marshal.ReadInt32(row + 12)),
                Port = Port(row + 16),
                Pid = Marshal.ReadInt32(row + 20)
            };
        }

        // MIB_TCP6ROW_OWNER_PID puts state after both scoped endpoints.
        private static TrafficConnection Tcp6Row(IntPtr row)
        {
            int state = Marshal.ReadInt32(row + 48);
            if (state != Established && state != SynSent)
                return null;
            return new TrafficConnection
            {
                Local = Address6(row),
                LocalPort = Port(row + 20),
                Established = state == Established,
                Remote = Address6(row + 24),
                Port = Port(row + 44),
                Pid = Marshal.ReadInt32(row + 52)
            };
        }

        private static int Port(IntPtr field)
        {
            return (Marshal.ReadByte(field) << 8) | Marshal.ReadByte(field + 1);
        }

        private static IPAddress Address6(IntPtr endpoint)
        {
            var bytes = new byte[16];
            Marshal.Copy(endpoint, bytes, 0, bytes.Length);
            uint scope = (uint)IPAddress.NetworkToHostOrder(Marshal.ReadInt32(endpoint + 16));
            // A dual-stack socket can also appear in the IPv4 table. Use the same
            // address for interface selection, duplicate suppression and DNS.
            var address = new IPAddress(bytes, scope);
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        public static TrafficOwner Owner(int pid)
        {
            if (pid == 4)
                return new TrafficOwner { App = "System", System = true };
            string path = "";
            IntPtr process = OpenProcess(0x1000, false, pid);
            if (process != IntPtr.Zero)
            {
                try
                {
                    var name = new StringBuilder(1024);
                    int length = name.Capacity;
                    if (QueryFullProcessImageName(process, 0, name, ref length))
                        path = name.ToString(0, length);
                }
                finally
                {
                    CloseHandle(process);
                }
            }
            string app = "";
            if (path.Length != 0)
            {
                // The program's own title, as the outer .app bundle names it on the Mac.
                try { app = (FileVersionInfo.GetVersionInfo(path).FileDescription ?? "").Trim(); }
                catch (FileNotFoundException) { }
                if (app.Length == 0)
                    app = System.IO.Path.GetFileNameWithoutExtension(path);
            }
            else
            {
                try
                {
                    using (var running = Process.GetProcessById(pid))
                        app = running.ProcessName;
                }
                catch (ArgumentException) { app = pid.ToString(CultureInfo.InvariantCulture); }
                catch (InvalidOperationException) { app = pid.ToString(CultureInfo.InvariantCulture); }
            }
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            return new TrafficOwner
            {
                App = app,
                Path = path,
                System = path.Length != 0 && windows.Length != 0 &&
                    path.StartsWith(windows.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)
            };
        }

#if MIHOMO_TEST
        public static TrafficInterface InterfaceOf(IPAddress local, IEnumerable<TrafficAdapter> adapters)
        {
            bool v6 = local.AddressFamily == AddressFamily.InterNetworkV6;
            foreach (var adapter in adapters)
            {
                if (!adapter.Addresses.Contains(local) ||
                    !adapter.Supports(v6 ? NetworkInterfaceComponent.IPv6 : NetworkInterfaceComponent.IPv4))
                    continue;
                try
                {
                    return new TrafficInterface
                    {
                        Index = (uint)(v6 ? adapter.IPv6Index() : adapter.IPv4Index()),
                        Name = adapter.Name,
                        Tunnel = adapter.Tunnel
                    };
                }
                catch (NetworkInformationException) { continue; }
            }
            return null;
        }

        public static IEnumerable<TrafficAdapter> Adapters()
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                IPInterfaceProperties properties;
                try { properties = adapter.GetIPProperties(); }
                catch (NetworkInformationException) { continue; }
                string description = adapter.Description ?? "";
                yield return new TrafficAdapter
                {
                    Addresses = properties.UnicastAddresses.Select(entry => entry.Address).ToArray(),
                    Supports = adapter.Supports,
                    IPv4Index = () => properties.GetIPv4Properties().Index,
                    IPv6Index = () => properties.GetIPv6Properties().Index,
                    Name = adapter.Name,
                    // Another VPN program's adapter, as an utun on the Mac.
                    Tunnel = adapter.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                        adapter.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
                        new[] { "TAP", "Wintun", "WireGuard", "OpenVPN", "VPN" }.Any(word =>
                            description.IndexOf(word, StringComparison.OrdinalIgnoreCase) >= 0)
                };
            }
        }

        public static void LookupReverse(IPAddress address, Action<string> found)
        {
            Dns.GetHostEntryAsync(address).ContinueWith(lookup =>
            {
                if (lookup.Status != TaskStatus.RanToCompletion)
                {
                    GC.KeepAlive(lookup.Exception);
                    return;
                }
                string name = lookup.Result.HostName;
                if (!String.IsNullOrEmpty(name) && name != address.ToString())
                    found(name.TrimEnd('.'));
            });
        }
#endif
    }
}
