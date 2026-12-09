using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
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
        public int Port;
    }

    internal sealed class TrafficOwner
    {
        public string App = "", Path = "";
        public bool System;
    }

    // The interface a connection's local address belongs to.
    internal sealed class TrafficInterface
    {
        public uint Index;
        public string Name = "";
        public bool Tunnel;
    }

    // What the routing session knows at a sample: the directions behind each tunnel interface,
    // the main interface, the names its DNS gave addresses, and whether any tunnel is up.
    internal sealed class TrafficRoutes
    {
        public IReadOnlyDictionary<uint, string> Tunnels = new Dictionary<uint, string>();
        public uint Direct;
        public Func<IPAddress, string> Name = address => null;
        public bool Ready;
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
        public const int Limit = 1000;
        private static readonly TimeSpan Quiet = TimeSpan.FromMinutes(5);
        private readonly object gate = new object();
        private readonly Func<int, TrafficOwner> owners;
        private readonly Func<IPAddress, TrafficInterface> interfaces;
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

        public TrafficMonitor(Func<int, TrafficOwner> owners, Func<IPAddress, TrafficInterface> interfaces,
            Action<IPAddress, Action<string>> lookupReverse, int ownPid)
        {
            this.owners = owners;
            this.interfaces = interfaces;
            this.lookupReverse = lookupReverse;
            this.ownPid = ownPid;
        }

        public static TrafficMonitor ForSystem()
        {
            return new TrafficMonitor(SystemTraffic.Owner, SystemTraffic.InterfaceOf, SystemTraffic.LookupReverse,
                Process.GetCurrentProcess().Id);
        }

        public int Count { get { lock (gate) return entries.Count; } }

        public void Clear()
        {
            lock (gate)
                entries.Clear();
        }

        // Recording paused: the next sample is the first again.
        public void Pause()
        {
            lock (gate)
            {
                firstSample = true;
                tunnels.Clear();
            }
        }

        public void Record(IEnumerable<TrafficConnection> sample, TrafficRoutes routes, DateTime now)
        {
            lock (gate)
            {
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
                foreach (var connection in sample)
                {
                    TrafficInterface face;
                    if (!faces.TryGetValue(connection.Local, out face))
                        faces[connection.Local] = face = interfaces(connection.Local);
                    string key = connection.Pid + "|" + connection.Remote + "|" + connection.Port + "|" + connection.Local;
                    // A long-lived connection is in every sample; it is news the first time, and
                    // again only after five quiet minutes.
                    DateTime seen;
                    bool known = lastSeen.TryGetValue(key, out seen);
                    lastSeen[key] = now;
                    if (known && now - seen < Quiet)
                        continue;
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
                if (entries.Count > Limit)
                    entries.RemoveRange(Limit, entries.Count - Limit);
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

    // The system's side of «Трафик»: the TCP table, the owner of a process and the interface of
    // an address.
    internal static class SystemTraffic
    {
        private const int AfInet = 2, TcpTableOwnerPidAll = 5, SynSent = 3, Established = 5;

        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref int size);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);

        // Outbound IPv4 connections being set up or open, to an address outside this computer.
        public static List<TrafficConnection> Connections()
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
            for (int attempt = 0; attempt < 3; attempt++)
            {
                IntPtr table = Marshal.AllocHGlobal(size);
                try
                {
                    uint result = GetExtendedTcpTable(table, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
                    if (result == 122)
                        continue;
                    if (result != 0)
                        throw new Win32Exception((int)result);
                    int count = Marshal.ReadInt32(table);
                    var found = new List<TrafficConnection>();
                    for (int i = 0; i < count; i++)
                    {
                        // MIB_TCPROW_OWNER_PID: state, local address and port, remote address and port, process id.
                        IntPtr row = table + 4 + i * 24;
                        int state = Marshal.ReadInt32(row);
                        var remote = new IPAddress((uint)Marshal.ReadInt32(row + 12) & 0xFFFFFFFFL);
                        if ((state != Established && state != SynSent) || IPAddress.IsLoopback(remote) ||
                            remote.Equals(IPAddress.Any))
                            continue;
                        found.Add(new TrafficConnection
                        {
                            Local = new IPAddress((uint)Marshal.ReadInt32(row + 4) & 0xFFFFFFFFL),
                            Remote = remote,
                            Port = ((Marshal.ReadByte(row + 16) << 8) | Marshal.ReadByte(row + 17)),
                            Pid = Marshal.ReadInt32(row + 20)
                        });
                    }
                    return found;
                }
                finally
                {
                    Marshal.FreeHGlobal(table);
                }
            }
            return new List<TrafficConnection>();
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

        public static TrafficInterface InterfaceOf(IPAddress local)
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                IPInterfaceProperties properties;
                try { properties = adapter.GetIPProperties(); }
                catch (NetworkInformationException) { continue; }
                if (!properties.UnicastAddresses.Any(address => address.Address.Equals(local)))
                    continue;
                IPv4InterfaceProperties ipv4;
                try { ipv4 = properties.GetIPv4Properties(); }
                catch (NetworkInformationException) { continue; }
                if (ipv4 == null)
                    continue;
                string description = adapter.Description ?? "";
                return new TrafficInterface
                {
                    Index = (uint)ipv4.Index,
                    Name = adapter.Name,
                    // Another VPN program's adapter, as an utun on the Mac.
                    Tunnel = adapter.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                        adapter.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
                        new[] { "TAP", "Wintun", "WireGuard", "OpenVPN", "VPN" }.Any(word =>
                            description.IndexOf(word, StringComparison.OrdinalIgnoreCase) >= 0)
                };
            }
            return null;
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
    }
}
