using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace Commutator
{
    // Observe the first two minutes without generating traffic, holding the routing
    // lock or enabling system-wide auditing. An address match is not proof of origin.
    internal sealed class ConnectivityTrace
    {
        private volatile HashSet<string> webHosts;
        private readonly Action<string> write;
        private readonly Dictionary<IPAddress, DateTime> replies = new Dictionary<IPAddress, DateTime>();
        private int remaining = 48, dnsRemaining = 24;

        internal ConnectivityTrace(IEnumerable<string> hosts, Action<string> write)
        {
            webHosts = new HashSet<string>(hosts, StringComparer.OrdinalIgnoreCase);
            this.write = write;
        }

        internal static async Task ObserveAsync(RoutingUpdates updates, CancellationToken stop, Func<Task> run)
        {
            // Startup can fail before the controller cancels its token. End the
            // observer before the token source is disposed on that path too.
            using (var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                var watch = Start(updates, lifetime.Token);
                await Task.WhenAll(RunAndCancel(run, lifetime), watch).ConfigureAwait(false);
            }
        }

        private static async Task RunAndCancel(Func<Task> run, CancellationTokenSource lifetime)
        {
            try { await run().ConfigureAwait(false); }
            finally { lifetime.Cancel(); }
        }

        private static Task Start(RoutingUpdates updates, CancellationToken stop)
        {
            if (updates.Diagnostics.Connectivity != null) return Task.FromResult(0);
            var trace = new ConnectivityTrace(Array.Empty<string>(), line =>
            {
                if (!stop.IsCancellationRequested && !updates.Stopping) updates.Probe(line);
            });
            var start = DateTime.UtcNow;
            return Task.Run(() => trace.WatchAsync(updates, start, stop));
        }

        private static HashSet<string> WebHosts()
        {
            var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet"))
            {
                if (key != null)
                    foreach (var field in new[] { "ActiveWebProbeHost", "ActiveWebProbeHostV6" })
                    {
                        var host = key.GetValue(field, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                        if (!string.IsNullOrWhiteSpace(host)) hosts.Add(host.TrimEnd('.'));
                    }
            }
            return hosts;
        }

        internal bool Collecting(RoutingUpdates updates)
        {
            bool enabled = !updates.Stopping && updates.DiagnosticsRequested();
            updates.Diagnostics.Connectivity = enabled ? this : null;
            return enabled;
        }

        private async Task WatchAsync(RoutingUpdates updates, DateTime start, CancellationToken stop)
        {
            try
            {
                // Windows may start its probe before the gateway stabilizes. Never
                // import a previous session on a manual connect.
                var since = updates.TraceFromUtc ?? start;
                bool loaded = false;
                var until = start.AddMinutes(2);
                bool first = true;
                bool available = true;
                while (since < until && !updates.Stopping)
                {
                    bool collecting = Collecting(updates);
                    if (collecting && !loaded)
                    {
                        webHosts = WebHosts();
                        loaded = true;
                    }
                    await Task.Delay(3000, stop).ConfigureAwait(false);
                    var end = DateTime.UtcNow;
                    if (updates.Stopping || end < since || end > until.AddSeconds(6)) break;
                    if (!Collecting(updates) || !collecting)
                    {
                        since = end;
                        continue;
                    }
                    if (available)
                    {
                        try
                        {
                            LeakProtection.ReadDrops(since, end, this, stop);
                            if (first) write("WFP · чтение доступно · svchost TCP/80 и DNS/53 · целей NCSI=" + webHosts.Count);
                        }
                        catch (System.ComponentModel.Win32Exception error)
                        {
                            available = false;
                            write("WFP · " + ReadError(unchecked((uint)error.NativeErrorCode)));
                        }
                    }
                    first = false;
                    since = end;
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception error)
            {
                if (!stop.IsCancellationRequested)
                    write("NCSI · наблюдение прервано · " + RoutingJournal.Error(error));
            }
            finally { updates.Diagnostics.Connectivity = null; }
        }

        internal static string ReadError(uint code)
        {
            return (code == 0x80320013 ? "сбор событий отключён" : "чтение недоступно") + " · 0x" + code.ToString("X8");
        }

        internal bool IsWebHost(string name) { return webHosts.Contains(name); }

        internal void RecordDns(uint index, int type, byte[] answer, IPAddress[] addresses)
        {
            int code = answer == null ? -1 : answer[3] & 15;
            var now = DateTime.UtcNow;
            int count = 0;
            if (code == 0 && addresses != null && (type == 1 || type == 28))
            {
                lock (replies)
                    foreach (var ip in addresses.Take(16))
                    {
                        if (replies.Count >= 64 && !replies.ContainsKey(ip)) break;
                        if (!replies.ContainsKey(ip)) replies[ip] = now;
                        count++;
                    }
            }
            if (Interlocked.Decrement(ref dnsRemaining) >= 0)
                write("NCSI · DNS цели HTTP · dnsIf=" + index + " qtype=" + type +
                    " result=" + (code < 0 ? "failed" : code.ToString()) + " addresses=" + count);
        }

        internal string Match(DateTime time, IPAddress address, byte protocol, ushort port)
        {
            if (port == 53 && (protocol == 6 || protocol == 17)) return "unverified-dns";
            if (port != 80 || protocol != 6) return null;
            DateTime received;
            lock (replies)
                if (replies.TryGetValue(address, out received) && received <= time && time <= received.AddMinutes(2))
                    return "web-address";
            return "unverified-http";
        }

        internal void Report(string line)
        {
            int left = Interlocked.Decrement(ref remaining);
            if (left >= 0) write("WFP · " + line);
            if (left == 0) write("WFP · достигнут предел записей");
        }
    }

    internal sealed partial class LeakProtection
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct EventWindow
        {
            public long Start, End;
            public uint Count;
            public IntPtr Conditions;
        }

        // FWPM_NET_EVENT0 on x64. Keep the application and SID as opaque pointers.
        [StructLayout(LayoutKind.Sequential)]
        private struct NetEvent
        {
            public long Time;
            public uint Flags, Version;
            public byte Protocol;
            public uint Local, Local2, Local3, Local4, Remote, Remote2, Remote3, Remote4;
            public ushort LocalPort, RemotePort;
            public uint Scope;
            public Blob Application;
            public IntPtr Sid;
            public uint Type;
            public IntPtr Details;

            public IPAddress Address(bool local)
            {
                if (Version == 0) return new IPv4Network(local ? Local : Remote, 32).Address;
                var parts = local ? new[] { Local, Local2, Local3, Local4 } : new[] { Remote, Remote2, Remote3, Remote4 };
                return new IPAddress(parts.SelectMany(value => BitConverter.GetBytes(value)).ToArray());
            }
        }

        internal static void CheckEventLayout()
        {
            if (Marshal.SizeOf(typeof(NetEvent)) != 104 || Marshal.OffsetOf(typeof(NetEvent), "Remote").ToInt32() != 36 ||
                Marshal.OffsetOf(typeof(NetEvent), "Details").ToInt32() != 96 || Marshal.SizeOf(typeof(EventWindow)) != 32)
                throw new InvalidOperationException();
        }

        private static void CheckRead(uint result)
        {
            if (result != 0) throw new System.ComponentModel.Win32Exception(unchecked((int)result));
        }

        internal static void ReadDrops(DateTime since, DateTime end, ConnectivityTrace trace, CancellationToken stop)
        {
            var groups = new Dictionary<string, int>();
            var first = new Dictionary<string, DateTime>();
            var owners = new Dictionary<ulong, string>();
            NetworkInterface[] adapters = null;
            bool truncated = VisitDrops(Path.Combine(Environment.SystemDirectory, "svchost.exe"), since, end, stop,
                (engine, item) =>
                {
                    var at = DateTime.FromFileTimeUtc(item.Time);
                    var match = trace.Match(at, item.Address(false), item.Protocol, item.RemotePort);
                    if (match == null) return;
                    ulong id = unchecked((ulong)Marshal.ReadInt64(item.Details));
                    string owner;
                    if (!owners.TryGetValue(id, out owner)) owners[id] = owner = LookupFilter(engine, id, false).Owner;
                    string source = "?";
                    if ((item.Flags & 2) != 0)
                    {
                        try
                        {
                            if (adapters == null) adapters = NetworkInterface.GetAllNetworkInterfaces();
                            var local = item.Address(true);
                            var paths = adapters.Where(n => n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(local)))
                                .Select(n => n.NetworkInterfaceType).Take(2).ToArray();
                            if (paths.Length == 1) source = paths[0].ToString();
                        }
                        catch (NetworkInformationException) { /* An adapter can already be gone. */ }
                    }
                    string key = "drop owner=" + owner + " filter=" + id + " layer=" +
                        unchecked((ushort)Marshal.ReadInt16(item.Details, 8)) + " source=" + source + " proto=" +
                        item.Protocol + " port=" + item.RemotePort + " match=" + match;
                    int previous;
                    groups.TryGetValue(key, out previous);
                    groups[key] = previous + 1;
                    if (previous == 0 || first[key] > at) first[key] = at;
                });
            if (truncated) trace.Report("выборка может быть неполной");
            foreach (var group in groups)
                trace.Report(group.Key + " count=" + group.Value + " utc=" +
                    first[group.Key].ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture));
        }

        private static bool VisitDrops(string executable, DateTime since, DateTime end, CancellationToken stop,
            Action<IntPtr, NetEvent> visit)
        {
            CheckEventLayout();
            IntPtr engine, app = IntPtr.Zero, cursor = IntPtr.Zero, entries = IntPtr.Zero;
            var session = new Session { Display = new DisplayData { Name = Name } };
            CheckRead(FwpmEngineOpen0(IntPtr.Zero, RpcAuthWinNT, IntPtr.Zero, ref session, out engine));
            IntPtr conditions = IntPtr.Zero;
            try
            {
                CheckRead(FwpmGetAppIdFromFileName0(executable, out app));
                var condition = Pointer(AppId, ByteBlob, app);
                conditions = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Condition)));
                Marshal.StructureToPtr(condition, conditions, false);
                var window = new EventWindow { Start = since.ToFileTimeUtc(), End = end.ToFileTimeUtc(),
                    Count = 1, Conditions = conditions };
                CheckRead(FwpmNetEventCreateEnumHandle0(engine, ref window, out cursor));
                uint count;
                const uint limit = 256;
                CheckRead(FwpmNetEventEnum0(engine, cursor, limit, out entries, out count));
                for (int i = 0; i < count; i++)
                {
                    stop.ThrowIfCancellationRequested();
                    var item = (NetEvent)Marshal.PtrToStructure(Marshal.ReadIntPtr(entries, i * IntPtr.Size), typeof(NetEvent));
                    // CLASSIFY_DROP with protocol, remote address, port, app ID and IP version.
                    const uint required = 1 | 4 | 16 | 32 | 256;
                    if (item.Type != 3 || item.Details == IntPtr.Zero || item.Version > 1 ||
                        (item.Flags & required) != required || item.Time < window.Start || item.Time >= window.End) continue;
                    visit(engine, item);
                }
                return count == limit;
            }
            finally
            {
                if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries);
                if (cursor != IntPtr.Zero) FwpmNetEventDestroyEnumHandle0(engine, cursor);
                if (conditions != IntPtr.Zero) Marshal.FreeHGlobal(conditions);
                if (app != IntPtr.Zero) FwpmFreeMemory0(ref app);
                FwpmEngineClose0(engine);
            }
        }

        // Summarise only existing classify drops. Neither the service nor the
        // report needs raw events, endpoint addresses or executable paths.
        internal sealed class VpnDrops
        {
            private int dns, tcp, udp, other, own, unknown;

            internal void Add(byte protocol, ushort port, string owner)
            {
                if ((protocol == 6 || protocol == 17) && port == 53) dns++;
                else if (protocol == 6) tcp++;
                else if (protocol == 17) udp++;
                else other++;
                if (owner == "commutator-base" || owner == "commutator-policy") own++;
                else if (owner != "other") unknown++;
            }

            internal string Summary(bool truncated, bool dnsOnly = false)
            {
                if (dnsOnly)
                    return (dns == 0 ? "нет записей об отказах" :
                        "отказов=" + dns + ", фильтры Коммутатора=" + own + ", другие=" + (dns - own - unknown) +
                        ", владелец неизвестен=" + unknown) + (truncated ? " (выборка может быть неполной)" : "");
                return (dns + tcp + udp + other == 0 ? "нет записей об отказах" :
                    "порт 53=" + dns + ", прочие TCP=" + tcp + ", UDP=" + udp + ", другие=" + other +
                    ", из них фильтры Коммутатора=" + own + ", владелец неизвестен=" + unknown) +
                    (truncated ? " (выборка может быть неполной)" : "");
            }
        }

        private static bool ResolverDrop(NetEvent item, IPAddress[] resolvers, int protocol = 0)
        {
            return (protocol == 0 || item.Protocol == protocol) &&
                (item.Protocol == 6 || item.Protocol == 17) && item.RemotePort == DnsPort &&
                resolvers.Contains(item.Address(false));
        }

        internal static string VpnDropSummary(string executable, DateTime since, DateTime end, CancellationToken stop,
            List<string> details = null, IPAddress[] resolvers = null, int protocol = 0)
        {
            try
            {
                var totals = new VpnDrops();
                var filters = new Dictionary<ulong, DropFilter>();
                bool truncated = VisitDrops(executable, since, end, stop, (engine, item) =>
                {
                    if (resolvers != null && !ResolverDrop(item, resolvers, protocol)) return;
                    ulong id = unchecked((ulong)Marshal.ReadInt64(item.Details));
                    DropFilter filter;
                    if (!filters.TryGetValue(id, out filter))
                        filters[id] = filter = LookupFilter(engine, id, details != null);
                    totals.Add(item.Protocol, item.RemotePort, filter.Owner);
                    if (details != null)
                        details.Add(DropLine(item, id, unchecked((ushort)Marshal.ReadInt16(item.Details, 8)), filter));
                });
                return totals.Summary(truncated, resolvers != null);
            }
            catch (System.ComponentModel.Win32Exception error)
            {
                return ConnectivityTrace.ReadError(unchecked((uint)error.NativeErrorCode));
            }
            catch (Exception error) { return "нет данных · " + RoutingJournal.Error(error); }
        }

        private struct DropFilter
        {
            public string Owner;
            public string Rule;
        }

        private static DropFilter LookupFilter(IntPtr engine, ulong id, bool detailed)
        {
            IntPtr ptr;
            uint result = FwpmFilterGetById0(engine, id, out ptr);
            if (result != 0) return new DropFilter { Owner = UnknownOwner(result) };
            try
            {
                var filter = (Filter)Marshal.PtrToStructure(ptr, typeof(Filter));
                var info = new DropFilter { Owner = ClassifyFilter(filter.Sublayer, filter.Key, filter.Layer,
                    filter.Action.Type, filter.Display.Name) };
                if (detailed) info.Rule = DropRule(filter, info.Owner);
                return info;
            }
            finally { FwpmFreeMemory0(ref ptr); }
        }

        // Never export display strings, addresses, application IDs or user data from BFE.
        private static string DropLine(NetEvent item, ulong id, ushort layer, DropFilter filter)
        {
            string protocol = item.Protocol == 17 ? "UDP" : item.Protocol == 6 ? "TCP" : "протокол=" + item.Protocol;
            return "отказ utc=" + DateTime.FromFileTimeUtc(item.Time).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",
                CultureInfo.InvariantCulture) + " " + protocol + " port=" + item.RemotePort + " filter=" + id +
                " layer=" + layer + " owner=" + filter.Owner + " · " + (filter.Rule ??
                    (filter.Owner == "unknown-removed" ? "фильтр удалён" : "правило не определено"));
        }

        private static string DropRule(Filter filter, string owner)
        {
            var layer = filter.Layer;
            if (owner == "commutator-base")
            {
                string stage = layer == Connect || layer == Connect6 ? "подключение" :
                    layer == Receive || layer == Receive6 ? "приём" : "исходящий пакет";
                return "базовый запрет · " + stage +
                    (layer == Connect6 || layer == Receive6 || layer == OutboundPacketV6 ? " IPv6" : " IPv4");
            }
            if (owner != "commutator-policy" || filter.Weight.Type != UInt8 ||
                filter.Conditions == IntPtr.Zero || filter.ConditionCount > 3) return null;
            var fields = new HashSet<Guid>();
            bool dns = false;
            for (int i = 0; i < filter.ConditionCount; i++)
            {
                var ptr = IntPtr.Add(filter.Conditions, i * Marshal.SizeOf(typeof(Condition)));
                var field = (Condition)Marshal.PtrToStructure(ptr, typeof(Condition));
                if (field.Match != Equal || !fields.Add(field.Key)) return null;
                if (field.Key == RemotePort && field.Value.Type == UInt16)
                    dns = unchecked((ushort)field.Value.Data.ToInt64()) == DnsPort;
            }
            byte weight = unchecked((byte)filter.Weight.Data.ToInt64());
            if (weight == DnsBlockWeight && dns && fields.Count == 1 &&
                (AleLayers.Contains(layer) || AleLayers6.Contains(layer))) return "запрет внешнего DNS";
            if (layer == OutboundPacketV4 && weight == 15 && fields.SetEquals(new[] { RemoteAddress, LocalInterface }))
                return "запрет выхода FakeIP";
            if (layer != Connect) return null;
            if (weight == 15 && dns && fields.SetEquals(new[] { LocalInterface, RemotePort })) return "запрет DNS на TUN";
            if (weight == 14 && fields.SetEquals(new[] { RemoteAddress, Protocol, RemotePort }))
                return "защита локального порта Mihomo";
            return null;
        }

        internal static string UnknownOwner(uint result)
        {
            return result == FilterMissing ? "unknown-removed" : "unknown-0x" + result.ToString("X8");
        }

        internal static string ClassifyFilter(Guid group, Guid key, Guid layer, uint action, string display)
        {
            if (group != sublayer) return "other";
            if (action != Block || display != Name) return "unknown";
            return GuardRules().Any(r => r.Blocks && r.Key == key && r.Layer == layer)
                ? "commutator-base" : "commutator-policy";
        }

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterGetById0(IntPtr engine, ulong id, out IntPtr filter);
        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmNetEventCreateEnumHandle0(IntPtr engine, ref EventWindow window, out IntPtr cursor);
        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmNetEventEnum0(IntPtr engine, IntPtr cursor, uint size, out IntPtr entries, out uint count);
        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmNetEventDestroyEnumHandle0(IntPtr engine, IntPtr cursor);
    }
}
