using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Commutator
{
    // IPv4 and IPv6 get the same rules on their own layers, as the Mac's PF policy gives both
    // families one table per direction.
    internal sealed class LeakProtection : IRoutingFilters
    {
        private const string Name = "Commutator";
        private const uint Permit = 0x1002, Block = 0x1001;
        private const uint Equal = 0, FlagsAllSet = 6, NotEqual = 10;
        private const uint UInt8 = 1, UInt16 = 2, UInt32 = 3, UInt64 = 4, ByteArray16 = 11, ByteBlob = 12,
            V4Mask = 0x100, V6Mask = 0x101;
        private const uint DynamicSession = 1, LoopbackFlag = 1, ClearActionRight = 8, RpcAuthWinNT = 10;
        internal const byte DefaultWeight = 0, UniqueLocalWeight = 1, FallbackWeight = 2, NetworkWeight = 3, HostWeight = 4,
            DnsBlockWeight = 8, EssentialWeight = 12;
        /// Link-local and multicast never leave the link, whatever interface carries them.
        internal static readonly IPPrefix[] LinkScope6 =
            { new IPPrefix(IPAddress.Parse("fe80::"), 10), new IPPrefix(IPAddress.Parse("ff00::"), 8) };
        /// Unique local IPv6 is not routed on the internet. It passes below the directions, so a VPN
        /// that pushes such a network keeps its kill switch.
        internal static readonly IPPrefix UniqueLocal6 = new IPPrefix(IPAddress.Parse("fc00::"), 7);
        private const ushort DnsPort = 53;
        private static readonly Guid Connect = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        private static readonly Guid Receive = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        private static readonly Guid Connect6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
        private static readonly Guid Receive6 = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");
        private static readonly Guid OutboundPacketV4 = new Guid("1e5c9fae-8a84-4135-a331-950b54229ecd");
        private static readonly Guid OutboundPacketV6 = new Guid("a3b3ab6b-3564-488c-9117-f34e82142763");
        private static readonly Guid AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        private static readonly Guid Flags = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
        private static readonly Guid InterfaceIndex = new Guid("667fd755-d695-434a-8af5-d3835a1259bc");
        private static readonly Guid LocalInterface = new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
        private static readonly Guid RemoteAddress = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        private static readonly Guid RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
        private static readonly Guid LocalPort = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
        private static readonly Guid Protocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
        private static readonly Guid[] AleLayers = { Connect, Receive };
        private static readonly Guid[] AleLayers6 = { Connect6, Receive6 };
        // Unmanaged copies of IPv6 condition values, freed once their filter is added.
        private readonly List<IntPtr> buffers = new List<IntPtr>();
        private readonly Guid sublayer = Guid.NewGuid();
        private readonly uint networkIndex;
        private readonly ulong networkLuid;
        private readonly Dictionary<uint, AdapterGuard> guardedAdapters = new Dictionary<uint, AdapterGuard>();
        private readonly List<ulong> policy = new List<ulong>();
        private readonly Dictionary<IPAddress, ulong[]> paths = new Dictionary<IPAddress, ulong[]>();
        private IntPtr engine;

        public LeakProtection(uint networkIndex)
        {
            this.networkIndex = networkIndex;
            networkLuid = Luid(networkIndex);
            var session = new Session { Display = new DisplayData { Name = Name }, Flags = DynamicSession };
            Check(FwpmEngineOpen0(IntPtr.Zero, RpcAuthWinNT, IntPtr.Zero, ref session, out engine));
        }

        public void Install(IPAddress[] networkDns, string openVpnPath, string amneziaPath, string proxyPath)
        {
            IntPtr openVpn = IntPtr.Zero, amnezia = IntPtr.Zero, dnsProxy = IntPtr.Zero;
            try
            {
                if (openVpnPath != null)
                    Check(FwpmGetAppIdFromFileName0(openVpnPath, out openVpn));
                if (amneziaPath != null)
                    Check(FwpmGetAppIdFromFileName0(amneziaPath, out amnezia));
                Check(FwpmGetAppIdFromFileName0(proxyPath, out dnsProxy));
                Update(() =>
                {
                    var layer = new Sublayer { Key = sublayer, Display = new DisplayData { Name = Name }, Weight = ushort.MaxValue };
                    Check(FwpmSubLayerAdd0(engine, ref layer, IntPtr.Zero));
                    foreach (Guid ale in AleLayers)
                    {
                        Add(ale, EssentialWeight, Permit, Scalar(Flags, UInt32, LoopbackFlag, FlagsAllSet));
                        Add(ale, EssentialWeight, Permit, Number(LocalInterface, networkLuid), Scalar(Protocol, UInt8, (uint)ProtocolType.Udp),
                            Scalar(LocalPort, UInt16, 68), Scalar(RemotePort, UInt16, 67));
                        foreach (var server in networkDns)
                            Add(ale, EssentialWeight, Permit, Number(LocalInterface, networkLuid), Address(server),
                                Scalar(RemotePort, UInt16, DnsPort), Pointer(AppId, ByteBlob, dnsProxy));
                        Add(ale, DnsBlockWeight, Block, Scalar(RemotePort, UInt16, DnsPort));
                        Add(ale, DefaultWeight, Block);
                    }
                    foreach (Guid ale in AleLayers6)
                    {
                        Add(ale, EssentialWeight, Permit, Scalar(Flags, UInt32, LoopbackFlag, FlagsAllSet));
                        foreach (var scope in LinkScope6)
                            Add(ale, EssentialWeight, Permit, Address(scope));
                        // The proxy asks only the usual network's IPv4 resolvers.
                        Add(ale, DnsBlockWeight, Block, Scalar(RemotePort, UInt16, DnsPort));
                        Add(ale, UniqueLocalWeight, Permit, Address(UniqueLocal6));
                        Add(ale, DefaultWeight, Block);
                    }
                    if (openVpn != IntPtr.Zero)
                        AddTransportFilters(openVpn, udpOnly: false);
                    if (amnezia != IntPtr.Zero)
                        AddTransportFilters(amnezia, udpOnly: true);
                });
            }
            finally
            {
                if (openVpn != IntPtr.Zero)
                    FwpmFreeMemory0(ref openVpn);
                if (amnezia != IntPtr.Zero)
                    FwpmFreeMemory0(ref amnezia);
                if (dnsProxy != IntPtr.Zero)
                    FwpmFreeMemory0(ref dnsProxy);
            }
        }

        public void AllowTransport(string executable, bool udpOnly)
        {
            IntPtr application = IntPtr.Zero;
            try
            {
                Check(FwpmGetAppIdFromFileName0(executable, out application));
                Update(() => AddTransportFilters(application, udpOnly));
            }
            finally
            {
                if (application != IntPtr.Zero)
                    FwpmFreeMemory0(ref application);
            }
        }

        private void AddTransportFilters(IntPtr application, bool udpOnly)
        {
            var conditions = new List<Condition> { Number(LocalInterface, networkLuid), Pointer(AppId, ByteBlob, application) };
            if (udpOnly)
                conditions.Add(Scalar(Protocol, UInt8, (uint)ProtocolType.Udp));
            var fields = conditions.ToArray();
            foreach (Guid layer in AleLayers)
                Add(layer, EssentialWeight, Permit, fields);
        }

        public void SetPolicy(FilterPolicy target, IEnumerable<IPAddress> invalidate)
        {
            uint fallback = target.Fallback, fallback6 = target.Fallback6;
            var tunnels = target.Tunnels;
            var networks = target.Networks;
            var next = new List<ulong>();
            var adapters = new Dictionary<uint, ulong>();
            foreach (uint index in tunnels)
            {
                ulong luid;
                if (ConvertInterfaceIndexToLuid(index, out luid) == 0)
                    adapters.Add(index, luid);
            }
            var expired = guardedAdapters.Where(pair =>
            {
                ulong luid;
                return ConvertInterfaceIndexToLuid(pair.Key, out luid) != 0 || luid != pair.Value.Luid;
            }).Select(pair => pair.Key).ToArray();
            var guards = guardedAdapters.Where(pair => !expired.Contains(pair.Key)).ToDictionary(pair => pair.Key, pair => pair.Value);
            var blocked = new Dictionary<IPAddress, ulong[]>();
            Update(() =>
            {
                Delete(policy);
                Delete(expired.SelectMany(index => new[] { guardedAdapters[index].Filter, guardedAdapters[index].Filter6 }));
                if (fallback != 0)
                    foreach (Guid ale in AleLayers)
                        next.Add(Add(ale, FallbackWeight, Permit, Number(LocalInterface, Luid(fallback))));
                if (fallback6 != 0)
                    foreach (Guid ale in AleLayers6)
                        next.Add(Add(ale, FallbackWeight, Permit, Number(LocalInterface, Luid(fallback6))));
                foreach (var pair in networks)
                {
                    bool v6 = pair.Key.IsIPv6;
                    if (pair.Value != 0)
                    {
                        ulong luid = Luid(pair.Value);
                        foreach (Guid ale in Ale(v6))
                            next.Add(Add(ale, NetworkWeight, Permit, Address(pair.Key), Number(LocalInterface, luid)));
                        next.Add(Add(Packet(v6), NetworkWeight, Permit, Address(pair.Key),
                            Scalar(InterfaceIndex, UInt32, pair.Value)));
                    }
                    next.Add(pair.Value == 0
                        ? Add(Packet(v6), NetworkWeight, Block, Address(pair.Key))
                        : Add(Packet(v6), NetworkWeight, Block, Address(pair.Key), Scalar(InterfaceIndex, UInt32, pair.Value, NotEqual)));
                }
                // Keep the source guard until the adapter disappears, including while a removed tunnel is closing.
                foreach (var adapter in adapters.Where(pair => !guards.ContainsKey(pair.Key)))
                    guards.Add(adapter.Key, new AdapterGuard
                    {
                        Luid = adapter.Value,
                        Filter = Add(OutboundPacketV4, EssentialWeight, Block, Number(LocalInterface, adapter.Value),
                            Scalar(InterfaceIndex, UInt32, adapter.Key, NotEqual)),
                        Filter6 = Add(OutboundPacketV6, EssentialWeight, Block, Number(LocalInterface, adapter.Value),
                            Scalar(InterfaceIndex, UInt32, adapter.Key, NotEqual))
                    });
                foreach (uint index in guards.Keys.Where(candidate => candidate != fallback))
                    next.Add(Add(OutboundPacketV4, DefaultWeight, Block, Scalar(InterfaceIndex, UInt32, index)));
                // A tunnel without IPv6 carries none: only what a direction lets through reaches it.
                foreach (uint index in guards.Keys.Where(candidate => candidate != fallback6))
                    next.Add(Add(OutboundPacketV6, DefaultWeight, Block, Scalar(InterfaceIndex, UInt32, index)));
                foreach (var address in invalidate)
                {
                    ulong[] previous;
                    if (paths.TryGetValue(address, out previous))
                        Delete(previous);
                    blocked.Add(address, AddPath(address, 0, false, false).ToArray());
                }
            });
            guardedAdapters.Clear();
            foreach (var pair in guards)
                guardedAdapters.Add(pair.Key, pair.Value);
            policy.Clear();
            policy.AddRange(next);
            foreach (var pair in blocked)
                paths[pair.Key] = pair.Value;
        }

        private struct AdapterGuard
        {
            public ulong Luid, Filter, Filter6;
        }

        public void ForgetDestinations(IEnumerable<IPAddress> addresses)
        {
            var removed = addresses.Where(paths.ContainsKey).ToArray();
            if (removed.Length == 0)
                return;
            Update(() =>
            {
                foreach (var address in removed)
                    Delete(paths[address]);
            });
            foreach (var address in removed)
                paths.Remove(address);
        }

        public void AllowDestinations(uint index, IEnumerable<IPAddress> destinations, bool resolver = false,
            bool allowTraffic = true)
        {
            var addresses = destinations.ToArray();
            if (addresses.Length == 0)
                return;
            var next = new Dictionary<IPAddress, ulong[]>();
            Update(() =>
            {
                foreach (var address in addresses)
                {
                    ulong[] previous;
                    if (paths.TryGetValue(address, out previous))
                        Delete(previous);
                    next.Add(address, AddPath(address, index, resolver, allowTraffic).ToArray());
                }
            });
            foreach (var pair in next)
                paths[pair.Key] = pair.Value;
        }

        private IEnumerable<ulong> AddPath(IPAddress address, uint index, bool resolver, bool allowTraffic)
        {
            bool v6 = address.AddressFamily == AddressFamily.InterNetworkV6;
            if (index != 0)
            {
                ulong luid = Luid(index);
                foreach (Guid ale in Ale(v6))
                {
                    if (allowTraffic)
                        yield return Add(ale, HostWeight, Permit, Number(LocalInterface, luid), Address(address));
                    if (resolver && index != networkIndex)
                        yield return Add(ale, EssentialWeight, Permit, Number(LocalInterface, luid), Address(address),
                            Scalar(RemotePort, UInt16, DnsPort));
                }
                yield return Add(Packet(v6), HostWeight, Permit, Address(address), Scalar(InterfaceIndex, UInt32, index));
            }
            // This also blocks previously authorized flows when the chosen path changes.
            yield return index == 0 ? Add(Packet(v6), HostWeight, Block, Address(address)) :
                Add(Packet(v6), HostWeight, Block, Address(address), Scalar(InterfaceIndex, UInt32, index, NotEqual));
        }

        private static Guid[] Ale(bool v6) { return v6 ? AleLayers6 : AleLayers; }

        private static Guid Packet(bool v6) { return v6 ? OutboundPacketV6 : OutboundPacketV4; }

        private void Delete(IEnumerable<ulong> filters)
        {
            foreach (ulong filter in filters)
                Check(FwpmFilterDeleteById0(engine, filter));
        }

        private static ulong Luid(uint index)
        {
            ulong luid;
            Check(ConvertInterfaceIndexToLuid(index, out luid));
            return luid;
        }

        public void Close()
        {
            Check(FwpmEngineClose0(engine));
            engine = IntPtr.Zero;
        }

        private void Update(Action changes)
        {
            Check(FwpmTransactionBegin0(engine, 0));
            try
            {
                changes();
                Check(FwpmTransactionCommit0(engine));
            }
            catch
            {
                FwpmTransactionAbort0(engine);
                throw;
            }
        }

        private ulong Add(Guid layer, byte weight, uint action, params Condition[] conditions)
        {
            uint result;
            ulong id;
            var filter = new Filter
            {
                Display = new DisplayData { Name = Name }, Flags = action == Block ? ClearActionRight : 0u,
                Layer = layer, Sublayer = sublayer, Weight = new Value { Type = UInt8, Data = new IntPtr(weight) },
                ConditionCount = (uint)conditions.Length, Action = new FilterAction { Type = action }
            };
            var pinned = GCHandle.Alloc(conditions, GCHandleType.Pinned);
            var numbers = new List<IntPtr>();
            try
            {
                // FWP_UINT64 holds a pointer. The remaining condition values are inline or already pointers.
                for (int i = 0; i < conditions.Length; i++)
                {
                    if (conditions[i].Value.Type != UInt64 && conditions[i].Value.Type != V4Mask)
                        continue;
                    IntPtr number = Marshal.AllocHGlobal(sizeof(ulong));
                    numbers.Add(number);
                    Marshal.WriteInt64(number, conditions[i].Value.Data.ToInt64());
                    conditions[i].Value.Data = number;
                }
                if (conditions.Length != 0)
                    filter.Conditions = pinned.AddrOfPinnedObject();
                result = FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out id);
            }
            finally
            {
                foreach (IntPtr number in numbers.Concat(buffers))
                    Marshal.FreeHGlobal(number);
                buffers.Clear();
                pinned.Free();
            }
            Check(result);
            return id;
        }

        private Condition Address(IPAddress address)
        {
            if (address.AddressFamily == AddressFamily.InterNetworkV6)
                return Pointer(RemoteAddress, ByteArray16, Buffer(address.GetAddressBytes()));
            return Scalar(RemoteAddress, UInt32, IPv4Network.Number(address));
        }

        private Condition Address(IPPrefix network)
        {
            // FWP_V6_ADDR_AND_MASK is the address in network order, then the prefix length.
            if (network.IsIPv6)
                return Pointer(RemoteAddress, V6Mask, Buffer(network.Address.GetAddressBytes().Concat(new[] { network.Prefix }).ToArray()));
            var v4 = new IPv4Network(IPv4Network.Number(network.Address), network.Prefix);
            // FWP_V4_ADDR_AND_MASK is two UINT32 fields in host byte order.
            return Pointer(RemoteAddress, V4Mask, new IntPtr(unchecked((long)((ulong)v4.Mask << 32 | v4.Value))));
        }

        private IntPtr Buffer(byte[] bytes)
        {
            IntPtr buffer = Marshal.AllocHGlobal(bytes.Length);
            buffers.Add(buffer);
            Marshal.Copy(bytes, 0, buffer, bytes.Length);
            return buffer;
        }

        private static Condition Scalar(Guid key, uint type, uint value, uint match = Equal)
        {
            return new Condition { Key = key, Match = match, Value = new Value { Type = type, Data = new IntPtr(value) } };
        }

        private static Condition Number(Guid key, ulong value)
        {
            return Pointer(key, UInt64, new IntPtr(unchecked((long)value)));
        }

        private static Condition Pointer(Guid key, uint type, IntPtr value)
        {
            return new Condition { Key = key, Match = Equal, Value = new Value { Type = type, Data = value } };
        }

        private static void Check(uint result)
        {
            if (result != 0)
                throw new OpenVpnSessionException("Ошибка сетевой фильтрации Windows (0x" + result.ToString("X8") + ").");
        }

        // The WFP structures use the 64-bit Windows ABI of the stand build.
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DisplayData { public string Name, Description; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Session
        {
            public Guid Key;
            public DisplayData Display;
            public uint Flags, Timeout, ProcessId;
            public IntPtr Sid;
            public string Username;
            public int KernelMode;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Blob { public uint Size; public IntPtr Data; }

        [StructLayout(LayoutKind.Sequential)]
        private struct Sublayer
        {
            public Guid Key;
            public DisplayData Display;
            public uint Flags;
            public IntPtr Provider;
            public Blob ProviderData;
            public ushort Weight;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Value { public uint Type; public IntPtr Data; }

        [StructLayout(LayoutKind.Sequential)]
        private struct Condition { public Guid Key; public uint Match; public Value Value; }

        [StructLayout(LayoutKind.Sequential)]
        private struct FilterAction { public uint Type; public Guid Key; }

        [StructLayout(LayoutKind.Sequential)]
        private struct Filter
        {
            public Guid Key;
            public DisplayData Display;
            public uint Flags;
            public IntPtr Provider;
            public Blob ProviderData;
            public Guid Layer, Sublayer;
            public Value Weight;
            public uint ConditionCount;
            public IntPtr Conditions;
            public FilterAction Action;
            public ulong RawContext, ContextPadding;
            public IntPtr Reserved;
            public ulong Id;
            public Value EffectiveWeight;
        }

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterDeleteById0(IntPtr engine, ulong id);

        [DllImport("iphlpapi.dll")]
        private static extern uint ConvertInterfaceIndexToLuid(uint index, out ulong luid);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmEngineOpen0(IntPtr server, uint authentication, IntPtr identity, ref Session session, out IntPtr engine);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmEngineClose0(IntPtr engine);

        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint FwpmGetAppIdFromFileName0(string path, out IntPtr appId);

        [DllImport("fwpuclnt.dll")]
        private static extern void FwpmFreeMemory0(ref IntPtr memory);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer sublayer, IntPtr security);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr security, out ulong id);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmTransactionCommit0(IntPtr engine);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmTransactionAbort0(IntPtr engine);
    }
}
