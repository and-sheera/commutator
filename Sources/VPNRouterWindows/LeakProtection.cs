using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;

namespace Commutator
{
    internal enum GuardMode { Off, UntilReboot, RestoreAtBoot }

    // IPv4 and IPv6 get the same rules on their own layers, as the Mac's PF policy gives both
    // families one table per direction.
    internal sealed class LeakProtection : IRoutingFilters
    {
        private const string Name = "Commutator";
        private const uint Permit = 0x1002, Block = 0x1001;
        private const uint Equal = 0, FlagsAllSet = 6, NotEqual = 10;
        private const uint UInt8 = 1, UInt16 = 2, UInt32 = 3, UInt64 = 4, ByteArray16 = 11, ByteBlob = 12,
            SecurityDescriptor = 14, V4Mask = 0x100, V6Mask = 0x101;
        private const uint DynamicSession = 1, LoopbackFlag = 1, ClearActionRight = 8, RpcAuthWinNT = 10;
        internal const byte DefaultWeight = 0, UniqueLocalWeight = 1, FallbackWeight = 2, NetworkWeight = 3, HostWeight = 4,
            DnsBlockWeight = 8, EssentialWeight = 12, ClosedHostWeight = 13;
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
        private static readonly Guid OutboundTransportV4 = new Guid("09e61aea-d214-46e2-9b21-b26b0b2f28c8");
        private static readonly Guid AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        private static readonly Guid UserId = new Guid("af043a0a-b34d-4f86-979c-c90371af6e66");
        private static readonly Guid Flags = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
        private static readonly Guid InterfaceIndex = new Guid("667fd755-d695-434a-8af5-d3835a1259bc");
        private static readonly Guid LocalInterface = new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
        private static readonly Guid RemoteAddress = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        private static readonly Guid RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
        private static readonly Guid LocalPort = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
        private static readonly Guid Protocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
        private static readonly Guid[] AleLayers = { Connect, Receive };
        private static readonly Guid[] AleLayers6 = { Connect6, Receive6 };
        // Unmanaged copies of condition values, freed once their filter is added.
        private readonly List<IntPtr> buffers = new List<IntPtr>();
        // Dynamic permits must share the same sublayer with the lower-weight base blocks.
        // These keys belong to this installation across process restarts and upgrades.
        private static readonly Guid sublayer = new Guid("9820aa55-4437-4466-94b9-740f372e6d13");
        private const uint Persistent = 1, FilterMissing = 0x80320003, SublayerMissing = 0x80320007;
        private readonly uint networkIndex;
        private readonly ulong networkLuid;
        private readonly Dictionary<uint, AdapterGuard> guardedAdapters = new Dictionary<uint, AdapterGuard>();
        private readonly List<ulong> policy = new List<ulong>();
        private readonly Dictionary<IPAddress, ulong[]> paths = new Dictionary<IPAddress, ulong[]>();
        private IntPtr engine;

        private LeakProtection(bool dynamicSession)
        {
            var session = new Session { Display = new DisplayData { Name = Name }, Flags = dynamicSession ? DynamicSession : 0 };
            Check(FwpmEngineOpen0(IntPtr.Zero, RpcAuthWinNT, IntPtr.Zero, ref session, out engine));
        }

        public LeakProtection(uint networkIndex) : this(true)
        {
            this.networkIndex = networkIndex;
            try { networkLuid = Luid(networkIndex); }
            catch { Close(); throw; }
        }

        public static void SetGuard(GuardMode mode)
        {
            var guard = new LeakProtection(false);
            try { guard.Update(() => guard.ReplaceGuard(mode)); }
            finally { guard.Close(); }
        }

        private void ReplaceGuard(GuardMode mode)
        {
            IntPtr existing;
            Guid key = sublayer;
            uint result = FwpmSubLayerGetByKey0(engine, ref key, out existing);
            if (result == SublayerMissing)
            {
                if (mode == GuardMode.Off) return;
                var layer = new Sublayer { Key = key, Display = new DisplayData { Name = Name },
                    Flags = Persistent, Weight = ushort.MaxValue };
                Check(FwpmSubLayerAdd0(engine, ref layer, IntPtr.Zero));
            }
            else
            {
                Check(result);
                try
                {
                    var layer = (Sublayer)Marshal.PtrToStructure(existing, typeof(Sublayer));
                    if (layer.Display.Name != Name || layer.Provider != IntPtr.Zero)
                        throw new OpenVpnSessionException("Подуровень фильтрации занят другой программой.");
                }
                finally { FwpmFreeMemory0(ref existing); }
            }

            foreach (var rule in GuardRules()) ReplaceBaseFilter(mode, rule);
            if (mode == GuardMode.Off) Check(FwpmSubLayerDeleteByKey0(engine, ref key));
        }

        internal enum GuardRuleKind : byte { BlockAll = 1, Loopback = 2, Dhcp = 3 }

        internal struct GuardRule
        {
            public readonly Guid Key, Layer;
            public readonly GuardRuleKind Kind;
            public bool Blocks { get { return Kind == GuardRuleKind.BlockAll; } }

            public GuardRule(Guid layer, GuardRuleKind kind)
            {
                Layer = layer;
                Kind = kind;
                // Stable across processes and versions. Never enumerate or delete by display name.
                byte[] bytes = sublayer.ToByteArray();
                byte[] other = layer.ToByteArray();
                for (int i = 0; i < bytes.Length; i++) bytes[i] ^= other[i];
                bytes[15] ^= (byte)kind;
                Key = new Guid(bytes);
            }
        }

        internal static IEnumerable<GuardRule> GuardRules()
        {
            foreach (var layer in AleLayers.Concat(AleLayers6).Concat(new[] { OutboundPacketV4, OutboundPacketV6 }))
            {
                yield return new GuardRule(layer, GuardRuleKind.BlockAll);
                yield return new GuardRule(layer, GuardRuleKind.Loopback);
            }
            foreach (var layer in AleLayers) yield return new GuardRule(layer, GuardRuleKind.Dhcp);
            yield return new GuardRule(OutboundPacketV4, GuardRuleKind.Dhcp);
        }

        private void ReplaceBaseFilter(GuardMode mode, GuardRule rule)
        {
            Guid key = rule.Key;
            uint action = rule.Blocks ? Block : Permit;
            IntPtr previous;
            uint result = FwpmFilterGetByKey0(engine, ref key, out previous);
            if (result != FilterMissing)
            {
                Check(result);
                try
                {
                    var filter = (Filter)Marshal.PtrToStructure(previous, typeof(Filter));
                    if (filter.Sublayer != sublayer || filter.Layer != rule.Layer || filter.Display.Name != Name ||
                        filter.Provider != IntPtr.Zero || filter.Action.Type != action)
                        throw new OpenVpnSessionException("Идентификатор фильтра занят другой программой.");
                }
                finally { FwpmFreeMemory0(ref previous); }
                Check(FwpmFilterDeleteByKey0(engine, ref key));
            }
            if (mode == GuardMode.Off) return;
            var conditions = Array.Empty<Condition>();
            if (rule.Kind == GuardRuleKind.Loopback)
                conditions = new[] { Scalar(Flags, UInt32, LoopbackFlag, FlagsAllSet) };
            // DHCP discovery must work before there is an interface or a gateway to bind to.
            if (rule.Kind == GuardRuleKind.Dhcp)
                conditions = rule.Layer == OutboundPacketV4 ? new[] { Address(IPAddress.Broadcast) } :
                    new[] { Scalar(Protocol, UInt8, (uint)ProtocolType.Udp), Scalar(LocalPort, UInt16, 68), Scalar(RemotePort, UInt16, 67) };
            AddFilter(key, mode == GuardMode.RestoreAtBoot ? Persistent : 0, rule.Layer,
                rule.Blocks ? DefaultWeight : EssentialWeight, action, conditions);
        }

        // The desktop client runs from the same binary. Only LocalSystem receives
        // FWP_ACTRL_MATCH_FILTER on the ALE user condition.
        internal static byte[] DnsProxyAccess()
        {
            var descriptor = new RawSecurityDescriptor("O:SYG:SYD:P(A;;0x1;;;SY)");
            var bytes = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(bytes, 0);
            return bytes;
        }

        private Condition ProxyUser()
        {
            var bytes = DnsProxyAccess();
            var blob = new Blob { Size = (uint)bytes.Length, Data = Buffer(bytes) };
            IntPtr pointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Blob)));
            buffers.Add(pointer);
            Marshal.StructureToPtr(blob, pointer, false);
            return Pointer(UserId, SecurityDescriptor, pointer);
        }

        public void Install(IPAddress[] networkDns, string proxyPath)
        {
            IntPtr dnsProxy = IntPtr.Zero;
            try
            {
                Check(FwpmGetAppIdFromFileName0(proxyPath, out dnsProxy));
                Update(() =>
                {
                    foreach (Guid ale in AleLayers)
                    {
                        foreach (var server in networkDns)
                            Add(ale, EssentialWeight, Permit, Number(LocalInterface, networkLuid), Address(server),
                                Scalar(RemotePort, UInt16, DnsPort), Pointer(AppId, ByteBlob, dnsProxy), ProxyUser());
                        Add(ale, DnsBlockWeight, Block, Scalar(RemotePort, UInt16, DnsPort));
                    }
                    foreach (var server in networkDns)
                        Add(OutboundPacketV4, EssentialWeight, Permit, Scalar(InterfaceIndex, UInt32, networkIndex), Address(server));
                    foreach (Guid ale in AleLayers6)
                        Add(ale, DnsBlockWeight, Block, Scalar(RemotePort, UInt16, DnsPort));
                });
            }
            finally
            {
                if (dnsProxy != IntPtr.Zero)
                    FwpmFreeMemory0(ref dnsProxy);
            }
        }

        public Action AllowTransport(TransportPermission permission)
        {
            IntPtr application = IntPtr.Zero;
            try
            {
                Check(FwpmGetAppIdFromFileName0(permission.Executable, out application));
                var ids = new List<ulong>();
                Update(() =>
                {
                    var conditions = new List<Condition> { Number(LocalInterface, networkLuid),
                        Pointer(AppId, ByteBlob, application), Address(permission.Endpoint) };
                    if (permission.UdpOnly) conditions.Add(Scalar(Protocol, UInt8, (uint)ProtocolType.Udp));
                    foreach (Guid layer in AleLayers)
                        ids.Add(Add(layer, EssentialWeight, Permit, conditions.ToArray()));
                });
                return () => Update(() => Delete(ids));
            }
            finally
            {
                if (application != IntPtr.Zero)
                    FwpmFreeMemory0(ref application);
            }
        }

        private void AddFallback(List<ulong> filters, uint index, bool ipv6)
        {
            if (index == 0) return;
            filters.Add(Add(Packet(ipv6), FallbackWeight, Permit, Scalar(InterfaceIndex, UInt32, index)));
            ulong luid = Luid(index);
            foreach (Guid layer in Ale(ipv6))
                filters.Add(Add(layer, FallbackWeight, Permit, Number(LocalInterface, luid)));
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
                foreach (var layer in AleLayers6.Concat(new[] { OutboundPacketV6 }))
                {
                    foreach (var scope in LinkScope6) next.Add(Add(layer, EssentialWeight, Permit, Address(scope)));
                    next.Add(Add(layer, UniqueLocalWeight, Permit, Address(UniqueLocal6)));
                }
                AddFallback(next, fallback, false);
                AddFallback(next, fallback6, true);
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
            if (index == 0)
            {
                // Invalidation must also outweigh the bootstrap packet permit for network DNS.
                foreach (Guid ale in Ale(v6))
                    yield return Add(ale, ClosedHostWeight, Block, Address(address));
                yield return Add(Packet(v6), ClosedHostWeight, Block, Address(address));
                yield break;
            }
            ulong luid = Luid(index);
            foreach (Guid ale in Ale(v6))
            {
                if (allowTraffic)
                    yield return Add(ale, HostWeight, Permit, Number(LocalInterface, luid), Address(address));
                else
                    yield return Add(ale, HostWeight, Block, Address(address));
                if (resolver && index != networkIndex)
                    yield return Add(ale, EssentialWeight, Permit, Number(LocalInterface, luid), Address(address),
                        Scalar(RemotePort, UInt16, DnsPort));
            }
            // ALE restricts new connections. The IP layer cannot distinguish DNS
            // from previously authorized site traffic on the same adapter.
            if (resolver && !allowTraffic && !v6)
                yield return Add(OutboundTransportV4, HostWeight, Block, Address(address),
                    Scalar(RemotePort, UInt16, DnsPort, NotEqual));
            yield return Add(Packet(v6), HostWeight, Permit, Address(address), Scalar(InterfaceIndex, UInt32, index));
            // This also blocks previously authorized flows when the chosen path changes.
            yield return Add(Packet(v6), HostWeight, Block, Address(address), Scalar(InterfaceIndex, UInt32, index, NotEqual));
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
            return AddFilter(Guid.Empty, 0, layer, weight, action, conditions);
        }

        private ulong AddFilter(Guid key, uint flags, Guid layer, byte weight, uint action, Condition[] conditions)
        {
            uint result;
            ulong id;
            var filter = new Filter
            {
                Key = key, Display = new DisplayData { Name = Name }, Flags = flags | (action == Block ? ClearActionRight : 0u),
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
        private static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr layer);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);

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
