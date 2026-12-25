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
    internal sealed partial class LeakProtection : IRoutingFilters
    {
        private const string Name = "Commutator";
        private const uint Permit = 0x1002, Block = 0x1001;
        private const uint Equal = 0, FlagsAllSet = 6, NotEqual = 10;
        private const uint UInt8 = 1, UInt16 = 2, UInt32 = 3, UInt64 = 4, ByteArray16 = 11, ByteBlob = 12,
            SecurityDescriptor = 14, V4Mask = 0x100, V6Mask = 0x101;
        private const uint DynamicSession = 1, LoopbackFlag = 1, ClearActionRight = 8, RpcAuthWinNT = 10;
        internal const byte DefaultWeight = 0, UniqueLocalWeight = 1, FallbackWeight = 2, NetworkWeight = 4, HostWeight = 6,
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
        private readonly Dictionary<uint, ulong> identities = new Dictionary<uint, ulong>();
        private string proxyPath;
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
                removedFilters++;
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

        private Condition SystemUser()
        {
            var bytes = DnsProxyAccess();
            var blob = new Blob { Size = (uint)bytes.Length, Data = Buffer(bytes) };
            IntPtr pointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Blob)));
            buffers.Add(pointer);
            Marshal.StructureToPtr(blob, pointer, false);
            return Pointer(UserId, SecurityDescriptor, pointer);
        }

        private bool dnsBlockPending;

        private void AddDnsBlocks()
        {
            foreach (Guid ale in AleLayers.Concat(AleLayers6))
                Add(ale, DnsBlockWeight, Block, Scalar(RemotePort, UInt16, DnsPort));
        }

        public void Install(IPAddress[] networkDns, string proxyPath, bool deferDns = false)
        {
            this.proxyPath = proxyPath;
            dnsBlockPending = deferDns;
            Update(() =>
            {
                foreach (var server in networkDns)
                {
                    AllowService(proxyPath, server, networkLuid, dns: true);
                    Add(OutboundPacketV4, EssentialWeight, Permit, Scalar(InterfaceIndex, UInt32, networkIndex),
                        Number(LocalInterface, networkLuid), Address(server));
                }
                if (!deferDns) AddDnsBlocks();
            });
        }

        public Action AllowTransport(TransportPermission permission)
        {
            ulong[] ids = null;
            Update(() => ids = AllowService(permission.Executable, permission.Endpoint, networkLuid,
                udpOnly: permission.UdpOnly));
            return () => Update(() => Delete(ids));
        }

        private ulong[] AllowService(string executable, IPAddress address, ulong luid, bool dns = false, bool udpOnly = false)
        {
            IntPtr application = IntPtr.Zero;
            try
            {
                Check(FwpmGetAppIdFromFileName0(executable, out application));
                var ids = new List<ulong>();
                foreach (Guid layer in AleLayers)
                {
                    // Add frees the security descriptor after each native call.
                    var conditions = new List<Condition> { Number(LocalInterface, luid), Address(address),
                        Pointer(AppId, ByteBlob, application), SystemUser() };
                    if (dns) conditions.Add(Scalar(RemotePort, UInt16, DnsPort));
                    if (udpOnly) conditions.Add(Scalar(Protocol, UInt8, (uint)ProtocolType.Udp));
                    ids.Add(Add(layer, EssentialWeight, Permit, conditions.ToArray()));
                }
                return ids.ToArray();
            }
            finally
            {
                if (application != IntPtr.Zero)
                    FwpmFreeMemory0(ref application);
            }
        }

        internal enum Destination : byte { Fallback = FallbackWeight, Network = NetworkWeight, Host = HostWeight }
        internal enum Stage { Ale, Packet, BlockNonDns }

        // A specific destination needs its own deny below its permit, otherwise
        // another adapter can match a broader rule on ALE reauthorization.
        // Keep the two in separate WFP weight ranges.
        internal struct PathRule
        {
            public readonly byte Weight;
            public readonly uint Index;
            public readonly Stage Layer;

            private PathRule(byte weight, uint index, Stage layer)
            {
                Weight = weight;
                Index = index;
                Layer = layer;
            }

            public static IEnumerable<PathRule> For(Destination destination, uint index, bool traffic = true, bool resolver = false)
            {
                byte weight = (byte)destination;
                if (destination != Destination.Fallback)
                {
                    if (index == 0 && destination == Destination.Host) weight = ClosedHostWeight;
                    yield return new PathRule(weight, 0, Stage.Ale);
                    yield return new PathRule(weight, 0, Stage.Packet);
                }
                if (index == 0) yield break;
                if (traffic) yield return new PathRule((byte)(weight + 1), index, Stage.Ale);
                // The IP layer cannot distinguish DNS from an already authorized site on the same adapter.
                else if (resolver) yield return new PathRule(weight, 0, Stage.BlockNonDns);
                yield return new PathRule((byte)(weight + 1), index, Stage.Packet);
            }
        }

        private IEnumerable<ulong> AddRules(bool v6, IEnumerable<PathRule> rules, Func<Condition> destination = null)
        {
            foreach (var rule in rules)
            {
                ulong luid = rule.Index == 0 ? 0 : Luid(rule.Index);
                if (rule.Layer == Stage.BlockNonDns)
                {
                    yield return Add(OutboundTransportV4, rule.Weight, Block, destination(),
                        Scalar(RemotePort, UInt16, DnsPort, NotEqual));
                    continue;
                }
                foreach (Guid layer in rule.Layer == Stage.Packet ? new[] { Packet(v6) } : Ale(v6))
                {
                    var conditions = new List<Condition>();
                    if (destination != null) conditions.Add(destination());
                    if (rule.Index != 0)
                    {
                        // The source address belongs to the original socket. Check
                        // the current outbound interface independently on every packet.
                        conditions.Add(Number(LocalInterface, luid));
                        if (rule.Layer == Stage.Packet) conditions.Add(Scalar(InterfaceIndex, UInt32, rule.Index));
                    }
                    yield return Add(layer, rule.Weight, rule.Index == 0 ? Block : Permit, conditions.ToArray());
                }
            }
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
                if (ConvertInterfaceIndexToLuid(index, out luid) == 0 && MatchesAdapter(index, luid))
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
                next.AddRange(AddRules(false, PathRule.For(Destination.Fallback, fallback)));
                next.AddRange(AddRules(true, PathRule.For(Destination.Fallback, fallback6)));
                foreach (var pair in networks)
                    next.AddRange(AddRules(pair.Key.IsIPv6, PathRule.For(Destination.Network, pair.Value), () => Address(pair.Key)));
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
            foreach (ulong id in AddRules(v6, PathRule.For(Destination.Host, index, allowTraffic, resolver), () => Address(address)))
                yield return id;
            if (index == 0) yield break;
            if (resolver && index != networkIndex)
                foreach (ulong id in AllowService(proxyPath, address, Luid(index), dns: true)) yield return id;
        }

        private static Guid[] Ale(bool v6) { return v6 ? AleLayers6 : AleLayers; }

        private static Guid Packet(bool v6) { return v6 ? OutboundPacketV6 : OutboundPacketV4; }

        private void Delete(IEnumerable<ulong> filters)
        {
            foreach (ulong filter in filters)
            {
                Check(FwpmFilterDeleteById0(engine, filter));
                removedFilters++;
            }
        }

        // Windows can recycle an index while an old tunnel still reports it.
        // Only a new routing session can establish a different identity for it.
        private bool MatchesAdapter(uint index, ulong luid)
        {
            ulong expected;
            if (identities.TryGetValue(index, out expected)) return expected == luid;
            identities.Add(index, luid);
            return true;
        }

        public bool IsCurrentAdapter(uint index)
        {
            ulong luid;
            return ConvertInterfaceIndexToLuid(index, out luid) == 0 && MatchesAdapter(index, luid);
        }

        private ulong Luid(uint index)
        {
            ulong luid;
            Check(ConvertInterfaceIndexToLuid(index, out luid));
            if (!MatchesAdapter(index, luid))
                throw new OpenVpnSessionException("Сетевой интерфейс изменился. Перезапустите маршрутизацию.");
            return luid;
        }

        // The UDP listener table lacks remote addresses. Keep DNS bindings for
        // peers reported by ALE, and postpone expiry on an incomplete snapshot.
        public bool AddUdpPeers(ICollection<IPAddress> open)
        {
            var filter = new EndpointTemplate { Protocol = new Value { Type = UInt8, Data = (IntPtr)ProtocolType.Udp } };
            IntPtr cursor;
            if (FwpsAleEndpointCreateEnumHandle0(engine, ref filter, out cursor) != 0) return false;
            try
            {
                const int batch = 128;
                uint count;
                do
                {
                    IntPtr entries;
                    if (FwpsAleEndpointEnum0(engine, cursor, batch, out entries, out count) != 0) return false;
                    try
                    {
                        for (int i = 0; i < count; i++)
                        {
                            var entry = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                            var peer = UdpPeer(entry);
                            if (peer != null) open.Add(peer);
                        }
                    }
                    finally { if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries); }
                } while (count == batch);
                return true;
            }
            finally { FwpsAleEndpointDestroyEnumHandle0(engine, cursor); }
        }

        internal static IPAddress UdpPeer(IntPtr entry)
        {
            var peer = (EndpointProperties)Marshal.PtrToStructure(entry, typeof(EndpointProperties));
            if (peer.Version == 0) return new IPv4Network(peer.Remote4, 32).Address;
            if (peer.Version != 1) return null;
            var bytes = BitConverter.GetBytes(peer.Remote6First).Concat(BitConverter.GetBytes(peer.Remote6Last));
            var address = new IPAddress(bytes.ToArray());
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        public void Close()
        {
            Check(FwpmEngineClose0(engine));
            engine = IntPtr.Zero;
        }

        // The base guard and dynamic policy use separate WFP handles in this service.
        private static readonly TransportWindow filterChanges = new TransportWindow();
        private int addedBlocks, addedPermits, removedFilters;

        internal static string ChangeHistory(DateTime end) { return filterChanges.Describe(end, false); }

        private void Update(Action changes, [System.Runtime.CompilerServices.CallerMemberName] string operation = "")
        {
            Check(FwpmTransactionBegin0(engine, 0));
            addedBlocks = addedPermits = removedFilters = 0;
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
            if (addedBlocks + addedPermits + removedFilters != 0)
                filterChanges.Add(DateTime.UtcNow, operation + " разрешений +" + addedPermits +
                    ", запретов +" + addedBlocks + ", удалено " + removedFilters);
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
            if (action == Block) addedBlocks++; else addedPermits++;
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
        private struct EndpointTemplate { public Value Local, Remote, Protocol, LocalPort, RemotePort; }

        // Only the prefix of FWPS_ALE_ENDPOINT_PROPERTIES0 through remoteAddress.
        [StructLayout(LayoutKind.Explicit)]
        private struct EndpointProperties
        {
            [FieldOffset(8)] public uint Version;
            [FieldOffset(28)] public uint Remote4;
            [FieldOffset(28)] public ulong Remote6First;
            [FieldOffset(36)] public ulong Remote6Last;
        }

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
        private static extern uint FwpsAleEndpointCreateEnumHandle0(IntPtr engine, ref EndpointTemplate filter, out IntPtr cursor);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpsAleEndpointEnum0(IntPtr engine, IntPtr cursor, uint size, out IntPtr entries, out uint count);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpsAleEndpointDestroyEnumHandle0(IntPtr engine, IntPtr cursor);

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
