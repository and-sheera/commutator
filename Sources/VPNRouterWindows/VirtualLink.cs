#if FAKEIP_TEST
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;

namespace Commutator
{
    internal static partial class WindowsIPv4
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct UnicastRow
        {
            public SocketAddress Address;
            public ulong InterfaceLuid;
            public uint InterfaceIndex, PrefixOrigin, SuffixOrigin, ValidLifetime, PreferredLifetime;
            public byte OnLinkPrefixLength, SkipAsSource;
            public uint DadState, Scope;
            public long Created;
        }

        [DllImport("iphlpapi.dll")]
        private static extern void InitializeUnicastIpAddressEntry(out UnicastRow row);
        [DllImport("iphlpapi.dll")]
        private static extern uint CreateUnicastIpAddressEntry(ref UnicastRow row);
        [DllImport("iphlpapi.dll")]
        private static extern uint GetUnicastIpAddressEntry(ref UnicastRow row);
        [DllImport("iphlpapi.dll")]
        private static extern uint ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);

        internal static uint VirtualIndex(ulong luid)
        {
            uint index;
            uint result = ConvertInterfaceLuidToIndex(ref luid, out index);
            if (result != 0) throw new Win32Exception((int)result);
            if (index == 0) throw new InvalidOperationException();
            return index;
        }

        internal static ManagedRoute VirtualRoute(IPPrefix pool, uint index)
        {
            if (index == 0 || pool.Prefix != (pool.IsIPv6 ? 112 : 16) ||
                Marshal.SizeOf(typeof(UnicastRow)) != 80) throw new InvalidOperationException();
            return new ManagedRoute { Address = pool.Address, Index = index, Prefix = pool.Prefix,
                NextHop = pool.IsIPv6 ? IPAddress.IPv6Any : IPAddress.Any };
        }

        // Address zero is never leased by the table. Use it as a /32 or /128,
        // with a separate on-link route. Both rows belong to a fresh, disposable
        // Wintun adapter, never to an adapter recovered by name or recycled index.
        internal static void ConfigureVirtualPool(IPPrefix pool, ulong luid, uint index, CancellationToken stop)
        {
            var route = Route(VirtualRoute(pool, index));
            route.InterfaceLuid = luid;
            UnicastRow row;
            InitializeUnicastIpAddressEntry(out row);
            row.InterfaceLuid = luid;
            row.Address = Socket(pool.Address);
            row.OnLinkPrefixLength = IPPrefix.HostPrefix(pool.Address);
            row.SkipAsSource = 0;
            uint result = CreateUnicastIpAddressEntry(ref row);
            if (result != 0) throw new Win32Exception((int)result);
            const uint tentative = 1, preferred = 4;
            for (int attempt = 0; ; attempt++)
            {
                stop.ThrowIfCancellationRequested();
                result = GetUnicastIpAddressEntry(ref row);
                if (result != 0) throw new Win32Exception((int)result);
                if (row.InterfaceIndex != index || row.InterfaceLuid != luid || row.SkipAsSource != 0)
                    throw new InvalidOperationException();
                if (row.DadState == preferred) break;
                if (row.DadState != tentative || attempt >= 10) throw new InvalidOperationException();
                stop.WaitHandle.WaitOne(500);
            }
            result = CreateIpForwardEntry2(ref route);
            if (result != 0) throw new Win32Exception((int)result);
        }
    }

    internal sealed partial class LeakProtection
    {
        private readonly HashSet<IPPrefix> guardedPools = new HashSet<IPPrefix>();

        internal Action ProtectPools(IPPrefix[] pools, ulong luid, uint index)
        {
            if (Luid(index) != luid) throw new InvalidOperationException();
            var permits = new List<ulong>();
            // Keep the denies after stopping the adapter. Applications may have
            // cached an alias. Only grants for this adapter generation are revoked.
            Update(() =>
            {
                foreach (var pool in pools)
                {
                    if (!guardedPools.Contains(pool))
                        foreach (var layer in Ale(pool.IsIPv6).Concat(new[] { Packet(pool.IsIPv6) }))
                            Add(layer, ClosedHostWeight, Block, Address(pool));
                    const byte weight = ClosedHostWeight + 1;
                    foreach (var layer in Ale(pool.IsIPv6))
                        permits.Add(Add(layer, weight, Permit, Address(pool), Number(LocalInterface, luid)));
                    permits.Add(Add(Packet(pool.IsIPv6), weight, Permit, Address(pool), Number(LocalInterface, luid),
                        Scalar(InterfaceIndex, UInt32, index)));
                }
            });
            guardedPools.UnionWith(pools);
            return () => Update(() => Delete(permits));
        }
    }

    internal sealed partial class SplitRoutingSession
    {
        private Action withdrawPools;
        private Func<IPAddress, bool> confirmAlias;

        private bool VirtualSource(IPAddress address)
        {
            return IsUnicast(address) && (!VirtualAddress(address) ||
                virtualPools.Any(pool => pool.HasValue && pool.Value.Address.Equals(address)));
        }

        // Stand-only entry point. The stand drives Poll on a single reader.
        // Never start from the normal service or in the in-memory test suite.
        internal VirtualAdapter OpenVirtualWintun(string catalog, CancellationToken stop)
        {
            lock (gate)
            {
                var filters = protection as LeakProtection;
                if (filters == null || !(system is WindowsRoutingSystem)) throw new InvalidOperationException();
                var connector = new LeakProtection.VirtualConnector(filters);
                AttachVirtualAdapter(connector.Available);
                VirtualWintun device = null;
                try
                {
                    var pools = virtualPools.Where(p => p.HasValue).Select(p => p.Value).ToArray();
                    if (pools.Length == 0) throw new InvalidOperationException();
                    stop.ThrowIfCancellationRequested();
                    ulong luid;
                    device = VirtualWintun.Create(catalog, out luid);
                    uint index = WindowsIPv4.VirtualIndex(luid);
                    withdrawPools = filters.ProtectPools(pools, luid, index);
                    foreach (var pool in pools) WindowsIPv4.ConfigureVirtualPool(pool, luid, index, stop);
                    confirmAlias = alias =>
                    {
                        IPAddress source;
                        var pool = virtualPools[IPPrefix.Host(alias).IsIPv6 ? 1 : 0];
                        return pool.HasValue && pool.Value.Contains(alias) && !pool.Value.Address.Equals(alias) &&
                            filters.IsCurrentAdapter(index) &&
                            WindowsIPv4.BestRouteOnInterface(alias, 0, out source).UsesAdapter(index, pool.Value.Prefix) &&
                            pool.Value.Address.Equals(source);
                    };
                    stop.ThrowIfCancellationRequested();
                    return new VirtualAdapter(this, device, connector, pools.Select(p => p.Address).ToArray());
                }
                catch
                {
                    try { DetachVirtualAdapter(); }
                    finally { if (device != null) device.Dispose(); }
                    throw;
                }
            }
        }
    }
}
#endif
