#if FAKEIP
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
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
        private static Func<bool> BeginVirtualAddress(IPPrefix pool, ulong luid, uint index)
        {
            UnicastRow row;
            InitializeUnicastIpAddressEntry(out row);
            row.InterfaceLuid = luid;
            row.Address = Socket(pool.Address);
            row.OnLinkPrefixLength = IPPrefix.HostPrefix(pool.Address);
            row.SkipAsSource = 0;
            uint result = CreateUnicastIpAddressEntry(ref row);
            if (result != 0) throw new Win32Exception((int)result);
            return () =>
            {
                const uint tentative = 1, preferred = 4;
                uint status = GetUnicastIpAddressEntry(ref row);
                if (status != 0) throw new Win32Exception((int)status);
                if (row.InterfaceIndex != index || row.InterfaceLuid != luid || row.SkipAsSource != 0 ||
                    (row.DadState != preferred && row.DadState != tentative)) throw new InvalidOperationException();
                return row.DadState == preferred;
            };
        }

        internal static void ConfigureVirtualPools(IPPrefix[] pools, Func<IPPrefix, Func<bool>> begin,
            Action<IPPrefix> publish, Action wait, CancellationToken stop)
        {
            // Let Windows validate both families concurrently. A partial set must
            // never be advertised as ready, even if the first address is usable.
            var checks = new List<Func<bool>>();
            foreach (var pool in pools)
            {
                stop.ThrowIfCancellationRequested();
                checks.Add(begin(pool));
            }
            for (int attempt = 0; ; attempt++)
            {
                stop.ThrowIfCancellationRequested();
                bool ready = true;
                foreach (var check in checks) ready &= check();
                if (ready) break;
                if (attempt >= 50) throw new InvalidOperationException();
                wait();
            }
            foreach (var pool in pools)
            {
                stop.ThrowIfCancellationRequested();
                publish(pool);
            }
        }

        internal static void InstallVirtualPools(IPPrefix[] pools, ulong luid, uint index, CancellationToken stop)
        {
            ConfigureVirtualPools(pools, pool => BeginVirtualAddress(pool, luid, index), pool =>
            {
                var route = Route(VirtualRoute(pool, index));
                route.InterfaceLuid = luid;
                uint result = CreateIpForwardEntry2(ref route);
                if (result != 0) throw new Win32Exception((int)result);
            }, () => stop.WaitHandle.WaitOne(100), stop);
        }
    }

    internal sealed partial class LeakProtection
    {
        private readonly HashSet<IPPrefix> guardedPools = new HashSet<IPPrefix>();

#if SINGBOX
        internal ulong VirtualLuid(uint index) { return Luid(index); }

        internal void CloseNativePools(IPPrefix[] pools)
        {
            Update(() => { foreach (var pool in pools) BlockPool(pool); });
            guardedPools.UnionWith(pools);
        }
#endif

        private void BlockPool(IPPrefix pool)
        {
            if (!guardedPools.Contains(pool))
                foreach (var layer in Ale(pool.IsIPv6).Concat(new[] { Packet(pool.IsIPv6) }))
                    Add(layer, ClosedHostWeight, Block, Address(pool));
        }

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
                    BlockPool(pool);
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

#if !SINGBOX
        private bool VirtualSource(IPAddress address)
        {
            return IsUnicast(address) && (!VirtualAddress(address) ||
                virtualPools.Any(pool => pool.HasValue && pool.Value.Address.Equals(address)));
        }

#endif
        // Only the explicit preview service opens a Windows adapter.
        internal VirtualAdapter OpenVirtualWintun(string catalog, CancellationToken stop, Action<string> trace)
        {
            lock (gate)
            {
                var filters = protection as LeakProtection;
                if (filters == null || !(system is WindowsRoutingSystem)) throw new InvalidOperationException();
                var timer = Stopwatch.StartNew();
                Action<string> measured = stage =>
                {
                    if (trace != null) trace("Запуск · FakeIP · " + stage + " · этап=" + timer.ElapsedMilliseconds + " мс");
                    timer.Restart();
                };
                AttachVirtualAdapter(filters.VirtualAvailable);
                measured("выбор пулов");
#if !SINGBOX
                var connector = new LeakProtection.VirtualConnector(filters);
                VirtualWintun device = null;
#endif
                try
                {
                    var pools = virtualPools.Where(p => p.HasValue).Select(p => p.Value).ToArray();
                    if (pools.Length == 0) throw new InvalidOperationException();
                    stop.ThrowIfCancellationRequested();
#if SINGBOX
                    filters.CloseNativePools(pools);
                    var reader = new VirtualAdapter(this, filters);
                    virtualAdapter = reader;
                    uint index = reader.Start(catalog, pools, stop);
                    reader.StartupStage = "привязка адаптера к WFP";
                    ulong luid = filters.VirtualLuid(index);
                    measured("sing-box 1.14.9 · DNS, FakeIP, gVisor · файлы=" + reader.ImageMs +
                        " мс · конфигурация, WFP и процесс=" + reader.ProcessMs +
                        " мс · TUN и DNS=" + reader.ReadyMs + " мс");
#else
                    ulong luid;
                    device = VirtualWintun.Create(catalog, out luid);
                    uint index = WindowsIPv4.VirtualIndex(luid);
                    measured("создание Wintun");
                    withdrawPools = filters.ProtectPools(pools, luid, index);
                    measured("защита WFP");
#endif
#if SINGBOX
                    reader.StartupStage = "маршруты виртуальных адресов";
                    // The TUN owner has already assigned the host addresses.
                    foreach (var pool in pools)
                    {
                        stop.ThrowIfCancellationRequested();
                        var route = WindowsIPv4.VirtualRoute(pool, index);
                        if (!filters.IsCurrentAdapter(index) || WindowsIPv4.AddRoute(route) != 0 ||
                            !WindowsIPv4.RouteExists(route)) throw new InvalidOperationException();
                    }
#else
                    WindowsIPv4.InstallVirtualPools(pools, luid, index, stop);
#endif
                    measured("адреса и маршруты");
                    confirmAlias = alias =>
                    {
                        IPAddress source;
                        var pool = virtualPools[IPPrefix.Host(alias).IsIPv6 ? 1 : 0];
                        return pool.HasValue && pool.Value.Contains(alias) && !pool.Value.Address.Equals(alias) &&
#if SINGBOX
                            reader.Alive &&
#endif
                            filters.IsCurrentAdapter(index) &&
                            WindowsIPv4.BestRouteOnInterface(alias, 0, out source).UsesAdapter(index, pool.Value.Prefix) &&
                            pool.Value.Address.Equals(source);
                    };
                    stop.ThrowIfCancellationRequested();
#if SINGBOX
                    reader.StartupStage = "восстановление виртуальных адресов";
                    reader.RestoreAliases(stop);
                    measured("восстановление адресов · проверено=" + reader.LeaseCount);
                    stop.ThrowIfCancellationRequested();
                    reader.StartupStage = "разрешение проверенных пулов";
                    withdrawPools = filters.ProtectPools(pools, luid, index);
                    measured("защита WFP");
                    return reader;
#else
                    return new VirtualAdapter(this, device, connector, pools.Select(p => p.Address).ToArray());
#endif
                }
#if SINGBOX
                catch (Exception error)
                {
                    try
                    {
                        if (trace != null && virtualAdapter != null && !stop.IsCancellationRequested)
                            trace(virtualAdapter.StartupError(error));
                    }
                    finally { DetachVirtualAdapter(); }
#else
                catch
                {
                    try { DetachVirtualAdapter(); }
                    finally { if (device != null) device.Dispose(); }
#endif
                    throw;
                }
            }
        }
    }
}
#endif
