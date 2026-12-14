using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Commutator
{
    internal struct IPv6Gateway
    {
        public readonly IPAddress NextHop;
        public readonly int? Error;
        public bool Missing { get { return NextHop == null && !Error.HasValue; } }

        public IPv6Gateway(IPAddress nextHop)
        {
            NextHop = nextHop;
            Error = null;
        }

        // Only a successful table read can establish that there is no gateway.
        public static IPv6Gateway Read(Func<IPAddress> lookup)
        {
            try { return new IPv6Gateway(lookup()); }
            catch (Win32Exception error) { return new IPv6Gateway(error.NativeErrorCode); }
        }

        private IPv6Gateway(int error)
        {
            NextHop = null;
            Error = error;
        }
    }

    internal static partial class WindowsIPv4
    {
        private const uint ManagedMetric = 2718, NetManagementProtocol = 3;
        private const ushort InterNetwork = 2, InterNetworkV6 = 23;

        public static IEnumerable<IPAddress> DnsServers(IPInterfaceProperties properties)
        {
            return properties.DnsAddresses.Where(address => address.AddressFamily == AddressFamily.InterNetwork);
        }

        public static IPv4Route[] ReadRoutes()
        {
            const uint insufficientBuffer = 122;
            int size = 0;
            uint result = GetIpForwardTable(IntPtr.Zero, ref size, false);
            while (result == insufficientBuffer)
            {
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    result = GetIpForwardTable(buffer, ref size, false);
                    if (result == 0)
                    {
                        var routes = new IPv4Route[Marshal.ReadInt32(buffer)];
                        int rowSize = Marshal.SizeOf(typeof(IPv4Route));
                        // The header and the rows consist entirely of DWORDs.
                        for (int i = 0; i < routes.Length; i++)
                            routes[i] = Marshal.PtrToStructure<IPv4Route>(IntPtr.Add(buffer, sizeof(uint) + i * rowSize));
                        return routes;
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            throw new Win32Exception((int)result);
        }

        public static IPv6Gateway Gateway6(uint index)
        {
            return IPv6Gateway.Read(() => ReadRoutes6().Where(row => row.InterfaceIndex == index && row.Destination.Length == 0)
                .OrderBy(row => row.Metric).Select(row => Address(row.NextHop))
                .FirstOrDefault(gateway => !gateway.Equals(IPAddress.IPv6Any)));
        }

        /// Whether an engine laid its own IPv6 default route on its adapter, past the service's choice.
        public static bool HasDefaultRoute6(uint index)
        {
            return ReadRoutes6().Any(row => row.InterfaceIndex == index && row.Destination.Length == 0);
        }

        public static bool UsesAdapter(IPAddress address, uint index, int minimumPrefix = 0)
        {
            return BestRoute(address).UsesAdapter(index, minimumPrefix);
        }

        public static RouteSelection BestRoute(IPAddress address)
        {
            if (address.AddressFamily == AddressFamily.InterNetworkV6)
                return BestRouteOnInterface(address, 0);
            IPv4Route route;
            uint target = BitConverter.ToUInt32(address.GetAddressBytes(), 0);
            uint code = GetBestRoute(target, 0, out route);
            if (code != 0)
                return new RouteSelection(code, 0, -1);
            uint mask = unchecked((uint)IPAddress.NetworkToHostOrder((int)route.Mask));
            int prefix = 0;
            while ((mask & 0x80000000u) != 0)
            {
                prefix++;
                mask <<= 1;
            }
            return new RouteSelection(0, route.InterfaceIndex, prefix);
        }

        public static RouteSelection BestRouteOnInterface(IPAddress address, uint index)
        {
            SocketAddress ignored;
            return SelectRoute(address, index, out ignored);
        }

#if FAKEIP_TEST
        internal static RouteSelection BestRouteOnInterface(IPAddress address, uint index, out IPAddress local)
        {
            SocketAddress source;
            var route = SelectRoute(address, index, out source);
            local = route.Code == 0 && source.Family == (ushort)address.AddressFamily ? Address(source) : null;
            return route;
        }
#endif

        private static RouteSelection SelectRoute(IPAddress address, uint index, out SocketAddress source)
        {
            var destination = Socket(address);
            ForwardRow best;
            uint result = GetBestRoute2(IntPtr.Zero, index, IntPtr.Zero, ref destination, 0, out best, out source);
            return result == 0 ? new RouteSelection(0, best.InterfaceIndex, best.Destination.Length) :
                new RouteSelection(result, 0, -1);
        }

        public static RouteTableSnapshot CaptureRouteTable(ManagedRoute expected, RouteSelection selected)
        {
            // Compare the exact route key with the normal lookup and a lookup constrained to the expected interface.
            var exact = Route(expected);
            uint exactCode = GetIpForwardEntry2(ref exact);
            var bound = BestRouteOnInterface(expected.Address, expected.Index);
            try
            {
                var matching = ReadForwardRows(expected.IsIPv6 ? InterNetworkV6 : InterNetwork)
                    .Where(row => new IPPrefix(Address(row.Destination.Address), row.Destination.Length).Contains(expected.Address))
                    .Select(row =>
                    {
                        var nextHop = Address(row.NextHop);
                        return new RouteCandidate(row.InterfaceIndex, row.Destination.Length, row.Metric, row.Protocol,
                            row.ValidLifetime, nextHop.Equals(expected.IsIPv6 ? IPAddress.IPv6Any : IPAddress.Any),
                            nextHop.Equals(expected.NextHop));
                    }).ToArray();
                // Keep both the expected row and the selected prefix in view even with many matching networks.
                var candidates = matching.OrderByDescending(row => row.Index == expected.Index &&
                        row.Prefix == expected.Prefix && row.ExpectedNextHop)
                    .ThenByDescending(row => row.Index == selected.Index && row.Prefix == selected.Prefix)
                    .ThenByDescending(row => row.Prefix).ThenBy(row => row.Metric).ThenBy(row => row.Index)
                    .Take(6).ToArray();
                return new RouteTableSnapshot(exactCode, bound, 0, matching.Length, candidates);
            }
            catch (Win32Exception error)
            {
                return new RouteTableSnapshot(exactCode, bound, unchecked((uint)error.NativeErrorCode), 0,
                    Array.Empty<RouteCandidate>());
            }
        }

        public static bool HasOtherRoute(IPPrefix destination, uint index)
        {
            if (destination.IsIPv6)
                return ReadRoutes6().Any(row => row.InterfaceIndex != index && row.Destination.Length == destination.Prefix &&
                    Address(row.Destination.Address).Equals(destination.Address));
            uint target = BitConverter.ToUInt32(destination.Address.GetAddressBytes(), 0);
            uint mask = destination.Prefix == 0 ? 0u : unchecked((uint)IPAddress.HostToNetworkOrder(-1 << (32 - destination.Prefix)));
            return ReadRoutes().Any(route => route.Destination == target && route.Mask == mask && route.InterfaceIndex != index);
        }

        public static uint AddRoute(ManagedRoute managed)
        {
            var route = Route(managed);
            return CreateIpForwardEntry2(ref route);
        }

        public static bool RouteExists(ManagedRoute managed)
        {
            var route = Route(managed);
            return GetIpForwardEntry2(ref route) == 0;
        }

        public static uint RemoveOwnedRoute(ManagedRoute managed)
        {
            var route = Route(managed);
            uint result = GetIpForwardEntry2(ref route);
            if (result != 0 || route.Protocol != NetManagementProtocol || route.Metric != ManagedMetric)
                return result;
            return DeleteIpForwardEntry2(ref route);
        }

        private static ForwardRow Route(ManagedRoute managed)
        {
            ForwardRow route;
            InitializeIpForwardEntry(out route);
            route.InterfaceIndex = managed.Index;
            route.Destination = new AddressPrefix { Address = Socket(managed.Address), Length = managed.Prefix };
            // Wintun is a layer-3 interface. An unspecified next hop declares the route on-link.
            route.NextHop = Socket(managed.NextHop);
            route.SitePrefixLength = managed.Prefix;
            // A distinct metric lets recovery distinguish an owned row from a replacement for the same prefix.
            route.Metric = ManagedMetric;
            route.Protocol = NetManagementProtocol;
            route.Loopback = route.AutoconfigureAddress = route.Publish = route.Immortal = 0;
            return route;
        }

#if FAKEIP_TEST
        // AF_UNSPEC includes on-link routes and host rows for both families.
        // A failed read is not an empty set of occupied networks.
        internal static IPPrefix[] VirtualNetworks(ISet<ManagedRoute> owned)
        {
            var occupied = new HashSet<IPPrefix>();
            foreach (var row in ReadForwardRows(0))
            {
                ushort family = row.Destination.Address.Family;
                if ((family != InterNetwork && family != InterNetworkV6) || row.NextHop.Family != family)
                    throw new Win32Exception(13);
                var route = new ManagedRoute { Address = Address(row.Destination.Address),
                    NextHop = Address(row.NextHop), Index = row.InterfaceIndex, Prefix = row.Destination.Length };
                AddVirtualNetwork(occupied, route, row.Metric == ManagedMetric &&
                    row.Protocol == NetManagementProtocol && owned.Contains(route));
            }
            return occupied.ToArray();
        }

        internal static void AddVirtualNetwork(ISet<IPPrefix> occupied, ManagedRoute route, bool owned)
        {
            if (route.Prefix > IPPrefix.HostPrefix(route.Address)) throw new Win32Exception(13);
            // The session installs two /1 routes for the fallback. Other /1s
            // may belong to another tunnel and must stay in the occupancy set.
            if (route.Prefix != 0 && !(route.Prefix == 1 && owned))
                occupied.Add(new IPPrefix(route.Address, route.Prefix));
            if (!route.NextHop.Equals(IPAddress.Any) && !route.NextHop.Equals(IPAddress.IPv6Any))
                occupied.Add(IPPrefix.Host(route.NextHop));
        }
#endif

        private static ForwardRow[] ReadRoutes6()
        {
            return ReadForwardRows(InterNetworkV6);
        }

        private static ForwardRow[] ReadForwardRows(ushort family)
        {
            IntPtr table;
            uint result = GetIpForwardTable2(family, out table);
            if (result != 0)
                throw new Win32Exception((int)result);
            try
            {
                var rows = new ForwardRow[Marshal.ReadInt32(table)];
                int rowSize = Marshal.SizeOf(typeof(ForwardRow));
                // MIB_IPFORWARD_TABLE2 aligns its rows to their 64-bit LUID.
                for (int i = 0; i < rows.Length; i++)
                    rows[i] = Marshal.PtrToStructure<ForwardRow>(IntPtr.Add(table, 8 + i * rowSize));
                return rows;
            }
            finally { FreeMibTable(table); }
        }

        private static SocketAddress Socket(IPAddress address)
        {
            var bytes = address.GetAddressBytes();
            if (address.AddressFamily == AddressFamily.InterNetwork)
                return new SocketAddress { Family = InterNetwork, A = BitConverter.ToUInt32(bytes, 0) };
            return new SocketAddress
            {
                Family = InterNetworkV6, B = BitConverter.ToUInt32(bytes, 0), C = BitConverter.ToUInt32(bytes, 4),
                D = BitConverter.ToUInt32(bytes, 8), E = BitConverter.ToUInt32(bytes, 12), F = (uint)address.ScopeId
            };
        }

        private static IPAddress Address(SocketAddress socket)
        {
            if (socket.Family == InterNetwork)
                return new IPAddress(BitConverter.GetBytes(socket.A));
            var bytes = new[] { socket.B, socket.C, socket.D, socket.E }.SelectMany(BitConverter.GetBytes).ToArray();
            return new IPAddress(bytes, socket.F);
        }

        // SOCKADDR_INET: SOCKADDR_IN keeps its address in A; SOCKADDR_IN6 has the flow label in A,
        // the address in B..E and the scope in F.
        [StructLayout(LayoutKind.Sequential, Size = 28)]
        private struct SocketAddress { public ushort Family, Port; public uint A, B, C, D, E, F; }

        [StructLayout(LayoutKind.Sequential)]
        private struct AddressPrefix { public SocketAddress Address; public byte Length; }

        [StructLayout(LayoutKind.Sequential)]
        private struct ForwardRow
        {
            public ulong InterfaceLuid;
            public uint InterfaceIndex;
            public AddressPrefix Destination;
            public SocketAddress NextHop;
            public byte SitePrefixLength;
            public uint ValidLifetime, PreferredLifetime, Metric, Protocol;
            public byte Loopback, AutoconfigureAddress, Publish, Immortal;
            public uint Age, Origin;
        }

        [DllImport("iphlpapi.dll")]
        private static extern uint GetBestRoute(uint destination, uint source, out IPv4Route route);

        [DllImport("iphlpapi.dll")]
        private static extern uint GetBestRoute2(IntPtr interfaceLuid, uint interfaceIndex, IntPtr sourceAddress,
            ref SocketAddress destination, uint sortOptions, out ForwardRow bestRoute, out SocketAddress bestSource);

        [DllImport("iphlpapi.dll")]
        private static extern uint GetIpForwardTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order);

        [DllImport("iphlpapi.dll")]
        private static extern uint GetIpForwardTable2(ushort family, out IntPtr table);

        [DllImport("iphlpapi.dll")]
        private static extern void FreeMibTable(IntPtr memory);

        [DllImport("iphlpapi.dll")]
        private static extern void InitializeIpForwardEntry(out ForwardRow route);

        [DllImport("iphlpapi.dll")]
        private static extern uint CreateIpForwardEntry2(ref ForwardRow route);

        [DllImport("iphlpapi.dll")]
        private static extern uint GetIpForwardEntry2(ref ForwardRow route);

        [DllImport("iphlpapi.dll")]
        private static extern uint DeleteIpForwardEntry2(ref ForwardRow route);
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct IPv4Route
    {
        public uint Destination, Mask, Policy, NextHop, InterfaceIndex, Type, Protocol, Age, NextHopAS;
        public uint Metric1, Metric2, Metric3, Metric4, Metric5;
    }
}
