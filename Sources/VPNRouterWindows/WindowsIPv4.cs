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
    internal static class WindowsIPv4
    {
        private const uint ManagedMetric = 2718, NetManagementProtocol = 3;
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

        public static bool UsesAdapter(IPAddress address, uint index, int minimumPrefix = 0)
        {
            IPv4Route route;
            uint destination = BitConverter.ToUInt32(address.GetAddressBytes(), 0);
            uint mask = minimumPrefix == 0 ? 0u : unchecked((uint)IPAddress.HostToNetworkOrder(-1 << (32 - minimumPrefix)));
            return GetBestRoute(destination, 0, out route) == 0 && route.InterfaceIndex == index && (route.Mask & mask) == mask;
        }

        public static uint AddRoute(IPAddress address, uint index, uint nextHop, byte prefix)
        {
            var route = Route(address, index, nextHop, prefix);
            return CreateIpForwardEntry2(ref route);
        }

        public static bool RouteExists(IPAddress address, uint index, uint nextHop, byte prefix)
        {
            var route = Route(address, index, nextHop, prefix);
            return GetIpForwardEntry2(ref route) == 0;
        }

        public static uint RemoveOwnedRoute(IPAddress address, uint index, uint nextHop, byte prefix)
        {
            var route = Route(address, index, nextHop, prefix);
            uint result = GetIpForwardEntry2(ref route);
            if (result != 0 || route.Protocol != NetManagementProtocol || route.Metric != ManagedMetric)
                return result;
            return DeleteIpForwardEntry2(ref route);
        }

        private static ForwardRow Route(IPAddress address, uint index, uint nextHop, byte prefix)
        {
            ForwardRow route;
            InitializeIpForwardEntry(out route);
            route.InterfaceIndex = index;
            route.Destination = new AddressPrefix
            {
                Address = new SocketAddress { Family = 2, IPv4 = BitConverter.ToUInt32(address.GetAddressBytes(), 0) },
                Length = prefix
            };
            // Wintun is a layer-3 interface. An unspecified next hop declares the route on-link.
            route.NextHop = new SocketAddress { Family = 2, IPv4 = nextHop };
            route.SitePrefixLength = prefix;
            // A distinct metric lets recovery distinguish an owned row from a replacement for the same prefix.
            route.Metric = ManagedMetric;
            route.Protocol = NetManagementProtocol;
            route.Loopback = route.AutoconfigureAddress = route.Publish = route.Immortal = 0;
            return route;
        }

        // SOCKADDR_INET is a union sized for SOCKADDR_IN6.
        [StructLayout(LayoutKind.Sequential, Size = 28)]
        private struct SocketAddress { public ushort Family, Port; public uint IPv4; }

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
        private static extern uint GetIpForwardTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order);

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
