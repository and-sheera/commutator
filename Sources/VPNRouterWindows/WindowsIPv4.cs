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

        public static uint AddRoute(IPv4Route route) { return CreateIpForwardEntry(ref route); }
        public static uint RemoveRoute(IPv4Route route) { return DeleteIpForwardEntry(ref route); }

        [DllImport("iphlpapi.dll")]
        private static extern uint GetBestRoute(uint destination, uint source, out IPv4Route route);

        [DllImport("iphlpapi.dll")]
        private static extern uint GetIpForwardTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order);

        [DllImport("iphlpapi.dll")]
        private static extern uint CreateIpForwardEntry(ref IPv4Route route);

        [DllImport("iphlpapi.dll")]
        private static extern uint DeleteIpForwardEntry(ref IPv4Route route);
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct IPv4Route
    {
        public uint Destination, Mask, Policy, NextHop, InterfaceIndex, Type, Protocol, Age, NextHopAS;
        public uint Metric1, Metric2, Metric3, Metric4, Metric5;
    }
}
