using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Commutator
{
    /// A network of either family, as routes and filters take it.
    internal struct IPPrefix : IEquatable<IPPrefix>
    {
        public readonly IPAddress Address;
        public readonly byte Prefix;

        public IPPrefix(IPAddress address, byte prefix)
        {
            var bytes = address.GetAddressBytes();
            for (int bit = prefix; bit < bytes.Length * 8; bit++)
                bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
            Address = new IPAddress(bytes);
            Prefix = prefix;
        }

        public bool IsIPv6 { get { return Address.AddressFamily == AddressFamily.InterNetworkV6; } }

        public static byte HostPrefix(IPAddress address)
        {
            return (byte)(address.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32);
        }

        public static IPPrefix Host(IPAddress address)
        {
            return new IPPrefix(address, HostPrefix(address));
        }

        public static IPPrefix From(IPv4Network network)
        {
            return new IPPrefix(network.Address, network.Prefix);
        }

        public static bool TryParse(string text, out IPPrefix network)
        {
            network = default(IPPrefix);
            var parts = text.Split('/');
            IPAddress address;
            byte prefix = 0;
            if (parts.Length > 2 || !IPAddress.TryParse(parts[0], out address) ||
                (address.AddressFamily != AddressFamily.InterNetwork && address.AddressFamily != AddressFamily.InterNetworkV6))
                return false;
            if (parts.Length == 1)
                prefix = HostPrefix(address);
            else if (!byte.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > HostPrefix(address))
                return false;
            network = new IPPrefix(address, prefix);
            return true;
        }

        public bool Contains(IPAddress address)
        {
            return address.AddressFamily == Address.AddressFamily && new IPPrefix(address, Prefix).Address.Equals(Address);
        }

        public bool Contains(uint address)
        {
            return !IsIPv6 && Contains(new IPv4Network(address, 32).Address);
        }

        public bool Equals(IPPrefix other) { return Prefix == other.Prefix && Address.Equals(other.Address); }
        public override bool Equals(object other) { return other is IPPrefix && Equals((IPPrefix)other); }
        public override int GetHashCode() { return Address.GetHashCode() ^ Prefix; }
        public override string ToString() { return Address + "/" + Prefix.ToString(CultureInfo.InvariantCulture); }
    }

    /// A route the service owns: tunnels are on-link (an unspecified next hop), the usual network
    /// goes through its gateway.
    internal struct ManagedRoute : IEquatable<ManagedRoute>
    {
        public IPAddress Address, NextHop;
        public uint Index;
        public byte Prefix;

        public bool IsIPv6 { get { return Address.AddressFamily == AddressFamily.InterNetworkV6; } }
        public bool IsHost { get { return Prefix == IPPrefix.HostPrefix(Address); } }

        public bool Equals(ManagedRoute other)
        {
            return Address.Equals(other.Address) && Index == other.Index && NextHop.Equals(other.NextHop) && Prefix == other.Prefix;
        }

        public override bool Equals(object other) { return other is ManagedRoute && Equals((ManagedRoute)other); }
        public override int GetHashCode() { return Address.GetHashCode() ^ Index.GetHashCode() ^ NextHop.GetHashCode() ^ Prefix; }
    }

    /// What the filters let through, by interface index; 0 blocks. Fallback6 is 0 when the rest's
    /// VPN carries no IPv6: then IPv6 outside the directions stays blocked, as the Mac's PF does.
    internal sealed class FilterPolicy
    {
        public readonly uint Fallback, Fallback6;
        public readonly uint[] Tunnels;
        public readonly IReadOnlyDictionary<IPPrefix, uint> Networks;
        private readonly Dictionary<uint, uint> gateways;

        public FilterPolicy(uint fallback, uint fallback6, IEnumerable<DnsUpstream> tunnels, IReadOnlyDictionary<IPPrefix, uint> networks)
            : this(fallback, fallback6, tunnels.GroupBy(path => path.Index).ToDictionary(group => group.Key,
                group => group.First().NextHop), networks) { }

        private FilterPolicy(uint fallback, uint fallback6, Dictionary<uint, uint> gateways, IReadOnlyDictionary<IPPrefix, uint> networks)
        {
            Fallback = fallback;
            Fallback6 = fallback6;
            this.gateways = gateways;
            Tunnels = gateways.Keys.ToArray();
            Networks = networks;
        }

        public bool SameGateway(FilterPolicy previous, uint index)
        {
            uint before, after;
            return gateways.TryGetValue(index, out after) == previous.gateways.TryGetValue(index, out before) &&
                before == after;
        }

        // A removed prefix must not drop through to the fallback until its
        // old route is gone. Overlapping parts of two layouts can only block.
        public FilterPolicy DuringChangeFrom(FilterPolicy previous)
        {
            var common = previous.Networks.Keys.Union(Networks.Keys).ToDictionary(prefix => prefix, prefix =>
            {
                uint before, after;
                return previous.Networks.TryGetValue(prefix, out before) &&
                    Networks.TryGetValue(prefix, out after) && before == after &&
                    (prefix.IsIPv6 || SameGateway(previous, after)) ? after : 0u;
            });
            return new FilterPolicy(Fallback == previous.Fallback && SameGateway(previous, Fallback) ? Fallback : 0,
                Fallback6 == previous.Fallback6 ? Fallback6 : 0, gateways, common);
        }
    }

    internal sealed class TransportPermission
    {
        public readonly string Executable;
        public readonly IPAddress Endpoint;
        public readonly bool UdpOnly;

        public TransportPermission(string executable, IPAddress endpoint, bool udpOnly)
        {
            Executable = executable;
            Endpoint = endpoint;
            UdpOnly = udpOnly;
        }
    }

    internal interface IRoutingFilters
    {
        void Install(IPAddress[] networkDns, string proxyPath, bool deferDns = false);
        Action AllowTransport(TransportPermission permission);
        bool AddUdpPeers(ICollection<IPAddress> open);
        bool IsCurrentAdapter(uint index);
        void SetPolicy(FilterPolicy policy, IEnumerable<IPAddress> invalidate);
        void ForgetDestinations(IEnumerable<IPAddress> addresses);
        void AllowDestinations(uint index, IEnumerable<IPAddress> destinations, bool resolver = false, bool allowTraffic = true);
        void Close();
    }

    internal struct RouteSelection
    {
        public readonly uint Code, Index;
        public readonly int Prefix;

        public RouteSelection(uint code, uint index, int prefix)
        {
            Code = code;
            Index = index;
            Prefix = prefix;
        }

        public bool UsesAdapter(uint index, int minimumPrefix = 0)
        {
            return Code == 0 && Index == index && Prefix >= minimumPrefix;
        }
    }

    internal struct RouteCandidate
    {
        public readonly uint Index, Metric, Protocol, ValidLifetime;
        public readonly byte Prefix;
        public readonly bool OnLink, ExpectedNextHop;

        public RouteCandidate(uint index, byte prefix, uint metric, uint protocol, uint validLifetime,
            bool onLink, bool expectedNextHop)
        {
            Index = index;
            Prefix = prefix;
            Metric = metric;
            Protocol = protocol;
            ValidLifetime = validLifetime;
            OnLink = onLink;
            ExpectedNextHop = expectedNextHop;
        }
    }

    internal sealed class RouteTableSnapshot
    {
        public readonly uint ExactRouteCode, TableCode;
        public readonly RouteSelection BoundRoute;
        public readonly int MatchingCount;
        public readonly RouteCandidate[] Candidates;

        public RouteTableSnapshot(uint exactRouteCode, RouteSelection boundRoute, uint tableCode,
            int matchingCount, RouteCandidate[] candidates)
        {
            ExactRouteCode = exactRouteCode;
            BoundRoute = boundRoute;
            TableCode = tableCode;
            MatchingCount = matchingCount;
            Candidates = candidates;
        }
    }

    /// The Windows calls the routing session makes, so its decisions can be checked without
    /// changing the machine's routes and filters.
    internal interface IRoutingSystem
    {
        DateTime Now { get; }
        bool? InternetAccess(uint index);
        RouteSelection BestRoute(IPAddress address);
        RouteSelection BestRouteOnInterface(IPAddress address, uint index);
        RouteTableSnapshot CaptureRouteTable(ManagedRoute expected, RouteSelection selected);
        /// A row for the same destination on another interface, which ours could not outrank.
        bool HasOtherRoute(IPPrefix destination, uint index);
        bool RouteExists(ManagedRoute route);
        uint AddRoute(ManagedRoute route);
        uint RemoveOwnedRoute(ManagedRoute route);
        /// One remote address per open TCP connection, or null when Windows cannot list them.
        ICollection<IPAddress> OpenConnections();
        IRoutingFilters OpenFilters(uint networkIndex);
    }

    internal sealed class WindowsRoutingSystem : IRoutingSystem
    {
        public static readonly WindowsRoutingSystem Instance = new WindowsRoutingSystem();

        private WindowsRoutingSystem() { }

        public DateTime Now { get { return DateTime.UtcNow; } }

        public bool? InternetAccess(uint index) { return WindowsIPv4.InternetAccess(index); }

        public RouteSelection BestRoute(IPAddress address)
        {
            return WindowsIPv4.BestRoute(address);
        }

        public RouteSelection BestRouteOnInterface(IPAddress address, uint index)
        {
            return WindowsIPv4.BestRouteOnInterface(address, index);
        }

        public RouteTableSnapshot CaptureRouteTable(ManagedRoute expected, RouteSelection selected)
        {
            return WindowsIPv4.CaptureRouteTable(expected, selected);
        }

        public bool HasOtherRoute(IPPrefix destination, uint index)
        {
            return WindowsIPv4.HasOtherRoute(destination, index);
        }

        public bool RouteExists(ManagedRoute route) { return WindowsIPv4.RouteExists(route); }
        public uint AddRoute(ManagedRoute route) { return WindowsIPv4.AddRoute(route); }
        public uint RemoveOwnedRoute(ManagedRoute route) { return WindowsIPv4.RemoveOwnedRoute(route); }

        public ICollection<IPAddress> OpenConnections()
        {
            try
            {
                return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections()
                    .Where(connection => connection.State != TcpState.Closed && connection.State != TcpState.TimeWait &&
                        connection.State != TcpState.DeleteTcb).Select(connection => connection.RemoteEndPoint.Address).ToArray();
            }
            catch (NetworkInformationException)
            {
                return null;
            }
        }

        public IRoutingFilters OpenFilters(uint networkIndex)
        {
            return new LeakProtection(networkIndex);
        }
    }
}
