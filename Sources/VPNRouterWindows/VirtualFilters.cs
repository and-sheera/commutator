#if FAKEIP
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace Commutator
{
    internal sealed partial class LeakProtection
    {
        // Updated only after the host filter transaction commits. A normal
        // destination also has a paths entry but cannot authorize a proxy socket.
        private readonly HashSet<IPAddress> closedHosts = new HashSet<IPAddress>();
        private static readonly Guid LocalAddress = new Guid("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");

        private IPAddress VirtualSocketSource(IPAddress remote, uint index)
        {
            if (index == 0 || !SplitRoutingSession.IsUnicast(remote) ||
                !closedHosts.Contains(remote) || !IsCurrentAdapter(index)) return null;
            IPAddress local;
            var route = WindowsIPv4.BestRouteOnInterface(remote, index, out local);
            return route.UsesAdapter(index) && local != null && local.AddressFamily == remote.AddressFamily &&
                SplitRoutingSession.IsUnicast(local) && !local.Equals(remote) ? local : null;
        }

        internal bool VirtualAvailable(IPAddress remote, uint index) { return VirtualSocketSource(remote, index) != null; }

#if !SINGBOX
        private static readonly Guid OutboundTransportV6 = new Guid("e1735bde-013f-4655-b351-a49e15762df0");

        // IPPACKET has no ports. Never install its permit without the transport
        // block and the full tuple in the same transaction. Each reservation owns
        // its own block, so releasing a sibling cannot open previously active flows.
        internal enum VirtualField { Remote, Local, Interface, Index, Protocol, LocalPort, RemotePort, Application, System }

        internal sealed class VirtualRule
        {
            internal readonly Guid Layer;
            internal readonly VirtualField[] Fields;
            internal readonly bool Allow;

            private VirtualRule(Guid layer, bool allow, params VirtualField[] fields)
            {
                Layer = layer;
                Allow = allow;
                Fields = fields;
            }

            internal static IEnumerable<VirtualRule> For(bool v6)
            {
                var transport = v6 ? OutboundTransportV6 : OutboundTransportV4;
                yield return new VirtualRule(transport, false, VirtualField.Remote);
                yield return new VirtualRule(transport, true, VirtualField.Remote, VirtualField.Local,
                    VirtualField.Interface, VirtualField.Index, VirtualField.Protocol, VirtualField.LocalPort,
                    VirtualField.RemotePort);
                yield return new VirtualRule(v6 ? Connect6 : Connect, true, VirtualField.Remote, VirtualField.Local,
                    VirtualField.Interface, VirtualField.Protocol, VirtualField.LocalPort, VirtualField.RemotePort,
                    VirtualField.Application, VirtualField.System);
                yield return new VirtualRule(Packet(v6), true, VirtualField.Remote, VirtualField.Local,
                    VirtualField.Interface, VirtualField.Index);
            }
        }

        private Condition SocketCondition(VirtualField field, IPEndPoint local, IPEndPoint remote,
            bool tcp, uint index, ulong luid, IntPtr app)
        {
            switch (field)
            {
                case VirtualField.Remote: return Address(remote.Address);
                case VirtualField.Local:
                    var source = Address(local.Address);
                    source.Key = LocalAddress;
                    return source;
                case VirtualField.Interface: return Number(LocalInterface, luid);
                case VirtualField.Index: return Scalar(InterfaceIndex, UInt32, index);
                case VirtualField.Protocol:
                    return Scalar(Protocol, UInt8, (uint)(tcp ? ProtocolType.Tcp : ProtocolType.Udp));
                case VirtualField.LocalPort: return Scalar(LocalPort, UInt16, (uint)local.Port);
                case VirtualField.RemotePort: return Scalar(RemotePort, UInt16, (uint)remote.Port);
                case VirtualField.Application: return Pointer(AppId, ByteBlob, app);
                case VirtualField.System: return SystemUser();
                default: throw new InvalidOperationException();
            }
        }

        private Action ReserveVirtual(IPEndPoint local, IPEndPoint remote, bool tcp, uint index)
        {
            var luid = Luid(index);
            var ids = new List<ulong>();
            IntPtr app = IntPtr.Zero;
            try
            {
                Check(FwpmGetAppIdFromFileName0(proxyPath, out app));
                Update(() =>
                {
                    foreach (var rule in VirtualRule.For(remote.AddressFamily == AddressFamily.InterNetworkV6))
                    {
                        var conditions = rule.Fields.Select(f => SocketCondition(f, local, remote, tcp, index, luid, app));
                        ids.Add(Add(rule.Layer, rule.Allow ? (byte)(ClosedHostWeight + 1) : ClosedHostWeight,
                            rule.Allow ? Permit : Block, conditions.ToArray()));
                    }
                });
            }
            finally
            {
                if (app != IntPtr.Zero) FwpmFreeMemory0(ref app);
            }
            return () => Update(() => Delete(ids));
        }

        // All operations except Connect execute under the routing session lock.
        // VirtualPath requires a live name binding and a blocked real address.
        internal sealed class VirtualConnector : SplitRoutingSession.IVirtualConnector
        {
            private readonly LeakProtection filters;

            internal VirtualConnector(LeakProtection filters) { this.filters = filters; }

            public Action Reserve(Socket socket, IPEndPoint remote, bool tcp, uint index)
            {
                if (remote.Port == 0 || remote.Port == DnsPort || socket.IsBound || !socket.ExclusiveAddressUse ||
                    socket.ProtocolType != (tcp ? ProtocolType.Tcp : ProtocolType.Udp)) return null;
                var source = filters.VirtualSocketSource(remote.Address, index);
                if (source == null) return null;
                bool v6 = remote.AddressFamily == AddressFamily.InterNetworkV6;
                // IP_UNICAST_IF takes network order, IPV6_UNICAST_IF takes host order.
                socket.SetSocketOption(v6 ? SocketOptionLevel.IPv6 : SocketOptionLevel.IP, (SocketOptionName)31,
                    v6 ? (int)index : IPAddress.HostToNetworkOrder((int)index));
                socket.Bind(new IPEndPoint(source, 0));
                var local = (IPEndPoint)socket.LocalEndPoint;
                if (!source.Equals(local.Address) || local.Port == 0 || local.Port == DnsPort) return null;
                return filters.ReserveVirtual(local, remote, tcp, index);
            }

            public bool Connect(Socket socket, IPEndPoint remote, bool tcp, uint index)
            {
                socket.Connect(remote);
                return socket.Connected;
            }

            public bool Confirm(Socket socket, IPEndPoint remote, bool tcp, uint index)
            {
                return socket.Connected && remote.Equals(socket.RemoteEndPoint) &&
                    socket.ProtocolType == (tcp ? ProtocolType.Tcp : ProtocolType.Udp) &&
                    ((IPEndPoint)socket.LocalEndPoint).Address.Equals(filters.VirtualSocketSource(remote.Address, index));
            }
        }
#endif
    }
}
#endif
