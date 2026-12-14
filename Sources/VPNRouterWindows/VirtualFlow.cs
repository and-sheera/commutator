#if FAKEIP_TEST
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        private sealed class VirtualTarget
        {
            public readonly string Name;
            public readonly uint Index;
            public readonly bool Tcp;
            public readonly IPEndPoint Client, Destination, Remote;

            public VirtualTarget(string name, uint index, bool tcp, IPEndPoint client, IPEndPoint destination, IPEndPoint remote)
            {
                Name = name;
                Index = index;
                Tcp = tcp;
                Client = client;
                Destination = destination;
                Remote = remote;
            }
        }

        // The adapter owns TCP reassembly and datagram boundaries. Its connector
        // must authorize the selected path before connecting, then verify the exact
        // socket on each exchange. Only a loopback connector exists in the harness.
        internal interface IVirtualConnector
        {
            bool Connect(Socket socket, IPEndPoint remote, bool tcp, uint index);
            bool Confirm(Socket socket, IPEndPoint remote, bool tcp, uint index);
        }

        private readonly HashSet<VirtualFlow> virtualFlows = new HashSet<VirtualFlow>();

        private void CloseVirtualFlows(IPAddress address = null)
        {
            foreach (var flow in virtualFlows.ToArray())
                if (address == null || flow.ForAddress(address)) flow.Dispose();
        }

        private void MaintainVirtualFlows(HashSet<IPAddress> open)
        {
            foreach (var flow in virtualFlows.ToArray()) flow.Maintain(open);
        }

        internal sealed class VirtualFlow : IDisposable
        {
            private readonly SplitRoutingSession owner;
            private readonly IVirtualConnector connector;
            private readonly VirtualTarget target;
            private readonly Socket socket;
            private DateTime lastExchange;
            private bool closed;

            private VirtualFlow(SplitRoutingSession owner, IVirtualConnector connector, VirtualTarget target, Socket socket)
            {
                this.owner = owner;
                this.connector = connector;
                this.target = target;
                this.socket = socket;
                lastExchange = owner.system.Now;
            }

            private static IPEndPoint Copy(IPEndPoint value)
            {
                return new IPEndPoint(new IPAddress(value.Address.GetAddressBytes()), value.Port);
            }

            internal const int Closed = -1, WouldBlock = -2;
            private bool opening = true;

            internal static VirtualFlow Open(SplitRoutingSession owner, byte[] packet, IVirtualConnector connector)
            {
                VirtualFlow flow;
                lock (owner.gate)
                {
                    var target = owner.VirtualDestination(packet);
                    if (target == null || owner.virtualFlows.Any(existing =>
                        existing.target.Tcp == target.Tcp && existing.target.Client.Equals(target.Client) &&
                        existing.target.Destination.Equals(target.Destination))) return null;

                    // Reserve the tuple and socket before connecting. Revocation can
                    // then cancel even a pending connect, without holding up DNS.
                    var socket = new Socket(target.Remote.AddressFamily, target.Tcp ? SocketType.Stream : SocketType.Dgram,
                        target.Tcp ? ProtocolType.Tcp : ProtocolType.Udp);
                    flow = new VirtualFlow(owner, connector, target, socket);
                    owner.virtualFlows.Add(flow);
                }
                bool ready = false;
                try
                {
                    ready = flow.Connect(packet);
                    return ready ? flow : null;
                }
                catch (SocketException) { return null; }
                catch (ObjectDisposedException) { return null; }
                finally { if (!ready) flow.Dispose(); }
            }

            private bool Connect(byte[] packet)
            {
                if (!connector.Connect(socket, Copy(target.Remote), target.Tcp, target.Index)) return false;
                lock (owner.gate)
                {
                    if (closed || !socket.Connected) return false;
                    var current = owner.VirtualDestination(packet);
                    if (current == null || current.Index != target.Index || current.Name != target.Name ||
                        current.Tcp != target.Tcp || !current.Client.Equals(target.Client) ||
                        !current.Destination.Equals(target.Destination) || !current.Remote.Equals(target.Remote))
                        return false;
                    socket.Blocking = false;
                    opening = false;
                    return Valid();
                }
            }

            internal bool ForAddress(IPAddress address) { return target.Remote.Address.Equals(address); }

            private bool Valid()
            {
                return !closed && (target.Tcp || owner.system.Now - lastExchange < TimeSpan.FromMinutes(2)) &&
                    owner.VirtualPath(target.Name, target.Remote.Address) == target.Index &&
                    connector.Confirm(socket, Copy(target.Remote), target.Tcp, target.Index);
            }

            internal void Maintain(HashSet<IPAddress> open)
            {
                if (opening) return;
                if (Valid()) open.Add(target.Remote.Address);
                else Dispose();
            }

            // Nonblocking I/O under the route lock makes revocation atomic with
            // each exchange. TCP may consume only a prefix of the caller's buffer.
            internal int Send(byte[] payload, int offset, int count)
            {
                lock (owner.gate)
                {
                    if (!Valid()) { Dispose(); return Closed; }
                    SocketError error;
                    int sent = socket.Send(payload, offset, count, SocketFlags.None, out error);
                    if (error == SocketError.WouldBlock) return WouldBlock;
                    if (error != SocketError.Success || (!target.Tcp && sent != count))
                    {
                        Dispose();
                        return Closed;
                    }
                    lastExchange = owner.system.Now;
                    return sent;
                }
            }

            internal int Receive(byte[] buffer, out IPEndPoint from, out IPEndPoint to)
            {
                lock (owner.gate)
                {
                    from = to = null;
                    if (!Valid()) { Dispose(); return Closed; }
                    SocketError error;
                    int count = socket.Receive(buffer, 0, buffer.Length, SocketFlags.None, out error);
                    if (error == SocketError.WouldBlock) return WouldBlock;
                    if (error != SocketError.Success || (target.Tcp && count == 0))
                    {
                        Dispose();
                        return Closed;
                    }
                    from = Copy(target.Destination);
                    to = Copy(target.Client);
                    lastExchange = owner.system.Now;
                    return count;
                }
            }

            public void Dispose()
            {
                lock (owner.gate)
                {
                    if (closed) return;
                    closed = true;
                    owner.virtualFlows.Remove(this);
                    socket.Dispose();
                }
            }
        }
    }
}
#endif
