#if FAKEIP
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
#if SINGBOX
using System.Threading.Tasks;
#endif

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        internal sealed class VirtualTarget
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
        // socket on each exchange. The automatic suite only uses loopback.
        internal interface IVirtualConnector
        {
            // Bind an exclusive local endpoint and reserve this exact socket.
            // Null means denial. The action revokes permission before port reuse.
            Action Reserve(Socket socket, IPEndPoint remote, bool tcp, uint index);
            bool Connect(Socket socket, IPEndPoint remote, bool tcp, uint index);
            bool Confirm(Socket socket, IPEndPoint remote, bool tcp, uint index);
        }

        private readonly HashSet<VirtualFlow> virtualFlows = new HashSet<VirtualFlow>();

        private void CloseVirtualFlows(IPAddress address = null)
        {
            bool failed = false;
            foreach (var flow in virtualFlows.ToArray())
            {
                if (address != null && !flow.ForAddress(address)) continue;
                try { flow.Dispose(); }
                catch (OpenVpnSessionException) { failed = true; }
            }
            if (failed) throw new OpenVpnSessionException("Не удалось закрыть виртуальные соединения.");
        }

        private void MaintainVirtualFlows(HashSet<IPAddress> open)
        {
            foreach (var flow in virtualFlows.ToArray()) flow.Maintain(open);
        }

        internal sealed partial class VirtualFlow : IDisposable
        {
            private readonly SplitRoutingSession owner;
            private readonly IVirtualConnector connector;
            private readonly VirtualTarget target;
            private readonly Socket socket;
            private Action revoke;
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

#if SINGBOX
            internal static async Task<VirtualFlow> OpenTarget(SplitRoutingSession owner, Func<VirtualTarget> resolve,
                IVirtualConnector connector, VirtualAdapter reader)
#else
            internal static VirtualFlow Open(SplitRoutingSession owner, byte[] packet, IVirtualConnector connector,
                VirtualAdapter reader = null)
            {
                return OpenTarget(owner, () => owner.VirtualDestination(packet), connector, reader);
            }

            internal static VirtualFlow OpenTarget(SplitRoutingSession owner, Func<VirtualTarget> resolve,
                IVirtualConnector connector, VirtualAdapter reader)
#endif
            {
                VirtualFlow flow;
                lock (owner.gate)
                {
                    if (reader != null && owner.virtualAdapter != reader) return null;
                    var target = resolve();
                    if (target == null || owner.virtualFlows.Any(existing =>
                        existing.target.Tcp == target.Tcp && existing.target.Client.Equals(target.Client) &&
                        existing.target.Destination.Equals(target.Destination)))
                    {
#if SINGBOX
                        owner.diagnostics.VirtualConnectFailed();
#endif
                        return null;
                    }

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
#if SINGBOX
                    ready = await flow.Connect(resolve).ConfigureAwait(false);
#else
                    ready = flow.Connect(resolve);
#endif
                    return ready ? flow : null;
                }
                catch (SocketException) { return null; }
                catch (ObjectDisposedException) { return null; }
                finally
                {
                    if (!ready)
                    {
                        lock (owner.gate)
                        {
                            if (reader != null && owner.virtualAdapter == reader) owner.diagnostics.VirtualConnectFailed();
                            flow.Dispose();
                        }
                    }
                }
            }

#if SINGBOX
            private async Task<bool> Connect(Func<VirtualTarget> resolve)
#else
            private bool Connect(Func<VirtualTarget> resolve)
#endif
            {
                lock (owner.gate)
                {
                    if (closed || owner.VirtualPath(target.Name, target.Remote.Address) != target.Index) return false;
                    socket.ExclusiveAddressUse = true;
                    revoke = connector.Reserve(socket, Copy(target.Remote), target.Tcp, target.Index);
                    if (revoke == null || !socket.IsBound || !socket.ExclusiveAddressUse) return false;
                }
#if SINGBOX
                // Do not occupy a worker per slow SYN. The reservation stays live
                // until Dispose revokes it, including on timeout or policy change.
                var connecting = Task.Factory.FromAsync(socket.BeginConnect, socket.EndConnect,
                    (EndPoint)Copy(target.Remote), null);
                using (var deadline = new System.Threading.CancellationTokenSource())
                {
                    if (await Task.WhenAny(connecting, Task.Delay(10000, deadline.Token)).ConfigureAwait(false) != connecting)
                    {
                        Dispose();
                        await connecting.ConfigureAwait(false);
                        return false;
                    }
                    deadline.Cancel();
                    await connecting.ConfigureAwait(false);
                }
#else
                if (!connector.Connect(socket, Copy(target.Remote), target.Tcp, target.Index)) return false;
#endif
                lock (owner.gate)
                {
                    if (closed || !socket.Connected) return false;
                    var current = resolve();
                    if (current == null || current.Index != target.Index || current.Name != target.Name ||
                        current.Tcp != target.Tcp || !current.Client.Equals(target.Client) ||
                        !current.Destination.Equals(target.Destination) || !current.Remote.Equals(target.Remote))
                        return false;
#if !SINGBOX
                    socket.Blocking = false;
#endif
                    opening = false;
                    if (!Valid()) return false;
                    owner.diagnostics.VirtualOpened(target.Tcp);
                    return true;
                }
            }

            internal string Site { get { return target.Name; } }

            internal bool MatchesTcp(IPEndPoint local, IPEndPoint remote)
            {
                return !closed && !opening && target.Tcp && target.Remote.Equals(remote) &&
                    local.Equals(socket.LocalEndPoint);
            }

            internal bool ForAddress(IPAddress address) { return target.Remote.Address.Equals(address); }

            private bool Valid()
            {
                return !closed && (target.Tcp || owner.system.Now - lastExchange < TimeSpan.FromMinutes(2)) &&
                    owner.VirtualPath(target.Name, target.Remote.Address) == target.Index &&
                    (owner.confirmAlias == null || owner.confirmAlias(target.Destination.Address)) &&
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
                    owner.diagnostics.VirtualTraffic(sent, 0);
                    return sent;
                }
            }

            internal bool Confirmed { get { lock (owner.gate) return Valid(); } }

            internal bool FinishSending()
            {
                lock (owner.gate)
                {
                    if (!target.Tcp || !Valid()) return false;
                    try { socket.Shutdown(SocketShutdown.Send); return true; }
                    catch (SocketException) { return false; }
                }
            }

            internal int Receive(byte[] buffer, out IPEndPoint from, out IPEndPoint to, int window = -1)
            {
                lock (owner.gate)
                {
                    from = to = null;
                    if (!Valid()) { Dispose(); return Closed; }
                    SocketError error;
                    int count = socket.Receive(buffer, 0, window < 0 ? buffer.Length : Math.Min(window, buffer.Length), SocketFlags.None, out error);
                    if (error == SocketError.WouldBlock) return WouldBlock;
                    if (error != SocketError.Success || (target.Tcp && count == 0 && window < 0))
                    {
                        Dispose();
                        return Closed;
                    }
                    from = Copy(target.Destination);
                    to = Copy(target.Client);
                    lastExchange = owner.system.Now;
                    owner.diagnostics.VirtualTraffic(0, count);
                    return count;
                }
            }

            public void Dispose()
            {
                lock (owner.gate)
                {
                    if (closed && revoke == null) return;
                    closed = true;
                    if (revoke != null)
                    {
                        try { revoke(); }
                        catch (Exception)
                        {
                            // Keep the exclusive port reserved until revocation
                            // succeeds. No new flows can use this generation.
                            owner.virtualPolicy = null;
                            throw new OpenVpnSessionException("Не удалось отозвать разрешение виртуального соединения.");
                        }
                        revoke = null;
                    }
                    owner.virtualFlows.Remove(this);
                    socket.Dispose();
                }
            }
        }
    }
}
#endif
