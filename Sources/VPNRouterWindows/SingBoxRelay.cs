#if SINGBOX
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        internal sealed partial class VirtualFlow
        {
            // Start I/O under the route lock, then let DNS and revocation proceed
            // while Windows waits for the network. Never return stale input.
            internal async Task<int> Exchange(bool send, byte[] bytes, int offset, int count)
            {
                Task<int> operation;
                lock (owner.gate)
                {
                    if (!Valid()) throw new IOException();
                    operation = Task.Factory.FromAsync<int>(
                        (callback, state) => send
                            ? socket.BeginSend(bytes, offset, count, SocketFlags.None, callback, state)
                            : socket.BeginReceive(bytes, offset, count, SocketFlags.None, callback, state),
                        result => send ? socket.EndSend(result) : socket.EndReceive(result), null);
                }
                int size = await operation.ConfigureAwait(false);
                lock (owner.gate)
                {
                    if (!Valid() || (send && (target.Tcp ? size == 0 : size != count))) throw new IOException();
                    lastExchange = owner.system.Now;
                    owner.diagnostics.VirtualTraffic(send ? size : 0, send ? 0 : size);
                    return size;
                }
            }
        }

        internal sealed partial class VirtualAdapter
        {
            private const int MaxPeers = 512;
            private const string DatagramHost = "sp.v2.udp-over-tcp.arpa";
            private static readonly byte[] Accepted = { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };

            private async Task AcceptPeers()
            {
                try
                {
                    while (!stopping)
                    {
                        var peer = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                        lock (peers)
                        {
                            if (stopping || peers.Count >= MaxPeers)
                            {
                                if (!stopping) owner.diagnostics.VirtualConnectFailed();
                                peer.Close();
                                continue;
                            }
                            peers.Add(peer);
                        }
                        HandlePeer(peer);
                    }
                }
                catch (Exception) { if (!stopping) failed = true; }
            }

            // This loopback listener understands only authenticated SOCKS5
            // CONNECT to a current alias, or sing's UoT v2 framing. It has no
            // resolver and cannot accept a real destination, even with credentials.
            private async void HandlePeer(TcpClient peer)
            {
                try
                {
                    await Task.Yield();
                    if (stopping) return;
                    peer.NoDelay = true;
                    using (var stream = peer.GetStream())
                    using (var timer = new Timer(_ => peer.Close(), null, 15000, Timeout.Infinite))
                    {
                        var socket = peer.Client;
                        if (socket == null) return;
                        var client = (IPEndPoint)socket.RemoteEndPoint;
                        await Authenticate(stream);
                        var request = await ReadBytes(stream, 4);
                        if (request[0] != 5 || request[1] != 1 || request[2] != 0) return;
                        bool tcp = request[3] != 3;
                        bool connected = true;
                        IPEndPoint destination;
                        if (tcp) destination = await ReadAddress(stream, request[3], false);
                        else
                        {
                            if (!await Matches(stream, DatagramHost) || await ReadNumber(stream) != 0) return;
                            await stream.WriteAsync(Accepted, 0, Accepted.Length);
                            var header = await ReadBytes(stream, 2);
                            if (header[0] > 1) return;
                            connected = header[0] == 1;
                            destination = await ReadAddress(stream, header[1], false);
                            if (!connected)
                            {
                                var first = await DatagramAddress(stream);
                                if (!destination.Equals(first) && !(destination.Port == 0 &&
                                    (destination.Address.Equals(IPAddress.Any) ||
                                    destination.Address.Equals(IPAddress.IPv6Any)))) return;
                                destination = first;
                            }
                        }

                        using (var flow = await VirtualFlow.OpenTarget(owner,
                            () => Resolve(client, destination, tcp), connector, this))
                        {
                            if (flow == null)
                            {
                                if (tcp) await stream.WriteAsync(new byte[] { 5, 2, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);
                                return;
                            }
                            if (tcp) await stream.WriteAsync(Accepted, 0, Accepted.Length);
                            timer.Change(Timeout.Infinite, Timeout.Infinite);
                            var upload = Upload(stream, flow, tcp, connected, destination);
                            var download = Download(peer, stream, flow, tcp, connected, destination);
                            var firstEnd = await Task.WhenAny(upload, download);
                            if (!tcp || firstEnd.Status != TaskStatus.RanToCompletion)
                            {
                                peer.Close();
                                flow.Dispose();
                            }
                            else
                            {
                                // A TCP half-close still permits a response.
                                var other = firstEnd == upload ? download : upload;
                                using (var limit = new CancellationTokenSource())
                                {
                                    if (await Task.WhenAny(other, Task.Delay(30000, limit.Token)) != other)
                                    {
                                        peer.Close();
                                        flow.Dispose();
                                    }
                                    limit.Cancel();
                                }
                            }
                            await Task.WhenAll(upload, download);
                        }
                    }
                }
                catch (IOException) { }
                catch (SocketException) { }
                catch (ObjectDisposedException) { }
                catch (InvalidOperationException) { if (!stopping) failed = true; }
                catch (Exception) { failed = true; }
                finally
                {
                    peer.Close();
                    lock (peers) peers.Remove(peer);
                }
            }

            private VirtualTarget Resolve(IPEndPoint client, IPEndPoint destination, bool tcp)
            {
                var address = destination.Address;
                if (owner.virtualAdapter != this || !Alive || destination.Port == 0 || destination.Port == 53 ||
                    owner.confirmAlias == null || !owner.confirmAlias(address)) return null;
                var table = owner.virtualTables[IPPrefix.Host(address).IsIPv6 ? 1 : 0];
                var binding = table == null ? null : table.LookupAlias(address, owner.VirtualTime);
                if (binding == null) return null;
                var real = IPAddress.Parse((string)binding["real"]);
                var host = (string)binding["name"];
                uint index = owner.VirtualPath(host, real);
                if (index == 0) return null;
                return new VirtualTarget(host, index, tcp, client, destination, new IPEndPoint(real, destination.Port));
            }

            private async Task Authenticate(Stream stream)
            {
                var start = await ReadBytes(stream, 2);
                if (start[0] != 5 || !(await ReadBytes(stream, start[1])).Contains((byte)2)) throw new IOException();
                await stream.WriteAsync(new byte[] { 5, 2 }, 0, 2);
                if ((await ReadBytes(stream, 1))[0] != 1 || !await Matches(stream, user) ||
                    !await Matches(stream, password)) throw new IOException();
                await stream.WriteAsync(new byte[] { 1, 0 }, 0, 2);
            }

            private static async Task<bool> Matches(Stream stream, string expected)
            {
                var length = (await ReadBytes(stream, 1))[0];
                if (length != expected.Length) return false;
                var actual = await ReadBytes(stream, length);
                int difference = 0;
                for (int i = 0; i < length; i++) difference |= actual[i] ^ expected[i];
                return difference == 0;
            }

            private static async Task ReadFull(Stream stream, byte[] bytes, int count)
            {
                for (int offset = 0; offset < count; )
                {
                    int read = await stream.ReadAsync(bytes, offset, count - offset);
                    if (read == 0) throw new EndOfStreamException();
                    offset += read;
                }
            }

            private static async Task<byte[]> ReadBytes(Stream stream, int count)
            {
                var bytes = new byte[count];
                await ReadFull(stream, bytes, count);
                return bytes;
            }

            private static async Task<int> ReadNumber(Stream stream)
            {
                var bytes = await ReadBytes(stream, 2);
                return (bytes[0] << 8) | bytes[1];
            }

            private static async Task<IPEndPoint> ReadAddress(Stream stream, byte type, bool datagram)
            {
                int width = type == (datagram ? 0 : 1) ? 4 : type == (datagram ? 1 : 4) ? 16 : 0;
                if (width == 0) throw new IOException();
                var address = new IPAddress(await ReadBytes(stream, width));
                return new IPEndPoint(address, await ReadNumber(stream));
            }

            private static async Task<IPEndPoint> DatagramAddress(Stream stream)
            {
                return await ReadAddress(stream, (await ReadBytes(stream, 1))[0], true);
            }

            private static async Task Upload(Stream stream, VirtualFlow flow, bool tcp, bool connected, IPEndPoint target)
            {
                var buffer = new byte[tcp ? 32768 : 65535];
                bool first = true;
                while (true)
                {
                    if (tcp)
                    {
                        int count = await stream.ReadAsync(buffer, 0, buffer.Length);
                        if (count == 0)
                        {
                            if (!flow.FinishSending()) throw new IOException();
                            return;
                        }
                        for (int offset = 0; offset < count; )
                            offset += await flow.Exchange(true, buffer, offset, count - offset);
                    }
                    else
                    {
                        // One TUN five-tuple owns one connected UDP socket. The
                        // first datagram address was consumed during admission.
                        if (!connected && !first && !target.Equals(await DatagramAddress(stream))) throw new IOException();
                        first = false;
                        int count = await ReadNumber(stream);
                        await ReadFull(stream, buffer, count);
                        await flow.Exchange(true, buffer, 0, count);
                    }
                }
            }

            private static async Task Download(TcpClient peer, Stream stream, VirtualFlow flow,
                bool tcp, bool connected, IPEndPoint target)
            {
                var address = target.Address.GetAddressBytes();
                int header = tcp ? 0 : connected ? 2 : address.Length + 5;
                var buffer = new byte[header + (tcp ? 32768 : 65535)];
                if (!tcp && !connected)
                {
                    buffer[0] = (byte)(address.Length == 4 ? 0 : 1);
                    address.CopyTo(buffer, 1);
                    buffer[header - 4] = (byte)(target.Port >> 8);
                    buffer[header - 3] = (byte)target.Port;
                }
                while (true)
                {
                    int count = await flow.Exchange(false, buffer, header, buffer.Length - header);
                    if (tcp && count == 0)
                    {
                        var socket = peer.Client;
                        if (socket != null) socket.Shutdown(SocketShutdown.Send);
                        return;
                    }
                    if (!tcp)
                    {
                        buffer[header - 2] = (byte)(count >> 8);
                        buffer[header - 1] = (byte)count;
                    }
                    await stream.WriteAsync(buffer, 0, header + count);
                }
            }
        }
    }
}
#endif
