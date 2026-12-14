using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal struct DnsServer : IEquatable<DnsServer>
    {
        public readonly IPAddress Address;
        public readonly uint Index;
        public readonly Func<IPAddress, byte[], CancellationToken, byte[]> TunnelQuery;

        public DnsServer(IPAddress address, uint index, Func<IPAddress, byte[], CancellationToken, byte[]> tunnelQuery = null)
        {
            Address = address;
            Index = index;
            TunnelQuery = tunnelQuery;
        }

        public bool Equals(DnsServer other) { return Address.Equals(other.Address) && Index == other.Index && TunnelQuery == other.TunnelQuery; }
        public override bool Equals(object other) { return other is DnsServer && Equals((DnsServer)other); }
        public override int GetHashCode() { return Address.GetHashCode() ^ Index.GetHashCode(); }
    }

    internal sealed class DnsUpstream
    {
        private volatile DnsServer[] servers = Array.Empty<DnsServer>();
        public readonly uint Index;
        internal const int ConcurrentQueries = 16, QueueCapacity = 32;
        private const int QueueTimeoutMilliseconds = 250;
        public readonly SemaphoreSlim Requests = new SemaphoreSlim(ConcurrentQueries, ConcurrentQueries);
        private readonly SemaphoreSlim waiting = new SemaphoreSlim(QueueCapacity, QueueCapacity);

        // A slow resolver must leave workers and proxy slots for other directions.
        public async Task<bool> AcquireAsync(CancellationToken stop)
        {
            if (Requests.Wait(0)) return true;
            if (!waiting.Wait(0)) return false;
            try { return await Requests.WaitAsync(QueueTimeoutMilliseconds, stop).ConfigureAwait(false); }
            finally { waiting.Release(); }
        }

        public bool Connected;
        public uint NextHop;
        /// The tunnel carries IPv6: only then does its direction's IPv6 go into it rather than being blocked.
        public bool SupportsIPv6 { get; set; }
        public IPAddress[] AdapterDns = Array.Empty<IPAddress>();
        public IPAddress[] FallbackDns = Array.Empty<IPAddress>();
        public DnsServer[] TunnelResolvers = Array.Empty<DnsServer>();
        public bool HasOwnDns { get { return AdapterDns.Length != 0 || TunnelResolvers.Length != 0; } }
        public IPAddress[] RoutedDns { get { return HasOwnDns ? AdapterDns : FallbackDns; } }
        public bool HasTunnelDns { get { return HasOwnDns || FallbackDns.Length != 0; } }
        public DirectionRules ServerRules = DirectionRules.Empty;

        public DnsUpstream(uint index) { Index = index; }

        public DnsServer[] Servers
        {
            get { return servers; }
            set { servers = value; }
        }
    }

    internal sealed class VpnEndpointDnsException : VpnEndpointPendingException
    {
        public VpnEndpointDnsException() : base("Не удалось разрешить имя сервера VPN через обычную сеть.") { }
    }

    internal delegate byte[] DnsSocketQuery(IPAddress address, uint index, byte[] request, bool tcp, CancellationToken stop);

    // The resolver list identifies the policy generation. Endpoint exceptions can
    // change independently while a VPN is being connected or released.
    internal sealed class DnsSelection
    {
        public readonly DnsUpstream Upstream;
        public readonly DnsServer[] Servers;
        public readonly string Name;
        public readonly bool IsEndpoint;
        public readonly uint ExpectedIndex;

        public DnsSelection(DnsUpstream upstream, string name = null, bool isEndpoint = false, uint expectedIndex = 0)
        {
            Upstream = upstream;
            Servers = upstream == null ? Array.Empty<DnsServer>() : upstream.Servers;
            ExpectedIndex = upstream == null ? expectedIndex : upstream.Index;
            Name = name;
            IsEndpoint = isEndpoint;
        }

        public bool IsProbe { get { return Name == null; } }
        public bool IsCurrent { get { return Upstream != null && ReferenceEquals(Servers, Upstream.Servers); } }
    }

    internal sealed class DnsConflictException : OpenVpnSessionException
    {
        public readonly bool Retry;
        public DnsConflictException(string message, bool retry) : base(message) { Retry = retry; }
    }

    internal sealed class DnsForwarder
    {
        internal enum ProbeResult { Answered, NoAnswer, Busy, Changed }

        private readonly SplitRoutingSession routing;
        private readonly DnsDiagnostics diagnostics;
        private readonly DnsSocketQuery querySocket;

        public DnsForwarder(SplitRoutingSession routing, DnsDiagnostics diagnostics, DnsSocketQuery querySocket)
        {
            this.routing = routing;
            this.diagnostics = diagnostics;
            this.querySocket = querySocket;
        }

        internal async Task<byte[]> ResolveAsync(byte[] query, bool overTcp, CancellationToken stop)
        {
            var question = DnsQuestion.Read(query);
            if ((query[2] & 0x80) != 0)
                throw new InvalidDataException();
            var selection = routing.SelectDns(question.Name);
            var upstream = selection.Upstream;
            // Exchange checks the original policy generation again after waiting.
            if (upstream == null || !await upstream.AcquireAsync(stop).ConfigureAwait(false))
            {
                diagnostics.Record(upstream == null ? DnsFailure.NoUpstream : DnsFailure.Busy, selection.ExpectedIndex);
                return question.Failure(query);
            }
            try
            {
                uint? socketIndex;
                return Exchange(selection, question, query, overTcp, stop, out socketIndex)
                    ?? question.Failure(query);
            }
            finally { upstream.Requests.Release(); }
        }

        public ProbeResult CheckResolver(DnsSelection selection, CancellationToken stop, out uint? socketIndex)
        {
            var upstream = selection.Upstream;
            socketIndex = null;
            if (!upstream.Requests.Wait(0)) return ProbeResult.Busy;
            try
            {
                // A probe never installs traffic routes for its test address.
                var query = DnsQuestion.AddressQuery("example.org");
                var reply = Exchange(selection, DnsQuestion.Read(query), query, false, stop, out socketIndex);
                if (!selection.IsCurrent) return ProbeResult.Changed;
                return reply == null ? ProbeResult.NoAnswer : ProbeResult.Answered;
            }
            finally { upstream.Requests.Release(); }
        }

        private byte[] Exchange(DnsSelection selection, DnsQuestion question,
            byte[] query, bool overTcp, CancellationToken stop, out uint? socketIndex)
        {
            var upstream = selection.Upstream;
            var servers = selection.Servers;
            socketIndex = null;
            bool alternative = false;
            if (servers.Length == 0)
                diagnostics.Record(DnsFailure.NoResolvers, upstream.Index);
            for (int attempt = 0; attempt < servers.Length; attempt++)
            {
                if (stop.IsCancellationRequested)
                    break;
                var server = servers[attempt];
                var transport = server.TunnelQuery != null ? DnsTransport.Tunnel : overTcp ? DnsTransport.Tcp : DnsTransport.Udp;
                try
                {
                    byte[] answer;
                    while (true)
                    {
                        if (stop.IsCancellationRequested || !routing.CanQuery(selection, server))
                            return null;
                        socketIndex = server.TunnelQuery == null ? (uint?)server.Index : null;
                        answer = server.TunnelQuery == null
                            ? querySocket(server.Address, server.Index, query, transport == DnsTransport.Tcp, stop)
                            : server.TunnelQuery(server.Address, query, stop);
                        question.ValidateResponse(query, answer);
                        if ((answer[2] & 2) == 0) break;
                        if (transport != DnsTransport.Udp) throw new InvalidDataException();
                        transport = DnsTransport.Tcp;
                    }
                    if (stop.IsCancellationRequested || !routing.CanQuery(selection, server))
                        return null;
                    if (selection.IsProbe)
                    {
                        if (question.IPv4Answers(answer).Length != 0) return answer;
                        continue;
                    }
                    var addresses = question.Answers(answer);
                    if (alternative && !question.IsAddressSet(addresses)) continue;
                    try
                    {
                        routing.AcceptAnswers(question.Name, upstream, servers, addresses, server, alternative);
                    }
                    catch (DnsConflictException conflict)
                    {
                        // Keep the entire rejected set under the existing policy. Only a fresh,
                        // complete reply from this selection can satisfy the original question.
                        if (!conflict.Retry || !question.IsAddressSet(addresses)) return null;
#if FAKEIP_TEST
                        if (attempt + 1 == servers.Length && addresses.Length == 1 && !stop.IsCancellationRequested)
                            return routing.VirtualAnswer(selection, server, addresses[0], query, answer, stop);
#endif
                        alternative = true;
                        continue;
                    }
                    if (addresses.Length != 0)
                        question.CapAnswerTtl(answer, DnsAddressBinding.Lifetime);
                    if (alternative) diagnostics.Record(DnsFailure.DnsAlternative, upstream.Index);
                    return answer;
                }
                catch (IOException error)
                {
                    var socket = error.InnerException as SocketException;
                    diagnostics.RecordResolver(DnsFailure.ResolverIo, upstream.Index,
                        socket == null ? error.HResult : socket.NativeErrorCode,
                        server.Index, transport, attempt + 1, servers.Length);
                }
                catch (InvalidDataException)
                {
                    diagnostics.RecordResolver(DnsFailure.InvalidReply, upstream.Index, 0,
                        server.Index, transport, attempt + 1, servers.Length);
                }
                catch (SocketException error)
                {
                    diagnostics.RecordResolver(DnsFailure.Socket, upstream.Index, error.NativeErrorCode,
                        server.Index, transport, attempt + 1, servers.Length);
                }
                catch (OpenVpnSessionException)
                {
                    diagnostics.RecordResolver(DnsFailure.AnswerRejected, upstream.Index, 0,
                        server.Index, transport, attempt + 1, servers.Length);
                    return null;
                }
                catch (ObjectDisposedException) { }
                catch (OperationCanceledException) { if (!stop.IsCancellationRequested) throw; }
                catch (Win32Exception error)
                {
                    diagnostics.RecordResolver(DnsFailure.Windows, upstream.Index, error.NativeErrorCode,
                        server.Index, transport, attempt + 1, servers.Length);
                }
            }
            return null;
        }
    }

    internal sealed class SplitDnsProxy
    {
        private const int DnsPort = 53;
        internal const int TimeoutMilliseconds = 2000;
        private const int ConcurrentRequests = 256;
        private static readonly IPEndPoint LocalEndpoint = new IPEndPoint(IPAddress.Loopback, DnsPort);
        private readonly UdpClient udp = new UdpClient(AddressFamily.InterNetwork);
        private readonly TcpListener tcp = new TcpListener(LocalEndpoint);
        private readonly Task udpLoop, tcpLoop;
        private readonly DnsForwarder forwarder;
        private readonly CancellationTokenSource shutdown = new CancellationTokenSource();

        public SplitDnsProxy(DnsForwarder forwarder)
        {
            this.forwarder = forwarder;
            try
            {
                udp.ExclusiveAddressUse = true;
                udp.Client.Bind(LocalEndpoint);
                tcp.ExclusiveAddressUse = true;
                tcp.Start(ConcurrentRequests);
            }
            catch (SocketException)
            {
                udp.Close();
                tcp.Stop();
                throw new OpenVpnSessionException("Не удалось занять локальный порт 53 для DNS Коммутатора.");
            }
            udpLoop = ListenUdpAsync();
            tcpLoop = ListenTcpAsync();
        }

        public bool IsRunning { get { return !udpLoop.IsCompleted && !tcpLoop.IsCompleted; } }

        public async Task StopAsync()
        {
            using (shutdown)
            {
                shutdown.Cancel();
                udp.Close();
                tcp.Stop();
                await Task.WhenAll(udpLoop, tcpLoop);
            }
        }

        private async Task ListenUdpAsync()
        {
            var active = new List<Task>();
            try
            {
                while (!shutdown.IsCancellationRequested)
                {
                    UdpReceiveResult request;
                    try
                    {
                        request = await udp.ReceiveAsync().ConfigureAwait(false);
                    }
                    catch (SocketException error)
                    {
                        // Windows can report an ICMP response to a previous reply on the receiving socket.
                        if (error.SocketErrorCode == SocketError.ConnectionReset)
                            continue;
                        throw;
                    }
                    active.RemoveAll(task => task.IsCompleted);
                    if (active.Count < ConcurrentRequests)
                        active.Add(Task.Run(() => ReplyUdpAsync(request)));
                }
            }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
            await Task.WhenAll(active).ConfigureAwait(false);
        }

        private async Task ListenTcpAsync()
        {
            var active = new List<Task>();
            try
            {
                while (!shutdown.IsCancellationRequested)
                {
                    var client = await tcp.AcceptTcpClientAsync().ConfigureAwait(false);
                    active.RemoveAll(task => task.IsCompleted);
                    if (active.Count < ConcurrentRequests)
                        active.Add(Task.Run(() => ReplyTcpAsync(client)));
                    else
                        client.Close();
                }
            }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
            catch (InvalidOperationException)
            {
                if (!shutdown.IsCancellationRequested)
                    throw;
            }
            await Task.WhenAll(active).ConfigureAwait(false);
        }

        private async Task ReplyUdpAsync(UdpReceiveResult request)
        {
            try
            {
                var answer = await forwarder.ResolveAsync(request.Buffer, false, shutdown.Token).ConfigureAwait(false);
                udp.Send(answer, answer.Length, request.RemoteEndPoint);
            }
            catch (OperationCanceledException) { if (!shutdown.IsCancellationRequested) throw; }
            catch (InvalidDataException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
        }

        private async Task ReplyTcpAsync(TcpClient client)
        {
            using (client)
            using (shutdown.Token.Register(client.Close))
            {
                try
                {
                    client.ReceiveTimeout = TimeoutMilliseconds;
                    client.SendTimeout = TimeoutMilliseconds;
                    using (var stream = client.GetStream())
                        WriteFrame(stream, await forwarder.ResolveAsync(ReadFrame(stream), true, shutdown.Token).ConfigureAwait(false));
                }
                catch (OperationCanceledException) { if (!shutdown.IsCancellationRequested) throw; }
                catch (IOException) { }
                catch (InvalidDataException) { }
                catch (ObjectDisposedException) { }
                catch (SocketException) { }
                catch (InvalidOperationException)
                {
                    if (!shutdown.IsCancellationRequested)
                        throw;
                }
            }
        }

        public static IPAddress[] ResolveEndpoints(string name, uint index, IPAddress[] servers, CancellationToken stop)
        {
            IPAddress address;
            if (IPAddress.TryParse(name, out address) && address.AddressFamily == AddressFamily.InterNetwork)
                return new[] { address };
            var request = DnsQuestion.AddressQuery(name);
            var question = DnsQuestion.Read(request);
            foreach (var server in servers)
            {
                stop.ThrowIfCancellationRequested();
                var addresses = QueryAddresses(server, index, question, request, stop);
                if (addresses.Length != 0)
                    return addresses;
            }
            stop.ThrowIfCancellationRequested();
            throw new VpnEndpointDnsException();
        }

        private static IPAddress[] QueryAddresses(IPAddress server, uint index, DnsQuestion question, byte[] request, CancellationToken stop)
        {
            try
            {
                var answer = QueryServer(server, index, request, false, stop);
                question.ValidateResponse(request, answer);
                if ((answer[2] & 2) != 0)
                {
                    answer = QueryServer(server, index, request, true, stop);
                    question.ValidateResponse(request, answer);
                }
                return question.IPv4Answers(answer).Distinct().ToArray();
            }
            catch (IOException) { }
            catch (InvalidDataException) { }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            catch (Win32Exception) { }
            catch (OperationCanceledException) { if (!stop.IsCancellationRequested) throw; }
            return Array.Empty<IPAddress>();
        }

        internal static byte[] QueryServer(IPAddress server, uint index, byte[] query, bool overTcp, CancellationToken stop)
        {
            var endpoint = new IPEndPoint(server, DnsPort);
            if (overTcp)
            {
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                using (stop.Register(client.Close))
                {
                    BindToInterface(client.Client, index);
                    var connection = client.BeginConnect(endpoint.Address, endpoint.Port, null, null);
                    using (var ready = connection.AsyncWaitHandle)
                    {
                        if (!ready.WaitOne(TimeoutMilliseconds))
                        {
                            client.Close();
                            throw new IOException();
                        }
                        client.EndConnect(connection);
                    }
                    using (var stream = client.GetStream())
                    {
                        WriteFrame(stream, query);
                        return ReadFrame(stream);
                    }
                }
            }

            using (var client = new UdpClient(AddressFamily.InterNetwork))
            using (stop.Register(client.Close))
            {
                BindToInterface(client.Client, index);
                client.Connect(endpoint);
                client.Send(query, query.Length);
                IPEndPoint peer = null;
                return client.Receive(ref peer);
            }
        }

        private static void BindToInterface(Socket socket, uint index)
        {
            if (socket == null)
                throw new ObjectDisposedException("DNS socket");
            // IP_UNICAST_IF is absent from .NET Framework's enum and takes the index in network byte order.
            const SocketOptionName UnicastInterface = (SocketOptionName)31;
            socket.SetSocketOption(SocketOptionLevel.IP, UnicastInterface, IPAddress.HostToNetworkOrder((int)index));
            socket.ReceiveTimeout = TimeoutMilliseconds;
            socket.SendTimeout = TimeoutMilliseconds;
        }

        internal static byte[] ReadFrame(NetworkStream stream)
        {
            var size = new byte[2];
            ReadExactly(stream, size);
            var packet = new byte[DnsQuestion.ReadUInt16(size, 0)];
            ReadExactly(stream, packet);
            return packet;
        }

        private static void ReadExactly(NetworkStream stream, byte[] buffer)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int count = stream.Read(buffer, offset, buffer.Length - offset);
                if (count == 0)
                    throw new EndOfStreamException();
                offset += count;
            }
        }

        internal static void WriteFrame(NetworkStream stream, byte[] packet)
        {
            stream.WriteByte((byte)(packet.Length >> 8));
            stream.WriteByte((byte)packet.Length);
            stream.Write(packet, 0, packet.Length);
        }
    }
}
