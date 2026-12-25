using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using QueryKey = System.Tuple<Commutator.DnsUpstream, Commutator.DnsServer[], bool, bool,
    System.Threading.CancellationToken, string, bool>;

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
        public readonly uint Index;
        public bool Connected;
        public uint NextHop;
        public IPAddress[] AdapterDns = Array.Empty<IPAddress>();
        public DirectionRules ServerRules = DirectionRules.Empty;

        public DnsUpstream(uint index) { Index = index; }

#if MIHOMO_TEST
        private volatile DnsServer[] servers = Array.Empty<DnsServer>();
        // Bound both actual exchanges and duplicate waiters so a slow resolver cannot fill the listener.
        internal const int ConcurrentQueries = 16, QueueCapacity = 6 * ConcurrentQueries;
        internal const int ClientCapacity = SplitDnsProxy.ConcurrentRequests / 2;
        // Share the original 750 ms + 2 s budget. Even the last admitted caller
        // retains time for an exchange, and a quiet resolver still has its full 2 s.
        internal const int TotalBudget = 750 + SplitDnsProxy.TimeoutMilliseconds;
        private const int QueueTimeoutMilliseconds = TotalBudget - 750;
        public readonly SemaphoreSlim Clients = new SemaphoreSlim(ClientCapacity, ClientCapacity);
        public readonly SemaphoreSlim Requests = new SemaphoreSlim(ConcurrentQueries, ConcurrentQueries);
        private readonly SemaphoreSlim waiting = new SemaphoreSlim(QueueCapacity, QueueCapacity);

        internal enum Admission { Ready, Full, Timeout, Clients }

        public int Queued { get { return QueueCapacity - waiting.CurrentCount; } }
        public int Active { get { return ConcurrentQueries - Requests.CurrentCount; } }

        public async Task<Admission> AcquireAsync(DnsDiagnostics diagnostics, Stopwatch clock, CancellationToken stop)
        {
            if (Requests.Wait(0)) return Admission.Ready;
            if (!waiting.Wait(0)) return Admission.Full;
            try
            {
                diagnostics.ObserveLoad(this);
                if (!await Requests.WaitAsync(QueueTimeoutMilliseconds, stop).ConfigureAwait(false))
                    return Admission.Timeout;
                // A continuation can run late under load, even if a slot was signalled on time.
                if (clock.ElapsedMilliseconds < QueueTimeoutMilliseconds) return Admission.Ready;
                Requests.Release();
                return Admission.Timeout;
            }
            finally
            {
                waiting.Release();
                diagnostics.ObserveLoad(this, clock.ElapsedMilliseconds);
            }
        }

        /// The tunnel carries IPv6: only then does its direction's IPv6 go into it rather than being blocked.
        public bool SupportsIPv6 { get; set; }
        public IPAddress[] FallbackDns = Array.Empty<IPAddress>();
        public DnsServer[] TunnelResolvers = Array.Empty<DnsServer>();
        public bool HasOwnDns { get { return AdapterDns.Length != 0 || TunnelResolvers.Length != 0; } }
        public IPAddress[] RoutedDns { get { return HasOwnDns ? AdapterDns : FallbackDns; } }
        public bool HasTunnelDns { get { return HasOwnDns || FallbackDns.Length != 0; } }

        public DnsServer[] Servers
        {
            get { return servers; }
            set { servers = value; }
        }
#endif
    }

    internal sealed class VpnEndpointDnsException : VpnEndpointPendingException
    {
        public VpnEndpointDnsException() : base("Не удалось разрешить имя сервера VPN через обычную сеть.") { }
    }

    internal enum DnsStep { Route, Open, Bind, Connect, Send, Receive, Tunnel, Validate, Apply }
    internal delegate Task<byte[]> DnsSocketQuery(IPAddress address, uint index, byte[] request, bool tcp,
        CancellationToken stop, DnsForwarder.ExchangeProgress progress);

#if MIHOMO_TEST
    // The routing session already recorded the precise cause. Another resolver cannot override it.
    internal sealed class DnsAnswerBlockedException : OpenVpnSessionException
    {
        public DnsAnswerBlockedException(string message) : base(message) { }
    }

    // The resolver list identifies the policy generation. Endpoint exceptions can
    // change independently while a VPN is being connected or released.
    internal sealed class DnsSelection
    {
        public readonly DnsUpstream Upstream;
        public readonly DnsServer[] Servers;
        public readonly string Name;
        public readonly bool IsEndpoint;
        public readonly bool RealAnswer;
        public readonly bool IsFallback;
        public readonly uint ExpectedIndex;
        public readonly string DirectionId;

        public DnsSelection(DnsUpstream upstream, string name = null, bool isEndpoint = false, uint expectedIndex = 0,
            bool isFallback = false, string directionId = null, bool realAnswer = false)
        {
            Upstream = upstream;
            Servers = upstream == null ? Array.Empty<DnsServer>() : upstream.Servers;
            ExpectedIndex = upstream == null ? expectedIndex : upstream.Index;
            Name = name;
            RealAnswer = realAnswer;
            IsEndpoint = isEndpoint;
            IsFallback = isFallback;
            DirectionId = directionId;
        }

        public bool IsProbe { get { return Name == null; } }
        public bool IsCurrent { get { return Upstream != null && ReferenceEquals(Servers, Upstream.Servers); } }
    }

    internal sealed class DnsConflictException : OpenVpnSessionException
    {
        public readonly bool Retry;
        public DnsConflictException(string message, bool retry) : base(message) { Retry = retry; }
    }

#endif
    internal sealed class DnsForwarder
    {
        private readonly SplitRoutingSession routing;
        public DnsForwarder(SplitRoutingSession routing, DnsDiagnostics diagnostics, DnsSocketQuery querySocket)
        {
            this.routing = routing;
        }

        internal async Task<byte[]> ResolveAsync(byte[] query, bool overTcp, CancellationToken stop)
        {
            var question = DnsQuestion.Read(query);
            if ((query[2] & 0x80) != 0)
                throw new InvalidDataException();
            return await routing.UnifiedDns(question, query, stop).ConfigureAwait(false);
        }


        internal sealed class ExchangeProgress
        {
            public DnsStep Step;
            public int Budget { get; set; }
        }

    }

    internal sealed class SplitDnsProxy : IDnsListener
    {
        private const int DnsPort = 53;
        internal const int TimeoutMilliseconds = 2000;
        internal const int ConcurrentRequests = 256;
        private static readonly IPEndPoint LocalEndpoint = new IPEndPoint(IPAddress.Loopback, DnsPort);
        private readonly UdpClient udp = new UdpClient(AddressFamily.InterNetwork);
        private readonly TcpListener tcp = new TcpListener(LocalEndpoint);
        private readonly Task udpLoop, tcpLoop;
        private readonly RoutingDns dns;
        private readonly CancellationTokenSource shutdown = new CancellationTokenSource();

        public SplitDnsProxy(RoutingDns dns)
        {
            this.dns = dns;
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
                    var path = dns.Current;
                    active.RemoveAll(task => task.IsCompleted);
                    if (active.Count < ConcurrentRequests)
                        active.Add(Task.Run(() => ReplyUdpAsync(request, path)));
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
                    var path = dns.Current;
                    active.RemoveAll(task => task.IsCompleted);
                    if (active.Count < ConcurrentRequests)
                        active.Add(Task.Run(() => ReplyTcpAsync(client, path)));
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

        private async Task ReplyUdpAsync(UdpReceiveResult request, RoutingDns.Binding path)
        {
            try
            {
                var answer = await dns.ResolveAsync(path, request.Buffer, false).ConfigureAwait(false);
                udp.Send(answer, answer.Length, request.RemoteEndPoint);
            }
            catch (OperationCanceledException) { if (!shutdown.IsCancellationRequested) throw; }
            catch (InvalidDataException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
        }

        private async Task ReplyTcpAsync(TcpClient client, RoutingDns.Binding path)
        {
            using (client)
            using (shutdown.Token.Register(client.Close))
            {
                try
                {
                    client.ReceiveTimeout = TimeoutMilliseconds;
                    client.SendTimeout = TimeoutMilliseconds;
                    using (var stream = client.GetStream())
                        WriteFrame(stream, await dns.ResolveAsync(path, ReadFrame(stream), true).ConfigureAwait(false));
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

        public static IPAddress[] ResolveEndpoints(string name, uint index, IPAddress[] servers, CancellationToken stop,
            DnsSocketQuery querySocket = null, Action<IPAddress, bool, DateTime, DateTime, string> observe = null)
        {
            IPAddress address;
            if (IPAddress.TryParse(name, out address) && address.AddressFamily == AddressFamily.InterNetwork)
                return new[] { address };
            querySocket = querySocket ?? QueryServerAsync;
            var request = DnsQuestion.AddressQuery(name);
            var question = DnsQuestion.Read(request);
            if (servers.Length == 0 && observe != null)
                observe(null, false, DateTime.MinValue, DateTime.MinValue, "нет DNS-серверов обычной сети");
            int number = 0;
            foreach (var server in servers)
            {
                stop.ThrowIfCancellationRequested();
                number++;
                bool tcp = false;
                var progress = new DnsForwarder.ExchangeProgress { Step = DnsStep.Open };
                var start = DateTime.UtcNow;
                string result;
                try
                {
                    var answer = QueryServer(server, index, request, false, stop, querySocket, progress);
                    progress.Step = DnsStep.Validate;
                    var records = question.ValidateResponse(request, answer);
                    if ((answer[2] & 2) != 0)
                    {
                        tcp = true;
                        progress.Step = DnsStep.Open;
                        start = DateTime.UtcNow;
                        answer = QueryServer(server, index, request, true, stop, querySocket, progress);
                        progress.Step = DnsStep.Validate;
                        records = question.ValidateResponse(request, answer);
                    }
                    // A mixed answer may still carry a usable IPv4 endpoint.
                    var addresses = records.Where(ip => ip.AddressFamily == AddressFamily.InterNetwork).Distinct().ToArray();
                    if (addresses.Length != 0) return addresses;
                    int code = answer[3] & 15;
                    result = (answer[2] & 2) != 0 ? "усечённый ответ" :
                        code == 0 ? "нет IPv4" : code == 2 ? "SERVFAIL" : code == 3 ? "NXDOMAIN" :
                        code == 5 ? "REFUSED" : "RCODE=" + code;
                }
                catch (IOException) { result = "ошибка обмена"; }
                catch (InvalidDataException) { result = "некорректный ответ"; }
                catch (SocketException e) { result = e.SocketErrorCode == SocketError.TimedOut ?
                    "тайм-аут" : "код сокета=" + e.NativeErrorCode; }
                catch (ObjectDisposedException) { result = "сокет закрыт"; }
                catch (Win32Exception e) { result = "код Windows=" + e.NativeErrorCode; }
                catch (OperationCanceledException) { stop.ThrowIfCancellationRequested(); result = "тайм-аут"; }
                stop.ThrowIfCancellationRequested();
                var end = DateTime.UtcNow;
                if (observe != null)
                    observe(server, tcp, start, end, "сервер №" + number + " · " + (tcp ? "TCP" : "UDP") +
                        " · этап=" + progress.Step + " · " + (long)(end - start).TotalMilliseconds + " мс · " + result);
            }
            stop.ThrowIfCancellationRequested();
            throw new VpnEndpointDnsException();
        }

        // Bootstrap resolution has no forwarder to supply an attempt deadline.
        private static byte[] QueryServer(IPAddress server, uint index, byte[] query, bool overTcp,
            CancellationToken stop, DnsSocketQuery querySocket, DnsForwarder.ExchangeProgress progress)
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                deadline.CancelAfter(TimeoutMilliseconds);
                byte[] answer;
                try { answer = querySocket(server, index, query, overTcp, deadline.Token, progress).GetAwaiter().GetResult(); }
                catch (Exception e)
                {
                    if (!deadline.IsCancellationRequested ||
                        !(e is SocketException || e is ObjectDisposedException || e is IOException)) throw;
                    // Closing a pending socket at the deadline can surface as an I/O failure.
                    throw new OperationCanceledException(deadline.Token);
                }
                deadline.Token.ThrowIfCancellationRequested();
                return answer;
            }
        }

        // Blocking one pool worker per resolver socket also delays queue continuations,
        // cancellation timers and the periodic tunnel health checks during a burst.
        internal static async Task<byte[]> QueryServerAsync(IPAddress server, uint index, byte[] query, bool overTcp,
            CancellationToken stop, DnsForwarder.ExchangeProgress progress)
        {
            stop.ThrowIfCancellationRequested();
            var endpoint = new IPEndPoint(server, DnsPort);
            if (overTcp)
            {
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                using (stop.Register(client.Client.Close))
                {
                    progress.Step = DnsStep.Bind;
                    BindToInterface(client.Client, index);
                    progress.Step = DnsStep.Connect;
                    await client.ConnectAsync(endpoint.Address, endpoint.Port).ConfigureAwait(false);
                    using (var stream = client.GetStream())
                    {
                        progress.Step = DnsStep.Send;
                        await WriteFrameAsync(stream, query, stop).ConfigureAwait(false);
                        progress.Step = DnsStep.Receive;
                        return await ReadFrameAsync(stream, stop).ConfigureAwait(false);
                    }
                }
            }

            using (var client = new UdpClient(AddressFamily.InterNetwork))
            using (stop.Register(client.Client.Close))
            {
                progress.Step = DnsStep.Bind;
                BindToInterface(client.Client, index);
                progress.Step = DnsStep.Connect;
                client.Connect(endpoint);
                progress.Step = DnsStep.Send;
                await client.SendAsync(query, query.Length).ConfigureAwait(false);
                progress.Step = DnsStep.Receive;
                return (await client.ReceiveAsync().ConfigureAwait(false)).Buffer;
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

        internal static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken stop)
        {
            var size = new byte[2];
            await ReadExactlyAsync(stream, size, stop).ConfigureAwait(false);
            var packet = new byte[DnsQuestion.ReadUInt16(size, 0)];
            if (packet.Length < 12) throw new InvalidDataException();
            await ReadExactlyAsync(stream, packet, stop).ConfigureAwait(false);
            return packet;
        }

        private static async Task ReadExactlyAsync(Stream stream, byte[] buffer, CancellationToken stop)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int count = await stream.ReadAsync(buffer, offset, buffer.Length - offset, stop).ConfigureAwait(false);
                if (count == 0) throw new EndOfStreamException();
                offset += count;
            }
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

        private static byte[] Frame(byte[] packet)
        {
            if (packet.Length < 12 || packet.Length > 65535) throw new InvalidDataException();
            var frame = new byte[packet.Length + 2];
            frame[0] = (byte)(packet.Length >> 8);
            frame[1] = (byte)packet.Length;
            Buffer.BlockCopy(packet, 0, frame, 2, packet.Length);
            return frame;
        }

        internal static Task WriteFrameAsync(Stream stream, byte[] packet, CancellationToken stop)
        {
            var frame = Frame(packet);
            return stream.WriteAsync(frame, 0, frame.Length, stop);
        }

        internal static void WriteFrame(NetworkStream stream, byte[] packet)
        {
            var frame = Frame(packet);
            stream.Write(frame, 0, frame.Length);
        }
    }
}
