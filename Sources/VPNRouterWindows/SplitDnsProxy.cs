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
        public readonly SemaphoreSlim Requests = new SemaphoreSlim(16);
        public bool Connected;
        public uint NextHop;
        public IPAddress[] AdapterDns = Array.Empty<IPAddress>();
        public DnsServer[] TunnelResolvers = Array.Empty<DnsServer>();
        public bool HasOwnDns { get { return AdapterDns.Length != 0 || TunnelResolvers.Length != 0; } }
        public DirectionRules ServerRules = DirectionRules.Empty;

        public DnsUpstream(uint index) { Index = index; }

        public DnsServer[] Servers
        {
            get { return servers; }
            set { servers = value; }
        }
    }

    internal sealed class SplitDnsProxy
    {
        internal enum ProbeResult { Answered, NoAnswer, Busy, Changed }

        private const int DnsPort = 53;
        internal const int TimeoutMilliseconds = 2000;
        private const int ConcurrentRequests = 256;
        private static readonly IPEndPoint LocalEndpoint = new IPEndPoint(IPAddress.Loopback, DnsPort);
        private readonly UdpClient udp = new UdpClient(AddressFamily.InterNetwork);
        private readonly TcpListener tcp = new TcpListener(LocalEndpoint);
        private readonly Task udpLoop, tcpLoop;
        private readonly Func<string, DnsUpstream> selectUpstream;
        private readonly Action<string, DnsUpstream, DnsServer[], IPAddress[]> acceptAnswers;
        private readonly DnsDiagnostics diagnostics;
        private readonly CancellationTokenSource shutdown = new CancellationTokenSource();

        public SplitDnsProxy(Func<string, DnsUpstream> selectUpstream,
            Action<string, DnsUpstream, DnsServer[], IPAddress[]> acceptAnswers, DnsDiagnostics diagnostics)
        {
            this.selectUpstream = selectUpstream;
            this.acceptAnswers = acceptAnswers;
            this.diagnostics = diagnostics;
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
                        active.Add(Task.Run(() => ReplyUdp(request)));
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
                        active.Add(Task.Run(() => ReplyTcp(client)));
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

        private void ReplyUdp(UdpReceiveResult request)
        {
            try
            {
                var answer = Resolve(request.Buffer, false);
                udp.Send(answer, answer.Length, request.RemoteEndPoint);
            }
            catch (InvalidDataException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
        }

        private void ReplyTcp(TcpClient client)
        {
            using (client)
            using (shutdown.Token.Register(client.Close))
            {
                try
                {
                    client.ReceiveTimeout = TimeoutMilliseconds;
                    client.SendTimeout = TimeoutMilliseconds;
                    using (var stream = client.GetStream())
                        WriteFrame(stream, Resolve(ReadFrame(stream), true));
                }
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

        private byte[] Resolve(byte[] query, bool overTcp)
        {
            var question = DnsQuestion.Read(query);
            if ((query[2] & 0x80) != 0)
                throw new InvalidDataException();
            var upstream = selectUpstream(question.Name);
            // A resolver that times out must leave capacity for the other directions.
            if (upstream == null || !upstream.Requests.Wait(0))
            {
                diagnostics.Record(upstream == null ? DnsFailure.NoUpstream : DnsFailure.Busy,
                    upstream == null ? 0 : upstream.Index);
                return question.Failure(query);
            }
            try
            {
                var servers = upstream.Servers;
                if (servers.Length == 0)
                    diagnostics.Record(DnsFailure.NoResolvers, upstream.Index);
                foreach (var server in servers)
                {
                    if (shutdown.IsCancellationRequested)
                        break;
                    try
                    {
                        byte[] answer = server.TunnelQuery == null
                            ? QueryServer(server.Address, server.Index, query, overTcp, shutdown.Token)
                            : server.TunnelQuery(server.Address, query, shutdown.Token);
                        question.ValidateResponse(query, answer);
                        if (shutdown.IsCancellationRequested)
                            break;
                        if (!ReferenceEquals(servers, upstream.Servers))
                        {
                            diagnostics.Record(DnsFailure.UpstreamChanged, upstream.Index);
                            break;
                        }
                        var addresses = question.IPv4Answers(answer);
                        acceptAnswers(question.Name, upstream, servers, addresses);
                        if (addresses.Length != 0)
                            question.CapAnswerTtl(answer, DnsAddressBinding.Lifetime);
                        return answer;
                    }
                    catch (IOException error) { diagnostics.Record(DnsFailure.ResolverIo, upstream.Index, error.HResult); }
                    catch (InvalidDataException) { diagnostics.Record(DnsFailure.InvalidReply, upstream.Index); }
                    catch (SocketException error) { diagnostics.Record(DnsFailure.Socket, upstream.Index, error.NativeErrorCode); }
                    catch (OpenVpnSessionException) { diagnostics.Record(DnsFailure.AnswerRejected, upstream.Index); }
                    catch (ObjectDisposedException) { }
                    catch (Win32Exception error) { diagnostics.Record(DnsFailure.Windows, upstream.Index, error.NativeErrorCode); }
                }
                return question.Failure(query);
            }
            finally
            {
                upstream.Requests.Release();
            }
        }

        public static IPAddress[] ResolveEndpoints(string name, uint index, IPAddress[] servers, CancellationToken stop)
        {
            IPAddress address;
            if (IPAddress.TryParse(name, out address) && address.AddressFamily == AddressFamily.InterNetwork)
                return new[] { address };
            var request = AddressQuery(name);
            var question = DnsQuestion.Read(request);
            foreach (var server in servers)
            {
                stop.ThrowIfCancellationRequested();
                var addresses = QueryAddresses(new DnsServer(server, index), question, request, stop);
                if (addresses.Length != 0)
                    return addresses;
            }
            throw new OpenVpnSessionException("Не удалось разрешить имя сервера VPN через обычную сеть.");
        }

        public static ProbeResult CheckResolver(DnsUpstream upstream, CancellationToken stop)
        {
            if (!upstream.Requests.Wait(0))
                return ProbeResult.Busy;
            try
            {
                // This probe uses only the selected resolver and never installs a traffic route.
                var query = AddressQuery("example.org");
                var question = DnsQuestion.Read(query);
                var servers = upstream.Servers;
                bool answered = servers.Any(server => !stop.IsCancellationRequested &&
                    QueryAddresses(server, question, query, stop).Length != 0);
                if (!ReferenceEquals(servers, upstream.Servers))
                    return ProbeResult.Changed;
                return answered && !stop.IsCancellationRequested ? ProbeResult.Answered : ProbeResult.NoAnswer;
            }
            finally { upstream.Requests.Release(); }
        }

        private static byte[] AddressQuery(string name)
        {
            var query = new List<byte>(Guid.NewGuid().ToByteArray().Take(2));
            query.AddRange(new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
            foreach (string label in name.TrimEnd('.').Split('.'))
            {
                if (label.Length == 0 || label.Length > 63)
                    throw new OpenVpnSessionException("Некорректное имя сервера VPN.");
                query.Add((byte)label.Length);
                query.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
            }
            query.AddRange(new byte[] { 0, 0, 1, 0, 1 });
            return query.ToArray();
        }

        private static IPAddress[] QueryAddresses(DnsServer server, DnsQuestion question, byte[] request, CancellationToken stop)
        {
            try
            {
                var answer = server.TunnelQuery == null
                    ? QueryServer(server.Address, server.Index, request, false, stop)
                    : server.TunnelQuery(server.Address, request, stop);
                question.ValidateResponse(request, answer);
                if ((answer[2] & 2) != 0 && server.TunnelQuery == null)
                {
                    answer = QueryServer(server.Address, server.Index, request, true, stop);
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

        private static byte[] QueryServer(IPAddress server, uint index, byte[] query, bool overTcp, CancellationToken stop)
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
