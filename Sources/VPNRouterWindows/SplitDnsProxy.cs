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
    internal sealed class DnsUpstream
    {
        private volatile IPAddress[] servers = Array.Empty<IPAddress>();
        public readonly uint Index;

        public DnsUpstream(uint index) { Index = index; }

        public IPAddress[] Servers
        {
            get { return servers; }
            set { servers = value ?? Array.Empty<IPAddress>(); }
        }
    }

    internal sealed class SplitDnsProxy
    {
        private const int DnsPort = 53;
        private const int TimeoutMilliseconds = 2000;
        private const int RequestsPerDirection = 16;
        private static readonly IPEndPoint LocalEndpoint = new IPEndPoint(IPAddress.Loopback, DnsPort);
        private readonly UdpClient udp = new UdpClient(AddressFamily.InterNetwork);
        private readonly TcpListener tcp = new TcpListener(LocalEndpoint);
        private readonly Task udpLoop, tcpLoop;
        private readonly DomainRules rules;
        private readonly Dictionary<TrafficDirection, DnsUpstream> upstreams;
        private readonly Action<TrafficDirection, IPAddress[], IPAddress[]> acceptAnswers;
        private readonly CancellationTokenSource shutdown = new CancellationTokenSource();
        private readonly Dictionary<TrafficDirection, SemaphoreSlim> requests;
        private readonly int concurrentRequests;

        public SplitDnsProxy(DomainRules rules, Dictionary<TrafficDirection, DnsUpstream> upstreams,
            Action<TrafficDirection, IPAddress[], IPAddress[]> acceptAnswers)
        {
            this.rules = rules;
            this.upstreams = upstreams;
            this.acceptAnswers = acceptAnswers;
            requests = upstreams.Keys.ToDictionary(direction => direction, direction => new SemaphoreSlim(RequestsPerDirection));
            concurrentRequests = requests.Count * RequestsPerDirection;
            try
            {
                udp.ExclusiveAddressUse = true;
                udp.Client.Bind(LocalEndpoint);
                tcp.ExclusiveAddressUse = true;
                tcp.Start(concurrentRequests);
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
                try { await Task.WhenAll(udpLoop, tcpLoop); }
                finally
                {
                    foreach (var limit in requests.Values)
                        limit.Dispose();
                }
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
                    if (active.Count < concurrentRequests)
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
                    if (active.Count < concurrentRequests)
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
            var direction = rules.Classify(question.Name);
            // A resolver that times out must leave capacity for the other directions.
            var limit = requests[direction];
            if (!limit.Wait(0))
                return question.Failure(query);
            try
            {
                var upstream = upstreams[direction];
                var servers = upstream.Servers;
                foreach (var server in servers)
                {
                    if (shutdown.IsCancellationRequested)
                        break;
                    try
                    {
                        byte[] answer = QueryServer(server, upstream.Index, query, overTcp);
                        question.ValidateResponse(query, answer);
                        if (shutdown.IsCancellationRequested || !ReferenceEquals(servers, upstream.Servers))
                            break;
                        if (direction != TrafficDirection.Personal || upstreams.ContainsKey(TrafficDirection.Work))
                            acceptAnswers(direction, servers, question.IPv4Answers(answer));
                        return answer;
                    }
                    catch (IOException) { }
                    catch (InvalidDataException) { }
                    catch (SocketException) { }
                    catch (OpenVpnSessionException) { }
                    catch (ObjectDisposedException) { }
                    catch (Win32Exception) { }
                }
                return question.Failure(query);
            }
            finally
            {
                limit.Release();
            }
        }

        private byte[] QueryServer(IPAddress server, uint index, byte[] query, bool overTcp)
        {
            var endpoint = new IPEndPoint(server, DnsPort);
            if (overTcp)
            {
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                using (shutdown.Token.Register(client.Close))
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
            using (shutdown.Token.Register(client.Close))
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

        private static byte[] ReadFrame(NetworkStream stream)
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

        private static void WriteFrame(NetworkStream stream, byte[] packet)
        {
            stream.WriteByte((byte)(packet.Length >> 8));
            stream.WriteByte((byte)packet.Length);
            stream.Write(packet, 0, packet.Length);
        }
    }
}
