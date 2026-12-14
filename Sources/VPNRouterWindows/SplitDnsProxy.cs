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
    System.Threading.CancellationToken, string>;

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

    internal enum DnsStep { Route, Open, Bind, Connect, Send, Receive, Tunnel, Validate, Apply }
    internal delegate Task<byte[]> DnsSocketQuery(IPAddress address, uint index, byte[] request, bool tcp,
        CancellationToken stop, DnsForwarder.ExchangeProgress progress);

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
        public readonly bool IsFallback;
        public readonly uint ExpectedIndex;
        public readonly string DirectionId;

        public DnsSelection(DnsUpstream upstream, string name = null, bool isEndpoint = false, uint expectedIndex = 0,
            bool isFallback = false, string directionId = null)
        {
            Upstream = upstream;
            Servers = upstream == null ? Array.Empty<DnsServer>() : upstream.Servers;
            ExpectedIndex = upstream == null ? expectedIndex : upstream.Index;
            Name = name;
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

    internal sealed class DnsForwarder
    {
        internal enum ProbeResult { Answered, NoAnswer, Busy, Changed }

        private readonly SplitRoutingSession routing;
        private readonly DnsDiagnostics diagnostics;
        private readonly DnsSocketQuery querySocket;
        private readonly Dictionary<QueryKey, PendingQuery> pending = new Dictionary<QueryKey, PendingQuery>();

        private sealed class PendingQuery
        {
            public TaskCompletionSource<byte[]> Waiters;
            public DnsUpstream.Admission Admission;
            public long WaitMs;
            public IPAddress[] Addresses;
#if FAKEIP
            public Func<DnsSelection, string> ConfirmVirtual;
#endif
        }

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
#if SINGBOX
            if (question.Name.EndsWith(".commutator.test", StringComparison.Ordinal))
            {
                var probe = routing.SystemProbe(question, query, stop);
                if (probe != null) return await probe.ConfigureAwait(false);
            }
#endif
            var selection = routing.SelectDns(question.Name);
            diagnostics.Received(selection, question.QueryType);
#if SINGBOX
            // HTTPS and SVCB can carry real IP hints outside the FakeIP mapping.
            if (!selection.IsEndpoint && (question.QueryType == 64 || question.QueryType == 65))
                return question.NoData(query);
            if (!selection.IsEndpoint && (question.QueryType == 1 || question.QueryType == 28))
                return await routing.NativeDnsAnswer(selection, question, query, stop).ConfigureAwait(false);
#endif
            var upstream = selection.Upstream;
            if (upstream == null)
            {
                diagnostics.Record(DnsFailure.NoUpstream, selection.ExpectedIndex);
                ObserveProbe(selection, question, null, null);
                return question.Failure(query);
            }
            stop.ThrowIfCancellationRequested();
            if (!upstream.Clients.Wait(0))
            {
                diagnostics.RecordBusy(upstream, DnsUpstream.Admission.Clients);
                ObserveProbe(selection, question, null, null);
                return question.Failure(query);
            }
            try
            {
                return await ResolveSharedAsync(selection, question, query, overTcp, stop).ConfigureAwait(false);
            }
            finally { upstream.Clients.Release(); }
        }

#if SINGBOX
        // Only reachable from the engine's private resolver sockets. A mismatch
        // between the generated DNS rule and the core must never try another VPN.
        internal async Task<byte[]> ResolveEngineAsync(uint expected, byte[] query, CancellationToken stop)
        {
            var question = DnsQuestion.Read(query);
            var selection = routing.SelectDns(question.Name);
            var upstream = selection.Upstream;
            diagnostics.EngineLookup(selection);
            if ((query[2] & 0x80) != 0 || (question.QueryType != 1 && question.QueryType != 28) ||
                selection.IsEndpoint || expected == 0 || upstream == null || upstream.Index != expected ||
                selection.Servers.Length == 0)
            {
                diagnostics.Record(DnsFailure.ResolverMismatch, expected);
                return question.Failure(query);
            }
            if (!upstream.Clients.Wait(0))
            {
                diagnostics.RecordBusy(upstream, DnsUpstream.Admission.Clients);
                return question.Failure(query);
            }
            try
            {
                return await ResolveSharedAsync(selection, question, query, false, stop).ConfigureAwait(false);
            }
            finally { upstream.Clients.Release(); }
        }
#endif

        private async Task<byte[]> ResolveSharedAsync(DnsSelection selection, DnsQuestion question,
            byte[] query, bool overTcp, CancellationToken stop)
        {
            // Only the transaction ID may differ. Keep flags, case, type and EDNS options intact.
            // The proxy shares one shutdown token; independent lifetimes must not cancel each other.
            var upstream = selection.Upstream;
            var key = new QueryKey(upstream, selection.Servers, selection.IsEndpoint, overTcp, stop,
                Convert.ToBase64String(query, 2, query.Length - 2));
            PendingQuery shared;
            Task<byte[]> waiting = null;
            lock (pending)
            {
                if (pending.TryGetValue(key, out shared))
                {
                    if (shared.Waiters == null)
                        shared.Waiters = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                    waiting = shared.Waiters.Task;
                }
                else
                {
                    shared = new PendingQuery();
                    pending.Add(key, shared);
                }
            }
            if (waiting != null)
            {
                diagnostics.Joined(upstream.Index);
                var result = await waiting.ConfigureAwait(false);
                stop.ThrowIfCancellationRequested();
                if (shared.Admission != DnsUpstream.Admission.Ready)
                    diagnostics.RecordBusy(upstream, shared.Admission, shared.WaitMs);
                if (result == null) return question.Failure(query);
#if FAKEIP
                // The real destination stays blocked even for a successful virtual answer.
                bool valid = shared.ConfirmVirtual != null ? shared.ConfirmVirtual(selection) == null :
                    routing.CanShareAnswer(selection, shared.Addresses);
#else
                bool valid = routing.CanShareAnswer(selection, shared.Addresses);
#endif
                if (!valid) return question.Failure(query);
                var copy = (byte[])result.Clone();
                copy[0] = query[0];
                copy[1] = query[1];
                return copy;
            }

            byte[] answer = null;
            try
            {
                var clock = Stopwatch.StartNew();
                shared.Admission = await upstream.AcquireAsync(diagnostics, clock, stop).ConfigureAwait(false);
                shared.WaitMs = clock.ElapsedMilliseconds;
                if (shared.Admission != DnsUpstream.Admission.Ready)
                {
                    diagnostics.RecordBusy(upstream, shared.Admission, shared.WaitMs);
                    return question.Failure(query);
                }
                try
                {
                    var progress = new ExchangeProgress {
                        Limit = (int)Math.Min(SplitDnsProxy.TimeoutMilliseconds, DnsUpstream.TotalBudget - shared.WaitMs)
                    };
                    answer = await ExchangeAsync(selection, question, query, overTcp, stop, progress).ConfigureAwait(false);
                    shared.Addresses = progress.Addresses;
#if FAKEIP
                    shared.ConfirmVirtual = progress.ConfirmVirtual;
#endif
                    return answer ?? question.Failure(query);
                }
                finally { upstream.Requests.Release(); }
            }
            finally
            {
                // Never retain completed replies. Wake all waiters even on cancellation or an exception.
                lock (pending) pending.Remove(key);
                if (shared.Waiters != null)
                    shared.Waiters.SetResult(answer == null ? null : (byte[])answer.Clone());
                ObserveProbe(selection, question, answer, shared.Addresses);
            }
        }

        private void ObserveProbe(DnsSelection selection, DnsQuestion question, byte[] answer, IPAddress[] addresses)
        {
            var trace = diagnostics.Connectivity;
            if (trace == null || !trace.IsWebHost(question.Name)) return;
            try { trace.RecordDns(selection.ExpectedIndex, question.QueryType, answer, addresses); }
            catch (Exception) { /* Observations must never change a DNS reply. */ }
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
                var progress = new ExchangeProgress();
                var reply = ExchangeAsync(selection, DnsQuestion.Read(query), query, false, stop, progress)
                    .GetAwaiter().GetResult();
                socketIndex = progress.SocketIndex;
                if (!selection.IsCurrent) return ProbeResult.Changed;
                return reply == null ? ProbeResult.NoAnswer : ProbeResult.Answered;
            }
            finally { upstream.Requests.Release(); }
        }

        internal sealed class ExchangeProgress
        {
            public readonly Stopwatch Clock = Stopwatch.StartNew();
            public int Limit = SplitDnsProxy.TimeoutMilliseconds;
            public uint? SocketIndex;
            public IPAddress[] Addresses;
#if FAKEIP
            public Func<DnsSelection, string> ConfirmVirtual;
            public DnsQuestion Question;
            public byte[] Query, Message, VirtualResponse;
#endif
            public int Retries, Timeouts;
            public long RouteMs, ApplyMs;
            public int QueryType, Budget;
            public bool ClientTcp, DeadlineExpired, Truncated;
            public DnsStep Step;

            public string Describe()
            {
                return " qtype=" + QueryType + " input=" + (ClientTcp ? "Tcp" : "Udp") +
                    " step=" + Step + " retries=" + Retries + " timeouts=" + Timeouts +
                    " truncated=" + Truncated + " deadlineExpired=" + DeadlineExpired;
            }

            public int ResolverDeadline(int remainingServers)
            {
                int now = (int)Clock.ElapsedMilliseconds;
                int remaining = Math.Max(0, Limit - now);
                return now + remaining / remainingServers;
            }
        }

        private async Task<byte[]> ExchangeAsync(DnsSelection selection, DnsQuestion question,
            byte[] query, bool overTcp, CancellationToken stop, ExchangeProgress progress)
        {
            diagnostics.ObserveLoad(selection.Upstream);
            progress.QueryType = question.QueryType;
            progress.ClientTcp = overTcp;
            var answer = await ExchangeCoreAsync(selection, question, query, overTcp, stop, progress).ConfigureAwait(false);
            if (!stop.IsCancellationRequested)
            {
                int code = answer == null ? -1 : answer[3] & 15;
                diagnostics.RecordExchange(selection, progress.Clock.ElapsedMilliseconds, progress.Retries,
                    progress.Timeouts, code, progress.RouteMs, progress.ApplyMs);
            }
            return answer;
        }

        private async Task<byte[]> QueryOnceAsync(DnsServer server, byte[] query, DnsTransport transport, int milliseconds,
            CancellationToken stop, ExchangeProgress progress)
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                progress.Budget = milliseconds;
                progress.Step = server.TunnelQuery == null ? DnsStep.Open : DnsStep.Tunnel;
                deadline.CancelAfter(milliseconds);
                try
                {
                    var answer = server.TunnelQuery == null
                        ? await querySocket(server.Address, server.Index, query, transport == DnsTransport.Tcp,
                            deadline.Token, progress).ConfigureAwait(false)
                        : server.TunnelQuery(server.Address, query, deadline.Token);
                    deadline.Token.ThrowIfCancellationRequested();
                    return answer;
                }
                catch (Exception error)
                {
                    // Closing a pending socket can surface as WSAEINTR, an I/O error or disposal.
                    if (!(error is Win32Exception || error is IOException || error is InvalidOperationException ||
                        error is OperationCanceledException)) throw;
                    if (stop.IsCancellationRequested) throw new OperationCanceledException(stop);
                    var inner = error.InnerException as SocketException;
                    progress.DeadlineExpired = deadline.IsCancellationRequested;
                    if (progress.DeadlineExpired || (inner != null && inner.SocketErrorCode == SocketError.TimedOut))
                        throw new SocketException((int)SocketError.TimedOut);
                    throw;
                }
            }
        }

        private async Task<byte[]> ExchangeCoreAsync(DnsSelection selection, DnsQuestion question, byte[] query, bool overTcp,
            CancellationToken stop, ExchangeProgress progress)
        {
            var upstream = selection.Upstream;
            var servers = selection.Servers;
            bool alternative = false;
            if (servers.Length == 0)
                diagnostics.Record(DnsFailure.NoResolvers, upstream.Index);
            for (int attempt = 0; attempt < servers.Length; attempt++)
            {
                if (stop.IsCancellationRequested || progress.Clock.ElapsedMilliseconds >= progress.Limit)
                    break;
                var server = servers[attempt];
                var transport = server.TunnelQuery != null ? DnsTransport.Tunnel : overTcp ? DnsTransport.Tcp : DnsTransport.Udp;
                // Reserve part of the same exchange deadline for each remaining configured resolver.
                int until = progress.ResolverDeadline(servers.Length - attempt);
                int udpTimeouts = 0;
                try
                {
                    byte[] answer;
                    while (true)
                    {
                        progress.Step = DnsStep.Route;
                        progress.DeadlineExpired = false;
                        progress.Budget = 0;
                        long started = progress.Clock.ElapsedMilliseconds;
                        bool allowed = !stop.IsCancellationRequested && routing.CanQuery(selection, server);
                        progress.RouteMs += progress.Clock.ElapsedMilliseconds - started;
                        if (!allowed) return null;
                        int left = until - (int)progress.Clock.ElapsedMilliseconds;
                        if (left <= 0) throw new SocketException((int)SocketError.TimedOut);
#if FAKEIP
                        // HTTPS/SVCB hints can bypass the protected A/AAAA answer.
                        // A local empty response also saves a resolver slot on busy pages.
                        if (!selection.IsEndpoint && !selection.IsProbe &&
                            (question.QueryType == 64 || question.QueryType == 65))
                        {
                            progress.Addresses = Array.Empty<IPAddress>();
                            return question.NoData(query);
                        }
#endif
                        progress.SocketIndex = server.TunnelQuery == null ? (uint?)server.Index : null;
                        // Only two extra sends per exchange, even when several resolvers are configured.
                        if (udpTimeouts != 0) progress.Retries++;
                        int budget = transport == DnsTransport.Udp ? Math.Max(1, left / (3 - progress.Retries)) : left;
                        try { answer = await QueryOnceAsync(server, query, transport, budget, stop, progress).ConfigureAwait(false); }
                        catch (SocketException error)
                        {
                            if (error.SocketErrorCode != SocketError.TimedOut || stop.IsCancellationRequested) throw;
                            progress.Timeouts++;
                            if (transport != DnsTransport.Udp || progress.Retries >= 2 ||
                                progress.Clock.ElapsedMilliseconds >= until) throw;
                            if (++udpTimeouts == 2) transport = DnsTransport.Tcp;
                            continue;
                        }
                        progress.Step = DnsStep.Validate;
                        question.ValidateResponse(query, answer);
                        if ((answer[2] & 2) == 0) break;
                        if (transport != DnsTransport.Udp) throw new InvalidDataException();
                        // A truncated response requires TCP regardless of the timeout retry allowance.
                        progress.Truncated = true;
                        udpTimeouts = 0;
                        transport = DnsTransport.Tcp;
                    }
                    if (stop.IsCancellationRequested || !routing.CanQuery(selection, server))
                        return null;
                    if (selection.IsProbe)
                    {
                        if (question.IPv4Answers(answer).Length != 0) return answer;
                        continue;
                    }
#if FAKEIP
                    progress.Question = question;
                    progress.Query = query;
                    progress.Message = answer;
                    progress.VirtualResponse = null;
                    progress.ConfirmVirtual = null;
#endif
                    var addresses = progress.Addresses = question.Answers(answer);
#if SINGBOX
                    if (addresses.Length != 0 && !question.IsAddressSet(addresses)) return null;
#endif
                    progress.Step = DnsStep.Apply;
                    if (alternative && !question.IsAddressSet(addresses)) continue;
                    try
                    {
                        long started = progress.Clock.ElapsedMilliseconds;
                        try
                        {
                            await routing.AcceptAnswersAsync(selection, server, addresses, alternative, stop, progress).ConfigureAwait(false);
#if FAKEIP
                            if (progress.VirtualResponse != null) return progress.VirtualResponse;
#endif
                        }
                        finally { progress.ApplyMs += progress.Clock.ElapsedMilliseconds - started; }
                    }
                    catch (DnsConflictException conflict)
                    {
                        // Keep the entire rejected set under the existing policy. Only a fresh,
                        // complete reply from this selection can satisfy the original question.
                        if (!conflict.Retry || !question.IsAddressSet(addresses)) return null;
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
                    if (stop.IsCancellationRequested) return null;
                    var socket = error.InnerException as SocketException;
                    diagnostics.RecordResolver(DnsFailure.ResolverIo, selection,
                        socket == null ? error.HResult : socket.NativeErrorCode, transport, attempt, progress);
                }
                catch (InvalidDataException)
                {
                    diagnostics.RecordResolver(DnsFailure.InvalidReply, selection, 0, transport, attempt, progress);
                }
                catch (SocketException error)
                {
                    if (stop.IsCancellationRequested) return null;
                    diagnostics.RecordResolver(DnsFailure.Socket, selection, error.NativeErrorCode, transport, attempt, progress);
                }
                catch (DnsAnswerBlockedException) { return null; }
                catch (OpenVpnSessionException)
                {
                    diagnostics.RecordResolver(DnsFailure.AnswerRejected, selection, 0, transport, attempt, progress);
                    return null;
                }
                catch (ObjectDisposedException) { }
                catch (OperationCanceledException) { if (!stop.IsCancellationRequested) throw; }
                catch (Win32Exception error)
                {
                    if (stop.IsCancellationRequested) return null;
                    diagnostics.RecordResolver(DnsFailure.Windows, selection, error.NativeErrorCode, transport, attempt, progress);
                }
            }
            return null;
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

        // Bootstrap resolution has no forwarder to supply an attempt deadline.
        private static byte[] QueryServer(IPAddress server, uint index, byte[] query, bool overTcp, CancellationToken stop)
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                deadline.CancelAfter(TimeoutMilliseconds);
                return QueryServerAsync(server, index, query, overTcp, deadline.Token,
                    new DnsForwarder.ExchangeProgress()).GetAwaiter().GetResult();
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
                        var frame = new byte[query.Length + 2];
                        frame[0] = (byte)(query.Length >> 8);
                        frame[1] = (byte)query.Length;
                        Buffer.BlockCopy(query, 0, frame, 2, query.Length);
                        await stream.WriteAsync(frame, 0, frame.Length, stop).ConfigureAwait(false);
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

        internal static void WriteFrame(NetworkStream stream, byte[] packet)
        {
            stream.WriteByte((byte)(packet.Length >> 8));
            stream.WriteByte((byte)packet.Length);
            stream.Write(packet, 0, packet.Length);
        }
    }
}
