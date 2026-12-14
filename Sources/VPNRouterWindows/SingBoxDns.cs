#if SINGBOX
using System;
using System.Collections.Generic;
using System.Diagnostics;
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
        internal async Task<byte[]> NativeDnsAnswer(DnsSelection selection, DnsQuestion question,
            byte[] query, CancellationToken stop)
        {
            VirtualAdapter reader;
            bool ipv6 = question.QueryType == 28;
            lock (gate)
            {
                reader = virtualAdapter;
                // Escaped wire labels cannot round-trip through AddressQuery on replay.
                string refusal = question.Name.Length == 0 || question.Name.IndexOf('\\') >= 0 ? "name" :
                    reader == null || !reader.Alive ? "engine" :
                    selection.Upstream == null || selection.Servers.Length == 0 ? "no-dns" :
                    !IsCurrentSelection(selection) ? "changed" :
                    !selection.Servers.Any(server => CanQuery(selection, server)) ? "dns-path" : null;
                if (refusal != null)
                {
                    diagnostics.AliasResult(selection, ipv6, refusal);
                    return question.Failure(query);
                }
                var target = policy.DecisionFor(policy.ForName(selection.Name), ipv6);
                if (ipv6 && (target.Reason == RouteReason.NoIPv6 ||
                    (PathIndex(target) == direct.Index && gateway6.Missing)))
                {
                    diagnostics.AliasResult(selection, ipv6, "no-data");
                    return question.NoData(query);
                }
                if (PathIndex(target) == 0 || !virtualPools[ipv6 ? 1 : 0].HasValue)
                {
                    diagnostics.AliasResult(selection, ipv6, "no-path");
                    return question.Failure(query);
                }
            }
            try
            {
                return await reader.SyntheticAnswer(selection, question, query, stop).ConfigureAwait(false);
            }
            catch (Exception error)
            {
                stop.ThrowIfCancellationRequested();
                diagnostics.AliasResult(selection, ipv6, error is TimeoutException ? "queue" :
                    error is OpenVpnSessionException ? "checkpoint" : error is InvalidDataException ? "alias" :
                    error is OperationCanceledException ? "changed" : "engine");
                return question.Failure(query);
            }
        }

        // These are already validated resolver replies for sing-box's internal
        // lookup. No upstream DNS packet is rewritten or sent to the application.
        private void CommitVirtualBatch(IList<PendingAnswer> items, HashSet<IPAddress> affected,
            DnsUpstream upstream, int accepted)
        {
            CommitAnswers(affected, upstream, accepted);
            foreach (var item in items)
            {
                if (!item.Virtual || item.Rejected != null || item.Stop.IsCancellationRequested) continue;
                foreach (var address in item.Addresses)
                {
                    if (bindings[address].Path != AddressPath.Blocked || pendingPaths.Contains(address)) continue;
                    var route = VirtualTunnelRoute(address, item.Selection.Name);
                    if (route.HasValue) CheckRoute(route.Value);
                }
            }
        }

        private void ConfirmVirtualAnswer(PendingAnswer item, DateTime now)
        {
            var reader = virtualAdapter;
            var addresses = item.Addresses;
            var host = item.Selection.Name;
            bool v6 = item.Progress.Question.QueryType == 28;
            if (reader == null || !reader.Alive || !reader.HasName(host, v6))
                throw new DnsAnswerBlockedException(RouteNotSelected);
            var indices = addresses.Select(ip => VirtualPath(host, ip)).Distinct().ToArray();
            // The engine can try any member of a DNS set. Do not let a mixed
            // set or a stale adapter authorize a different member on that exit.
            if (indices.Length != 1 || indices[0] == 0 ||
                !addresses.All(ip => reader.Authorize(ip, indices[0])))
            {
                diagnostics.VirtualConnectFailed();
                throw new DnsAnswerBlockedException(RouteNotSelected);
            }
            uint index = indices[0];
            // The engine must refresh an idle destination before WFP ages out
            // its permission. Keep the upstream's shorter TTL when present.
            item.Progress.Question.CapAnswerTtl(item.Progress.Message, DnsAddressBinding.Lifetime / 2);
            item.Progress.VirtualResponse = item.Progress.Message;
            item.Progress.ConfirmVirtual = selection =>
            {
                lock (gate) return reader == virtualAdapter && reader.Alive && selection.Name == host &&
                    CanQuery(selection, item.Server) && addresses.All(ip => VirtualPath(host, ip) == index)
                    ? null : "changed";
            };
            item.Evidence.Accepted = true;
            if (addresses.Any(ip => bindings[ip].Conflict != null))
                CheckConflicts(item.Selection.Upstream.Index, addresses, now, true);
        }

        // Only a random name from this process generation is intercepted.
        // The check never creates a lease or grants access to a real address.
        internal Task<byte[]> SystemProbe(DnsQuestion question, byte[] query, CancellationToken stop)
        {
            lock (gate)
            {
                var reader = virtualAdapter;
                if (reader == null || !reader.IsProbe(question.Name)) return null;
                if (question.QueryType != 1) return Task.FromResult(question.NoData(query));
                return reader.ProbeReply(question, query, stop);
            }
        }

        internal async Task CheckSystemDns(Action<string> trace, CancellationToken stop)
        {
            VirtualAdapter reader;
            lock (gate) reader = virtualAdapter;
            if (reader == null) return;
            bool verified;
            try { verified = await reader.ProbeWindows(stop).ConfigureAwait(false); }
            catch (Exception error)
            {
                if (stop.IsCancellationRequested) return;
                lock (gate)
                    if (reader == virtualAdapter)
                        trace("Ошибка сквозной проверки DNS · " + RoutingJournal.Error(error));
                return;
            }
            lock (gate)
                if (reader == virtualAdapter && !stop.IsCancellationRequested)
                    trace(verified ? "Сквозная проверка DNS · Windows и sing-box подтвердили ответ локально, внешний выход не проверен" :
                        "Сквозная проверка DNS · нет подтверждения от Windows или sing-box");
        }

        internal sealed partial class VirtualAdapter
        {
            private int answeredProbes;
            internal bool IsProbe(string host) { return host == ProbeHost(name); }

            internal async Task<byte[]> ProbeReply(DnsQuestion question, byte[] query, CancellationToken stop)
            {
                try
                {
                    var reply = await Exchange(query, stop).ConfigureAwait(false);
                    if (ReadAlias(question, query, reply).Equals(IPAddress.Parse(ProbeAddress)))
                    {
                        Interlocked.Increment(ref answeredProbes);
                        return reply;
                    }
                }
                catch (Exception) { stop.ThrowIfCancellationRequested(); }
                return question.Failure(query);
            }

            internal async Task<bool> ProbeWindows(CancellationToken stop)
            {
                int before = Volatile.Read(ref answeredProbes);
                var lookup = Dns.GetHostAddressesAsync(ProbeHost(name) + ".");
                if (await Task.WhenAny(lookup, Task.Delay(2500, stop)).ConfigureAwait(false) != lookup)
                {
                    // GetHostAddressesAsync has no cancellation token on .NET Framework.
                    // Observe a late exception without retaining this session.
                    ObserveLateLookup(lookup);
                    return false;
                }
                var answer = await lookup.ConfigureAwait(false);
                return ValidProbe(answer, before, Volatile.Read(ref answeredProbes));
            }

            private static async void ObserveLateLookup(Task<IPAddress[]> lookup)
            {
                try { await lookup.ConfigureAwait(false); }
                catch (Exception) { }
            }

            private static bool ValidProbe(IPAddress[] addresses, int before, int after)
            {
                return before != after && addresses.Length == 1 && addresses[0].Equals(IPAddress.Parse(ProbeAddress));
            }

            private readonly Dictionary<IPAddress,string> aliases = new Dictionary<IPAddress,string>();
            private readonly HashSet<string>[] names = { new HashSet<string>(), new HashSet<string>() };
            private readonly SemaphoreSlim[] assignments = { new SemaphoreSlim(1, 1), new SemaphoreSlim(1, 1) };
            private readonly TcpClient[] channels = new TcpClient[2];
#if SINGBOX_TEST
            internal Func<byte[], Task<byte[]>> TestExchange;
            internal Func<IPAddress, uint, bool> TestGrant;
#endif
            private const int MaxAliases = 60000;

            internal string AliasName(IPAddress address)
            {
                string host;
                return aliases.TryGetValue(address, out host) ? host : null;
            }

            internal bool OwnsAlias(IPAddress alias, string host)
            {
                string name;
                return aliases.TryGetValue(alias, out name) && String.Equals(host, name, StringComparison.OrdinalIgnoreCase);
            }

            internal bool HasName(string host, bool ipv6) { return names[ipv6 ? 1 : 0].Contains(host); }

            internal IPAddress LastReal(string host, AddressFamily family)
            {
                return owner.bindings.Where(p => p.Key.AddressFamily == family && p.Value.Dns.HasLiveName(host) &&
                    owner.VirtualPath(host, p.Key) != 0).Select(p => p.Key).FirstOrDefault();
            }

            internal bool Authorize(IPAddress address, uint index)
            {
#if SINGBOX_TEST
                if (TestGrant != null) return TestGrant(address, index);
#endif
                return exits.ContainsKey(index) && filters.GrantEngineHost(address, index);
            }

            internal bool ValidatePaths()
            {
#if SINGBOX_TEST
                if (TestGrant != null) return true;
#endif
                return exits.Keys.All(filters.IsCurrentAdapter) &&
                    owner.virtualPools.Where(p => p.HasValue).All(p =>
                    {
                        var bytes = p.Value.Address.GetAddressBytes();
                        bytes[bytes.Length - 1] = 2;
                        return owner.confirmAlias(new IPAddress(bytes));
                    }) && filters.EnginePathsCurrent();
            }

            internal void RevokeChanged(IEnumerable<IPAddress> addresses)
            {
                var affected = new HashSet<IPAddress>(addresses);
#if SINGBOX_TEST
                if (TestGrant != null) return;
#endif
                filters.RevokeEngineHosts((ip, index) => affected.Contains(ip));
            }

            internal void RevokeExpired()
            {
#if SINGBOX_TEST
                if (TestGrant != null) return;
#endif
                filters.RevokeEngineHosts((ip, index) =>
                {
                    Binding binding;
                    return !owner.bindings.TryGetValue(ip, out binding) || !binding.Dns.LiveNames.Any(host =>
                        owner.PathIndex(owner.policy.DecisionFor(owner.policy.ForAddress(ip, host), IPPrefix.Host(ip).IsIPv6)) == index);
                });
            }

            private bool DnsReady()
            {
                try
                {
                    using (var socket = new TcpClient(AddressFamily.InterNetwork))
                    {
                        var connect = socket.ConnectAsync(IPAddress.Loopback, dnsPort);
                        return connect.Wait(250) && socket.Connected;
                    }
                }
                catch (AggregateException) { return false; }
                catch (SocketException) { return false; }
            }

            private Task checkpoint;
            private async Task SaveLeases()
            {
                // Commit bursts together. No waiter can publish a lease before
                // the entire batch has been protected by the service checkpoint.
                await Task.Delay(8).ConfigureAwait(false);
                lock (owner.gate)
                {
                    if (owner.virtualAdapter != this || !Alive) throw new IOException();
                    try { owner.SaveBindings(); }
                    finally { checkpoint = null; }
                }
            }

            // Each family has its own allocator in sing-box. Preserve order within
            // that family, including a late answer after a caller has gone away.
            internal async Task<byte[]> SyntheticAnswer(DnsSelection selection, DnsQuestion question,
                byte[] query, CancellationToken stop)
            {
                bool v6 = question.QueryType == 28;
                int family = v6 ? 1 : 0;
                var assignment = assignments[family];
                byte[] reply;
                IPAddress alias;
                Task saved;
                if (!assignment.Wait(0, stop))
                {
                    var clock = Stopwatch.StartNew();
                    try
                    {
                        if (!await assignment.WaitAsync(DnsUpstream.TotalBudget, stop).ConfigureAwait(false))
                            throw new TimeoutException();
                    }
                    finally { owner.diagnostics.AliasWait(selection, clock.ElapsedMilliseconds); }
                }
                try
                {
                    stop.ThrowIfCancellationRequested();
                    if (stopping || failed || (names[family].Count >= MaxAliases && !HasName(question.Name, v6)))
                        throw new IOException();
                    try
                    {
                        reply = await Exchange(query, lifetime.Token, family).ConfigureAwait(false);
                        alias = ReadAlias(question, query, reply);
                        lock (owner.gate)
                        {
                            if (this != owner.virtualAdapter || !Alive || !owner.confirmAlias(alias))
                                throw new InvalidDataException();
                            if (!OwnsAlias(alias, question.Name))
                            {
                                AddLease(question.Name, alias, v6);
                                if (checkpoint == null) checkpoint = SaveLeases();
                            }
                            saved = checkpoint;
                        }
                    }
                    catch
                    {
                        // An untracked allocation would shift every subsequent
                        // lease on replay. Never publish another one from this child.
                        uint code;
                        if (!UnexpectedExit(out code)) failed = true;
                        throw;
                    }
                }
                finally { assignment.Release(); }
                if (saved != null) await saved.ConfigureAwait(false);
                stop.ThrowIfCancellationRequested();
                lock (owner.gate)
                {
                    if (this != owner.virtualAdapter || !Alive || !owner.IsCurrentSelection(selection) ||
                        !owner.confirmAlias(alias) || !selection.Servers.Any(server => owner.CanQuery(selection, server)))
                        throw new OperationCanceledException();
                    owner.diagnostics.AliasResult(selection, v6);
                    return reply;
                }
            }

            private static IPAddress ReadAlias(DnsQuestion question, byte[] query, byte[] reply)
            {
                question.ValidateResponse(query, reply);
                var addresses = question.Answers(reply);
                if (addresses.Length != 1 || !question.IsAddressSet(addresses) || (reply[3] & 15) != 0)
                    throw new InvalidDataException();
                return addresses[0];
            }

            private void AddLease(string host, IPAddress alias, bool v6, bool replay = false)
            {
                if (aliases.ContainsKey(alias) || !names[v6 ? 1 : 0].Add(host))
                {
                    failed = true;
                    throw new InvalidDataException();
                }
                aliases.Add(alias, host);
                if (replay) return;
                string entry = "\n" + alias + " " + host;
                owner.memory.Leases[v6 ? 1 : 0].Append(entry);
            }

            // Never let an old cached IP acquire a new owner after a service
            // handoff. Replay in memory from the protected per-boot checkpoint.
            internal void RestoreAliases(CancellationToken stop)
            {
                Task.WhenAll(RestoreFamily(0, stop), RestoreFamily(1, stop)).GetAwaiter().GetResult();
                foreach (var address in aliases.Keys)
                {
                    stop.ThrowIfCancellationRequested();
                    if (!owner.confirmAlias(address)) throw new InvalidDataException();
                }
            }

            internal int LeaseCount { get { return aliases.Count; } }

            private async Task RestoreFamily(int family, CancellationToken stop)
            {
                bool v6 = family == 1;
                using (var saved = new StringReader(owner.memory.Leases[family].ToString()))
                {
                    if (saved.ReadLine() != "new") throw new InvalidDataException();
                    string entry;
                    while ((entry = saved.ReadLine()) != null)
                    {
                        stop.ThrowIfCancellationRequested();
                        var fields = entry.Split(' ');
                        if (fields.Length != 2 || names[family].Count >= MaxAliases) throw new InvalidDataException();
                        var query = DnsQuestion.AddressQuery(fields[1]);
                        if (v6) query[query.Length - 3] = 28;
                        var question = DnsQuestion.Read(query);
                        if (question.Name != fields[1]) throw new InvalidDataException();
                        var answer = await Exchange(query, stop, family).ConfigureAwait(false);
                        var alias = ReadAlias(question, query, answer);
                        if (!alias.Equals(IPAddress.Parse(fields[0]))) throw new InvalidDataException();
                        lock (aliases) AddLease(question.Name, alias, v6, true);
                    }
                }
            }

            private async Task<byte[]> Exchange(byte[] query, CancellationToken stop, int family = -1)
            {
#if SINGBOX_TEST
                if (TestExchange != null) return await TestExchange(query).ConfigureAwait(false);
#endif
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop, lifetime.Token))
                {
                    deadline.CancelAfter(2000);
                    // A peer may close an idle stream. Retrying the identical
                    // question is idempotent while this process generation lives.
                    for (int attempt = 0; ; attempt++)
                    {
                        deadline.Token.ThrowIfCancellationRequested();
                        var client = family < 0 ? null : channels[family];
                        bool reused = client != null;
                        if (!reused) client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
                        try
                        {
                            using (deadline.Token.Register(client.Close))
                            {
                                if (!reused)
                                    await client.ConnectAsync(IPAddress.Loopback, dnsPort).ConfigureAwait(false);
                                var stream = client.GetStream();
                                await WriteFrame(stream, query).ConfigureAwait(false);
                                var result = await ReadFrame(stream).ConfigureAwait(false);
                                if (family >= 0) channels[family] = client;
                                return result;
                            }
                        }
                        catch (Exception error)
                        {
                            client.Close();
                            if (family >= 0) channels[family] = null;
                            if (!reused || attempt != 0 || !(error is IOException || error is SocketException)) throw;
                        }
                        finally { if (family < 0 || stopping) client.Close(); }
                    }
                }
            }

            private async void AcceptQueries(uint index, TcpListener listener)
            {
                try
                {
                    while (!stopping)
                    {
                        var peer = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                        lock (peers)
                        {
                            if (stopping || peers.Count >= 256) { peer.Close(); continue; }
                            peers.Add(peer);
                        }
                        HandleQueries(index, peer);
                    }
                }
                catch (Exception) { if (!stopping) failed = true; }
            }

            // sing-box pipelines multiple DNS requests on a single TCP stream.
            // Only frame writes are serialized. Upstream slots stay independent.
            private async Task SendResponse(uint index, byte[] query, Stream stream, SemaphoreSlim writer, TcpClient peer)
            {
                try
                {
                    var result = await forwarder.ResolveEngineAsync(index, query, lifetime.Token).ConfigureAwait(false);
                    await writer.WaitAsync(lifetime.Token).ConfigureAwait(false);
                    try { await WriteFrame(stream, result).ConfigureAwait(false); }
                    finally { writer.Release(); }
                }
                catch (Exception) { peer.Close(); }
            }

            private async void HandleQueries(uint index, TcpClient peer)
            {
                try
                {
                    peer.NoDelay = true;
                    using (var stream = peer.GetStream())
                    using (var expiry = new Timer(_ => peer.Close(), null, 30000, Timeout.Infinite))
                    {
                        var writer = new SemaphoreSlim(1, 1);
                        var work = new List<Task>();
                        while (!stopping)
                        {
                            work.RemoveAll(task => task.IsCompleted);
                            if (work.Count >= 64) await Task.WhenAny(work).ConfigureAwait(false);
                            var query = await ReadFrame(stream).ConfigureAwait(false);
                            expiry.Change(30000, Timeout.Infinite);
                            work.Add(SendResponse(index, query, stream, writer, peer));
                        }
                    }
                }
                catch (IOException) { }
                catch (SocketException) { }
                catch (ObjectDisposedException) { }
                catch (OperationCanceledException) { }
                catch (Exception) { if (!stopping) failed = true; }
                finally
                {
                    peer.Close();
                    lock (peers) peers.Remove(peer);
                }
            }

            private static async Task<byte[]> ReadBytes(Stream stream, int count)
            {
                var bytes = new byte[count];
                for (int offset = 0; offset < count; )
                {
                    int read = await stream.ReadAsync(bytes, offset, count - offset).ConfigureAwait(false);
                    if (read == 0) throw new EndOfStreamException();
                    offset += read;
                }
                return bytes;
            }

            private static async Task<byte[]> ReadFrame(Stream stream)
            {
                var size = await ReadBytes(stream, 2).ConfigureAwait(false);
                int length = (size[0] << 8) | size[1];
                if (length < 12) throw new InvalidDataException();
                return await ReadBytes(stream, length).ConfigureAwait(false);
            }

            private static Task WriteFrame(Stream stream, byte[] packet)
            {
                if (packet.Length < 12 || packet.Length > 65535) throw new InvalidDataException();
                var frame = new byte[packet.Length + 2];
                frame[0] = (byte)(packet.Length >> 8);
                frame[1] = (byte)packet.Length;
                Buffer.BlockCopy(packet, 0, frame, 2, packet.Length);
                return stream.WriteAsync(frame, 0, frame.Length);
            }
        }
    }
}
#endif
