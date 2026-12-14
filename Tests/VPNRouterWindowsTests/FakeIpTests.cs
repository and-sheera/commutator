#if FAKEIP_TEST
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Sockets;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal static partial class ServiceTests
    {
        private static IPAddress VirtualQuery(RoutingTrial trial, string name, bool ipv6, bool fail = false)
        {
            var query = DnsQuestion.AddressQuery(name);
            if (ipv6) query[query.Length - 3] = 28;
            var reply = trial.Session.Forwarder.Resolve(query, false, CancellationToken.None);
            Equal(fail ? "2" : "0", (reply[3] & 15).ToString());
            if (fail) return null;
            var question = DnsQuestion.Read(query);
            question.ValidateResponse(query, reply);
            return question.Answers(reply).Single();
        }

        private static byte[] VirtualDatagram(IPAddress address, bool tcp)
        {
            var dest = address.GetAddressBytes();
            bool v6 = dest.Length == 16;
            int header = v6 ? 40 : 20, size = tcp ? 20 : 8;
            var frame = new byte[header + size];
            frame[0] = (byte)(v6 ? 0x60 : 0x45);
            frame[v6 ? 5 : 3] = (byte)(v6 ? size : frame.Length);
            frame[v6 ? 6 : 9] = (byte)(tcp ? 6 : 17);
            IPAddress.Parse(v6 ? "2001:db8::1" : "192.0.2.1").GetAddressBytes().CopyTo(frame, header - 2 * dest.Length);
            dest.CopyTo(frame, header - dest.Length);
            frame[header] = 0xc0;
            frame[header + 2] = 1;
            frame[header + 3] = 187;
            if (tcp) frame[header + 12] = 0x50;
            else frame[header + 5] = 8;
            return frame;
        }

        private static void ChecksVirtualHandoff()
        {
            byte[] snapshot = null;
            var checkpoint = new RoutingCheckpoint(() => snapshot, data => snapshot = data);
            var real6 = IPAddress.Parse("2001:db8::42");
            var real4 = IPAddress.Parse("203.0.113.42");
            using (var trial = new RoutingTrial(memory: checkpoint.Open("boot", "owner", false),
                socketQuery: (server, index, request, tcp, stop, progress) =>
                    AnswerWithAddress(request, request[request.Length - 3] == 28 ? real6 : real4)))
            {
                trial.Configure(11);
                trial.Session.AttachVirtualAdapter((ip, index) => true);
                VirtualQuery(trial, RoutingTrial.Direct, false);
                VirtualQuery(trial, RoutingTrial.Personal, true);
                var a = VirtualQuery(trial, RoutingTrial.Personal, false);
                var b = VirtualQuery(trial, RoutingTrial.Direct, true);
                var packet4 = VirtualDatagram(a, true);
                var packet6 = VirtualDatagram(b, false);
                trial.Advance(45);
                trial.Restart(checkpoint.Open("boot", "owner", true));
                trial.Configure(11);
                var session = trial.Session;
                Func<IPEndPoint, bool, uint, bool> confirm = (remote, stream, index) =>
                    remote.Address.Equals(stream ? real4 : real6);
                Equal("0", session.VirtualPacket(packet4, confirm).ToString());
                session.AttachVirtualAdapter((ip, index) => true);
                Equal("12", session.VirtualPacket(packet4, confirm).ToString());
                Equal("7", session.VirtualPacket(packet6, confirm).ToString());
                Equal("0", trial.Network.Paths[real4]);
                Equal("0", trial.Network.Paths[real6]);
                trial.Advance(15);
                Equal("0", session.VirtualPacket(packet4, confirm).ToString());
                Equal("0", session.VirtualPacket(packet6, confirm).ToString());
                if (a.Equals(VirtualQuery(trial, RoutingTrial.Personal, false)) ||
                    b.Equals(VirtualQuery(trial, RoutingTrial.Direct, true)))
                    throw new Exception("Virtual address recycled after restart");
            }

            foreach (string failure in new[] { "owner", "boot", "corrupt", "missing" })
            {
                if (failure == "corrupt") snapshot[snapshot.Length - 1] ^= 1;
                if (failure == "missing") snapshot = null;
                try
                {
                    checkpoint.Open(failure == "boot" ? "another" : "boot",
                        failure == "owner" ? "another" : "owner", true);
                    throw new Exception("Accepted invalid virtual checkpoint: " + failure);
                }
                catch (OpenVpnSessionException) { }
            }
        }

        // Both logical paths deliberately terminate at the same local endpoint.
        // Each stream or datagram must return to the client of the owning socket.
        private sealed class LoopbackTransport : SplitRoutingSession.IVirtualConnector, IDisposable
        {
            private readonly Socket server;
            private readonly IPEndPoint expected;
            private readonly bool stream;
            private readonly List<Socket> peers = new List<Socket>();
            private readonly List<Socket> clients = new List<Socket>();
            private readonly List<uint> indices = new List<uint>();
            private readonly Dictionary<Socket, Tuple<IPEndPoint, IPEndPoint, uint>> reservations =
                new Dictionary<Socket, Tuple<IPEndPoint, IPEndPoint, uint>>();
            public int Reserved { get { return reservations.Count; } }
            public uint Denied, FailRevoke;
            public Action Connecting;
            public int Count { get { return clients.Count; } }

            public LoopbackTransport(IPAddress real, bool tcp)
            {
                expected = new IPEndPoint(real, 443);
                stream = tcp;
                server = NewSocket();
                if (tcp) server.Listen(4);
            }

            private Socket NewSocket()
            {
                var socket = new Socket(expected.AddressFamily, stream ? SocketType.Stream : SocketType.Dgram,
                    stream ? ProtocolType.Tcp : ProtocolType.Udp);
                socket.ExclusiveAddressUse = true;
                socket.ReceiveTimeout = socket.SendTimeout = 3000;
                socket.Bind(new IPEndPoint(expected.AddressFamily == AddressFamily.InterNetwork
                    ? IPAddress.Loopback : IPAddress.IPv6Loopback, 0));
                return socket;
            }

            public Action Reserve(Socket client, IPEndPoint remote, bool tcp, uint index)
            {
                if (!expected.Equals(remote) || tcp != stream || (index != 7 && index != 12) || !client.ExclusiveAddressUse)
                    throw new Exception("Unexpected virtual target");
                if (Denied == index) return null;
                client.Bind(new IPEndPoint(((IPEndPoint)server.LocalEndPoint).Address, 0));
                var local = (IPEndPoint)client.LocalEndPoint;
                reservations.Add(client, Tuple.Create(local, remote, index));
                return () =>
                {
                    if (FailRevoke == index) throw new InvalidOperationException();
                    if (!local.Equals(client.LocalEndPoint) || !reservations.Remove(client))
                        throw new Exception("Permission was not revoked before port release");
                };
            }

            private bool ReservedFor(Socket client, IPEndPoint remote, bool tcp, uint index)
            {
                Tuple<IPEndPoint, IPEndPoint, uint> permission;
                return reservations.TryGetValue(client, out permission) && permission.Item1.Equals(client.LocalEndPoint) &&
                    permission.Item2.Equals(remote) && permission.Item3 == index && tcp == stream;
            }

            public bool Connect(Socket client, IPEndPoint remote, bool tcp, uint index)
            {
                if (!ReservedFor(client, remote, tcp, index)) throw new Exception("Unreserved socket");
                clients.Add(client);
                indices.Add(index);
                client.Connect(server.LocalEndPoint);
                if (stream)
                {
                    var peer = server.Accept();
                    peer.ReceiveTimeout = peer.SendTimeout = 3000;
                    peers.Add(peer);
                }
                if (Connecting != null) Connecting();
                return true;
            }

            public bool Confirm(Socket socket, IPEndPoint remote, bool tcp, uint index)
            {
                int id = clients.IndexOf(socket);
                return ReservedFor(socket, remote, tcp, index) && id >= 0 && indices[id] == index && index != Denied && expected.Equals(remote) &&
                    tcp == stream && socket.RemoteEndPoint.Equals(server.LocalEndPoint);
            }

            public void CheckRequest(int id, uint index, byte value)
            {
                Equal(index.ToString(), indices[id].ToString());
                var data = new byte[8];
                EndPoint sender = clients[id].LocalEndPoint;
                int count = stream ? peers[id].Receive(data) : server.ReceiveFrom(data, ref sender);
                if (count != 1 || data[0] != value || !sender.Equals(clients[id].LocalEndPoint))
                    throw new Exception("Request crossed virtual flows");
            }

            public IPEndPoint Local(int id) { return (IPEndPoint)clients[id].LocalEndPoint; }

            public void ExpectEnd(int id)
            {
                Equal("0", peers[id].Receive(new byte[8]).ToString());
            }

            public void Finish(int id) { peers[id].Shutdown(SocketShutdown.Send); }

            public void Reply(int id, byte value)
            {
                var data = new[] { value };
                int count = stream ? peers[id].Send(data) : server.SendTo(data, clients[id].LocalEndPoint);
                Equal("1", count.ToString());
            }

            public void Dispose()
            {
                foreach (var socket in clients.Concat(peers)) socket.Dispose();
                server.Dispose();
                if (Reserved != 0) throw new Exception("Orphaned socket permission");
            }
        }

        private static void CheckVirtualReply(SplitRoutingSession.VirtualFlow flow, IPAddress address, byte value)
        {
            var data = new byte[10];
            IPEndPoint from = null, to = null;
            int count = -2;
            if (!SpinWait.SpinUntil(() => (count = flow.Receive(data, out from, out to)) != SplitRoutingSession.VirtualFlow.WouldBlock, 3000))
                throw new Exception("No virtual reply");
            var client = address.AddressFamily == AddressFamily.InterNetwork ? "192.0.2.1" : "2001:db8::1";
            if (count != 1 || data[0] != value || !from.Equals(new IPEndPoint(address, 443)) ||
                !to.Equals(new IPEndPoint(IPAddress.Parse(client), 49152)))
                throw new Exception("Reply crossed virtual flows");
        }

        private static void ChecksVirtualSockets()
        {
            foreach (bool ipv6 in new[] { false, true })
            foreach (bool tcp in new[] { false, true })
            {
                var real = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
                using (var wire = new LoopbackTransport(real, tcp))
                using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                    socketQuery: (server, index, request, stream, stop, progress) => AnswerWithAddress(request, real)))
                {
                    trial.Configure(11);
                    var session = trial.Session;
                    session.AttachVirtualAdapter((ip, index) => ip.Equals(real));
                    VirtualQuery(trial, RoutingTrial.Direct, ipv6);
                    var personal = VirtualQuery(trial, RoutingTrial.Personal, ipv6);
                    var direct = VirtualQuery(trial, RoutingTrial.Direct, ipv6);
                    var first = VirtualDatagram(personal, tcp);
                    var second = VirtualDatagram(direct, tcp);
                    var dns = (byte[])first.Clone();
                    int header = ipv6 ? 40 : 20;
                    dns[header + 2] = 0;
                    dns[header + 3] = 53;
                    var invalid = (byte[])second.Clone();
                    Array.Clear(invalid, ipv6 ? 8 : 12, ipv6 ? 16 : 4);
                    if (SplitRoutingSession.VirtualFlow.Open(session, dns, wire) != null ||
                        SplitRoutingSession.VirtualFlow.Open(session, invalid, wire) != null || wire.Count != 0)
                        throw new Exception("Invalid virtual source or DNS opened a socket");
                    wire.Denied = 12;
                    if (SplitRoutingSession.VirtualFlow.Open(session, first, wire) != null || wire.Count != 0 || wire.Reserved != 0)
                        throw new Exception("Denied socket reached Connect");
                    wire.Denied = 0;
                    using (var a = SplitRoutingSession.VirtualFlow.Open(session, first, wire))
                    using (var b = SplitRoutingSession.VirtualFlow.Open(session, second, wire))
                    {
                        if (a == null || b == null || wire.Reserved != 2) throw new Exception("Virtual flow did not open");
                        if (SplitRoutingSession.VirtualFlow.Open(session, first, wire) != null || wire.Count != 2)
                            throw new Exception("Duplicate connect for virtual flow");
                        Equal("1", a.Send(new byte[] { 11 }, 0, 1).ToString());
                        wire.CheckRequest(0, 12, 11);
                        Equal("1", b.Send(new byte[] { 22 }, 0, 1).ToString());
                        wire.CheckRequest(1, 7, 22);
                        wire.Reply(1, 44);
                        wire.Reply(0, 33);
                        CheckVirtualReply(a, personal, 33);
                        CheckVirtualReply(b, direct, 44);
                        Equal("0", trial.Network.Paths[real]);

                        trial.Advance(61);
                        session.MaintainBindings();
                        if (SplitRoutingSession.VirtualFlow.Open(session, first, wire) != null || wire.Count != 2)
                            throw new Exception("Expired lease opened a socket");
                        Equal("1", b.Send(new byte[] { 55 }, 0, 1).ToString());
                        wire.CheckRequest(1, 7, 55);
                        wire.Reply(1, 66);
                        CheckVirtualReply(b, direct, 66);
                        wire.Reply(0, 77);
                        wire.Denied = 12;
                        IPEndPoint from, to;
                        Equal("-1", a.Receive(new byte[8], out from, out to).ToString());
                        if (from != null || to != null || wire.Reserved != 1) throw new Exception("Revoked socket published an endpoint");
                        wire.Denied = 0;
                        Equal("-1", a.Send(new byte[] { 88 }, 0, 1).ToString());
                        Equal("0", trial.Network.Paths[real]);
                        if (!tcp)
                        {
                            trial.Advance(120);
                            session.MaintainBindings();
                            Equal("-1", b.Send(new byte[] { 99 }, 0, 1).ToString());
                            VirtualQuery(trial, RoutingTrial.Personal, ipv6);
                        }
                        trial.Configure(11);
                        Equal("-1", b.Send(new byte[] { 99 }, 0, 1).ToString());
                    }
                    session.AttachVirtualAdapter((ip, index) => true);
                    var fresh = VirtualQuery(trial, RoutingTrial.Direct, ipv6);
                    wire.Connecting = () => trial.Configure(11);
                    if (SplitRoutingSession.VirtualFlow.Open(session, VirtualDatagram(fresh, tcp), wire) != null)
                        throw new Exception("Stale socket accepted after policy change");
                    Equal("0", wire.Reserved.ToString());
                }
            }
        }

        private static void ChecksVirtualPools()
        {
            foreach (bool ipv6 in new[] { false, true })
            {
                var real = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
                var occupied = IPPrefix.Host(IPAddress.Parse(ipv6 ? "fd00:face::2" : "198.19.5.1"));
                var remaining = IPPrefix.Host(IPAddress.Parse(ipv6 ? "fd01:face::2" : "198.18.5.1"));
                var answer = real;
                var memory = new RoutingMemory(current => { });
                using (var wire = new LoopbackTransport(real, true))
                using (var trial = new RoutingTrial(memory: memory, socketQuery: (server, index, request, tcp, stop, progress) =>
                    AnswerWithAddress(request, answer)))
                {
                    trial.Configure(11);
                    var session = trial.Session;
                    session.AttachVirtualAdapter((ip, index) => true, occupied, remaining);
                    VirtualQuery(trial, RoutingTrial.Direct, ipv6, true);
                    VirtualQuery(trial, RoutingTrial.Personal, ipv6, true);
                    Equal("0", trial.Network.Paths[real]);
                    CheckStats(trial, "FakeIpStats", "lastRefusal=noPool");
                    CheckStats(trial, "FakeIpStats", "refused=2", "issued=0");
                    session.AttachVirtualAdapter((ip, index) => true, occupied);
                    var alias = VirtualQuery(trial, RoutingTrial.Personal, ipv6);
                    Equal(ipv6 ? "fd01:face::1" : "198.18.0.1", alias.ToString());
                    var frame = VirtualDatagram(alias, true);
                    answer = alias;
                    VirtualQuery(trial, RoutingTrial.Work, ipv6, true);
                    if (trial.Network.Paths.ContainsKey(alias)) throw new Exception("Reserved pool became an ordinary route");
                    answer = real;
                    using (var flow = SplitRoutingSession.VirtualFlow.Open(session, frame, wire))
                    {
                        if (flow == null) throw new Exception("No test stream");
                        try
                        {
                            session.AttachVirtualAdapter((ip, index) => true, remaining);
                            throw new Exception("Relocated a live pool");
                        }
                        catch (OpenVpnSessionException) { }
                        Equal("-1", flow.Send(new byte[] { 1 }, 0, 1).ToString());
                        VirtualQuery(trial, RoutingTrial.Personal, ipv6, true);
                        Equal("0", session.VirtualPacket(frame, (remote, tcp, index) => true).ToString());
                        session.AttachVirtualAdapter((ip, index) => true);
                        Equal("12", session.VirtualPacket(frame, (remote, tcp, index) => true).ToString());
                        Equal("-1", flow.Send(new byte[] { 1 }, 0, 1).ToString());
                    }
                    Equal("0", trial.Network.Paths[real]);
                }
            }
        }

        private static void CheckSharedVirtualReply()
        {
            var real = IPAddress.Parse("203.0.113.42");
            var release = new TaskCompletionSource<bool>();
            int requests = 0;
            using (var trial = new RoutingTrial(memory: new RoutingMemory(value => { }),
                asyncQuery: async (server, index, request, tcp, stop, progress) =>
                {
                    if (++requests > 1) await release.Task;
                    return AnswerWithAddress(request, real);
                }))
            {
                trial.Configure(11);
                trial.Session.AttachVirtualAdapter((address, index) => address.Equals(real));
                VirtualQuery(trial, RoutingTrial.Direct, false);
                var first = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                var second = (byte[])first.Clone();
                second[1] ^= 1;
                var dns = trial.Session.Forwarder;
                var a = dns.ResolveAsync(first, false, CancellationToken.None);
                var b = dns.ResolveAsync(second, false, CancellationToken.None);
                release.SetResult(true);
                var answer = a.GetAwaiter().GetResult();
                var shared = b.GetAwaiter().GetResult();
                Equal("2", requests.ToString());
                DnsQuestion.Read(first).ValidateResponse(first, answer);
                DnsQuestion.Read(second).ValidateResponse(second, shared);
                var alias = DnsQuestion.Read(first).Answers(answer).Single();
                if (alias.Equals(real)) throw new Exception("Shared answer exposed the blocked address");
                CheckStats(trial, "FakeIpAnswer", "interface=12", "family=IPv4");
                if (trial.Diagnostics.Snapshot().Any(line => line.Contains("AnswerBlocked")))
                    throw new Exception("Successful virtual reply logged as a failure");
                Equal(alias.ToString(), DnsQuestion.Read(second).Answers(shared).Single().ToString());
                Equal("0", trial.Network.Paths[real]);
            }
        }

        private static void CheckFailedDnsCommit()
        {
            bool reject = false;
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (var trial = new RoutingTrial(memory: new RoutingMemory(value =>
            {
                if (reject) throw new OpenVpnSessionException("Отказ сохранения");
            }), asyncQuery: async (server, index, request, tcp, stop, progress) =>
            {
                await release.Task.ConfigureAwait(false);
                return AnswerA(request, "203.0.113.42");
            }))
            {
                trial.Configure(11);
                trial.Session.AttachVirtualAdapter((ip, index) => true);
                reject = true;
                var dns = trial.Session.Forwarder;
                var pending = Enumerable.Range(0, 16).Select(i => dns.ResolveAsync(
                    DnsQuestion.AddressQuery("fail" + i + ".test"), false, CancellationToken.None)).ToArray();
                release.SetResult(true);
                var replies = Task.WhenAll(pending).GetAwaiter().GetResult();
                if (replies.Any(r => (r[3] & 15) != 2) || trial.Network.Paths.ContainsKey(trial.Site))
                    throw new Exception("Uncommitted DNS burst opened a path");
                CheckStats(trial, "FakeIpStats", "lastRefusal=checkpoint");
                reject = false;
            }
        }

        private static void CheckVirtualDnsBurst(bool warm)
        {
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            int writes = 0, exchanges = 0;
            var addresses = Enumerable.Range(1, 50).ToDictionary(i => "burst" + i + ".test",
                i => IPAddress.Parse("203.0.113." + i));
            bool slow = false;
            using (var trial = new RoutingTrial(memory: new RoutingMemory(value =>
            {
                if (!slow) return;
                Interlocked.Increment(ref writes);
                Thread.Sleep(80);
            }), asyncQuery: async (server, index, request, tcp, stop, progress) =>
            {
                if (slow)
                {
                    Interlocked.Increment(ref exchanges);
                    await release.Task.ConfigureAwait(false);
                }
                return AnswerWithAddress(request, addresses[DnsQuestion.Read(request).Name]);
            }))
            {
                trial.Configure(11);
                var dns = trial.Session.Forwarder;
                trial.Session.AttachVirtualAdapter((ip, index) => true);
                var names = addresses.Keys.ToArray();
                if (warm)
                {
                    foreach (var name in names) VirtualQuery(trial, name, false);
                    trial.Advance(1);
                }
                slow = true;
                var queries = names.Concat(names).Select((name, i) =>
                {
                    var q = DnsQuestion.AddressQuery(name);
                    q[1] = (byte)i;
                    return q;
                }).ToArray();
                var pending = queries.Select(q => dns.ResolveAsync(q, false, CancellationToken.None)).ToArray();
                var timer = System.Diagnostics.Stopwatch.StartNew();
                release.SetResult(true);
                var replies = Task.WhenAll(pending).GetAwaiter().GetResult();
                int failed = replies.Count(r => (r[3] & 15) != 0);
                Console.WriteLine("DNS burst: clients={0}, exchanges={1}, failed={2}, writes={3}, elapsed={4} ms",
                    replies.Length, exchanges, failed, writes, timer.ElapsedMilliseconds);
                if (failed > 0) Console.WriteLine(string.Join("\n", trial.Diagnostics.Snapshot().Take(8)));
                Equal("0", failed.ToString());
                Equal("50", exchanges.ToString());
                CheckStats(trial, "DnsStats", "busy=0", "joined=50", "commits=" + (writes + (warm ? names.Length : 0)));
                var aliases = new HashSet<IPAddress>();
                for (int i = 0; i < queries.Length; i++)
                {
                    var question = DnsQuestion.Read(queries[i]);
                    question.ValidateResponse(queries[i], replies[i]);
                    var alias = question.Answers(replies[i]).Single();
                    if (aliases.Add(alias) != (i < names.Length)) throw new Exception("Alias mismatch");
                    Equal("12", trial.Session.VirtualPacket(VirtualDatagram(alias, true),
                        (ep, tcp, index) => ep.Address.Equals(addresses[question.Name])).ToString());
                }
                if (writes < 1 || writes >= 25) throw new Exception("DNS replies were not checkpointed together.");
            }
        }

        private static void FirstReplyStaysUsable()
        {
            foreach (bool ipv6 in new[] { false, true })
            foreach (bool tcp in new[] { false, true })
            foreach (bool reverse in new[] { false, true })
            {
                var real = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
                using (var wire = new LoopbackTransport(real, tcp))
                using (var trial = new RoutingTrial(memory: new RoutingMemory(value => { }),
                    socketQuery: (server, index, request, stream, stop, progress) => AnswerWithAddress(request, real)))
                {
                    trial.Configure(11);
                    var session = trial.Session;
                    session.AttachVirtualAdapter((ip, index) => ip.Equals(real));
                    var first = reverse ? RoutingTrial.Personal : RoutingTrial.Direct;
                    var second = reverse ? RoutingTrial.Direct : RoutingTrial.Personal;
                    var cached = VirtualQuery(trial, first, ipv6);
                    if (cached.Equals(real)) throw new Exception("First DNS reply exposed the real address");
                    Equal("0", trial.Network.Paths[real]);
                    using (var a = SplitRoutingSession.VirtualFlow.Open(session, VirtualDatagram(cached, tcp), wire))
                    {
                        if (a == null) throw new Exception("First flow did not open");
                        var next = VirtualQuery(trial, second, ipv6);
                        if (next.Equals(cached) || next.Equals(real)) throw new Exception("Shared alias");
                        var route = SiteRoute.Parse(session.DescribeSite(first, cached.ToString()));
                        Equal("fakeip", route.Status);
                        Equal(reverse ? "12" : "7", route.Expected.ToString());
                        Equal("0", SiteRoute.Parse(session.DescribeSite(second, cached.ToString())).Expected.ToString());
                        using (var b = SplitRoutingSession.VirtualFlow.Open(session, VirtualDatagram(next, tcp), wire))
                        {
                            if (b == null) throw new Exception("Second flow did not open");
                            Equal("1", a.Send(new byte[] { 11 }, 0, 1).ToString());
                            Equal("1", b.Send(new byte[] { 22 }, 0, 1).ToString());
                            wire.CheckRequest(0, reverse ? 12u : 7u, 11);
                            wire.CheckRequest(1, reverse ? 7u : 12u, 22);
                            Equal("0", trial.Network.Paths[real]);
                            Equal(cached.ToString(), VirtualQuery(trial, first, ipv6).ToString());
                        }
                    }
                }
            }
        }

        private static void ChecksVirtualAnswerSets()
        {
            var addresses = new[] { IPAddress.Parse("203.0.113.42"), IPAddress.Parse("203.0.113.43") };
            int exchanges = 0;
            using (var trial = new RoutingTrial(memory: new RoutingMemory(value => { }),
                socketQuery: (server, index, request, tcp, stop, progress) =>
                {
                    exchanges++;
                    var answer = AnswerWithAddress(request, addresses[0]);
                    if (addresses.Length == 1) return answer;
                    answer[7] = 2;
                    return answer.Concat(AnswerWithAddress(request, addresses[1]).Skip(request.Length)).ToArray();
                }))
            {
                trial.Configure(11, supportsIPv6: false);
                var session = trial.Session;
                session.AttachVirtualAdapter((ip, index) => true);
                var query = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                foreach (byte type in new byte[] { 64, 65 })
                {
                    query[query.Length - 3] = type;
                    var empty = session.Forwarder.Resolve(query, false, CancellationToken.None);
                    DnsQuestion.Read(query).ValidateResponse(query, empty);
                    Equal("0", (empty[3] & 15).ToString());
                    Equal("0", DnsQuestion.ReadUInt16(empty, 6).ToString());
                }
                Equal("0", exchanges.ToString());
                query[query.Length - 3] = 1;
                var reply = session.Forwarder.Resolve(query, false, CancellationToken.None);
                var aliases = DnsQuestion.Read(query).Answers(reply);
                Equal("2", aliases.Distinct().Count().ToString());
                for (int i = 0; i < addresses.Length; i++)
                {
                    Equal("0", trial.Network.Paths[addresses[i]]);
                    Equal("12", session.VirtualPacket(VirtualDatagram(aliases[i], false),
                        (ep, tcp, index) => ep.Address.Equals(addresses[i])).ToString());
                }
                addresses[1] = IPAddress.Parse("10.2.3.4");
                VirtualQuery(trial, RoutingTrial.Personal, false, true);
                addresses = new[] { addresses[1] };
                Equal("10.2.3.4", VirtualQuery(trial, RoutingTrial.Personal, false).ToString());
                addresses = new[] { IPAddress.Parse("2001:db8::42") };
                query[query.Length - 3] = 28;
                reply = session.Forwarder.Resolve(query, false, CancellationToken.None);
                Equal("0", (reply[3] & 15).ToString());
                Equal("0", DnsQuestion.ReadUInt16(reply, 6).ToString());
                Equal("0", trial.Network.Paths[addresses[0]]);
            }
        }

        private static void ChecksFakeIp()
        {
            ChecksVirtualAnswerSets();
            FirstReplyStaysUsable();
            CheckVirtualDnsBurst(false);
            CheckVirtualDnsBurst(true);
            CheckFailedDnsCommit();
            CheckSharedVirtualReply();
            foreach (bool ipv6 in new[] { false, true })
            foreach (bool reverse in new[] { false, true })
            {
                string first = reverse ? RoutingTrial.Personal : RoutingTrial.Direct;
                string second = reverse ? RoutingTrial.Direct : RoutingTrial.Personal;
                var real = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
                bool available = true;
                var memory = new RoutingMemory(current => { });
                using (var trial = new RoutingTrial(memory: memory, socketQuery: (server, index, request, tcp, stop, progress) =>
                    AnswerWithAddress(request, real)))
                {
                    trial.Configure(11);
                    var session = trial.Session;
                    session.AttachVirtualAdapter((ip, index) => available && ip.Equals(real));
                    var original = VirtualQuery(trial, first, ipv6);
                    if (original.Equals(real)) throw new Exception("Leaked real address");
                    Equal("0", trial.Network.Paths[real]);
                    var b = VirtualQuery(trial, second, ipv6);
                    var a = VirtualQuery(trial, first, ipv6);
                    Equal(original.ToString(), a.ToString());
                    if (a.Equals(b) || a.Equals(real) || b.Equals(real)) throw new Exception("Shared virtual IP");
                    Equal(a.ToString(), VirtualQuery(trial, first, ipv6).ToString());
                    Equal("0", trial.Network.Paths[real]);
                    foreach (bool tcp in new[] { false, true })
                    {
                        Func<IPEndPoint, bool, uint, bool> confirm = (remote, stream, index) =>
                            remote.Address.Equals(real) && remote.Port == 443 && stream == tcp;
                        var direct = VirtualDatagram(reverse ? b : a, tcp);
                        var personal = VirtualDatagram(reverse ? a : b, tcp);
                        Equal("7", session.VirtualPacket(direct, confirm).ToString());
                        Equal("12", session.VirtualPacket(personal, confirm).ToString());
                        Equal("0", session.VirtualPacket(VirtualDatagram(real, tcp), confirm).ToString());
                        Equal("0", session.VirtualPacket(personal, (remote, stream, index) => false).ToString());
                        trial.Network.ReusedIndex = 12;
                        Equal("0", session.VirtualPacket(personal, confirm).ToString());
                        trial.Network.ReusedIndex = 0;
                        available = false;
                        Equal("0", session.VirtualPacket(direct, confirm).ToString());
                        VirtualQuery(trial, first, ipv6, true);
                        CheckStats(trial, "FakeIpStats", "lastRefusal=path");
                        available = true;
                    }
                    var packet = VirtualDatagram(a, true);
                    Func<IPEndPoint, bool, uint, bool> accept = (endpoint, stream, index) => true;
                    trial.Advance(60);
                    Equal("0", session.VirtualPacket(packet, accept).ToString());
                    session.MaintainBindings();
                    if (VirtualQuery(trial, second, ipv6).Equals(real)) throw new Exception("Real address after expiry");
                    Equal("0", session.VirtualPacket(packet, accept).ToString());
                    var fresh = VirtualQuery(trial, first, ipv6);
                    if (a.Equals(fresh)) throw new Exception("Expired virtual IP was recycled");
                    var active = VirtualDatagram(fresh, true);
                    Equal(reverse ? "12" : "7", session.VirtualPacket(active, accept).ToString());
                    trial.Configure(11);
                    Equal("0", session.VirtualPacket(active, accept).ToString());
                    Equal("0", trial.Network.Paths[real]);
                }
            }

            ChecksVirtualHandoff();
            ChecksVirtualSockets();
            ChecksVirtualDevice();
            ChecksAdapterRuntime();
            ChecksSharedReplies();
            ChecksTcpReasons();
            ChecksAdapterBurst();
            ChecksVirtualPools();
            var secondary = IPAddress.Parse("192.0.2.54");
            var safe = IPAddress.Parse("203.0.113.43");
            var guarded = new RoutingMemory(current => { });
            using (var trial = new RoutingTrial(memory: guarded, secondaryDns: secondary, socketQuery: (server, index, request, tcp, stop, progress) =>
                AnswerWithAddress(request, server.Equals(secondary) ? safe : IPAddress.Parse("203.0.113.42"))))
            {
                trial.Configure(11);
                trial.Session.AttachVirtualAdapter((ip, index) => true);
                VirtualQuery(trial, RoutingTrial.Personal, false);
                var alias = VirtualQuery(trial, RoutingTrial.Direct, false);
                Equal("7", trial.Session.VirtualPacket(VirtualDatagram(alias, true),
                    (ep, tcp, index) => ep.Address.Equals(trial.Site)).ToString());
                Equal("0", trial.Network.Paths[trial.Site]);
            }
        }
    }
}
#endif
