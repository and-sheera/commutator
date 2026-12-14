#if FAKEIP_TEST
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using Field = Commutator.LeakProtection.VirtualField;
using Adapter = Commutator.SplitRoutingSession.VirtualAdapter;

namespace Commutator
{
    internal static partial class ServiceTests
    {
        private sealed class TestRing : VirtualWintun.IRing
        {
            private IntPtr buffer = Marshal.AllocHGlobal(65535);
            private int sending;
            private bool borrowed;
            public readonly Queue<byte[]> Input = new Queue<byte[]>();
            public readonly List<byte[]> Output = new List<byte[]>();
            public bool Full;
            public int Releases, Drops, Stops;

            public IntPtr Receive(out uint length)
            {
                if (borrowed || Stops != 0) throw new Exception("Invalid ring access");
                length = 0;
                if (Input.Count == 0) return IntPtr.Zero;
                var frame = Input.Dequeue();
                length = (uint)frame.Length;
                if (length <= 65535) Marshal.Copy(frame, 0, buffer, frame.Length);
                borrowed = true;
                return buffer;
            }

            public void Release(IntPtr packet)
            {
                if (!borrowed || packet != buffer) throw new Exception("Unowned packet");
                borrowed = false;
                Releases++;
            }

            public IntPtr Allocate(uint length)
            {
                if (borrowed || Stops != 0 || sending != 0) throw new Exception("Unexpected allocation");
                if (Full) { Drops++; return IntPtr.Zero; }
                sending = (int)length;
                return buffer;
            }

            public void Send(IntPtr packet)
            {
                if (sending == 0 || packet != buffer) throw new Exception("Unexpected send");
                var frame = new byte[sending];
                Marshal.Copy(packet, frame, 0, sending);
                Output.Add(frame);
                sending = 0;
            }

            public void Dispose()
            {
                Stops++;
                Marshal.FreeHGlobal(buffer);
                buffer = IntPtr.Zero;
                if (borrowed || sending != 0 || Stops != 1) throw new Exception("Ring lifetime");
            }
        }

        private static byte[] Datagram(IPEndPoint source, IPEndPoint target, byte value)
        {
            return Adapter.Frame(source, target, new[] { value }, 1);
        }

        private static void ChecksVirtualRouteSnapshot()
        {
            var occupied = new HashSet<IPPrefix>();
            var half = new ManagedRoute { Address = IPAddress.Parse("128.0.0.0"), Prefix = 1,
                NextHop = IPAddress.Any, Index = 12 };
            WindowsIPv4.AddVirtualNetwork(occupied, half, true);
            WindowsIPv4.AddVirtualNetwork(occupied, new ManagedRoute { Address = IPAddress.IPv6Any,
                Prefix = 0, NextHop = IPAddress.Parse("fd00:face::2"), Index = 7 }, false);
            WindowsIPv4.AddVirtualNetwork(occupied, new ManagedRoute { Address = IPAddress.Parse("198.18.0.0"),
                Prefix = 30, NextHop = IPAddress.Any, Index = 14 }, false);
            if (occupied.Count != 2 || !occupied.Any(row => row.Contains(IPAddress.Parse("fd00:face::2"))) ||
                !occupied.Any(row => row.Contains(IPAddress.Parse("198.18.0.1"))))
                throw new Exception("Lost a gateway or on-link route");
            WindowsIPv4.AddVirtualNetwork(occupied, half, false);
            if (occupied.Count != 3) throw new Exception("Ignored another adapter's split default");
            using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, IPAddress.Parse("203.0.113.42"))))
            {
                trial.Configure(11);
                var session = trial.Session;
                session.AttachVirtualAdapter((ip, index) => true);
                VirtualQuery(trial, RoutingTrial.Direct, false);
                var alias = VirtualQuery(trial, RoutingTrial.Personal, false);
                var frame = VirtualDatagram(alias, false);
                try
                {
                    session.RefreshVirtualAdapter((ip, index) => true, () => { throw new System.ComponentModel.Win32Exception(5); });
                    throw new Exception("Route read failure ignored");
                }
                catch (System.ComponentModel.Win32Exception) { }
                Equal("0", session.VirtualPacket(frame, (remote, tcp, index) => true).ToString());
                VirtualQuery(trial, RoutingTrial.Personal, false, true);
                Equal("0", trial.Network.Paths[trial.Site]);
            }
        }

        private static void ChecksVirtualRevocation()
        {
            var real = IPAddress.Parse("203.0.113.42");
            using (var wire = new LoopbackTransport(real, true))
            using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, real)))
            {
                trial.Configure(11);
                var session = trial.Session;
                session.AttachVirtualAdapter((ip, index) => true);
                VirtualQuery(trial, RoutingTrial.Direct, false);
                var a = VirtualDatagram(VirtualQuery(trial, RoutingTrial.Personal, false), true);
                var b = VirtualDatagram(VirtualQuery(trial, RoutingTrial.Direct, false), true);
                using (var first = SplitRoutingSession.VirtualFlow.Open(session, a, wire))
                using (var second = SplitRoutingSession.VirtualFlow.Open(session, b, wire))
                {
                    Equal("2", wire.Reserved.ToString());
                    wire.FailRevoke = 12;
                    try
                    {
                        session.AttachVirtualAdapter((ip, index) => true);
                        throw new Exception("Missing revocation error");
                    }
                    catch (OpenVpnSessionException) { }
                    Equal("1", wire.Reserved.ToString());
                    Equal("0", session.VirtualPacket(a, (remote, tcp, index) => true).ToString());
                    Equal("0", trial.Network.Paths[real]);
                    wire.FailRevoke = 0;
                    session.AttachVirtualAdapter((ip, index) => true);
                    Equal("0", wire.Reserved.ToString());
                    Equal("-1", first.Send(new byte[] { 1 }, 0, 1).ToString());
                    Equal("-1", second.Send(new byte[] { 2 }, 0, 1).ToString());
                }
            }
        }

        private static ushort TcpChecksum(byte[] bytes, int start, int end, int sum)
        {
            for (int i = start; i < end; i += 2)
                sum += (bytes[i] << 8) | (i + 1 < end ? bytes[i + 1] : 0);
            while (sum > 65535) sum = (sum & 65535) + (sum >> 16);
            return (ushort)~sum;
        }

        private static void PutTcpNumber(byte[] frame, int position, uint value)
        {
            for (int i = 3; i >= 0; i--) { frame[position + i] = (byte)value; value >>= 8; }
        }

        private static uint TcpNumber(byte[] frame, int position)
        {
            uint result = 0;
            for (int i = 0; i < 4; i++) result = (result << 8) | frame[position + i];
            return result;
        }

        private static byte[] Segment(IPAddress alias, uint seq, uint ack, byte flags, params byte[] data)
        {
            var frame = VirtualDatagram(alias, true);
            int header = frame.Length - 20;
            bool v6 = header == 40;
            Array.Resize(ref frame, frame.Length + data.Length);
            data.CopyTo(frame, header + 20);
            frame[v6 ? 7 : 8] = 64;
            frame[v6 ? 5 : 3] += (byte)data.Length;
            if (!v6)
            {
                ushort ip = TcpChecksum(frame, 0, header, 0);
                frame[10] = (byte)(ip >> 8);
                frame[11] = (byte)ip;
            }
            PutTcpNumber(frame, header + 4, seq);
            PutTcpNumber(frame, header + 8, ack);
            frame[header + 13] = flags;
            frame[header + 14] = 64;
            ushort checksum = TcpChecksum(frame, v6 ? 8 : 12, frame.Length, frame.Length - header + 6);
            frame[header + 16] = (byte)(checksum >> 8);
            frame[header + 17] = (byte)checksum;
            return frame;
        }

        private static byte[] ReadSegment(Adapter reader, TestRing ring, IPAddress alias, byte flags, int length)
        {
            int width = alias.GetAddressBytes().Length, h = width == 4 ? 20 : 40;
            byte[] result = null;
            if (!SpinWait.SpinUntil(() =>
            {
                if (!reader.Poll()) throw new Exception("Stale TCP adapter");
                result = ring.Output.FirstOrDefault(p => p.Skip(h - width * 2).Take(width).SequenceEqual(alias.GetAddressBytes()) &&
                    (p[h + 13] & flags) == flags && p.Length - h - (p[h + 12] >> 4) * 4 == length);
                return result != null;
            }, 5000)) throw new Exception("Missing TCP frame " + flags + "/" + length);
            ring.Output.Remove(result);
            if ((h == 20 && TcpChecksum(result, 0, h, 0) != 0) ||
                TcpChecksum(result, h - width * 2, result.Length, result.Length - h + 6) != 0 ||
                TcpNumber(result, h) != 0x01bbc000 || !result.Skip(h - width).Take(width).SequenceEqual(
                    IPAddress.Parse(h == 20 ? "192.0.2.1" : "2001:db8::1").GetAddressBytes()))
                throw new Exception("Invalid TCP reply");
            return result;
        }

        private static void ChecksTcpPackets(bool ipv6)
        {
            int h = ipv6 ? 40 : 20;
            var real = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
            var ring = new TestRing();
            using (var device = new VirtualWintun(ring))
            using (var wire = new LoopbackTransport(real, true))
            using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, real)))
            {
                trial.Configure(11);
                var session = trial.Session;
                session.AttachVirtualAdapter((ip, index) => ip.Equals(real));
                var reader = new Adapter(session, device, wire, IPAddress.Parse(ipv6 ? "2001:db8::1" : "192.0.2.1"));
                VirtualQuery(trial, RoutingTrial.Direct, ipv6);
                var a = VirtualQuery(trial, RoutingTrial.Personal, ipv6);
                var b = VirtualQuery(trial, RoutingTrial.Direct, ipv6);
                var corrupt = Segment(a, 100, 0, 2);
                corrupt[h + 16] ^= 1;
                ring.Input.Enqueue(corrupt);
                ring.Input.Enqueue(Segment(a, 100, 0, 16));
                ring.Input.Enqueue(Segment(real, 100, 0, 2));
                reader.Poll();
                if (wire.Count != 0 || ring.Output.Count != 0) throw new Exception("Invalid SYN accepted");

                ring.Input.Enqueue(Segment(a, 100, 0, 2));
                var syn = ReadSegment(reader, ring, a, 18, 0);
                uint first = TcpNumber(syn, h + 4) + 1;
                Equal("101", TcpNumber(syn, h + 8).ToString());
                ring.Input.Enqueue(Segment(a, 101, first, 16));
                ring.Input.Enqueue(Segment(b, 200, 0, 2));
                uint second = TcpNumber(ReadSegment(reader, ring, b, 18, 0), h + 4) + 1;
                ring.Input.Enqueue(Segment(b, 201, second, 16));
                ring.Input.Enqueue(Segment(a, 101, first, 24, 11));
                ring.Input.Enqueue(Segment(a, 101, first, 24, 11));
                ring.Input.Enqueue(Segment(b, 201, second, 24, 22));
                reader.Poll();
                wire.CheckRequest(0, 12, 11);
                wire.CheckRequest(1, 7, 22);
                Equal("2", wire.Count.ToString());
                Equal("0", trial.Network.Paths[real]);

                ring.Input.Enqueue(Segment(a, 102, first, 17));
                reader.Poll();
                wire.ExpectEnd(0);
                wire.Reply(1, 44);
                wire.Reply(0, 33);
                var reply = ReadSegment(reader, ring, a, 16, 1);
                Equal("33", reply.Last().ToString());
                Equal("103", TcpNumber(reply, h + 8).ToString());
                Equal("44", ReadSegment(reader, ring, b, 16, 1).Last().ToString());
                CheckStats(trial, "FakeIpStats", "tcp=2", "sentBytes=2", "receivedBytes=2");
                var local = wire.Local(1);
                var monitor = new TrafficMonitor(null, () => new[] { new TrafficAdapter {
                    Addresses = new[] { local.Address }, Supports = family => true,
                    IPv4Index = () => 7, IPv6Index = () => 7 } }, null, 123);
                var routes = session.TrafficRoutes(Array.Empty<RoutingDirection>());
                var sample = new TcpSample();
                sample.Rows.Add(new TrafficConnection { Local = local.Address, LocalPort = local.Port,
                    Remote = real, Port = 443, Established = true, Pid = 123 });
                sample.Rows.Add(new TrafficConnection { Local = local.Address, LocalPort = local.Port,
                    Remote = real, Port = 8443, Established = true, Pid = 123 });
                var statistics = new TcpStatistics();
                Equal("0", monitor.Sample(sample, routes, trial.Network.Clock, statistics, null).Length.ToString());
                monitor.Sample(new TcpSample { IPv4 = false, IPv6 = false }, routes, trial.Network.Clock, statistics, null);
                monitor.Sample(sample, routes, trial.Network.Clock, statistics, null);
                CheckStats(trial, "TcpStats", "interface=7", "connections=1");
                CheckStats(trial, "TcpPaths", "fakeIp=1", "ambiguous=0", "matched=1");
                ring.Input.Enqueue(Segment(a, 103, first + 1, 16));
                reader.Poll();
                wire.Finish(0);
                ReadSegment(reader, ring, a, 17, 0);
                ring.Input.Enqueue(Segment(a, 103, first + 2, 16));
                reader.Poll();
                Equal("1", wire.Reserved.ToString());
                ring.Input.Enqueue(Segment(b, 202, second + 1, 20));
                reader.Poll();
                Equal("0", wire.Reserved.ToString());
                trial.Configure(11);
                if (reader.Poll()) throw new Exception("Stale TCP adapter");
            }
        }

        private static void ChecksVirtualFilters(bool v6)
        {
            var pool = new IPPrefix(IPAddress.Parse(v6 ? "fd00:face::" : "198.19.0.0"), (byte)(v6 ? 112 : 16));
            var route = WindowsIPv4.VirtualRoute(pool, 77);
            if (!pool.Address.Equals(route.Address) || route.Index != 77 || route.Prefix != pool.Prefix ||
                !route.NextHop.Equals(v6 ? IPAddress.IPv6Any : IPAddress.Any))
                throw new Exception("Invalid Wintun route");
            var rules = LeakProtection.VirtualRule.For(v6).ToArray();
            var block = rules.Single(rule => !rule.Allow);
            var transport = rules.Single(rule => rule.Allow && rule.Layer == block.Layer);
            var application = rules.Single(rule => rule.Fields.Contains(Field.Application));
            var packet = rules.Single(rule => rule.Allow && rule != transport && rule != application);
            if (block.Layer != new Guid(v6 ? "e1735bde-013f-4655-b351-a49e15762df0" : "09e61aea-d214-46e2-9b21-b26b0b2f28c8") ||
                application.Layer != new Guid(v6 ? "4a72393b-319f-44bc-84c3-ba54dcb3b6b4" : "c38d57d1-05a7-4c33-904f-7fbceee60e82") ||
                packet.Layer != new Guid(v6 ? "a3b3ab6b-3564-488c-9117-f34e82142763" : "1e5c9fae-8a84-4135-a331-950b54229ecd") ||
                !block.Fields.SequenceEqual(new[] { Field.Remote }))
                throw new Exception("Missing shared-IP transport block");
            var pair = new[] { Field.Remote, Field.Local, Field.Interface };
            var tuple = pair.Concat(new[] { Field.LocalPort, Field.RemotePort, Field.Protocol });
            if (!new HashSet<Field>(application.Fields).SetEquals(tuple.Concat(new[] { Field.Application, Field.System })) ||
                !new HashSet<Field>(transport.Fields).SetEquals(tuple.Concat(new[] { Field.Index })) ||
                !new HashSet<Field>(packet.Fields).SetEquals(pair.Concat(new[] { Field.Index })))
                throw new Exception("Overbroad virtual socket permission");
        }

        private static void ChecksAdapterChange()
        {
            var real = IPAddress.Parse("203.0.113.42");
            var ring = new TestRing();
            using (var device = new VirtualWintun(ring))
            using (var wire = new LoopbackTransport(real, true))
            using (var connected = new ManualResetEventSlim())
            using (var resume = new ManualResetEventSlim())
            using (var finished = new ManualResetEventSlim())
            using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, real)))
            {
                trial.Configure(11);
                var session = trial.Session;
                bool available = false;
                session.RefreshVirtualAdapter((ip, index) => ip.Equals(real), () => new IPPrefix[0], alias => available);
                VirtualQuery(trial, RoutingTrial.Direct, false, true);
                VirtualQuery(trial, RoutingTrial.Personal, false, true);
                Equal("0", trial.Network.Paths[real]);
                available = true;
                var aliasIp = VirtualQuery(trial, RoutingTrial.Personal, false);
                Equal("198.19.0.1", aliasIp.ToString());
                var reader = new Adapter(session, device, wire, IPAddress.Parse("192.0.2.1"));
                wire.Connecting = () =>
                {
                    connected.Set();
                    resume.Wait(5000);
                    finished.Set();
                };
                ring.Input.Enqueue(Segment(aliasIp, 100, 0, 2));
                reader.Poll();
                try
                {
                    if (!connected.Wait(3000) || !reader.Poll() || ring.Output.Count != 0)
                        throw new Exception("Premature SYN-ACK");
                    trial.Configure(11);
                    if (reader.Poll() || wire.Reserved != 0 || ring.Stops != 1)
                        throw new Exception("Pending stream outlived adapter");
                }
                finally { resume.Set(); finished.Wait(3000); }
                if (ring.Output.Count != 0) throw new Exception("Stale reply after network change");
            }
        }

        private static void ChecksVirtualDevice()
        {
            ChecksVirtualRouteSnapshot();
            ChecksVirtualRevocation();
            ChecksVirtualFilters(false);
            ChecksVirtualFilters(true);
            ChecksTcpPackets(false);
            ChecksTcpPackets(true);
            ChecksAdapterChange();
            foreach (bool ipv6 in new[] { false, true })
            {
                var real = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
                var client = new IPEndPoint(IPAddress.Parse(ipv6 ? "2001:db8::3" : "192.0.2.3"), 49200);
                var other = new IPEndPoint(IPAddress.Parse(ipv6 ? "2001:db8::4" : "192.0.2.4"), 49200);
                var ring = new TestRing();
                using (var device = new VirtualWintun(ring))
                using (var wire = new LoopbackTransport(real, false))
                using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                    socketQuery: (server, index, request, tcp, stop, progress) => AnswerWithAddress(request, real)))
                {
                    trial.Configure(11);
                    var session = trial.Session;
                    session.AttachVirtualAdapter((ip, index) => ip.Equals(real));
                    var reader = new Adapter(session, device, wire, client.Address);
                    VirtualQuery(trial, RoutingTrial.Direct, ipv6);
                    var personal = new IPEndPoint(VirtualQuery(trial, RoutingTrial.Personal, ipv6), 443);
                    var direct = new IPEndPoint(VirtualQuery(trial, RoutingTrial.Direct, ipv6), 443);
                    var corrupt = Datagram(client, personal, 13);
                    corrupt[corrupt.Length - 1] ^= 1;
                    ring.Input.Enqueue(corrupt);
                    ring.Input.Enqueue(Datagram(other, personal, 14));
                    ring.Input.Enqueue(Datagram(client, new IPEndPoint(real, 443), 15));
                    ring.Input.Enqueue(VirtualDatagram(personal.Address, true));
                    if (!reader.Poll() || wire.Count != 0 || ring.Releases != 4)
                        throw new Exception("Unexpected datagram accepted");

                    ring.Input.Enqueue(Datagram(client, personal, 21));
                    ring.Input.Enqueue(Datagram(client, direct, 22));
                    reader.Poll();
                    wire.CheckRequest(0, 12, 21);
                    wire.CheckRequest(1, 7, 22);
                    Equal("0", trial.Network.Paths[real]);
                    wire.Reply(1, 32);
                    wire.Reply(0, 31);
                    if (!SpinWait.SpinUntil(() => reader.Poll() && ring.Output.Count == 2, 3000) ||
                        !ring.Output.Any(frame => frame.SequenceEqual(Datagram(personal, client, 31))) ||
                        !ring.Output.Any(frame => frame.SequenceEqual(Datagram(direct, client, 32))) ||
                        ring.Output.Any(frame => RoutingCore.VirtualUdpHeader(frame, false) == 0))
                        throw new Exception("Virtual datagram reply mismatch");

                    // Both UDP flows get a turn, and an active socket must not
                    // incur the idle sleep for each datagram in its backlog.
                    for (int i = 0; i < 16; i++) wire.Reply(0, (byte)(60 + i));
                    wire.Reply(1, 80);
                    if (!SpinWait.SpinUntil(() =>
                    {
                        int before = ring.Output.Count;
                        if (!reader.Poll()) throw new Exception("Stale adapter");
                        if (ring.Output.Count > before && !reader.MoreWork) throw new Exception("UDP stalled");
                        return ring.Output.Count == 19;
                    }, 3000)) throw new Exception("UDP burst lost");
                    if (!reader.Poll() || reader.MoreWork) throw new Exception("Idle reader spinning");
                    trial.Advance(61);
                    session.MaintainBindings();
                    ring.Input.Enqueue(Datagram(client, personal, 41));
                    var freshClient = new IPEndPoint(client.Address, 49201);
                    ring.Input.Enqueue(Datagram(freshClient, personal, 42));
                    reader.Poll();
                    wire.CheckRequest(0, 12, 41);
                    Equal("2", wire.Count.ToString());

                    ring.Full = true;
                    wire.Reply(0, 51);
                    if (!SpinWait.SpinUntil(() => reader.Poll() && ring.Drops == 1, 3000))
                        throw new Exception("No ring pressure");
                    ring.Full = false;
                    wire.Denied = 12;
                    wire.Reply(0, 52);
                    reader.Poll();
                    Equal("19", ring.Output.Count.ToString());
                    CheckStats(trial, "FakeIpStats", "udpRingDrops=1");
                    Equal("8", ring.Releases.ToString());
                    if (ipv6)
                    {
                        ring.Input.Enqueue(new byte[65536]);
                        try { reader.Poll(); throw new Exception("Bad buffer survived"); }
                        catch (InvalidDataException) { }
                        Equal("9", ring.Releases.ToString());
                        VirtualQuery(trial, RoutingTrial.Direct, ipv6, true);
                    }
                    else trial.Configure(11);
                    if (reader.Poll() || ring.Stops != 1) throw new Exception("Stale adapter survived");
                    Equal("0", trial.Network.Paths[real]);
                }
            }
        }
    }
}
#endif
