#if FAKEIP_TEST
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using Udp = Commutator.SplitRoutingSession.VirtualUdp;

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
            return Udp.Frame(source, target, new[] { value }, 1);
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
                socketQuery: (server, index, request, tcp, stop) => AnswerWithAddress(request, IPAddress.Parse("203.0.113.42"))))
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
                socketQuery: (server, index, request, tcp, stop) => AnswerWithAddress(request, real)))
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

        private static void ChecksVirtualDevice()
        {
            ChecksVirtualRouteSnapshot();
            ChecksVirtualRevocation();
            foreach (bool ipv6 in new[] { false, true })
            {
                var real = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
                var client = new IPEndPoint(IPAddress.Parse(ipv6 ? "2001:db8::3" : "192.0.2.3"), 49200);
                var other = new IPEndPoint(IPAddress.Parse(ipv6 ? "2001:db8::4" : "192.0.2.4"), 49200);
                var ring = new TestRing();
                using (var device = new VirtualWintun(ring))
                using (var wire = new LoopbackTransport(real, false))
                using (var trial = new RoutingTrial(memory: new RoutingMemory(current => { }),
                    socketQuery: (server, index, request, tcp, stop) => AnswerWithAddress(request, real)))
                {
                    trial.Configure(11);
                    var session = trial.Session;
                    session.AttachVirtualAdapter((ip, index) => ip.Equals(real));
                    var reader = new Udp(session, device, wire, client.Address);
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
                    Equal("2", ring.Output.Count.ToString());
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
