#if FAKEIP_TEST
using System;
using System.Linq;
using System.Net;
using System.Threading;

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
                socketQuery: (server, index, request, tcp, stop) =>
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

        private static void ChecksFakeIp()
        {
            foreach (bool ipv6 in new[] { false, true })
            foreach (bool reverse in new[] { false, true })
            {
                string first = reverse ? RoutingTrial.Personal : RoutingTrial.Direct;
                string second = reverse ? RoutingTrial.Direct : RoutingTrial.Personal;
                var real = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
                bool available = true, writable = false;
                int saves = 0;
                var memory = new RoutingMemory(current =>
                {
                    if (current.Virtual4 == "new" && current.Virtual6 == "new") return;
                    saves++;
                    if (!writable) throw new OpenVpnSessionException("Отказ записи");
                });
                using (var trial = new RoutingTrial(memory: memory, socketQuery: (server, index, request, tcp, stop) =>
                    AnswerWithAddress(request, real)))
                {
                    trial.Configure(11);
                    var session = trial.Session;
                    session.AttachVirtualAdapter((ip, index) => available && ip.Equals(real));
                    Equal(real.ToString(), VirtualQuery(trial, first, ipv6).ToString());
                    VirtualQuery(trial, second, ipv6, true);
                    Equal("1", saves.ToString());
                    Equal("new", memory.Virtual4);
                    Equal("new", memory.Virtual6);
                    Equal("0", trial.Network.Paths[real]);
                    writable = true;
                    var b = VirtualQuery(trial, second, ipv6);
                    var a = VirtualQuery(trial, first, ipv6);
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
                        available = true;
                    }
                    var packet = VirtualDatagram(a, true);
                    Func<IPEndPoint, bool, uint, bool> accept = (endpoint, stream, index) => true;
                    trial.Advance(60);
                    Equal("0", session.VirtualPacket(packet, accept).ToString());
                    session.MaintainBindings();
                    Equal(real.ToString(), VirtualQuery(trial, second, ipv6).ToString());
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
            var secondary = IPAddress.Parse("192.0.2.54");
            var safe = IPAddress.Parse("203.0.113.43");
            var guarded = new RoutingMemory(current =>
            {
                if (current.Virtual4 != "new") throw new Exception("Premature FakeIP");
            });
            using (var trial = new RoutingTrial(memory: guarded, secondaryDns: secondary, socketQuery: (server, index, request, tcp, stop) =>
                AnswerWithAddress(request, server.Equals(secondary) ? safe : IPAddress.Parse("203.0.113.42"))))
            {
                trial.Configure(11);
                trial.Session.AttachVirtualAdapter((ip, index) => true);
                trial.Answer(RoutingTrial.Personal);
                Equal(safe.ToString(), VirtualQuery(trial, RoutingTrial.Direct, false).ToString());
                Equal("0", trial.Network.Paths[trial.Site]);
            }
        }
    }
}
#endif
