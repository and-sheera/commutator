#if FAKEIP
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Commutator
{
    internal sealed partial class DnsDiagnostics
    {
        private string virtualState = "off";
        private int generation;
        private long issued, tcpOpened, udpOpened, refused, sent, received, failed;
        private string[] tcpDetails = new string[0];

        internal void BeginVirtualPolicy()
        {
            lock (failures)
            {
                generation++;
                issued = tcpOpened = udpOpened = refused = sent = received = failed = 0;
                tcpDetails = new string[0];
                virtualState = "off";
            }
        }

        internal void VirtualState(string state) { lock (failures) virtualState = state; }
        internal void VirtualReply(bool success) { lock (failures) { if (success) issued++; else refused++; } }
        internal void VirtualOpened(bool tcp) { lock (failures) { if (tcp) tcpOpened++; else udpOpened++; } }

        internal void VirtualConnectFailed() { lock (failures) failed++; }
        internal void VirtualTraffic(int up, int down) { lock (failures) { sent += up; received += down; } }

        internal void PublishTcp(IEnumerable<TcpTotals> totals, DateTime now)
        {
            lock (failures)
                tcpDetails = totals.OrderBy(t => t.Index).SelectMany(t => t.Lines(generation, now)).ToArray();
        }

        private IEnumerable<string> VirtualSnapshot()
        {
            if (generation == 0) return new string[0];
            var status = string.Format(CultureInfo.InvariantCulture,
                "{0:yyyy-MM-dd HH:mm:ss.fff} UTC FakeIpStats generation={1} state={2} issued={3} refused={4} tcp={5} udp={6} " +
                "connectFailed={7} sentBytes={8} receivedBytes={9}",
                DateTime.UtcNow, generation, virtualState, issued, refused, tcpOpened, udpOpened, failed, sent, received);
            return new[] { status }.Concat(tcpDetails);
        }
    }

    internal sealed class TcpTotals
    {
        public readonly uint Index;
        public readonly HashSet<IPAddress> Unique = new HashSet<IPAddress>();
        public long Count, Other, Unknown, NetworkOther, DnsMismatch, Initial, InitialMismatch, NewMismatch,
            Match, Uncertain, UserNetwork, OpenVpn, Domain, Fallback, Ambiguous, Missing, Expired, Restored,
            NoQuery, NoReply, Engine, Virtual;

        public TcpTotals(uint index) { Index = index; }

        public IEnumerable<string> Lines(int generation, DateTime now)
        {
            string stamp = now.ToString("yyyy-MM-dd HH:mm:ss.fff 'UTC' ", CultureInfo.InvariantCulture);
            yield return stamp + string.Format(CultureInfo.InvariantCulture,
                "TcpStats interface={0} connections={1} unique={2} dnsOther={3} dnsUnknown={4} generation={5}",
                Index, Count, Unique.Count, Other, Unknown, generation);
            yield return stamp + string.Format(CultureInfo.InvariantCulture,
                "TcpPaths interface={0} generation={1} network={2} openvpn={3} domain={4} fallback={5} " +
                "matched={6} initial={7} initialMismatch={8} newMismatch={9} uncertain={10} " +
                "otherNetwork={11} otherUnexplained={12} dnsMismatch={13} ambiguous={14} missing={15} " +
                "expired={16} restored={17} noQuery={18} noReply={19} engine={20} fakeIp={21}",
                Index, generation, UserNetwork, OpenVpn, Domain, Fallback, Match, Initial, InitialMismatch,
                NewMismatch, Uncertain, NetworkOther, Other - NetworkOther, DnsMismatch, Ambiguous,
                Missing, Expired, Restored, NoQuery, NoReply, Engine, Virtual);
        }
    }

    internal sealed partial class SplitRoutingSession
    {
        private sealed class ReplyEvidence
        {
            internal uint Resolver;
            internal bool Delivered;
        }

        private readonly Dictionary<uint, TcpTotals> tcpTotals = new Dictionary<uint, TcpTotals>();
        private HashSet<Tuple<IPEndPoint, IPEndPoint>> previousTcp;

        private void BeginTcpGeneration()
        {
            diagnostics.BeginVirtualPolicy();
            previousTcp = null;
            tcpTotals.Clear();
            foreach (var binding in bindings.Values) binding.Observed = null;
        }

        // Reuse the maintenance scan for retention. Counting only established
        // tuples avoids treating SYN retries and TIME_WAIT as new connections.
        private ICollection<IPAddress> SampleTcp(DateTime now)
        {
            if (!(system is WindowsRoutingSystem)) return system.OpenConnections();
            try
            {
                var rows = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections();
                var adapters = SystemTraffic.Adapters().ToArray();
                var indices = new Dictionary<IPAddress, uint>();
                foreach (var adapter in adapters)
                foreach (var address in adapter.Addresses)
                {
                    if (indices.ContainsKey(address)) { indices[address] = 0; continue; }
                    var face = SystemTraffic.InterfaceOf(address, new[] { adapter });
                    indices[address] = face == null ? 0 : face.Index;
                }
                ObserveTcp(rows.Where(r => r.State == TcpState.Established)
                    .Select(r => Tuple.Create(r.LocalEndPoint, r.RemoteEndPoint)), indices, now);
                return rows.Where(r => r.State != TcpState.Closed && r.State != TcpState.TimeWait &&
                    r.State != TcpState.DeleteTcb).Select(r => r.RemoteEndPoint.Address).ToArray();
            }
            catch (NetworkInformationException) { return null; }
        }

        internal void ObserveTcp(IEnumerable<Tuple<IPEndPoint, IPEndPoint>> rows,
            IDictionary<IPAddress, uint> indices, DateTime now)
        {
            lock (gate)
            {
                if (!policyReady || retired) return;
                var current = new HashSet<Tuple<IPEndPoint, IPEndPoint>>();
                foreach (var row in rows)
                {
                    uint index;
                    var address = row.Item2.Address;
                    // Count the proxy's physical leg once. The client's alias
                    // and the original shared address describe the same stream.
                    if (!IsUnicast(address) || VirtualAddress(address) || !indices.TryGetValue(row.Item1.Address, out index) ||
                        index == 0 || !current.Add(row) || (previousTcp != null && previousTcp.Contains(row))) continue;
                    TcpTotals total;
                    if (!tcpTotals.TryGetValue(index, out total)) tcpTotals[index] = total = new TcpTotals(index);
                    CountTcp(total, row.Item1, row.Item2, previousTcp == null);
                }
                previousTcp = current;
                diagnostics.PublishTcp(tcpTotals.Values, now);
            }
        }

        private void CountTcp(TcpTotals total, IPEndPoint local, IPEndPoint remote, bool initial)
        {
            total.Count++;
            total.Unique.Add(remote.Address);
            if (initial) total.Initial++;
            Binding binding;
            bindings.TryGetValue(remote.Address, out binding);
            var flow = virtualFlows.FirstOrDefault(f => f.MatchesTcp(local, remote));
            var names = binding == null ? new string[0] : binding.Dns.ConflictSample();
            string name = flow != null ? flow.Site : names.Length == 1 ? names[0] : null;
            bool ambiguous = flow == null && names.Length > 1;
            if (flow != null) total.Virtual++;

            string rule = policy.ObservedRule(remote.Address, name);
            bool network = rule == "network" || rule == "openvpn";
            bool infrastructure = endpoints.ContainsKey(remote.Address) || resolvers.ContainsKey(remote.Address);
            uint expected = 0;
            if (!ambiguous && !infrastructure)
            {
                if (rule == "network") total.UserNetwork++;
                else if (rule == "openvpn") total.OpenVpn++;
                else if (rule == "domain") total.Domain++;
                else total.Fallback++;
                // A missing name cannot prove a fallback decision for a
                // pre-existing connection. An explicit prefix is still evidence.
                if (network || name != null)
                    expected = PathIndex(policy.DecisionFor(policy.ForAddress(remote.Address, name),
                        remote.AddressFamily == AddressFamily.InterNetworkV6));
            }
            if (expected == 0) total.Uncertain++;
            else if (expected == total.Index) total.Match++;
            else if (initial) total.InitialMismatch++;
            else total.NewMismatch++;

            ReplyEvidence evidence;
            if (ambiguous) total.Ambiguous++;
            else if (name == null)
            {
                if (binding != null && !binding.Dns.IsEmpty) total.Expired++;
                else total.Missing++;
            }
            else if (binding == null || binding.Observed == null || !binding.Observed.TryGetValue(name, out evidence))
            {
                if (binding != null && binding.Restored) total.Restored++;
                else total.NoQuery++;
            }
            else if (!evidence.Delivered) total.NoReply++;
            else if (evidence.Resolver == 0) total.Engine++;
            else
            {
                var planned = SelectUpstream(name);
                bool samePlan = planned != null && planned.Index == evidence.Resolver;
                if (planned != null && !samePlan) total.DnsMismatch++;
                if (evidence.Resolver != total.Index)
                {
                    total.Other++;
                    if (network && expected == total.Index && samePlan) total.NetworkOther++;
                }
                return;
            }
            total.Unknown++;
        }
    }
}
#endif
