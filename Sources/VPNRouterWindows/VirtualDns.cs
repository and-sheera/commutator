#if FAKEIP_TEST
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;

namespace Commutator
{
    // Compiled only into the offline harness. No privileged socket or packet injection.
    internal sealed partial class SplitRoutingSession
    {
        private RoutingPolicy virtualPolicy;
        private Func<IPAddress, uint, bool> confirmVirtual;

        internal void AttachVirtualAdapter(Func<IPAddress, uint, bool> confirm)
        {
            lock (gate)
            {
                if (!policyReady || virtualPolicy != null) throw new InvalidOperationException();
                virtualPolicy = policy;
                confirmVirtual = confirm;
            }
        }

        private uint VirtualPath(string name, IPAddress real)
        {
            Binding binding;
            if (retired || !policyReady || policy != virtualPolicy || protection == null || !memory.CanCheckpoint ||
                endpoints.ContainsKey(real) || resolvers.ContainsKey(real) || pendingPaths.Contains(real) ||
                !bindings.TryGetValue(real, out binding) || binding.Conflict == null ||
                binding.Path != AddressPath.Blocked || !binding.Dns.HasLiveName(name)) return 0;
            var ipv6 = IPPrefix.Host(real).IsIPv6;
            var decision = policy.DecisionFor(policy.ForAddress(real, name), ipv6);
            if (decision.Reason != RouteReason.Normal) return 0;
            uint index = PathIndex(decision);
            if (index == 0 || !protection.IsCurrentAdapter(index) ||
                (index == direct.Index && ipv6 && gateway6.Missing)) return 0;
            return confirmVirtual(real, index) ? index : 0;
        }

        // A live adapter needs a lookup that does not copy the entire table.
        private Dictionary<string, object> VirtualCall(bool ipv6, byte[] message,
            byte[] query = null, string name = null, IPAddress real = null)
        {
            string snapshot = ipv6 ? memory.Virtual6 : memory.Virtual4;
            if (snapshot == "new" && query == null) return null;
            return (Dictionary<string, object>)RoutingCore.Call(query == null ? "fakeip_packet" : "fakeip_answer",
                new {
                    pool = ipv6 ? "fd00:face::/112" : "198.18.0.0/16",
                    occupied = networks.Keys.Select(net => net.ToString()).Concat(
                        bindings.Keys.Concat(endpoints.Keys).Concat(resolvers.Keys).Select(ip => ip.ToString())).ToArray(),
                    now = system.Now.Ticks / TimeSpan.TicksPerSecond, snapshot, name,
                    message = Convert.ToBase64String(message),
                    query = query == null ? null : Convert.ToBase64String(query),
                    real = real == null ? null : real.ToString()
                });
        }

        internal byte[] VirtualAnswer(DnsSelection selection, DnsServer server, IPAddress real,
            byte[] query, byte[] answer, CancellationToken stop)
        {
            lock (gate)
            {
                if (selection.IsEndpoint || selection.IsProbe || !CanQuery(selection, server) ||
                    VirtualPath(selection.Name, real) == 0) return null;
                try
                {
                    bool ipv6 = IPPrefix.Host(real).IsIPv6;
                    var candidate = VirtualCall(ipv6, answer, query, selection.Name, real);
                    var reply = Convert.FromBase64String((string)candidate["answer"]);
                    string previous = ipv6 ? memory.Virtual6 : memory.Virtual4;
                    string next = (string)candidate["snapshot"];
                    if (ipv6) memory.Virtual6 = next;
                    else memory.Virtual4 = next;
                    // AcceptAnswers already committed the real-address block. A failed
                    // virtual commit must preserve that block and all previous leases.
                    try { memory.Save(); }
                    catch
                    {
                        if (ipv6) memory.Virtual6 = previous;
                        else memory.Virtual4 = previous;
                        throw;
                    }
                    return !stop.IsCancellationRequested && CanQuery(selection, server) &&
                        VirtualPath(selection.Name, real) != 0 ? reply : null;
                }
                catch (OpenVpnSessionException) { return null; }
            }
        }

        internal uint VirtualPacket(byte[] packet, Func<IPEndPoint, bool, uint, bool> confirmSocket)
        {
            lock (gate)
            {
                if (packet.Length == 0 || !policyReady || policy != virtualPolicy) return 0;
                try
                {
                    var target = VirtualCall(packet[0] >> 4 == 6, packet);
                    if (target == null) return 0;
                    var real = IPAddress.Parse((string)target["real"]);
                    var index = VirtualPath((string)target["name"], real);
                    if (index == 0) return 0;
                    var remote = new IPEndPoint(real, (int)target["port"]);
                    return confirmSocket(remote, (bool)target["tcp"], index) ? index : 0;
                }
                catch (OpenVpnSessionException) { return 0; }
            }
        }
    }
}
#endif
