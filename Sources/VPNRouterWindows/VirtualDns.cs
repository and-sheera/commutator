#if FAKEIP
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        private RoutingPolicy virtualPolicy;
        private Func<IPAddress, uint, bool> confirmVirtual;
        private readonly RoutingCore.VirtualTable[] virtualTables = new RoutingCore.VirtualTable[2];
        private readonly IPPrefix?[] virtualPools = new IPPrefix?[2];

        // Prefer the half outside Xray's adapter range. Never reinterpret an old
        // checkpoint in a different pool, even when the new network overlaps it.
        internal void AttachVirtualAdapter(Func<IPAddress, uint, bool> confirm, params IPPrefix[] attachedNetworks)
        {
            RefreshVirtualAdapter(confirm, () => system is WindowsRoutingSystem
                ? WindowsIPv4.VirtualNetworks(routes).Concat(attachedNetworks).ToArray() : attachedNetworks);
        }

        internal void RefreshVirtualAdapter(Func<IPAddress, uint, bool> confirm, Func<IPPrefix[]> readNetworks,
            Func<IPAddress, bool> verifyAlias = null)
        {
            lock (gate)
            {
                DetachVirtualAdapter();
                if (!policyReady || retired || confirm == null || readNetworks == null || !memory.CanCheckpoint)
                    throw new InvalidOperationException();
                var attachedNetworks = readNetworks();
                if (attachedNetworks == null) throw new InvalidOperationException();
                var occupied = networks.Keys.Concat(attachedNetworks).Select(net => net.ToString()).Concat(
                    bindings.Keys.Concat(endpoints.Keys).Concat(resolvers.Keys).Concat(networkDns)
                        .Select(ip => ip.ToString())).Distinct().ToArray();
                try
                {
                    OpenVirtualTable(0, new[] { "198.19.0.0/16", "198.18.0.0/16" }, occupied, memory.Virtual4);
                    OpenVirtualTable(1, new[] { "fd00:face::/112", "fd01:face::/112" }, occupied, memory.Virtual6);
                    virtualPolicy = policy;
                    confirmVirtual = confirm;
                    confirmAlias = verifyAlias;
                }
                catch { DetachVirtualAdapter(); throw; }
            }
        }

        private void OpenVirtualTable(int family, string[] pools, string[] occupied, string snapshot)
        {
            Dictionary<string, object> info;
            var table = RoutingCore.VirtualTable.Candidate(null, new { pools, occupied, snapshot }, out info);
            if (table == null)
            {
                if (snapshot != "new") throw new OpenVpnSessionException("Не удалось восстановить виртуальные адреса.");
                virtualPools[family] = null;
                return;
            }
            virtualTables[family] = table;
            IPPrefix prefix;
            if (!IPPrefix.TryParse((string)info["pool"], out prefix)) throw new InvalidOperationException();
            virtualPools[family] = prefix;
        }

        private bool VirtualAddress(IPAddress address)
        {
            return virtualPools.Any(pool => pool.HasValue && pool.Value.Contains(address));
        }

        private void DetachVirtualAdapter()
        {
            virtualPolicy = null;
            confirmVirtual = null;
            confirmAlias = null;
            var reader = virtualAdapter;
            if (reader != null) diagnostics.VirtualState("off");
            virtualWorker = null;
            virtualAdapter = null;
            try { CloseVirtualFlows(); }
            finally
            {
                // Preserve pool reservations until the replacement network is checked.
                for (int i = 0; i < virtualTables.Length; i++)
                {
                    if (virtualTables[i] != null) virtualTables[i].Dispose();
                    virtualTables[i] = null;
                }
                try
                {
                    if (withdrawPools != null) withdrawPools();
                    withdrawPools = null;
                }
                finally { if (reader != null) reader.Stop(); }
            }
        }

        private uint VirtualPath(string name, IPAddress real)
        {
            string reason;
            return VirtualPath(name, real, out reason);
        }

        private uint VirtualPath(string name, IPAddress real, out string reason)
        {
            Binding binding;
            reason = "adapter";
            if (system is WindowsRoutingSystem && (virtualAdapter == null || confirmAlias == null)) return 0;
            reason = "binding";
            if (retired || !policyReady || policy != virtualPolicy || protection == null ||
                endpoints.ContainsKey(real) || resolvers.ContainsKey(real) || pendingPaths.Contains(real) ||
                !bindings.TryGetValue(real, out binding) || binding.Conflict == null ||
                binding.Path != AddressPath.Blocked || !binding.Dns.HasLiveName(name)) return 0;
            var ipv6 = IPPrefix.Host(real).IsIPv6;
            var decision = policy.DecisionFor(policy.ForAddress(real, name), ipv6);
            if (decision.Reason != RouteReason.Normal) { reason = decision.Reason.ToString(); return 0; }
            uint index = PathIndex(decision);
            reason = "interface";
            if (index == 0 || !protection.IsCurrentAdapter(index)) return 0;
            if (index == direct.Index && ipv6 && gateway6.Missing) { reason = "noGateway"; return 0; }
            reason = "path";
            return confirmVirtual(real, index) ? index : 0;
        }

        private ulong VirtualTime { get { return (ulong)(system.Now.Ticks / TimeSpan.TicksPerSecond); } }

        internal byte[] VirtualAnswer(DnsSelection selection, DnsServer server, IPAddress real,
            byte[] query, byte[] answer, CancellationToken stop, out Func<DnsSelection, bool> confirm)
        {
            confirm = null;
            lock (gate)
            {
                string reason;
                var result = PrepareVirtualAnswer(selection, server, real, query, answer, stop, out confirm, out reason);
                diagnostics.VirtualReply(result != null, IPPrefix.Host(real).IsIPv6, reason);
                return result;
            }
        }

        private byte[] PrepareVirtualAnswer(DnsSelection selection, DnsServer server, IPAddress real,
            byte[] query, byte[] answer, CancellationToken stop, out Func<DnsSelection, bool> confirm,
            out string reason)
        {
            confirm = null;
            int family = IPPrefix.Host(real).IsIPv6 ? 1 : 0;
            var previous = virtualTables[family];
            reason = "noPool";
            if (previous == null) return null;
            reason = "selection";
            if (selection.IsEndpoint || selection.IsProbe || !CanQuery(selection, server)) return null;
            if (VirtualPath(selection.Name, real, out reason) == 0) return null;
            reason = "candidate";
            Dictionary<string, object> result;
            var candidate = RoutingCore.VirtualTable.Candidate(previous, new {
                now = VirtualTime, name = selection.Name, real = real.ToString(),
                query = Convert.ToBase64String(query), message = Convert.ToBase64String(answer)
            }, out result);
            if (candidate == null) return null;
            try
            {
                reason = "alias";
                var reply = Convert.FromBase64String((string)result["answer"]);
                var aliases = DnsQuestion.Read(query).Answers(reply).ToArray();
                if (aliases.Length == 0 || (confirmAlias != null && !aliases.All(confirmAlias))) return null;
                var snapshot = (string)result["snapshot"];
                string old = family == 1 ? memory.Virtual6 : memory.Virtual4;
                if (family == 1) memory.Virtual6 = snapshot;
                else memory.Virtual4 = snapshot;
                reason = "checkpoint";
                bool saved = false;
                try { memory.Save(); saved = true; }
                finally
                {
                    if (!saved)
                    {
                        if (family == 1) memory.Virtual6 = old;
                        else memory.Virtual4 = old;
                    }
                }
                virtualTables[family] = candidate;
                candidate = null;
                previous.Dispose();
                var table = virtualTables[family];
                ulong expires = Convert.ToUInt64(result["expires"]);
                confirm = waiting =>
                {
                    lock (gate)
                        return !stop.IsCancellationRequested && table == virtualTables[family] && VirtualTime < expires &&
                            waiting.Name == selection.Name && CanQuery(waiting, server) && VirtualPath(waiting.Name, real) != 0 &&
                            (confirmAlias == null || aliases.All(confirmAlias));
                };
                reason = "recheck";
                if (!confirm(selection)) return null;
                AnswerPath evidence;
                var observations = bindings[real].Queries;
                if (observations != null && observations.TryGetValue(selection.Name, out evidence))
                    evidence.Accepted = true;
                return reply;
            }
            catch (OpenVpnSessionException) { return null; }
            finally { if (candidate != null) candidate.Dispose(); }
        }

        private VirtualTarget VirtualDestination(byte[] packet)
        {
            if (packet.Length == 0 || !policyReady || policy != virtualPolicy) return null;
            var table = virtualTables[packet[0] >> 4 == 6 ? 1 : 0];
            if (table == null) return null;
            var target = table.Lookup(packet, VirtualTime);
            // The virtual transport is never a second DNS forwarder.
            if (target == null || (int)target["port"] == 53) return null;
            var client = IPAddress.Parse((string)target["source"]);
            if (!VirtualSource(client) || IPv4LinkLocal.Contains(client)) return null;
            var alias = IPAddress.Parse((string)target["virtual"]);
            if (confirmAlias != null && !confirmAlias(alias)) return null;
            var real = IPAddress.Parse((string)target["real"]);
            var name = (string)target["name"];
            var index = VirtualPath(name, real);
            if (index == 0) return null;
            return new VirtualTarget(name, index, (bool)target["tcp"],
                new IPEndPoint(client, (int)target["source_port"]),
                new IPEndPoint(alias, (int)target["port"]),
                new IPEndPoint(real, (int)target["port"]));
        }

        internal uint VirtualPacket(byte[] packet, Func<IPEndPoint, bool, uint, bool> confirmSocket)
        {
            lock (gate)
            {
                var target = VirtualDestination(packet);
                return target != null && confirmSocket(target.Remote, target.Tcp, target.Index) ? target.Index : 0;
            }
        }
    }
}
#endif
