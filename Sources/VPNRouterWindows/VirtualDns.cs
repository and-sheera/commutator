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
        private object virtualEpoch;
#if !SINGBOX
        private static readonly IPPrefix[] LocalDestinations = {
            new IPPrefix(IPAddress.Parse("10.0.0.0"), 8),
            new IPPrefix(IPAddress.Parse("172.16.0.0"), 12),
            new IPPrefix(IPAddress.Parse("192.168.0.0"), 16),
            new IPPrefix(IPAddress.Parse("100.64.0.0"), 10),
            new IPPrefix(IPAddress.Parse("fc00::"), 7)
        };

#endif
        // Infrastructure addresses keep the ordinary routing checks.
        // Application DNS cannot authorize a resolver or an endpoint as a relay.
        private bool NeedsVirtualAddress(IPAddress address)
        {
            return !endpoints.ContainsKey(address) && !resolvers.ContainsKey(address) &&
#if SINGBOX
                !networkDns.Contains(address);
#else
                !networkDns.Contains(address) && !LocalDestinations.Any(prefix => prefix.Contains(address));
#endif
        }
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
                    OpenVirtualTable(0, new[] { "198.19.0.0/16", "198.18.0.0/16" }, occupied);
                    OpenVirtualTable(1, new[] { "fd00:face::/112", "fd01:face::/112" }, occupied);
                    virtualEpoch = new object();
                    virtualPolicy = policy;
                    confirmVirtual = confirm;
                    confirmAlias = verifyAlias;
                }
                catch { DetachVirtualAdapter(); throw; }
            }
        }

        private void OpenVirtualTable(int family, string[] pools, string[] occupied)
        {
#if SINGBOX
            // The core only checks pool collisions. sing-box owns all leases.
            string snapshot = "new";
#else
            string snapshot = family == 0 ? memory.Virtual4 : memory.Virtual6;
#endif
            Dictionary<string, object> info;
            var table = RoutingCore.VirtualTable.Candidate(null, new { pools, occupied, snapshot }, out info);
            if (table == null)
            {
#if SINGBOX
                if (memory.Leases[family].Length != 3)
#else
                if (snapshot != "new")
#endif
                    throw new OpenVpnSessionException("Не удалось восстановить виртуальные адреса.");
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
            virtualEpoch = null;
            virtualPolicy = null;
            confirmVirtual = null;
            confirmAlias = null;
            var reader = virtualAdapter;
            if (reader != null) diagnostics.VirtualState("off");
            virtualWorker = null;
            virtualAdapter = null;
#if !SINGBOX
            try { CloseVirtualFlows(); }
            finally
#endif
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

        private bool IsVirtualClaim(IPAddress address)
        {
            Binding binding;
            return bindings.TryGetValue(address, out binding) && binding.Dns.HasLiveNames &&
                NeedsVirtualAddress(address);
        }

        // A split tunnel may have no default route. A name rule needs the same
        // host route as ordinary routing, while WFP keeps the real IP closed.
        private ManagedRoute? VirtualTunnelRoute(IPAddress address, string name)
        {
            bool ipv6 = IPPrefix.Host(address).IsIPv6;
            var decision = policy.DecisionFor(policy.ForAddress(address, name), ipv6);
            if (decision.Reason != RouteReason.Normal) return null;
            uint index = PathIndex(decision);
            if (index == 0 || index == direct.Index || index == (ipv6 ? fallbackIndex6 : fallbackIndex)) return null;
            ManagedRoute route;
            if (!TryRoute(address, index, IPPrefix.HostPrefix(address), out route)) return null;
            return route;
        }

        private IEnumerable<ManagedRoute> VirtualTunnelRoutes(IPAddress address)
        {
            if (!IsVirtualClaim(address)) yield break;
            foreach (var name in bindings[address].Dns.LiveNames)
            {
                var route = VirtualTunnelRoute(address, name);
                if (route.HasValue) yield return route.Value;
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
                !bindings.TryGetValue(real, out binding) || !NeedsVirtualAddress(real) ||
                binding.Path != AddressPath.Blocked || !binding.Dns.HasLiveName(name)) return 0;
            var ipv6 = IPPrefix.Host(real).IsIPv6;
            var decision = policy.DecisionFor(policy.ForAddress(real, name), ipv6);
            if (decision.Reason != RouteReason.Normal
#if SINGBOX
                && !(decision.Reason == RouteReason.Outage && decision.Profile == RoutingDirections.Direct)
#endif
                ) { reason = decision.Reason.ToString(); return 0; }
            uint index = PathIndex(decision);
            reason = "interface";
            if (index == 0 || !protection.IsCurrentAdapter(index)) return 0;
            if (index == direct.Index && ipv6 && gateway6.Missing) { reason = "noGateway"; return 0; }
            reason = "path";
            return confirmVirtual(real, index) ? index : 0;
        }

        private ulong VirtualTime { get { return (ulong)(system.Now.Ticks / TimeSpan.TicksPerSecond); } }

#if !SINGBOX
        // Stage both families against immutable handles. Only the last snapshot
        // per family is persisted, together with the real claims in this batch.
        private void CommitVirtualBatch(IList<PendingAnswer> items, HashSet<IPAddress> affected,
            DnsUpstream upstream, int accepted)
        {
            var next = new RoutingCore.VirtualTable[2];
            string old4 = memory.Virtual4, old6 = memory.Virtual6;
            bool committed = false;
            try
            {
                foreach (var group in items.Where(item => item.Virtual && item.Rejected == null &&
                    !item.Stop.IsCancellationRequested).GroupBy(item => item.Progress.Question.QueryType == 28))
                {
                    bool ipv6 = group.Key;
                    var batch = group.Where(item => !SuppressUnavailableFamily(item, ipv6)).ToArray();
                    if (batch.Length == 0) continue;
                    string refusal = StageVirtualAnswers(batch, ipv6, next);
                    if (refusal != null)
                        foreach (var item in batch)
                            if (item.Rejected == null) RejectVirtual(item, ipv6, refusal);
                }
                var timer = System.Diagnostics.Stopwatch.StartNew();
                SaveBindings();
                committed = true;
                diagnostics.RecordCommit(upstream.Index, accepted, timer.ElapsedMilliseconds);
                for (int i = 0; i < next.Length; i++)
                {
                    if (next[i] == null) continue;
                    var old = virtualTables[i];
                    virtualTables[i] = next[i];
                    next[i] = null;
                    old.Dispose();
                }
                if (ApplyPaths(false, affected)) UpdateResolvers();
                // Another name can require an additional tunnel even if the
                // application block did not change. Do not close the first flow.
                var required = new HashSet<ManagedRoute>();
                foreach (var item in items)
                {
                    if (!item.Virtual || item.Rejected != null || item.Stop.IsCancellationRequested) continue;
                    foreach (var address in item.Addresses)
                    {
                        if (bindings[address].Path != AddressPath.Blocked || pendingPaths.Contains(address)) continue;
                        var route = VirtualTunnelRoute(address, item.Selection.Name);
                        if (route.HasValue) required.Add(route.Value);
                    }
                }
                foreach (var route in required) CheckRoute(route);
            }
            finally
            {
                if (!committed)
                {
                    memory.Virtual4 = old4;
                    memory.Virtual6 = old6;
                    foreach (var item in items)
                        if (item.Virtual && item.Rejected == null)
                            diagnostics.VirtualReply(false, item.Progress.Question.QueryType == 28, "checkpoint");
                }
                foreach (var table in next) if (table != null) table.Dispose();
            }
        }

        private void RejectVirtual(PendingAnswer item, bool ipv6, string reason)
        {
            diagnostics.VirtualReply(false, ipv6, reason);
            item.Rejected = new DnsAnswerBlockedException(RouteNotSelected);
        }

        private bool SuppressUnavailableFamily(PendingAnswer item, bool ipv6)
        {
            // Let dual-stack clients use A without falling back to another direction.
            if (!ipv6 || !item.Addresses.All(real =>
            {
                var decision = policy.DecisionFor(policy.ForAddress(real, item.Selection.Name), true);
                return decision.Reason == RouteReason.NoIPv6 ||
                    (decision.Reason == RouteReason.Normal && PathIndex(decision) == direct.Index && gateway6.Missing);
            })) return false;
            var epoch = virtualEpoch;
            var progress = item.Progress;
            progress.VirtualResponse = progress.Question.NoData(progress.Query);
            progress.ConfirmVirtual = waiting =>
            {
                lock (gate) return epoch == virtualEpoch && CanQuery(waiting, item.Server) ? null : "recheck";
            };
            return true;
        }

        private string StageVirtualAnswers(PendingAnswer[] batch, bool ipv6, RoutingCore.VirtualTable[] staged)
        {
            if (virtualEpoch == null || policy != virtualPolicy || retired || !policyReady) return "adapter";
            int family = ipv6 ? 1 : 0;
            var previous = virtualTables[family];
            if (previous == null) return "noPool";
            var answers = batch.Select(item => new {
                name = item.Selection.Name, real = item.Addresses.Select(ip => ip.ToString()).ToArray(),
                query = Convert.ToBase64String(item.Progress.Query), message = Convert.ToBase64String(item.Progress.Message)
            }).ToArray();
            Dictionary<string, object> result;
            var candidate = RoutingCore.VirtualTable.Candidate(previous, new { now = VirtualTime, answers }, out result);
            if (candidate == null) return "candidate";
            try
            {
                var replies = (object[])result["replies"];
                if (replies.Length != batch.Length) return "candidate";
                for (int i = 0; i < batch.Length; i++)
                {
                    var reply = (Dictionary<string, object>)replies[i];
                    if (reply == null) RejectVirtual(batch[i], ipv6, "candidate");
                    else if (!PrepareVirtualReply(batch[i], family, reply)) return "alias";
                }
                var snapshot = (string)result["snapshot"];
                if (ipv6) memory.Virtual6 = snapshot;
                else memory.Virtual4 = snapshot;
                staged[family] = candidate;
                candidate = null;
                return null;
            }
            finally { if (candidate != null) candidate.Dispose(); }
        }

        private bool PrepareVirtualReply(PendingAnswer item, int family, Dictionary<string, object> result)
        {
            var progress = item.Progress;
            var epoch = virtualEpoch;
            var reply = Convert.FromBase64String((string)result["answer"]);
            var aliases = progress.Question.Answers(reply).Distinct().ToArray();
            var pool = virtualPools[family];
            if (!pool.HasValue || aliases.Length != item.Addresses.Length ||
                aliases.Any(ip => !pool.Value.Contains(ip) || pool.Value.Address.Equals(ip)) ||
                (confirmAlias != null && !aliases.All(confirmAlias))) return false;
            ulong expires = Convert.ToUInt64(result["expires"]);
            progress.VirtualResponse = reply;
            // Another batch can advance the table before a coalesced waiter runs.
            // Aliases never change owner within an adapter epoch.
            progress.ConfirmVirtual = waiting =>
            {
                lock (gate)
                {
                    if (epoch != virtualEpoch || VirtualTime >= expires || waiting.Name != item.Selection.Name ||
                        !CanQuery(waiting, item.Server)) return "recheck";
                    if (confirmAlias != null && !aliases.All(confirmAlias)) return "alias";
                    foreach (var real in item.Addresses)
                    {
                        string reason;
                        if (VirtualPath(waiting.Name, real, out reason) == 0) return reason;
                    }
                    return null;
                }
            };
            return true;
        }

        private void ConfirmVirtualAnswer(PendingAnswer item, DateTime now)
        {
            bool ipv6 = item.Progress.Question.QueryType == 28;
            bool empty = DnsQuestion.ReadUInt16(item.Progress.VirtualResponse, 6) == 0;
            string reason = item.Progress.ConfirmVirtual(item.Selection);
            if (reason != null)
            {
                RejectVirtual(item, ipv6, reason);
                return;
            }
            if (empty) return;
            item.Evidence.Accepted = true;
            diagnostics.VirtualReply(true, ipv6, null);
            if (item.Addresses.Any(ip => bindings[ip].Conflict != null))
                CheckConflicts(item.Selection.Upstream.Index, item.Addresses, now, true);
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
#endif
    }
}
#endif
