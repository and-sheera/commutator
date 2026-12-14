using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;

namespace Commutator
{
    internal enum DnsFailure
    {
        NoUpstream, Busy, NoResolvers, ResolverIo, InvalidReply, Socket, UpstreamChanged,
        AnswerRejected, Windows, AddressConflict, RouteConflict, AddRoute, RouteNotSelected,
        ResolverRouteNotSelected, AnswerRouteNotSelected, AnswerBlocked, NoIPv6Gateway, ResolverMismatch, IPv6GatewayLookupFailed,
        TunnelAddressUnavailable, DnsRecovered, DnsAlternative, FakeIpAnswer
    }

    internal enum DnsTransport { Udp, Tcp, Tunnel }

    internal sealed partial class DnsDiagnostics
    {
        internal volatile ConnectivityTrace Connectivity;
        private const int Capacity = 32;
        private const int ResolverRouteCapacity = 8;
        private readonly Queue<Entry> failures = new Queue<Entry>();
        private readonly Queue<Entry> resolverRoutes = new Queue<Entry>();
        private readonly RoutingJournal history = new RoutingJournal(36);
        private Entry latest;
        private readonly Dictionary<uint, Statistics> statistics = new Dictionary<uint, Statistics>();

        private sealed class Statistics
        {
#if SINGBOX
            public long Engine, Issued, Refused, NoData, AliasWaits, AliasMaxWait, Recovered;
            public string AliasFailure = "-";
            public bool AwaitingRecovery;
#endif
            public long Queries, Elapsed, Retries, Timeouts, Busy, Joined, Probes;
            public string LastFailure = "-";
            public long Received, Rules, Fallback, Endpoints, A, AAAA, Https, FailedExchanges;
            public int PeakActive, PeakQueued;
            public long Waits, WaitTime, MaxWait, MaxRoute, MaxApply;
            public long Commits, MaxBatch, MaxSave;
            public WeakReference Source;
            public DateTime LastClient;
            public DateTime Updated;
            // Tunnel delegates must not keep an old session alive just for the log.
            public WeakReference Failed;

            public string Describe(uint index)
            {
                var source = Source == null ? null : Source.Target as DnsUpstream;
                return string.Format(CultureInfo.InvariantCulture,
                    "{0:yyyy-MM-dd HH:mm:ss.fff} UTC DnsStats interface={1} queries={2} averageMs={3} retries={4} timeouts={5} busy={6}",
                    Updated, index, Queries, Queries == 0 ? 0 : Elapsed / Queries, Retries, Timeouts, Busy) +
                    " joined=" + Joined + " probes=" + Probes + " received=" + Received + " rule=" + Rules +
                    " fallback=" + Fallback + " endpoints=" + Endpoints + " A=" + A + " AAAA=" + AAAA +
                    " HTTPS=" + Https + " other=" + (Received - A - AAAA - Https) + " failed=" + FailedExchanges + " lastFailure=" + LastFailure +
                    " active=" + (source == null ? 0 : source.Active) + " peakActive=" + PeakActive +
                    " queued=" + (source == null ? 0 : source.Queued) + " peakQueued=" + PeakQueued +
                    " waits=" + Waits + " averageWaitMs=" + (Waits == 0 ? 0 : WaitTime / Waits) + " maxWaitMs=" + MaxWait +
                    " maxRouteMs=" + MaxRoute + " maxApplyMs=" + MaxApply +
                    " commits=" + Commits + " maxBatch=" + MaxBatch + " maxSaveMs=" + MaxSave +
#if SINGBOX
                    " engineQueries=" + Engine + " fakeIssued=" + Issued + " fakeRefused=" + Refused +
                    " fakeNoData=" + NoData + " fakeWaits=" + AliasWaits + " fakeMaxWaitMs=" + AliasMaxWait +
                    " fakeFailure=" + AliasFailure + " fakeRecovered=" + Recovered +
#endif
                    " lastClientUtc=" + (Received == 0 ? "-" : LastClient.ToString("yyyy-MM-dd'T'HH:mm:ss.fff", CultureInfo.InvariantCulture));
            }
        }

        private Statistics Counters(uint index)
        {
            Statistics value;
            if (!statistics.TryGetValue(index, out value))
            {
                if (statistics.Count == Capacity)
                    statistics.Remove(statistics.OrderBy(pair => pair.Value.Updated).First().Key);
                statistics[index] = value = new Statistics();
            }
            value.Updated = DateTime.UtcNow;
            return value;
        }

        internal void RecordCommit(uint index, int count, long elapsed)
        {
            lock (failures)
            {
                var stats = Counters(index);
                stats.Commits++;
                stats.MaxBatch = Math.Max(stats.MaxBatch, count);
                stats.MaxSave = Math.Max(stats.MaxSave, elapsed);
            }
        }

#if SINGBOX
        // A shared adapter cannot identify the winning lane. Keep a separate
        // small breakdown for these cases, keyed by the validated settings ID.
        private readonly Dictionary<Tuple<uint, string>, Statistics> lanes =
            new Dictionary<Tuple<uint, string>, Statistics>();

        private Statistics Lane(DnsSelection selection)
        {
            if (selection.DirectionId == null) return null;
            var key = Tuple.Create(selection.ExpectedIndex, selection.DirectionId);
            Statistics lane;
            if (!lanes.TryGetValue(key, out lane))
            {
                if (lanes.Count >= RoutingDirections.MaxDirections)
                    lanes.Remove(lanes.OrderBy(pair => pair.Value.Updated).First().Key);
                lanes[key] = lane = new Statistics();
            }
            lane.Updated = DateTime.UtcNow;
            return lane;
        }

        private IEnumerable<string> LaneSnapshot()
        {
            foreach (var pair in lanes)
            {
                uint index = pair.Key.Item1;
                string id = pair.Key.Item2;
                if (index != 0 && Identifies(index, id)) continue;
                var s = pair.Value;
                yield return string.Format(CultureInfo.InvariantCulture,
                    "{0:yyyy-MM-dd HH:mm:ss.fff} UTC DnsLane interface={1} lane={2} received={3} fakeIssued={4} " +
                    "fakeRefused={5} fakeFailure={6} fakeRecovered={7} fakeMaxWaitMs={8} engineQueries={9} queries={10}",
                    s.Updated, index, id, s.Received, s.Issued, s.Refused, s.AliasFailure, s.Recovered,
                    s.AliasMaxWait, s.Engine, s.Queries);
            }
        }

        internal void EngineLookup(DnsSelection selection)
        {
            lock (failures)
            {
                Counters(selection.ExpectedIndex).Engine++;
                var lane = Lane(selection);
                if (lane != null) lane.Engine++;
            }
        }

        internal void AliasWait(DnsSelection selection, long elapsed)
        {
            lock (failures)
            {
                var stats = Counters(selection.ExpectedIndex);
                var lane = Lane(selection);
                if (lane != null) lane.AliasMaxWait = Math.Max(lane.AliasMaxWait, elapsed);
                stats.AliasWaits++;
                stats.AliasMaxWait = Math.Max(stats.AliasMaxWait, elapsed);
            }
        }

        internal void AliasResult(DnsSelection selection, bool ipv6, string failure = null)
        {
            lock (failures)
            {
                if (failure != "no-data") VirtualReply(failure == null, ipv6, failure);
                CountAlias(Counters(selection.ExpectedIndex), failure);
                var lane = Lane(selection);
                if (lane != null) CountAlias(lane, failure);
            }
        }

        private static void CountAlias(Statistics stats, string failure)
        {
            if (failure == "no-data") { stats.NoData++; return; }
            if (failure == null)
            {
                stats.Issued++;
                if (stats.AwaitingRecovery) stats.Recovered++;
                stats.AwaitingRecovery = false;
            }
            else
            {
                stats.Refused++;
                stats.AwaitingRecovery = true;
                stats.AliasFailure = failure;
            }
        }
#endif

        public void Received(DnsSelection selection, int type)
        {
            lock (failures)
            {
                var stats = Counters(selection.ExpectedIndex);
                stats.Received++;
#if SINGBOX
                var lane = Lane(selection);
                if (lane != null)
                {
                    lane.Received++;
                    ObserveInterface(selection.ExpectedIndex, selection.DirectionId);
                }
#endif
                stats.LastClient = stats.Updated;
                if (selection.IsEndpoint) stats.Endpoints++;
                else if (selection.IsFallback) stats.Fallback++;
                else if (selection.ExpectedIndex != 0) stats.Rules++;
                if (type == 1) stats.A++;
                if (type == 28) stats.AAAA++;
                if (type == 65) stats.Https++;
            }
        }

        // Sample work after coalescing. A duplicate shares the leader's wait.
        public void ObserveLoad(DnsUpstream source, long? waited = null)
        {
            lock (failures)
            {
                var stats = Counters(source.Index);
                if (stats.Source == null || !ReferenceEquals(stats.Source.Target, source))
                    stats.Source = new WeakReference(source);
                stats.PeakActive = Math.Max(stats.PeakActive, source.Active);
                stats.PeakQueued = Math.Max(stats.PeakQueued, source.Queued);
                if (waited.HasValue)
                {
                    stats.Waits++;
                    stats.WaitTime += waited.Value;
                    stats.MaxWait = Math.Max(stats.MaxWait, waited.Value);
                }
            }
        }

        public void Joined(uint index)
        {
            lock (failures) Counters(index).Joined++;
        }

        public void RecordExchange(DnsSelection selection, long elapsed, int retries, int timeouts, int responseCode, long routeMs, long applyMs)
        {
            lock (failures)
            {
                if (!selection.IsCurrent) return;
                var index = selection.Upstream.Index;
                var stats = Counters(index);
                bool answered = responseCode == 0 || responseCode == 3;
                if (selection.IsProbe) stats.Probes++;
                else
                {
                    stats.Queries++;
#if SINGBOX
                    var lane = Lane(selection);
                    if (lane != null) lane.Queries++;
#endif
                    if (!answered)
                    {
                        stats.FailedExchanges++;
                        stats.LastFailure = responseCode < 0 ? "no-reply" : responseCode.ToString(CultureInfo.InvariantCulture);
                    }
                    stats.Elapsed += elapsed;
                    stats.MaxRoute = Math.Max(stats.MaxRoute, routeMs);
                    stats.MaxApply = Math.Max(stats.MaxApply, applyMs);
                    stats.Retries += retries;
                    stats.Timeouts += timeouts;
                }
                if (answered && stats.Failed != null && ReferenceEquals(stats.Failed.Target, selection.Servers))
                {
                    stats.Failed = null;
                    Record(DnsFailure.DnsRecovered, index);
                }
            }
        }

        // History outlives a settings edit. Once an index has carried more than one
        // direction in this session, old records can only be labelled by index.
        private readonly Dictionary<uint, string> owners = new Dictionary<uint, string>();

        public void ObserveInterface(uint index, string id)
        {
            lock (failures)
            {
                string previous;
                owners[index] = owners.TryGetValue(index, out previous) && previous != id ? null : id;
            }
        }

        public bool Identifies(uint index, string id)
        {
            lock (failures)
            {
                string owner;
                return owners.TryGetValue(index, out owner) && owner == id;
            }
        }

        private sealed class Entry
        {
            public readonly string Text;
            public readonly string Details;
            public string Timing;
            public readonly DateTime First;
            public DateTime Last;
            public long Count = 1;

            public Entry(string text, DateTime now, string details = "")
            {
                Text = text;
                Details = details;
                First = Last = now;
            }

            public override string ToString()
            {
                const string format = "yyyy-MM-dd HH:mm:ss.fff 'UTC'";
                var line = First.ToString(format, CultureInfo.InvariantCulture) + " " + Text;
                return Count == 1 ? line : line + string.Format(CultureInfo.InvariantCulture,
                    " count={0} last={1}", Count, Last.ToString(format, CultureInfo.InvariantCulture));
            }
        }

        public void Record(DnsFailure stage, uint index = 0, long code = 0)
        {
            bool skipped = stage == DnsFailure.NoUpstream || stage == DnsFailure.NoResolvers;
            Record(stage, index, code, skipped ? " socketInterface=none" : "");
        }

        public void RecordBusy(DnsUpstream source, DnsUpstream.Admission reason, long waitMs = 0)
        {
            lock (failures) Counters(source.Index).Busy++;
            Record(DnsFailure.Busy, source.Index, 0, " socketInterface=none queue=" + reason.ToString().ToLowerInvariant(),
                timing: " active=" + source.Active + " queued=" + source.Queued + " waitMs=" + waitMs);
        }

        private static string AddressDetail(IPAddress address)
        {
#if SINGBOX
            return "";
#else
            return " ip=" + address;
#endif
        }

        public void RecordConflict(uint index, IPAddress address, string counts, string sample, bool resolved = false)
        {
            Record(resolved ? DnsFailure.FakeIpAnswer : DnsFailure.AnswerBlocked, index, 0, " reason=conflict family=" +
                (IPPrefix.Host(address).IsIPv6 ? "IPv6" : "IPv4") + counts, AddressDetail(address), sample);
        }

        public void RecordBlocked(uint index, string reason, IPAddress address, string paths)
        {
            Record(DnsFailure.AnswerBlocked, index, 0, " reason=" + reason + " family=" +
                (IPPrefix.Host(address).IsIPv6 ? "IPv6" : "IPv4"), AddressDetail(address) + paths);
        }

        public void RecordResolver(DnsFailure stage, DnsSelection selection, long code, DnsTransport transport, int attempt,
            DnsForwarder.ExchangeProgress progress)
        {
            lock (failures)
            {
                var index = selection.Upstream.Index;
                var resolverIndex = selection.Servers[attempt].Index;
                // Publish the failure and its recovery marker together, even with concurrent replies.
                if ((stage == DnsFailure.Socket || stage == DnsFailure.ResolverIo) && selection.IsCurrent)
                    Counters(index).Failed = new WeakReference(selection.Servers);
                Record(stage, index, code, string.Format(CultureInfo.InvariantCulture,
                    " resolverInterface={0} transport={1} resolver={2}/{3} socketInterface={4}", resolverIndex, transport,
                    attempt + 1, selection.Servers.Length,
                    transport == DnsTransport.Tunnel ? "none" : resolverIndex.ToString(CultureInfo.InvariantCulture)),
                    AddressDetail(selection.Servers[attempt].Address) + " probe=" + selection.IsProbe + progress.Describe(),
                    " attemptBudgetMs=" + progress.Budget + " elapsedMs=" + progress.Clock.ElapsedMilliseconds);
            }
        }

        public void RejectResolver(uint expected, uint candidate)
        {
            Record(DnsFailure.ResolverMismatch, expected, 0, string.Format(CultureInfo.InvariantCulture,
                " candidateInterface={0} socketInterface=none", candidate));
        }

        public void RecordTunnelAddress(uint index, DuplicateAddressDetectionState state)
        {
            Record(DnsFailure.TunnelAddressUnavailable, index, 0, " addressState=" + state);
        }

        public void RecordRoute(DnsFailure stage, uint index, IPAddress address, int minimumPrefix, RouteSelection selected,
            bool? current = null, RouteTableSnapshot snapshot = null)
        {
            Record(stage, index, selected.Code, string.Format(CultureInfo.InvariantCulture,
                " family={0} minimumPrefix={1} selectedInterface={2} selectedPrefix={3}", IPPrefix.Host(address).IsIPv6 ? "IPv6" : "IPv4",
                minimumPrefix, selected.Index, selected.Prefix), AddressDetail(address) +
                (current.HasValue ? " adapterCurrent=" + current.Value : "") +
                (snapshot == null ? "" : " " + DescribeTable(snapshot)));
        }

        public void RecordResolverRouteSnapshot(uint index, byte requestedPrefix, RouteSelection selected, RouteTableSnapshot snapshot)
        {
            RecordResolverRouteEvent(string.Format(CultureInfo.InvariantCulture,
                "ResolverRouteSnapshot interface={0} requestedPrefix={1} selectedInterface={2} selectedPrefix={3} lookupCode={4} ",
                index, requestedPrefix, selected.Index, selected.Prefix, selected.Code) + DescribeTable(snapshot));
        }

        private static string DescribeTable(RouteTableSnapshot snapshot)
        {
            var candidates = snapshot.Candidates.Select(row => string.Format(CultureInfo.InvariantCulture,
                "if={0}/prefix={1}/metric={2}/protocol={3}/validSec={4}/onLink={5}/expectedHop={6}",
                row.Index, row.Prefix, row.Metric, row.Protocol,
                row.ValidLifetime == uint.MaxValue ? "infinite" : row.ValidLifetime.ToString(CultureInfo.InvariantCulture),
                row.OnLink, row.ExpectedNextHop));
            return string.Format(CultureInfo.InvariantCulture,
                "exactRouteCode={0} boundCode={1} boundInterface={2} boundPrefix={3} tableCode={4} matchingRoutes={5} rows=[{6}]",
                snapshot.ExactRouteCode, snapshot.BoundRoute.Code, snapshot.BoundRoute.Index, snapshot.BoundRoute.Prefix,
                snapshot.TableCode, snapshot.MatchingCount, string.Join("; ", candidates));
        }

        public void RecordResolverRouteRecovered(RouteSelection selected)
        {
            RecordResolverRouteEvent(string.Format(CultureInfo.InvariantCulture,
                "ResolverRouteRecovered interface={0} selectedPrefix={1}", selected.Index, selected.Prefix));
        }

        private void RecordResolverRouteEvent(string entry)
        {
            // Socket errors can fill the main queue while the operator opens the log.
            lock (failures)
            {
                if (resolverRoutes.Count == ResolverRouteCapacity)
                    resolverRoutes.Dequeue();
                resolverRoutes.Enqueue(new Entry(entry, DateTime.UtcNow));
            }
        }

        private void Record(DnsFailure stage, uint index, long code, string details, string extended = "", string timing = "")
        {
            // Only the extended report includes structured addresses. Never accept names or packet contents.
            string entry = string.Format(CultureInfo.InvariantCulture, "{0} interface={1} code={2}{3}", stage, index, code, details);
            lock (failures)
            {
                var now = DateTime.UtcNow;
                if (latest != null && entry == latest.Text && extended == latest.Details)
                {
                    latest.Count++;
                    latest.Last = now;
                    // Report the last sample without splitting a burst over millisecond jitter.
                    latest.Timing = timing;
                    return;
                }
                if (failures.Count == Capacity)
                {
                    var removed = failures.Dequeue();
                    history.Append(removed.ToString() + removed.Details + removed.Timing);
                }
                latest = new Entry(entry, now, extended) { Timing = timing };
                failures.Enqueue(latest);
            }
        }

        public string[] Snapshot(bool extended = false)
        {
            lock (failures)
                return (extended ? history.Snapshot() : Array.Empty<string>()).Concat(
                    failures.Concat(resolverRoutes).Select(entry => entry.ToString() + (extended ? entry.Details + entry.Timing : "")))
                    .Concat(statistics.OrderBy(pair => pair.Key).Select(pair => pair.Value.Describe(pair.Key)))
#if FAKEIP
                    .Concat(VirtualSnapshot())
#if SINGBOX
                    .Concat(LaneSnapshot())
#endif
#endif
                    .ToArray();
        }
    }
}
