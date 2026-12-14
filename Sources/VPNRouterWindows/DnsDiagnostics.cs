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
        TunnelAddressUnavailable, DnsAlternative
    }

    internal enum DnsTransport { Udp, Tcp, Tunnel }

    internal sealed partial class DnsDiagnostics
    {
        private const int Capacity = 32;
        private const int ResolverRouteCapacity = 8;
        private readonly Queue<Entry> failures = new Queue<Entry>();
        private readonly Queue<Entry> resolverRoutes = new Queue<Entry>();
        private Entry latest;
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
            public readonly DateTime First;
            public DateTime Last;
            public long Count = 1;

            public Entry(string text, DateTime now)
            {
                Text = text;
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
            bool skipped = stage == DnsFailure.NoUpstream || stage == DnsFailure.NoResolvers || stage == DnsFailure.Busy;
            Record(stage, index, code, skipped ? " socketInterface=none" : "");
        }

        public void RecordConflict(uint index, IPAddress address, string counts, string sample)
        {
            Record(DnsFailure.AnswerBlocked, index, 0, " reason=conflict family=" +
                (IPPrefix.Host(address).IsIPv6 ? "IPv6" : "IPv4") + counts + sample);
        }

        public void RecordResolver(DnsFailure stage, uint index, long code, uint resolverIndex,
            DnsTransport transport, int attempt, int servers)
        {
            Record(stage, index, code, string.Format(CultureInfo.InvariantCulture,
                " resolverInterface={0} transport={1} resolver={2}/{3} socketInterface={4}", resolverIndex, transport,
                attempt, servers, transport == DnsTransport.Tunnel ? "none" : resolverIndex.ToString(CultureInfo.InvariantCulture)));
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

        public void RecordRoute(DnsFailure stage, uint index, bool ipv6, int minimumPrefix, RouteSelection selected)
        {
            Record(stage, index, selected.Code, string.Format(CultureInfo.InvariantCulture,
                " family={0} minimumPrefix={1} selectedInterface={2} selectedPrefix={3}", ipv6 ? "IPv6" : "IPv4",
                minimumPrefix, selected.Index, selected.Prefix));
        }

        public void RecordResolverRouteSnapshot(uint index, byte requestedPrefix, RouteSelection selected, RouteTableSnapshot snapshot)
        {
            var candidates = snapshot.Candidates.Select(row => string.Format(CultureInfo.InvariantCulture,
                "if={0}/prefix={1}/metric={2}/protocol={3}/validSec={4}/onLink={5}/expectedHop={6}",
                row.Index, row.Prefix, row.Metric, row.Protocol,
                row.ValidLifetime == uint.MaxValue ? "infinite" : row.ValidLifetime.ToString(CultureInfo.InvariantCulture),
                row.OnLink, row.ExpectedNextHop));
            RecordResolverRouteEvent(string.Format(CultureInfo.InvariantCulture,
                "ResolverRouteSnapshot interface={0} requestedPrefix={1} selectedInterface={2} selectedPrefix={3} lookupCode={4} " +
                "exactRouteCode={5} boundCode={6} boundInterface={7} boundPrefix={8} tableCode={9} matchingRoutes={10} rows=[{11}]",
                index, requestedPrefix, selected.Index, selected.Prefix, selected.Code,
                snapshot.ExactRouteCode, snapshot.BoundRoute.Code, snapshot.BoundRoute.Index, snapshot.BoundRoute.Prefix,
                snapshot.TableCode, snapshot.MatchingCount, string.Join("; ", candidates)));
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

        private void Record(DnsFailure stage, uint index, long code, string details)
        {
            // Only stage identifiers, timestamps and non-address metadata can reach the operator's report.
            string entry = string.Format(CultureInfo.InvariantCulture, "{0} interface={1} code={2}{3}", stage, index, code, details);
            lock (failures)
            {
                var now = DateTime.UtcNow;
                if (latest != null && entry == latest.Text)
                {
                    latest.Count++;
                    latest.Last = now;
                    return;
                }
                if (failures.Count == Capacity)
                    failures.Dequeue();
                latest = new Entry(entry, now);
                failures.Enqueue(latest);
            }
        }

        public string[] Snapshot()
        {
            lock (failures)
                return failures.Concat(resolverRoutes).Select(entry => entry.ToString())
#if FAKEIP
                    .Concat(VirtualSnapshot())
#endif
                    .ToArray();
        }
    }
}
