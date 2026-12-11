using System;
using System.Collections.Generic;
using System.Globalization;

namespace Commutator
{
    internal enum DnsFailure
    {
        NoUpstream, Busy, NoResolvers, ResolverIo, InvalidReply, Socket, UpstreamChanged,
        AnswerRejected, Windows, AddressConflict, RouteConflict, AddRoute, RouteNotSelected,
        ResolverRouteNotSelected, AnswerRouteNotSelected, AnswerBlocked, NoIPv6Gateway
    }

    internal enum DnsTransport { Udp, Tcp, Tunnel }

    internal sealed class DnsDiagnostics
    {
        private const int Capacity = 32;
        private readonly Queue<Entry> failures = new Queue<Entry>();
        private Entry latest;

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
            Record(stage, index, code, "");
        }

        public void RecordResolver(DnsFailure stage, uint index, long code, uint resolverIndex,
            DnsTransport transport, int attempt, int servers)
        {
            Record(stage, index, code, string.Format(CultureInfo.InvariantCulture,
                " resolverInterface={0} transport={1} resolver={2}/{3}", resolverIndex, transport, attempt, servers));
        }

        public void RecordRoute(DnsFailure stage, uint index, bool ipv6, int minimumPrefix, RouteSelection selected)
        {
            Record(stage, index, selected.Code, string.Format(CultureInfo.InvariantCulture,
                " family={0} minimumPrefix={1} selectedInterface={2} selectedPrefix={3}", ipv6 ? "IPv6" : "IPv4",
                minimumPrefix, selected.Index, selected.Prefix));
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
                return Array.ConvertAll(failures.ToArray(), entry => entry.ToString());
        }
    }
}
