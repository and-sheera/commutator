using System;
using System.Collections.Generic;
using System.Globalization;

namespace Commutator
{
    internal enum DnsFailure
    {
        NoUpstream, Busy, NoResolvers, ResolverIo, InvalidReply, Socket, UpstreamChanged,
        AnswerRejected, Windows, AddressConflict, RouteConflict, AddRoute, RouteNotSelected, NoIPv6Gateway
    }

    internal sealed class DnsDiagnostics
    {
        private const int Capacity = 32;
        private readonly Queue<string> failures = new Queue<string>();
        private string latest;

        public void Record(DnsFailure stage, uint index = 0, long code = 0)
        {
            // Only stage identifiers and numeric fields can reach the operator's report.
            string entry = string.Format(CultureInfo.InvariantCulture, "{0} interface={1} code={2}", stage, index, code);
            lock (failures)
            {
                if (entry == latest)
                    return;
                if (failures.Count == Capacity)
                    failures.Dequeue();
                failures.Enqueue(entry);
                latest = entry;
            }
        }

        public string[] Snapshot()
        {
            lock (failures)
                return failures.ToArray();
        }
    }
}
