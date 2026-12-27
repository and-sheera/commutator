using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    // Only fixed descriptions and counters. Use the same half-open UTC window
    // for route observations and committed filter transactions.
    internal sealed class TransportWindow
    {
        private readonly Queue<Tuple<DateTime, string>> records = new Queue<Tuple<DateTime, string>>();
        private DateTime omitted;

        internal void Add(DateTime at, string text)
        {
            lock (records)
            {
                while (records.Count != 0 && records.Peek().Item1 < at.AddSeconds(-90)) records.Dequeue();
                if (records.Count == 256) omitted = records.Dequeue().Item1;
                records.Enqueue(Tuple.Create(at, text));
            }
        }

        internal string Describe(DateTime end, bool routes)
        {
            DateTime start = end.AddSeconds(-90);
            Tuple<DateTime, string>[] items;
            bool truncated;
            lock (records)
            {
                items = records.Where(x => x.Item1 >= start && x.Item1 < end).ToArray();
                truncated = omitted >= start && omitted < end;
            }
            if (items.Length == 0) return routes ? "нет замеров" : "нет записей";
            var result = new List<string>();
            for (int i = 0; i < items.Length; i++)
            {
                var first = items[i];
                string time = first.Item1.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
                if (routes)
                {
                    while (i + 1 < items.Length && items[i + 1].Item2 == first.Item2 &&
                        items[i + 1].Item1 - items[i].Item1 <= TimeSpan.FromSeconds(4)) i++;
                    if (first != items[i]) time += "–" + items[i].Item1.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
                }
                result.Add(time + " " + first.Item2);
            }
            return (truncated ? "часть записей вытеснена · " : "") + string.Join(" | ", result);
        }
    }

    // Independent budgets keep frequent probes from displacing sleep and shutdown evidence.
    // Size includes the pipe's field separator, not just the visible characters.
    internal sealed class RoutingJournal
    {
        private readonly Queue<string> lines = new Queue<string>();
        private readonly int budget;
        private int bytes;

        public RoutingJournal(int kib) { budget = kib * 1024; }

        public static string Error(Exception error)
        {
            // Never copy arbitrary parser messages, paths or endpoint names.
            var pending = error as MihomoStartupPendingException;
            if (pending != null && (pending.Reason == MihomoStartupPendingException.TunnelLost ||
                pending.Reason == MihomoStartupPendingException.RouteLost ||
                pending.Reason == MihomoStartupPendingException.PoolInvalid ||
                pending.Reason == MihomoStartupPendingException.TapConflict ||
                pending.Reason == MihomoStartupPendingException.LostDns ||
                pending.Reason == MihomoStartupPendingException.EarlyExit ||
                pending.Reason == MihomoStartupPendingException.DnsTimeout ||
                pending.Reason == MihomoStartupPendingException.TunTimeout)) return pending.Reason;
            if (error is OpenVpnSessionException && (error.Message == SplitRoutingSession.NoOpenVpnDns ||
                error.Message == "OpenVPN требует явного DNS в профиле (dhcp-option DNS) или настройках службы."))
                return SplitRoutingSession.NoOpenVpnDns;
            var native = error.GetBaseException() as Win32Exception;
            return error.GetType().Name + " hr=0x" + error.HResult.ToString("X8") +
                (native == null ? "" : " win32=" + native.NativeErrorCode);
        }

        internal static string Stamp(string text)
        {
            return DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff' UTC '", CultureInfo.InvariantCulture) + text;
        }

        public void Add(string text) { Append(Stamp(text)); }

        public void Append(string line)
        {
            int size = Encoding.UTF8.GetByteCount(line) + 1;
            if (size > budget) return;
            lock (lines)
            {
                while (bytes + size > budget)
                    bytes -= Encoding.UTF8.GetByteCount(lines.Dequeue()) + 1;
                lines.Enqueue(line);
                bytes += size;
            }
        }

        public string[] Snapshot(int available = int.MaxValue)
        {
            lock (lines)
            {
                if (bytes <= available) return lines.ToArray();
                int remaining = bytes, skip = 0;
                foreach (string line in lines)
                {
                    if (remaining <= available) break;
                    remaining -= Encoding.UTF8.GetByteCount(line) + 1;
                    skip++;
                }
                return lines.Skip(skip).ToArray();
            }
        }
        public void Clear() { lock (lines) { lines.Clear(); bytes = 0; } }
    }

}
