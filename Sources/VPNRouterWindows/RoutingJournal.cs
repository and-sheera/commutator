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
            var native = error.GetBaseException() as Win32Exception;
            return error.GetType().Name + " hr=0x" + error.HResult.ToString("X8") +
                (native == null ? "" : " win32=" + native.NativeErrorCode);
        }

        public void Add(string text)
        {
            Append(DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff' UTC '", CultureInfo.InvariantCulture) + text);
        }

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

    // One sequential poller per session. A slow server must not delay route
    // maintenance or start another round while the previous one is running.
    internal sealed class ResolverMonitor
    {
        private readonly Dictionary<uint, Sample> samples = new Dictionary<uint, Sample>();
        private sealed class Sample
        {
            public string State;
            public int Count;
            public long Total, Maximum;
        }

        public void Poll(SplitRoutingSession routing, RoutingDirections settings, Action<string> write, CancellationToken stop)
        {
            var targets = routing.ProbeTargets(settings);
            foreach (var index in samples.Keys.Where(i => !targets.Any(t => t.Upstream.Index == i)).ToArray())
                samples.Remove(index);
            foreach (var selection in targets)
            {
                stop.ThrowIfCancellationRequested();
                if (!selection.IsCurrent) continue;
                var clock = Stopwatch.StartNew();
                uint? socket = null;
                string result;
                if (selection.Servers.Length == 0) result = "нет доступных серверов";
                else
                {
                    switch (routing.Forwarder.CheckResolver(selection, stop, out socket))
                    {
                        case DnsForwarder.ProbeResult.Answered: result = "есть ответ"; break;
                        case DnsForwarder.ProbeResult.NoAnswer: result = "нет ответа"; break;
                        case DnsForwarder.ProbeResult.Busy: result = "занят"; break;
                        default: continue;
                    }
                }
                stop.ThrowIfCancellationRequested();
                if (!selection.IsCurrent) continue;
                var elapsed = clock.ElapsedMilliseconds;
                uint index = selection.Upstream.Index;
                var state = "Проверка DNS · интерфейс " + index + " · " + result + " · сокет=" +
                    (socket.HasValue ? socket.Value.ToString(CultureInfo.InvariantCulture) : "нет") + " · серверы " +
                    string.Join(" ", selection.Servers.Take(8).Select(s => "ip=" + s.Address));
                Sample sample;
                bool changed = !samples.TryGetValue(index, out sample) || state != sample.State;
                if (changed) samples[index] = sample = new Sample { State = state };
                sample.Total += elapsed;
                sample.Maximum = Math.Max(sample.Maximum, elapsed);
                sample.Count++;
                if (changed || sample.Count >= 30)
                {
                    write(state + " · проверок=" + sample.Count + " среднее=" + sample.Total / sample.Count +
                        " мс максимум=" + sample.Maximum + " мс");
                    sample.Count = 0;
                    sample.Total = sample.Maximum = 0;
                }
            }
        }

        public async Task RunAsync(SplitRoutingSession routing, RoutingUpdates updates, CancellationToken stop)
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    var settings = updates.Applied;
                    if (settings != null && settings == updates.Current && !updates.Stopping)
                    {
                        Poll(routing, settings, updates.Probe, stop);
#if SINGBOX
                        await routing.CheckSystemDns(updates.Probe, stop).ConfigureAwait(false);
#endif
                    }
                }
                catch (Exception error)
                {
                    if (stop.IsCancellationRequested) return;
                    updates.Probe("Ошибка проверки DNS · " + RoutingJournal.Error(error));
                }
                try { await Task.Delay(TimeSpan.FromMinutes(1), stop); }
                catch (OperationCanceledException) { return; }
            }
        }
    }
}
