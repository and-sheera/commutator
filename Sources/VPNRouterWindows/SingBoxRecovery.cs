#if SINGBOX
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Threading;

namespace Commutator
{
    // One budget for the routing session, including policy changes.
    // Time here is monotonic. A clock adjustment cannot trigger a restart loop.
    internal sealed class NativeExitBudget
    {
        private readonly Queue<long> exits = new Queue<long>();

        internal int Delay(long elapsedMs)
        {
            while (exits.Count != 0 && elapsedMs - exits.Peek() >= 60000) exits.Dequeue();
            exits.Enqueue(elapsedMs);
            return exits.Count < 3 ? 1000 * exits.Count : -1;
        }
    }

    internal sealed partial class SplitRoutingSession
    {
        // Snapshot mutable tunnel fields by value. An equal adapter number is
        // insufficient after replacement of a tunnel or its private DNS client.
        private object[] nativeInputs;
        private object[] NativeInputs(RoutingDirections settings, IDictionary<string, DnsUpstream> paths,
            IDictionary<string, IPAddress[]> fallbackDns)
        {
            var values = new List<object> { settings.Fallback };
            foreach (var lane in settings.Items.Where(item => item.Enabled))
            {
                values.Add(lane.Id);
                values.Add(lane.Profile);
                values.Add(lane.BlockWhenDown);
                if (lane.Id != settings.Fallback)
                {
                    var rules = DirectionRules.Parse(lane.RuleText);
                    values.Add(string.Join("\n", rules.Domains.Concat(rules.Networks.Select(net => net.ToString()))
                        .Concat(rules.Networks6.Select(net => net.ToString())).OrderBy(s => s, StringComparer.Ordinal)));
                }
            }
            foreach (var pair in paths.OrderBy(pair => pair.Key, StringComparer.Ordinal))
            {
                var path = pair.Value;
                values.Add(pair.Key);
                values.Add(path);
                values.Add(path.Connected);
                values.Add(path.NextHop);
                values.Add(path.SupportsIPv6);
                values.Add(path.ServerRules.ToString());
                values.AddRange(path.AdapterDns);
                values.AddRange(path.TunnelResolvers.Cast<object>());
                values.Add(null);
                values.AddRange(fallbackDns[pair.Key]);
                values.Add(null);
            }
            values.AddRange(endpoints.Keys.OrderBy(ip => ip.ToString(), StringComparer.Ordinal));
            return values.ToArray();
        }

        private bool KeepNative(object[] inputs)
        {
            if (nativeInputs == null || !policyReady || retired || protection == null ||
                virtualFault || virtualAdapter == null || !virtualAdapter.Alive ||
                pendingPaths.Count != 0 || retryRoutes.Count != 0 || !nativeInputs.SequenceEqual(inputs) ||
                !protection.IsCurrentAdapter(direct.Index) || !rejectedAdapters.SetEquals(RejectedAdapters()))
                return false;
            if (!virtualAdapter.ValidatePaths()) return false;
            return upstreams.Values.Concat(new[] { direct }).All(path =>
                path.Servers.All(server => CanQuery(new DnsSelection(path), server)));
        }

        private readonly NativeExitBudget nativeBudget = new NativeExitBudget();
        private readonly Stopwatch nativeClock = Stopwatch.StartNew();
        private long restartAt;
        private Action<string> nativeTrace;

        // Only a confirmed process exit followed by successful revocation can
        // be retried. A damaged lease table or a failed cleanup stays terminal.
        private void NativeWorkerFailed(VirtualAdapter reader, CancellationToken stop)
        {
            virtualFault = true;
            try
            {
                uint code;
                if (retired || stop.IsCancellationRequested || !reader.UnexpectedExit(out code)) return;
                DetachVirtualAdapter();
                if (stop.IsCancellationRequested) return;
                long now = nativeClock.ElapsedMilliseconds;
                int delay = nativeBudget.Delay(now);
                if (nativeTrace != null)
                    nativeTrace("Аварийный выход sing-box · код=" + code +
                        (delay < 0 ? " · повторы остановлены" : " · повтор через " + delay + " мс"));
                if (delay < 0) return;
                restartAt = now + delay;
                virtualFault = false;
            }
            catch (Exception error)
            {
                if (nativeTrace != null) nativeTrace("Ошибка остановки sing-box · " + RoutingJournal.Error(error));
            }
            finally { diagnostics.VirtualState("failed"); }
        }

        // Re-enter from the normal VPN loop, after refreshing the tunnels.
        // Never start a process from a detached timer or an old worker.
        internal bool EnsureNative(CancellationToken stop, Action<string> trace)
        {
            lock (gate)
            {
                stop.ThrowIfCancellationRequested();
                if (restartAt != 0 && nativeClock.ElapsedMilliseconds < restartAt) return false;
                bool recovering = restartAt != 0;
                restartAt = 0;
                nativeTrace = trace;
                EnsureVirtualAdapter(stop, trace);
                if (recovering) trace("Восстановление sing-box · адаптер и виртуальные адреса проверены");
                return true;
            }
        }

        internal sealed partial class VirtualAdapter
        {
            internal bool UnexpectedExit(out uint code)
            {
                code = 0;
#if SINGBOX_TEST
                if (TestExit && !stopping) { code = 1; return true; }
#endif
                if (stopping || failed || process == null || !process.WaitForExit(0)) return false;
                code = process.ExitCode;
                return true;
            }
        }
    }
}
#endif
