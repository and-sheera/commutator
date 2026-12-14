#if SINGBOX
using System;
using System.Collections.Generic;
using System.Diagnostics;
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
                if (stopping || failed || process == null || !process.WaitForExit(0)) return false;
                code = process.ExitCode;
                return true;
            }
        }
    }
}
#endif
