#if FAKEIP
using System;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        private Task virtualWorker;
        private bool virtualFault;

        // Start after the final policy for this generation is ready, before DNS
        // is exposed. Intermediate policies during tunnel replacement stay closed.
        internal void EnsureVirtualAdapter(CancellationToken stop, Action<string> trace = null)
        {
            StartVirtualReader(stop, null, trace);
        }

        internal Task StartVirtualReader(CancellationToken stop, Func<VirtualAdapter> open, Action<string> trace = null)
        {
            lock (gate)
            {
                stop.ThrowIfCancellationRequested();
                if (retired || !policyReady || protection == null || virtualFault)
                    throw new OpenVpnSessionException("Виртуальный адаптер FakeIP остановлен.");
                if (virtualAdapter != null)
                {
                    if (virtualWorker == null || virtualWorker.IsCompleted)
                        throw new InvalidOperationException();
                    return virtualWorker;
                }

                try
                {
                    var reader = open == null ? OpenVirtualWintun(catalog, stop, trace) : open();
                    if (reader == null || reader != virtualAdapter) throw new InvalidOperationException();
                    stop.ThrowIfCancellationRequested();
                    virtualWorker = Task.Run(() => DriveAdapter(reader, stop));
                    diagnostics.VirtualState("ready");
                    return virtualWorker;
                }
                catch (Exception)
                {
                    DetachVirtualAdapter();
                    diagnostics.VirtualState("failed");
                    stop.ThrowIfCancellationRequested();
#if SINGBOX
                    throw new OpenVpnSessionException("Не удалось подготовить адаптер FakeIP с sing-box.");
#else
                    throw new OpenVpnSessionException("Не удалось подготовить виртуальный адаптер FakeIP.");
#endif
                }
            }
        }

        private async Task DriveAdapter(VirtualAdapter reader, CancellationToken stop)
        {
            try
            {
                while (!stop.IsCancellationRequested && reader.Poll())
                {
                    if (reader.MoreWork) await Task.Yield();
#if SINGBOX
                    else await Task.Delay(250, stop).ConfigureAwait(false);
#else
                    else await Task.Delay(10, stop).ConfigureAwait(false);
#endif
                }
            }
            catch (TaskCanceledException) { }
            catch (Exception)
            {
                // An old worker must never revoke or restart its successor.
                lock (gate)
                {
                    if (virtualAdapter != reader) return;
#if SINGBOX
                    NativeWorkerFailed(reader, stop);
#else
                    virtualFault = true;
#endif
                }
            }
            finally
            {
                lock (gate)
                {
                    if (virtualAdapter == reader)
                    {
                        try { DetachVirtualAdapter(); }
                        catch (Exception) { virtualFault = true; }
                    }
                    if (virtualFault) diagnostics.VirtualState("failed");
                }
            }
        }
    }
}
#endif
