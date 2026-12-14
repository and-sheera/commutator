using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal interface IDnsPolicy
    {
        Task StartAsync();
        Task VerifyAsync();
        Task RestoreAsync();
    }

    internal interface IDnsListener
    {
        bool IsRunning { get; }
        Task StopAsync();
    }

    // The controller serializes the lifetime of the loopback listener and NRPT.
    // Only the forwarding path belongs to an individual tunnel session.
    internal sealed class RoutingDns
    {
        private readonly IDnsPolicy policy;
        private readonly Func<RoutingDns, IDnsListener> listen;
        private IDnsListener listener;
        private bool policyAttempted, verified;
        private int refused;
        private readonly object gate = new object();
        private volatile Binding current;

        internal RoutingDns(IDnsPolicy policy, Func<RoutingDns, IDnsListener> listen)
        {
            this.policy = policy;
            this.listen = listen;
            Drained = Task.FromResult(0);
        }

        internal bool Owned { get { return listener != null; } }
        internal bool Ready { get { return verified && Owned && listener.IsRunning; } }
        internal Binding Current { get { return current; } }
        internal Task Drained { get; private set; }

        internal Task PrepareAsync()
        {
            if (Current != null || !Drained.IsCompleted)
                throw new OpenVpnSessionException("Предыдущий сеанс DNS ещё не завершён.");
            verified = false;
            if (listener == null) listener = listen(this);
            return CheckPolicyAsync();
        }

        private async Task CheckPolicyAsync()
        {
            if (policyAttempted)
                await policy.VerifyAsync().ConfigureAwait(false);
            else
            {
                // A failed install may already have modified the user's rule.
                policyAttempted = true;
                await policy.StartAsync().ConfigureAwait(false);
            }
            if (!listener.IsRunning)
                throw new OpenVpnSessionException("Системный DNS Коммутатора остановился.");
            verified = true;
        }

        internal sealed class Binding
        {
            internal readonly DnsForwarder Forwarder;
            internal readonly CancellationTokenSource Stop = new CancellationTokenSource();
            internal readonly TaskCompletionSource<bool> Done =
                new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            // The attachment itself owns a reference until cancellation has completed.
            internal int Users = 1;
            internal Binding(DnsForwarder forwarder) { Forwarder = forwarder; }

            internal void Release()
            {
                if (Interlocked.Decrement(ref Users) != 0) return;
                Stop.Dispose();
                Done.TrySetResult(true);
            }
        }

        internal int Attach(DnsForwarder forwarder)
        {
            lock (gate)
            {
                if (!Ready || current != null || !Drained.IsCompleted)
                    throw new OpenVpnSessionException("Путь системного DNS не готов.");
                current = new Binding(forwarder);
                return Interlocked.Exchange(ref refused, 0);
            }
        }

        internal void Detach()
        {
            Binding path;
            lock (gate)
            {
                path = current;
                if (path == null) return;
                current = null;
                Drained = path.Done.Task;
            }
            try { path.Stop.Cancel(); }
            finally { path.Release(); }
        }

        // Pin at receive/accept, before queueing work. Never retry a packet on
        // another session, even if Windows reused the same adapter number.
        internal async Task<byte[]> ResolveAsync(Binding path, byte[] request, bool tcp)
        {
            lock (gate)
            {
                if (path != current) path = null;
                if (path != null) Interlocked.Increment(ref path.Users);
            }
            if (path != null)
            {
                try
                {
                    var reply = await path.Forwarder.ResolveAsync(request, tcp, path.Stop.Token).ConfigureAwait(false);
                    if (path == current) return reply;
                }
                catch (OperationCanceledException) { if (!path.Stop.IsCancellationRequested) throw; }
                finally { path.Release(); }
            }
            var question = DnsQuestion.Read(request);
            if ((request[2] & 0x80) != 0) throw new InvalidDataException();
            var failure = question.Failure(request);
            Interlocked.Increment(ref refused);
            return failure;
        }

        internal async Task StopAsync()
        {
            Detach();
            await Drained.ConfigureAwait(false);
            verified = false;
            if (policyAttempted)
            {
                await policy.RestoreAsync().ConfigureAwait(false);
                policyAttempted = false;
            }
            if (listener != null)
            {
                var previous = listener;
                listener = null;
                await previous.StopAsync().ConfigureAwait(false);
            }
            Interlocked.Exchange(ref refused, 0);
        }
    }
}
