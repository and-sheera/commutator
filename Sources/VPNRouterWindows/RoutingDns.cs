using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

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

        // Only the interval before the first binding. Never keep a history of
        // normal browsing or put a query name in the shared service journal.
        private sealed class StartupQuery
        {
            internal string Name;
            internal int Type, Number, Count;
            internal bool Tcp;
            internal DateTime First, Last;

            private string RecordType()
            {
                switch (Type)
                {
                    case 1: return "A";
                    case 5: return "CNAME";
                    case 12: return "PTR";
                    case 15: return "MX";
                    case 16: return "TXT";
                    case 28: return "AAAA";
                    case 33: return "SRV";
                    case 64: return "SVCB";
                    case 65: return "HTTPS";
                    default: return "TYPE" + Type;
                }
            }

            internal string Describe(bool local, ConnectivityTrace trace)
            {
                const string time = "HH:mm:ss.fff";
                return First.ToString(time, CultureInfo.InvariantCulture) +
                    (Count == 1 ? "" : "–" + Last.ToString(time, CultureInfo.InvariantCulture)) +
                    " · №" + Number + (local ? " " + Name : "") +
                    " · " + RecordType() + (Tcp ? "/TCP" : "/UDP") + " ×" + Count +
                    (trace != null && trace.IsWebHost(Name) ? " · совпадение с целью NCSI" : "");
            }
        }

        private readonly List<StartupQuery> startup = new List<StartupQuery>();
        private bool collecting;
        private int omitted;

        private void RecordStartup(DnsQuestion question, bool tcp)
        {
            if (!collecting) return;
            var now = DateTime.UtcNow;
            var row = startup.FirstOrDefault(q => q.Type == question.QueryType && q.Tcp == tcp && q.Name == question.Name);
            if (row == null)
            {
                if (startup.Count >= 64) { omitted++; return; }
                var previous = startup.FirstOrDefault(q => q.Name == question.Name);
                row = new StartupQuery { Name = question.Name, Type = question.QueryType, Tcp = tcp, First = now,
                    Number = previous == null ? startup.Select(q => q.Number).DefaultIfEmpty().Max() + 1 : previous.Number };
                startup.Add(row);
            }
            row.Last = now;
            row.Count++;
        }

        internal string[] StartupReport(bool local, ConnectivityTrace trace)
        {
            lock (gate)
            {
                if (startup.Count == 0) return Array.Empty<string>();
                var first = startup[0].First.ToString("yyyy-MM-dd HH:mm:ss.fff' UTC '", CultureInfo.InvariantCulture);
                var title = first + "DNS до готовности · SERVFAIL=" + (startup.Sum(q => q.Count) + omitted) +
                    " · групп=" + startup.Count + (omitted == 0 ? "" : " · без детализации=" + omitted);
                var safe = title + "\n" + string.Join("\n", startup.Select(q => q.Describe(false, trace)));
                if (!local) return new[] { safe };
                // This separate field is display-only. The ordinary report and
                // both clipboard formats always use the numbered records above.
                return new[] { safe, "StartupDnsLocal " + string.Join("\n", startup.Select(q => q.Describe(true, trace))) };
            }
        }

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
            lock (gate)
            {
                startup.Clear();
                omitted = 0;
                collecting = true;
            }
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
                collecting = false;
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
            lock (gate)
            {
                RecordStartup(question, tcp);
                Interlocked.Increment(ref refused);
            }
            return failure;
        }

        internal async Task StopAsync()
        {
            lock (gate)
            {
                collecting = false;
                startup.Clear();
                omitted = 0;
            }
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
