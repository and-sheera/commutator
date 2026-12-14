using System;
using System.Threading.Tasks;

namespace Commutator
{
    // All operations run under the controller lock. There is only one pending
    // observation, even if Windows reports the same change through several APIs.
    internal sealed class NetworkRecovery
    {
        private readonly object gate;
        private readonly Action<int, Action> delay;
        private readonly Action<bool> observe;
        private object pending;
        private bool polling;
        private string candidate;

        public NetworkRecovery(object gate, Action<int, Action> delay, Action<bool> observe)
        {
            this.gate = gate;
            this.delay = delay ?? ((ms, action) => Task.Delay(ms).ContinueWith(_ => action(), TaskScheduler.Default));
            this.observe = observe;
        }

        public void Cancel()
        {
            pending = null;
            polling = false;
            candidate = null;
        }

        public void Changed()
        {
            // A real notification takes precedence over the offline fallback.
            // Never postpone an existing confirmation with our own adapter events.
            if (polling) Cancel();
            if (pending == null) Schedule(250);
        }

        public void Offline()
        {
            if (pending != null && polling) return;
            Cancel();
            Schedule(3000, poll: true);
        }

        public bool Confirm(string identity, bool scheduled)
        {
            if (candidate == identity && (scheduled || pending != null)) return scheduled;
            Cancel();
            candidate = identity;
            Schedule(500);
            return false;
        }

        private void Schedule(int milliseconds, bool poll = false)
        {
            object ticket = pending = new object();
            polling = poll;
            delay(milliseconds, () =>
            {
                lock (gate)
                {
                    if (ticket != pending) return;
                    pending = null;
                    observe(candidate != null);
                }
            });
        }
    }
}
