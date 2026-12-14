using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;

namespace Commutator
{
    internal abstract class RoutingTunnel : IDisposable
    {
        public readonly Dictionary<IPAddress, Action> Endpoints = new Dictionary<IPAddress, Action>();
        public readonly List<string> RuntimeDirectories = new List<string>();
        // A dynamic adapter need not be visible to Windows when the next engine starts.
        internal IPAddress[] ReservedAddresses = Array.Empty<IPAddress>();
        private System.Diagnostics.Stopwatch startup;
        private long launchedMs;
        internal bool Starting { get { return startup != null; } }
        internal string Protocol = "OpenVPN";
        internal string StartupLabel { get { return "Запуск · " + Protocol + " if=" + Index; } }

        internal void ReserveAddresses(IPAddress[] addresses, IEnumerable<RoutingTunnel> pending)
        {
            foreach (var other in pending)
                foreach (var address in addresses)
                    if (Array.IndexOf(other.ReservedAddresses, address) >= 0)
                        throw new OpenVpnSessionException("Адрес VPN уже занят другим туннелем. Укажите другой профиль.");
            ReservedAddresses = addresses;
        }

        // OpenVPN negotiates on its own. Only the session owner may pin an
        // endpoint observed in its log. Dynamic engines already have pins.
        protected virtual void StartChecking() { }

        internal void EngineStarted(System.Diagnostics.Stopwatch timer, Action<string> trace)
        {
            startup = timer;
            launchedMs = timer.ElapsedMilliseconds;
            trace(StartupLabel + " · запуск=" + launchedMs + " мс");
            StartChecking();
        }

        internal void FinishStartup(Action<string> trace, string outcome)
        {
            if (!Starting) return;
            long total = startup.ElapsedMilliseconds;
            startup = null;
            if (trace != null)
                trace(StartupLabel + " · " + outcome + " · ожидание=" + (total - launchedMs) +
                    " мс от запуска профиля=" + total + " мс");
        }

        public DnsUpstream Upstream { get; protected set; }
        public uint Index { get { return Upstream == null ? 0 : Upstream.Index; } }
        public bool WasRequested { get; protected set; }
        public virtual string DisconnectedMessage { get { return "Нет подключения"; } }
        public abstract bool HasExited { get; }
        public virtual bool StartupFailed { get { return HasExited; } }
        public abstract Task<string> ExitMessageAsync();
        public abstract bool Refresh(Action<IPAddress> reserve);
        public abstract bool IsRestored();
        public virtual void SignalStop() { }
        public abstract Task WaitForExitAsync();
        public abstract void Dispose();
    }
}
