using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;

namespace Commutator
{
    internal abstract class RoutingTunnel : IDisposable
    {
        public readonly Dictionary<IPAddress, Action> Endpoints = new Dictionary<IPAddress, Action>();
        public readonly List<string> RuntimeDirectories = new List<string>();
        private System.Diagnostics.Stopwatch startup;
        private long launchedMs;
        internal bool Starting { get { return startup != null; } }
        internal string Protocol = "OpenVPN";
        internal string StartupLabel { get { return "Запуск · " + Protocol + " if=" + Index; } }

#if MIHOMO_TEST
        // A dynamic adapter need not be visible to Windows when the next engine starts.
        internal IPAddress[] ReservedAddresses = Array.Empty<IPAddress>();
        internal void ReserveAddresses(IPAddress[] addresses, IEnumerable<RoutingTunnel> pending)
        {
            foreach (var other in pending)
                foreach (var address in addresses)
                    if (Array.IndexOf(other.ReservedAddresses, address) >= 0)
                        throw new OpenVpnSessionException("Адрес VPN уже занят другим туннелем. Укажите другой профиль.");
            ReservedAddresses = addresses;
        }
#endif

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

#if MIHOMO_TEST
        internal string Fingerprint;
        internal IPAddress[] Pinned = Array.Empty<IPAddress>();
#endif
        internal readonly Dictionary<string, IPAddress[]> Hosts = new Dictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase);
        public virtual bool CanProbe { get { return Upstream.Connected; } }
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

        internal async Task StopAsync(Action<string> trace)
        {
            string label = GetType().Name + " if=" + Index;
            var timing = System.Diagnostics.Stopwatch.StartNew();
            trace("Остановка " + label);
            SignalStop();
            await WaitForExitAsync();
            trace("Процесс остановлен · " + label + " · " + timing.ElapsedMilliseconds + " мс");
            if (WasRequested && !IsRestored())
            {
                trace("Не подтверждено восстановление адаптера · " + label);
                throw new OpenVpnSessionException("Не удалось подтвердить восстановление адаптера VPN.");
            }
            foreach (var endpoint in Endpoints.ToArray())
            {
                endpoint.Value();
                Endpoints.Remove(endpoint.Key);
            }
            VpnProfiles.ClearRuntimeDirectories(RuntimeDirectories);
            Dispose();
        }
    }

}
