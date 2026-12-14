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

        // Never learn the tunnel's own routes as part of the next clean baseline.
        internal IPv4Route[] OriginalRoutes;
        internal string Fingerprint;
        internal IPAddress[] Pinned = Array.Empty<IPAddress>();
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

    // Owned by one worker at a time. Between workers only the controller may
    // drain it (explicit stop, shutdown or a failed start before adoption).
    internal sealed class TunnelHandoff
    {
        private readonly Dictionary<string, RoutingTunnel> saved =
            new Dictionary<string, RoutingTunnel>(StringComparer.OrdinalIgnoreCase);
        private readonly List<RoutingTunnel> stopped = new List<RoutingTunnel>();
        private IPv4Route[] gateways;
        internal Func<IPv4Route[]> ReadRoutes = WindowsIPv4.ReadRoutes;
        public bool Owned { get { return saved.Count != 0 || stopped.Count != 0; } }

        public void Save(string profile, RoutingTunnel tunnel, string fingerprint, IPv4Route[] baseline, IPv4Route[] physical)
        {
            if (tunnel.OriginalRoutes == null)
                tunnel.OriginalRoutes = baseline.Where(route => route.InterfaceIndex == tunnel.Index).ToArray();
            tunnel.Fingerprint = fingerprint;
            // Cancellation can interrupt repinning after only one of several remotes.
            tunnel.Pinned = tunnel.Pinned.Union(tunnel.Endpoints.Keys).ToArray();
            // The dynamic filters have closed and all their routes are gone.
            // Never carry release callbacks (or DNS sockets) into a new session.
            tunnel.Endpoints.Clear();
            tunnel.Upstream.Servers = Array.Empty<DnsServer>();
            tunnel.Upstream.Connected = false;
            gateways = physical;
            saved.Add(profile, tunnel);
        }

        public void Take(Action<string, RoutingTunnel> adopt)
        {
            foreach (var pair in saved.ToArray())
            {
                adopt(pair.Key, pair.Value);
                saved.Remove(pair.Key);
            }
        }

        public async Task StopAsync(Action<string> trace)
        {
            foreach (var tunnel in saved.Values) tunnel.SignalStop();
            foreach (var pair in saved.ToArray())
            {
                await pair.Value.StopAsync(trace);
                saved.Remove(pair.Key);
                stopped.Add(pair.Value);
            }
            if (stopped.Count == 0) return;
            OpenVpnSession.VerifyCleanup(Array.Empty<IPv4Route>(), gateways, stopped.ToArray(), ReadRoutes());
            stopped.Clear();
        }
    }
}
