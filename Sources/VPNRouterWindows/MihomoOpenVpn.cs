using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        // This is the only OpenVPN data passed to the Mihomo plan. A missing
        // binding is an error, never a request to use the physical interface.
        internal sealed class TapPath
        {
            internal string Adapter;
            internal uint Index, NextHop;
            internal int Revision;
            internal DirectionRules Rules;
            internal IPAddress[] Dns, PushedDns, StaticDns;
            internal string WaitReason;
            internal int ReportedRestarts;
            internal DateTime? ExitObservedUtc;
            internal bool ExitReported;
            internal long NextTransportSample;
            internal int LastReadyPush = -1;
            internal System.Diagnostics.Stopwatch LastWake;
            internal long WakeSample;
            internal bool Confirming;
            internal readonly TransportWindow Routes = new TransportWindow();
            internal int LastRevision = -1, DnsRevision = -1;
        }

        private readonly Dictionary<string, TapPath> taps = new Dictionary<string, TapPath>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, OpenVpnSession.Tunnel> tapProcesses =
            new Dictionary<string, OpenVpnSession.Tunnel>(StringComparer.OrdinalIgnoreCase);

        internal IPAddress[] TapDns(string id, IPAddress[] pushed, IPAddress[] staticDns)
        {
            if (pushed.Length != 0) return pushed;
            return staticDns.Length != 0 ? staticDns : ReadFallbackDns(id);
        }

        // A later PUSH can claim a /32 that was already reserved, even for an
        // unused remote. Rebuild the profile only if every affected VPN has an alternative.
        internal static void CheckTapEndpoints(IEnumerable<RoutingTunnel> tunnels, HashSet<IPAddress> dns)
        {
            bool retry = false;
            foreach (var tunnel in tunnels)
            {
                if (!tunnel.Endpoints.Keys.Any(dns.Contains)) continue;
                if (!tunnel.Hosts.Values.Any(ips => ips.Any(ip => !dns.Contains(ip))))
                    throw new MihomoPlanException(MihomoPlanException.DnsConflict);
                retry = true;
            }
            if (retry) throw new MihomoStartupPendingException(MihomoStartupPendingException.TapConflict);
        }

        internal void ReserveTapEndpoint(string exe, RoutingTunnel tunnel, IPAddress ip, ISet<IPAddress> excludedDns)
        {
            // Also check addresses observed in the OpenVPN log.
            if (excludedDns.Contains(ip)) throw new MihomoPlanException(MihomoPlanException.DnsConflict);
            if (!tunnel.Endpoints.ContainsKey(ip))
                tunnel.Endpoints.Add(ip, ReserveTransport(new TransportPermission(exe, ip, false)));
        }

        private string OpenVpnExecutable()
        {
            var folder = Path.Combine(catalog, "OpenVPN");
            var exe = Path.Combine(folder, "openvpn.exe");
            if (!File.Exists(Path.Combine(catalog, "private-engines")) || !File.Exists(exe) ||
                new[] { catalog, folder, exe }.Any(path => (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0))
                throw new OpenVpnSessionException("Проверьте установку OpenVPN Коммутатора.");
            Environment.SetEnvironmentVariable("OPENSSL_MODULES", folder);
            return exe;
        }

        private async Task<IPAddress[]> LaunchTap(VpnProfiles profiles, string id, OpenVpnSession.Tunnel tunnel,
            string exe, ISet<IPAddress> excludedDns, RoutingUpdates updates, CancellationToken stop)
        {
            tapProcesses.Add(id, tunnel);
            IPv4Network[] networks;
            IPAddress[] staticDns;
            string path = profiles.Prepare(id, tunnel.RuntimeDirectories, host => ResolveEndpoints(host, stop, tunnel, excludedDns, updates),
                out networks, out staticDns, address => ReserveTapEndpoint(exe, tunnel, address, excludedDns));
            string log = profiles.CreateRuntimeLog(tunnel.RuntimeDirectories);
            await tunnel.StartAsync(path, Path.GetDirectoryName(path), log, networks, 0, exe, stop);
            return staticDns;
        }

        private async Task<bool> StartTaps(VpnProfiles profiles, RoutingDirections settings, RoutingUpdates updates, CancellationToken stop)
        {
            var ids = settings.Visible.TunnelProfiles.Where(p => !VpnProfiles.IsWireGuard(p) && !VpnProfiles.IsXray(p)).ToArray();
            if (ids.Length == 0) return true;
            if (ids.Any(Path.IsPathRooted))
                throw new MihomoPlanException("Импортируйте профиль OpenVPN через «VPN».");
            var exe = OpenVpnExecutable();
            await OpenVpnSession.EnsurePrivateAdaptersAsync(catalog, OpenVpnSession.Tunnel.AdapterNames,
                () => OpenVpnSession.RestorePrivateAdaptersAsync(catalog, stop), stop);
            var adapters = OpenVpnSession.Tunnel.AdapterNames();
            var excludedDns = updates.Restarts.ExcludedTapDns;
            Action<RoutingTunnel, IPAddress> reserve = (tunnel, ip) => ReserveTapEndpoint(exe, tunnel, ip, excludedDns);
            Func<bool> current = () => settings == updates.Current && !updates.Stopping;
            updates.Trace("OpenVPN · ожидание TAP и параметров сервера");
            var free = new Queue<string>(Enumerable.Range(1, RoutingDirections.MaxDirections)
                .Select(OpenVpnSession.TapName).Where(adapters.Contains));
            if (free.Count < ids.Length) throw new OpenVpnSessionException("Не хватает адаптеров TAP для OpenVPN.");
            var profileDns = new Dictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase);
            foreach (var id in ids)
            {
                if (!current()) return false;
                stop.ThrowIfCancellationRequested();
                var tunnel = new OpenVpnSession.Tunnel(free.Dequeue(), true);
                profileDns.Add(id, await LaunchTap(profiles, id, tunnel, exe, excludedDns, updates, stop));
            }
            // OpenVPN owns retries. Wait for the reserved endpoint while its process is alive.
            if (!await OpenVpnSession.PrepareTunnelsAsync(tapProcesses.Values, reserve, current, stop,
                Timeout.Infinite, updates.Trace))
                return false;
            foreach (var pair in tapProcesses)
            {
                var tunnel = pair.Value;
                var path = tunnel.Upstream;
                if (!path.Connected || tunnel.HasExited || !tunnel.PushComplete)
                    throw new MihomoPlanException(tunnel.HasExited ? await tunnel.ExitMessageAsync() :
                        "OpenVPN не подтвердил TAP и параметры сервера.");
                var servers = TapDns(pair.Key, tunnel.PushedDns, profileDns[pair.Key]);
                var tap = new TapPath { Adapter = tunnel.AdapterName, Index = tunnel.Index, NextHop = path.NextHop,
                    Rules = path.ServerRules, StaticDns = profileDns[pair.Key], Dns = servers, PushedDns = tunnel.PushedDns, DnsRevision = tunnel.PushRevision, Revision = tunnel.PushRevision };
                taps.Add(pair.Key, tap);
                excludedDns.UnionWith(servers);
            }
            if (LostTapDns(updates)) throw new MihomoStartupPendingException(MihomoStartupPendingException.LostDns);
            CheckTapEndpoints(tapProcesses.Values, excludedDns);
            // The first guarded check installs the same /1s as a later reconnect.
            foreach (var tap in taps.Values)
                updates.Trace("OpenVPN · TAP готов · DNS=" + tap.Dns.Length + " · сетей=" +
                    tap.Rules.Networks.Length + " · доменов=" + tap.Rules.Domains.Length + " · исходный PUSH · DNS от сервера=" + tap.PushedDns.Length);
            foreach (var direction in settings.Items.Where(d => d.Enabled && taps.ContainsKey(d.Profile)))
                diagnostics.ObserveInterface(taps[direction.Profile].Index, direction.Id);
            updates.ServerRules = taps.ToDictionary(p => p.Key, p => p.Value.Rules, StringComparer.OrdinalIgnoreCase);
            return current();
        }

        private async Task StopWorkTap(string profile, RoutingUpdates updates)
        {
            OpenVpnSession.Tunnel tunnel;
            if (!tapProcesses.TryGetValue(profile, out tunnel)) return;
            var tap = taps[profile];
            lock (gate) RemoveRoutes(row => row.Index == tap.Index && row.Prefix == 1);
            await tunnel.StopAsync(updates.Trace);
            tapProcesses.Remove(profile);
            tap.WaitReason = null;
        }

#if MIHOMO_TEST
        internal Func<OpenVpnSession.Tunnel> TestWorkLaunch;
#endif

        private async Task StartWorkTap(string profile, RoutingUpdates updates, CancellationToken stop)
        {
            var old = taps[profile];
            var staticDns = old.StaticDns ?? Array.Empty<IPAddress>();
            Exception failure = null;
            try
            {
                stop.ThrowIfCancellationRequested();
#if MIHOMO_TEST
                if (TestWorkLaunch != null) tapProcesses.Add(profile, TestWorkLaunch());
                else
#endif
                {
                    var exe = OpenVpnExecutable();
                    var excluded = new HashSet<IPAddress>(taps.Values.SelectMany(t => t.Dns));
                    var tunnel = new OpenVpnSession.Tunnel(old.Adapter, true);
                    bool valid;
                    lock (gate) valid = !retired && protection != null && tunnel.Index == old.Index &&
                        protection.IsCurrentAdapter(old.Index);
                    if (!valid)
                    {
                        tunnel.Dispose();
                        throw new OpenVpnSessionException("Изменился адаптер TAP.");
                    }
                    staticDns = await LaunchTap(new VpnProfiles(catalog), profile, tunnel, exe, excluded, updates, stop);
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception error)
            {
                failure = error;
            }
            if (failure != null)
            {
                await StopWorkTap(profile, updates);
                updates.Trace("OpenVPN · ошибка запуска · " + RoutingJournal.Error(failure));
                return;
            }
            // Only the policy survives. A new log can have the same PUSH number
            // as the retired process. Admit it through the normal TAP checks.
            lock (gate) taps[profile] = new TapPath { Adapter = old.Adapter, Index = old.Index, NextHop = old.NextHop,
                StaticDns = staticDns, Rules = old.Rules, Dns = old.Dns, PushedDns = old.PushedDns, Revision = -1 };
            updates.Trace("OpenVPN · повторное включение · ожидание TAP и PUSH");
        }

        // Unbound lookup only. Do not repair routes or change live socket admission here.
        private string OpenVpnRouteSnapshot(IPAddress peer, uint tun)
        {
            if (peer == null) return "сервер не определён";
            string result = "ожидается if=" + direct.Index;
            try
            {
                ManagedRoute route;
                result += !TryRoute(peer, direct.Index, 32, out route) ? " · /32 неизвестен" :
                    system.RouteExists(route) ? " · /32 есть" : " · /32 отсутствует";
                var selected = system.BestRoute(peer);
                result += " · выбор Windows · " + (selected.Code != 0 ? "код=" + selected.Code :
                    "if=" + selected.Index + " префикс=" + selected.Prefix +
                    (selected.Index == tun ? " · TUN Mihomo" :
                        selected.Index == direct.Index ? " · обычная сеть" : " · другой интерфейс"));
            }
            catch (Exception) { result += " · проверка маршрута недоступна"; }
            return result;
        }

        private void ObserveOpenVpnTransport(uint tun, long now, RoutingUpdates updates)
        {
            foreach (var pair in tapProcesses)
            {
                var tap = taps[pair.Key];
                var tunnel = pair.Value;
                bool exited = tap.ExitObservedUtc.HasValue;
                if (tap.ReportedRestarts != tunnel.RestartCount || (exited && !tap.ExitReported))
                {
                    tap.ReportedRestarts = tunnel.RestartCount;
                    tap.ExitReported = exited;
                    var peer = exited ? tunnel.CurrentPeer : tunnel.RestartPeer;
                    if (peer == null && tunnel.Endpoints.Count == 1) peer = tunnel.Endpoints.Keys.Single();
                    var history = tunnel.Traffic;
                    var end = tap.ExitObservedUtc ?? tunnel.RestartObservedUtc;
                    updates.Trace("OpenVPN · маршрут сервера · " + OpenVpnRouteSnapshot(peer, tun) +
                        " · последний замеченный рост входящих байтов UTC=" +
                        (history.LastGrowth.HasValue ? history.LastGrowth.Value.ToString("HH:mm:ss") : "нет данных") +
                        " · последний замер UTC=" +
                        (history.LastSample.HasValue ? history.LastSample.Value.ToString("HH:mm:ss") : "нет данных"));
                    string prefix = "OpenVPN · 90 с до обрыва · UTC · ";
                    updates.Trace(prefix + "прирост байт приём/отправка между замерами · " + history.Describe(end));
                    updates.Trace(prefix + "маршрут сервера · " + tap.Routes.Describe(end, true));
                    updates.Trace(prefix + "изменения WFP Коммутатора · " + LeakProtection.ChangeHistory(end));
                    history.Reset();
                }
                if (!exited && tap.WaitReason == null && now >= tap.NextTransportSample)
                {
                    tap.NextTransportSample = now + 2000;
                    var peer = tunnel.CurrentPeer;
                    if (peer == null && tunnel.Endpoints.Count == 1) peer = tunnel.Endpoints.Keys.Single();
                    tap.Routes.Add(DateTime.UtcNow, OpenVpnRouteSnapshot(peer, tun));
                    tunnel.SampleTraffic();
                }
            }
        }

        // A shared endpoint or an endpoint without a selector still belongs to
        // the common admission check. The first publication remains all-or-nothing.
        private bool SeparateEndpoint(IPAddress ip, OpenVpnSession.Tunnel tunnel)
        {
            int users;
            return publishedOnce && endpoints.TryGetValue(ip, out users) && users == 1 &&
                tunnel.Endpoints.ContainsKey(ip);
        }

        private string EndpointRouteFailure(bool repair, string profile = null)
        {
            lock (gate)
            {
                if (retired || protection == null) return "сеанс остановлен";
                if (!protection.IsCurrentAdapter(direct.Index))
                    return "не подтверждён физический адаптер · if=" + direct.Index;
                var tunnel = profile == null ? null : tapProcesses[profile];
                bool live = access != null && (tunnel == null || access.Grants.ContainsKey(profile));
                var peer = tunnel != null && tunnel.PushComplete ? tunnel.CurrentPeer : null;
                if (peer != null && (!endpoints.ContainsKey(peer) || !tunnel.Endpoints.ContainsKey(peer)))
                    return "сервер OpenVPN не закреплён";
                string problem = null;
                foreach (var ip in endpoints.Keys)
                {
                    if (tunnel != null)
                    {
                        if (!SeparateEndpoint(ip, tunnel)) continue;
                    }
                    else if (tapProcesses.Any(t => taps[t.Key].Dns.Length != 0 && SeparateEndpoint(ip, t.Value)))
                        continue;
                    // Only a known, connected peer can make another exclusive /32 optional.
                    // Transport filters still restrict every remote to the physical adapter.
                    bool spare = peer != null && !ip.Equals(peer);
                    ManagedRoute route;
                    if (!TryRoute(ip, direct.Index, 32, out route))
                    {
                        if (!spare) problem = problem ?? "нет шлюза для маршрута /32";
                        continue;
                    }
                    bool present = system.RouteExists(route);
                    if (spare)
                    {
                        if (!present) EnsureRoute(route);
                        continue;
                    }
                    // An unbound lookup is an admission check, not a health probe
                    // for a live socket. Repair only after withdrawing this path.
                    if (present && live) continue;
                    bool repairFailed = !present && repair && !live && !EnsureRoute(route);
                    if (!present && repair) present = system.RouteExists(route);
                    var selected = system.BestRoute(ip);
                    if (!repairFailed && present && selected.UsesAdapter(direct.Index, 32)) continue;
                    var engine = tapProcesses.Values.Any(t => t.Endpoints.ContainsKey(ip)) ? "OpenVPN" : "Mihomo";
                    problem = problem ?? engine + " · маршрут /32 " + (repairFailed ? "не восстановлен" : present ? "не выбран" : "отсутствует") +
                        " · ожидается if=" + direct.Index + " · выбор Windows · код=" + selected.Code +
                        " if=" + selected.Index + " префикс=" + selected.Prefix;
                }
                return problem;
            }
        }

        private bool TapRoutesReady(TapPath tap, bool repair, uint peer)
        {
            return TapRouteFailure(tap, repair, peer) == null;
        }

        private string TapRouteFailure(TapPath tap, bool repair, uint peer)
        {
            lock (gate)
            {
                if (retired || protection == null) return "сеанс остановлен";
                if (tap.Index == 0 || tap.Index == direct.Index) return "неверный индекс TAP";
                if (peer == 0) return "не подтверждён шлюз TAP";
                if (!protection.IsCurrentAdapter(tap.Index)) return "не подтверждён прежний адаптер TAP";
                if (tap.Dns.Length == 0) return null;
                if (tap.NextHop != peer)
                {
                    if (!repair) return "изменился шлюз TAP";
                    RemoveRoutes(row => row.Index == tap.Index && row.Prefix == 1);
                    tap.NextHop = peer;
                }
                foreach (var address in HalfNetworks)
                {
                    var route = new ManagedRoute { Address = address, Index = tap.Index, Prefix = 1,
                        NextHop = new IPAddress((long)peer) };
                    if (!system.RouteExists(route) && (!repair || !EnsureRoute(route)))
                        return repair ? "не удалось восстановить маршрут TAP /1" : "отсутствует маршрут TAP /1";
                }
                foreach (var ip in tap.Dns)
                {
                    if (!IsUnicast4(ip) || endpoints.ContainsKey(ip)) return "недопустимый адрес DNS для TAP";
                    var selected = system.BestRouteOnInterface(ip, tap.Index);
                    if (!selected.UsesAdapter(tap.Index, 1))
                        return "не подтверждён путь к DNS через TAP · код=" + selected.Code +
                            " if=" + selected.Index + " префикс=" + selected.Prefix;
                }
                return null;
            }
        }

        private string PendingPath(bool inspectAdapter, bool repair, Action<string> trace, out bool routeFailed)
        {
            routeFailed = false;
            string pending = null;
            foreach (var pair in tapProcesses)
            {
                var tunnel = pair.Value;
                var tap = taps[pair.Key];
                if (inspectAdapter) tunnel.Refresh(ip => { throw new MihomoPlanException("Сервер OpenVPN изменился."); });
                bool connected = inspectAdapter ? tunnel.Upstream.Connected : tunnel.TapConnected;
                tunnel.CheckTapError(trace);
                if (tunnel.HasExited) throw MihomoStartupPendingException.TapLost("процесс завершился");
                // Even a full restart between ticks invalidates the previous DNS round.
                if (!connected || (tunnel.PushRevision != tap.Revision && !repair))
                {
                    if (!routeFailed) pending = tunnel.RestartReason ?? "ожидание TAP и параметров сервера";
                    continue;
                }
                if (!inspectAdapter) continue;
                // Mihomo uses PUSH or the explicit fallback, never the Windows TAP resolver list.
                if (tunnel.Upstream.ServerRules != tap.Rules || !tap.PushedDns.SequenceEqual(tunnel.PushedDns))
                    throw MihomoStartupPendingException.TapLost("изменились параметры TAP или PUSH");
                if (!TapRoutesReady(tap, repair, tunnel.Upstream.NextHop))
                {
                    routeFailed = true;
                    pending = "маршрут TAP /1 или путь к DNS не подтверждён · if=" + tap.Index;
                }
                else tap.Revision = tunnel.PushRevision;
            }
            // The clients are blocked, but OpenVPN and Mihomo still need their
            // physical server routes even while a handshake is pending.
            if (inspectAdapter)
            {
                var failure = EndpointRouteFailure(repair);
                if (failure != null)
                {
                    routeFailed = true;
                    return failure;
                }
            }
            return pending;
        }

        private async Task CleanupTaps(RoutingUpdates updates, IPv4Route[] baseline, IPv4Route[] gateways)
        {
            if (stoppedTaps == null) stoppedTaps = tapProcesses.Values.Where(t => t.WasRequested).Cast<RoutingTunnel>().ToArray();
            foreach (var tunnel in tapProcesses.Values) tunnel.SignalStop();
            foreach (var pair in tapProcesses.ToArray())
            {
                await pair.Value.StopAsync(updates.Trace);
                tapProcesses.Remove(pair.Key);
            }
            await updates.Dns.Drained;
            await StopAsync();
            if (stoppedTaps.Length != 0)
                OpenVpnSession.VerifyCleanup(baseline, gateways, stoppedTaps, WindowsIPv4.ReadRoutes());
        }

        private RoutingTunnel[] stoppedTaps;
    }
}
