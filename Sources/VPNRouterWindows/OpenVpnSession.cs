using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal class OpenVpnSessionException : Exception
    {
        public Func<Task> RetryCleanup { get; private set; }

        public OpenVpnSessionException(string message, Func<Task> retryCleanup = null) : base(message)
        {
            RetryCleanup = retryCleanup;
        }
    }

    internal abstract class VpnEndpointPendingException : OpenVpnSessionException
    {
        public const int Retries = 2;
        public static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(2);
        protected VpnEndpointPendingException(string message) : base(message) { }
    }

    internal sealed class OpenVpnTapDns
    {
        internal const string FileName = "tap-dns";
        private readonly string path, id, name;
        private bool recorded;

        internal OpenVpnTapDns(string directory, string id, string name)
        {
            path = Path.Combine(directory, FileName);
            this.id = id;
            this.name = name;
        }

        // Even an empty first result is final: later DNS changes may belong to the administrator.
        internal void RecordFirst(IPAddress[] dns)
        {
            if (recorded) return;
            if (dns.Length != 0)
            {
                File.WriteAllLines(path + ".tmp", new[] { id, name }.Concat(dns.Select(ip => ip.ToString())));
                AtomicFile.Commit(path + ".tmp", path, false);
            }
            recorded = true;
        }

        internal static bool TryRestore(string[] saved, string id, string name, OperationalStatus status,
            IPAddress[] dns, Action reset)
        {
            if (saved.Length < 3 || saved[0] != id || !string.Equals(saved[1], name, StringComparison.OrdinalIgnoreCase) ||
                !saved.Skip(2).SequenceEqual(dns.Select(ip => ip.ToString()))) return true;
            // The private engine dies with its job, but TAP can report the disconnect later.
            if (status != OperationalStatus.Down) return false;
            reset();
            return true;
        }

        internal static bool TryRestore(string directory)
        {
            string path = Path.Combine(directory, FileName);
            if (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return true;
            string[] saved = File.ReadAllLines(path);
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.Id != saved.FirstOrDefault() || !adapter.Supports(NetworkInterfaceComponent.IPv4)) continue;
                var properties = adapter.GetIPProperties();
                return TryRestore(saved, adapter.Id, adapter.Name, adapter.OperationalStatus,
                    WindowsIPv4.DnsServers(properties).Distinct().ToArray(),
                    () => Reset(properties.GetIPv4Properties().Index));
            }
            return true;
        }

        private static void Reset(int index)
        {
            // Only an adapter without IPv4 DNS is accepted when the tunnel is created.
            using (var reset = VpnProcess.Start(Path.Combine(Environment.SystemDirectory, "netsh.exe"),
                "interface ipv4 set dnsservers name=" + index.ToString(CultureInfo.InvariantCulture) + " source=dhcp",
                Environment.SystemDirectory))
            {
                if (!reset.WaitForExit(5000) || reset.ExitCode != 0)
                    throw new OpenVpnSessionException("Не удалось восстановить DNS адаптера OpenVPN.");
            }
        }
    }

    internal static class OpenVpnSession
    {
        private const string PersonalAdapter = "Commutator";
        private const string WorkAdapter = "Commutator Work";
        private const int ServiceHexFieldBytes = 20;
        private const uint EntireIPv4 = 0;
        private static readonly uint HalfMask = BitConverter.ToUInt32(new byte[] { 128, 0, 0, 0 }, 0);

        internal static async Task<bool> PrepareTunnelsAsync(IEnumerable<RoutingTunnel> tunnels,
            Action<RoutingTunnel, IPAddress> reserve, Func<bool> isCurrent, CancellationToken stop, int timeoutMs = 30000,
            Action<string> trace = null)
        {
            // Revalidate even engines that started probing while other adapters were pending.
            // Keep the guard until we can select the initial routes and DNS together.
            var elapsed = Stopwatch.StartNew();
            while (isCurrent())
            {
                stop.ThrowIfCancellationRequested();
                bool waiting = false;
                foreach (var tunnel in tunnels)
                {
                    tunnel.Refresh(address => reserve(tunnel, address));
                    // A nested administrator config must still select its endpoint before NRPT.
                    if (tunnel.Endpoints.Count == 0)
                    {
                        if (tunnel.HasExited)
                        {
                            tunnel.FinishStartup(trace, "отказ");
                            throw new OpenVpnSessionException(await tunnel.ExitMessageAsync());
                        }
                        if (elapsed.Elapsed >= TimeSpan.FromSeconds(45))
                        {
                            tunnel.FinishStartup(trace, "сервер не выбран");
                            throw new OpenVpnSessionException("OpenVPN не выбрал доступный адрес сервера IPv4.");
                        }
                        waiting = true;
                    }
                    else if (!tunnel.Upstream.Connected && !tunnel.StartupFailed && elapsed.ElapsedMilliseconds < timeoutMs)
                        waiting = true;
                    else if (tunnel.Starting)
                        tunnel.FinishStartup(trace, tunnel.Upstream.Connected ? "готов" :
                            tunnel.StartupFailed ? "отказ" : "истекло ожидание");
                }
                if (!waiting)
                {
                    stop.ThrowIfCancellationRequested();
                    return isCurrent();
                }
                await Task.Delay(250, stop);
            }
            return false;
        }

        internal static async Task<bool> ConfirmTunnelAsync(RoutingTunnel tunnel, Action<IPAddress> reserve,
            Func<CancellationToken, Task<bool>> probe, CancellationToken stop, int graceMs = 5000)
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                if (graceMs > 0) deadline.CancelAfter(graceMs);
                var token = deadline.Token;
                try
                {
                    token.ThrowIfCancellationRequested();
                    tunnel.Refresh(reserve);
                    while (!tunnel.HasExited)
                    {
                        if (tunnel.CanProbe)
                        {
                            var path = tunnel.Upstream;
                            uint gateway = path.NextHop;
                            var servers = path.AdapterDns.ToArray();
                            bool answered = await probe(token);
                            token.ThrowIfCancellationRequested();
                            tunnel.Refresh(reserve);
                            if (answered && !tunnel.HasExited && path.Connected &&
                                path.NextHop == gateway && path.AdapterDns.SequenceEqual(servers)) return true;
                        }
                        if (graceMs == 0) break;
                        await Task.Delay(250, token);
                        tunnel.Refresh(reserve);
                    }
                }
                catch (OperationCanceledException) { stop.ThrowIfCancellationRequested(); }
                return false;
            }
        }

        internal static async Task<string[]> CheckRetainedAsync(IReadOnlyDictionary<string, RoutingTunnel> tunnels,
            ISet<string> desired, Func<string, string> fingerprint, Action<RoutingTunnel, IPAddress> reserve,
            SplitRoutingSession routing, Action<string> trace, CancellationToken stop, int graceMs = 5000)
        {
            var restart = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var pair in tunnels)
            {
                var tunnel = pair.Value;
                if (!desired.Contains(pair.Key) || tunnel.HasExited || tunnel.Fingerprint == null ||
                    fingerprint(pair.Key) != tunnel.Fingerprint)
                {
                    restart.Add(pair.Key);
                    continue;
                }
                var wg = tunnel as WireGuardTunnel;
                if (wg != null) wg.SetTrace(trace);
                foreach (var address in tunnel.Pinned) reserve(tunnel, address);
                routing.RestoreHosts(tunnel);
            }
            // A silent peer must not consume the recovery window of other VPNs.
            var results = await Task.WhenAll(tunnels.Where(item => !restart.Contains(item.Key)).Select(async pair =>
            {
                var tunnel = pair.Value;
                bool confirmed = await ConfirmTunnelAsync(tunnel, address => reserve(tunnel, address),
                    token => routing.ProbeTunnelAsync(pair.Key, tunnel.Upstream, token), stop, graceMs);
                trace("Восстановление VPN · " + tunnel.GetType().Name + " if=" + tunnel.Index +
                    (confirmed ? " · ответ DNS подтверждён, туннель сохранён" :
                    " · связь не подтверждена, перезапуск профиля"));
                return confirmed ? null : pair.Key;
            }));
            restart.UnionWith(results.Where(profile => profile != null));
            return restart.ToArray();
        }

        public static async Task RunDirectionsAsync(string catalog, VpnProfiles profiles, RoutingUpdates updates, CancellationToken stop,
            Action<string, string[]> showStatus)
        {
            using (var identity = WindowsIdentity.GetCurrent())
                if (!identity.IsSystem)
                    throw new OpenVpnSessionException("Для настройки DNS и маршрутов нужны права службы Коммутатора.");
            var elapsed = Stopwatch.StartNew();
            var stage = Stopwatch.StartNew();
            Action<string> completed = name =>
            {
                updates.Trace("Запуск · " + name + " · этап=" + stage.ElapsedMilliseconds +
                    " мс всего=" + elapsed.ElapsedMilliseconds + " мс");
                stage.Restart();
            };
            bool privateEngines = File.Exists(Path.Combine(catalog, "private-engines"));
            if (privateEngines)
            {
                Environment.SetEnvironmentVariable("OPENSSL_MODULES", Path.Combine(catalog, "OpenVPN"));
                if (updates.Current.TunnelProfiles.Any(profile => !VpnProfiles.IsWireGuard(profile) && !VpnProfiles.IsXray(profile)))
                {
                    await EnsurePrivateAdaptersAsync(catalog, Tunnel.AdapterNames, () =>
                    {
                        updates.Trace("Восстановление адаптеров TAP");
                        return RestorePrivateAdaptersAsync(catalog, stop);
                    }, stop);
                    completed("подготовка TAP");
                }
            }
            var baseline = WindowsIPv4.ReadRoutes();
            var gateways = CheckBaseline(baseline);
            var routing = new SplitRoutingSession(catalog, gateways, updates.Diagnostics);
            var pool = new TunnelPool<RoutingTunnel>(updates.EndpointRetries);
            var pendingCleanup = new List<RoutingTunnel>();
            var cleanedAdapters = new Dictionary<uint, RoutingTunnel>();
            var wintunNames = Enumerable.Range(1, RoutingDirections.MaxDirections).Select(number => number == 1 ? PersonalAdapter :
                number == 2 ? WorkAdapter : "Commutator " + number.ToString(CultureInfo.InvariantCulture)).ToArray();
            var tapNames = Enumerable.Range(1, RoutingDirections.MaxDirections).Select(TapName).ToArray();
            bool useTap = false;
            string amnezia = WireGuardTunnel.InstalledExecutable(catalog);
            string xray = null;
            uint servicePid = 0;
            string openVpn = null;
            var subscriptionProfiles = new Dictionary<string, XrayProfile>(StringComparer.OrdinalIgnoreCase);
            // What each saved profile was when its tunnel started, so a new login or server restarts it alone.
            var startedFingerprints = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            Action<RoutingTunnel, IPAddress> reserve = (tunnel, endpoint) =>
            {
                if (tunnel.Endpoints.ContainsKey(endpoint)) return;
                bool udpOnly = tunnel is WireGuardTunnel;
                string executable = udpOnly ? amnezia : tunnel is XrayTunnel ? xray : openVpn;
                tunnel.Endpoints.Add(endpoint, routing.ReserveTransport(new TransportPermission(executable, endpoint, udpOnly)));
                updates.Trace("Сервер VPN · " + tunnel.GetType().Name + " ip=" + endpoint);
            };
            bool configured = false;
            Func<string, CancellationToken, Task<RoutingTunnel>> launch = async (profile, token) =>
            {
                token.ThrowIfCancellationRequested();
                // Taken before the profile is read: a change made meanwhile restarts it once more.
                startedFingerprints[profile] = profiles.Fingerprint(profile);
                if (VpnProfiles.IsXray(profile))
                {
                    XrayProfile config;
                    if (!subscriptionProfiles.TryGetValue(profile, out config))
                        config = profiles.ReadXray(profile);
                    var endpoint = routing.ResolveEndpoints(config.Host, token).First();
                    var download = config.DownloadHost == null ? null : routing.ResolveEndpoints(config.DownloadHost, token).First();
                    var xrayTunnel = new XrayTunnel(profiles);
                    pendingCleanup.Add(xrayTunnel);
                    reserve(xrayTunnel, endpoint);
                    if (download != null)
                        reserve(xrayTunnel, download);
                    await xrayTunnel.StartAsync(xray, config, endpoint, download, gateways[0].InterfaceIndex, token, pendingCleanup);
                    lock (cleanedAdapters) cleanedAdapters[xrayTunnel.Index] = xrayTunnel;
                    return xrayTunnel;
                }
                if (VpnProfiles.IsWireGuard(profile))
                {
                    var config = profiles.ReadWireGuard(profile);
                    var wireGuard = new WireGuardTunnel(catalog, updates.Trace);
                    var endpoint = routing.ResolveEndpoints(config.Host, token, wireGuard).First();
                    wireGuard.ReserveAddresses(config.Addresses, pendingCleanup);
                    pendingCleanup.Add(wireGuard);
                    reserve(wireGuard, endpoint);
                    // StartService itself can block before the first adapter poll.
                    await Task.Run(() => wireGuard.StartAsync(amnezia, config, endpoint, token), token);
                    lock (cleanedAdapters) cleanedAdapters[wireGuard.Index] = wireGuard;
                    return wireGuard;
                }
                var existing = Tunnel.AdapterNames();
                string adapter = (useTap ? tapNames : wintunNames).FirstOrDefault(name => existing.Contains(name) &&
                    pendingCleanup.OfType<Tunnel>().All(tunnelInUse => tunnelInUse.AdapterName != name));
                if (adapter == null)
                    throw new OpenVpnSessionException("Подготовьте дополнительный свободный адаптер OpenVPN для Коммутатора.");
                var tunnel = new Tunnel(adapter, useTap);
                pendingCleanup.Add(tunnel);
                lock (cleanedAdapters) cleanedAdapters[tunnel.Index] = tunnel;
                Func<string, IPAddress[]> resolve = host => routing.ResolveEndpoints(host, token, tunnel);
                Action<IPAddress> reserveEndpoint = endpoint => reserve(tunnel, endpoint);
                bool trusted = Path.IsPathRooted(profile);
                IPv4Network[] networks;
                string path = trusted ? profiles.PrepareTrusted(profile, tunnel.RuntimeDirectories, resolve, out networks, reserveEndpoint)
                    : profiles.Prepare(profile, tunnel.RuntimeDirectories, resolve, out networks, reserveEndpoint);
                string workingDirectory = trusted ? Path.GetDirectoryName(profile) : Path.GetDirectoryName(path);
                string log = profiles.CreateRuntimeLog(tunnel.RuntimeDirectories);
                await tunnel.StartAsync(path, workingDirectory, log, networks, servicePid, openVpn, token);
                return tunnel;
            };
            Func<string, CancellationToken, Task<RoutingTunnel>> startTunnel = async (profile, token) =>
            {
                var timer = Stopwatch.StartNew();
                try
                {
                    var engine = await launch(profile, token);
                    if (!configured)
                        engine.EngineStarted(timer, updates.Trace);
                    return engine;
                }
                catch (Exception error)
                {
                    string kind = VpnProfiles.IsXray(profile) ? "Xray" :
                        VpnProfiles.IsWireGuard(profile) ? "AmneziaWG/WireGuard" : "OpenVPN";
                    updates.Trace("Запуск · " + kind + " · " + error.GetType().Name +
                        " · запуск=" + timer.ElapsedMilliseconds + " мс");
                    throw;
                }
            };
            Func<RoutingTunnel, Task> stopTunnel = async tunnel =>
            {
                await tunnel.StopAsync(updates.Trace);
                pendingCleanup.Remove(tunnel);
            };
            Func<Task> stopOrphans = async () =>
            {
                foreach (var orphan in pendingCleanup.Where(tunnel => !pool.Items.Values.Contains(tunnel)).ToArray())
                    await stopTunnel(orphan);
            };
            Func<Task> beforeDnsRetry = async () =>
            {
                await stopOrphans();
                await Task.Delay(VpnEndpointDnsException.RetryDelay, stop);
            };
            Func<IEnumerable<KeyValuePair<string, DnsUpstream>>> paths = () => pool.Items.Select(pair =>
                new KeyValuePair<string, DnsUpstream>(pair.Key, pair.Value.Upstream));

            ExceptionDispatchInfo failure = null;
            var polling = CancellationTokenSource.CreateLinkedTokenSource(stop);
            Task monitor = null;
            try
            {
                updates.BeginSession(routing);
                completed("подготовка маршрутизации и фильтров");
                updates.Trace("Защита сеанса установлена · запуск туннелей");
                RoutingDirections applied = null;
                string applicationError = null;
                while (!stop.IsCancellationRequested && !updates.Stopping)
                {
                    var settings = updates.Current;
                    if (settings != applied)
                    {
                        try
                        {
                            var desired = new HashSet<string>(settings.TunnelProfiles, StringComparer.OrdinalIgnoreCase);
                            var subscriptions = new Dictionary<string, XraySubscription>();
                            subscriptionProfiles = desired.Where(VpnProfiles.IsSubscriptionServer)
                                .ToDictionary(profile => profile, profile => profiles.ReadXray(profile, subscriptions),
                                    StringComparer.OrdinalIgnoreCase);
                            var changedProfiles = new HashSet<string>(pool.Items.Where(pair =>
                                subscriptionProfiles.ContainsKey(pair.Key) &&
                                ((XrayTunnel)pair.Value).ProfileFingerprint != subscriptionProfiles[pair.Key].Fingerprint)
                                .Select(pair => pair.Key), StringComparer.OrdinalIgnoreCase);
                            changedProfiles.UnionWith(VpnProfiles.Changed(pool.Items.Keys.Where(desired.Contains),
                                startedFingerprints, profiles.Fingerprint));
                            var adapters = Tunnel.AdapterNames();
                            int openVpnCount = desired.Count(profile => !VpnProfiles.IsWireGuard(profile) && !VpnProfiles.IsXray(profile));
                            bool needsWireGuard = desired.Any(VpnProfiles.IsWireGuard);
                            bool needsXray = desired.Any(VpnProfiles.IsXray);
                            if (needsWireGuard && amnezia == null)
                                throw new OpenVpnSessionException("Установите AmneziaWG для Windows вместе с утилитой awg.exe.");
                            if (needsXray && xray == null)
                            {
                                xray = XrayTunnel.InstalledExecutable(catalog);
                                if (xray == null)
                                    throw new OpenVpnSessionException("Установите xray.exe и wintun.dll по инструкции стенда.");
                            }
                            bool needsDynamicWintun = needsWireGuard || needsXray;
                            // Wintun's orphan cleanup can remove OpenVPN's persistent Wintun adapters.
                            if (needsDynamicWintun && wintunNames.Any(adapters.Contains))
                                throw new OpenVpnSessionException("Для совместной работы VPN замените адаптеры Wintun Коммутатора на TAP-Windows6 по инструкции стенда.");
                            useTap = tapNames.Count(adapters.Contains) >= openVpnCount;
                            if (!useTap && (privateEngines || needsDynamicWintun || openVpnCount > wintunNames.Count(adapters.Contains)))
                                throw new OpenVpnSessionException(needsDynamicWintun
                                    ? "Подготовьте адаптеры TAP-Windows6 для совместной работы OpenVPN с другими VPN."
                                    : "Для каждого одновременного подключения OpenVPN нужен свободный адаптер.");
                            if (openVpnCount != 0 && openVpn == null)
                            {
                                string executable = Path.Combine(catalog, "OpenVPN", "openvpn.exe");
                                if (privateEngines)
                                {
                                    if (!File.Exists(executable) ||
                                        new[] { Path.GetDirectoryName(executable), executable }.Any(item =>
                                            (File.GetAttributes(item) & FileAttributes.ReparsePoint) != 0))
                                        throw new OpenVpnSessionException("Движок OpenVPN Коммутатора отсутствует или повреждён.");
                                }
                                else
                                {
                                    servicePid = FindInteractiveService();
                                    using (var service = Process.GetProcessById((int)servicePid))
                                        executable = Path.Combine(Path.GetDirectoryName(service.MainModule.FileName), "openvpn.exe");
                                }
                                openVpn = executable;
                            }
                            if (updates.Handoff.Owned)
                            {
                                if (!updates.ConfirmStartup()) break;
                                // Renew all transport permissions before waiting on any engine.
                                updates.Handoff.Take((profile, tunnel) =>
                                {
                                    // A replacement may get the same TAP index. Its
                                    // baseline must also predate the first VPN.
                                    baseline = baseline.Where(row => row.InterfaceIndex != tunnel.Index)
                                        .Concat(tunnel.OriginalRoutes).ToArray();
                                    pendingCleanup.Add(tunnel);
                                    cleanedAdapters[tunnel.Index] = tunnel;
                                    startedFingerprints[profile] = tunnel.Fingerprint;
                                    pool.Adopt(profile, tunnel);
                                });
                                changedProfiles.UnionWith(await CheckRetainedAsync(pool.Items, desired, profiles.Fingerprint,
                                    reserve, routing, updates.Trace, stop));
                                if (!updates.ConfirmStartup()) break;
                            }
                            if (configured && (changedProfiles.Count != 0 || pool.Items.Keys.Any(profile => !desired.Contains(profile))))
                                routing.Configure(settings, paths().Where(pair => desired.Contains(pair.Key) && !changedProfiles.Contains(pair.Key)));
                            bool complete = await pool.ApplyAsync(desired, startTunnel, stopTunnel, changedProfiles,
                                configured ? null : beforeDnsRetry, stop);
                            if (!configured)
                            {
                                Func<bool> current = () => settings == updates.Current && !updates.Stopping;
                                Action refresh = () =>
                                {
                                    foreach (var tunnel in pool.Items.Values)
                                        tunnel.Refresh(address => reserve(tunnel, address));
                                };
                                completed("запуск процессов VPN");
                                if (!await PrepareTunnelsAsync(pool.Items.Values, reserve, current, stop, trace: updates.Trace))
                                {
                                    await stopOrphans();
                                    continue;
                                }
                                completed("проверка туннелей");
                                await updates.DnsReady;
                                completed("ожидание системного DNS");
                                if (!updates.ConfirmStartup()) break;
                                if (!await routing.ConfigureInitialAsync(settings, paths(), current, stop, refresh))
                                {
                                    await stopOrphans();
                                    continue;
                                }
                                completed("проверка маршрутов");
#if FAKEIP
#if SINGBOX
                                if (!routing.EnsureNative(stop, updates.Trace))
                                {
                                    await Task.Delay(250, stop);
                                    continue;
                                }
#else
                                routing.EnsureVirtualAdapter(stop, updates.Trace);
#endif
                                completed("подготовка FakeIP");
#endif
                                if (!updates.ConfirmStartup()) break;
                                if (!updates.ActivateDns(routing, settings))
                                {
                                    await stopOrphans();
                                    continue;
                                }
                            }
                            else
                            {
                                routing.Configure(settings, paths());
                                await SplitRoutingSession.FlushDnsAsync();
                            }
                            configured = true;
                            applicationError = complete ? null : "Не удалось разрешить имя одного из серверов VPN.";
                        }
                        catch (Exception error)
                        {
                            if (!configured || stop.IsCancellationRequested)
                                throw;
                            applicationError = FailureMessage(error);
                            updates.Trace("Ошибка применения настроек · " + RoutingJournal.Error(error));
                            // A failed new tunnel never grants access via a different direction.
                            var retained = new HashSet<string>(settings.TunnelProfiles, StringComparer.OrdinalIgnoreCase);
                            routing.Configure(settings, paths().Where(pair => retained.Contains(pair.Key)));
                        }
                        await stopOrphans();
                        applied = settings;
                        updates.Applied = applied;
                        if (monitor == null)
                            monitor = Task.Run(() => new ResolverMonitor().RunAsync(routing, updates, polling.Token));
                        updates.XrayChecks = pool.Items.Where(pair => pair.Value is XrayTunnel)
                            .ToDictionary(pair => pair.Key, pair => (XrayTunnel)pair.Value, StringComparer.OrdinalIgnoreCase);
                    }

                    if (!routing.DnsPathsReady || !updates.Dns.Ready || updates.Dns.Current == null)
                        throw new OpenVpnSessionException("Системный DNS Коммутатора остановился.");
                    bool changed = false;
                    var states = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    var ready = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var pair in pool.Items)
                    {
                        if (!applied.TunnelProfiles.Contains(pair.Key, StringComparer.OrdinalIgnoreCase))
                            continue;
                        var tunnel = pair.Value;
                        bool transition = tunnel.Refresh(address => reserve(tunnel, address));
                        changed |= transition;
                        var wireGuard = tunnel as WireGuardTunnel;
                        if (transition)
                            updates.Trace("Туннель " + tunnel.GetType().Name + " if=" + tunnel.Index +
                                " подключён=" + tunnel.Upstream.Connected + " завершён=" + tunnel.HasExited +
                                (wireGuard == null ? "" : wireGuard.HandshakeStatus));
                        if (wireGuard != null) wireGuard.ReportAddressFailure(updates.Diagnostics);
                        states[pair.Key] = tunnel.Upstream.Connected ? "Подключён" : tunnel.HasExited
                            ? await tunnel.ExitMessageAsync() : tunnel.DisconnectedMessage;
                    }
                    if (changed)
                    {
                        routing.Configure(applied, paths());
                        await SplitRoutingSession.FlushDnsAsync();
                    }
                    else
                        routing.RetryRoutes();
#if SINGBOX
                    if (!routing.EnsureNative(stop, updates.Trace))
                    {
                        var activeLanes = applied.Items.Where(item => item.Enabled).ToArray();
                        updates.Degraded = true;
                        updates.Health = activeLanes.ToDictionary(item => item.Id, item => DirectionHealth.Pending);
                        showStatus("Восстановление sing-box. Защита действует.",
                            activeLanes.SelectMany(item => new[] { item.Id, "Восстановление маршрутизации" }).ToArray());
                        await Task.Delay(250, stop);
                        continue;
                    }
#elif FAKEIP
                    routing.EnsureVirtualAdapter(stop, updates.Trace);
#endif
                    routing.MaintainBindings();
                    var reportedRules = updates.ServerRules.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase);
                    foreach (var pair in pool.Items)
                        reportedRules[Path.GetFileName(pair.Key)] = pair.Value.Upstream.ServerRules;
                    updates.ServerRules = reportedRules;
                    states[RoutingDirections.Direct] = routing.HasNetworkDns ? "Подключён" : "Нет DNS обычной сети";
                    if (routing.HasNetworkDns)
                        ready.Add(RoutingDirections.Direct);
                    foreach (var pair in pool.Items.Where(pair => pair.Value.Upstream.Connected))
                    {
                        var upstream = pair.Value.Upstream;
                        if (upstream.Servers.Length == 0)
                            states[pair.Key] = upstream.HasTunnelDns ? "Подключён · DNS VPN недоступен" : "Подключён · DNS VPN не настроен";
                        else
                            ready.Add(pair.Key);
                    }
                    var enabled = applied.Items.Where(item => item.Enabled).ToArray();
                    var decisions = enabled.ToDictionary(item => item.Id, routing.DecisionFor);
                    var pending = routing.PendingDirections();
                    var health = enabled.ToDictionary(item => item.Id, item =>
                        decisions[item.Id] == RoutingDecision.Failed ? DirectionHealth.Failed :
                        pending.Contains(item) ? DirectionHealth.Pending :
                        decisions[item.Id].Health(ready.Contains(item.Profile)), StringComparer.Ordinal);
                    var rest = enabled.FirstOrDefault(item => item.Id == applied.Fallback);
                    bool restReady = !pending.Contains(rest) &&
                        routing.DecisionFor(rest).Health(ready.Contains(applied.FallbackProfile)) == DirectionHealth.Ready;
                    bool available = restReady && health.Values.All(value => value == DirectionHealth.Ready);
                    updates.Health = health;
                    updates.Degraded = applicationError != null || !available;
                    showStatus(applicationError ?? (available ? "Маршрутизация IPv4 включена" :
                        restReady || health.Values.Contains(DirectionHealth.Ready) ? "Маршрутизация работает частично." : "Подключения недоступны."),
                        enabled.SelectMany(item =>
                        {
                            string state;
                            if (decisions[item.Id] == RoutingDecision.Failed)
                                state = "Не удалось определить путь · Трафик заблокирован";
                            else if (item.Profile.Length == 0)
                                state = "VPN не выбран · Трафик заблокирован";
                            else
                            {
                                if (!states.TryGetValue(item.Profile, out state))
                                    state = "Нет подключения";
                                if (health[item.Id] == DirectionHealth.Pending) state = "Часть маршрутов не подтверждена · Трафик по ним заблокирован";
                                if (health[item.Id] == DirectionHealth.Blocked) state += " · Трафик заблокирован";
                                if (health[item.Id] == DirectionHealth.DirectFallback) state += " · Прямой выход";
                            }
                            return new[] { item.Id, state };
                        }).ToArray());
                    // Outage policy can be in effect even when a VPN has not connected.
                    updates.InitialPolicy.TrySetResult(true);
                    await Task.Delay(500, stop);
                }
            }
            catch (Exception error)
            {
                if (!(error is OperationCanceledException) || !stop.IsCancellationRequested)
                {
                    updates.Trace("Ошибка маршрутизации · " + RoutingJournal.Error(error));
                    failure = ExceptionDispatchInfo.Capture(error);
                }
            }
            polling.Cancel();
            try { updates.EndSession(); }
            catch (OpenVpnSessionException error) { failure = ExceptionDispatchInfo.Capture(error); }
            if (monitor != null) await monitor;
            polling.Dispose();
            if (failure != null && configured && updates.Session == null && !updates.Stopping && !stop.IsCancellationRequested)
            {
                updates.InitialPolicy.TrySetResult(false);
                updates.Degraded = true;
                var active = (updates.Applied ?? updates.Current).Items.Where(item => item.Enabled).ToArray();
                updates.Health = active.ToDictionary(item => item.Id, item => DirectionHealth.Failed, StringComparer.Ordinal);
                showStatus(FailureMessage(failure.SourceException) + " Защита трафика действует.",
                    active.SelectMany(item => new[] { item.Id, "Ошибка маршрутизации · Действует защита трафика" }).ToArray());
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
            }

            // Windows can briefly list a server route without selecting it.
            // Let the regular guarded endpoint retry reuse the same engines.
            bool retryPin = !configured && failure != null && failure.SourceException is VpnEndpointRoutePendingException;
            var preserve = pool.Items.Where(pair => (updates.KeepTunnels && failure == null || retryPin) &&
                (configured || pair.Value.OriginalRoutes != null) && !(pair.Value is XrayTunnel) &&
                !pair.Value.HasExited && (pair.Value.Endpoints.Count != 0 || pair.Value.Pinned.Length != 0) &&
                startedFingerprints[pair.Key] != null)
                .ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase);
            Func<Task> cleanup = async () =>
            {
                updates.Trace("Очистка · снятие разрешений · туннелей=" + pendingCleanup.Count);
                updates.EndSession();
                var closing = pendingCleanup.Except(preserve.Values).ToArray();
                foreach (var tunnel in closing)
                    tunnel.SignalStop();
                foreach (var tunnel in closing)
                    await stopTunnel(tunnel);
                await updates.Dns.Drained;
                updates.Trace("Очистка · прежние запросы DNS завершены, удаление маршрутов");
                await routing.StopAsync();
                updates.Trace("Очистка · проверка таблицы маршрутов и адаптеров");
                VerifyCleanup(baseline, gateways, cleanedAdapters.Values.Except(preserve.Values).Where(tunnel => tunnel.WasRequested).ToArray(),
                    WindowsIPv4.ReadRoutes());
                foreach (var pair in preserve)
                {
                    updates.Handoff.Save(pair.Key, pair.Value, startedFingerprints[pair.Key], baseline, gateways);
                    pendingCleanup.Remove(pair.Value);
                    updates.Trace("Пауза VPN · " + pair.Value.GetType().Name + " if=" + pair.Value.Index);
                }
            };
            try { await cleanup(); }
            catch (Exception error)
            {
                string message = FailureMessage(error);
                if (failure != null)
                    message = FailureMessage(failure.SourceException) + " " + message;
                throw new OpenVpnSessionException(message, cleanup);
            }
            if (failure != null)
                failure.Throw();
        }

        public static string FailureMessage(Exception error)
        {
            if (error is OpenVpnSessionException)
                return error.Message;
            if (error is TimeoutException)
                return "Служба OpenVPN не ответила. Проверьте, что она запущена.";
            return "Ошибка Windows при работе с VPN (0x" + error.HResult.ToString("X8") + ").";
        }

        private static string TapName(int number)
        {
            return number == 1 ? "Commutator TAP" : "Commutator TAP " + number.ToString(CultureInfo.InvariantCulture);
        }

        internal static Task EnsurePrivateAdaptersAsync(string catalog, Func<HashSet<string>> adapterNames,
            Func<Task> repair, CancellationToken stop)
        {
            stop.ThrowIfCancellationRequested();
            // Mirror Restore-CommutatorTapAdapters' no-op case only. The installer
            // still owns creation and repair. Tunnel checks identity and DNS on use.
            int count;
            string marker = Path.Combine(catalog, "private-engines");
            if (File.Exists(marker) && File.Exists(Path.Combine(catalog, "OpenVPN", "tapctl.exe")) &&
                int.TryParse(File.ReadAllText(marker), NumberStyles.Integer, CultureInfo.InvariantCulture, out count) &&
                count >= 1 && count <= RoutingDirections.MaxDirections)
            {
                var existing = adapterNames();
                if (Enumerable.Range(1, count).Select(TapName).All(existing.Contains))
                    return Task.FromResult(true);
            }
            stop.ThrowIfCancellationRequested();
            return repair();
        }

        private static async Task RestorePrivateAdaptersAsync(string catalog, CancellationToken stop)
        {
            string directory = Path.GetDirectoryName(catalog);
            string shell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            string script = Path.Combine(directory, "setup-windows.ps1");
            using (var repair = VpnProcess.Start(shell, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" +
                script + "\" -RestoreAdapters", directory))
            {
                var elapsed = Stopwatch.StartNew();
                while (!repair.WaitForExit(0))
                {
                    if (elapsed.Elapsed >= TimeSpan.FromSeconds(60))
                        throw new OpenVpnSessionException("Восстановление адаптеров OpenVPN не завершилось вовремя.");
                    await Task.Delay(250, stop);
                }
                if (repair.ExitCode != 0)
                    throw new OpenVpnSessionException("Не удалось восстановить адаптеры TAP-Windows6 Коммутатора.");
            }
        }

        private sealed class Tunnel : RoutingTunnel
        {
            private readonly string adapterName, adapterId;
            private readonly bool useTap;
            private readonly TaskCompletionSource<int> started = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            private EventWaitHandle exit;
            private NamedPipeClientStream pipe;
            private VpnProcess process;
            private OpenVpnTapDns privateTapDns;
            private OpenVpnRuleReader ruleReader;
            public string AdapterName { get { return adapterName; } }
            private Task<string> Finished { get; set; }
            public override bool HasExited { get { return Finished != null && Finished.IsCompleted; } }
            public override bool StartupFailed { get { return HasExited || ruleReader.FailureMessage != null; } }

            public Tunnel(string adapterName, bool useTap)
            {
                this.adapterName = adapterName;
                this.useTap = useTap;
                var adapter = FindAdapter(adapterName);
                if (adapter == null)
                    throw new OpenVpnSessionException("На стенде нужен адаптер OpenVPN «" + adapterName + "».");
                adapterId = adapter.Id;
                Upstream = new DnsUpstream(AdapterIndex(adapter));
                if (WindowsIPv4.DnsServers(adapter.GetIPProperties()).Any())
                    throw new OpenVpnSessionException("На адаптере «" + adapterName + "» уже настроен DNS. Нужен свободный адаптер стенда.");
            }

            public async Task StartAsync(string profile, string workingDirectory, string log, IPv4Network[] networks,
                uint servicePid, string executable, CancellationToken stop)
            {
                ruleReader = new OpenVpnRuleReader(log, networks);
                Upstream.ServerRules = ruleReader.Rules;
                string eventName = VpnProfiles.OpenVpnStopEvent(log);
                exit = new EventWaitHandle(false, EventResetMode.ManualReset, eventName);
                // Session cancellation revokes routing. Only the engine owner
                // signals exit, after it has decided whether to keep this TAP.
                if (stop.IsCancellationRequested)
                {
                    Finished = Task.FromResult<string>(null);
                    return;
                }

                string options = Options(profile, log, servicePid == 0, eventName);
                if (servicePid == 0)
                {
                    privateTapDns = new OpenVpnTapDns(Path.GetDirectoryName(log), adapterId, adapterName);
                    process = VpnProcess.Start(executable, options, workingDirectory);
                    started.TrySetResult(0);
                    WasRequested = true;
                    Finished = WaitForProcessAsync();
                    return;
                }
                pipe = new NamedPipeClientStream(".", @"openvpn\service", PipeDirection.InOut,
                    PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
                await Task.Run(() => pipe.Connect(3000));

                // The pipe name alone does not identify the privileged service.
                uint serverPid;
                if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out serverPid) || serverPid != servicePid)
                    throw new OpenVpnSessionException("Не удалось подтвердить, что канал принадлежит службе OpenVPN.");
                pipe.ReadMode = PipeTransmissionMode.Message;
                byte[] request = Encoding.Unicode.GetBytes(workingDirectory + "\0" + options + "\0\0");
                WasRequested = true;
                await pipe.WriteAsync(request, 0, request.Length);
                Finished = ReadServiceAsync(pipe, started);
            }

            private async Task<string> WaitForProcessAsync()
            {
                while (!process.WaitForExit(0))
                    await Task.Delay(200);
                uint code = process.ExitCode;
                return code == 0 ? null : "OpenVPN завершился с ошибкой 0x" +
                    code.ToString("X8", CultureInfo.InvariantCulture) + ".";
            }

            public override async Task<string> ExitMessageAsync()
            {
                string exitMessage;
                try { exitMessage = await Finished; }
                catch (Exception error) { exitMessage = FailureMessage(error); }
                // Read the final lines after the process exits, before the runtime directory is removed.
                try { ruleReader.Read(); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                return ruleReader.FailureMessage ?? exitMessage ?? "OpenVPN завершил подключение.";
            }

            private bool ReserveObservedEndpoint(Action<IPAddress> reserve)
            {
                ruleReader.Read();
                var remote = ruleReader.RemoteAddress;
                if (remote == null || Endpoints.ContainsKey(remote))
                    return false;
                // Administrator-installed profiles can keep their original remote selection.
                reserve(remote);
                return true;
            }

            public override bool Refresh(Action<IPAddress> reserve)
            {
                bool newEndpoint = ReserveObservedEndpoint(reserve);
                uint nextHop;
                var dns = ReadConnectedDns(out nextHop);
                bool changed = newEndpoint || Upstream.Connected != (dns != null) || Upstream.ServerRules != ruleReader.Rules ||
                    Upstream.NextHop != nextHop || (dns != null && !Upstream.AdapterDns.SequenceEqual(dns));
                Upstream.Connected = dns != null;
                Upstream.NextHop = nextHop;
                if (dns != null)
                {
                    if (privateTapDns != null) privateTapDns.RecordFirst(dns);
                    Upstream.AdapterDns = dns;
                }
                Upstream.ServerRules = ruleReader.Rules;
                return changed;
            }

            private IPAddress[] ReadConnectedDns(out uint nextHop)
            {
                nextHop = 0;
                if (!started.Task.IsCompleted || Finished.IsCompleted || !ruleReader.Connected)
                    return null;
                var adapter = FindAdapter(adapterName);
                if (adapter == null || adapter.Id != adapterId || adapter.OperationalStatus != OperationalStatus.Up)
                    return null;
                var properties = adapter.GetIPProperties();
                // OpenVPN reports completion while Windows can still reject the
                // tunnel's source address during duplicate address detection.
                var addresses = properties.UnicastAddresses.Where(entry =>
                    entry.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                    entry.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred).ToArray();
                if (AdapterIndex(adapter) != Index || addresses.Length == 0)
                    return null;

                var routes = WindowsIPv4.ReadRoutes();
                if (routes.Any(route => route.InterfaceIndex == Index && route.Mask == EntireIPv4))
                    throw new OpenVpnSessionException("Профиль OpenVPN установил собственный шлюз IPv4.");
                if (useTap)
                {
                    // TAP answers ARP only within the virtual subnet. Route external destinations via its peer.
                    var gateway = ruleReader.TunnelGateway;
                    if (gateway == null || !addresses.Any(entry => !entry.Address.Equals(gateway) &&
                        ((IPv4Network.Number(entry.Address) ^ IPv4Network.Number(gateway)) & IPv4Network.Number(entry.IPv4Mask)) == 0))
                        return null;
                    nextHop = BitConverter.ToUInt32(gateway.GetAddressBytes(), 0);
                }
                return WindowsIPv4.DnsServers(properties).Distinct().ToArray();
            }

            public override bool IsRestored()
            {
                var adapter = FindAdapter(adapterName);
                return adapter != null && adapter.Id == adapterId && !WindowsIPv4.DnsServers(adapter.GetIPProperties()).Any();
            }

            public static HashSet<string> AdapterNames()
            {
                return new HashSet<string>(NetworkInterface.GetAllNetworkInterfaces()
                    .Where(adapter => adapter.Supports(NetworkInterfaceComponent.IPv4))
                    .Select(adapter => adapter.Name), StringComparer.OrdinalIgnoreCase);
            }

            private static NetworkInterface FindAdapter(string adapterName)
            {
                return NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(adapter =>
                    string.Equals(adapter.Name, adapterName, StringComparison.OrdinalIgnoreCase) &&
                    adapter.Supports(NetworkInterfaceComponent.IPv4));
            }

            private static uint AdapterIndex(NetworkInterface adapter)
            {
                return (uint)adapter.GetIPProperties().GetIPv4Properties().Index;
            }

            private string Options(string profile, string log, bool direct, string eventName)
            {
                // OpenVPN parses the profile immediately, so logging must already be configured.
                return "--log \"" + log + "\" --suppress-timestamps --config \"" + profile + "\"" +
                    " --verb 3 --mute 0 --route-noexec" +
                    " --dev tun --windows-driver " + (useTap ? "tap-windows6 --ip-win32 netsh" : "wintun") +
                    " --dev-node \"" + adapterName + "\"" +
                    " --pull-filter ignore block-outside-dns --persist-remote-ip" +
                    " --connect-retry 1 10 --connect-retry-max 0" +
                    " --pull-filter ignore redirect-gateway --pull-filter ignore redirect-private" +
                    " --pull-filter ignore \"route \" --pull-filter ignore route-ipv6 --pull-filter ignore ifconfig-ipv6" +
                    " --pull-filter ignore route-method --script-security " + (direct ? "1" : "0") +
                    " --service " + eventName + " 0";
            }

            public override void SignalStop()
            {
                if (exit != null)
                    exit.Set();
            }

            public override async Task WaitForExitAsync()
            {
                if (Finished == null)
                    return;
                // The service normally closes the pipe after stopping OpenVPN and undoing its changes.
                if (await Task.WhenAny(Finished, Task.Delay(10000)) != Finished)
                    throw new OpenVpnSessionException("OpenVPN ещё не завершился. Повторите выключение.");
                try { await Finished; }
                catch (IOException)
                {
                    if (!started.Task.IsCompleted)
                        throw;
                    try
                    {
                        using (var process = Process.GetProcessById(started.Task.Result))
                            if (string.Equals(process.ProcessName, "openvpn", StringComparison.OrdinalIgnoreCase) && !process.HasExited)
                                throw new OpenVpnSessionException("OpenVPN ещё не завершился. Повторите выключение.");
                    }
                    catch (ArgumentException) { }
                }
            }

            public override void Dispose()
            {
                if (pipe != null)
                    pipe.Dispose();
                if (process != null)
                    process.Dispose();
                if (exit != null)
                    exit.Dispose();
            }
        }

        private static async Task<string> ReadServiceAsync(NamedPipeClientStream pipe, TaskCompletionSource<int> started)
        {
            var buffer = new byte[4096];
            string error = null;
            bool firstChunk = true;
            while (true)
            {
                int count = await pipe.ReadAsync(buffer, 0, buffer.Length);
                if (count == 0)
                    return error;

                // A reply starts with a hexadecimal status. Discard text, which can contain profile paths.
                if (firstChunk && count >= ServiceHexFieldBytes)
                {
                    string status = Encoding.Unicode.GetString(buffer, 0, ServiceHexFieldBytes);
                    uint code;
                    if (status.StartsWith("0x", StringComparison.Ordinal) &&
                        uint.TryParse(status.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code))
                    {
                        int pidOffset = ServiceHexFieldBytes + sizeof(char);
                        if (code == 0 && count >= pidOffset + ServiceHexFieldBytes)
                        {
                            string process = Encoding.Unicode.GetString(buffer, pidOffset, ServiceHexFieldBytes);
                            int pid;
                            if (process.StartsWith("0x", StringComparison.Ordinal) &&
                                int.TryParse(process.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out pid) && pid > 0)
                                started.TrySetResult(pid);
                        }
                        else if (code != 0)
                            error = "OpenVPN завершился с ошибкой 0x" + code.ToString("X8") + ".";
                    }
                }
                firstChunk = pipe.IsMessageComplete;
            }
        }

        private static uint FindInteractiveService()
        {
            using (var query = new ManagementObjectSearcher(
                "SELECT ProcessId FROM Win32_Service WHERE Name = 'OpenVPNServiceInteractive' AND Started = TRUE"))
            using (var services = query.Get())
            {
                foreach (ManagementObject service in services)
                {
                    using (service)
                    {
                        uint processId = (uint)service["ProcessId"];
                        if (processId != 0)
                            return processId;
                    }
                }
            }
            throw new OpenVpnSessionException("На стенде должна работать служба OpenVPN Interactive Service.");
        }

        private static IPv4Route[] CheckBaseline(IPv4Route[] routes)
        {
            var gateways = routes.Where(route => route.Mask == EntireIPv4 && route.NextHop != 0).ToArray();
            if (gateways.Length == 0)
                throw new OpenVpnSessionException("Для стенда нужен исходный шлюз IPv4.");
            if (HasTunnelRoutes(routes, gateways))
                throw new OpenVpnSessionException("В таблице IPv4 уже есть маршруты, которые может затронуть OpenVPN.");
            return gateways;
        }

        internal static void VerifyCleanup(IPv4Route[] baseline, IPv4Route[] gateways, RoutingTunnel[] tunnels, IPv4Route[] routes)
        {
            // Windows owns the physical default routes and may replace them while we stop the VPN.
            bool tunnelRoutesRemain = routes.Any(route => tunnels.Any(tunnel => tunnel.Index == route.InterfaceIndex &&
                !(tunnel.OriginalRoutes ?? baseline).Any(previous => SameRoute(route, previous))));
            if (HasTunnelRoutes(routes, gateways) || tunnelRoutesRemain || tunnels.Any(tunnel => !tunnel.IsRestored()))
                throw new OpenVpnSessionException("Не удалось подтвердить восстановление маршрутов IPv4 и DNS.");
        }

        private static bool SameRoute(IPv4Route first, IPv4Route second)
        {
            return first.Destination == second.Destination && first.Mask == second.Mask &&
                first.InterfaceIndex == second.InterfaceIndex && first.NextHop == second.NextHop && first.Metric1 == second.Metric1;
        }

        private static bool HasTunnelRoutes(IPv4Route[] routes, IPv4Route[] gateways)
        {
            // def1 uses two /1 routes and can pin a transport endpoint via an original gateway.
            return routes.Any(route => route.Mask == HalfMask ||
                (route.Mask == uint.MaxValue && gateways.Any(gateway =>
                    gateway.InterfaceIndex == route.InterfaceIndex && gateway.NextHop == route.NextHop)));
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);
    }
}
