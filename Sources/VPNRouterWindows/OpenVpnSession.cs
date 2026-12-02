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
    internal sealed class OpenVpnSessionException : Exception
    {
        public Func<Task> RetryCleanup { get; private set; }

        public OpenVpnSessionException(string message, Func<Task> retryCleanup = null) : base(message)
        {
            RetryCleanup = retryCleanup;
        }
    }

    internal static class OpenVpnSession
    {
        private const string PersonalAdapter = "Commutator";
        private const string WorkAdapter = "Commutator Work";
        private const int ServiceHexFieldBytes = 20;
        private const uint EntireIPv4 = 0;
        private static readonly uint HalfMask = BitConverter.ToUInt32(new byte[] { 128, 0, 0, 0 }, 0);

        public static async Task RunDirectionsAsync(string catalog, OpenVpnProfiles profiles, RoutingUpdates updates, CancellationToken stop,
            Action<string, string[]> showStatus)
        {
            using (var identity = WindowsIdentity.GetCurrent())
                if (!identity.IsSystem)
                    throw new OpenVpnSessionException("Для настройки DNS и маршрутов нужны права службы Коммутатора.");
            var baseline = WindowsIPv4.ReadRoutes();
            var gateways = CheckBaseline(baseline);
            var routing = new SplitRoutingSession(catalog, gateways, updates.Diagnostics);
            var pool = new TunnelPool<Tunnel>();
            var pendingCleanup = new List<Tunnel>();
            var cleanedAdapters = new Dictionary<uint, Tunnel>();
            var adapterNames = Enumerable.Range(1, RoutingDirections.MaxDirections).Select(number => number == 1 ? PersonalAdapter :
                number == 2 ? WorkAdapter : "Commutator " + number.ToString(CultureInfo.InvariantCulture)).ToArray();
            uint servicePid = await Task.Run(() => FindInteractiveService());
            string executable;
            using (var service = Process.GetProcessById((int)servicePid))
                executable = Path.Combine(Path.GetDirectoryName(service.MainModule.FileName), "openvpn.exe");

            Func<string, Task<Tunnel>> startTunnel = async profile =>
            {
                var existing = Tunnel.AdapterNames();
                string adapter = adapterNames.FirstOrDefault(name => existing.Contains(name) &&
                    pendingCleanup.All(tunnelInUse => tunnelInUse.AdapterName != name));
                if (adapter == null)
                    throw new OpenVpnSessionException("Подготовьте дополнительный свободный адаптер Wintun для Коммутатора.");
                var tunnel = new Tunnel(adapter);
                pendingCleanup.Add(tunnel);
                cleanedAdapters[tunnel.Index] = tunnel;
                Func<string, IPAddress[]> resolve = host =>
                {
                    var endpoints = routing.ResolveEndpoints(host, stop);
                    foreach (var endpoint in endpoints.Where(candidate => !tunnel.Endpoints.Contains(candidate)))
                    {
                        routing.ReserveEndpoint(endpoint);
                        tunnel.Endpoints.Add(endpoint);
                    }
                    return endpoints;
                };
                bool trusted = Path.IsPathRooted(profile);
                string path = trusted ? profiles.PrepareTrusted(profile, tunnel.RuntimeDirectories, resolve)
                    : profiles.Prepare(profile, tunnel.RuntimeDirectories, resolve);
                string workingDirectory = trusted ? Path.GetDirectoryName(profile) : Path.GetDirectoryName(path);
                await tunnel.StartAsync(path, workingDirectory, servicePid, stop);
                return tunnel;
            };
            Func<Tunnel, Task> stopTunnel = async tunnel =>
            {
                tunnel.SignalStop();
                await tunnel.WaitForExitAsync();
                if (tunnel.WasRequested && !tunnel.IsRestored())
                    throw new OpenVpnSessionException("Не удалось восстановить DNS адаптера OpenVPN.");
                foreach (var endpoint in tunnel.Endpoints.ToArray())
                {
                    routing.ReleaseEndpoint(endpoint);
                    tunnel.Endpoints.Remove(endpoint);
                }
                OpenVpnProfiles.ClearRuntimeDirectories(tunnel.RuntimeDirectories);
                tunnel.Dispose();
                pendingCleanup.Remove(tunnel);
            };
            Func<IEnumerable<KeyValuePair<string, DnsUpstream>>> paths = () => pool.Items.Select(pair =>
                new KeyValuePair<string, DnsUpstream>(pair.Key, pair.Value.Upstream));

            ExceptionDispatchInfo failure = null;
            bool configured = false;
            try
            {
                RoutingDirections applied = null;
                string applicationError = null;
                var startup = Stopwatch.StartNew();
                while (!stop.IsCancellationRequested)
                {
                    var settings = updates.Current;
                    if (settings != applied)
                    {
                        try
                        {
                            var desired = new HashSet<string>(settings.TunnelProfiles, StringComparer.OrdinalIgnoreCase);
                            int adapters = adapterNames.Count(Tunnel.AdapterNames().Contains);
                            if (desired.Count > adapters)
                                throw new OpenVpnSessionException("Для каждого одновременного подключения нужен свободный адаптер Wintun.");
                            if (configured && pool.Items.Keys.Any(profile => !desired.Contains(profile)))
                                routing.Configure(settings, paths().Where(pair => desired.Contains(pair.Key)));
                            await pool.ApplyAsync(desired, startTunnel, stopTunnel);
                            if (!configured)
                            {
                                // Installed profiles can contain hostnames that need the original system DNS at startup.
                                startup.Restart();
                                while (settings == updates.Current && !stop.IsCancellationRequested &&
                                    pool.Items.Values.Any(tunnel => tunnel.ReadDns() == null))
                                {
                                    foreach (var tunnel in pool.Items.Values)
                                        await tunnel.CheckStartupAsync();
                                    if (startup.Elapsed >= TimeSpan.FromSeconds(45))
                                        throw new OpenVpnSessionException("OpenVPN не настроил IPv4 и DNS VPN. Проверьте подключения.");
                                    await Task.Delay(500, stop);
                                }
                                stop.ThrowIfCancellationRequested();
                                if (settings != updates.Current)
                                    continue;
                                routing.InstallProtection(executable);
                            }
                            routing.Configure(settings, paths());
                            if (!configured)
                                await routing.StartDnsAsync();
                            else
                                await SplitRoutingSession.FlushDnsAsync();
                            configured = true;
                            applicationError = null;
                        }
                        catch (Exception error)
                        {
                            if (!configured || stop.IsCancellationRequested)
                                throw;
                            applicationError = FailureMessage(error);
                            // A failed new tunnel never grants access via a different direction.
                            var retained = new HashSet<string>(settings.TunnelProfiles, StringComparer.OrdinalIgnoreCase);
                            routing.Configure(settings, paths().Where(pair => retained.Contains(pair.Key)));
                        }
                        foreach (var orphan in pendingCleanup.Where(tunnel => !pool.Items.Values.Contains(tunnel)).ToArray())
                            await stopTunnel(orphan);
                        applied = settings;
                    }

                    if (!routing.IsRunning)
                        throw new OpenVpnSessionException("Системный DNS Коммутатора остановился.");
                    bool directReady = routing.UpdateDirectDns();
                    var states = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var pair in pool.Items)
                    {
                        if (!applied.TunnelProfiles.Contains(pair.Key, StringComparer.OrdinalIgnoreCase))
                            continue;
                        var tunnel = pair.Value;
                        bool ready = routing.UpdateDns(tunnel.Upstream, tunnel.ReadDns());
                        states[pair.Key] = ready ? "Подключён" : tunnel.Finished.IsCompleted
                            ? await tunnel.ExitMessageAsync() : "Нет подключения";
                    }
                    string directState = directReady ? "Подключён" : "Нет DNS обычной сети";
                    states[RoutingDirections.Direct] = directState;
                    string[] required = applied.Items.Where(item => item.Enabled).Select(item => item.Profile)
                        .Concat(new[] { applied.FallbackProfile }).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                    bool available = required.All(profile => states.ContainsKey(profile) && states[profile] == "Подключён");
                    showStatus(applicationError ?? (available ? "Маршрутизация IPv4 включена"
                        : "Некоторые подключения недоступны. Их трафик заблокирован."), applied.Items.Where(item => item.Enabled)
                        .SelectMany(item => new[] { item.Id, states.ContainsKey(item.Profile) ? states[item.Profile] : "Нет подключения" }).ToArray());
                    await Task.Delay(500, stop);
                }
            }
            catch (Exception error)
            {
                if (!(error is OperationCanceledException) || !stop.IsCancellationRequested)
                    failure = ExceptionDispatchInfo.Capture(error);
            }
            if (failure != null && configured && !stop.IsCancellationRequested)
            {
                showStatus(FailureMessage(failure.SourceException) + " Защита трафика действует.", Array.Empty<string>());
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
            }

            Func<Task> cleanup = async () =>
            {
                foreach (var tunnel in pendingCleanup)
                    tunnel.SignalStop();
                foreach (var tunnel in pendingCleanup.ToArray())
                    await stopTunnel(tunnel);
                await routing.StopAsync();
                VerifyCleanup(baseline, gateways, cleanedAdapters.Values.Where(tunnel => tunnel.WasRequested).ToArray());
                routing.RemoveProtection();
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
            return "Ошибка Windows при работе с OpenVPN (0x" + error.HResult.ToString("X8") + ").";
        }

        private sealed class Tunnel : IDisposable
        {
            private readonly string adapterName, adapterId;
            private readonly string eventName = "Commutator-" + Guid.NewGuid().ToString("N");
            private readonly TaskCompletionSource<int> started = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            private EventWaitHandle exit;
            private NamedPipeClientStream pipe;
            private CancellationTokenRegistration stopRegistration;
            public uint Index { get; private set; }
            public string AdapterName { get { return adapterName; } }
            public readonly DnsUpstream Upstream;
            public readonly List<string> RuntimeDirectories = new List<string>();
            public readonly HashSet<IPAddress> Endpoints = new HashSet<IPAddress>();
            public Task<string> Finished { get; private set; }
            public bool WasRequested { get; private set; }

            public Tunnel(string adapterName)
            {
                this.adapterName = adapterName;
                var adapter = FindAdapter(adapterName);
                if (adapter == null)
                    throw new OpenVpnSessionException("На стенде нужен адаптер Wintun «" + adapterName + "».");
                adapterId = adapter.Id;
                Index = AdapterIndex(adapter);
                Upstream = new DnsUpstream(Index);
                if (WindowsIPv4.DnsServers(adapter.GetIPProperties()).Any())
                    throw new OpenVpnSessionException("На адаптере «" + adapterName + "» уже настроен DNS. Нужен свободный адаптер стенда.");
            }

            public async Task StartAsync(string profile, string workingDirectory, uint servicePid, CancellationToken stop)
            {
                exit = new EventWaitHandle(false, EventResetMode.ManualReset, eventName);
                pipe = new NamedPipeClientStream(".", @"openvpn\service", PipeDirection.InOut,
                    PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
                await Task.Run(() => pipe.Connect(3000));

                // The pipe name alone does not identify the privileged service.
                uint serverPid;
                if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out serverPid) || serverPid != servicePid)
                    throw new OpenVpnSessionException("Не удалось подтвердить, что канал принадлежит службе OpenVPN.");
                pipe.ReadMode = PipeTransmissionMode.Message;
                stopRegistration = stop.Register(() => exit.Set());
                if (stop.IsCancellationRequested)
                {
                    Finished = Task.FromResult<string>(null);
                    return;
                }

                byte[] request = BuildRequest(profile, workingDirectory);
                WasRequested = true;
                await pipe.WriteAsync(request, 0, request.Length);
                Finished = ReadServiceAsync(pipe, started);
            }

            public async Task CheckStartupAsync()
            {
                if (Finished.IsCompleted)
                    throw new OpenVpnSessionException(await ExitMessageAsync());
            }

            public async Task<string> ExitMessageAsync()
            {
                try { return await Finished ?? "OpenVPN завершил подключение. Проверьте профиль и учётные данные."; }
                catch (Exception error) { return FailureMessage(error); }
            }

            public IPAddress[] ReadDns()
            {
                if (!started.Task.IsCompleted || Finished.IsCompleted)
                    return null;
                var adapter = FindAdapter(adapterName);
                if (adapter == null || adapter.Id != adapterId || adapter.OperationalStatus != OperationalStatus.Up)
                    return null;
                var properties = adapter.GetIPProperties();
                if (AdapterIndex(adapter) != Index)
                    return null;

                var routes = WindowsIPv4.ReadRoutes();
                if (routes.Any(route => route.InterfaceIndex == Index && route.Mask == EntireIPv4))
                    throw new OpenVpnSessionException("Профиль OpenVPN установил собственный шлюз IPv4.");
                var dns = WindowsIPv4.DnsServers(properties).Distinct().ToArray();
                return dns.Length == 0 ? null : dns;
            }

            public bool IsRestored()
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

            private byte[] BuildRequest(string profile, string workingDirectory)
            {
                // Managed endpoints are pinned by the service; trusted installed profiles let OpenVPN pin them.
                string redirect = Endpoints.Count == 0 ? " --redirect-private autolocal" : "";
                string options = "--config \"" + profile + "\"" +
                    " --dev tun --windows-driver wintun --dev-node \"" + adapterName + "\"" + redirect +
                    " --pull-filter ignore block-outside-dns --persist-remote-ip" +
                    " --ping-restart 30 --connect-retry 1 10 --connect-retry-max 0" +
                    " --pull-filter ignore redirect-gateway --pull-filter ignore redirect-private" +
                    " --pull-filter ignore \"route \" --pull-filter ignore route-ipv6 --pull-filter ignore ifconfig-ipv6" +
                    " --pull-filter ignore route-method --script-security 0 --service " + eventName + " 0";
                return Encoding.Unicode.GetBytes(workingDirectory + "\0" + options + "\0\0");
            }

            public void SignalStop()
            {
                if (exit != null)
                    exit.Set();
            }

            public async Task WaitForExitAsync()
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

            public void Dispose()
            {
                stopRegistration.Dispose();
                if (pipe != null)
                    pipe.Dispose();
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
                            error = "OpenVPN завершился с ошибкой 0x" + code.ToString("X8") + ". Проверьте профиль и учётные данные.";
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

        private static void VerifyCleanup(IPv4Route[] baseline, IPv4Route[] gateways, Tunnel[] tunnels)
        {
            var routes = WindowsIPv4.ReadRoutes();
            bool gatewaysRestored = gateways.All(gateway => routes.Any(route => SameRoute(route, gateway)));
            bool tunnelRoutesRemain = routes.Any(route => tunnels.Any(tunnel => tunnel.Index == route.InterfaceIndex) &&
                !baseline.Any(previous => SameRoute(route, previous)));
            if (!gatewaysRestored || HasTunnelRoutes(routes, gateways) || tunnelRoutesRemain || tunnels.Any(tunnel => !tunnel.IsRestored()))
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
