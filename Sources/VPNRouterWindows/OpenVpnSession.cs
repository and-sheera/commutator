using System;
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

        public static Task RunAsync(string profile, CancellationToken stop, Action<string> showStatus)
        {
            return RunConfiguredAsync(profile, null, "", "", stop, (text, personal, work) => showStatus(text));
        }

        public static Task RunWithDirectDomainAsync(string profile, string domain, CancellationToken stop,
            Action<string> showStatus)
        {
            return RunConfiguredAsync(profile, null, "", domain, stop, (text, personal, work) => showStatus(text));
        }

        public static async Task RunConfiguredAsync(string personalProfile, string workProfile, string workDomain, string directDomain,
            CancellationToken stop, Action<string, bool, bool> showStatus)
        {
            if (workProfile != null || directDomain.Length != 0)
            {
                using (var identity = WindowsIdentity.GetCurrent())
                    if (!identity.IsSystem && !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                        throw new OpenVpnSessionException("Для настройки DNS и маршрутов нужны права службы Коммутатора.");

                // Recover the application's rule before OpenVPN tries to resolve its endpoint.
                await SplitRoutingSession.ClearPreviousDnsRuleAsync();
            }
            if (!stop.IsCancellationRequested)
                await RunSessionAsync(personalProfile, workProfile, workDomain, directDomain, stop, showStatus);
        }

        private static async Task RunSessionAsync(string personalProfile, string workProfile, string workDomain, string directDomain,
            CancellationToken stop, Action<string, bool, bool> showStatus)
        {
            using (var personal = new Tunnel(TrafficDirection.Personal, PersonalAdapter))
            using (var work = workProfile == null ? null : new Tunnel(TrafficDirection.Work, WorkAdapter))
            {
                var tunnels = work == null ? new[] { personal } : new[] { work, personal };
                var baseline = WindowsIPv4.ReadRoutes();
                var gateways = CheckBaseline(baseline);
                var routing = work == null && directDomain.Length == 0 ? null
                    : new SplitRoutingSession(new DomainRules(workDomain, directDomain), gateways, personal.Index,
                        work == null ? 0 : work.Index, directDomain.Length != 0);

                ExceptionDispatchInfo failure = null;
                try
                {
                    uint servicePid = await Task.Run(() => FindInteractiveService());
                    if (work != null)
                    {
                        // Bring up the work transport before installing the personal tunnel's /1 routes.
                        await work.StartAsync(workProfile, servicePid, stop, useDnsProxy: true, dual: true);
                        await WaitForWorkAsync(work, stop);
                        if (!stop.IsCancellationRequested)
                            showStatus("Подключение к OpenVPN…", false, true);
                    }
                    if (!stop.IsCancellationRequested)
                    {
                        await personal.StartAsync(personalProfile, servicePid, stop, useDnsProxy: routing != null, dual: work != null);
                        await TrackConnectionAsync(personal, work, routing, stop, showStatus);
                    }
                }
                catch (Exception error)
                {
                    failure = ExceptionDispatchInfo.Capture(error);
                }
                if (failure != null && routing != null && routing.IsActive && !stop.IsCancellationRequested)
                {
                    showStatus("Не удалось проверить состояние VPN. Защита трафика действует.", false, false);
                    await WaitForStopAsync(stop);
                }

                // Signal both processes before waiting, and keep filtering until DNS and routes have been restored.
                foreach (var tunnel in tunnels)
                    tunnel.SignalStop();
                Func<Task> cleanup = async () =>
                {
                    await Task.WhenAll(tunnels.Select(tunnel => tunnel.WaitForExitAsync()));
                    if (routing != null)
                        await routing.StopAsync();
                    if (tunnels.Any(tunnel => tunnel.WasRequested))
                        VerifyCleanup(baseline, gateways, tunnels);
                    if (routing != null)
                        routing.RemoveProtection();
                };
                try
                {
                    await cleanup();
                }
                catch (Exception error)
                {
                    string cleanupMessage = error is OpenVpnSessionException ? error.Message
                        : "Не удалось очистить DNS, маршруты или сетевые фильтры Коммутатора.";
                    string message = failure == null ? cleanupMessage : FailureMessage(failure.SourceException) + " " + cleanupMessage;
                    throw new OpenVpnSessionException(message, cleanup);
                }
                if (failure != null)
                    failure.Throw();
            }
        }

        public static string FailureMessage(Exception error)
        {
            if (error is OpenVpnSessionException)
                return error.Message;
            if (error is TimeoutException)
                return "Служба OpenVPN не ответила. Проверьте, что она запущена.";
            return "Ошибка Windows при работе с OpenVPN (0x" + error.HResult.ToString("X8") + ").";
        }

        private static async Task WaitForWorkAsync(Tunnel work, CancellationToken stop)
        {
            var startup = Stopwatch.StartNew();
            while (!stop.IsCancellationRequested)
            {
                await work.CheckStartupAsync();
                if (work.ReadDns() != null)
                    return;
                if (startup.Elapsed >= TimeSpan.FromSeconds(45))
                    throw new OpenVpnSessionException("Рабочий OpenVPN не настроил IPv4 и DNS VPN. Проверьте стенд.");
                await Task.WhenAny(work.Finished, Task.Delay(500, stop));
            }
        }

        private static async Task TrackConnectionAsync(Tunnel personal, Tunnel work, SplitRoutingSession routing,
            CancellationToken stop, Action<string, bool, bool> showStatus)
        {
            var startup = Stopwatch.StartNew();
            string previousStatus = null;
            bool previousPersonal = false, previousWork = work != null;
            while (!stop.IsCancellationRequested)
            {
                bool active = routing != null && routing.IsActive;
                if (!active)
                {
                    await personal.CheckStartupAsync();
                    if (work != null)
                        await work.CheckStartupAsync();
                }

                var personalDns = personal.ReadDns();
                var workDns = work == null ? null : work.ReadDns();
                bool ready = personalDns != null && (work == null || workDns != null);
                if (ready && routing != null && !active)
                {
                    await routing.StartAsync(personalDns, workDns, await personal.Started);
                    active = true;
                }
                if (active && !routing.IsRunning)
                {
                    showStatus("Системный DNS Коммутатора остановился. Защита трафика действует.",
                        personalDns != null, workDns != null);
                    break;
                }
                if (active)
                {
                    if (!routing.TryUpdateTunnelDns(TrafficDirection.Personal, personalDns))
                        personalDns = null;
                    if (work != null && !routing.TryUpdateTunnelDns(TrafficDirection.Work, workDns))
                        workDns = null;
                    ready = personalDns != null && (work == null || workDns != null);
                }

                string status = ready ? "Маршрутизация IPv4 включена"
                    : active ? DisconnectedStatus(work, workDns, personalDns) : "Подключение к OpenVPN…";
                if (active && !ready)
                {
                    if (personal.Finished.IsCompleted)
                        status += Environment.NewLine + "Личный VPN — " + await personal.ExitMessageAsync();
                    if (work != null && work.Finished.IsCompleted)
                        status += Environment.NewLine + "Рабочий VPN — " + await work.ExitMessageAsync();
                }
                bool personalReady = personalDns != null, workReady = workDns != null;
                if (!stop.IsCancellationRequested &&
                    (status != previousStatus || personalReady != previousPersonal || workReady != previousWork))
                {
                    previousStatus = status;
                    previousPersonal = personalReady;
                    previousWork = workReady;
                    showStatus(status, personalReady, workReady);
                }
                if (ready)
                    startup.Restart();
                if (!ready && !active && startup.Elapsed >= TimeSpan.FromSeconds(45))
                    throw new OpenVpnSessionException("OpenVPN не настроил маршруты IPv4 и DNS VPN. Проверьте стенд.");

                try { await Task.Delay(500, stop); }
                catch (OperationCanceledException) { return; }
            }
            await WaitForStopAsync(stop);
        }

        private static string DisconnectedStatus(Tunnel work, IPAddress[] workDns, IPAddress[] personalDns)
        {
            if (work == null)
                return "Туннель недоступен. Защищённый трафик заблокирован.";
            if (workDns == null && personalDns == null)
                return "Оба VPN недоступны. Их трафик заблокирован.";
            return workDns == null ? "Рабочий VPN недоступен. Его трафик заблокирован."
                : "Личный VPN недоступен. Его трафик заблокирован.";
        }

        private static async Task WaitForStopAsync(CancellationToken stop)
        {
            try { await Task.Delay(Timeout.Infinite, stop); }
            catch (OperationCanceledException) { }
        }

        private sealed class Tunnel : IDisposable
        {
            private readonly TrafficDirection direction;
            private readonly string adapterName, adapterId;
            private readonly string eventName = "Commutator-" + Guid.NewGuid().ToString("N");
            private readonly TaskCompletionSource<int> started = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            private EventWaitHandle exit;
            private NamedPipeClientStream pipe;
            private CancellationTokenRegistration stopRegistration;
            public uint Index { get; private set; }
            public Task<int> Started { get { return started.Task; } }
            public Task<string> Finished { get; private set; }
            public bool WasRequested { get; private set; }

            public Tunnel(TrafficDirection direction, string adapterName)
            {
                this.direction = direction;
                this.adapterName = adapterName;
                var adapter = FindAdapter();
                if (adapter == null)
                    throw new OpenVpnSessionException("На стенде нужен адаптер Wintun «" + adapterName + "».");
                adapterId = adapter.Id;
                Index = AdapterIndex(adapter);
                if (WindowsIPv4.DnsServers(adapter.GetIPProperties()).Any())
                    throw new OpenVpnSessionException("На адаптере «" + adapterName + "» уже настроен DNS. Нужен свободный адаптер стенда.");
            }

            public async Task StartAsync(string profile, uint servicePid, CancellationToken stop, bool useDnsProxy, bool dual)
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

                byte[] request = BuildRequest(profile, useDnsProxy, dual);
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
                var adapter = FindAdapter();
                if (adapter == null || adapter.Id != adapterId || adapter.OperationalStatus != OperationalStatus.Up)
                    return null;
                var properties = adapter.GetIPProperties();
                if (AdapterIndex(adapter) != Index)
                    return null;

                var routes = WindowsIPv4.ReadRoutes().Where(route => route.InterfaceIndex == Index).ToArray();
                var halves = routes.Where(route => route.Mask == HalfMask).ToArray();
                if (direction == TrafficDirection.Personal &&
                    (!halves.Any(route => route.Destination == 0) || !halves.Any(route => route.Destination == HalfMask)))
                    return null;
                if (direction == TrafficDirection.Work && (halves.Length != 0 || routes.Any(route => route.Mask == EntireIPv4)))
                    throw new OpenVpnSessionException("Рабочий профиль OpenVPN установил маршрут для остального трафика.");

                var dns = WindowsIPv4.DnsServers(properties).Distinct().ToArray();
                return dns.Length > 0 && (direction == TrafficDirection.Work || dns.All(address => WindowsIPv4.UsesAdapter(address, Index)))
                    ? dns : null;
            }

            public bool IsRestored()
            {
                var adapter = FindAdapter();
                return adapter != null && adapter.Id == adapterId && !WindowsIPv4.DnsServers(adapter.GetIPProperties()).Any();
            }

            private NetworkInterface FindAdapter()
            {
                return NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(adapter =>
                    string.Equals(adapter.Name, adapterName, StringComparison.OrdinalIgnoreCase) &&
                    adapter.Supports(NetworkInterfaceComponent.IPv4));
            }

            private static uint AdapterIndex(NetworkInterface adapter)
            {
                return (uint)adapter.GetIPProperties().GetIPv4Properties().Index;
            }

            private byte[] BuildRequest(string profile, bool useDnsProxy, bool dual)
            {
                // Keep the original IPv4 default route and pin each OpenVPN transport via the original network.
                string redirect = direction == TrafficDirection.Work ? " --redirect-private autolocal"
                    : dual ? " --redirect-gateway def1 autolocal" : " --redirect-gateway def1";
                string options = "--config \"" + profile + "\"" +
                    " --dev tun --windows-driver wintun --dev-node \"" + adapterName + "\"" + redirect +
                    (useDnsProxy ? " --pull-filter ignore block-outside-dns --persist-remote-ip" +
                        " --ping-restart 30 --connect-retry 1 10 --connect-retry-max 0" : " --block-outside-dns") +
                    " --pull-filter ignore redirect-gateway --pull-filter ignore redirect-private" +
                    " --pull-filter ignore \"route \" --pull-filter ignore route-ipv6 --pull-filter ignore ifconfig-ipv6" +
                    " --pull-filter ignore route-method --script-security 0 --service " + eventName + " 0";
                return Encoding.Unicode.GetBytes(Path.GetDirectoryName(profile) + "\0" + options + "\0\0");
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
