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
        private const string AdapterName = "Commutator";
        private const string TunnelBlocked = "Туннель недоступен. Защищённый IPv4-трафик заблокирован.";
        private const string TunnelReconnecting = "Восстановление VPN… Защищённый IPv4-трафик заблокирован.";
        private const int ServiceHexFieldBytes = 20;
        private const uint EntireIPv4 = 0;
        private const uint SingleHostMask = uint.MaxValue;
        private static readonly uint HalfMask = BitConverter.ToUInt32(new byte[] { 128, 0, 0, 0 }, 0);

        public static Task RunAsync(string profile, CancellationToken stop, Action<string> showStatus)
        {
            return RunSessionAsync(profile, null, stop, showStatus);
        }

        public static async Task RunWithDirectDomainAsync(string profile, string domain, CancellationToken stop,
            Action<string> showStatus)
        {
            using (var identity = WindowsIdentity.GetCurrent())
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new OpenVpnSessionException("Для «Напрямую» запустите Коммутатор от имени администратора стенда.");
            // Recover the application's rule before OpenVPN tries to resolve its endpoint.
            await DirectDomainSession.ClearPreviousDnsRuleAsync();
            if (!stop.IsCancellationRequested)
                await RunSessionAsync(profile, domain, stop, showStatus);
        }

        private static async Task RunSessionAsync(string profile, string domain, CancellationToken stop,
            Action<string> showStatus)
        {
            var adapter = FindAdapter();
            if (adapter == null)
                throw new OpenVpnSessionException("На стенде нужен адаптер Wintun «Commutator».");
            string eventName = "Commutator-" + Guid.NewGuid().ToString("N");
            using (var exit = new EventWaitHandle(false, EventResetMode.ManualReset, eventName))
            using (var pipe = new NamedPipeClientStream(".", @"openvpn\service",
                PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation))
            {
                // The pipe name alone does not identify the privileged service.
                uint servicePid = await Task.Run(() => FindInteractiveService());
                await Task.Run(() => pipe.Connect(3000));
                uint serverPid;
                if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out serverPid) || serverPid != servicePid)
                    throw new OpenVpnSessionException("Не удалось подтвердить, что канал принадлежит службе OpenVPN.");
                if (stop.IsCancellationRequested)
                    return;

                IPv4Route[] gateways = CheckBaseline(adapter);
                var direct = domain == null ? null : new DirectDomainSession(domain, adapter, gateways);
                pipe.ReadMode = PipeTransmissionMode.Message;
                var started = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
                using (stop.Register(() => exit.Set()))
                {
                    // Signal even if stopping overlaps startup, and keep the event alive until the service finishes.
                    byte[] request = BuildRequest(profile, eventName, direct != null);
                    await pipe.WriteAsync(request, 0, request.Length);
                    Task<string> finished = ReadServiceAsync(pipe, started);
                    ExceptionDispatchInfo failure = null;
                    try
                    {
                        await TrackConnectionAsync(started.Task, finished, direct, stop, showStatus);
                    }
                    catch (Exception error)
                    {
                        failure = ExceptionDispatchInfo.Capture(error);
                    }
                    if (failure != null && direct != null && direct.IsActive && !stop.IsCancellationRequested)
                    {
                        showStatus("Не удалось проверить состояние туннеля. Защита IPv4 действует.");
                        await WaitForStopAsync(stop);
                    }

                    exit.Set();
                    try
                    {
                        await finished;
                    }
                    catch (Exception error)
                    {
                        failure = ExceptionDispatchInfo.Capture(error);
                    }
                    // Keep filtering until both OpenVPN and the local DNS proxy have stopped.
                    Func<Task> cleanup = async () =>
                    {
                        if (direct != null)
                            await direct.StopAsync();
                        if (started.Task.IsCompleted)
                            VerifyCleanup(adapter.Id, gateways);
                        if (direct != null)
                            direct.RemoveProtection();
                    };
                    try
                    {
                        await cleanup();
                    }
                    catch (Exception error)
                    {
                        if (direct == null)
                            throw;
                        var message = error is OpenVpnSessionException ? error.Message
                            : "Не удалось очистить DNS, маршруты или фильтры IPv4 Коммутатора.";
                        throw new OpenVpnSessionException(message, cleanup);
                    }
                    if (failure != null)
                        failure.Throw();
                }
            }
        }

        private static byte[] BuildRequest(string profile, string eventName, bool useDnsProxy)
        {
            // def1 keeps the original default route. OpenVPN pins the resolved transport
            // endpoint via the original gateway, installs the VPN DNS and undoes its changes.
            // Retry in the same process, retaining the remote address while ordinary DNS is filtered.
            string options = "--config \"" + profile + "\"" +
                " --dev tun --windows-driver wintun --dev-node " + AdapterName +
                " --redirect-gateway def1" +
                (useDnsProxy ? " --pull-filter ignore block-outside-dns --persist-remote-ip" +
                    " --ping-restart 30 --connect-retry 1 10 --connect-retry-max 0" : " --block-outside-dns") +
                " --pull-filter ignore redirect-gateway --pull-filter ignore redirect-private" +
                " --pull-filter ignore \"route \" --pull-filter ignore route-ipv6 --pull-filter ignore ifconfig-ipv6" +
                " --pull-filter ignore route-method --script-security 0 --service " + eventName + " 0";
            return Encoding.Unicode.GetBytes(Path.GetDirectoryName(profile) + "\0" + options + "\0\0");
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
                            error = "OpenVPN завершился с ошибкой 0x" + code.ToString("X8") + ". Проверьте стенд и тестовый профиль.";
                    }
                }
                firstChunk = pipe.IsMessageComplete;
            }
        }

        private static async Task TrackConnectionAsync(Task<int> started, Task<string> finished,
            DirectDomainSession direct, CancellationToken stop, Action<string> showStatus)
        {
            var startup = Stopwatch.StartNew();
            bool connected = false;
            while (!stop.IsCancellationRequested)
            {
                bool dnsProxyReady = direct != null && direct.IsActive;
                if (finished.IsCompleted)
                {
                    if (!dnsProxyReady)
                        throw new OpenVpnSessionException(await finished ?? "OpenVPN завершил подключение.");

                    // A terminal OpenVPN exit must not turn off routing or release the IPv4 filters.
                    direct.UpdateTunnelDns(null);
                    showStatus(TunnelBlocked);
                    break;
                }
                IPAddress[] dns = started.IsCompleted ? ReadTunnelDns() : null;
                bool ready = dns != null;
                if (ready && direct != null && !dnsProxyReady)
                {
                    await direct.StartAsync(dns, await started);
                    if (finished.IsCompleted)
                        continue;
                    if (stop.IsCancellationRequested)
                        return;
                    dnsProxyReady = true;
                }
                if (dnsProxyReady && !direct.IsRunning)
                {
                    showStatus("Системный DNS Коммутатора остановился. Защита IPv4 действует.");
                    break;
                }
                if (dnsProxyReady)
                    direct.UpdateTunnelDns(dns);
                if (ready != connected)
                {
                    connected = ready;
                    startup.Restart();
                    showStatus(ready ? "Маршрутизация IPv4 включена" : dnsProxyReady
                        ? TunnelReconnecting : "Туннель недоступен");
                }
                if (!connected && !dnsProxyReady && startup.Elapsed >= TimeSpan.FromSeconds(45))
                {
                    showStatus("Выключение маршрутизации…");
                    throw new OpenVpnSessionException("OpenVPN не настроил маршруты IPv4 и DNS VPN. Проверьте стенд.");
                }

                await Task.WhenAny(finished, Task.Delay(500, stop));
            }
            await WaitForStopAsync(stop);
        }

        private static async Task WaitForStopAsync(CancellationToken stop)
        {
            try { await Task.Delay(Timeout.Infinite, stop); }
            catch (OperationCanceledException) { }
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

        private static NetworkInterface FindAdapter()
        {
            return NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(adapter =>
                string.Equals(adapter.Name, AdapterName, StringComparison.OrdinalIgnoreCase) &&
                adapter.Supports(NetworkInterfaceComponent.IPv4));
        }

        private static IPv4Route[] CheckBaseline(NetworkInterface adapter)
        {
            var properties = adapter.GetIPProperties();
            if (WindowsIPv4.DnsServers(properties).Any())
                throw new OpenVpnSessionException("На адаптере «Commutator» уже настроен DNS. Нужен свободный адаптер стенда.");

            var routes = WindowsIPv4.ReadRoutes();
            var gateways = routes.Where(route => route.Mask == EntireIPv4 && route.NextHop != 0).ToArray();
            if (gateways.Length == 0)
                throw new OpenVpnSessionException("Для стенда нужен исходный шлюз IPv4.");

            if (HasTunnelRoutes(routes, gateways))
                throw new OpenVpnSessionException("В таблице IPv4 уже есть маршруты, которые может затронуть OpenVPN.");
            return gateways;
        }

        private static void VerifyCleanup(string adapterId, IPv4Route[] gateways)
        {
            var adapter = FindAdapter();
            var routes = WindowsIPv4.ReadRoutes();
            bool gatewaysRestored = gateways.All(gateway => routes.Any(route =>
                route.Mask == EntireIPv4 && route.Destination == gateway.Destination &&
                route.InterfaceIndex == gateway.InterfaceIndex && route.NextHop == gateway.NextHop &&
                route.Metric1 == gateway.Metric1));
            if (adapter == null || adapter.Id != adapterId || WindowsIPv4.DnsServers(adapter.GetIPProperties()).Any() ||
                !gatewaysRestored || HasTunnelRoutes(routes, gateways))
            {
                throw new OpenVpnSessionException("Не удалось подтвердить восстановление маршрутов IPv4 и DNS.");
            }
        }

        private static bool HasTunnelRoutes(IPv4Route[] routes, IPv4Route[] gateways)
        {
            // def1 uses two /1 routes and pins the transport endpoint via an original gateway.
            return routes.Any(route => route.Mask == HalfMask ||
                (route.Mask == SingleHostMask && gateways.Any(gateway =>
                    gateway.InterfaceIndex == route.InterfaceIndex && gateway.NextHop == route.NextHop)));
        }

        private static IPAddress[] ReadTunnelDns()
        {
            var adapter = FindAdapter();
            if (adapter == null || adapter.OperationalStatus != OperationalStatus.Up)
                return null;

            var properties = adapter.GetIPProperties();
            uint index = (uint)properties.GetIPv4Properties().Index;
            var halves = WindowsIPv4.ReadRoutes().Where(route => route.InterfaceIndex == index && route.Mask == HalfMask).ToArray();
            if (!halves.Any(route => route.Destination == 0) || !halves.Any(route => route.Destination == HalfMask))
                return null;

            var dns = WindowsIPv4.DnsServers(properties).ToArray();
            return dns.Length > 0 && dns.All(address => WindowsIPv4.UsesAdapter(address, index)) ? dns : null;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);
    }
}
