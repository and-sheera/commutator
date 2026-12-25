using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Commutator
{
#if !MIHOMO_TEST
    internal static class WireGuardTunnel
#endif
#if MIHOMO_TEST
    internal sealed class WireGuardTunnel : RoutingTunnel
#endif
    {
        private const string ServicePrefix = "AmneziaWGTunnel$";
        private static readonly Regex RuntimeName = new Regex(@"\Acmwg-[0-9a-f]{10}\z", RegexOptions.CultureInvariant);
#if MIHOMO_TEST
        private readonly string name = "cmwg-" + Guid.NewGuid().ToString("N").Substring(0, 10);
        private readonly string directory;
        private readonly Stopwatch pollInterval = new Stopwatch();
        private int emptyStartupReads;
        private string adapterId, cli;
        private IPAddress[] addresses;
        private DuplicateAddressDetectionState addressState;
        private DuplicateAddressDetectionState? reportedAddressState;
        private Action<string> trace;
        internal void SetTrace(Action<string> current) { trace = current; }
        // A probe can trigger a new handshake after a long sleep. Refresh
        // still requires a recent handshake before the tunnel is usable.
        public override bool CanProbe { get { return !exited && addressState == DuplicateAddressDetectionState.Preferred; } }
        private readonly HandshakeMonitor monitor = new HandshakeMonitor();
        private Task<HandshakeRead> handshake;
        private bool exited;
#endif
        private const int StartupTimeout = 30000, StopTimeout = 15000;
        private const uint Stopped = 1, StopPending = 3, Running = 4;
        private const uint ConnectManager = 1, CreateServiceAccess = 2, OwnProcess = 0x10, DemandStart = 3, NormalError = 1;
        private const uint ChangeConfig = 2, QueryStatus = 4, Start = 16, Stop = 32, Delete = 0x10000;
        private const uint ServiceSidInfo = 5, UnrestrictedServiceSid = 1;
        private const int CannotAcceptControl = 1061, NotActive = 1062, MissingService = 1060, MarkedForDeletion = 1072;
        private const string StartError = "Не удалось запустить туннель. Проверьте профиль и версию AmneziaWG.";
        private const string StopError = "Не удалось удалить туннель AmneziaWG. Повторите выключение.";

        private static string EnginePath(string catalog)
        {
            string root = File.Exists(Path.Combine(catalog, "private-engines")) ? catalog :
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            return Path.Combine(root, "AmneziaWG", "amneziawg.exe");
        }

#if MIHOMO_TEST
        public static string InstalledExecutable(string catalog)
        {
            string path = EnginePath(catalog), folder = Path.GetDirectoryName(path);
            string tool = Path.Combine(folder, "awg.exe");
            return File.Exists(path) && File.Exists(tool) &&
                new[] { folder, path, tool }.All(item => (File.GetAttributes(item) & FileAttributes.ReparsePoint) == 0) ? path : null;
        }

        public WireGuardTunnel(string catalog, Action<string> trace = null)
        {
            this.trace = trace ?? delegate { };
            directory = Path.Combine(catalog, name);
        }

        protected override void StartChecking() { Refresh(null); }

        public async Task StartAsync(string executable, WireGuardProfile config, IPAddress endpoint, CancellationToken stop)
        {
            Protocol = config.Protocol;
            if (NetworkInterface.GetAllNetworkInterfaces().Any(adapter => adapter.GetIPProperties().UnicastAddresses
                .Any(entry => config.Addresses.Contains(entry.Address))))
                throw new OpenVpnSessionException("Адрес VPN уже назначен адаптеру Windows. Укажите другой профиль.");
            stop.ThrowIfCancellationRequested();
            Directory.CreateDirectory(directory);
            File.WriteAllText(ConfigPath(directory), config.RuntimeConfig(endpoint), OpenVpnProfile.Utf8);
            cli = Path.Combine(Path.GetDirectoryName(executable), "awg.exe");
            using (var manager = OpenSCManager(null, null, ConnectManager | CreateServiceAccess))
            {
                if (manager.IsInvalid)
                    throw new Win32Exception();
                // Demand start keeps an interrupted tunnel from coming up outside the Commutator session.
                using (var service = CreateService(manager, ServicePrefix + name, "Commutator " + name,
                    ChangeConfig | QueryStatus | Start, OwnProcess, DemandStart, NormalError, CommandLine(executable, directory),
                    null, IntPtr.Zero, "Nsi\0TcpIp\0", null, null))
                {
                    if (service.IsInvalid)
                        throw new Win32Exception();
                    WasRequested = true;
                    // The engine scopes its WFP transport permits to its own service SID.
                    uint sidType = UnrestrictedServiceSid;
                    if (!ChangeServiceConfig2(service, ServiceSidInfo, ref sidType) || !StartService(service, 0, IntPtr.Zero))
                        throw new Win32Exception();
                    var timer = Stopwatch.StartNew();
                    while (timer.ElapsedMilliseconds < StartupTimeout)
                    {
                        stop.ThrowIfCancellationRequested();
                        uint state = State(service);
                        if (state == Stopped || state == StopPending)
                            break;
                        var adapter = FindAdapter(name);
                        if (state == Running && adapter != null && adapter.OperationalStatus == OperationalStatus.Up)
                        {
                            var properties = adapter.GetIPProperties();
                            var ipv4 = properties.GetIPv4Properties();
                            if (ipv4 != null && config.Addresses.All(address => properties.UnicastAddresses.Any(entry => entry.Address.Equals(address))))
                            {
                                adapterId = adapter.Id;
                                addresses = config.Addresses;
                                Upstream = new DnsUpstream((uint)ipv4.Index) { AdapterDns = config.Dns, SupportsIPv6 = config.SupportsIPv6 };
                                if (WindowsIPv4.ReadRoutes().Any(route => route.InterfaceIndex == Index && route.Mask == 0))
                                    throw new OpenVpnSessionException("Движок AmneziaWG установил собственный шлюз IPv4.");
                                if (WindowsIPv4.HasDefaultRoute6(Index))
                                    throw new OpenVpnSessionException("Движок AmneziaWG установил собственный шлюз IPv6.");
                                return;
                            }
                        }
                        await Task.Delay(200, stop);
                    }
                    throw new OpenVpnSessionException(StartError);
                }
            }
        }

        public override bool HasExited { get { return exited; } }
        public override bool StartupFailed { get { return exited || addressState == DuplicateAddressDetectionState.Duplicate; } }

        public override string DisconnectedMessage
        {
            get
            {
                if (addressState == DuplicateAddressDetectionState.Duplicate)
                    return "Windows обнаружила конфликт адресов VPN";
                return addressState == DuplicateAddressDetectionState.Preferred ? base.DisconnectedMessage :
                    "Windows не подтвердила адрес VPN";
            }
        }

        // The engine can exchange handshakes through the physical adapter while Windows
        // is still checking the source addresses inside the tunnel.
        internal static DuplicateAddressDetectionState AddressState(IPAddress[] expected,
            Func<IPAddress, DuplicateAddressDetectionState> lookup)
        {
            var result = DuplicateAddressDetectionState.Preferred;
            foreach (var address in expected)
            {
                var state = lookup(address);
                if (state == DuplicateAddressDetectionState.Duplicate) return state;
                if (state != DuplicateAddressDetectionState.Preferred) result = state;
            }
            return result;
        }

        internal void ReportAddressFailure(DnsDiagnostics diagnostics)
        {
            if (exited || addressState == DuplicateAddressDetectionState.Preferred)
                reportedAddressState = null;
            else if (reportedAddressState != addressState)
            {
                diagnostics.RecordTunnelAddress(Index, addressState);
                reportedAddressState = addressState;
            }
        }

        public override Task<string> ExitMessageAsync()
        {
            return Task.FromResult("Туннель AmneziaWG завершился. Проверьте профиль и перезапустите направление.");
        }

        internal sealed class HandshakeRead
        {
            public readonly long Timestamp;
            public readonly string Error;

            private HandshakeRead(long timestamp, string error)
            {
                Timestamp = timestamp;
                Error = error;
            }

            public static HandshakeRead Failure(string stage, int code)
            {
                return new HandshakeRead(0, stage + " код=" + code);
            }

            public static HandshakeRead Parse(string output)
            {
                // The first field is a peer key. Never send either CLI stream to the log.
                string[] parts = output.Trim().Split('\t');
                long timestamp;
                if (parts.Length != 2 || !long.TryParse(parts[1], NumberStyles.None,
                    CultureInfo.InvariantCulture, out timestamp))
                    return Failure("format", 0);
                return new HandshakeRead(timestamp, null);
            }
        }

        internal sealed class HandshakeMonitor
        {
            private long last;
            private int failures;
            private string reason;

            public bool IsFresh(long now)
            {
                return last > 0 && now - last >= -5 && now - last < 180;
            }

            public string Describe(long now)
            {
                return last > 0 ? (now - last) + " с назад" : failures == 0 ? "нет" : "не удалось проверить";
            }

            // Only a previously verified timestamp may bridge one failed CLI read.
            // The retry never refreshes its age. A successful zero is authoritative.
            public bool Observe(HandshakeRead read, uint index, Action<string> write)
            {
                string prefix = "AmneziaWG · интерфейс " + index + " · ";
                if (read.Error == null)
                {
                    last = read.Timestamp;
                    int recovered = failures;
                    failures = 0;
                    reason = null;
                    if (recovered != 0)
                        write(prefix + "чтение рукопожатия восстановлено · ошибок подряд=" + recovered +
                            " · рукопожатие=" + Describe(DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
                    return false;
                }
                failures++;
                if (failures >= 2) last = 0;
                if (failures <= 2 || reason != read.Error)
                    write(prefix + "ошибка чтения рукопожатия · этап=" + read.Error +
                        " · ошибок подряд=" + failures + (failures == 1 ? " · повтор проверки" : " · нет подтверждения"));
                reason = read.Error;
                return failures == 1;
            }
        }

        internal string HandshakeStatus
        {
            get
            {
                return " · адрес=" + addressState + " рукопожатие=" +
                    monitor.Describe(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            }
        }

        internal static int PollMilliseconds(bool starting, int emptyReads)
        {
            // Limit the extra CLI processes when a peer never replies.
            return starting && emptyReads > 0 && emptyReads <= 8 ? 500 : 2000;
        }

        public override bool Refresh(Action<IPAddress> reserve)
        {
            bool retry = false;
            if (handshake != null && handshake.IsCompleted)
            {
                var read = handshake.GetAwaiter().GetResult();
                retry = monitor.Observe(read, Index, trace);
                emptyStartupReads = Starting && read.Error == null && read.Timestamp == 0 ? emptyStartupReads + 1 : 0;
                handshake = null;
            }
            if (handshake == null && (retry || !pollInterval.IsRunning ||
                pollInterval.ElapsedMilliseconds >= PollMilliseconds(Starting, emptyStartupReads)))
            {
                exited = !IsRunning();
                if (!exited)
                    handshake = ReadLatestHandshakeAsync();
                pollInterval.Restart();
            }
            var adapter = FindAdapter(name);
            addressState = DuplicateAddressDetectionState.Invalid;
            if (!exited && adapter != null && adapter.Id == adapterId && adapter.OperationalStatus == OperationalStatus.Up)
            {
                var properties = adapter.GetIPProperties();
                var ipv4 = properties.GetIPv4Properties();
                if (ipv4 != null && ipv4.Index == Index)
                    addressState = AddressState(addresses, address =>
                    {
                        var entry = properties.UnicastAddresses.FirstOrDefault(item => item.Address.Equals(address));
                        return entry == null ? DuplicateAddressDetectionState.Invalid : entry.DuplicateAddressDetectionState;
                    });
            }
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            bool connected = addressState == DuplicateAddressDetectionState.Preferred && monitor.IsFresh(now);
            bool changed = connected != Upstream.Connected;
            Upstream.Connected = connected;
            return changed;
        }

        private bool IsRunning()
        {
            using (var manager = OpenSCManager(null, null, ConnectManager))
            {
                if (manager.IsInvalid)
                    throw new Win32Exception();
                using (var service = OpenService(manager, ServicePrefix + name, QueryStatus))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (!service.IsInvalid)
                        return State(service) == Running;
                    if (error == MissingService || error == MarkedForDeletion)
                        return false;
                    throw new Win32Exception(error);
                }
            }
        }

        private async Task<HandshakeRead> ReadLatestHandshakeAsync()
        {
            string stage = "start";
            try
            {
                var options = new ProcessStartInfo(cli, "show " + name + " latest-handshakes")
                {
                    UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true,
                    WorkingDirectory = Path.GetDirectoryName(cli)
                };
                using (var process = Process.Start(options))
                {
                    stage = "read";
                    var output = process.StandardOutput.ReadToEndAsync();
                    var read = Task.WhenAll(output, process.StandardError.ReadToEndAsync());
                    bool timeout = await Task.WhenAny(read, Task.Delay(1500)) != read;
                    if (timeout || !process.WaitForExit(200))
                    {
                        stage = "terminate";
                        if (!process.HasExited)
                            process.Kill();
                        return HandshakeRead.Failure(timeout ? "read-timeout" : "exit-timeout", 1460);
                    }
                    await read;
                    if (process.ExitCode != 0)
                        return HandshakeRead.Failure("exit", process.ExitCode);
                    return HandshakeRead.Parse(output.Result);
                }
            }
            catch (IOException error) { return HandshakeRead.Failure(stage, error.HResult); }
            catch (Win32Exception error) { return HandshakeRead.Failure(stage, error.NativeErrorCode); }
            catch (InvalidOperationException error) { return HandshakeRead.Failure(stage, error.HResult); }
        }

        public override bool IsRestored()
        {
            return FindAdapter(name) == null;
        }

        public override async Task WaitForExitAsync()
        {
            if (handshake != null)
                await handshake;
            if (WasRequested)
                await RemoveRuntimeAsync(directory);
            else if (Directory.Exists(directory))
            {
                File.Delete(ConfigPath(directory));
                Directory.Delete(directory);
            }
        }

        public override void Dispose() { }

#endif
        public static async Task ClearStaleTunnelsAsync(string catalog)
        {
            foreach (string path in Directory.EnumerateDirectories(catalog, "cmwg-*"))
                if (RuntimeName.IsMatch(Path.GetFileName(path)))
                    await RemoveRuntimeAsync(path);
        }

        internal interface ITunnelService : IDisposable
        {
            string ImagePath { get; }
            uint State { get; }
            void RequestStop();
            void Delete();
        }

        private static ITunnelService OpenTunnelService(string serviceName)
        {
            using (var manager = OpenSCManager(null, null, ConnectManager))
            {
                if (manager.IsInvalid)
                    throw new Win32Exception();
                var service = OpenService(manager, serviceName, QueryStatus | Stop | Delete);
                int error = Marshal.GetLastWin32Error();
                if (service.IsInvalid)
                {
                    service.Dispose();
                    if (error == MissingService) return null;
                    throw new Win32Exception(error);
                }
                service.Name = serviceName;
                return service;
            }
        }

        // Stopwatch includes sleep, when neither SCM nor the adapter can make progress.
        private static long AwakeMilliseconds()
        {
            long ticks;
            if (!QueryUnbiasedInterruptTime(out ticks)) throw new Win32Exception();
            return ticks / TimeSpan.TicksPerMillisecond;
        }

        private static Task RemoveRuntimeAsync(string path)
        {
            return RemoveRuntimeAsync(path, OpenTunnelService, name => FindAdapter(name) != null,
                AwakeMilliseconds, () => Task.Delay(200));
        }

        internal static async Task RemoveRuntimeAsync(string path, Func<string, ITunnelService> open,
            Func<string, bool> adapterPresent, Func<long> awakeMilliseconds, Func<Task> poll)
        {
            if (!Directory.Exists(path))
                return;
            string name = Path.GetFileName(path);
            if (!RuntimeName.IsMatch(name) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new OpenVpnSessionException(StopError);
            using (var service = open(ServicePrefix + name))
            {
                if (service != null)
                {
                    if (!string.Equals(service.ImagePath, CommandLine(EnginePath(Path.GetDirectoryName(path)), path),
                        StringComparison.OrdinalIgnoreCase))
                        throw new OpenVpnSessionException(StopError);
                    long start = awakeMilliseconds();
                    uint state;
                    while ((state = service.State) != Stopped)
                    {
                        if (awakeMilliseconds() - start >= StopTimeout)
                            throw new OpenVpnSessionException("Служба туннеля AmneziaWG не остановилась вовремя. Повторите выключение.");
                        if (state != StopPending) service.RequestStop();
                        await poll();
                    }
                    service.Delete();
                }
            }
            long adapterStart = awakeMilliseconds();
            while (adapterPresent(name))
            {
                if (awakeMilliseconds() - adapterStart >= StopTimeout)
                    throw new OpenVpnSessionException("Windows не удалила адаптер AmneziaWG вовремя. Повторите выключение.");
                await poll();
            }
            File.Delete(ConfigPath(path));
            Directory.Delete(path);
        }

        private static NetworkInterface FindAdapter(string name)
        {
            return NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(adapter =>
                adapter.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        }

        private static string ConfigPath(string path)
        {
            return Path.Combine(path, Path.GetFileName(path) + ".conf");
        }

        private static string CommandLine(string executable, string path)
        {
            return "\"" + executable + "\" /tunnelservice \"" + ConfigPath(path) + "\"";
        }

        private static uint State(ServiceHandle service)
        {
            ServiceStatus status;
            if (!QueryServiceStatus(service, out status))
                throw new Win32Exception();
            return status.CurrentState;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ServiceStatus
        {
            public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint;
        }

        private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid, ITunnelService
        {
            private ServiceHandle() : base(true) { }
            protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }

            public string Name { get; set; }
            public string ImagePath
            {
                get
                {
                    using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Name))
                        return key == null ? null : key.GetValue("ImagePath") as string;
                }
            }
            public uint State { get { return WireGuardTunnel.State(this); } }
            public void RequestStop()
            {
                ServiceStatus status;
                if (ControlService(this, 1, out status)) return;
                int error = Marshal.GetLastWin32Error();
                if (error != CannotAcceptControl && error != NotActive)
                    throw new Win32Exception(error);
            }
            public void Delete()
            {
                if (!DeleteService(this) && Marshal.GetLastWin32Error() != MarkedForDeletion)
                    throw new Win32Exception();
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryUnbiasedInterruptTime(out long ticks);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern ServiceHandle OpenSCManager(string computer, string database, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern ServiceHandle OpenService(ServiceHandle manager, string name, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern ServiceHandle CreateService(ServiceHandle manager, string name, string displayName, uint access,
            uint type, uint startType, uint errorControl, string command, string loadOrderGroup, IntPtr tag, string dependencies,
            string account, string password);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool StartService(ServiceHandle service, int count, IntPtr args);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ChangeServiceConfig2(ServiceHandle service, uint infoLevel, ref uint info);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatus(ServiceHandle service, out ServiceStatus status);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool ControlService(ServiceHandle service, uint control, out ServiceStatus status);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DeleteService(ServiceHandle service);

        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr service);
    }
}
