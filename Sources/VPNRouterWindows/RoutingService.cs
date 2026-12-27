using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace Commutator
{
    // Called by the elevated package only when the previous binary predates the shared
    // sublayer. Keep it blocked until its own dynamic filters have been acknowledged.
    public static class LegacyRoutingRollback
    {
        public static void Protect()
        {
            // This legacy service has neither an owner SID nor a way to remove a
            // persistent guard on the next boot if rollback itself is interrupted.
            LeakProtection.SetGuard(GuardMode.UntilReboot);
        }

        public static void ConfirmOff()
        {
            LeakProtection.SetGuard(GuardMode.Off);
        }

        // The package stopped the candidate and is about to restore a version without WCM
        // ownership support. Leave its WFP guard and routing intent intact.
        public static void RestoreWcmAfterRollback()
        {
            using (RoutingService.OwnNetwork(RoutingService.InstalledCatalog()))
                WcmBadStateTracking.Update(false);
        }

        public static void Resume(Action waitForPolicy)
        {
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Commutator");
            string executable = Path.Combine(directory, "Commutator.exe");
            Protect();
            var gateway = WindowsIPv4.ReadRoutes().Single(route => route.Mask == 0 && route.NextHop != 0);
            var dns = SplitRoutingSession.NetworkDnsOf(gateway.InterfaceIndex);
            ResumeWithDns(new LeakProtection(gateway.InterfaceIndex), dns, executable, waitForPolicy, LeakProtection.SetGuard);
        }

        internal static void ResumeWithDns(IRoutingFilters filters, IPAddress[] dns, string executable,
            Action waitForPolicy, Action<GuardMode> setGuard)
        {
            try
            {
                filters.Install(dns, executable);
                waitForPolicy();
            }
            finally { filters.Close(); }
            setGuard(GuardMode.Off);
        }
    }

    // Called only by the elevated package, after the new service has started.
    // Do not change administrator-defined recovery or restart a clean stop.
    public static class MihomoServiceRecovery
    {
        private const uint FailureActions = 2;
        [StructLayout(LayoutKind.Sequential)]
        internal struct Policy
        {
            public uint ResetSeconds;
            public IntPtr RebootMessage, Command;
            public uint Count;
            public IntPtr Actions;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryServiceConfig2(SafeHandle service, uint level, IntPtr buffer, int size, out int needed);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ChangeServiceConfig2(SafeHandle service, uint level, ref Policy policy);

        internal static void SetIfMissing(uint count, Action<Policy> apply)
        {
            if (count != 0) return;
            // Pairs of SC_ACTION type and delay (ms). SCM repeats the last action.
            const int restart = 1, none = 0;
            var actions = GCHandle.Alloc(new[] { restart, 5000, restart, 30000, none, 0 }, GCHandleType.Pinned);
            try { apply(new Policy { ResetSeconds = 86400, Count = 3, Actions = actions.AddrOfPinnedObject() }); }
            finally { actions.Free(); }
        }

        public static void Configure()
        {
            using (var controller = new ServiceController(RoutingService.NameInScm))
            using (var service = controller.ServiceHandle)
            {
                const int size = 8192;
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    int needed;
                    if (!QueryServiceConfig2(service, FailureActions, buffer, size, out needed))
                        throw new System.ComponentModel.Win32Exception();
                    var current = (Policy)Marshal.PtrToStructure(buffer, typeof(Policy));
                    SetIfMissing(current.Count, policy =>
                    {
                        if (!ChangeServiceConfig2(service, FailureActions, ref policy))
                            throw new System.ComponentModel.Win32Exception();
                    });
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
        }
    }

    internal sealed class RoutingService : ServiceBase
    {
        internal const string NameInScm = "CommutatorRouting";
        internal static readonly string Catalog = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Profiles");
        private readonly RoutingController controller;
        private readonly string catalog;
        private readonly string updateState;
        private CancellationTokenSource stopPipe;
        private Task listener;
        private Timer subscriptionTimer;
        private WindowsNetworkEvents networkEvents;

        public RoutingService()
        {
            // The command-line build targets the legacy .NET Framework TLS defaults.
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            catalog = Catalog;
            updateState = Path.Combine(catalog, "routing-update.v1");
            var profiles = new VpnProfiles(catalog);
            controller = new RoutingController(catalog, (updates, stop, status) =>
                SplitRoutingSession.RunUnified(catalog, profiles, updates, stop, status),
                setGuard: mode => WcmBadStateTracking.SetGuard(mode, LeakProtection.SetGuard,
                    WcmBadStateTracking.Update, controller.WcmWarning),
                dns: new RoutingDns(new WindowsDnsPolicy(catalog), route => new SplitDnsProxy(route)));
            ServiceName = NameInScm;
            CanShutdown = true;
            CanHandlePowerEvent = true;
        }

        // The lock lives in the protected catalog. It also excludes an SCM restart during
        // recovery and is released by Windows even when the process crashes.
        internal static FileStream OwnNetwork(string directory)
        {
            if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Недопустимый каталог службы Коммутатора.");
            return File.Open(Path.Combine(directory, "routing.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }

        internal static string InstalledCatalog()
        {
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Commutator");
            if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Недопустимый каталог Коммутатора.");
            return Path.Combine(directory, "Profiles");
        }

        internal static void RecoverNetwork()
        {
            string profiles = InstalledCatalog();
            RecoverNetwork(profiles, () =>
            {
                ClearNetwork(profiles, task => task.GetAwaiter().GetResult());
                SystemNetwork.Checkpoint().Clear();
            }, mode =>
            {
                LeakProtection.SetGuard(mode);
                // Removal must keep the service key and the recovery executable on failure.
                WcmBadStateTracking.Update(false);
            });
        }

        private static void ClearNetwork(string profiles, Action<Task> wait)
        {
            try
            {
                SplitRoutingSession.ClearPreviousRoutes(profiles);
                wait(WireGuardTunnel.ClearStaleTunnelsAsync(profiles));
            }
            finally
            {
                // NRPT survives a reboot even if Windows cut off the previous shutdown cleanup.
                wait(new WindowsDnsPolicy(profiles).RestoreAsync());
            }
        }

        internal static void RecoverNetwork(string directory, Action restore, Action<GuardMode> setGuard)
        {
            using (OwnNetwork(directory))
            {
                restore();
                File.Delete(Path.Combine(directory, "routing-enabled"));
                setGuard(GuardMode.Off);
            }
        }

        protected override void OnStart(string[] args)
        {
            var operators = (SecurityIdentifier)new NTAccount(Environment.MachineName, LocalOperators.GroupName)
                .Translate(typeof(SecurityIdentifier));
            var pipe = RoutingPipe.Create(RoutingPipe.Name, operators, LocalOperators.ReadMembers());
            try
            {
                controller.RestoreNetwork(LocalOperators.IsMember, () => ClearNetwork(catalog, WaitForPendingOperation));
                // A failed native load must surface before Setup considers the service started.
                using (RoutingCore.Create(0, -1)) { }
                // Subscribe before starting tunnels so a reset during startup is not lost.
                NetworkChange.NetworkAddressChanged += OnNetworkChanged;
                NetworkChange.NetworkAvailabilityChanged += OnNetworkChanged;
                networkEvents = new WindowsNetworkEvents(controller, controller.QueueNetworkChange);
                networkEvents.Start();
                if (args.Length == 1 && args[0] == "resume-directions")
                {
                    var readiness = controller.ResumeSavedDirections();
                    Task.Run(async () => WriteUpdateState(await readiness ? "restored" : "failed"));
                }
                else
                    controller.ResumeIfWanted();
                stopPipe = new CancellationTokenSource();
                listener = RoutingPipe.ListenAsync(pipe, LocalOperators.ReadMembers, controller, stopPipe.Token);
                subscriptionTimer = new Timer(_ => RefreshSubscriptions(), null, TimeSpan.Zero, TimeSpan.FromMinutes(1));
            }
            catch
            {
                StopNetworkEvents();
                pipe.Dispose();
                throw;
            }
        }

        protected override void OnStop()
        {
            bool upgrading = File.Exists(updateState) && File.ReadAllText(updateState) == "prepare";
            bool resume;
            WaitForPendingOperation(controller.BeginShutdown(out resume));
            controller.ConfirmShutdown();
            StopNetworkEvents();
            subscriptionTimer.Dispose();
            stopPipe.Cancel();
            try { listener.GetAwaiter().GetResult(); }
            finally { stopPipe.Dispose(); }
            if (upgrading)
                WriteUpdateState(resume ? "active" : "off");
        }

        private void OnNetworkChanged(object sender, EventArgs e)
        {
            controller.QueueNetworkChange();
        }

        private void StopNetworkEvents()
        {
            NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
            NetworkChange.NetworkAvailabilityChanged -= OnNetworkChanged;
            if (networkEvents != null) networkEvents.Dispose();
        }

        protected override bool OnPowerEvent(PowerBroadcastStatus status)
        {
            if (status == PowerBroadcastStatus.Suspend)
                controller.SetSuspended(true);
            if (status == PowerBroadcastStatus.ResumeAutomatic || status == PowerBroadcastStatus.ResumeSuspend)
            {
                controller.SetSuspended(false);
                controller.QueueNetworkChange();
            }
            return true;
        }

        protected override void OnShutdown()
        {
            controller.BeginShutdown().Wait(8000);
            StopNetworkEvents();
            subscriptionTimer.Dispose();
            stopPipe.Cancel();
        }

        private void RefreshSubscriptions()
        {
            try { controller.RefreshDueSubscriptions(DateTimeOffset.UtcNow); }
            catch (IOException) { /* Retry when the catalog is available again. */ }
            catch (UnauthorizedAccessException) { /* The catalog may temporarily be unavailable during maintenance. */ }
        }

        private void WriteUpdateState(string state)
        {
            string temporary = updateState + ".tmp";
            try
            {
                File.WriteAllText(temporary, state);
                AtomicFile.Commit(temporary, updateState, File.Exists(updateState));
            }
            catch (IOException) { /* Setup will time out if it cannot get a routing result. */ }
            catch (UnauthorizedAccessException) { /* Setup will time out if the catalog is unavailable. */ }
            finally
            {
                try { File.Delete(temporary); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }

        private void WaitForPendingOperation(Task operation)
        {
            while (!operation.Wait(1000))
                RequestAdditionalTime(5000);
        }

        public static Task<string[]> SendAsync(params string[] request)
        {
            return RoutingPipe.SendAsync(RoutingPipe.Name, VerifyServer, request);
        }

        private static bool VerifyServer(SafePipeHandle pipe)
        {
            uint pipePid;
            if (!GetNamedPipeServerProcessId(pipe, out pipePid) || pipePid == 0)
                return false;
            const uint connect = 1, queryStatus = 4, running = 4;
            using (var scm = OpenSCManager(null, null, connect))
            {
                if (scm.IsInvalid)
                    return false;
                using (var service = OpenService(scm, NameInScm, queryStatus))
                {
                    ServiceStatus status;
                    uint needed;
                    return !service.IsInvalid &&
                        QueryServiceStatusEx(service, 0, out status, Marshal.SizeOf(typeof(ServiceStatus)), out needed) &&
                        status.State == running && status.ProcessId == pipePid;
                }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ServiceStatus
        {
            public uint Type, State, Controls, Win32ExitCode, ServiceExitCode, CheckPoint, WaitHint, ProcessId, Flags;
        }

        private sealed class ScmHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            private ScmHandle() : base(true) { }
            protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern ScmHandle OpenSCManager(string computer, string database, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern ScmHandle OpenService(ScmHandle manager, string name, uint access);

        [DllImport("advapi32.dll")]
        private static extern bool QueryServiceStatusEx(ScmHandle service, int level, out ServiceStatus status,
            int size, out uint needed);

        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr handle);

        [DllImport("kernel32.dll")]
        private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
    }
}
