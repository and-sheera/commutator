using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed class RoutingController
    {
        public const string Off = "off", Active = "active", Stopping = "stopping", CleanupRequired = "cleanup";
        private const string OffMessage = "Маршрутизация выключена";
        private const string StoppingMessage = "Выключение маршрутизации…";
        internal const string NoIPv6GatewayCode = "NoIPv6Gateway";
        internal const string NoIPv6GatewayText = "нет шлюза IPv6 в обычной сети";
        private static readonly Regex ProfileName = new Regex(@"\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.ovpn\z",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private readonly object gate = new object();
        private readonly string catalog;
        private readonly VpnProfiles savedProfiles;
        private readonly RunDirections runDirections;
        private readonly Func<string, string, XraySubscriptionSnapshot> fetchSubscription;
        private readonly HashSet<string> refreshingSubscriptions = new HashSet<string>(StringComparer.Ordinal);
        private readonly Dictionary<string, string> subscriptionSaveErrors = new Dictionary<string, string>();
        private readonly Dictionary<string, long> subscriptionSchedule = new Dictionary<string, long>();
        private readonly SemaphoreSlim subscriptionDownloads = new SemaphoreSlim(2);
        private int subscriptionCatalogVersion;
        private string subscriptionAgent;
        private RoutingUpdates directionUpdates;
        // Survives network handoff and sleep. A new service cannot prove that
        // a previously enabled VPN was already partial, so require all TAPs.
        private HashSet<string> requiredTaps;
        private DnsDiagnostics dnsDiagnostics = new DnsDiagnostics();
        private readonly RoutingJournal stateEvents = new RoutingJournal(96);
        private readonly RoutingJournal previousDns = new RoutingJournal(40);
        private readonly RoutingJournal checks = new RoutingJournal(72);
        private int generation;
        private string networkFacts;
        private bool waitingForNetwork;
        private string latestStateEvent;
        private IReadOnlyDictionary<string, DirectionRules> serverRules = new Dictionary<string, DirectionRules>();
        private IReadOnlyDictionary<string, DirectionHealth> directionHealth = new Dictionary<string, DirectionHealth>();
        private bool directionDegraded;
        private RoutingDirections reportedSettings;
        private string[] directionStates = Array.Empty<string>();
        private string phase = Off, message = OffMessage;

        // «Трафик»: the connections recorded while routing runs and the user asked for it, kept in
        // memory only; the choice to record is kept across restarts as the Mac keeps watchTraffic.
        private Timer trafficTimer;
        private int recordingEpoch;
        private string[] tcpSummary = Array.Empty<string>();
        private int trafficBusy;
        private bool watchTraffic;
        // Expire interest even if the client exits. One window leaving
        // diagnostics must never cancel another window's active subscription.
        internal sealed class MonitorSchedule
        {
            private long until;
            internal void Request(long now) { Interlocked.Exchange(ref until, now + 8 * System.Diagnostics.Stopwatch.Frequency); }
            internal bool Requested(long now) { return now < Interlocked.Read(ref until); }
        }
        private readonly MonitorSchedule diagnosticsSchedule = new MonitorSchedule();
        private readonly MonitorSchedule monitorSchedule = new MonitorSchedule();
        internal bool DiagnosticsRequested()
        {
            return diagnosticsSchedule.Requested(System.Diagnostics.Stopwatch.GetTimestamp());
        }

        private bool MonitorRequested()
        {
            return monitorSchedule.Requested(System.Diagnostics.Stopwatch.GetTimestamp());
        }

        private CancellationTokenSource stop;
        private Task operation = Task.FromResult(0);
        private Func<Task> retryCleanup;
        private bool shuttingDown;
        private bool failed;

        // «Включить» outlives the service, as enabledByUser on the Mac. The network the running
        // session started on, and the one a resume last tried, so a failed start is retried only
        // on a different network and our own tunnels never restart it.
        private readonly Func<string> bootId, networkIdentity;
        private string sessionIdentity, lastResumeIdentity;
        private DateTime sessionStartedUtc;
        private DateTime lastWifiChangeUtc;
        private bool wifiDisconnected;
        private bool resumeAfterStop, suspended, checkAfterStandby;
        private readonly NetworkRecovery recovery;
        private readonly Action<GuardMode> setGuard;
        private readonly RoutingDns dns;
        private bool guarded, disabling;
        private SecurityIdentifier owner;
        private Func<SecurityIdentifier, bool?> isOperator;

        public RoutingController(string catalog, RunDirections run,
            Func<string, string, XraySubscriptionSnapshot> fetchSubscription = null,
#if MIHOMO_TEST
            TrafficMonitor traffic = null, Func<TcpSample> trafficSample = null,
#endif
            Func<string> bootId = null, Func<string> networkIdentity = null, Action<GuardMode> setGuard = null,
#if MIHOMO_TEST
            RoutingCheckpoint checkpoint = null,
#endif
            Action<int, Action> scheduleRecovery = null, RoutingDns dns = null)
        {
            this.catalog = catalog;
            savedProfiles = new VpnProfiles(catalog);
            runDirections = run;
            this.fetchSubscription = fetchSubscription ?? XraySubscription.Download;
            if (File.Exists(TrafficWatchPath))
                WatchTraffic(true);
            this.bootId = bootId ?? SystemNetwork.SafeBootId;
            this.networkIdentity = networkIdentity;
            this.setGuard = setGuard;
            this.dns = dns;
            recovery = new NetworkRecovery(gate, scheduleRecovery, ObserveNetwork);
        }

        internal void RestoreNetwork(Func<SecurityIdentifier, bool?> checkOperator, Action cleanup)
        {
            isOperator = checkOperator;
            ReadRoutingIntent();
            // A crash during an explicit stop may leave the guard but no enabled marker.
            // In that case stale routes and NRPT must be restored before opening the network.
            guarded = setGuard != null && File.Exists(EnabledPath);
            if (guarded) setGuard(WantedGuard(owner));
            cleanup();
            savedProfiles.ClearStaleRuntimeFiles();
            if (!guarded && setGuard != null) setGuard(GuardMode.Off);
        }

        private GuardMode WantedGuard(SecurityIdentifier user)
        {
            return user != null && File.Exists(LoginPath(user)) ? GuardMode.RestoreAtBoot : GuardMode.UntilReboot;
        }

        private string EnabledPath { get { return Path.Combine(catalog, "routing-enabled"); } }

        private string LoginPath(SecurityIdentifier user)
        {
            return Path.Combine(catalog, "launch-at-login." + user.Value);
        }

        private void SaveRoutingIntent(SecurityIdentifier user)
        {
            WriteMarker(EnabledPath, bootId() + (user == null ? "" : "\n" + user.Value));
            owner = user;
        }

        private void ClearRoutingIntent()
        {
            File.Delete(EnabledPath);
            requiredTaps = null;
            owner = null;
        }

        private void ReadRoutingIntent()
        {
            // The old machine-wide flag cannot identify the operator who enabled VPN.
            File.Delete(Path.Combine(catalog, "launch-at-login"));
            owner = null;
            if (!File.Exists(EnabledPath)) return;
            string[] fields = File.ReadAllLines(EnabledPath);
            if (fields.Length == 2)
            {
                try { owner = new SecurityIdentifier(fields[1]); }
                catch (ArgumentException) { }
            }
            Guid boot;
            if (fields.Length == 0 || fields[0].Length != 32 || !Guid.TryParseExact(fields[0], "N", out boot)
                || (fields.Length != 1 && (owner == null || owner.Value != fields[1] || isOperator(owner) == false)))
            {
                ClearRoutingIntent();
                RecordEvent("VPN не включается сам — не удалось подтвердить оператора");
                return;
            }
            if (fields[0] == bootId())
                return;
            if (WantedGuard(owner) == GuardMode.RestoreAtBoot)
                SaveRoutingIntent(owner);
            else
            {
                ClearRoutingIntent();
                RecordEvent("Новая загрузка Windows: VPN не включается сам — окно не открывается при входе");
            }
        }

        private bool CanResume()
        {
            if (!File.Exists(EnabledPath)) return false;
            // An operator may have been removed while the service was waiting for a network.
            if (owner == null || isOperator == null) return true;
            bool? allowed = isOperator(owner);
            if (allowed == false) Disable();
            if (!allowed.HasValue)
                message = "Не удалось проверить права оператора. Маршрутизация приостановлена.";
            return allowed == true;
        }

        private static void WriteMarker(string path, string text)
        {
            string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(temporary, text);
                AtomicFile.Commit(temporary, path, File.Exists(path));
            }
            finally { File.Delete(temporary); }
        }

        private string wcmWarning;

        internal void WcmWarning(string value)
        {
            wcmWarning = value;
            if (value != null) RecordEvent(value);
        }

        private void RecordEvent(string text)
        {
            stateEvents.Add(text);
        }

        private string ReadNetwork(bool requireReady = false)
        {
            if (networkIdentity == null) return SystemNetwork.Identity(out networkFacts, requireReady);
            var identity = networkIdentity();
            networkFacts = identity == null ? "нет сети" : "сеть доступна";
            return identity;
        }

        internal void SystemEvent(string description, bool interrupted, DateTime? wifiResetUtc,
            Guid? wifiAdapter = null, DateTime? wifiLinkUtc = null)
        {
            lock (gate)
            {
                if (shuttingDown || (phase == Off && !guarded)) return;
                RecordEvent(description);
                // A reset can precede removal of the default route by several seconds.
                // Do not commit the first policy for a link Windows is already replacing.
                if (wifiResetUtc >= sessionStartedUtc && phase == Active && guarded && reportedSettings == null)
                {
                    RestartForNetwork("Windows перезапускает Wi-Fi во время подключения");
                    return;
                }
                // A failed session can miss an entire disconnect between polls.
                // Only an ordered 8003/8001 pair on its own adapter may renew the attempt.
                Guid previous;
                if (phase == Off && failed && !suspended && sessionIdentity != null && sessionIdentity == lastResumeIdentity &&
                    wifiAdapter.HasValue && wifiLinkUtc > lastWifiChangeUtc &&
                    Guid.TryParse(sessionIdentity.Split(' ')[0], out previous) && previous == wifiAdapter.Value)
                {
                    if (wifiDisconnected && !interrupted) lastResumeIdentity = null;
                    wifiDisconnected = interrupted;
                    lastWifiChangeUtc = wifiLinkUtc.Value;
                }
                // Wi-Fi may disconnect and regain the same gateway between two polls.
                if (interrupted && phase == Off && waitingForNetwork && !suspended)
                {
                    recovery.Cancel();
                    recovery.Changed();
                }
            }
        }

        internal void EventSourceError(string provider, Exception error)
        {
            RecordEvent("Ошибка подписки Windows · " + provider + " · " + RoutingJournal.Error(error));
        }

        internal void EndModernStandby()
        {
            lock (gate)
            {
                if (shuttingDown || suspended || phase != Active) return;
                directionUpdates.Restarts.Interrupt();
                var session = directionUpdates.Session;
                if (session != null) session.MarkWake();
                checkAfterStandby = true;
                recovery.Changed();
            }
        }

        public void QueueNetworkChange()
        {
            lock (gate)
            {
                if (!shuttingDown && !suspended && (phase == Active || phase == Off && guarded))
                    recovery.Changed();
            }
        }

        private void ObserveNetwork(bool confirmation)
        {
            try
            {
                if (shuttingDown || suspended) return;
                if (phase == Off)
                {
                    CheckRecovery(confirmation: confirmation);
                    return;
                }
                if (phase != Active) return;
                // Changes from our own virtual adapters leave the physical identity intact.
                string identity = ReadNetwork(requireReady: guarded);
                RecordEvent("Изменение адресов Windows · " + networkFacts +
                    (identity == sessionIdentity ? " · без смены сети" : identity == null ? " · нет сети" : " · сеть изменилась"));
                if (!KeepSessionNetwork(identity))
                    RestartForNetwork(identity == null ? "Пропала сеть: маршрутизация перезапустится, когда она появится"
                        : "Изменилась сеть: перезапуск маршрутизации");
                else if (checkAfterStandby)
                {
                    checkAfterStandby = false;
                    directionUpdates.RequestWakeCheck();
                }
            }
            catch (Exception error)
            {
                RecordEvent("Ошибка проверки сети · " + RoutingJournal.Error(error));
                if (!shuttingDown && !suspended && guarded && (phase == Off || phase == Active))
                    recovery.Offline();
            }
        }

        public Task<bool> ResumeIfWanted()
        {
            lock (gate) return CheckRecovery(initial: true);
        }

        // A service start can use an already ready link. After an interruption,
        // confirm the attachment once, irrespective of how many times it dropped.
        private Task<bool> CheckRecovery(bool initial = false, bool confirmation = false)
        {
            if (shuttingDown || suspended || phase != Off || !File.Exists(EnabledPath))
                return Task.FromResult(false);
            if (!CanResume())
            {
                // Retry a temporarily unavailable membership check, never a revoked intent.
                if (guarded && File.Exists(EnabledPath)) recovery.Offline();
                return Task.FromResult(false);
            }
            string identity = ReadNetwork(requireReady: true);
            if (initial) RecordEvent("Проверка перед восстановлением · " + networkFacts +
                (identity != null && identity == lastResumeIdentity ? " · уже пробовали на этой сети" : ""));
            if (identity == null)
                return WaitForNetwork();

            if (identity == lastResumeIdentity)
            {
                // A failed start must not loop on its own adapter notifications.
                recovery.Cancel();
                if (waitingForNetwork)
                {
                    waitingForNetwork = false;
                    if (failed) message = "Восстановление уже завершилось ошибкой в этой сети.";
                    RecordState();
                }
                return Task.FromResult(false);
            }
            if (!initial)
            {
                if (!recovery.Confirm(identity, confirmation))
                {
                    if (!waitingForNetwork) RecordEvent("Проверка стабильности сети · " + networkFacts);
                    waitingForNetwork = true;
                    message = "Проверка стабильности сети перед восстановлением VPN.";
                    RecordState();
                    return Task.FromResult(false);
                }
                RecordEvent("Сеть стабильна · " + networkFacts);
            }
            recovery.Cancel();
            waitingForNetwork = false;
            lastResumeIdentity = identity;
            RecordEvent("Восстановление включённой маршрутизации");
            try { return StartDirections(LoadResolvedDirections(), owner, identity); }
            catch (Exception error)
            {
                if (!(error is OpenVpnSessionException || error is IOException || error is InvalidDataException))
                    throw;
                message = OpenVpnSession.FailureMessage(error);
                RecordEvent("Ошибка восстановления · " + RoutingJournal.Error(error));
                failed = true;
                RecordState();
                return Task.FromResult(false);
            }
        }

        private Task<bool> WaitForNetwork()
        {
            if (!waitingForNetwork) RecordEvent("Ожидание сети · " + networkFacts);
            lastResumeIdentity = null;
            waitingForNetwork = true;
            message = "Нет подключения к сети. Маршрутизация включится, когда сеть появится.";
            RecordState();
            recovery.Offline();
            return Task.FromResult(false);
        }

        // A wake can have the same gateway and addresses even though the
        // tunnels and the adapter behind an index have changed.
        public void SetSuspended(bool value)
        {
            lock (gate)
            {
                if (shuttingDown) return;
                if (suspended == value) return;
                suspended = value;
                RecordEvent((value ? "Переход в сон" : "Выход из сна") + " · состояние=" + phase + " защита=" + guarded);
                if (!suspended)
                {
                    var live = phase == Active ? directionUpdates.Session : null;
                    if (live != null && live.PowerPaused)
                    {
                        message = "Проверка сети после сна · трафик заблокирован";
                        live.ResumeIndependent(directionUpdates);
                        RecordEvent("Выход из сна · проверка сети и направлений без перезапуска VPN");
                    }
                    if (phase == Off && guarded) recovery.Changed();
                    return;
                }
                recovery.Cancel();
                lastResumeIdentity = null;
                if (phase != Active) return;
                var session = directionUpdates.Session;
                try
                {
                    if (guarded && session != null && session.PauseIndependent())
                    {
                        directionUpdates.Restarts.Interrupt();
                        // The monitor will not publish another status until resume.
                        message = "Сон · трафик заблокирован";
                        directionHealth = directionHealth.Keys.ToDictionary(id => id, id => DirectionHealth.Guarded);
                        directionStates = directionHealth.Keys.SelectMany(id => new[] { id, "Трафик заблокирован" }).ToArray();
                        RecordEvent("Сон · трафик заблокирован WFP · движки VPN сохранены");
                        return;
                    }
                }
                catch (OpenVpnSessionException error)
                {
                    RecordEvent("Ошибка снятия разрешений · " + RoutingJournal.Error(error));
                }
                resumeAfterStop = true;
                Stop();
            }
        }

        public void NetworkChanged()
        {
            lock (gate) ObserveNetwork(false);
        }

        private bool KeepSessionNetwork(string identity)
        {
            var session = directionUpdates.Session;
            if (session != null && guarded && (identity == null || identity == sessionIdentity))
            {
                try { return session.KeepNetwork(identity != null); }
                catch (OpenVpnSessionException error)
                {
                    RecordEvent("Ошибка снятия разрешений · " + RoutingJournal.Error(error));
                    return false;
                }
            }
            return identity == sessionIdentity;
        }

        private void RestartForNetwork(string reason)
        {
            RecordEvent(reason);
            resumeAfterStop = true;
            directionUpdates.InitialPolicy.TrySetResult(false);
            Stop();
        }

        private bool ConfirmStartupNetwork(RoutingUpdates updates, bool verifyActive = false, bool monitor = false)
        {
            lock (gate)
            {
                if (phase != Active || updates != directionUpdates) return false;
                // A probe that started before Suspend must not mark the network ready.
                if (suspended)
                {
                    var live = updates.Session;
                    return monitor && live != null && live.PowerPaused;
                }
                if (!guarded || (!verifyActive && reportedSettings != null)) return true;
                var identity = ReadNetwork(requireReady: true);
                if (monitor ? KeepSessionNetwork(identity) : identity == sessionIdentity) return true;
                RestartForNetwork((verifyActive ? "Сеть изменилась при проверке сеанса · " :
                    "Сеть изменилась во время подключения · ") + networkFacts);
                return false;
            }
        }

        private string[] SetLaunchAtLogin(SecurityIdentifier caller, string value)
        {
            if (value != "0" && value != "1")
                throw new OpenVpnSessionException("Укажите, открывается ли окно при входе.");
            bool enable = value == "1";
            string path = LoginPath(caller);
            bool changeGuard = guarded && !disabling && caller == owner && enable != File.Exists(path);
            // A crash between WFP and the marker must leave the stricter boot policy.
            if (enable)
            {
                if (changeGuard) setGuard(GuardMode.RestoreAtBoot);
                try { WriteMarker(path, "1"); }
                catch
                {
                    if (changeGuard) setGuard(GuardMode.UntilReboot);
                    throw;
                }
            }
            else
            {
                File.Delete(path);
                if (changeGuard)
                {
                    try { setGuard(GuardMode.UntilReboot); }
                    catch { WriteMarker(path, "1"); throw; }
                }
            }
            return new[] { "login", value };
        }

        private string TrafficWatchPath { get { return Path.Combine(catalog, "traffic-watch"); } }

        private string SubscriptionAgentPath { get { return Path.Combine(catalog, "subscription-agent"); } }

        // Under gate. An empty agent is valid. Only import and deletion can change
        // which legacy profile supplies the default. A refresh keeps its User-Agent.
        private string SubscriptionAgent()
        {
            if (subscriptionAgent != null) return subscriptionAgent;
            try
            {
                string agent = "";
                if (File.Exists(SubscriptionAgentPath))
                    agent = File.ReadAllText(SubscriptionAgentPath, OpenVpnProfile.Utf8);
                else
                    foreach (string id in savedProfiles.Ids().Where(VpnProfiles.IsSubscription))
                    {
                        string name;
                        agent = savedProfiles.ReadSubscription(id, out name).UserAgent ?? "";
                        if (agent.Length != 0) break;
                    }
                subscriptionAgent = XraySubscription.ValidateUserAgent(agent);
            }
            catch (OpenVpnSessionException) { }
            catch (IOException) { }
            return subscriptionAgent ?? "";
        }

        // A new User-Agent reloads every subscription at once, as the Mac does after «Применить».
        private string[] SetSubscriptionAgent(string value)
        {
            string agent = XraySubscription.ValidateUserAgent(value);
            if (!File.Exists(SubscriptionAgentPath) || agent != SubscriptionAgent())
            {
                string temporary = SubscriptionAgentPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                File.WriteAllText(temporary, agent, OpenVpnProfile.Utf8);
                AtomicFile.Commit(temporary, SubscriptionAgentPath, File.Exists(SubscriptionAgentPath));
                subscriptionAgent = agent;
                foreach (string id in savedProfiles.Ids().Where(VpnProfiles.IsSubscription).ToArray())
                {
                    if (refreshingSubscriptions.Contains(id))
                        continue;
                    string name;
                    var subscription = savedProfiles.ReadSubscription(id, out name);
                    subscription.UserAgent = agent;
                    subscription.NextAttempt = 0;
                    savedProfiles.SaveSubscription(id, name, subscription);
                    StartSubscriptionRefresh(id, name, subscription);
                }
            }
            return new[] { "agent", agent };
        }

        // Call under the gate or from the constructor.
        private void WatchTraffic(bool enabled)
        {
            watchTraffic = enabled;
            ResetEngineMonitor();
            UpdateTrafficTimer();
        }

#if MIHOMO_TEST
        internal bool TrafficTimerRunning { get { lock (gate) return trafficTimer != null; } }
#endif

        // Called under gate. Watching failures alone does not need /connections.
        private void UpdateTrafficTimer()
        {
            if (phase == Active && (watchTraffic || MonitorRequested()))
            {
                if (trafficTimer == null)
                    trafficTimer = new Timer(state => SampleTraffic(), null, 2000, 2000);
            }
            else if (trafficTimer != null)
            {
                trafficTimer.Dispose();
                trafficTimer = null;
            }
        }

        private SplitRoutingSession.EngineMonitor CurrentMonitor()
        {
            var updates = directionUpdates;
            var session = updates == null ? null : updates.Session;
            return phase == Active && session != null && updates.Current == updates.Applied ? session.MonitorSource : null;
        }

        private void ResetEngineMonitor()
        {
            recordingEpoch++;
            var source = CurrentMonitor();
            if (source != null) source.Reset(recordingEpoch, watchTraffic);
        }

        private string[] TrafficStatus()
        {
            var header = new[] { "traffic", watchTraffic ? "1" : "0" };
            return header; // Only monitor.traffic carries Mihomo rows.
        }

        internal void SampleTraffic()
        {
            if (Interlocked.Exchange(ref trafficBusy, 1) == 1)
                return;
            try
            {
                bool recording, diagnostics;
                int version;
                SplitRoutingSession session;
                lock (gate)
                {
                    recording = watchTraffic;
                    diagnostics = DiagnosticsRequested();
                    if (phase != Active || (!recording && !MonitorRequested()))
                    {
                        UpdateTrafficTimer();
                        return;
                    }
                    var updates = directionUpdates;
                    session = updates == null ? null : updates.Session;
                    var applied = updates == null ? null : updates.Applied;
                    if (session == null || applied == null || applied != updates.Current) return;
                    version = recordingEpoch;
                }
                // Diagnostics never control access to the data path.
                try { session.RefreshMonitor(recording, version, diagnostics); }
                catch (Exception) { }
            }
            catch (System.Net.NetworkInformation.NetworkInformationException) { }
            catch (System.ComponentModel.Win32Exception) { }
            catch (OutOfMemoryException) { }
            finally
            {
                Volatile.Write(ref trafficBusy, 0);
            }
        }

        private string SettingsPath { get { return Path.Combine(catalog, RoutingDirections.FileName); } }

        private RoutingDirections LoadDirections()
        {
            return File.Exists(SettingsPath)
                ? RoutingDirections.Parse(File.ReadAllText(SettingsPath, OpenVpnProfile.Utf8).Split('\0'), profile => profile)
                : RoutingDirections.Default();
        }

        private RoutingDirections SaveDirections(string[] request)
        {
            RequireDirectionsEditable();
            var profiles = Profiles();
            var subscriptions = new Dictionary<string, XraySubscription>();
            var settings = RoutingDirections.Parse(request, profile =>
            {
                string resolvedProfile = ResolveProfile(profiles, profile, subscriptions);
                return Path.GetFileName(resolvedProfile);
            }).Validated();
            var resolved = settings.Resolve(profile => ResolveProfile(profiles, profile, subscriptions));
            WriteDirections(settings, resolved);
            return settings;
        }

        /// <summary>
        /// Explicit profile edits can replace credentials without changing any direction.
        /// The saved fingerprint excludes the display name.
        /// </summary>
        private void SaveProfile(string profile, Action save)
        {
            bool running = phase == Active && directionUpdates != null;
            running = running && directionUpdates.Current.LoadedProfiles.Contains(profile, StringComparer.OrdinalIgnoreCase);
            var before = running ? savedProfiles.Fingerprint(profile) : null;
            save();
            if (before != null && before == savedProfiles.Fingerprint(profile)) return;
            if (running)
                directionUpdates.Current = new RoutingDirections(directionUpdates.Current.Fallback, directionUpdates.Current.Visible.Items);
        }

        private void RequireDirectionsEditable()
        {
            if (shuttingDown || (phase != Off && (phase != Active || directionUpdates == null)))
                throw new OpenVpnSessionException("Дождитесь выключения текущей маршрутизации.");
        }

        private void WriteDirections(RoutingDirections settings, RoutingDirections resolved)
        {
            // Keep the original routes in the service's protected catalog. Never
            // overwrite this copy on a later save or a failed migration retry.
            if (File.Exists(SettingsPath) && !File.Exists(SettingsPath + ".before-fixed"))
            {
                string backup = SettingsPath + ".before-fixed";
                string pendingBackup = backup + ".tmp";
                try
                {
                    File.Copy(SettingsPath, pendingBackup, true);
                    File.Move(pendingBackup, backup);
                }
                finally { File.Delete(pendingBackup); }
            }
            string temporary = SettingsPath + ".tmp";
            try
            {
                File.WriteAllText(temporary, string.Join("\0", settings.Fields("directions.v2")), OpenVpnProfile.Utf8);
                AtomicFile.Commit(temporary, SettingsPath, File.Exists(SettingsPath));
            }
            finally { File.Delete(temporary); }
            if (directionUpdates != null)
            {
                var plan = directionUpdates.Current;
                var previous = plan.Visible;
                directionUpdates.ApplyDirections(resolved);
                // The worker may still be stopping the old TAP. Preserve confirmed
                // neighbours only for an in-place switch on the published plan.
                var session = directionUpdates.Session;
                if (plan == reportedSettings && plan == directionUpdates.Current && previous != plan.Visible &&
                    session != null && session.MihomoPublished)
                {
                    var enabled = plan.Visible.Items.Where(d => d.Enabled);
                    directionHealth = enabled.ToDictionary(d => d.Id, d =>
                        previous.Items.Any(old => old.Id == d.Id && !old.Enabled) ? DirectionHealth.Opening :
                        directionHealth.ContainsKey(d.Id) ? directionHealth[d.Id] : DirectionHealth.Connecting);
                    directionDegraded = directionHealth.Values.Any(h => h != DirectionHealth.Ready);
                }
            }
        }

        private Task<bool> StartDirections(RoutingDirections settings, SecurityIdentifier user, string identity = null)
        {
            RequireOff();
            var startup = System.Diagnostics.Stopwatch.StartNew();
            // While waiting for a network, the old intent and guard are still in force.
            if (guarded && owner != user)
                throw new OpenVpnSessionException("Сначала выключите VPN, включённый другим оператором.");
            var unassigned = settings.Unassigned;
            if (unassigned != null)
                throw new OpenVpnSessionException("Направлению «" + unassigned.Name +
                    "» не выбран VPN: выберите его на странице «Маршруты» или выключите направление");
            bool installGuard = !guarded;
            installGuard |= guardReadbackFailed;
            if (setGuard != null && installGuard)
            {
                setGuard(WantedGuard(user));
                guardReadbackFailed = false;
                guarded = true;
            }
            try
            {
                if (requiredTaps == null)
                    requiredTaps = new HashSet<string>(File.Exists(EnabledPath) ? settings.TunnelProfiles :
                        Enumerable.Empty<string>(), StringComparer.OrdinalIgnoreCase);
                SaveRoutingIntent(user);
            }
            catch
            {
                if (guarded && !File.Exists(EnabledPath))
                {
                    ReleaseGuard();
                }
                throw;
            }
            recovery.Cancel();
            if (identity == null)
            {
                stateEvents.Clear();
                if (wcmWarning != null) RecordEvent(wcmWarning);
                previousDns.Clear();
                checks.Clear();
                generation = 0;
                latestStateEvent = null;
                lastResumeIdentity = null;
            }
            sessionStartedUtc = DateTime.UtcNow;
            sessionIdentity = identity ?? ReadNetwork(requireReady: guarded);
            if (guarded && sessionIdentity == null)
            {
                dnsDiagnostics = new DnsDiagnostics();
                tcpSummary = Array.Empty<string>();
                failed = false;
                waitingForNetwork = false;
                return WaitForNetwork();
            }
            phase = Active;
            failed = false;
            message = "Включение маршрутизации…";
            // Only a successful SetGuard can arm a generation. The user's
            // request to start and the saved intent alone are insufficient.
            directionUpdates = new RoutingUpdates(settings) {
                DeferDns = identity != null && generation != 0 && dns != null && !dns.Owned,
                Dns = dns, GuardConfirmed = guarded, RequiredTaps = requiredTaps, DiagnosticsRequested = DiagnosticsRequested
            };
            if (identity != null && guarded) directionUpdates.TraceFromUtc = sessionStartedUtc.AddSeconds(-4);
            directionHealth = directionUpdates.Health;
            directionDegraded = false;
            reportedSettings = null;
            // ResumeIfWanted supplies the network identity after recording why routing restarted.
            if (identity != null && generation != 0)
            {
                // A new tunnel may reuse the same interface number for a different direction.
                foreach (string line in dnsDiagnostics.Snapshot(extended: true).Concat(tcpSummary))
                    previousDns.Append(line.Insert(line.IndexOf(" UTC ", StringComparison.Ordinal) + 5, "Сеанс " + generation + " · "));
            }
            tcpSummary = Array.Empty<string>();
            UpdateTrafficTimer();
            waitingForNetwork = false;
            string prefix = "Сеанс " + (++generation) + " · ";
            directionUpdates.Trace = text => stateEvents.Add(prefix + text);
            directionUpdates.Probe = text => checks.Add(prefix + text);
            directionUpdates.Trace((identity == null ? "Ручной запуск" : "Автозапуск") + " · защита=" + guarded + " · " + networkFacts);
            dnsDiagnostics = directionUpdates.Diagnostics;
            latestStateEvent = null;
            RecordState();
            stop = new CancellationTokenSource();
            var updates = directionUpdates;
            updates.ConfirmWake = () => ConfirmStartupNetwork(updates, verifyActive: true, monitor: true);
            // A replacement process needs a fresh identity even after a successful publication.
            updates.ConfirmStartup = () => ConfirmStartupNetwork(updates, verifyActive: true);
            var token = stop.Token;
            operation = Task.Run(async () =>
            {
                await CompleteAsync(() => RunWithEndpointRetry(updates, token, (text, states) =>
                {
                    lock (gate)
                    {
                        if (!ConfirmStartupNetwork(updates))
                            return;
                        // A report prepared before a rapid off/on must not confirm the retired TAP.
                        if (updates.Applied == updates.Current && updates.Current.Switches != null &&
                            updates.ReportedSwitches != updates.Current.Switches) return;
                        message = text;
                        directionStates = states;
                        directionHealth = updates.Health;
                        directionDegraded = updates.Degraded;
                        var previous = reportedSettings;
                        reportedSettings = updates.Applied;
                        serverRules = updates.ServerRules;
                        RecordState(previous);
                        if (startup.IsRunning && DesktopHealth() == RoutingHealth.Connected)
                        {
                            startup.Stop();
                            updates.Trace("Запуск · все направления готовы · от начала включения=" +
                                startup.ElapsedMilliseconds + " мс");
                        }
                    }
                }));
                updates.InitialPolicy.TrySetResult(false);
            });
            return updates.InitialPolicy.Task;
        }

        private async Task RunWithEndpointRetry(RoutingUpdates updates, CancellationToken token, Action<string, string[]> status)
        {
            try
            {
                if (updates.DeferDns)
                    updates.Trace("Системный DNS · перехват отложен до проверки VPN · общая блокировка сохранена");
                else
                if (dns != null)
                {
                    token.ThrowIfCancellationRequested();
                    PrepareDns(updates);
                }
                // One observer for the entire session, including engine replacements.
                await ConnectivityTrace.ObserveAsync(updates, token, () =>
                    updates.Restarts.Run(updates, token, status, runDirections));
            }
            catch (OperationCanceledException) { if (!token.IsCancellationRequested) throw; }
        }

        internal static void PrepareDns(RoutingUpdates updates)
        {
            bool reuse = updates.Dns.Owned;
            updates.DnsReady = ConfirmDnsAsync(updates, updates.Dns.PrepareAsync(), reuse);
        }

        private static async Task ConfirmDnsAsync(RoutingUpdates updates, Task ready, bool reuse)
        {
            updates.Trace(reuse ? "Системный DNS · прокси сохранён, проверка правил" :
                "Системный DNS · прокси запущен, установка правил");
            await ready;
            updates.Trace("Системный DNS · правила Windows подтверждены");
        }

        public string[] Dispatch(string[] request, SecurityIdentifier caller)
        {
            if (request.Length == 1 && (request[0] == "monitor.status" || request[0] == "monitor.traffic"))
            {
                bool detailed = request[0] == "monitor.traffic";
                SplitRoutingSession.EngineMonitor monitor;
                bool watch;
                int version;
                lock (gate)
                {
                    long now = System.Diagnostics.Stopwatch.GetTimestamp();
                    if (!detailed) monitorSchedule.Request(now);
                    if (!detailed || watchTraffic) diagnosticsSchedule.Request(now);
                    UpdateTrafficTimer();
                    monitor = CurrentMonitor();
                    watch = watchTraffic;
                    version = recordingEpoch;
                }
                if (monitor != null)
                {
                    var reply = monitor.Reply(detailed, watch, version);
                    lock (gate)
                        if (monitor == CurrentMonitor() && version == recordingEpoch && watch == watchTraffic)
                            return reply;
                }
                return new[] { "monitor", watch ? "1" : "0", "null", "[]" };
            }
            lock (gate)
            {
                if (request.Length == 2 && request[0] == "directions.diagnostic-report" && request[1] == "startup-dns")
                    return DiagnosticReport(caller != null && caller == owner);
                if (request.Length == 1 && request[0] == "directions.dns-check")
                    return MihomoDnsStatus(null);
                if (request.Length == 2 && request[0] == "directions.check-connection")
                    return MihomoDnsStatus(request[1]);
                if (request.Length == 2 && request[0] == "directions.check-server")
                    return new[] { "Проверка сервера для этого направления пока недоступна." };
                if (request.Length == 2 && request[0] == "directions.ping-interface")
                    return new[] { phase == Stopping || phase == CleanupRequired ? "0" : "server" };
                if (request.Length == 1)
                {
                    switch (request[0])
                    {
                        case "directions.get":
                            return LoadDirections().Fields("directions");
                        case "directions.get.v2":
                            return LoadDirections().Fields("directions.v2");
                        case "directions.start":
                            StartSavedDirections(caller);
                            return DirectionSnapshot();
                        case "directions.stop":
                            Disable();
                            return DirectionSnapshot();
                        case "directions.dns-diagnostics":
                            return new[] { "dns-diagnostics" }.Concat(dnsDiagnostics.Snapshot()).ToArray();
                        case "directions.diagnostic-report":
                            return DiagnosticReport();
                        case "directions.status":
                            return DirectionSnapshot();
                        case "directions.window-status":
                            return DirectionSnapshot().Concat(new[] { subscriptionCatalogVersion.ToString(CultureInfo.InvariantCulture) }).ToArray();
                        case "directions.desktop-status":
                            return DesktopStatus();
                        case "traffic.status":
                            return TrafficStatus();
                        case "traffic.clear":
                            ResetEngineMonitor();
                            return TrafficStatus();
                        case "status":
                            return Snapshot();
                        case "profiles":
                            return new[] { "profiles" }.Concat(Profiles().Select(Path.GetFileName))
                                .Concat(savedProfiles.Ids().Where(id => id.EndsWith(".ovpn", StringComparison.Ordinal))).ToArray();
                        case "profiles.list":
                            return new[] { "profiles" }.Concat(Profiles().SelectMany(path =>
                                new[] { Path.GetFileName(path), Path.GetFileName(path), "0" })).Concat(savedProfiles.Ids().SelectMany(id =>
                                new[] { id, savedProfiles.Name(id), VpnProfiles.IsSubscription(id) ? "2" : "1" })).ToArray();
                        case "stop":
                            Disable();
                            return Snapshot();
                    }
                }
                if (request.Length != 0 && request[0] == "directions.apply")
                {
                    if (LoadDirections().Items.Any(item => !item.BlockWhenDown || item.RuleText.Contains("\n") ||
                        DirectionRules.Parse(item.RuleText).Networks.Length != 0))
                        throw new OpenVpnSessionException("Обновите окно Коммутатора для изменения этих правил.");
                    return SaveDirections(request).Fields("directions");
                }
                if (request.Length != 0 && request[0] == "directions.apply.v2")
                    return SaveDirections(request).Fields("directions.v2");
                if (request.Length == 2 && request[0] == "traffic.watch")
                {
                    if (request[1] != "0" && request[1] != "1")
                        throw new OpenVpnSessionException("Укажите, записывать ли соединения.");
                    if (request[1] == "1")
                        File.WriteAllText(TrafficWatchPath, "1");
                    else
                        File.Delete(TrafficWatchPath);
                    WatchTraffic(request[1] == "1");
                    return TrafficStatus();
                }
                if (request.Length == 3 && request[0] == "directions.add-site-rule.v2")
                    return new[] { AddSiteRule(request[1], request[2]) };
                if (request.Length == 2 && request[0] == "routing.launch-at-login")
                    return SetLaunchAtLogin(caller, request[1]);
                if (request.Length == 3 && request[0] == "directions.set-enabled.v2")
                {
                    if (request[2] != "0" && request[2] != "1")
                        throw new OpenVpnSessionException("Укажите состояние направления.");
                    var settings = LoadDirections();
                    int index = Array.FindIndex(settings.Items, direction => direction.Id == request[1]);
                    if (index < 0)
                        throw new OpenVpnSessionException("Направление больше недоступно.");
                    var item = settings.Items[index];
                    // As AppModel.setDirection: the switch waits for a VPN to run.
                    if (request[2] == "1" && item.Profile.Length == 0)
                        throw new OpenVpnSessionException("Сначала выберите VPN для «" + item.Name + "» на странице «Маршруты»");
                    settings.Items[index] = new RoutingDirection(item.Id, item.Name, request[2] == "1",
                        item.Profile, item.RuleText, item.BlockWhenDown);
                    return SaveDirections(settings.Fields("directions.apply.v2")).Fields("directions.v2");
                }
                if (request.Length == 2 && request[0] == "directions.server-rules")
                {
                    DirectionRules rules;
                    return serverRules.TryGetValue(request[1], out rules) && rules != DirectionRules.Empty
                        ? new[] { "server-rules" }.Concat(rules.ToString().Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries)).ToArray()
                        : new[] { "server-rules" };
                }
                if (request.Length == 3 && request[0] == "directions.site-route")
                    return DescribeSite(request[1], request[2]);
                if (request.Length == 5 && request[0] == "start")
                {
                    Start(caller, request[1], request[2], request[3], request[4]);
                    return Snapshot();
                }
                if (request.Length == 2 && request[0] == "profile.inspect")
                    return VpnProfiles.Inspect(request[1]);
                if (request.Length == 2 && request[0] == "profile.details")
                    return savedProfiles.Details(request[1]);
                if (request.Length == 2 && request[0] == "profile.login")
                    return savedProfiles.LoginState(request[1]);
                // As on the Mac, VPNs change while routing runs: only tunnels of a changed profile restart.
                if (request.Length == 7 && (request[0] == "profile.import" || request[0] == "profile.update"))
                {
                    RequireDirectionsEditable();
                    if (request[0] == "profile.import")
                        return new[] { "saved", savedProfiles.Import(request[1], request[2], request[3], request[4], request[5], request[6]) };
                    SaveProfile(request[1], () => savedProfiles.Update(request[1], request[2], request[3],
                        request[4], request[5], request[6]));
                    return new[] { "saved", request[1] };
                }
                if (request.Length == 3 && request[0] == "profile.replace")
                {
                    RequireDirectionsEditable();
                    SaveProfile(request[1], () => savedProfiles.Replace(request[1], request[2]));
                    return new[] { "saved", request[1] };
                }
                if (request.Length == 2 && request[0] == "profile.delete")
                {
                    RequireDirectionsEditable();
                    return DeleteProfile(request[1]);
                }
                if (request.Length > 0 && request[0].StartsWith("subscription.", StringComparison.Ordinal))
                    return DispatchSubscription(request);
                throw new OpenVpnSessionException("Служба Коммутатора не распознала команду.");
            }
        }

        private RoutingDirections LoadResolvedDirections()
        {
            var profiles = Profiles();
            var subscriptions = new Dictionary<string, XraySubscription>();
            return LoadDirections().Resolve(profile => ResolveProfile(profiles, profile, subscriptions));
        }

        public Task<bool> StartSavedDirections(SecurityIdentifier user)
        {
            lock (gate)
            {
                var ready = StartDirections(LoadResolvedDirections(), user);
                // A manual start may be retried on the next network event.
                lastResumeIdentity = null;
                return ready;
            }
        }

        public Task<bool> ResumeSavedDirections()
        {
            lock (gate)
                return CanResume() ? StartDirections(LoadResolvedDirections(), owner) : Task.FromResult(false);
        }

        private string[] DeleteProfile(string id)
        {
            if (refreshingSubscriptions.Contains(id))
                throw new OpenVpnSessionException("Дождитесь обновления подписки Xray.");
            if (LoadDirections().Items.Any(item => string.Equals(item.Profile, id, StringComparison.OrdinalIgnoreCase) ||
                VpnProfiles.IsSubscription(id) && VpnProfiles.BelongsToSubscription(item.Profile, id)))
                throw new OpenVpnSessionException("Сначала уберите этот профиль из направлений и примените изменения.");
            savedProfiles.Delete(id);
            subscriptionSaveErrors.Remove(id);
            subscriptionSchedule.Remove(id);
            if (VpnProfiles.IsSubscription(id))
            {
                subscriptionAgent = null;
                subscriptionCatalogVersion++;
            }
            return new[] { "deleted", id };
        }

        private string[] DispatchSubscription(string[] request)
        {
            string id = request.Length > 1 ? request[1] : "";
            if (request.Length == 1 && request[0] == "subscription.agent")
                return new[] { "agent", SubscriptionAgent() };
            if (request.Length == 2 && request[0] == "subscription.details")
                return SubscriptionDetails(id);
            if (request.Length == 2 && request[0] == "subscription.choices")
            {
                string name;
                try { return new[] { "servers" }.Concat(ServerChoices(id, savedProfiles.ReadSubscription(id, out name))).ToArray(); }
                catch (OpenVpnSessionException) { return new[] { "servers" }; }
            }
            if (shuttingDown)
                throw new OpenVpnSessionException("Служба Коммутатора выключается.");
            if (request.Length == 2 && request[0] == "subscription.set-agent")
                return SetSubscriptionAgent(request[1]);
            if (request.Length == 4 && request[0] == "subscription.import")
            {
                id = savedProfiles.AddSubscription(request[1], request[2], request[3]);
                if (request[3].Length != 0) subscriptionAgent = null;
                StartSubscriptionRefresh(id);
                return new[] { "saved", id };
            }
            if (request.Length == 2 && request[0] == "subscription.refresh")
            {
                if (!refreshingSubscriptions.Contains(id))
                {
                    string name;
                    var subscription = savedProfiles.ReadSubscription(id, out name);
                    subscription.NextAttempt = 0;
                    savedProfiles.SaveSubscription(id, name, subscription);
                    StartSubscriptionRefresh(id, name, subscription);
                }
                return new[] { "saved", id };
            }
            if (request.Length == 4 && request[0] == "subscription.update")
            {
                if (refreshingSubscriptions.Contains(id))
                    throw new OpenVpnSessionException("Дождитесь обновления подписки Xray.");
                string originalName;
                var subscription = savedProfiles.ReadSubscription(id, out originalName);
                string userAgent = XraySubscription.ValidateUserAgent(request[3]);
                savedProfiles.SaveSubscription(id, request[2], subscription);
                if (originalName != request[2].Trim())
                    subscriptionCatalogVersion++;
                if (userAgent != SubscriptionAgent())
                    SetSubscriptionAgent(userAgent);
                return new[] { "saved", id };
            }
            if (request.Length == 2 && request[0] == "subscription.delete" && VpnProfiles.IsSubscription(id))
                return DeleteProfile(id);
            throw new OpenVpnSessionException("Служба Коммутатора не распознала команду подписки.");
        }

        private string[] SubscriptionDetails(string id)
        {
            string name, saveError;
            var subscription = savedProfiles.ReadSubscription(id, out name);
            var data = subscription.Snapshot;
            return new[] { "subscription", name, refreshingSubscriptions.Contains(id) ? "1" : "0",
                subscriptionSaveErrors.TryGetValue(id, out saveError) ? saveError : subscription.Error ?? "",
                data.Title, data.Announcement, data.Used, data.Total, data.Expires, data.Hours.ToString(CultureInfo.InvariantCulture),
                data.SupportPage, data.ProviderPage, SubscriptionAgent() }
                .Concat(ServerChoices(id, subscription)).ToArray();
        }

        private static IEnumerable<string> ServerChoices(string id, XraySubscription subscription)
        {
            return subscription.Snapshot.Servers.SelectMany(server => new[] { VpnProfiles.ServerId(id, server.Key),
                server.Name + " · " + server.Protocol + " · " + server.Endpoint, server.Unavailable ? "1" : "0" });
        }

        public void RefreshDueSubscriptions(DateTimeOffset now)
        {
            long current = now.ToUnixTimeSeconds();
            foreach (string id in savedProfiles.Ids().Where(VpnProfiles.IsSubscription))
            {
                long next;
                lock (gate)
                {
                    if (shuttingDown)
                        return;
                    if (refreshingSubscriptions.Contains(id) ||
                        (subscriptionSchedule.TryGetValue(id, out next) && next > current))
                        continue;
                }
                string name;
                XraySubscription subscription;
                try { subscription = savedProfiles.ReadSubscription(id, out name); }
                catch (OpenVpnSessionException) { continue; }
                lock (gate)
                {
                    if (shuttingDown)
                        return;
                    if (refreshingSubscriptions.Contains(id) ||
                        (subscriptionSchedule.TryGetValue(id, out next) && next > current))
                        continue;
                    if (subscription.NextAttempt <= current)
                    {
                        // Reload under the gate in case an operator edited or deleted this subscription during the scan.
                        try { StartSubscriptionRefresh(id); }
                        catch (OpenVpnSessionException) { }
                    }
                    else
                        subscriptionSchedule[id] = subscription.NextAttempt;
                }
            }
        }

        private void StartSubscriptionRefresh(string id)
        {
            if (refreshingSubscriptions.Contains(id))
                return;
            string name;
            var subscription = savedProfiles.ReadSubscription(id, out name);
            StartSubscriptionRefresh(id, name, subscription);
        }

        private void StartSubscriptionRefresh(string id, string name, XraySubscription subscription)
        {
            refreshingSubscriptions.Add(id);
            subscriptionSchedule.Remove(id);
            string agent = SubscriptionAgent();
            Task.Run(async () =>
            {
                await subscriptionDownloads.WaitAsync();
                try
                {
                    lock (gate)
                        if (shuttingDown)
                            return;
                    XraySubscriptionSnapshot downloaded = null;
                    try { downloaded = fetchSubscription(subscription.Address, agent); }
                    catch (OpenVpnSessionException error) { subscription.Error = error.Message; }
                    catch (Exception) { subscription.Error = "Не удалось загрузить список серверов подписки Xray."; }
                    lock (gate)
                    {
                        if (shuttingDown)
                            return;
                        bool restartChangedTunnels = false;
                        if (downloaded != null)
                        {
                            var assigned = new HashSet<string>(LoadDirections().Items.Select(item => item.Profile),
                                StringComparer.OrdinalIgnoreCase);
                            downloaded.PreserveSelections(subscription.Snapshot, key => assigned.Contains(VpnProfiles.ServerId(id, key)));
                            if (directionUpdates != null)
                            {
                                var previous = subscription.Snapshot.Servers.ToDictionary(server => server.Key, server => server.Fingerprint);
                                var active = new HashSet<string>(directionUpdates.Current.LoadedProfiles, StringComparer.OrdinalIgnoreCase);
                                restartChangedTunnels = downloaded.Servers.Any(server =>
                                {
                                    string fingerprint;
                                    return active.Contains(VpnProfiles.ServerId(id, server.Key)) &&
                                        previous.TryGetValue(server.Key, out fingerprint) && fingerprint != server.Fingerprint;
                                });
                            }
                            subscription.Snapshot = downloaded;
                            subscription.Error = "";
                        }
                        var delay = downloaded == null ? TimeSpan.FromMinutes(10) : TimeSpan.FromHours(downloaded.Hours);
                        subscription.NextAttempt = DateTimeOffset.UtcNow.Add(delay).ToUnixTimeSeconds();
                        savedProfiles.SaveSubscription(id, name, subscription);
                        subscriptionSchedule[id] = subscription.NextAttempt;
                        if (downloaded != null)
                            subscriptionCatalogVersion++;
                        if (restartChangedTunnels)
                            directionUpdates.Current = new RoutingDirections(directionUpdates.Current.Fallback, directionUpdates.Current.Visible.Items);
                        subscriptionSaveErrors.Remove(id);
                    }
                }
                catch (Exception)
                {
                    lock (gate)
                    {
                        subscriptionSaveErrors[id] = "Не удалось сохранить обновление подписки Xray.";
                        subscriptionSchedule[id] = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds();
                    }
                }
                finally
                {
                    lock (gate)
                        refreshingSubscriptions.Remove(id);
                    subscriptionDownloads.Release();
                }
            });
        }

        private void Start(SecurityIdentifier caller, string personalName, string workName, string workRule, string directRule)
        {
            RequireOff();
            if (!ProfileName.IsMatch(personalName) || (workName.Length != 0 && !ProfileName.IsMatch(workName)))
                throw new OpenVpnSessionException("Выберите профиль из каталога службы Коммутатора.");
            if (workName.Equals(personalName, StringComparison.OrdinalIgnoreCase))
                throw new OpenVpnSessionException("Выберите отдельные профили для «Работы» и «Личного».");

            var profiles = Profiles();
            string personal = ResolveProfile(profiles, personalName);
            string work = workName.Length == 0 ? null : ResolveProfile(profiles, workName);
            string workDomain = DomainRules.Normalize(workRule);
            string directDomain = DomainRules.Normalize(directRule);
            if (work != null && workDomain.Length == 0)
                throw new OpenVpnSessionException("Укажите домен для «Работы».");
            if (work == null && workDomain.Length != 0)
                throw new OpenVpnSessionException("Выберите рабочий профиль OpenVPN.");

            StartDirections(new RoutingDirections("personal", new[]
            {
                new RoutingDirection("work", "Работа", work != null, work ?? "", workDomain),
                new RoutingDirection("direct", "Напрямую", directDomain.Length != 0, RoutingDirections.Direct, directDomain),
                new RoutingDirection("personal", "Личный", true, personal, "")
            }), caller);
        }

        private void RequireOff()
        {
            if (shuttingDown || suspended || phase != Off)
                throw new OpenVpnSessionException("Дождитесь выключения текущей маршрутизации.");
        }

        private void Disable()
        {
            if (shuttingDown) return;
            resumeAfterStop = false;
            ClearRoutingIntent();
            disabling = guarded;
            Stop();
        }

        // The last step of a deliberate stop, never part of shutting down a tunnel or service.
        private void ReleaseGuard()
        {
            try
            {
                // EndSession has drained DNS writers by the time the guard can go.
                setGuard(GuardMode.Off);
            }
            catch (OpenVpnSessionException error)
            {
                phase = CleanupRequired;
                RecordEvent("Ошибка снятия базовой защиты · " + RoutingJournal.Error(error));
                message = error.Message;
                retryCleanup = () => Task.FromResult(0);
                return;
            }
            guarded = disabling = failed = false;
            guardReadbackFailed = false;
            message = OffMessage;
        }

        private void Stop()
        {
            checkAfterStandby = false;
            recovery.Cancel();
            if (phase == Active)
            {
                phase = Stopping;
                message = StoppingMessage;
                RecordState();
                try { directionUpdates.EndSession(stop: true); }
                catch (OpenVpnSessionException first)
                {
                    RecordEvent("Повтор снятия разрешений · " + RoutingJournal.Error(first));
                    try { directionUpdates.EndSession(); }
                    catch (OpenVpnSessionException error)
                    {
                        // The worker observes Stopping independently. Its
                        // cleanup must confirm revocation before signaling VPNs.
                        message = error.Message;
                        RecordEvent("Ошибка снятия разрешений · " + RoutingJournal.Error(error));
                        return;
                    }
                }
                    RecordEvent("Разрешения сеанса сняты · остановка туннелей");
                stop.Cancel();
            }
            else if (phase == Off && (disabling || shuttingDown))
            {
                bool owned = dns != null && dns.Owned;
                if (!owned)
                {
                    if (disabling && !shuttingDown) ReleaseGuard();
                    return;
                }
                // No tunnel worker is left when the operator stops while offline.
                phase = Stopping;
                message = StoppingMessage;
                RecordState();
                operation = Task.Run(() => CompleteAsync(StopResourcesAsync, retrying: true));
            }
            else if (phase == CleanupRequired)
            {
                phase = Stopping;
                message = StoppingMessage;
                RecordState();
                operation = Task.Run(() => CompleteAsync(retryCleanup, retrying: true));
                RecordEvent("Повтор очистки сетевых настроек");
            }
        }

        public Task BeginShutdown()
        {
            bool resume;
            return BeginShutdown(out resume);
        }

        public Task BeginShutdown(out bool resume)
        {
            lock (gate)
            {
                resume = phase == Active;
                shuttingDown = true;
                Stop();
                return operation;
            }
        }

        public void ConfirmShutdown()
        {
            lock (gate)
            {
                if (phase == CleanupRequired)
                {
                    shuttingDown = false;
                    throw new OpenVpnSessionException(message);
                }
            }
        }

        private async Task StopResourcesAsync()
        {
            if (dns != null && dns.Owned) await dns.StopAsync();
        }

        private async Task CompleteAsync(Func<Task> action, bool retrying = false)
        {
            string result = OffMessage;
            Func<Task> cleanup = null;
            try { await action(); }
            catch (OpenVpnSessionException error)
            {
                result = error.Message;
                RecordEvent("Ошибка сеанса · " + RoutingJournal.Error(error));
                cleanup = error.RetryCleanup ?? (retrying ? action : null);
            }
            catch (Exception error)
            {
                result = OpenVpnSession.FailureMessage(error);
                RecordEvent("Ошибка сеанса · " + RoutingJournal.Error(error));
                cleanup = retrying ? action : null;
            }

            // A cancelled startup may still own a PowerShell writer. Never
            // restore NRPT, hand it off, or mask a tunnel cleanup error mid-write.
            if (!retrying && directionUpdates != null)
            {
                try { await directionUpdates.DnsReady; }
                catch (Exception error) { directionUpdates.Trace("Ошибка политики DNS · " + RoutingJournal.Error(error)); }
            }
            lock (gate)
            {
                bool keep = !disabling && !shuttingDown && guarded;
                bool stopResources = dns != null && dns.Owned && !(keep && dns.Ready);
                // Only a link change or suspend sets this before the edit check below.
                if (resumeAfterStop && dns != null && dns.Owned) stopResources = true;
                // An edit can arrive after the worker rejected its plan, while
                // the controller is draining DNS. Check under the edit lock.
                var updates = directionUpdates;
                if (keep && phase == Active && cleanup == null && updates != null && !updates.Stopping &&
                    updates.Restarts.RejectedBeforeEdit(updates.Current) && updates.GuardConfirmed &&
                    updates.DnsReady.Status == TaskStatus.RanToCompletion && (dns == null || dns.Ready || updates.DnsPostponed))
                    resumeAfterStop = true;
                if (cleanup != null || !stopResources)
                {
                    FinishOperation(result, cleanup);
                    return;
                }
                phase = Stopping;
            }
            try
            {
                await StopResourcesAsync();
                if (resumeAfterStop) RecordEvent("Системный DNS · на время ожидания сети возвращён DNS Windows");
            }
            catch (Exception error)
            {
                RecordEvent("Ошибка остановки VPN или DNS · " + RoutingJournal.Error(error));
                result = OpenVpnSession.FailureMessage(error);
                cleanup = StopResourcesAsync;
            }
            lock (gate) FinishOperation(result, cleanup);
        }

        private void FinishOperation(string result, Func<Task> cleanup)
        {
            if (stop != null)
            {
                stop.Dispose();
                stop = null;
            }
            retryCleanup = cleanup;
            phase = cleanup == null ? Off : CleanupRequired;
            UpdateTrafficTimer();
            message = result;
            failed = result != OffMessage;
            if (phase == Off && disabling) ReleaseGuard();
            RecordEvent((phase == Off ? "Очистка завершена" : "Ошибка очистки") + " · защита=" + guarded +
                " перезапуск=" + resumeAfterStop + " сон=" + suspended + " выключение=" + shuttingDown);
            directionStates = Array.Empty<string>();
            if (guarded && directionUpdates != null && !directionUpdates.GuardConfirmed) guardReadbackFailed = true;
            // The session owns all retries, including the FakeIP reserve.
            // Removing its TUN cannot grant another attempt on the same link.
            if (guarded && failed && directionUpdates != null)
            {
                lastResumeIdentity = sessionIdentity;
                lastWifiChangeUtc = DateTime.UtcNow;
                wifiDisconnected = false;
            }
            directionUpdates = null;
            RecordState();
            if (resumeAfterStop)
            {
                resumeAfterStop = false;
                lastResumeIdentity = null;
                if (phase == Off) ObserveNetwork(false);
            }
        }

        private bool WaitingWithGuard { get { return phase == Off && guarded; } }
        private bool guardReadbackFailed;
        private string ProtectionWarning
        {
            get
            {
                var session = directionUpdates == null ? null : directionUpdates.Session;
                if (session != null && session.WithdrawalFailed) return SplitRoutingSession.Unconfirmed;
                if (guardReadbackFailed || (guarded && directionUpdates != null && !directionUpdates.GuardConfirmed))
                    return GuardReadbackException.Warning;
                return null;
            }
        }

        private string[] Snapshot()
        {
            string personal = "", work = "";
            for (int i = 0; i < directionStates.Length; i += 2)
            {
                if (directionStates[i] == "personal")
                    personal = directionStates[i + 1];
                else if (directionStates[i] == "work")
                    work = directionStates[i + 1];
            }
            return new[] { WaitingWithGuard ? CleanupRequired : phase, message, personal, work };
        }

        private string[] DirectionSnapshot()
        {
            string warning = ProtectionWarning;
            if (warning != null) return new[] { WaitingWithGuard ? CleanupRequired : phase, warning };
            bool pending = phase == Active && directionUpdates != null && directionUpdates.Applied != null &&
                directionUpdates.Applied != directionUpdates.Current;
            if (WaitingWithGuard)
                return new[] { CleanupRequired, message + " Трафик заблокирован. Для снятия защиты выключите VPN." };
            return new[] { phase, pending ? "Применение настроек…" : message }.Concat(directionStates).ToArray();
        }


        private bool RecoveringAfterSleep(RoutingHealth health)
        {
            if (phase != Active || !guarded || suspended ||
                (health != RoutingHealth.Disconnected && health != RoutingHealth.Partial)) return false;
            var session = directionUpdates.Session;
            return session != null && session.RecoveringAfterSleep;
        }

        private string DiagnosticState()
        {
            string warning = ProtectionWarning;
            if (warning != null) return warning;
            if (WaitingWithGuard)
                return "Маршрутизация: " + (suspended ? "сон" : waitingForNetwork ? "ожидание сети" :
                    failed ? "завершилась с ошибкой" : "ожидание перезапуска") + " · трафик заблокирован";
            var health = DesktopHealth();
            string routing = "Маршрутизация: " + (health == RoutingHealth.Connected &&
                !reportedSettings.Visible.Items.Any(d => d.Enabled) ? "все направления выключены" :
                health == RoutingHealth.Partial && RoutingUpdates.OpeningDirections(directionHealth.Values)
                ? "подключение направления" : RecoveringAfterSleep(health)
                ? "восстановление соединения" : DescribeHealth(health));
            routing += " · раздельная защита направлений";
            if (phase != Active)
                return routing;
            var settings = directionUpdates.Current.Visible;
            // As AppModel.diagnostics on the Mac: the direction's name is the user's own, its VPN
            // only by kind, since a profile's name can be a server.
            return routing + String.Concat(settings.Items.Where(item => item.Enabled).Select(item =>
            {
                var profile = Path.GetFileName(item.Profile);
                if (profile == RoutingDirections.Direct)
                {
                    var state = ReportedHealth(item.Id, health);
                    string detail = state != DirectionHealth.Ready ? " · " + DescribeDirection(state) : "";
                    return " · «" + item.Name + "»: без VPN" + detail;
                }
                string engine = VpnProfiles.IsWireGuard(profile) ? "AmneziaWG" :
                    VpnProfiles.IsXray(profile) || VpnProfiles.IsSubscription(profile) ? "Xray" : "OpenVPN";
                return " · «" + item.Name + "» (" + engine + "): " +
                    DescribeDirection(ReportedHealth(item.Id, health));
            }));
        }

        private static string DescribeHealth(RoutingHealth health)
        {
            switch (health)
            {
                case RoutingHealth.Connected: return "подключена";
                case RoutingHealth.Partial: return "работает частично";
                case RoutingHealth.Disconnected: return "подключения недоступны";
                case RoutingHealth.Starting: return "включается";
                case RoutingHealth.Stopping: return "выключается";
                case RoutingHealth.Cleanup: return "требуется восстановление сетевых настроек";
                case RoutingHealth.Failed: return "завершилась с ошибкой";
                default: return "выключена";
            }
        }

        private static string DescribeDirection(DirectionHealth health)
        {
            switch (health)
            {
                case DirectionHealth.Guarded: return "подключение · трафик заблокирован";
                case DirectionHealth.Pending: return "не все маршруты подтверждены";
                case DirectionHealth.Recovering: return "восстановление соединения";
                case DirectionHealth.Ready: return "подключён";
                case DirectionHealth.DnsUnavailable: return "DNS недоступен";
                case DirectionHealth.Blocked: return "трафик заблокирован";
                case DirectionHealth.OtherRules: return "действуют остальные правила";
                case DirectionHealth.DirectFallback: return "прямой выход при обрыве";
                case DirectionHealth.Failed: return "ошибка маршрутизации";
                default: return "подключается";
            }
        }

        private RoutingHealth DesktopHealth()
        {
            if (ProtectionWarning != null) return RoutingHealth.Failed;
            if (WaitingWithGuard) return RoutingHealth.Cleanup;
            if (phase == Off)
                return failed ? RoutingHealth.Failed : RoutingHealth.Off;
            if (phase == CleanupRequired)
                return RoutingHealth.Cleanup;
            if (phase == Stopping)
                return RoutingHealth.Stopping;
            // A status from the previous settings cannot confirm the new path,
            // even when a direction kept its ID across the edit.
            if (reportedSettings != directionUpdates.Current || reportedSettings.Visible.Items.Any(item =>
                item.Enabled && !directionHealth.ContainsKey(item.Id)))
                return RoutingHealth.Starting;
            var health = directionHealth.Values;
            var activeSession = directionUpdates.Session;
            // A live plan can have just one pending row and no explicit Direct
            // row. The individual grants, not this presentation, control access.
            if (RoutingUpdates.OpeningDirections(health) && activeSession != null && activeSession.MihomoPublished)
                return RoutingHealth.Partial;
            // An implicit direct fallback has no row in the direction list.
            if ((health.Contains(DirectionHealth.Blocked) || health.Contains(DirectionHealth.OtherRules)) &&
                reportedSettings.Visible.DisabledPersonal == null &&
                reportedSettings.FallbackProfile == RoutingDirections.Direct &&
                activeSession != null && activeSession.MihomoPublished)
                return RoutingHealth.Partial;
            // The reported plan stays blocked even between EndSession and the
            // next BeginSession. Detaching the engine cannot restore a path.
            if (health.Contains(DirectionHealth.DnsUnavailable) && !health.Contains(DirectionHealth.Ready))
                return RoutingHealth.Disconnected;
            if (directionDegraded || health.Any(state => state != DirectionHealth.Ready))
                return health.Any(state => state == DirectionHealth.Ready || state == DirectionHealth.Recovering || state == DirectionHealth.DnsUnavailable)
                    ? RoutingHealth.Partial : RoutingHealth.Disconnected;
            return RoutingHealth.Connected;
        }

        private DirectionHealth ReportedHealth(string id, RoutingHealth health)
        {
            if (health == RoutingHealth.Failed) return DirectionHealth.Failed;
            if (health == RoutingHealth.Starting)
                return guarded && reportedSettings == null ? DirectionHealth.Guarded : DirectionHealth.Connecting;
            DirectionHealth state;
            return directionHealth.TryGetValue(id, out state) ? state : DirectionHealth.Connecting;
        }

        // '@' cannot occur in a direction ID. Older clients ignore this last
        // triple, so the four header fields and route offsets stay unchanged.
        internal const string ProtectionField = "@protection";

        private string[] DesktopStatus()
        {
            var status = DirectionSnapshot();
            var health = DesktopHealth();
            var session = directionUpdates == null ? null : directionUpdates.Session;
            string publication = session == null ? "" : session.Publication;
            bool withdrawn = (health == RoutingHealth.Connected || health == RoutingHealth.Partial) &&
                publication.Length == 0;
            // Withdrawal happens before the worker reports the next phase.
            if (withdrawn) health = RoutingHealth.Disconnected;
            string result = ProtectionWarning != null || phase == CleanupRequired ? "unconfirmed" :
                phase == Off && !guarded ? "off" :
                !guarded ? "unconfirmed" :
                phase == Stopping ? "stopping" :
                WaitingWithGuard || health == RoutingHealth.Disconnected ? "blocked" :
                health == RoutingHealth.Connected ? "active" :
                health == RoutingHealth.Partial ? "partial" : "waiting";
            // DesktopClient includes the status triples in the lifetime of a
            // manual HTTPS check. An active -> active handoff changes this ID.
            string recovery = RecoveringAfterSleep(health) ? "wake" : "";
            var protection = new[] { "@publication", publication, recovery, ProtectionField, "mihomo_independent", result };
            var header = status.Take(2).Concat(new[] { health.ToString(), subscriptionCatalogVersion.ToString(CultureInfo.InvariantCulture) });
            if (phase != Active) return header.Concat(protection).ToArray();
            if (publication.Length != 0 && directionUpdates.Current.Visible.DisabledPersonal != null)
                protection = new[] { "@blocked-fallback", directionUpdates.Current.Visible.Fallback, "Blocked" }
                    .Concat(protection).ToArray();
            var details = new Dictionary<string, string>(StringComparer.Ordinal);
            if (health != RoutingHealth.Starting)
                for (int i = 2; i + 1 < status.Length; i += 2)
                    details[status[i]] = status[i + 1];
            return header.Concat(directionUpdates.Current.Visible.Items.Where(item => item.Enabled).SelectMany(item =>
            {
                string detail;
                details.TryGetValue(item.Id, out detail);
                var state = ReportedHealth(item.Id, health);
                if (state == DirectionHealth.Opening) detail = "Подключение";
                if (withdrawn) { state = DirectionHealth.Guarded; detail = ""; }
                return new[] { item.Id, detail ?? "", state.ToString() };
            })).Concat(protection).ToArray();
        }

        // A report describes one publication. Only the engine health loop sends probes.
        private string[] MihomoDnsStatus(string id)
        {
            var session = phase == Active ? directionUpdates.Session : null;
            if (session == null)
                return id == null ? new[] { "dns-check", "Проверка DNS: маршрутизация не подключена." }
                    : new[] { "Маршрутизация ещё не подключена." };
            var settings = directionUpdates.Current;
            bool published = directionUpdates.Applied == settings && session.MihomoPublished;
            var report = new List<string> { "dns-check" };
            foreach (var item in settings.Visible.Items.Where(d => d.Enabled && (id == null || d.Id == id)))
            {
                string line = item.Name + " · " + session.CheckConnection(item, published);
                if (id != null) return new[] { line };
                report.Add("Проверка DNS: " + line);
            }
            return id == null ? report.ToArray() : new[] { "Направление выключено или недоступно." };
        }

        private string AddSiteRule(string id, string host)
        {
            RequireDirectionsEditable();
            var settings = LoadDirections();
            int index = Array.FindIndex(settings.Items, candidate => candidate.Id == id && candidate.Id != settings.Fallback);
            if (index < 0)
                throw new OpenVpnSessionException("В это направление нельзя добавить правило сайта.");
            var item = settings.Items[index];
            var rule = RoutingCore.SiteRule.ForDirection(host, item.RuleText);
            host = rule.Host;
            if (rule.Exists)
                return host;
            var rules = item.RuleText.Length == 0 ? host : item.RuleText + "\n" + host;
            Func<RoutingDirection, RoutingDirection> update = direction => direction.Id == id
                ? new RoutingDirection(direction.Id, direction.Name, direction.Enabled, direction.Profile, rules, direction.BlockWhenDown)
                : direction;
            settings.Items[index] = update(item);
            settings = settings.Validated();
            // A rule edit keeps the runtime's resolved profile paths, including unaffected directions.
            var active = directionUpdates == null ? null : directionUpdates.Current.Visible;
            var resolved = active == null ? null : new RoutingDirections(active.Fallback, active.Items.Select(update).ToArray());
            WriteDirections(settings, resolved);
            return host;
        }

        private string[] DescribeSite(string host, string ip)
        {
            string warning = ProtectionWarning;
            if (warning != null) return new[] { warning, "" };
            if (WaitingWithGuard) return new[] { "заблокировано: действует защита трафика", "" };
            if (phase == Off)
                return new[] { "напрямую: VPN выключен", "" };
            var session = phase == Active ? directionUpdates.Session : null;
            return session == null ? new[] { "маршрутизация сейчас меняется", "" } : session.DescribeSite(host, ip);
        }

        private void RecordState(RoutingDirections previous = null)
        {
            string state = DiagnosticState();
            // The summary omits disabled directions. Name a switch explicitly, but
            // only after the worker has applied it, never on a draft or startup.
            bool switched = false;
            if (previous != null && reportedSettings != null && previous != reportedSettings &&
                reportedSettings == directionUpdates.Current)
            {
                foreach (var item in reportedSettings.Items)
                {
                    if (!previous.Items.Any(old => old.Id == item.Id && old.Enabled != item.Enabled)) continue;
                    RecordEvent("Направление «" + item.Name + (item.Enabled ? "» включено" : "» выключено") + " · " + state);
                    switched = true;
                }
            }
            if (!switched && state != latestStateEvent) RecordEvent(state);
            latestStateEvent = state;
        }

        private string[] DiagnosticReport(bool localStartupDns = false)
        {
            diagnosticsSchedule.Request(System.Diagnostics.Stopwatch.GetTimestamp());
            var head = new[] { "diagnostic-report", typeof(RoutingController).Assembly.GetName().Version.ToString(3),
                DiagnosticState() };
            var dns = dnsDiagnostics.Snapshot(extended: true).Concat(tcpSummary).ToArray();
            var session = phase == Active ? directionUpdates.Session : null;
            if (phase == Active && this.dns != null)
                dns = dns.Concat(this.dns.StartupReport(localStartupDns, dnsDiagnostics.Connectivity)).ToArray();
            // Reserve room for the current snapshot before trimming older entries.
            var summary = session == null ? null : session.MihomoSummary();
            if (summary != null)
                dns = dns.Concat(new[] { RoutingJournal.Stamp("Сеанс " + generation + " · " + summary) }).ToArray();
            var monitor = CurrentMonitor();
            if (monitor != null)
            {
                session.ObserveWarnings();
                dns = dns.Concat(monitor.DialReport(generation)).ToArray();
            }
            var interfaces = session != null && directionUpdates.Applied == directionUpdates.Current
                ? session.DiagnosticInterfaces(directionUpdates.Current.Visible.Items) : Array.Empty<string>();
            // Very long user direction names can dominate a frame. Drop old history before
            // truncating a line or losing the entire reply to the named pipe's size limit.
            Func<string[], int> size = fields => fields.Sum(field => System.Text.Encoding.UTF8.GetByteCount(field) + 1);
            int budget = RoutingPipe.MaxFrame - size(head) - size(dns) - size(interfaces);
            var events = stateEvents.Snapshot(budget);
            budget -= size(events);
            var probes = checks.Snapshot(budget);
            var history = previousDns.Snapshot(budget - size(probes));
            return head.Concat(events).Concat(history).Concat(probes).Concat(dns).Concat(interfaces).ToArray();
        }

        private string[] Profiles()
        {
            return Directory.GetFiles(catalog)
                .Where(path => ProfileName.IsMatch(Path.GetFileName(path)) &&
                    (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0)
                .OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase).ToArray();
        }

        private string ResolveProfile(string[] profiles, string name, IDictionary<string, XraySubscription> subscriptions = null)
        {
            string id = savedProfiles.ResolveServerId(name, subscriptions) ?? savedProfiles.Ids().FirstOrDefault(candidate =>
                !VpnProfiles.IsSubscription(candidate) && name.Equals(candidate, StringComparison.OrdinalIgnoreCase));
            if (id != null)
                return id;
            string profile = profiles.FirstOrDefault(path => name.Equals(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase));
            if (profile == null)
                throw new OpenVpnSessionException("Профиль отсутствует в каталоге службы Коммутатора.");
            return profile;
        }
    }
}
