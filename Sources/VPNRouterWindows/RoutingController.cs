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
        private RoutingUpdates directionUpdates;
        private readonly RoutingCheckpoint checkpoint;
        private RoutingMemory memory;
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
        private readonly TrafficMonitor traffic;
        private readonly Func<TcpSample> trafficSample;
        private Timer trafficTimer;
        private TcpStatistics tcpStatistics;
        private string[] tcpSummary = Array.Empty<string>();
        private int trafficBusy;
        private bool watchTraffic;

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
        private bool resumeAfterStop, suspended, modernStandby;
        private readonly NetworkRecovery recovery;
        private readonly Action<GuardMode> setGuard;
        private readonly RoutingDns dns;
        private readonly TunnelHandoff handoff = new TunnelHandoff();
        private bool guarded, disabling;
        private SecurityIdentifier owner;
        private Func<SecurityIdentifier, bool?> isOperator;

        public RoutingController(string catalog, RunDirections run,
            Func<string, string, XraySubscriptionSnapshot> fetchSubscription = null,
            TrafficMonitor traffic = null, Func<TcpSample> trafficSample = null,
            Func<string> bootId = null, Func<string> networkIdentity = null, Action<GuardMode> setGuard = null,
            RoutingCheckpoint checkpoint = null, Action<int, Action> scheduleRecovery = null, RoutingDns dns = null)
        {
            this.catalog = catalog;
            savedProfiles = new VpnProfiles(catalog);
            runDirections = run;
            this.fetchSubscription = fetchSubscription ?? XraySubscription.Download;
            this.traffic = traffic ?? TrafficMonitor.ForSystem();
            this.trafficSample = trafficSample ?? SystemTraffic.Connections;
            if (File.Exists(TrafficWatchPath))
                WatchTraffic(true);
            this.bootId = bootId ?? SystemNetwork.SafeBootId;
            this.networkIdentity = networkIdentity;
            this.setGuard = setGuard;
            this.dns = dns;
            this.checkpoint = checkpoint;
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
            if (!guarded && checkpoint != null) checkpoint.Clear();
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

        internal void SystemEvent(string description, bool interrupted, DateTime? wifiResetUtc)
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
                if (!modernStandby || shuttingDown) return;
                SetSuspended(false);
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
                    (identity == sessionIdentity ? " · без смены сети" : " · сеть изменилась"));
                if (identity != sessionIdentity)
                    RestartForNetwork(identity == null ? "Пропала сеть: маршрутизация перезапустится, когда она появится"
                        : "Изменилась сеть: перезапуск маршрутизации");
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
        public void SetSuspended(bool value, bool modern = false)
        {
            lock (gate)
            {
                if (shuttingDown) return;
                if (!value) modernStandby = false;
                else if (modern) modernStandby = true;
                if (suspended == value) return;
                suspended = value;
                RecordEvent((value ? "Переход в сон" : "Выход из сна") + " · состояние=" + phase + " защита=" + guarded);
                if (!suspended)
                {
                    if (phase == Off && guarded) recovery.Changed();
                    return;
                }
                recovery.Cancel();
                lastResumeIdentity = null;
                if (phase != Active) return;
                resumeAfterStop = true;
                Stop();
            }
        }

        public void NetworkChanged()
        {
            lock (gate) ObserveNetwork(false);
        }

        private void RestartForNetwork(string reason)
        {
            RecordEvent(reason);
            resumeAfterStop = true;
            directionUpdates.InitialPolicy.TrySetResult(false);
            Stop();
        }

        private bool ConfirmStartupNetwork(RoutingUpdates updates)
        {
            lock (gate)
            {
                if (phase != Active || updates != directionUpdates) return false;
                if (!guarded || reportedSettings != null || ReadNetwork(requireReady: true) == sessionIdentity)
                    return true;
                RestartForNetwork("Сеть изменилась во время подключения · " + networkFacts);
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

        internal TrafficMonitor Traffic { get { return traffic; } }

        private string TrafficWatchPath { get { return Path.Combine(catalog, "traffic-watch"); } }

        private string SubscriptionAgentPath { get { return Path.Combine(catalog, "subscription-agent"); } }

        // One User-Agent for every subscription, as subscriptionUserAgent on the Mac. Before it
        // existed each subscription kept its own; the first one set stands for all until changed,
        // so a provider that needed it keeps answering after the update.
        internal string SubscriptionAgent()
        {
            try
            {
                if (File.Exists(SubscriptionAgentPath))
                    return XraySubscription.ValidateUserAgent(File.ReadAllText(SubscriptionAgentPath, OpenVpnProfile.Utf8));
                foreach (string id in savedProfiles.Ids().Where(VpnProfiles.IsSubscription).OrderBy(id => id, StringComparer.Ordinal))
                {
                    string name;
                    string agent = savedProfiles.ReadSubscription(id, out name).UserAgent ?? "";
                    if (agent.Length != 0)
                        return XraySubscription.ValidateUserAgent(agent);
                }
            }
            catch (OpenVpnSessionException) { }
            catch (IOException) { }
            return "";
        }

        // A new User-Agent reloads every subscription at once, as the Mac does after «Применить».
        private string[] SetSubscriptionAgent(string value)
        {
            string agent = XraySubscription.ValidateUserAgent(value);
            if (agent != SubscriptionAgent() || !File.Exists(SubscriptionAgentPath))
            {
                string temporary = SubscriptionAgentPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                File.WriteAllText(temporary, agent, OpenVpnProfile.Utf8);
                AtomicFile.Commit(temporary, SubscriptionAgentPath, File.Exists(SubscriptionAgentPath));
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
            if (!enabled) traffic.Pause();
        }

        private string[] TrafficStatus()
        {
            return new[] { "traffic", watchTraffic ? "1" : "0" }.Concat(traffic.Fields()).ToArray();
        }

        // One snapshot of the system's connections every two seconds, as TrafficMonitor on the
        // Mac takes one from nettop, while routing runs.
        internal void SampleTraffic()
        {
            if (Interlocked.Exchange(ref trafficBusy, 1) == 1)
                return;
            try
            {
                TrafficRoutes routes;
                TcpStatistics statistics;
                int? detailedEpoch;
                lock (gate)
                {
                    var updates = directionUpdates;
                    var session = updates == null ? null : updates.Session;
                    var applied = updates == null ? null : updates.Applied;
                    if (phase != Active || session == null || applied == null || applied != updates.Current) return;
                    routes = session.TrafficRoutes(applied.Items);
                    statistics = tcpStatistics;
                    detailedEpoch = watchTraffic ? (int?)traffic.RecordingEpoch : null;
                }
                var totals = traffic.Sample(trafficSample(), routes, DateTime.UtcNow, statistics, detailedEpoch);
                lock (gate)
                {
                    if (phase == Active && tcpStatistics == statistics) tcpSummary = totals;
                }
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
        /// The same directions as a new value, so the running session looks at its profiles again.
        /// </summary>
        private void ReapplyDirections()
        {
            if (phase == Active && directionUpdates != null)
                directionUpdates.Current = new RoutingDirections(directionUpdates.Current.Fallback, directionUpdates.Current.Items);
        }

        private void RequireDirectionsEditable()
        {
            if (shuttingDown || (phase != Off && (phase != Active || directionUpdates == null)))
                throw new OpenVpnSessionException("Дождитесь выключения текущей маршрутизации.");
        }

        private void WriteDirections(RoutingDirections settings, RoutingDirections resolved)
        {
            string temporary = SettingsPath + ".tmp";
            try
            {
                File.WriteAllText(temporary, string.Join("\0", settings.Fields("directions.v2")), OpenVpnProfile.Utf8);
                AtomicFile.Commit(temporary, SettingsPath, File.Exists(SettingsPath));
            }
            finally { File.Delete(temporary); }
            if (directionUpdates != null)
                directionUpdates.Current = resolved;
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
            if (setGuard != null && !guarded)
            {
                setGuard(WantedGuard(user));
                guarded = true;
            }
            try
            {
                if (memory == null)
                    memory = checkpoint == null ? new RoutingMemory() :
                        checkpoint.Open(bootId(), user == null ? "" : user.Value, File.Exists(EnabledPath));
                SaveRoutingIntent(user);
            }
            catch
            {
                if (guarded && !File.Exists(EnabledPath))
                {
                    memory = null;
                    ReleaseGuard();
                }
                throw;
            }
            recovery.Cancel();
            if (identity == null)
            {
                stateEvents.Clear();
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
            directionUpdates = new RoutingUpdates(settings, memory) { Dns = dns, Handoff = handoff };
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
            tcpStatistics = new TcpStatistics();
            trafficTimer = new Timer(state => SampleTraffic(), null, 2000, 2000);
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
            updates.ConfirmStartup = () => ConfirmStartupNetwork(updates);
            var token = stop.Token;
            operation = Task.Run(async () =>
            {
                await CompleteAsync(() => RunWithEndpointRetry(updates, token, (text, states) =>
                {
                    lock (gate)
                    {
                        if (!ConfirmStartupNetwork(updates))
                            return;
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
                if (dns != null)
                {
                    token.ThrowIfCancellationRequested();
                    bool reuse = dns.Owned;
                    // Bind synchronously before launching engines. Windows publishes
                    // NRPT in parallel, but no session can attach before verification.
                    var ready = dns.PrepareAsync();
                    updates.DnsReady = ConfirmDnsAsync(updates, ready, reuse);
                }
                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        await runDirections(updates, token, status);
                        return;
                    }
                    catch (VpnEndpointPendingException error)
                    {
                        token.ThrowIfCancellationRequested();
                        if (updates.InitialPolicy.Task.IsCompleted || !updates.EndpointRetries.TryTake())
                            throw;
                        updates.Trace("Повтор запуска VPN · " + RoutingJournal.Error(error));
                    }
                    // The gateway can return before DNS or the endpoint route is usable.
                    // Cleanup has finished. Retry under the base guard with a fresh snapshot.
                    await Task.Delay(VpnEndpointPendingException.RetryDelay, token);
                }
            }
            catch (OperationCanceledException) { if (!token.IsCancellationRequested) throw; }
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
            if (request.Length == 2 && request[0] == "directions.check-connection")
                return CheckConnection(request[1]);
            if (request.Length == 2 && request[0] == "directions.check-server")
                return CheckServer(request[1]);
            if (request.Length == 2 && request[0] == "directions.ping-interface")
                return PingInterface(request[1]);
            if (request.Length == 1 && request[0] == "directions.dns-check")
                return CheckDirectionsDns();
            lock (gate)
            {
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
                            traffic.Clear();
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
                    savedProfiles.Update(request[1], request[2], request[3], request[4], request[5], request[6]);
                    ReapplyDirections();
                    return new[] { "saved", request[1] };
                }
                if (request.Length == 3 && request[0] == "profile.replace")
                {
                    RequireDirectionsEditable();
                    savedProfiles.Replace(request[1], request[2]);
                    ReapplyDirections();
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
                subscriptionCatalogVersion++;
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
                                var active = new HashSet<string>(directionUpdates.Current.TunnelProfiles, StringComparer.OrdinalIgnoreCase);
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
                            directionUpdates.Current = new RoutingDirections(directionUpdates.Current.Fallback, directionUpdates.Current.Items);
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
            recovery.Cancel();
            resumeAfterStop = false;
            ClearRoutingIntent();
            memory = null;
            disabling = guarded;
            if (phase == Off && disabling && !handoff.Owned && (dns == null || !dns.Owned))
                ReleaseGuard();
            else
                Stop();
        }

        // The last step of a deliberate stop, never part of shutting down a tunnel or service.
        private void ReleaseGuard()
        {
            try
            {
                // EndSession has drained DNS writers by the time the guard can go.
                if (checkpoint != null) checkpoint.Clear();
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
            message = OffMessage;
        }

        private void Stop()
        {
            recovery.Cancel();
            if (phase == Active)
            {
                phase = Stopping;
                message = StoppingMessage;
                RecordState();
                // Only an automatic transition under the persistent guard can
                // outlive the dynamic filters. The worker still owns the engines.
                directionUpdates.KeepTunnels = guarded && resumeAfterStop && !disabling && !shuttingDown;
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
                RecordEvent(directionUpdates.KeepTunnels ? "Разрешения сеанса сняты · пауза VPN под защитой" :
                    "Разрешения сеанса сняты · остановка туннелей");
                stop.Cancel();
            }
            else if (phase == Off && (handoff.Owned || dns != null && dns.Owned) && (disabling || shuttingDown))
            {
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
            await handoff.StopAsync(RecordEvent);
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
                if (cleanup != null || ((!handoff.Owned || keep && resumeAfterStop) &&
                    (dns == null || !dns.Owned || keep && dns.Ready)))
                {
                    FinishOperation(result, cleanup);
                    return;
                }
                phase = Stopping;
            }
            try { await StopResourcesAsync(); }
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
            if (trafficTimer != null)
            {
                trafficTimer.Dispose();
                trafficTimer = null;
                tcpStatistics = null;
                traffic.Pause();
            }
            phase = cleanup == null ? Off : CleanupRequired;
            message = result;
            failed = result != OffMessage;
            if (phase == Off && disabling) ReleaseGuard();
            RecordEvent((phase == Off ? "Очистка завершена" : "Ошибка очистки") + " · защита=" + guarded +
                " перезапуск=" + resumeAfterStop + " сон=" + suspended + " выключение=" + shuttingDown);
            directionStates = Array.Empty<string>();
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
            bool pending = phase == Active && directionUpdates != null && directionUpdates.Applied != null &&
                directionUpdates.Applied != directionUpdates.Current;
            if (WaitingWithGuard)
                return new[] { CleanupRequired, message + " Трафик заблокирован. Для снятия защиты выключите VPN." };
            return new[] { phase, pending ? "Применение настроек…" : message }.Concat(directionStates).ToArray();
        }

        private HashSet<string> DirectIPv6Warnings(RoutingHealth health)
        {
            var warnings = new HashSet<string>(StringComparer.Ordinal);
            var session = directionUpdates.Session;
            if (session == null || !session.ReportedNoGateway6 || health == RoutingHealth.Starting)
                return warnings;
            var settings = directionUpdates.Current;
            var active = settings.Items.Where(item => item.Enabled);
            foreach (var item in active)
                if (item.Profile == RoutingDirections.Direct && ReportedHealth(item.Id, health) == DirectionHealth.Ready)
                    warnings.Add(item.Id);
            // An empty ID denotes the implicit exit. Never attach its warning to an unrelated VPN.
            if (warnings.Count == 0 && !active.Any(item => item.Id == settings.Fallback))
                warnings.Add("");
            return warnings;
        }

        private string DiagnosticState()
        {
            if (WaitingWithGuard)
                return "Маршрутизация: " + (suspended ? "сон" : waitingForNetwork ? "ожидание сети" :
                    failed ? "завершилась с ошибкой" : "ожидание перезапуска") + " · трафик заблокирован";
            var health = DesktopHealth();
            string routing = "Маршрутизация: " + DescribeHealth(health);
            if (phase != Active)
                return routing;
            var settings = directionUpdates.Current;
            var warnings = DirectIPv6Warnings(health);
            if (warnings.Contains("")) routing += " · Остальной трафик напрямую · " + NoIPv6GatewayText;
            // As AppModel.diagnostics on the Mac: the direction's name is the user's own, its VPN
            // only by kind, since a profile's name can be a server.
            return routing + String.Concat(settings.Items.Where(item => item.Enabled).Select(item =>
            {
                var profile = Path.GetFileName(item.Profile);
                if (profile == RoutingDirections.Direct)
                {
                    var state = ReportedHealth(item.Id, health);
                    string detail = state != DirectionHealth.Ready ? " · " + DescribeDirection(state) :
                        warnings.Contains(item.Id) ? " · " + NoIPv6GatewayText : "";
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
                case DirectionHealth.Ready: return "подключён";
                case DirectionHealth.DnsUnavailable: return "DNS недоступен";
                case DirectionHealth.Blocked: return "трафик заблокирован";
                case DirectionHealth.DirectFallback: return "прямой выход при обрыве";
                case DirectionHealth.Failed: return "ошибка маршрутизации";
                default: return "подключается";
            }
        }

        private RoutingHealth DesktopHealth()
        {
            if (WaitingWithGuard) return RoutingHealth.Cleanup;
            if (phase == Off)
                return failed ? RoutingHealth.Failed : RoutingHealth.Off;
            if (phase == CleanupRequired)
                return RoutingHealth.Cleanup;
            if (phase == Stopping)
                return RoutingHealth.Stopping;
            // A status from the previous settings cannot confirm the new path,
            // even when a direction kept its ID across the edit.
            if (reportedSettings != directionUpdates.Current || reportedSettings.Items.Any(item =>
                item.Enabled && !directionHealth.ContainsKey(item.Id)))
                return RoutingHealth.Starting;
            var health = directionHealth.Values;
            if (directionDegraded || health.Any(state => state != DirectionHealth.Ready))
                return health.Any(state => state == DirectionHealth.Ready || state == DirectionHealth.DnsUnavailable)
                    ? RoutingHealth.Partial : RoutingHealth.Disconnected;
            return RoutingHealth.Connected;
        }

        private DirectionHealth ReportedHealth(string id, RoutingHealth health)
        {
            if (health == RoutingHealth.Starting)
                return guarded && reportedSettings == null ? DirectionHealth.Guarded : DirectionHealth.Connecting;
            DirectionHealth state;
            return directionHealth.TryGetValue(id, out state) ? state : DirectionHealth.Connecting;
        }

        private string[] DesktopStatus()
        {
            var status = DirectionSnapshot();
            var health = DesktopHealth();
            var header = status.Take(2).Concat(new[] { health.ToString(), subscriptionCatalogVersion.ToString(CultureInfo.InvariantCulture) });
            if (phase != Active) return header.ToArray();
            var warnings = DirectIPv6Warnings(health);
            if (warnings.Contains("")) header = header.Concat(new[] { "", NoIPv6GatewayCode, "" });
            var details = new Dictionary<string, string>(StringComparer.Ordinal);
            if (health != RoutingHealth.Starting)
                for (int i = 2; i + 1 < status.Length; i += 2)
                    details[status[i]] = status[i + 1];
            return header.Concat(directionUpdates.Current.Items.Where(item => item.Enabled).SelectMany(item =>
            {
                string detail;
                details.TryGetValue(item.Id, out detail);
                var state = ReportedHealth(item.Id, health);
                if (warnings.Contains(item.Id)) detail = NoIPv6GatewayCode;
                return new[] { item.Id, detail ?? "", state.ToString() };
            })).ToArray();
        }

        private RoutingDirection AppliedDirection(string id)
        {
            var settings = directionUpdates.Applied ?? directionUpdates.Current;
            return settings.Items.FirstOrDefault(item => item.Id == id && item.Enabled);
        }

        private string[] CheckConnection(string id, bool includeInterfaces = false)
        {
            RoutingDirection direction;
            SplitRoutingSession session;
            CancellationToken token;
            lock (gate)
            {
                if (phase != Active || (session = directionUpdates.Session) == null)
                    return new[] { "Маршрутизация ещё не подключена." };
                direction = AppliedDirection(id);
                token = stop.Token;
            }
            return new[] { direction == null ? "Направление выключено или недоступно." :
                direction.Name + " · " + session.CheckConnection(direction, token, includeInterfaces) };
        }

        private string[] PingInterface(string profile)
        {
            SplitRoutingSession session;
            lock (gate)
            {
                if (phase == Stopping || phase == CleanupRequired)
                    return new[] { "0" };
                session = directionUpdates == null ? null : directionUpdates.Session;
            }
            var index = session == null ? null : session.PingInterface(profile);
            return new[] { index.HasValue ? index.Value.ToString(CultureInfo.InvariantCulture) : "server" };
        }

        // The direction's DNS check, which the overview no longer offers (decision №04), for the
        // copied log: one line a direction that is on, its name and what answered.
        private string[] CheckDirectionsDns()
        {
            RoutingDirection[] directions;
            SplitRoutingSession session;
            CancellationToken token;
            lock (gate)
            {
                if (phase != Active || directionUpdates == null || directionUpdates.Session == null)
                    return new[] { "dns-check", "Проверка DNS: маршрутизация не подключена." };
                var settings = directionUpdates.Applied ?? directionUpdates.Current;
                directions = settings.Items.Where(item => item.Enabled).ToArray();
                session = directionUpdates.Session;
                token = stop.Token;
            }
            // A single pipe request has three seconds, regardless of the number of directions.
            var report = new string[directions.Length + 1];
            report[0] = "dns-check";
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                deadline.CancelAfter(SplitDnsProxy.TimeoutMilliseconds + 250);
                Parallel.For(0, directions.Length, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
                {
                    var item = directions[i];
                    string result = session.CheckConnection(item, deadline.Token, includeInterfaces: true);
                    if (deadline.IsCancellationRequested && !token.IsCancellationRequested)
                        result = "Истекло время проверки DNS.";
                    report[i + 1] = "Проверка DNS: " + item.Name + " · " + result;
                });
            }
            return report;
        }

        private string[] CheckServer(string id)
        {
            XrayTunnel tunnel;
            RoutingDirection direction;
            CancellationToken token;
            lock (gate)
            {
                if (phase != Active || directionUpdates.Session == null)
                    return new[] { "Маршрутизация ещё не подключена." };
                direction = AppliedDirection(id);
                if (direction == null || !directionUpdates.XrayChecks.TryGetValue(direction.Profile, out tunnel))
                    return new[] { "Проверка сервера для этого направления пока недоступна." };
                token = stop.Token;
            }
            bool reachable = tunnel.ProbeAsync(1200, token).GetAwaiter().GetResult();
            if (token.IsCancellationRequested)
                return new[] { "Маршрутизация сейчас меняется." };
            return new[] { direction.Name + (reachable ? " · Сервер Xray ответил." : " · Сервер Xray не ответил на тестовый запрос.") };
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
            var active = directionUpdates == null ? null : directionUpdates.Current;
            var resolved = active == null ? null : new RoutingDirections(active.Fallback, active.Items.Select(update).ToArray());
            WriteDirections(settings, resolved);
            return host;
        }

        private string[] DescribeSite(string host, string ip)
        {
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

        private string[] DiagnosticReport()
        {
            var head = new[] { "diagnostic-report", typeof(RoutingController).Assembly.GetName().Version.ToString(3),
                DiagnosticState() };
            var dns = dnsDiagnostics.Snapshot(extended: true).Concat(tcpSummary).ToArray();
            var session = phase == Active ? directionUpdates.Session : null;
            var interfaces = session != null && directionUpdates.Applied == directionUpdates.Current
                ? session.DiagnosticInterfaces(directionUpdates.Current.Items) : Array.Empty<string>();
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
