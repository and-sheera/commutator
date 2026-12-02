using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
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
        private static readonly Regex ProfileName = new Regex(@"\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.ovpn\z",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private readonly object gate = new object();
        private readonly string catalog;
        private readonly VpnProfiles savedProfiles;
        private readonly RunDirections runDirections;
        private RoutingUpdates directionUpdates;
        private DnsDiagnostics dnsDiagnostics = new DnsDiagnostics();
        private IReadOnlyDictionary<string, DirectionRules> serverRules = new Dictionary<string, DirectionRules>();
        private string[] directionStates = Array.Empty<string>();
        private string phase = Off, message = OffMessage;

        private CancellationTokenSource stop;
        private Task operation = Task.FromResult(0);
        private Func<Task> retryCleanup;
        private bool shuttingDown;

        public RoutingController(string catalog, RunDirections run)
        {
            this.catalog = catalog;
            savedProfiles = new VpnProfiles(catalog);
            runDirections = run;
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
            if (shuttingDown || (phase != Off && (phase != Active || directionUpdates == null)))
                throw new OpenVpnSessionException("Дождитесь выключения текущей маршрутизации.");
            var profiles = Profiles();
            var settings = RoutingDirections.Parse(request, profile =>
            {
                string resolvedProfile = ResolveProfile(profiles, profile);
                return Path.GetFileName(resolvedProfile);
            });
            var resolved = settings.Resolve(profile => ResolveProfile(profiles, profile));
            string temporary = SettingsPath + ".tmp";
            try
            {
                File.WriteAllText(temporary, string.Join("\0", settings.Fields("directions.v2")), OpenVpnProfile.Utf8);
                AtomicFile.Commit(temporary, SettingsPath, File.Exists(SettingsPath));
            }
            finally { File.Delete(temporary); }
            if (directionUpdates != null)
                directionUpdates.Current = resolved;
            return settings;
        }

        private void StartDirections(RoutingDirections settings)
        {
            RequireOff();
            phase = Active;
            message = "Включение маршрутизации…";
            directionUpdates = new RoutingUpdates(settings);
            dnsDiagnostics = directionUpdates.Diagnostics;
            stop = new CancellationTokenSource();
            var updates = directionUpdates;
            var token = stop.Token;
            operation = Task.Run(() => CompleteAsync(() => runDirections(updates, token, (text, states) =>
            {
                lock (gate)
                {
                    if (phase != Active)
                        return;
                    message = text;
                    directionStates = states;
                    serverRules = updates.ServerRules;
                }
            })));
        }

        public string[] Dispatch(string[] request)
        {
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
                            var profiles = Profiles();
                            StartDirections(LoadDirections().Resolve(profile => ResolveProfile(profiles, profile)));
                            return DirectionSnapshot();
                        case "directions.stop":
                            if (!shuttingDown)
                                Stop();
                            return DirectionSnapshot();
                        case "directions.dns-diagnostics":
                            return new[] { "dns-diagnostics" }.Concat(dnsDiagnostics.Snapshot()).ToArray();
                        case "directions.status":
                            return DirectionSnapshot();
                        case "status":
                            return Snapshot();
                        case "profiles":
                            return new[] { "profiles" }.Concat(Profiles().Select(Path.GetFileName))
                                .Concat(savedProfiles.Ids().Where(id => id.EndsWith(".ovpn", StringComparison.Ordinal))).ToArray();
                        case "profiles.list":
                            return new[] { "profiles" }.Concat(Profiles().SelectMany(path =>
                                new[] { Path.GetFileName(path), Path.GetFileName(path), "0" })).Concat(savedProfiles.Ids().SelectMany(id =>
                                new[] { id, savedProfiles.Name(id), "1" })).ToArray();
                        case "stop":
                            if (!shuttingDown)
                                Stop();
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
                if (request.Length == 2 && request[0] == "directions.server-rules")
                {
                    DirectionRules rules;
                    return serverRules.TryGetValue(request[1], out rules) && rules != DirectionRules.Empty
                        ? new[] { "server-rules" }.Concat(rules.ToString().Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries)).ToArray()
                        : new[] { "server-rules" };
                }
                if (request.Length == 5 && request[0] == "start")
                {
                    Start(request[1], request[2], request[3], request[4]);
                    return Snapshot();
                }
                if (request.Length == 2 && request[0] == "profile.inspect")
                    return VpnProfiles.Inspect(request[1]);
                if (request.Length == 2 && request[0] == "profile.details")
                    return savedProfiles.Details(request[1]);
                if (request.Length == 7 && (request[0] == "profile.import" || request[0] == "profile.update"))
                {
                    RequireOff();
                    if (request[0] == "profile.import")
                        return new[] { "saved", savedProfiles.Import(request[1], request[2], request[3], request[4], request[5], request[6]) };
                    savedProfiles.Update(request[1], request[2], request[3], request[4], request[5], request[6]);
                    return new[] { "saved", request[1] };
                }
                if (request.Length == 2 && request[0] == "profile.delete")
                {
                    RequireOff();
                    if (LoadDirections().Items.Any(item => string.Equals(item.Profile, request[1], StringComparison.OrdinalIgnoreCase)))
                        throw new OpenVpnSessionException("Сначала уберите этот профиль из направлений и примените изменения.");
                    savedProfiles.Delete(request[1]);
                    return new[] { "deleted", request[1] };
                }
                throw new OpenVpnSessionException("Служба Коммутатора не распознала команду.");
            }
        }

        private void Start(string personalName, string workName, string workRule, string directRule)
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
            }));
        }

        private void RequireOff()
        {
            if (shuttingDown || phase != Off)
                throw new OpenVpnSessionException("Дождитесь выключения текущей маршрутизации.");
        }

        public void ClearStaleProfileFiles()
        {
            savedProfiles.ClearStaleRuntimeFiles();
        }

        private void Stop()
        {
            if (phase == Active)
            {
                phase = Stopping;
                message = StoppingMessage;
                stop.Cancel();
            }
            else if (phase == CleanupRequired)
            {
                phase = Stopping;
                message = StoppingMessage;
                operation = Task.Run(() => CompleteAsync(retryCleanup, retrying: true));
            }
        }

        public Task BeginShutdown()
        {
            lock (gate)
            {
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

        private async Task CompleteAsync(Func<Task> action, bool retrying = false)
        {
            string result = OffMessage;
            Func<Task> cleanup = null;
            try { await action(); }
            catch (OpenVpnSessionException error)
            {
                result = error.Message;
                cleanup = error.RetryCleanup ?? (retrying ? action : null);
            }
            catch (Exception error)
            {
                result = OpenVpnSession.FailureMessage(error);
                cleanup = retrying ? action : null;
            }

            lock (gate)
            {
                if (stop != null)
                {
                    stop.Dispose();
                    stop = null;
                }
                retryCleanup = cleanup;
                phase = cleanup == null ? Off : CleanupRequired;
                message = result;
                directionStates = Array.Empty<string>();
                directionUpdates = null;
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
            return new[] { phase, message, personal, work };
        }

        private string[] DirectionSnapshot()
        {
            bool pending = phase == Active && directionUpdates != null && directionUpdates.Applied != null &&
                directionUpdates.Applied != directionUpdates.Current;
            return new[] { phase, pending ? "Применение настроек…" : message }.Concat(directionStates).ToArray();
        }

        private string[] Profiles()
        {
            return Directory.GetFiles(catalog)
                .Where(path => ProfileName.IsMatch(Path.GetFileName(path)) &&
                    (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0)
                .OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase).ToArray();
        }

        private string ResolveProfile(string[] profiles, string name)
        {
            string id = savedProfiles.Ids().FirstOrDefault(candidate => name.Equals(candidate, StringComparison.OrdinalIgnoreCase));
            if (id != null)
                return id;
            string profile = profiles.FirstOrDefault(path => name.Equals(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase));
            if (profile == null)
                throw new OpenVpnSessionException("Профиль отсутствует в каталоге службы Коммутатора.");
            return profile;
        }
    }
}
