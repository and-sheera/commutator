using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal delegate Task RunRouting(string personal, string work, string workDomain, string directDomain,
        CancellationToken stop, Action<string, bool, bool> showStatus);

    internal sealed class RoutingController
    {
        public const string Off = "off", Active = "active", Stopping = "stopping", CleanupRequired = "cleanup";
        private const string OffMessage = "Маршрутизация выключена";
        private const string StoppingMessage = "Выключение маршрутизации…";
        private static readonly Regex ProfileName = new Regex(@"\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.ovpn\z",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private readonly object gate = new object();
        private readonly string catalog;
        private readonly OpenVpnProfiles savedProfiles;
        private readonly RunRouting run;
        private string phase = Off, message = OffMessage;
        private string personalState = "", workState = "";
        private CancellationTokenSource stop;
        private Task operation = Task.FromResult(0);
        private Func<Task> retryCleanup;
        private bool shuttingDown;

        public RoutingController(string catalog, RunRouting run)
        {
            this.catalog = catalog;
            savedProfiles = new OpenVpnProfiles(catalog);
            this.run = run;
        }

        public string[] Dispatch(string[] request)
        {
            lock (gate)
            {
                if (request.Length == 1)
                {
                    switch (request[0])
                    {
                        case "status":
                            return Snapshot();
                        case "profiles":
                            return new[] { "profiles" }.Concat(Profiles().Select(Path.GetFileName)).Concat(savedProfiles.Ids()).ToArray();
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
                if (request.Length == 5 && request[0] == "start")
                {
                    Start(request[1], request[2], request[3], request[4]);
                    return Snapshot();
                }
                if (request.Length == 2 && request[0] == "profile.inspect")
                    return OpenVpnProfiles.Inspect(request[1]);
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

            phase = Active;
            message = "Подключение к OpenVPN…";
            personalState = "Подключение…";
            workState = work == null ? "" : "Подключение…";
            stop = new CancellationTokenSource();
            var token = stop.Token;
            operation = Task.Run(() => CompleteAsync(() => RunWithProfilesAsync(personal, work, workDomain, directDomain, token)));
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

        private async Task RunWithProfilesAsync(string personal, string work, string workDomain, string directDomain, CancellationToken token)
        {
            var runtimeDirectories = new List<string>();
            ExceptionDispatchInfo failure = null;
            try
            {
                if (!Path.IsPathRooted(personal))
                    personal = savedProfiles.Prepare(personal, runtimeDirectories);
                if (work != null && !Path.IsPathRooted(work))
                    work = savedProfiles.Prepare(work, runtimeDirectories);
                await run(personal, work, workDomain, directDomain, token,
                    (text, personalReady, workReady) => ShowStatus(text, personalReady, work != null, workReady));
            }
            catch (Exception error)
            {
                failure = ExceptionDispatchInfo.Capture(error);
            }

            var routingError = failure == null ? null : failure.SourceException as OpenVpnSessionException;
            var retryRouting = routingError == null ? null : routingError.RetryCleanup;
            Func<Task> finish = async () =>
            {
                OpenVpnSessionException fileError = null;
                try { OpenVpnProfiles.ClearRuntimeDirectories(runtimeDirectories); }
                catch (OpenVpnSessionException error) { fileError = error; }
                if (retryRouting != null)
                {
                    await retryRouting();
                    retryRouting = null;
                }
                if (fileError != null)
                    throw fileError;
            };
            // Routing recovery can still need a retry after both OpenVPN processes stop.
            try { OpenVpnProfiles.ClearRuntimeDirectories(runtimeDirectories); }
            catch (OpenVpnSessionException error)
            {
                string message = failure == null ? error.Message : OpenVpnSession.FailureMessage(failure.SourceException) + " " + error.Message;
                throw new OpenVpnSessionException(message, finish);
            }
            if (retryRouting != null)
                throw new OpenVpnSessionException(routingError.Message, finish);
            if (failure != null)
                failure.Throw();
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
                personalState = workState = "";
            }
        }

        private void ShowStatus(string text, bool personalReady, bool hasWork, bool workReady)
        {
            lock (gate)
            {
                if (phase != Active)
                    return;
                message = text;
                personalState = personalReady ? "Подключён" : "Нет подключения";
                workState = !hasWork ? "" : workReady ? "Подключён" : "Нет подключения";
            }
        }

        private string[] Snapshot()
        {
            return new[] { phase, message, personalState, workState };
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
