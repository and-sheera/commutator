using System;
using System.IO;
using System.Linq;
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
                            return new[] { "profiles" }.Concat(Profiles().Select(Path.GetFileName)).ToArray();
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
                throw new OpenVpnSessionException("Служба Коммутатора не распознала команду.");
            }
        }

        private void Start(string personalName, string workName, string workRule, string directRule)
        {
            if (shuttingDown || phase != Off)
                throw new OpenVpnSessionException("Дождитесь выключения текущей маршрутизации.");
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
            operation = Task.Run(() => CompleteAsync(() => run(personal, work, workDomain, directDomain, token,
                (text, personalReady, workReady) => ShowStatus(text, personalReady, work != null, workReady))));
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

        private static string ResolveProfile(string[] profiles, string name)
        {
            string profile = profiles.FirstOrDefault(path => name.Equals(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase));
            if (profile == null)
                throw new OpenVpnSessionException("Профиль отсутствует в каталоге службы Коммутатора.");
            return profile;
        }
    }
}
