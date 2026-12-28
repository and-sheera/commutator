using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Commutator
{
    // Runs as the interactive user. The existing pipe client verifies the service
    // before sending commands or profile text. No privileged endpoint is added.
    internal sealed class DesktopClient
    {
        // Requests run concurrently. The service pipe serves one connection at a time and a waiting
        // client gives up after 1.5 s, so calls to it stay sequential within this client.
        private readonly object pipeGate = new object();
        private readonly object snapshotGate = new object();
        // Only snapshotGate publishes or discards the immutable JSON/rows pair.
        // The reply itself may still be serializing on another worker.
        private Tuple<string, object[]> trafficCache;
        private bool watchingTraffic, viewingTraffic;
        private long trafficSequence;
#if MIHOMO_TEST
        internal object CachedTraffic { get { lock (snapshotGate) return trafficCache; } }
#endif

        private object ReadMonitor(bool sampling, bool traffic)
        {
            try
            {
                // Older services start sampling even on a traffic read. Check the
                // recording preference cheaply before asking for any rows.
                if (!sampling && !watchingTraffic)
                {
                    ReadTraffic(Send("traffic.status"));
                    if (!watchingTraffic) return null;
                }
                // Recording already drives the sampling timer. Both views can
                // share its response without fetching the same counters twice.
                var reply = Send(traffic && (!sampling || watchingTraffic) ? "monitor.traffic" : "monitor.status");
                if (reply.Length != 4 || reply[0] != "monitor") throw new InvalidDataException();
                watchingTraffic = reply[1] == "1";
                if (!traffic || !watchingTraffic || reply[3] == "[]")
                    trafficCache = null;
                else if (trafficCache == null || !String.Equals(trafficCache.Item1, reply[3], StringComparison.Ordinal))
                {
                    var rows = Json().Deserialize<object[]>(reply[3]);
                    trafficCache = rows == null || rows.Length == 0 ? null : Tuple.Create(reply[3], rows);
                }
                // Counters can change even when no new connections were recorded.
                return sampling ? Json().DeserializeObject(reply[2]) : null;
            }
            catch (Exception)
            {
                trafficCache = null;
                return null;
            }
        }
        private long snapshotSequence;
        private string[] snapshotStatus;
        // What the page shows of a saved VPN, read once until a profile changes.
        private readonly Dictionary<string, Choice> profileDetails = new Dictionary<string, Choice>(StringComparer.Ordinal);
        private readonly DesktopPings pings;
        private readonly WindowsUpdater updater;
        private readonly int parentId;
        private readonly Func<string[], string[]> pipe;
        private readonly OverviewChecks overview;
        // Only this operator's client observes the actual TCP connection.
        // Never send its check history to other operators through the service.
        private volatile RoutingJournal siteChecks = new RoutingJournal(24);
        internal Func<string, IPAddress[]> ResolveHost = ResolveSite;
        internal Func<IPAddress, SiteConnection> ConnectSite = Connect;

        internal sealed class SiteConnection
        {
            public long Milliseconds;
            public uint Index;
            public string Adapter = "";
        }
        // Where Windows starts the window at login; tests point it elsewhere.
        internal string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string RunValue = "Commutator";
        // The window's own choices for this user, such as whether the tray icon shows.
        internal string SettingsKey = @"Software\Commutator";
        private static readonly string LoginCommand = "\"" + Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "CommutatorDesktop.exe") + "\"";

        internal DesktopClient(Func<string[], string[]> pipe = null,
            Func<Uri, OverviewChecks.Response> fetch = null, Func<DesktopPings.Target, long?> probe = null,
            WindowsUpdater updater = null, int parentId = 0)
        {
            this.updater = updater ?? new WindowsUpdater();
            this.parentId = parentId;
            this.pipe = pipe ?? (fields => RoutingService.SendAsync(fields).GetAwaiter().GetResult());
            overview = new OverviewChecks(fetch, DescribeSiteRoute);
            pings = new DesktopPings(probe, PingInterface);
        }

        public static void Run(int? parentId = null)
        {
            var utf8 = new UTF8Encoding(false, true);
            using (var input = new StreamReader(Console.OpenStandardInput(), utf8))
            using (var output = new StreamWriter(Console.OpenStandardOutput(), utf8) { AutoFlush = true })
            {
                if (parentId.HasValue)
                    RunForWindow(input, output, parentId.Value);
                else
                {
                    var client = new DesktopClient();
                    client.SyncLogin();
                    string line;
                    while ((line = input.ReadLine()) != null)
                        output.WriteLine(client.Reply(line));
                }
            }
        }

        // The window owns the tray icon and its menu; this client answers it and lives as long as it.
        private static void RunForWindow(StreamReader input, StreamWriter output, int parentId)
        {
            Process owner;
            try { owner = Process.GetProcessById(parentId); }
            catch (ArgumentException) { return; }
            using (owner)
            using (var context = new ApplicationContext())
            using (var ui = new Control())
            {
                var client = new DesktopClient(parentId: parentId);
                System.Threading.Tasks.Task.Run(() => client.SyncLogin());
                var handle = ui.Handle;
                Action<string> write = message =>
                {
                    lock (output)
                        output.WriteLine(message);
                };
                // A modal dialog can keep the bridge from reading EOF when Slint exits.
                owner.SynchronizingObject = ui;
                owner.Exited += (sender, args) => context.ExitThread();
                owner.EnableRaisingEvents = true;
                if (owner.HasExited)
                    return;
                var reader = new Thread(() =>
                {
                    try { Serve(input, write, client.Reply); }
                    catch (IOException) { }
                    catch (InvalidOperationException) { }
                    finally
                    {
                        try { ui.BeginInvoke(new Action(context.ExitThread)); }
                        catch (InvalidOperationException) { }
                    }
                }) { IsBackground = true };
                reader.Start();
                Application.Run(context);
            }
        }

        // Polls never open dialogs or use the clipboard. Reuse pool threads for them,
        // leaving STA commands independent even while a file dialog is open.
        internal static void Serve(TextReader input, Action<string> write, Func<Request, string> reply)
        {
            string line;
            while ((line = input.ReadLine()) != null)
            {
                var request = ParseRequest(line);
                ThreadStart respond = () =>
                {
                    try { write(reply(request)); }
                    catch (IOException) { }
                    catch (ObjectDisposedException) { }
                };
                if (request != null && request.op == "poll" && ThreadPool.QueueUserWorkItem(_ => respond()))
                    continue;
                var worker = new Thread(respond) { IsBackground = true };
                worker.SetApartmentState(ApartmentState.STA);
                worker.Start();
            }
        }

        private static JavaScriptSerializer Json()
        {
            // JavaScriptSerializer does not promise thread safety, and requests now run concurrently.
            return new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        }

        private static Request ParseRequest(string line)
        {
            try { return Json().Deserialize<Request>(line); }
            catch (Exception) { return null; }
        }

        internal string Reply(string line) { return Reply(ParseRequest(line)); }

        private string Reply(Request request)
        {
            var json = Json();
            ClientReply response;
            try
            {
                if (request == null) throw new ArgumentException();
                response = Dispatch(request);
            }
            catch (UnauthorizedAccessException)
            {
                InvalidateChecks();
                response = new ClientReply { unavailable = true, error = "Нет доступа к службе. Войдите в сеанс оператора Коммутатора." };
            }
            catch (Exception error)
            {
                bool connectionFailed = error is TimeoutException || error is IOException || error is OperationCanceledException;
                bool unavailable = connectionFailed || request != null && (request.op == "poll" || request.op == "snapshot");
                if (unavailable)
                    InvalidateChecks();
                response = new ClientReply
                {
                    unavailable = unavailable,
                    error = connectionFailed ? "Служба Коммутатора не отвечает. Проверьте, что она запущена." :
                        error is OpenVpnSessionException ? error.Message : "Не удалось выполнить действие в Коммутаторе."
                };
            }
            // The window matches replies to requests by this number; "id" names a direction.
            response.seq = request == null ? 0 : request.seq;
            return json.Serialize(response);
        }

        private ClientReply Dispatch(Request request)
        {
            var owner = new DialogOwner(new IntPtr(request.owner));
            object imported = null;
            switch (request.op)
            {
                case "update_check":
                case "update_download":
                case "update_install":
                    // Replies run on separate workers. A check or download invalidates pending consent.
                    lock (updater)
                        return Update(request);
                case "poll":
                case "snapshot":
                    return new ClientReply { state = Snapshot(poll: request), log = request.view_log ? Log() : null };
                case "set_routing":
                    lock (pipeGate)
                    {
                        Send(request.enabled ? "directions.start" : "directions.stop");
                        if (request.enabled) siteChecks = new RoutingJournal(24);
                    }
                    break;
                // The window's questions: quitting, deleting a direction, edits left behind.
                case "ask":
                    return new ClientReply { choice = Ask(owner, request) };
                case "alert":
                    MessageBox.Show(owner, request.title + "\n\n" + request.text, "Коммутатор",
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return new ClientReply();
                case "set_direction":
                    Send("directions.set-enabled.v2", request.id, request.enabled ? "1" : "0");
                    break;
                case "set_login":
                    SetLogin(request.enabled);
                    SendLogin(request.enabled);
                    break;
                case "set_auto_checks":
                    using (var key = Registry.CurrentUser.CreateSubKey(SettingsKey))
                        key.SetValue("AutomaticChecks", request.enabled ? 1 : 0, RegistryValueKind.DWord);
                    break;
                case "set_tray":
                    SetTray(request.enabled);
                    break;
                case "set_subscription_agent":
                    Send("subscription.set-agent", request.text ?? "");
                    break;
                case "release_notes":
                    lock (updater)
                        return new ClientReply { release_notes = updater.ReleaseNotes() };
                case "manage":
                    if (request.task != "uninstall" || !request.confirmed || parentId == 0)
                        throw new OpenVpnSessionException("Действие недоступно в Windows.");
                    if (WindowsUninstaller.Start())
                        return new ClientReply { quit = true };
                    break;
                case "set_traffic":
                case "clear_traffic":
                    lock (snapshotGate)
                    {
                        trafficSequence = Math.Max(trafficSequence, request.seq);
                        trafficCache = null;
                        ReadTraffic(request.op == "clear_traffic" ? Send("traffic.clear") :
                            Send("traffic.watch", request.enabled ? "1" : "0"));
                        return new ClientReply { state = Snapshot() };
                    }
                case "save_routes":
                    Send(Draft(request).Fields("directions.apply.v2"));
                    break;
                case "copy_routes":
                    Clipboard.SetText(Draft(request).ExportRoutes());
                    return new ClientReply();
                case "paste_routes":
                    var pasted = Draft(request).ImportRoutes(Clipboard.GetText());
                    return new ClientReply { draft = new { fallback = pasted.Fallback,
                        routes = pasted.Items.Select(route => RouteFields(route, null)).ToArray() } };
                // The kind is read from what was given, as in the macOS sheet; the window then
                // decides which direction the new VPN goes to.
                case "import_file":
                    imported = ImportFile(owner);
                    break;
                case "import_path":
                    imported = ImportPath(request.text);
                    break;
                case "import_link":
                    imported = ImportLink(request.source);
                    break;
                // «Заменить профиль…»: the service never gives the saved text back, so a new one
                // comes typed, picked or dropped.
                case "replace_profile":
                    ReplaceProfile(request.id, request.text);
                    return new ClientReply { state = Snapshot(), replaced = true };
                case "replace_file":
                    using (var picker = ProfilePicker("Заменить профиль VPN"))
                    {
                        // A closed picker leaves the sheet open with nothing changed.
                        if (picker.ShowDialog(owner) != DialogResult.OK)
                            return new ClientReply { state = Snapshot() };
                        ReplaceProfile(request.id, ReadProfileFile(picker.FileName));
                    }
                    return new ClientReply { state = Snapshot(), replaced = true };
                case "replace_path":
                    ReplaceProfile(request.id, ReadDroppedFile(request.text));
                    return new ClientReply { state = Snapshot(), replaced = true };
                // An empty field keeps what the service has: it never gives a login back.
                case "save_credentials":
                    UpdateProfile(request.id, null, request.username ?? "", request.password ?? "", request.key_password ?? "");
                    break;
                case "prefer_remote":
                    UpdateProfile(request.id, request.index.ToString(CultureInfo.InvariantCulture), "", "", "");
                    break;
                // The window has asked already and taken the VPN out of its directions.
                case "delete_profile":
                    Send(VpnProfiles.IsSubscription(request.id) ? "subscription.delete" : "profile.delete", request.id);
                    ForgetDetails();
                    break;
                case "open_url":
                    OpenPage(request.text);
                    return new ClientReply();
                case "ping":
                    pings.Start(request.targets, request.batch, request.id);
                    break;
                case "refresh_subscription":
                    Send("subscription.refresh", request.id);
                    break;
                case "check_connection":
                    return new ClientReply { state = Snapshot(true) };
                case "check_site":
                    return CheckSite(request.text);
                case "add_site_rule":
                    var added = Send("directions.add-site-rule.v2", request.id, request.text);
                    return new ClientReply { site_rule = new { id = request.id, host = added[0] } };
                // «Скопировать host» from «Трафик».
                case "copy_text":
                    if (!String.IsNullOrEmpty(request.text))
                        Clipboard.SetText(request.text);
                    return new ClientReply();
                case "preview_log":
                    return new ClientReply { report = LogReport(request.text, request.lines).Replace(Environment.NewLine, "\n") };
                case "copy_log":
                    // Copy a frozen preview verbatim. Direct copies still run the checks once.
                    Clipboard.SetText(request.lines == null ? request.text : LogReport(request.text, request.lines));
                    return new ClientReply();
                default:
                    throw new OpenVpnSessionException("Действие недоступно в этой версии Коммутатора.");
            }
            return new ClientReply { state = Snapshot(), imported = imported };
        }

        // MessageBox cannot name its buttons, so two choices read as OK/Cancel and three as
        // Yes/No/Cancel, the last one cancelling as in the macOS alert. The answer is the button's place.
        internal static int Ask(IWin32Window owner, Request request)
        {
            int count = request.buttons == null ? 0 : request.buttons.Length;
            var buttons = count >= 3 ? MessageBoxButtons.YesNoCancel : MessageBoxButtons.OKCancel;
            var answer = MessageBox.Show(owner, request.title + "\n\n" + request.text, "Коммутатор", buttons,
                request.destructive ? MessageBoxIcon.Warning : MessageBoxIcon.Question,
                request.destructive ? MessageBoxDefaultButton.Button2 : MessageBoxDefaultButton.Button1);
            return Answer(answer, count);
        }

        internal static int Answer(DialogResult answer, int buttons)
        {
            switch (answer)
            {
                case DialogResult.OK:
                case DialogResult.Yes:
                    return 0;
                case DialogResult.No:
                    return 1;
                default:
                    return Math.Max(buttons - 1, 1);
            }
        }

        // What an OpenVPN server sent: the service keeps it only while routing runs.
        private object ServerRules(string id)
        {
            var lines = Send("directions.server-rules", id);
            if (lines.Length < 2)
                return null;
            var networks = new List<string>();
            var domains = new List<string>();
            foreach (var line in lines.Skip(1))
                (line.Contains("/") ? networks : domains).Add(line);
            return new { networks, domains, dns = new string[0] };
        }

        private ClientReply Update(Request request)
        {
            string operation = request.op;
            try
            {
                switch (operation)
                {
                    case "update_check":
                        return new ClientReply { update = updater.Current(updater.Check()) };
                    case "update_download":
                        return new ClientReply { update = updater.Current(updater.Download()) };
                    default:
                        if (parentId == 0)
                            throw new OpenVpnSessionException("Откройте окно Коммутатора для установки обновления.");
                        string confirmation;
                        bool started = updater.Install(parentId, request.version, request.confirmation,
                            () => Send("directions.desktop-status")[0] != RoutingController.Off, out confirmation);
                        if (confirmation != null)
                            return new ClientReply { confirm_update = confirmation, update = updater.Current("") };
                        return new ClientReply { quit = started, update = updater.Current(started
                            ? "Запускается установка обновления…" : "Установка отменена. Пакет готов к повторной попытке.") };
                }
            }
            catch (Exception error)
            {
                string message = error is OpenVpnSessionException ? error.Message :
                    operation == "update_install" ? "Не удалось запустить установщик. Проверьте разрешение на повышение прав и повторите." :
                    operation == "update_download" ? "Не удалось скачать пакет. Проверьте подключение и повторите." :
                    "Не удалось проверить обновления. Проверьте подключение и повторите.";
                return new ClientReply { update = updater.Current(message) };
            }
        }

        private string[] Send(params string[] fields)
        {
            if (fields.Any(field => field == null || field.IndexOf('\0') >= 0))
                throw new OpenVpnSessionException("Введён недопустимый символ.");
            lock (pipeGate)
                return pipe(fields);
        }

        // The log page: the versions and states over the log, and every line the service keeps.
        // The window searches and counts them itself, as LogView on the Mac does.
        private LogData Log()
        {
            string[] report, manual;
            lock (pipeGate)
            {
                try { report = Send("directions.diagnostic-report", "startup-dns"); }
                catch (OpenVpnSessionException error)
                {
                    if (error.Message != "Служба Коммутатора не распознала команду.") throw;
                    report = Send("directions.diagnostic-report");
                }
                manual = siteChecks.Snapshot();
            }
            if (report.Length < 3 || report[0] != "diagnostic-report")
                throw new InvalidDataException();
            var interfaces = new Dictionary<string, uint>();
            var unavailable = new List<string>();
            var lines = new List<string>();
            string startupDns = "";
            foreach (var line in report.Skip(3))
            {
                if (line.StartsWith("StartupDnsLocal ", StringComparison.Ordinal))
                {
                    startupDns = line.Substring("StartupDnsLocal ".Length);
                    continue;
                }
                var fields = line.Split(new[] { ' ' }, 3);
                uint index;
                if (fields.Length == 3 && fields[0] == "DirectionInterface" && uint.TryParse(fields[1], out index))
                    interfaces[fields[2]] = index;
                else if (line.StartsWith("DirectionDnsUnavailable ", StringComparison.Ordinal))
                    unavailable.Add(line.Substring("DirectionDnsUnavailable ".Length));
                else lines.Add(line);
            }
            return new LogData
            {
                system = WindowsVersion(),
                startup_dns = startupDns,
                interfaces = interfaces,
                dns_unavailable = unavailable.ToArray(),
                summary = "Коммутатор " + typeof(DesktopClient).Assembly.GetName().Version.ToString(3) + ", служба " + report[1] +
                    "\n" + report[2],
                lines = lines.Concat(manual).ToArray()
            };
        }

        // «Скопировать», as AppModel.copyDiagnostics: the lines over the log, the system and the
        // kinds of VPN set up (no names: those can be servers), each direction's DNS check, then
        // the shown lines. The core then hides public addresses, mail, certificate fields and keys,
        // as the Mac's log does.
        internal string LogReport(string summary, string[] lines)
        {
            var checks = Send("directions.dns-check");
            if (checks.Length == 0 || checks[0] != "dns-check")
                throw new InvalidDataException();
            var profiles = Send("profiles.list");
            var kinds = new List<string>();
            for (int i = 1; i + 2 < profiles.Length; i += 3)
                kinds.Add(profiles[i + 2] == "2" || VpnProfiles.IsXray(profiles[i]) ? "Xray" :
                    VpnProfiles.IsWireGuard(profiles[i]) ? "AmneziaWG" : "OpenVPN");
            string system = WindowsVersion() + " · VPN: " + (kinds.Count == 0 ? "нет" : String.Join(", ", kinds)) +
                " · сформировано " + DateTimeOffset.Now.ToString("yyyy-MM-dd'T'HH:mm:sszzz", CultureInfo.InvariantCulture);
            var head = (summary ?? "").Split('\n').Concat(new[] { system }).Concat(checks.Skip(1));
            var report = head.Concat(new[] { "" }).Concat(lines ?? new string[0]).ToArray();
            var redacted = (Dictionary<string, object>)RoutingCore.Call("redact_log",
                new { lines = report });
            return String.Join(Environment.NewLine, ((object[])redacted["lines"]).Cast<string>());
        }

        // Environment.OSVersion stops at Windows 8 for an application without a compatibility manifest.
        private static string WindowsVersion()
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    if (key == null)
                        return "Windows " + Environment.OSVersion.Version;
                    object major = key.GetValue("CurrentMajorVersionNumber"), minor = key.GetValue("CurrentMinorVersionNumber");
                    string build = key.GetValue("CurrentBuildNumber") as string;
                    if (major is int && minor is int && build != null)
                        return "Windows " + major + "." + minor + "." + build + (key.GetValue("UBR") is int ? "." + key.GetValue("UBR") : "") +
                            (Environment.Is64BitOperatingSystem ? " x64" : "");
                }
            }
            catch (System.Security.SecurityException) { }
            return "Windows " + Environment.OSVersion.Version;
        }

        private bool AutomaticChecks()
        {
#if MIHOMO_TEST
            // A test client must never inherit the operator's opt-in.
            if (SettingsKey == @"Software\Commutator") return false;
#endif
            using (var key = Registry.CurrentUser.OpenSubKey(SettingsKey))
                return key == null || Object.Equals(key.GetValue("AutomaticChecks", 1), 1);
        }

        internal bool TrayVisible()
        {
            using (var key = Registry.CurrentUser.OpenSubKey(SettingsKey))
                return key == null || !(key.GetValue("ShowTrayIcon") is int) || (int)key.GetValue("ShowTrayIcon") != 0;
        }

        private void SetTray(bool visible)
        {
            try
            {
                using (var key = Registry.CurrentUser.CreateSubKey(SettingsKey))
                    key.SetValue("ShowTrayIcon", visible ? 1 : 0, RegistryValueKind.DWord);
            }
            catch (Exception error)
            {
                if (!(error is UnauthorizedAccessException || error is System.Security.SecurityException || error is IOException))
                    throw;
                throw new OpenVpnSessionException("Windows не разрешила сохранить настройку значка.");
            }
        }

        // Null while a service from before the shared User-Agent still runs, as during an update.
        private string SubscriptionAgent()
        {
            try
            {
                var reply = Send("subscription.agent");
                return reply.Length == 2 && reply[0] == "agent" ? reply[1] : null;
            }
            catch (OpenVpnSessionException) { return null; }
        }

        // The service decides after a boot whether routing comes back by itself, as the Mac's
        // daemon reads launchAtLogin: only when this window will open to show it.
        private void SendLogin(bool enabled)
        {
            Send("routing.launch-at-login", enabled ? "1" : "0");
        }

        // An older client set the Run value without telling the service.
        internal void SyncLogin()
        {
            try { SendLogin(LaunchAtLogin()); }
            catch (Exception error)
            {
                if (!(error is OpenVpnSessionException || error is IOException || error is TimeoutException ||
                    error is UnauthorizedAccessException || error is OperationCanceledException))
                    throw;
            }
        }

        private bool LaunchAtLogin()
        {
            using (var key = Registry.CurrentUser.OpenSubKey(RunKey))
                return key != null && String.Equals(key.GetValue(RunValue) as string, LoginCommand, StringComparison.OrdinalIgnoreCase);
        }

        private void SetLogin(bool enabled)
        {
            try
            {
                using (var key = Registry.CurrentUser.CreateSubKey(RunKey))
                    if (enabled)
                        key.SetValue(RunValue, LoginCommand, RegistryValueKind.String);
                    else
                        key.DeleteValue(RunValue, false);
            }
            catch (Exception error)
            {
                if (!(error is UnauthorizedAccessException || error is System.Security.SecurityException || error is IOException))
                    throw;
                throw new OpenVpnSessionException("Windows не разрешила изменить запуск при входе.");
            }
        }

        private static IPAddress[] ResolveSite(string host)
        {
            var lookup = Dns.GetHostAddressesAsync(host + ".");
            if (Task.WhenAny(lookup, Task.Delay(3500)).GetAwaiter().GetResult() != lookup)
            {
                lookup.ContinueWith(task => GC.KeepAlive(task.Exception), TaskContinuationOptions.OnlyOnFaulted);
                return Array.Empty<IPAddress>();
            }
            // Both families in the system's order, as the Mac's HostResolver gives them.
            try
            {
                return lookup.GetAwaiter().GetResult().Where(address => address.AddressFamily == AddressFamily.InterNetwork ||
                    address.AddressFamily == AddressFamily.InterNetworkV6).ToArray();
            }
            catch (SocketException) { return Array.Empty<IPAddress>(); }
        }

        private ClientReply CheckSite(string input)
        {
            // A check begun before a manual restart belongs to the old journal.
            var journal = siteChecks;
            string host = (input ?? "").Trim();
            Uri url;
            // Uri.IdnHost rewrites partial and octal IPv4 addresses before the core can reject them.
            if (host.Contains("://") && (!Uri.TryCreate(host, UriKind.Absolute, out url) || url.Host.Length == 0))
                throw new OpenVpnSessionException("Укажите полное имя сайта или IP-адрес.");
            if (host.StartsWith("[", StringComparison.Ordinal) && host.EndsWith("]", StringComparison.Ordinal))
                host = host.Substring(1, host.Length - 2);
            var rule = RoutingCore.SiteRule.ForCheck(host);
            host = rule.Host;
            var literal = rule.IsAddress ? IPAddress.Parse(host) : null;
            var addresses = literal == null ? ResolveHost(host) : new[] { literal };
            IPAddress tested = addresses.FirstOrDefault();
            SiteConnection connection = null;
            foreach (var address in addresses.Distinct().Take(3))
            {
                connection = ConnectSite(address);
                if (connection == null) continue;
                tested = address;
                break;
            }

            string ip = tested == null ? "" : tested.ToString();
            var decision = SiteRoute.Parse(Send("directions.site-route", literal == null ? host : "", ip));
            // The rule and description can contain hostnames. The DNS labels
            // carry only the configured source and the last observed answer.
            // A connection to Wintun observes only the local leg. The external
            // socket belongs to the service and cannot be inferred from policy.
            bool viaAlias = decision.Status == "fakeip";
            string target = tested == null ? "адрес не получен" : "ip=" + ip;
            string tcp = tested == null ? "TCP не проверялся" : connection == null ? "TCP не подключён" :
                viaAlias ? "TCP · FakeIP · внешний интерфейс не измерен" :
                "TCP · " + (connection.Index == 0 ? "интерфейс неизвестен" : "интерфейс " + connection.Index) +
                " · " + connection.Milliseconds + " мс";
            string expected = decision.Expected == 0 ? "нет подтверждённого интерфейса по правилам" :
                "по правилам интерфейс " + decision.Expected;
            string dns = literal != null ? "DNS не требуется" : decision.Dns + " · последний ответ DNS · " + decision.Query;
            string detail = viaAlias ? "" : decision.Status == SplitRoutingSession.SharedAddressConflict ? " · конфликт маршрутов" :
                decision.Status == "shared" ? " · общий IP" :
                connection != null && connection.Index != 0 && decision.Expected != 0 && connection.Index != decision.Expected
                    ? " · TCP расходится с правилами" : "";
            journal.Add("Проверка сайта · " + target + " · " + tcp + " · " + expected + " · " + dns + detail);
            var path = new
            {
                expected = decision.Expected,
                actual = connection == null || viaAlias ? 0 : connection.Index,
                adapter = connection == null || viaAlias ? "" : connection.Adapter,
                direction = decision.Direction,
                rule = decision.Rule,
                dns = literal == null ? decision.Dns : "DNS не требуется",
                dns_query = literal == null ? decision.Query : ""
            };
            return new ClientReply { site_rule_host = host, site = new
            {
                host, address = ip, connected = connection != null,
                via = decision.Description, path, milliseconds = connection == null ? (long?)null : connection.Milliseconds,
                shared = decision.Status == "shared"
            } };
        }

        private static SiteConnection Connect(IPAddress address)
        {
            try
            {
                using (var connection = new TcpClient(address.AddressFamily))
                {
                    var watch = Stopwatch.StartNew();
                    var pending = connection.BeginConnect(address, 443, null, null);
                    using (var ready = pending.AsyncWaitHandle)
                    {
                        if (!ready.WaitOne(1200)) return null;
                        connection.EndConnect(pending);
                    }
                    var result = new SiteConnection { Milliseconds = watch.ElapsedMilliseconds };
                    var adapter = SourceAdapter(((IPEndPoint)connection.Client.LocalEndPoint).Address);
                    if (adapter != null)
                    {
                        result.Adapter = adapter.Name;
                        result.Index = (uint)Math.Max(0, AdapterIndex(adapter));
                    }
                    return result;
                }
            }
            catch (SocketException) { return null; }
        }

        private static NetworkInterface SourceAdapter(IPAddress source)
        {
            // A local address shared by several adapters proves no particular path.
            try
            {
                var matches = NetworkInterface.GetAllNetworkInterfaces().Where(candidate =>
                    candidate.GetIPProperties().UnicastAddresses.Any(entry => entry.Address.Equals(source))).Take(2).ToArray();
                return matches.Length == 1 ? matches[0] : null;
            }
            catch (NetworkInformationException) { return null; }
        }

        private string DescribeSiteRoute(string host, IPAddress address, IPAddress source)
        {
            var decision = Send("directions.site-route", host, address.ToString());
            if (decision.ElementAtOrDefault(2) == "fakeip")
                return "по правилам " + decision[0] + " · внешний интерфейс не измерен";
            // The TUN is shared by all directions. Only compare an adapter when the
            // service actually supplied an expected index for this connection.
            if (decision.ElementAtOrDefault(5) == "Mihomo" && decision[1] == "" &&
                decision[2] == "" && !String.IsNullOrEmpty(decision[3]))
                return "По правилам — " + decision[3];
            var adapter = SourceAdapter(source);
            uint expected;
            if (adapter == null)
                return "интерфейс не определён, по правилам — " + decision[0];
            if (UInt32.TryParse(decision[1], out expected) && AdapterIndex(adapter) == expected)
                return decision[0] + " (" + adapter.Name + ")";
            return "интерфейс «" + adapter.Name + "», по правилам — " + decision[0];
        }

        // IPv4 and IPv6 share an adapter's interface index.
        private static long AdapterIndex(NetworkInterface adapter)
        {
            if (adapter.Supports(NetworkInterfaceComponent.IPv4))
                return adapter.GetIPProperties().GetIPv4Properties().Index;
            if (adapter.Supports(NetworkInterfaceComponent.IPv6))
                return adapter.GetIPProperties().GetIPv6Properties().Index;
            return -1;
        }

        private static RoutingDirections Draft(Request request)
        {
            return new RoutingDirections(request.fallback, request.routes.Select(route =>
                new RoutingDirection(route.id, route.name, route.enabled, route.vpn, route.rules, route.block)).ToArray());
        }

        private static object RouteFields(RoutingDirection route, object tunnel)
        {
            return new { id = route.Id, name = route.Name, vpn = route.Profile, enabled = route.Enabled,
                block = route.BlockWhenDown, rules = route.RuleText,
                tunnel };
        }

        // The window words these phases itself, the way the macOS window does.
        private static string Phase(RoutingHealth health)
        {
            switch (health)
            {
                case RoutingHealth.Starting: return "starting";
                case RoutingHealth.Connected: return "protected";
                case RoutingHealth.Partial: return "degraded";
                case RoutingHealth.Disconnected: return "blocked";
                case RoutingHealth.Stopping: return "stopping";
                case RoutingHealth.Cleanup: return "cleanup";
                case RoutingHealth.Failed: return "error";
                default: return "off";
            }
        }

        // A direction's tunnel while routing runs it, as the macOS tunnel phases describe one. A
        // direction cut off or sent direct while its VPN is down is still being reconnected.
        private static object Tunnel(DirectionState state)
        {
            switch (state.Health)
            {
                case "Guarded": return new { phase = "connecting", traffic = "подключение · трафик заблокирован" };
                case "Pending": return new { phase = "connecting", pending_routes = true, traffic = "неподтверждённые маршруты заблокированы" };
                case "Recovering": return new { phase = "reconnecting", traffic = "Восстановление соединения" };
                case "Opening": return new { phase = "connecting", opening = true };
                case "Connecting": return new { phase = "connecting", traffic = "применение настроек · путь не подтверждён" };
                case "Ready":
                    if (state.Detail == RoutingController.NoIPv6GatewayCode)
                        return new { phase = "connected", traffic = RoutingController.NoIPv6GatewayText };
                    return new { phase = "connected" };
                case "Blocked": return new { phase = "reconnecting", outcome = "blocked", traffic = "VPN недоступен · трафик заблокирован" };
                case "OtherRules": return new { phase = "reconnecting", outcome = "other_rules", traffic = "VPN недоступен · действуют остальные правила" };
                case "DirectFallback": return new { phase = "reconnecting", outcome = "direct", traffic = "VPN недоступен · разрешён прямой выход" };
                case "DnsUnavailable": return new { phase = "error", outcome = "dns_unavailable", traffic = "DNS недоступен" };
                case "Failed": return new { phase = "error", traffic = state.Detail };
                default: return null;
            }
        }

        private static OpenFileDialog ProfilePicker(string title)
        {
            return new OpenFileDialog { Filter = "Профили VPN (*.ovpn;*.conf)|*.ovpn;*.conf", Title = title, RestoreDirectory = true };
        }

        private object ImportFile(IWin32Window owner)
        {
            using (var picker = ProfilePicker("Импортировать профиль VPN"))
            {
                if (picker.ShowDialog(owner) != DialogResult.OK)
                    return null;
                return ImportSource(ReadProfileFile(picker.FileName), Path.GetFileNameWithoutExtension(picker.FileName));
            }
        }

        // A file dropped on the window, read here in the user's session like a picked one.
        private object ImportPath(string path)
        {
            return ImportSource(ReadDroppedFile(path), Path.GetFileNameWithoutExtension(path));
        }

        private static string ReadDroppedFile(string path)
        {
            string extension = Path.GetExtension(path ?? "").ToLowerInvariant();
            if (extension != ".ovpn" && extension != ".conf")
                throw new OpenVpnSessionException("Подходят файлы .ovpn и .conf");
            return ReadProfileFile(path);
        }

        private static string ReadProfileFile(string path)
        {
            try { return OpenVpnProfile.ReadSource(path); }
            catch (DecoderFallbackException) { throw new OpenVpnSessionException("Сохраните файл профиля в кодировке UTF-8."); }
            catch (IOException) { throw new OpenVpnSessionException("Не удалось прочитать файл профиля."); }
            catch (UnauthorizedAccessException) { throw new OpenVpnSessionException("Нет доступа к файлу профиля."); }
        }

        private void ReplaceProfile(string id, string source)
        {
            if (string.IsNullOrWhiteSpace(source))
                throw new OpenVpnSessionException("Вставьте текст профиля или выберите файл.");
            Send("profile.replace", id, source);
            ForgetDetails();
        }

        // A subscription is an https address; anything else is a profile or a share link the
        // service recognises by itself.
        private object ImportLink(string link)
        {
            string source = (link ?? "").Trim();
            Uri address;
            if (Uri.TryCreate(source, UriKind.Absolute, out address) && address.Scheme == Uri.UriSchemeHttps)
            {
                string id = Send("subscription.import", "Подписка Xray", source, "")[1];
                ForgetDetails();
                return Imported(id);
            }
            return ImportSource(source, "");
        }

        // Stored as given; a login the profile asks for is asked next, or later on the page.
        private object ImportSource(string source, string name)
        {
            var details = Send("profile.inspect", source);
            string id = Send("profile.import", NameOrDefault(name, NameOrDefault(details[3], "Новый VPN")), source, "0", "", "", "")[1];
            ForgetDetails();
            return Imported(id);
        }

        private static object Imported(string id)
        {
            return new { id, kind = Kind(id, VpnProfiles.IsSubscription(id)) };
        }

        private static string Kind(string id, bool subscription)
        {
            return subscription || VpnProfiles.IsXray(id) ? "xray" : VpnProfiles.IsWireGuard(id) ? "amneziawg" : "openvpn";
        }

        private void UpdateProfile(string id, string server, string username, string password, string keyPassword)
        {
            var details = Send("profile.details", id);
            if (details.Length < 5 || details[0] != "profile")
                throw new OpenVpnSessionException("Логин и сервер есть только у OpenVPN.");
            Send("profile.update", id, details[3], server ?? details[details.Length - 1], username, password, keyPassword);
            ForgetDetails();
        }

        private void ForgetDetails()
        {
            lock (snapshotGate)
                profileDetails.Clear();
        }

        // A provider's own pages, from its subscription: only https leaves for the browser.
        private static void OpenPage(string text)
        {
            Uri page;
            if (!Uri.TryCreate(text ?? "", UriKind.Absolute, out page) || page.Scheme != Uri.UriSchemeHttps)
                throw new OpenVpnSessionException("Страница подписки должна начинаться с https://.");
            Process.Start(new ProcessStartInfo(page.AbsoluteUri) { UseShellExecute = true });
        }

        // «vpn.corp.com:1194 · UDP», as the macOS window titles an OpenVPN remote.
        private static string RemoteTitle(string remote)
        {
            var parts = remote.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            string title = parts[0] + (parts.Length > 1 ? ":" + parts[1] : "");
            if (parts.Length > 2)
                title += " · " + (parts[2].StartsWith("tcp", StringComparison.OrdinalIgnoreCase) ? "TCP" :
                    parts[2].StartsWith("udp", StringComparison.OrdinalIgnoreCase) ? "UDP" : parts[2].ToUpperInvariant());
            return title;
        }

        private uint? PingInterface(string profile)
        {
            if (!VpnProfiles.IsWireGuard(profile) && !profile.EndsWith(".ovpn", StringComparison.OrdinalIgnoreCase))
                return null;
            var result = Send("directions.ping-interface", profile);
            if (result.Length == 1 && result[0] == "server")
                return null;
            uint index;
            return result.Length == 1 && uint.TryParse(result[0], NumberStyles.None, CultureInfo.InvariantCulture, out index)
                ? index : 0;
        }

        private static DesktopPings.Target HostTarget(string profile, string host)
        {
            return String.IsNullOrEmpty(host) ? null : new DesktopPings.Target { key = profile + "|" + host, host = host };
        }

        // «host:port» or «[v6]:port»; Hysteria answers no TCP, so it is pinged by ICMP.
        private static DesktopPings.Target EndpointTarget(string endpoint, string protocol)
        {
            if (String.IsNullOrEmpty(endpoint))
                return null;
            int colon = endpoint.LastIndexOf(':');
            string host = colon > 0 ? endpoint.Substring(0, colon).Trim('[', ']') : endpoint;
            int port;
            if (colon < 0 || !int.TryParse(endpoint.Substring(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out port))
                port = 0;
            return new DesktopPings.Target { key = endpoint, host = host, port = port,
                udp = (protocol ?? "").IndexOf("hysteria", StringComparison.OrdinalIgnoreCase) >= 0 };
        }

        private static string EndpointHost(string endpoint)
        {
            var target = EndpointTarget(endpoint, "");
            return target == null ? "" : target.host;
        }

        // A subscription names its servers «Name · Protocol · Endpoint».
        private static Server ServerOf(string title)
        {
            var parts = title.Split(new[] { " · " }, StringSplitOptions.None);
            if (parts.Length < 3)
                return new Server { name = title, protocol = "" };
            string endpoint = parts[parts.Length - 1], protocol = parts[parts.Length - 2];
            return new Server { name = String.Join(" · ", parts.Take(parts.Length - 2)), protocol = protocol,
                ping = EndpointTarget(endpoint, protocol) };
        }

        // What the page shows of a VPN: its protocol, servers, whether a login is stored and where
        // to ping it. Never a secret: the service gives none.
        private void Describe(Choice profile)
        {
            Choice known;
            if (!profileDetails.TryGetValue(profile.id, out known))
            {
                known = new Choice { detail = profile.detail };
                try
                {
                    var details = Send("profile.details", profile.id);
                    if (details[0] == "profile" && details.Length >= 5)
                    {
                        var remotes = details.Skip(4).Take(details.Length - 5).ToArray();
                        int index;
                        int.TryParse(details[details.Length - 1], NumberStyles.None, CultureInfo.InvariantCulture, out index);
                        known.remotes = remotes.Select(RemoteTitle).ToArray();
                        known.remote = index;
                        known.needs_login = details[1] == "1";
                        known.needs_key_password = details[2] == "1";
                        if (index < remotes.Length)
                            known.ping = HostTarget(profile.id, remotes[index].Split(' ')[0]);
                        var login = Send("profile.login", profile.id);
                        known.has_username = login.Length > 3 && login[1] == "1";
                        known.has_password = login.Length > 3 && login[2] == "1";
                        known.has_key_password = login.Length > 3 && login[3] == "1";
                    }
                    else if (details.Length >= 6)
                    {
                        known.detail = details[4];
                        if (details[0] == "xray-profile")
                        {
                            var server = new Server { name = details[3], protocol = details[4], ping = EndpointTarget(details[5], details[4]) };
                            known.servers = new[] { server };
                            known.ping = server.ping;
                        }
                        else
                            known.ping = HostTarget(profile.id, EndpointHost(details[5]));
                    }
                }
                catch (OpenVpnSessionException) { }
                profileDetails[profile.id] = known;
            }
            profile.detail = known.detail;
            profile.remotes = known.remotes;
            profile.remote = known.remote;
            profile.needs_login = known.needs_login;
            profile.needs_key_password = known.needs_key_password;
            profile.has_username = known.has_username;
            profile.has_password = known.has_password;
            profile.has_key_password = known.has_key_password;
            profile.ping = known.ping;
            profile.servers = known.servers;
        }

        // The card and the route picker must describe the same subscription revision.
        private Choice[] DescribeSubscription(Choice profile)
        {
            string[] details;
            try { details = Send("subscription.details", profile.id); }
            catch (OpenVpnSessionException) { return Array.Empty<Choice>(); }
            if (details.Length < 13 || details[0] != "subscription" || (details.Length - 13) % 3 != 0)
                return Array.Empty<Choice>();
            profile.busy = details[2] == "1";
            profile.error = details[3];
            profile.announce = details[5];
            profile.used = Number(details[6]);
            profile.total = Number(details[7]);
            profile.expires_at = Number(details[8]);
            profile.support_url = details[10];
            profile.web_url = details[11];
            var choices = new Choice[(details.Length - 13) / 3];
            profile.servers = new Server[choices.Length];
            for (int i = 0, offset = 13; i < choices.Length; i++, offset += 3)
            {
                var server = ServerOf(details[offset + 1]);
                profile.servers[i] = server;
                choices[i] = new Choice { id = details[offset], name = details[offset + 1], parent = profile.id,
                    unavailable = details[offset + 2] == "1", ping = server.ping };
            }
            return choices;
        }

        private static long? Number(string text)
        {
            decimal value;
            return decimal.TryParse(text, NumberStyles.Number, CultureInfo.InvariantCulture, out value) && value >= 0
                ? (long?)decimal.Truncate(value) : null;
        }

        private static string NameOrDefault(string name, string fallback)
        {
            return String.IsNullOrWhiteSpace(name) ? fallback : name.Trim();
        }

        // The connections the service recorded, as the window's TrafficEntry: the service sends
        // thirteen fields a connection.
        private void ReadTraffic(string[] reply)
        {
            if (reply.Length < 2 || reply[0] != "traffic" || (reply.Length - 2) % 13 != 0)
                throw new InvalidDataException();
            watchingTraffic = reply[1] == "1";
            trafficCache = null;
            if (!watchingTraffic || !viewingTraffic || reply.Length == 2) return;
            int own = Process.GetCurrentProcess().Id;
            var entries = new List<object>();
            for (int i = 2; i < reply.Length; i += 13)
            {
                long milliseconds = Int64.Parse(reply[i + 1], CultureInfo.InvariantCulture);
                var time = DateTimeOffset.FromUnixTimeMilliseconds(milliseconds).ToLocalTime();
                entries.Add(new
                {
                    id = reply[i],
                    time = time.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
                    stamp = milliseconds / 1000.0,
                    app = reply[i + 3],
                    // A Windows program is named by its own file; helpers are not told apart.
                    process = reply[i + 3],
                    path = reply[i + 4],
                    system = reply[i + 5] == "1",
                    component = reply[i + 6] == "1",
                    // The window's ping of servers runs in this process.
                    own_check = reply[i + 2] == own.ToString(CultureInfo.InvariantCulture),
                    address = reply[i + 7],
                    port = reply[i + 8],
                    proto = "tcp",
                    name = reply[i + 9],
                    name_source = reply[i + 10],
                    via = reply[i + 11],
                    early = reply[i + 12]
                });
            }
            trafficCache = Tuple.Create((string)null, entries.ToArray());
        }

        private object Snapshot(bool refreshChecks = false, Request poll = null)
        {
            lock (snapshotGate)
            {
                // Never attach a previous poll's counters to a command or log-only reply.
                object monitor = null;
                // A queued poll can start after a newer view change or clear command.
                bool current = poll == null || poll.seq == 0 || poll.seq >= trafficSequence;
                if (poll != null && current)
                {
                    trafficSequence = Math.Max(trafficSequence, poll.seq);
                    viewingTraffic = poll.view_traffic;
                    if (!viewingTraffic) trafficCache = null;
                    if (poll.view_monitor || poll.view_traffic)
                        monitor = ReadMonitor(poll.view_monitor, poll.view_traffic);
                }
                var status = Send("directions.desktop-status");
                // A poll overtaken by a command may have been discarded by the window.
                // Only skip a read relative to a snapshot it actually displayed.
                if (poll != null && poll.op == "poll" && !poll.view_log && !poll.view_traffic && !poll.view_monitor &&
                    poll.tray_since > 0 && poll.tray_since == snapshotSequence && status.SequenceEqual(snapshotStatus))
                    return null;
                var state = ReadSnapshot(status, refreshChecks, monitor, current);
                snapshotSequence = poll == null ? 0 : poll.seq;
                snapshotStatus = status;
                return state;
            }
        }

        private void InvalidateChecks()
        {
            lock (snapshotGate)
            {
                snapshotSequence = 0;
                trafficCache = null;
                overview.Invalidate();
            }
        }

        private object ReadSnapshot(string[] status, bool refreshChecks, object monitor, bool current)
        {
            RoutingHealth health;
            if (status.Length < 4 || (status.Length - 4) % 3 != 0 || !Enum.TryParse(status[2], out health))
                throw new InvalidDataException();
            var states = new Dictionary<string, DirectionState>(StringComparer.Ordinal);
            for (int i = 4; i < status.Length; i += 3)
                states.Add(status[i], new DirectionState { Detail = status[i + 1], Health = status[i + 2] });
            DirectionState protection;
            if (!states.TryGetValue(RoutingController.ProtectionField, out protection))
            {
                // A previous service cannot confirm which kill switch is in force.
                protection = new DirectionState { Detail = "unknown", Health = "unknown" };
            }
            DirectionState fallback;
            bool missingGateway = states.TryGetValue("", out fallback) && fallback.Detail == RoutingController.NoIPv6GatewayCode;
            var saved = RoutingDirections.Parse(Send("directions.get.v2"), id => id);
            var profiles = Send("profiles.list");
            if (profiles.Length == 0 || profiles[0] != "profiles" || (profiles.Length - 1) % 3 != 0)
                throw new InvalidDataException();
            var catalog = new List<Choice>();
            var choices = new List<Choice>();
            for (int i = 1; i < profiles.Length; i += 3)
            {
                string id = profiles[i], name = profiles[i + 1];
                bool subscription = profiles[i + 2] == "2", editable = profiles[i + 2] != "0";
                string protocol = subscription ? "Xray" : VpnProfiles.IsWireGuard(id) ? "AmneziaWG / WireGuard" :
                    VpnProfiles.IsXray(id) ? "Xray" : "OpenVPN";
                var profile = new Choice { id = id, name = name, detail = protocol, editable = editable,
                    subscription = subscription, kind = Kind(id, subscription) };
                catalog.Add(profile);
                if (subscription)
                {
                    var servers = DescribeSubscription(profile);
                    if (servers.Length > 0)
                    {
                        profile.default_target = (servers.FirstOrDefault(server => !server.unavailable) ?? servers[0]).id;
                        choices.Add(profile);
                        choices.AddRange(servers);
                    }
                }
                else
                {
                    Describe(profile);
                    if (protocol == "OpenVPN" && status[0] != RoutingController.Off)
                        profile.server_rules = ServerRules(id);
                    choices.Add(profile);
                }
            }
            bool running = status[0] != RoutingController.Off, canToggle = status[0] != RoutingController.Stopping;
            if (!running || !canToggle) trafficCache = null;
            bool automatic = AutomaticChecks();
            string phase = Phase(health);
            bool stable = !running && phase == "off" && protection.Health == "off" ||
                running && phase == "protected" && protection.Health == "active";
            bool permitted = stable || phase == "degraded" && protection.Health == "partial" ||
                protection.Health == "unknown" && (phase == "off" || phase == "protected");
            // Ignore changing log text and subscription versions. A new publication
            // or a changed rule list invalidates addresses from the previous path.
            DirectionState publication;
            string path = phase + "\0" + (states.TryGetValue("@publication", out publication) ? publication.Detail : "")
                + "\0" + String.Join("\0", saved.Fields("directions.v2"));
            string checkKey = path + "\0" + String.Join("\0", status.Skip(4));
            bool activeVpn = running && phase == "protected" && protection.Health == "active" &&
                saved.Items.Any(item =>
                {
                    DirectionState state;
                    return item.Enabled && item.Profile.Length != 0 && item.Profile != RoutingDirections.Direct &&
                        states.TryGetValue(item.Id, out state) && state.Health == "Ready";
                });
            var checks = overview.Observe(checkKey, refreshChecks, automatic && activeVpn, permitted, path + "\0" + protection.Health);
            string agent = SubscriptionAgent();
            var pingResults = pings.Results();
            return new
            {
                phase = Phase(health),
                protection = new { mode = protection.Detail, result = protection.Health,
                    recovering_after_sleep = publication.Health == "wake" },
                message = status[1],
                running,
                can_toggle = canToggle,
                utc_offset = (int)DateTimeOffset.Now.Offset.TotalSeconds,
                version = typeof(DesktopClient).Assembly.GetName().Version.ToString(3),
                login_supported = true,
                launch_at_login = LaunchAtLogin(),
                tray_visible = TrayVisible(),
                subscription_agent_supported = agent != null,
                subscription_agent = agent ?? "",
                default_user_agent = XraySubscription.DefaultUserAgent,
                uninstall_supported = WindowsUninstaller.Installed() != null,
                monitor,
                engine_monitor = true,
                traffic_supported = true,
                watching_traffic = watchingTraffic,
                traffic = current && trafficCache != null ? trafficCache.Item2 : Array.Empty<object>(),
                checks_supported = true,
                auto_checks = automatic,
                checked_at = checks.Time,
                foreign_check = checks.Foreign,
                domestic_check = checks.Domestic,
                pings = pingResults.ToDictionary(pair => pair.Key, pair => pair.Value.Milliseconds),
                ping_paths = pingResults.Where(pair => pair.Value.Path.Length != 0)
                    .ToDictionary(pair => pair.Key, pair => pair.Value.Path),
                pinging = pings.Running(),
                ping_batch = pings.Batch(),
                fallback = saved.Fallback,
                fallback_blocked = states.ContainsKey("@blocked-fallback"),
                fixed_routes = true,
                fallback_warning = missingGateway ? RoutingController.NoIPv6GatewayText : "",
                profiles = catalog,
                choices,
                routes = saved.Items.Select(route =>
                {
                    DirectionState state;
                    return RouteFields(route, states.TryGetValue(route.Id, out state) ? Tunnel(state) : null);
                }).ToArray()
            };
        }

        // A direction's state as the service reports it: its health and the service's words for it.
        private struct DirectionState
        {
            public string Detail, Health;
        }

        private sealed class DialogOwner : IWin32Window
        {
            public DialogOwner(IntPtr handle) { Handle = handle; }
            public IntPtr Handle { get; private set; }
        }

        private sealed class LogData
        {
            public string startup_dns { get; set; }
            public string system { get; set; }
            public Dictionary<string, uint> interfaces { get; set; }
            public string[] dns_unavailable { get; set; }
            public string summary { get; set; }
            public string[] lines { get; set; }
        }

        private sealed class ClientReply
        {
            public long seq { get; set; }
            public object state { get; set; }
            public object draft { get; set; }
            public object imported { get; set; }
            // «Заменить профиль…» saved the new text: the sheet closes.
            public bool replaced { get; set; }
            public bool unavailable { get; set; }
            public string error { get; set; }
            public LogData log { get; set; }
            public string report { get; set; }
            public object site { get; set; }
            public string site_rule_host { get; set; }
            public object site_rule { get; set; }
            public WindowsUpdater.Status update { get; set; }
            public object release_notes { get; set; }
            public string confirm_update { get; set; }
            public bool quit { get; set; }
            public int? choice { get; set; }
        }

        public sealed class Request
        {
            public long seq { get; set; }
            public string op { get; set; }
            public string version { get; set; }
            public string confirmation { get; set; }
            public bool confirmed { get; set; }
            public long owner { get; set; }
            public bool enabled { get; set; }
            public bool subscription { get; set; }
            public string fallback { get; set; }
            public Route[] routes { get; set; }
            public string id { get; set; }
            public string name { get; set; }
            public string source { get; set; }
            public string direction { get; set; }
            public string text { get; set; }
            public string task { get; set; }
            public bool view_log { get; set; }
            public bool view_traffic { get; set; }
            public bool view_monitor { get; set; }
            public long tray_since { get; set; }
            public string title { get; set; }
            public string[] buttons { get; set; }
            public string[] lines { get; set; }
            public bool destructive { get; set; }
            public string username { get; set; }
            public string password { get; set; }
            public string key_password { get; set; }
            public int index { get; set; }
            public DesktopPings.Target[] targets { get; set; }
            public string batch { get; set; }
        }

        public sealed class Route
        {
            public string id { get; set; }
            public string name { get; set; }
            public bool enabled { get; set; }
            public string vpn { get; set; }
            public bool block { get; set; }
            public string rules { get; set; }
        }

        public sealed class Choice
        {
            public Choice() { detail = ""; parent = ""; default_target = ""; }
            public string id { get; set; }
            public string name { get; set; }
            public string detail { get; set; }
            public bool editable { get; set; }
            public bool subscription { get; set; }
            public string kind { get; set; }
            public string parent { get; set; }
            public string default_target { get; set; }
            public bool unavailable { get; set; }
            public object server_rules { get; set; }
            public string[] remotes { get; set; }
            public int remote { get; set; }
            public bool needs_login { get; set; }
            public bool needs_key_password { get; set; }
            public bool has_username { get; set; }
            public bool has_password { get; set; }
            public bool has_key_password { get; set; }
            public DesktopPings.Target ping { get; set; }
            public Server[] servers { get; set; }
            public bool busy { get; set; }
            public string error { get; set; }
            public string announce { get; set; }
            public long? used { get; set; }
            public long? total { get; set; }
            public long? expires_at { get; set; }
            public string support_url { get; set; }
            public string web_url { get; set; }
        }

        public sealed class Server
        {
            public string name { get; set; }
            public string protocol { get; set; }
            public DesktopPings.Target ping { get; set; }
        }
    }
}
