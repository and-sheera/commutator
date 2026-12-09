using System;
using System.Collections.Generic;
using System.Diagnostics;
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
        private readonly Dictionary<string, Choice[]> subscriptionChoices = new Dictionary<string, Choice[]>();
        private readonly WindowsUpdater updater = new WindowsUpdater();
        private readonly int parentId;
        private readonly Func<string[], string[]> pipe;
        private readonly OverviewChecks overview;
        private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string RunValue = "Commutator";
        private static readonly string LoginCommand = "\"" + Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "CommutatorDesktop.exe") + "\"";
        private string catalogVersion;

        internal DesktopClient(Func<string[], string[]> pipe, Func<Uri, OverviewChecks.Response> fetch)
            : this(0, pipe, fetch) { }

        private DesktopClient(int parentId = 0, Func<string[], string[]> pipe = null,
            Func<Uri, OverviewChecks.Response> fetch = null)
        {
            this.parentId = parentId;
            this.pipe = pipe ?? (fields => RoutingService.SendAsync(fields).GetAwaiter().GetResult());
            overview = new OverviewChecks(fetch, DescribeSiteRoute);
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
                var client = new DesktopClient(parentId);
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

        // Each request gets its own thread and the reply carries the request's number, so a file dialog
        // or a slow site check does not hold up polls of the routing state.
        internal static void Serve(TextReader input, Action<string> write, Func<string, string> reply)
        {
            string line;
            while ((line = input.ReadLine()) != null)
            {
                string request = line;
                var worker = new Thread(() =>
                {
                    try { write(reply(request)); }
                    catch (IOException) { }
                    catch (ObjectDisposedException) { }
                }) { IsBackground = true };
                // Dialogs and clipboard calls need STA, and service calls leave the tray's pump free.
                worker.SetApartmentState(ApartmentState.STA);
                worker.Start();
            }
        }

        private static JavaScriptSerializer Json()
        {
            // JavaScriptSerializer does not promise thread safety, and requests now run concurrently.
            return new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        }

        internal string Reply(string line)
        {
            var json = Json();
            Request request = null;
            ClientReply response;
            try
            {
                request = json.Deserialize<Request>(line);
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
            string imported = null;
            switch (request.op)
            {
                case "update_check":
                case "update_download":
                case "update_install":
                    return Update(request.op, owner);
                case "poll":
                case "snapshot":
                    if (request.view_log) return new ClientReply { state = Snapshot(), diagnostics = Diagnostics(request) };
                    break;
                case "set_routing":
                    Send(request.enabled ? "directions.start" : "directions.stop");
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
                    break;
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
                case "import_file":
                    imported = ImportFile(owner);
                    break;
                case "import_link":
                    if (request.subscription)
                        Send("subscription.import", NameOrDefault(request.name, "Подписка Xray"), request.source.Trim(), "");
                    else
                        imported = ImportProfile(owner, request.source.Trim(), request.name);
                    break;
                case "credentials":
                    var details = Send("profile.details", request.id);
                    using (var editor = new ProfileEditor(details, details[3], null, request.id))
                        editor.ShowDialog(owner);
                    break;
                case "delete_profile":
                    if (MessageBox.Show(owner, "Удалить выбранный профиль VPN?", "Коммутатор",
                        MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes)
                        Send(VpnProfiles.IsSubscription(request.id) ? "subscription.delete" : "profile.delete", request.id);
                    break;
                case "refresh_subscription":
                    Send("subscription.refresh", request.id);
                    break;
                case "diagnostics":
                    return new ClientReply { diagnostics = Diagnostics(request) };
                case "check_direction":
                    return new ClientReply { direction_check = Send("directions.check-connection", request.id)[0] };
                case "check_server":
                    return new ClientReply { direction_check = Send("directions.check-server", request.id)[0] };
                case "check_connection":
                    return new ClientReply { state = Snapshot(true) };
                case "check_site":
                    return CheckSite(request.text);
                case "add_site_rule":
                    var added = Send("directions.add-site-rule.v2", request.id, request.text);
                    return new ClientReply { site_rule = new { id = request.id, host = added[0] } };
                case "copy":
                    if (!String.IsNullOrEmpty(request.text))
                        Clipboard.SetText(request.text);
                    return new ClientReply();
                default:
                    throw new OpenVpnSessionException("Действие недоступно в этой версии Коммутатора.");
            }
            return new ClientReply { state = Snapshot(), assignment = imported != null && !String.IsNullOrEmpty(request.direction)
                ? new { direction = request.direction, vpn = imported } : null };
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

        private ClientReply Update(string operation, IWin32Window owner)
        {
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
                        bool started = updater.Install(owner, parentId);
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

        private string Diagnostics(Request request)
        {
            var diagnostics = Send("directions.diagnostic-report");
            if (diagnostics.Length < 3 || diagnostics[0] != "diagnostic-report")
                throw new InvalidDataException();
            string query = request.query ?? "";
            int count = Math.Max(20, Math.Min(request.log_count, 200));
            var lines = diagnostics.Skip(3).Where(line => line.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                .Reverse().Take(count).Reverse().ToArray();
            return String.Join(Environment.NewLine, new[] {
                "Версия клиента Windows: " + typeof(DesktopClient).Assembly.GetName().Version.ToString(3),
                diagnostics[1], diagnostics[2], ""
            }.Concat(lines.Length == 0 ? new[] { "Подходящих записей пока нет." } : lines));
        }

        private static bool LaunchAtLogin()
        {
            using (var key = Registry.CurrentUser.OpenSubKey(RunKey))
                return key != null && String.Equals(key.GetValue(RunValue) as string, LoginCommand, StringComparison.OrdinalIgnoreCase);
        }

        private static void SetLogin(bool enabled)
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
            try { return lookup.GetAwaiter().GetResult().Where(address => address.AddressFamily == AddressFamily.InterNetwork).ToArray(); }
            catch (SocketException) { return Array.Empty<IPAddress>(); }
        }

        private ClientReply CheckSite(string input)
        {
            string host = (input ?? "").Trim();
            Uri url;
            if (host.Contains("://") && Uri.TryCreate(host, UriKind.Absolute, out url))
                host = url.IdnHost;
            IPAddress literal;
            if (IPAddress.TryParse(host, out literal))
            {
                if (literal.AddressFamily != AddressFamily.InterNetwork)
                    throw new OpenVpnSessionException("Укажите IPv4-адрес. Проверка маршрутизации IPv6 недоступна.");
                host = "";
            }
            else
            {
                host = DomainRules.Normalize(host);
                if (host.Length == 0 || !host.Contains("."))
                    throw new OpenVpnSessionException("Укажите полное имя сайта или IPv4-адрес.");
            }
            var addresses = literal == null ? ResolveSite(host) : new[] { literal };
            string label = literal == null ? host : literal.ToString();
            if (addresses.Length == 0)
                return SiteResult(host, label, null, Send("directions.site-route", host, "")[0], "DNS не вернул адрес IPv4.");

            IPAddress tested = addresses[0], source = null;
            foreach (var address in addresses.Distinct().Take(3))
            {
                using (var connection = new TcpClient(AddressFamily.InterNetwork))
                {
                    try
                    {
                        var pending = connection.BeginConnect(address, 443, null, null);
                        using (var ready = pending.AsyncWaitHandle)
                        {
                            if (!ready.WaitOne(1200))
                                continue;
                            connection.EndConnect(pending);
                        }
                        tested = address;
                        source = ((IPEndPoint)connection.Client.LocalEndPoint).Address;
                        break;
                    }
                    catch (SocketException) { }
                }
            }
            return SiteResult(host, label, tested, DescribeSiteRoute(host, tested, source),
                source == null ? "TCP-порт 443 не ответил." : "TCP-порт 443 ответил.");
        }

        private string DescribeSiteRoute(string host, IPAddress address, IPAddress source)
        {
            var decision = Send("directions.site-route", host,
                address.AddressFamily == AddressFamily.InterNetwork ? address.ToString() : "");
            if (source == null)
                return "По правилам: " + decision[0];
            var adapter = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(candidate =>
                candidate.GetIPProperties().UnicastAddresses.Any(entry => entry.Address.Equals(source)));
            uint expected;
            if (UInt32.TryParse(decision[1], out expected) && adapter != null &&
                adapter.Supports(NetworkInterfaceComponent.IPv4) &&
                adapter.GetIPProperties().GetIPv4Properties().Index == expected)
                return decision[0];
            string actual = adapter == null ? "Локальный адрес " + source : "Интерфейс «" + adapter.Name + "»";
            return actual + ". По правилам: " + decision[0];
        }

        private static ClientReply SiteResult(string host, string label, IPAddress address, string route, string availability)
        {
            string destination = address == null || address.ToString() == label ? label : label + " · " + address;
            return new ClientReply { site_rule_host = host, site_result = destination + " · " + route + " " + availability };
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
                server_check_supported = VpnProfiles.IsXray(route.Profile) || VpnProfiles.IsSubscription(route.Profile),
                tunnel };
        }

        // The window words these phases itself, the way the macOS window does.
        private static string Phase(RoutingHealth health)
        {
            switch (health)
            {
                case RoutingHealth.Starting: return "starting";
                case RoutingHealth.Connected: return "protected";
                case RoutingHealth.Partial:
                case RoutingHealth.Disconnected: return "degraded";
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
                case "Connecting": return new { phase = "connecting" };
                case "Ready": return new { phase = "connected" };
                case "Blocked":
                case "DirectFallback": return new { phase = "reconnecting" };
                case "DnsUnavailable": return new { phase = "error", message = "DNS недоступен" };
                case "Failed": return new { phase = "error", message = state.Detail };
                default: return null;
            }
        }

        private string ImportFile(IWin32Window owner)
        {
            using (var picker = new OpenFileDialog { Filter = "Профили VPN (*.ovpn;*.conf)|*.ovpn;*.conf",
                Title = "Импортировать профиль VPN", RestoreDirectory = true })
            {
                if (picker.ShowDialog(owner) != DialogResult.OK)
                    return null;
                string source;
                try { source = OpenVpnProfile.ReadSource(picker.FileName); }
                catch (DecoderFallbackException) { throw new OpenVpnSessionException("Сохраните файл профиля в кодировке UTF-8."); }
                catch (IOException) { throw new OpenVpnSessionException("Не удалось прочитать файл профиля."); }
                catch (UnauthorizedAccessException) { throw new OpenVpnSessionException("Нет доступа к файлу профиля."); }
                return ImportProfile(owner, source, Path.GetFileNameWithoutExtension(picker.FileName));
            }
        }

        private string ImportProfile(IWin32Window owner, string source, string name)
        {
            var details = Send("profile.inspect", source);
            using (var editor = new ProfileEditor(details, NameOrDefault(name, NameOrDefault(details[3], "Новый VPN")), source, null))
                return editor.ShowDialog(owner) == DialogResult.OK ? editor.SavedId : null;
        }

        private static string NameOrDefault(string name, string fallback)
        {
            return String.IsNullOrWhiteSpace(name) ? fallback : name.Trim();
        }

        private object Snapshot(bool refreshChecks = false)
        {
            // The subscription cache and overview checks are shared by concurrent requests.
            lock (snapshotGate)
                return ReadSnapshot(refreshChecks);
        }

        private void InvalidateChecks()
        {
            lock (snapshotGate)
                overview.Invalidate();
        }

        private object ReadSnapshot(bool refreshChecks)
        {
            var status = Send("directions.desktop-status");
            RoutingHealth health;
            if (status.Length < 4 || (status.Length - 4) % 3 != 0 || !Enum.TryParse(status[2], out health))
                throw new InvalidDataException();
            if (catalogVersion != status[3])
            {
                subscriptionChoices.Clear();
                catalogVersion = status[3];
            }
            var states = new Dictionary<string, DirectionState>(StringComparer.Ordinal);
            for (int i = 4; i < status.Length; i += 3)
                states.Add(status[i], new DirectionState { Detail = status[i + 1], Health = status[i + 2] });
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
                string protocol = subscription ? "Подписка Xray" : VpnProfiles.IsWireGuard(id) ? "AmneziaWG / WireGuard" :
                    VpnProfiles.IsXray(id) ? "Xray" : "OpenVPN";
                var profile = new Choice { id = id, name = name, detail = protocol, editable = editable,
                    subscription = subscription, credentials = editable && !subscription };
                if (protocol == "OpenVPN" && status[0] != RoutingController.Off)
                    profile.server_rules = ServerRules(id);
                catalog.Add(profile);
                if (subscription)
                {
                    var servers = Choices(id);
                    if (servers.Length > 0)
                    {
                        profile.default_target = (servers.FirstOrDefault(server => !server.unavailable) ?? servers[0]).id;
                        choices.Add(profile);
                        choices.AddRange(servers);
                    }
                }
                else
                    choices.Add(profile);
            }
            bool running = status[0] != RoutingController.Off, canToggle = status[0] != RoutingController.Stopping;
            var checks = overview.Observe(String.Join("\0", status.Where((value, index) => index != 3)), refreshChecks);
            return new
            {
                phase = Phase(health),
                message = status[1],
                running,
                can_toggle = canToggle,
                login_supported = true,
                launch_at_login = LaunchAtLogin(),
                direction_checks_supported = true,
                checks_supported = true,
                checked_at = checks.Time,
                foreign_check = checks.Foreign,
                domestic_check = checks.Domestic,
                can_edit_profiles = status[0] == RoutingController.Off,
                fallback = saved.Fallback,
                fallback_required = true,
                profiles = catalog,
                choices,
                profile_name_supported = true,
                routes = saved.Items.Select(route =>
                {
                    DirectionState state;
                    return RouteFields(route, states.TryGetValue(route.Id, out state) ? Tunnel(state) : null);
                }).ToArray()
            };
        }

        private Choice[] Choices(string id)
        {
            Choice[] result;
            if (subscriptionChoices.TryGetValue(id, out result))
                return result;
            string[] reply = Send("subscription.choices", id);
            if (reply.Length == 0 || reply[0] != "servers" || (reply.Length - 1) % 3 != 0)
                throw new InvalidDataException();
            result = Enumerable.Range(0, (reply.Length - 1) / 3).Select(i => new Choice
            {
                id = reply[1 + i * 3],
                name = reply[2 + i * 3],
                parent = id,
                unavailable = reply[3 + i * 3] == "1"
            }).ToArray();
            subscriptionChoices[id] = result;
            return result;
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

        private sealed class ClientReply
        {
            public long seq { get; set; }
            public object state { get; set; }
            public object draft { get; set; }
            public object assignment { get; set; }
            public bool unavailable { get; set; }
            public string error { get; set; }
            public string diagnostics { get; set; }
            public string site_result { get; set; }
            public string site_rule_host { get; set; }
            public object site_rule { get; set; }
            public WindowsUpdater.Status update { get; set; }
            public bool quit { get; set; }
            public int? choice { get; set; }
            public string direction_check { get; set; }
        }

        public sealed class Request
        {
            public long seq { get; set; }
            public string op { get; set; }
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
            public bool view_log { get; set; }
            public int log_count { get; set; }
            public string query { get; set; }
            public string title { get; set; }
            public string[] buttons { get; set; }
            public bool destructive { get; set; }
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
            public bool credentials { get; set; }
            public string parent { get; set; }
            public string default_target { get; set; }
            public bool unavailable { get; set; }
            public object server_rules { get; set; }
        }
    }
}
