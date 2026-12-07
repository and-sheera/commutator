using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace Commutator
{
    // Runs as the interactive user. The existing pipe client verifies the service
    // before sending commands or profile text. No privileged endpoint is added.
    internal sealed class DesktopClient
    {
        private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        private readonly Dictionary<string, Choice[]> subscriptionChoices = new Dictionary<string, Choice[]>();
        private string catalogVersion;

        public static void Run()
        {
            var client = new DesktopClient();
            var utf8 = new UTF8Encoding(false, true);
            using (var input = new StreamReader(Console.OpenStandardInput(), utf8))
            using (var output = new StreamWriter(Console.OpenStandardOutput(), utf8) { AutoFlush = true })
            {
                string line;
                while ((line = input.ReadLine()) != null)
                    output.WriteLine(client.json.Serialize(client.Reply(line)));
            }
        }

        private object Reply(string line)
        {
            Request request = null;
            try
            {
                request = json.Deserialize<Request>(line);
                return Dispatch(request);
            }
            catch (UnauthorizedAccessException)
            {
                return new { unavailable = true, error = "Нет доступа к службе. Войдите в сеанс оператора Коммутатора." };
            }
            catch (Exception error)
            {
                bool connectionFailed = error is TimeoutException || error is IOException || error is OperationCanceledException;
                return new
                {
                    unavailable = connectionFailed || request != null && (request.op == "poll" || request.op == "snapshot"),
                    error = connectionFailed ? "Служба Коммутатора не отвечает. Проверьте, что она запущена." :
                        error is OpenVpnSessionException ? error.Message : "Не удалось выполнить действие в Коммутаторе."
                };
            }
        }

        private object Dispatch(Request request)
        {
            var owner = new DialogOwner(new IntPtr(request.owner));
            string imported = null;
            switch (request.op)
            {
                case "poll":
                case "snapshot":
                    if (request.view_log) return new { state = Snapshot(), diagnostics = Diagnostics(request) };
                    break;
                case "set_routing":
                    Send(request.enabled ? "directions.start" : "directions.stop");
                    break;
                case "set_direction":
                    Send("directions.set-enabled.v2", request.id, request.enabled ? "1" : "0");
                    break;
                case "save_routes":
                    Send(Draft(request).Fields("directions.apply.v2"));
                    break;
                case "copy_routes":
                    Clipboard.SetText(Draft(request).ExportRoutes());
                    return new { };
                case "paste_routes":
                    var pasted = Draft(request).ImportRoutes(Clipboard.GetText());
                    return new { draft = new { fallback = pasted.Fallback,
                        routes = pasted.Items.Select(route => RouteFields(route, "")).ToArray() } };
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
                case "server_rules":
                    var rules = Send("directions.server-rules", request.id);
                    MessageBox.Show(owner, rules.Length < 2 ? "Появятся после подключения OpenVPN." :
                        String.Join(Environment.NewLine, rules.Skip(1)), "От сервера");
                    return new { };
                case "diagnostics":
                    return new { diagnostics = Diagnostics(request) };
                case "copy":
                    if (!String.IsNullOrEmpty(request.text))
                        Clipboard.SetText(request.text);
                    return new { };
                default:
                    throw new OpenVpnSessionException("Действие недоступно в этой версии Коммутатора.");
            }
            return new { state = Snapshot(), assignment = imported != null && !String.IsNullOrEmpty(request.direction)
                ? new { direction = request.direction, vpn = imported } : null };
        }

        private static string[] Send(params string[] fields)
        {
            if (fields.Any(field => field == null || field.IndexOf('\0') >= 0))
                throw new OpenVpnSessionException("Введён недопустимый символ.");
            return RoutingService.SendAsync(fields).GetAwaiter().GetResult();
        }

        private static string Diagnostics(Request request)
        {
            var diagnostics = Send("directions.dns-diagnostics");
            string query = request.query ?? "";
            int count = Math.Max(20, Math.Min(request.log_count, 200));
            var lines = diagnostics.Skip(1).Where(line => line.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                .Reverse().Take(count).Reverse().ToArray();
            return lines.Length == 0 ? "Подходящих записей диагностики DNS пока нет." : String.Join(Environment.NewLine, lines);
        }

        private static RoutingDirections Draft(Request request)
        {
            return new RoutingDirections(request.fallback, request.routes.Select(route =>
                new RoutingDirection(route.id, route.name, route.enabled, route.vpn, route.rules, route.block)).ToArray());
        }

        private static object RouteFields(RoutingDirection route, string detail)
        {
            return new { id = route.Id, name = route.Name, vpn = route.Profile, enabled = route.Enabled,
                block = route.BlockWhenDown, rules = route.RuleText, detail };
        }

        private static string ImportFile(IWin32Window owner)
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

        private static string ImportProfile(IWin32Window owner, string source, string name)
        {
            var details = Send("profile.inspect", source);
            using (var editor = new ProfileEditor(details, NameOrDefault(name, NameOrDefault(details[3], "Новый VPN")), source, null))
                return editor.ShowDialog(owner) == DialogResult.OK ? editor.SavedId : null;
        }

        private static string NameOrDefault(string name, string fallback)
        {
            return String.IsNullOrWhiteSpace(name) ? fallback : name.Trim();
        }

        private object Snapshot()
        {
            var status = Send("directions.window-status");
            if (status.Length < 3 || status.Length % 2 == 0)
                throw new InvalidDataException();
            if (catalogVersion != status[status.Length - 1])
            {
                subscriptionChoices.Clear();
                catalogVersion = status[status.Length - 1];
            }
            var states = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 2; i < status.Length - 1; i += 2)
                states.Add(status[i], status[i + 1]);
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
                catalog.Add(profile);
                if (subscription)
                {
                    var servers = Choices(id);
                    if (servers.Length > 0)
                    {
                        profile.default_target = (servers.FirstOrDefault(server => !server.Unavailable) ?? servers[0]).id;
                        choices.Add(profile);
                        choices.AddRange(servers);
                    }
                }
                else
                    choices.Add(profile);
            }
            var titles = choices.ToDictionary(choice => choice.id, choice => choice.parent == "" ? choice.name :
                catalog.First(profile => profile.id == choice.parent).name + " · " + choice.name, StringComparer.OrdinalIgnoreCase);
            return new
            {
                status = status[1],
                summary = status[0] == RoutingController.Off ? "Трафик идёт без VPN" : "",
                running = status[0] != RoutingController.Off,
                can_toggle = status[0] != RoutingController.Stopping,
                degraded = status[0] == RoutingController.CleanupRequired,
                can_edit_profiles = status[0] == RoutingController.Off,
                fallback = saved.Fallback,
                fallback_required = true,
                profiles = catalog,
                choices,
                profile_name_supported = true,
                routes = saved.Items.Select(route =>
                {
                    string state, title;
                    if (!titles.TryGetValue(route.Profile, out title))
                        title = route.Profile == RoutingDirections.Direct ? "Без VPN" : "VPN не выбран";
                    if (!states.TryGetValue(route.Id, out state))
                        state = route.Enabled ? status[0] == RoutingController.Off ? "Маршрутизация выключена" : "" : "Выключено";
                    return RouteFields(route, title + (state == "" ? "" : " · " + state) +
                        (route.Id == saved.Fallback ? " · Остальной трафик" : ""));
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
                name = reply[2 + i * 3] + (reply[3 + i * 3] == "1" ? " · Недоступен" : ""),
                parent = id,
                Unavailable = reply[3 + i * 3] == "1"
            }).ToArray();
            subscriptionChoices[id] = result;
            return result;
        }

        private sealed class DialogOwner : IWin32Window
        {
            public DialogOwner(IntPtr handle) { Handle = handle; }
            public IntPtr Handle { get; private set; }
        }

        public sealed class Request
        {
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
            internal bool Unavailable { get; set; }
        }
    }
}
