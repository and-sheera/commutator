using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Commutator
{
    internal sealed class ProfileChoice
    {
        public string Id { get; private set; }
        public string Name { get; private set; }
        public bool Editable { get; private set; }
        public bool Subscription { get; private set; }

        private ProfileChoice(string id, string name, string kind)
        {
            Id = id;
            Name = name;
            Editable = kind != "0";
            Subscription = kind == "2";
        }

        public override string ToString()
        {
            return Name;
        }

        public static async Task<ProfileChoice[]> ListAsync(bool forDirections = false)
        {
            var reply = await RoutingService.SendAsync("profiles.list");
            if (reply.Length % 3 != 1 || reply[0] != "profiles")
                throw new InvalidDataException();
            var profiles = new List<ProfileChoice>();
            for (int i = 1; i < reply.Length; i += 3)
            {
                var choice = new ProfileChoice(reply[i], reply[i + 1], reply[i + 2]);
                if (!forDirections || !choice.Subscription)
                    profiles.Add(choice);
                else
                {
                    var details = await RoutingService.SendAsync("subscription.choices", choice.Id);
                    if (details.Length % 3 != 1 || details[0] != "servers")
                        throw new InvalidDataException();
                    for (int server = 1; server < details.Length; server += 3)
                        profiles.Add(new ProfileChoice(details[server], choice.Name + " · " + details[server + 1] +
                            (details[server + 2] == "1" ? " (нет в списке подписки)" : ""), "0"));
                }
            }
            return profiles.OrderBy(profile => profile.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
        }
    }

    internal sealed class ProfilesWindow : Form
    {
        private readonly ListBox profiles = new ListBox { Dock = DockStyle.Fill, AccessibleName = "Профили VPN" };
        private readonly Button add = new Button { AutoSize = true, Text = "Импортировать…" };
        private readonly Button addLink = new Button { AutoSize = true, Text = "Добавить ссылку Amnezia…" };
        private readonly Button addXray = new Button { AutoSize = true, Text = "Добавить ссылку Xray…" };
        private readonly Button addSubscription = new Button { AutoSize = true, Text = "Добавить подписку Xray…" };
        private readonly Button edit = new Button { AutoSize = true, Text = "Изменить…" };
        private readonly Button delete = new Button { AutoSize = true, Text = "Удалить…" };
        private bool busy;
        private readonly bool canEditProfiles;

        public ProfilesWindow(bool canEditProfiles = true)
        {
            this.canEditProfiles = canEditProfiles;
            Text = "Профили VPN";
            StartPosition = FormStartPosition.CenterParent;
            AutoScaleMode = AutoScaleMode.Font;
            MinimizeBox = MaximizeBox = false;
            var close = new Button { AutoSize = true, Text = "Закрыть", DialogResult = DialogResult.Cancel };
            var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Bottom };
            buttons.Controls.AddRange(new Control[] { add, addLink, addXray, addSubscription, edit, delete, close });
            ClientSize = new System.Drawing.Size(buttons.GetPreferredSize(new System.Drawing.Size(620, 0)).Width, ClientSize.Height);
            Controls.Add(profiles);
            Controls.Add(buttons);
            CancelButton = close;
            profiles.SelectedIndexChanged += (sender, args) => UpdateControls();
            Shown += async (sender, args) => await RunAsync(() => LoadAsync(null));
            add.Click += async (sender, args) => await RunAsync(ImportAsync);
            addLink.Click += async (sender, args) => await RunAsync(() => ImportLinkAsync(false));
            addXray.Click += async (sender, args) => await RunAsync(() => ImportLinkAsync(true));
            addSubscription.Click += async (sender, args) => await RunAsync(() => OpenSubscriptionAsync(null));
            edit.Click += async (sender, args) => await RunAsync(EditAsync);
            delete.Click += async (sender, args) => await RunAsync(DeleteAsync);
            FormClosing += (sender, args) => args.Cancel |= busy;
            UpdateControls();
        }

        private async Task RunAsync(Func<Task> action)
        {
            if (busy)
                return;
            busy = true;
            UpdateControls();
            try { await action(); }
            catch (Exception error) { ShowError(this, error); }
            finally
            {
                busy = false;
                UpdateControls();
            }
        }

        private async Task LoadAsync(string selectedId)
        {
            var choices = await ProfileChoice.ListAsync();
            profiles.Items.Clear();
            foreach (var choice in choices)
                profiles.Items.Add(choice);
            profiles.SelectedItem = choices.FirstOrDefault(choice => choice.Id == selectedId);
        }

        private async Task ImportAsync()
        {
            using (var file = new OpenFileDialog { Filter = "Профили VPN (*.ovpn, *.conf)|*.ovpn;*.conf", CheckFileExists = true })
                if (file.ShowDialog(this) == DialogResult.OK)
                    await ImportFileAsync(file.FileName);
        }

        private async Task ImportFileAsync(string path)
        {
            string extension = Path.GetExtension(path).ToLowerInvariant();
            if (extension != ".ovpn" && extension != ".conf")
                throw new OpenVpnSessionException("Выберите файл .ovpn или .conf.");
            string source;
            try { source = OpenVpnProfile.ReadSource(path); }
            catch (DecoderFallbackException) { throw new OpenVpnSessionException("Сохраните файл профиля в кодировке UTF-8."); }
            catch (IOException) { throw new OpenVpnSessionException("Не удалось прочитать файл профиля."); }
            catch (UnauthorizedAccessException) { throw new OpenVpnSessionException("Нет доступа к файлу профиля."); }
            if (extension == ".conf" && !WireGuardProfile.Recognizes(source))
                throw new OpenVpnSessionException("Выберите профиль AmneziaWG или WireGuard.");
            var details = await RoutingService.SendAsync("profile.inspect", source);
            await OpenEditorAsync(details, Path.GetFileNameWithoutExtension(path), source, null);
        }

        private async Task ImportLinkAsync(bool xray)
        {
            string title = xray ? "Ссылка Xray" : "Ссылка Amnezia";
            using (var dialog = new Form { Text = title, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
                StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog, MinimizeBox = false, MaximizeBox = false })
            {
                var link = new TextBox { Dock = DockStyle.Top, AccessibleName = title, UseSystemPasswordChar = true,
                    MaxLength = OpenVpnProfile.MaxBytes };
                var next = new Button { Text = "Продолжить", AutoSize = true, DialogResult = DialogResult.OK };
                var cancel = new Button { Text = "Отмена", AutoSize = true, DialogResult = DialogResult.Cancel };
                var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true };
                buttons.Controls.AddRange(new Control[] { next, cancel });
                dialog.Controls.Add(link);
                dialog.Controls.Add(buttons);
                dialog.AcceptButton = next;
                dialog.CancelButton = cancel;
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                string source = link.Text.Trim();
                if (xray && !XrayProfile.Recognizes(source))
                    throw new OpenVpnSessionException("Вставьте прямую ссылку VLESS, Hysteria2, Trojan, Shadowsocks или VMess.");
                if (!xray && !source.StartsWith("vpn://", StringComparison.OrdinalIgnoreCase))
                    throw new OpenVpnSessionException("Вставьте ссылку Amnezia, которая начинается с vpn://.");
                var details = await RoutingService.SendAsync("profile.inspect", source);
                await OpenEditorAsync(details, xray ? details[3] : details[4], source, null);
            }
        }

        private async Task EditAsync()
        {
            var selected = profiles.SelectedItem as ProfileChoice;
            if (selected == null || !selected.Editable)
                return;
            if (selected.Subscription)
            {
                await OpenSubscriptionAsync(selected.Id);
                return;
            }
            var details = await RoutingService.SendAsync("profile.details", selected.Id);
            await OpenEditorAsync(details, details[3], null, selected.Id);
        }

        private async Task OpenSubscriptionAsync(string id)
        {
            using (var window = new SubscriptionWindow(id))
            {
                window.ShowDialog(this);
                if (window.SavedId != null)
                    await LoadAsync(window.SavedId);
            }
        }

        private async Task OpenEditorAsync(string[] details, string name, string source, string id)
        {
            using (var editor = new ProfileEditor(details, name, source, id))
                if (editor.ShowDialog(this) == DialogResult.OK)
                    await LoadAsync(editor.SavedId);
        }

        private async Task DeleteAsync()
        {
            var selected = profiles.SelectedItem as ProfileChoice;
            if (selected == null || !selected.Editable ||
                MessageBox.Show(this, "Удалить «" + selected.Name + "» и сохранённые данные подключения?",
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            await RoutingService.SendAsync(selected.Subscription ? "subscription.delete" : "profile.delete", selected.Id);
            await LoadAsync(null);
        }

        private void UpdateControls()
        {
            var selected = profiles.SelectedItem as ProfileChoice;
            add.Enabled = addLink.Enabled = addXray.Enabled = !busy && canEditProfiles;
            addSubscription.Enabled = profiles.Enabled = !busy;
            edit.Enabled = delete.Enabled = !busy && selected != null && selected.Editable &&
                (canEditProfiles || selected.Subscription);
        }

        internal static void ShowError(IWin32Window owner, Exception error)
        {
            string message = error is OpenVpnSessionException ? error.Message :
                "Не удалось выполнить операцию с профилем. Проверьте доступ к службе Коммутатора.";
            MessageBox.Show(owner, message, "Профили VPN", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    internal sealed class ProfileEditor : Form
    {
        private readonly TextBox name = new TextBox { Dock = DockStyle.Top, MaxLength = 80 };
        private readonly ComboBox servers = new ComboBox { Dock = DockStyle.Top, DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly TextBox login = new TextBox { Dock = DockStyle.Top, MaxLength = VpnProfiles.MaxCredentialBytes };
        private readonly TextBox password = new TextBox { Dock = DockStyle.Top, MaxLength = VpnProfiles.MaxCredentialBytes, UseSystemPasswordChar = true };
        private readonly TextBox keyPassword = new TextBox { Dock = DockStyle.Top, MaxLength = VpnProfiles.MaxCredentialBytes, UseSystemPasswordChar = true };
        private readonly string source, id;
        private readonly TableLayoutPanel fields = new TableLayoutPanel { ColumnCount = 1, AutoSize = true, Dock = DockStyle.Fill };
        private bool saving;
        public string SavedId { get; private set; }

        public ProfileEditor(string[] details, string profileName, string source, string id)
        {
            bool singleServer = details.Length == 6 && (details[0] == "wireguard-profile" || details[0] == "xray-profile");
            if (!singleServer && (details.Length < 6 || details[0] != "profile"))
                throw new InvalidDataException();
            this.source = source;
            this.id = id;
            bool needsLogin = details[1] == "1", needsKeyPassword = details[2] == "1";
            string protocol = singleServer ? details[4] : "OpenVPN";
            Text = (id == null ? "Импорт " : "Профиль ") + protocol;
            StartPosition = FormStartPosition.CenterParent;
            AutoScaleMode = AutoScaleMode.Font;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MinimizeBox = MaximizeBox = false;
            name.Text = profileName;
            AddField("Название", name);
            if (singleServer)
                AddField("Сервер", new TextBox { Text = details[5], ReadOnly = true, Dock = DockStyle.Top });
            else
            {
                for (int i = 4; i < details.Length - 1; i++)
                    servers.Items.Add(details[i]);
                servers.SelectedIndex = int.Parse(details[details.Length - 1], CultureInfo.InvariantCulture);
                AddField("Сервер", servers);
            }
            if (needsLogin)
            {
                AddField("Логин", login);
                AddField("Пароль учётной записи", password);
            }
            if (needsKeyPassword)
                AddField("Пароль ключа", keyPassword);
            if (id != null && (needsLogin || needsKeyPassword))
                fields.Controls.Add(new Label { AutoSize = true, Text = "Пустые поля сохранят прежние учётные данные." });
            var save = new Button { AutoSize = true, Text = "Сохранить" };
            var cancel = new Button { AutoSize = true, Text = "Отмена", DialogResult = DialogResult.Cancel };
            var buttons = new FlowLayoutPanel { AutoSize = true };
            buttons.Controls.AddRange(new Control[] { save, cancel });
            fields.Controls.Add(buttons);
            Controls.Add(fields);
            AcceptButton = save;
            CancelButton = cancel;
            save.Click += async (sender, args) => await SaveAsync();
            FormClosing += (sender, args) => args.Cancel |= saving;
        }

        private void AddField(string label, Control field)
        {
            fields.Controls.Add(new Label { AutoSize = true, Text = label });
            field.AccessibleName = label;
            fields.Controls.Add(field);
        }

        private async Task SaveAsync()
        {
            if (saving)
                return;
            saving = true;
            fields.Enabled = false;
            try
            {
                string server = servers.SelectedIndex.ToString(CultureInfo.InvariantCulture);
                var reply = id == null
                    ? await RoutingService.SendAsync("profile.import", name.Text, source, server, login.Text, password.Text, keyPassword.Text)
                    : await RoutingService.SendAsync("profile.update", id, name.Text, server, login.Text, password.Text, keyPassword.Text);
                if (reply.Length != 2 || reply[0] != "saved")
                    throw new InvalidDataException();
                SavedId = reply[1];
            }
            catch (Exception error) { ProfilesWindow.ShowError(this, error); }
            finally
            {
                fields.Enabled = true;
                saving = false;
            }
            if (SavedId != null)
                DialogResult = DialogResult.OK;
        }
    }
}
