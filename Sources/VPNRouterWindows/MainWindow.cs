using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Commutator
{
    internal sealed class MainWindow : Form
    {
        private const string NoProfile = "VPN не выбран", Direct = "Прямой выход";
        private readonly ListBox list = new ListBox { Dock = DockStyle.Fill, AccessibleName = "Направления" };
        private readonly TextBox name = new TextBox { Dock = DockStyle.Fill, MaxLength = 128, AccessibleName = "Название" };
        private readonly ComboBox profile = new ComboBox { Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList, AccessibleName = "Подключение" };
        private readonly TextBox rules = new TextBox { Dock = DockStyle.Fill, Multiline = true,
            ScrollBars = ScrollBars.Vertical, MaxLength = 128000, AccessibleName = "Правила" };
        private readonly CheckBox blockWhenDown = new CheckBox { AutoSize = true, Text = "Блокировать при обрыве VPN" };
        private readonly Button serverRules = new Button { AutoSize = true, Text = "От сервера…" };
        private readonly CheckBox enabled = new CheckBox { AutoSize = true, Text = "Включено" };
        private readonly RadioButton fallback = new RadioButton { AutoSize = true, Text = "Для остального трафика", AutoCheck = false };
        private readonly Button add = new Button { AutoSize = true, Text = "Добавить" };
        private readonly Button remove = new Button { AutoSize = true, Text = "Удалить" };
        private readonly Button up = new Button { AutoSize = true, Text = "Выше" };
        private readonly Button down = new Button { AutoSize = true, Text = "Ниже" };
        private readonly Button copyRoutes = new Button { AutoSize = true, Text = "Скопировать маршруты" };
        private readonly Button pasteRoutes = new Button { AutoSize = true, Text = "Вставить маршруты" };
        private readonly Button apply = new Button { AutoSize = true, Text = "Применить" };
        private readonly Button toggleRouting = new Button { AutoSize = true, Text = "Включить маршрутизацию" };
        private readonly Button manageProfiles = new Button { AutoSize = true, Text = "Профили VPN…" };
        private readonly Label status = new Label { AutoSize = true, Text = "Проверка службы Коммутатора…" };
        private readonly Label directionStatus = new Label { AutoSize = true };
        private readonly Timer poll = new Timer { Interval = 750 };
        private readonly List<RoutingDirection> directions = new List<RoutingDirection>();
        private readonly Dictionary<string, string> states = new Dictionary<string, string>();
        private ProfileChoice[] profiles = Array.Empty<ProfileChoice>();
        private string fallbackId = "", phase = RoutingController.Off, commandError;
        private string subscriptionCatalogVersion;
        private Task pollRequest = Task.FromResult(0);
        private bool serviceAvailable, loaded, actionPending, closeAfterStop, dirty, binding;

        public MainWindow()
        {
            Text = "Коммутатор";
            ClientSize = new System.Drawing.Size(670, 420);
            MinimumSize = new System.Drawing.Size(640, 440);
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Font;

            var body = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(12) };
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 48));
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 52));
            body.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            body.Controls.Add(list, 0, 0);

            var editor = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1 };
            editor.Controls.Add(new Label { AutoSize = true, Text = "Название" });
            editor.Controls.Add(name);
            editor.Controls.Add(new Label { AutoSize = true, Text = "Подключение" });
            editor.Controls.Add(profile);
            editor.Controls.Add(new Label { AutoSize = true, Text = "Домены, IPv4 или сети, по одному на строку" });
            editor.Controls.Add(rules);
            editor.Controls.Add(enabled);
            editor.Controls.Add(fallback);
            editor.Controls.Add(blockWhenDown);
            editor.Controls.Add(serverRules);
            editor.Controls.Add(directionStatus);
            body.Controls.Add(editor, 1, 0);

            var order = ButtonRow(add, remove, up, down, copyRoutes, pasteRoutes);
            body.Controls.Add(order, 0, 1);
            body.SetColumnSpan(order, 2);
            var actions = ButtonRow(manageProfiles, apply, toggleRouting);
            body.Controls.Add(actions, 0, 2);
            body.SetColumnSpan(actions, 2);
            body.Controls.Add(status, 0, 3);
            body.SetColumnSpan(status, 2);
            Controls.Add(body);

            list.SelectedIndexChanged += (sender, args) => { if (!binding) BindEditor(); };
            name.TextChanged += (sender, args) => EditDirection();
            rules.TextChanged += (sender, args) => EditDirection();
            blockWhenDown.CheckedChanged += (sender, args) => EditDirection();
            serverRules.Click += async (sender, args) => await RunActionAsync(ShowServerRulesAsync);
            profile.SelectedIndexChanged += (sender, args) => EditDirection();
            enabled.CheckedChanged += (sender, args) => EditDirection();
            fallback.Click += (sender, args) =>
            {
                if (list.SelectedIndex >= 0)
                {
                    fallbackId = directions[list.SelectedIndex].Id;
                    Modified(list.SelectedIndex);
                }
            };
            add.Click += (sender, args) =>
            {
                var item = new RoutingDirection(Guid.NewGuid().ToString("N"), "Новое направление", false, "", "");
                directions.Add(item);
                if (directions.Count == 1)
                    fallbackId = item.Id;
                Modified(directions.Count - 1);
                name.Focus();
                name.SelectAll();
            };
            remove.Click += (sender, args) =>
            {
                int index = list.SelectedIndex;
                if (index < 0)
                    return;
                string removed = directions[index].Id;
                directions.RemoveAt(index);
                if (fallbackId == removed)
                    fallbackId = directions.Count == 0 ? "" : directions[0].Id;
                Modified(Math.Min(index, directions.Count - 1));
            };
            up.Click += (sender, args) => MoveDirection(-1);
            down.Click += (sender, args) => MoveDirection(1);
            copyRoutes.Click += (sender, args) => UseClipboard(() =>
                Clipboard.SetText(new RoutingDirections(fallbackId, directions.ToArray()).ExportRoutes()));
            pasteRoutes.Click += (sender, args) => UseClipboard(PasteRoutes);
            apply.Click += async (sender, args) => await RunActionAsync(ApplyAsync);
            toggleRouting.Click += async (sender, args) => await RunActionAsync(() => ExchangeAsync(
                phase == RoutingController.Off ? "directions.start" : "stop"));
            manageProfiles.Click += async (sender, args) => await RunActionAsync(ManageProfilesAsync);
            poll.Tick += async (sender, args) => await PollAsync();
            Shown += async (sender, args) =>
            {
                poll.Start();
                await PollAsync();
            };
            RestoreControls();
        }

        private static FlowLayoutPanel ButtonRow(params Control[] buttons)
        {
            var row = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
            row.Controls.AddRange(buttons);
            return row;
        }

        private void MoveDirection(int offset)
        {
            int index = list.SelectedIndex;
            int destination = index + offset;
            if (index < 0 || destination < 0 || destination >= directions.Count)
                return;
            var item = directions[index];
            directions.RemoveAt(index);
            directions.Insert(destination, item);
            Modified(destination);
        }

        private void EditDirection()
        {
            int index = list.SelectedIndex;
            if (binding || index < 0)
                return;
            var old = directions[index];
            string selected = profile.SelectedIndex == 1 ? RoutingDirections.Direct :
                profile.SelectedItem is ProfileChoice ? ((ProfileChoice)profile.SelectedItem).Id :
                profile.SelectedIndex > 1 ? old.Profile : "";
            bool active = enabled.Checked && selected.Length != 0;
            directions[index] = new RoutingDirection(old.Id, name.Text, active, selected, rules.Text, blockWhenDown.Checked);
            dirty = true;
            binding = true;
            try
            {
                enabled.Checked = active;
                list.Items[index] = DirectionLabel(directions[index]);
                list.SelectedIndex = index;
            }
            finally { binding = false; }
            RestoreControls();
        }

        private string DirectionLabel(RoutingDirection item)
        {
            return item.Name + (item.Id == fallbackId ? " · Остальной трафик" : "") + (item.Enabled ? "" : " · Выключено");
        }

        private void Modified(int selection)
        {
            dirty = true;
            BindList(selection);
        }

        private void PasteRoutes()
        {
            var imported = new RoutingDirections(fallbackId, directions.ToArray()).ImportRoutes(Clipboard.GetText());
            int selection = Math.Max(0, list.SelectedIndex);
            directions.Clear();
            directions.AddRange(imported.Items);
            fallbackId = imported.Fallback;
            Modified(selection);
        }

        private void UseClipboard(Action action)
        {
            try { action(); }
            catch (OpenVpnSessionException error)
            {
                MessageBox.Show(this, error.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch (ExternalException)
            {
                MessageBox.Show(this, "Не удалось открыть буфер обмена. Повторите попытку.", Text,
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void BindList(int selection)
        {
            binding = true;
            try
            {
                list.Items.Clear();
                list.Items.AddRange(directions.Select(DirectionLabel).Cast<object>().ToArray());
                list.SelectedIndex = selection;
            }
            finally { binding = false; }
            BindEditor();
        }

        private void BindEditor()
        {
            binding = true;
            try
            {
                int index = list.SelectedIndex;
                var item = index < 0 ? null : directions[index];
                profile.Items.Clear();
                profile.Items.Add(NoProfile);
                profile.Items.Add(Direct);
                profile.Items.AddRange(profiles);
                int selected = 0;
                if (item != null && item.Profile.Length != 0)
                {
                    if (item.Profile == RoutingDirections.Direct)
                        selected = 1;
                    else
                    {
                        int matched = Array.FindIndex(profiles, choice => string.Equals(choice.Id, item.Profile, StringComparison.OrdinalIgnoreCase));
                        selected = matched < 0 ? profile.Items.Add("Профиль недоступен") : matched + 2;
                    }
                }
                profile.SelectedIndex = selected;
                name.Text = item == null ? "" : item.Name;
                rules.Text = item == null ? "" : item.RuleText.Replace("\r\n", "\n").Replace("\n", Environment.NewLine);
                blockWhenDown.Checked = item == null || item.BlockWhenDown;
                enabled.Checked = item != null && item.Enabled;
                fallback.Checked = item != null && item.Id == fallbackId;
            }
            finally { binding = false; }
            RestoreControls();
        }

        private void ReadSettings(string[] response)
        {
            var settings = RoutingDirections.Parse(response, id => id);
            string selected = list.SelectedIndex < 0 ? "" : directions[list.SelectedIndex].Id;
            directions.Clear();
            directions.AddRange(settings.Items);
            fallbackId = settings.Fallback;
            int index = directions.FindIndex(item => item.Id == selected);
            dirty = false;
            BindList(index >= 0 ? index : directions.Count == 0 ? -1 : 0);
        }

        private async Task ApplyAsync()
        {
            var settings = new RoutingDirections(fallbackId, directions.ToArray());
            ReadSettings(await RoutingService.SendAsync(settings.Fields("directions.apply.v2")));
            commandError = null;
            await ExchangeAsync("directions.window-status");
        }

        private async Task ShowServerRulesAsync()
        {
            if (list.SelectedIndex < 0)
                return;
            var response = await RoutingService.SendAsync("directions.server-rules", directions[list.SelectedIndex].Profile);
            using (var window = new Form { Text = "От сервера и из профиля", StartPosition = FormStartPosition.CenterParent })
            {
                var text = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both };
                text.Lines = response.Length > 1 ? response.Skip(1).ToArray() : new[] { "Нет полученных правил." };
                window.Controls.Add(text);
                window.ShowDialog(this);
            }
        }

        private async Task ManageProfilesAsync()
        {
            using (var window = new ProfilesWindow(phase == RoutingController.Off))
                window.ShowDialog(this);
            profiles = await ProfileChoice.ListAsync(forDirections: true);
            if (!IsDisposed)
                BindEditor();
        }

        private async Task RunActionAsync(Func<Task> action)
        {
            if (actionPending)
                return;
            actionPending = true;
            RestoreControls();
            try
            {
                await pollRequest;
                if (!IsDisposed && serviceAvailable)
                    await action();
            }
            catch (Exception error) { ProfilesWindow.ShowError(this, error); }
            finally
            {
                actionPending = false;
                if (!IsDisposed)
                    UpdateWindow();
            }
        }

        private Task PollAsync()
        {
            if (!actionPending && pollRequest.IsCompleted)
            {
                bool stop = closeAfterStop && (phase == RoutingController.Active || phase == RoutingController.CleanupRequired);
                pollRequest = ExchangeAsync(stop ? "stop" : "directions.window-status");
            }
            return pollRequest;
        }

        private async Task ExchangeAsync(string command)
        {
            bool windowStatus = command == "directions.window-status";
            if (!windowStatus)
                commandError = null;
            try
            {
                var response = await RoutingService.SendAsync(command == "stop" ? "directions.stop" : command);
                if (IsDisposed)
                    return;
                int statusEnd = response.Length - (windowStatus ? 1 : 0);
                if (statusEnd < 2 || statusEnd % 2 != 0)
                    throw new InvalidDataException();
                string version = windowStatus ? response[statusEnd] : subscriptionCatalogVersion;
                if (!serviceAvailable)
                {
                    profiles = await ProfileChoice.ListAsync(forDirections: true);
                    string[] saved = !loaded || !dirty ? await RoutingService.SendAsync("directions.get.v2") : null;
                    if (IsDisposed)
                        return;
                    if (saved != null)
                        ReadSettings(saved);
                    else
                        BindEditor();
                    loaded = true;
                    subscriptionCatalogVersion = version;
                }
                else if (version != subscriptionCatalogVersion && !profile.DroppedDown)
                {
                    var choices = await ProfileChoice.ListAsync(forDirections: true);
                    if (IsDisposed)
                        return;
                    profiles = choices;
                    subscriptionCatalogVersion = version;
                    BindEditor();
                }
                if (IsDisposed)
                    return;
                serviceAvailable = true;
                phase = response[0];
                states.Clear();
                for (int i = 2; i < statusEnd; i += 2)
                    states[response[i]] = response[i + 1];
                status.Text = commandError ?? response[1];
                if (phase == RoutingController.CleanupRequired)
                    closeAfterStop = false;
            }
            catch (OpenVpnSessionException error)
            {
                if (!IsDisposed)
                    status.Text = commandError = error.Message;
                closeAfterStop = false;
            }
            catch (UnauthorizedAccessException)
            {
                ShowUnavailable("Доступ к службе закрыт. Попросите администратора проверить группу Commutator Operators.");
            }
            catch (Exception)
            {
                ShowUnavailable("Служба Коммутатора недоступна. Попросите администратора проверить её запуск.");
            }
            finally
            {
                if (!IsDisposed)
                    UpdateWindow();
            }
        }

        private void ShowUnavailable(string message)
        {
            if (IsDisposed)
                return;
            serviceAvailable = false;
            closeAfterStop = false;
            status.Text = message;
        }

        private void RestoreControls()
        {
            bool canEdit = serviceAvailable && !actionPending && (phase == RoutingController.Off || phase == RoutingController.Active);
            int index = list.SelectedIndex;
            bool selected = index >= 0;
            list.Enabled = serviceAvailable && !actionPending;
            add.Enabled = canEdit && directions.Count < RoutingDirections.MaxDirections;
            name.Enabled = profile.Enabled = remove.Enabled = canEdit && selected;
            rules.Enabled = canEdit && selected && !fallback.Checked;
            serverRules.Enabled = blockWhenDown.Enabled = canEdit && selected && profile.SelectedIndex > 1;
            enabled.Enabled = canEdit && selected && profile.SelectedIndex > 0;
            fallback.Enabled = canEdit && selected && !fallback.Checked;
            up.Enabled = canEdit && index > 0;
            down.Enabled = canEdit && selected && index < directions.Count - 1;
            copyRoutes.Enabled = canEdit && directions.Count != 0;
            pasteRoutes.Enabled = canEdit;
            apply.Enabled = canEdit && dirty;
            manageProfiles.Enabled = canEdit;
            toggleRouting.Enabled = serviceAvailable && !actionPending && phase != RoutingController.Stopping &&
                (phase != RoutingController.Off || !dirty);
            toggleRouting.Text = phase == RoutingController.Off ? "Включить маршрутизацию" :
                phase == RoutingController.CleanupRequired ? "Повторить выключение" : "Выключить маршрутизацию";
            string text;
            directionStatus.Text = selected && states.TryGetValue(directions[index].Id, out text) ? text : "";
        }

        private void UpdateWindow()
        {
            RestoreControls();
            if (closeAfterStop && !actionPending && phase == RoutingController.Off)
                Close();
        }

        protected override void OnFormClosing(FormClosingEventArgs args)
        {
            base.OnFormClosing(args);
            if (args.Cancel)
                return;
            if (dirty && !closeAfterStop)
            {
                if (MessageBox.Show(this, "Закрыть окно без применения изменений?", Text,
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                {
                    args.Cancel = true;
                    return;
                }
            }
            if (serviceAvailable && (phase != RoutingController.Off || actionPending))
            {
                args.Cancel = true;
                closeAfterStop = true;
                BeginInvoke(new Action(async () => await PollAsync()));
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                poll.Dispose();
            base.Dispose(disposing);
        }
    }
}
