using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Windows.Forms;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed class SubscriptionWindow : Form
    {
        public const int ServerOffset = 13;
        private readonly TextBox name = new TextBox { Dock = DockStyle.Fill, MaxLength = 80 };
        private readonly TextBox address = new TextBox { Dock = DockStyle.Fill, MaxLength = 4096, UseSystemPasswordChar = true };
        private readonly TextBox agent = new TextBox { Dock = DockStyle.Fill, MaxLength = 256 };
        private readonly TextBox metadata = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
            ScrollBars = ScrollBars.Vertical };
        private readonly ListBox servers = new ListBox { Dock = DockStyle.Fill, HorizontalScrollbar = true, AccessibleName = "Серверы подписки" };
        private readonly Button save = new Button { AutoSize = true, Text = "Сохранить" };
        private readonly Button refresh = new Button { AutoSize = true, Text = "Обновить список" };
        private readonly Label status = new Label { AutoSize = true, Dock = DockStyle.Fill };
        private readonly Timer poll = new Timer { Interval = 2000 };
        private bool busy, loading, initialized;

        public string SavedId { get; private set; }

        public SubscriptionWindow(string id)
        {
            SavedId = id;
            Text = "Подписка Xray";
            StartPosition = FormStartPosition.CenterParent;
            AutoScaleMode = AutoScaleMode.Font;
            ClientSize = new System.Drawing.Size(620, 500);
            MinimumSize = new System.Drawing.Size(480, 440);
            MinimizeBox = false;
            var close = new Button { AutoSize = true, Text = "Закрыть", DialogResult = DialogResult.Cancel };
            var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
            buttons.Controls.AddRange(new Control[] { save, refresh, close });
            var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 2 };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            AddField(layout, "Название", name, 0);
            var addressLabel = AddField(layout, "HTTPS-адрес", address, 1);
            AddField(layout, "User-Agent", agent, 2);
            AddWide(layout, status, 3, new RowStyle(SizeType.AutoSize));
            AddWide(layout, metadata, 4, new RowStyle(SizeType.Percent, 40));
            AddWide(layout, servers, 5, new RowStyle(SizeType.Percent, 60));
            AddWide(layout, buttons, 6, new RowStyle(SizeType.AutoSize));
            Controls.Add(layout);
            AcceptButton = save;
            CancelButton = close;
            addressLabel.Visible = address.Visible = id == null;
            save.Click += async (sender, args) => await RunAsync(async () =>
            {
                var reply = SavedId == null
                    ? await RoutingService.SendAsync("subscription.import", name.Text, address.Text, agent.Text)
                    : await RoutingService.SendAsync("subscription.update", SavedId, name.Text, agent.Text);
                SavedId = reply[1];
                address.Clear();
                addressLabel.Visible = address.Visible = false;
                await LoadAsync();
            }, showDialog: true);
            refresh.Click += async (sender, args) => await RunAsync(async () =>
            {
                await RoutingService.SendAsync("subscription.refresh", SavedId);
                await LoadAsync();
            }, showDialog: true);
            Shown += async (sender, args) =>
            {
                await RunAsync(LoadAsync, showDialog: false);
                if (!IsDisposed)
                    poll.Start();
            };
            poll.Tick += async (sender, args) => await RunAsync(LoadAsync, showDialog: false);
            FormClosed += (sender, args) => poll.Dispose();
            UpdateControls();
        }

        public static async Task<string[]> DetailsAsync(string id)
        {
            var fields = await RoutingService.SendAsync("subscription.details", id);
            if (fields.Length < ServerOffset || (fields.Length - ServerOffset) % 3 != 0 || fields[0] != "subscription")
                throw new InvalidDataException();
            return fields;
        }

        private async Task LoadAsync()
        {
            if (SavedId == null)
                return;
            var fields = await DetailsAsync(SavedId);
            if (IsDisposed)
                return;
            if (!initialized)
            {
                name.Text = fields[1];
                agent.Text = fields[12];
                initialized = true;
            }
            loading = fields[2] == "1";
            status.Text = loading ? "Обновление списка серверов…" : fields[3];
            var lines = new List<string>();
            AddMetadata(lines, "Название у провайдера", fields[4]);
            AddMetadata(lines, "Объявление", fields[5]);
            AddMetadata(lines, "Использовано", FormatBytes(fields[6]));
            AddMetadata(lines, "Лимит", FormatBytes(fields[7]));
            long expires;
            if (long.TryParse(fields[8], out expires))
                AddMetadata(lines, "Действует до", DateTimeOffset.FromUnixTimeSeconds(expires).ToLocalTime().ToString("g"));
            AddMetadata(lines, "Интервал обновления, ч", fields[9]);
            AddMetadata(lines, "Поддержка", fields[10]);
            AddMetadata(lines, "Страница подписки", fields[11]);
            string text = string.Join(Environment.NewLine, lines);
            if (metadata.Text != text)
                metadata.Text = text;
            var items = new List<string>();
            for (int i = ServerOffset; i < fields.Length; i += 3)
                items.Add(fields[i + 1] + (fields[i + 2] == "1" ? " (нет в списке подписки)" : ""));
            bool same = items.Count == servers.Items.Count;
            for (int i = 0; same && i < items.Count; i++)
                same = items[i].Equals(servers.Items[i]);
            if (!same)
            {
                servers.Items.Clear();
                servers.Items.AddRange(items.ToArray());
            }
        }

        private async Task RunAsync(Func<Task> action, bool showDialog)
        {
            if (busy)
                return;
            busy = true;
            UpdateControls();
            try { await action(); }
            catch (Exception error)
            {
                if (!IsDisposed && showDialog)
                    ProfilesWindow.ShowError(this, error);
                else if (!IsDisposed)
                    status.Text = "Не удалось получить состояние подписки от службы Коммутатора.";
            }
            finally
            {
                busy = false;
                if (!IsDisposed)
                    UpdateControls();
            }
        }

        private void UpdateControls()
        {
            save.Enabled = !busy && !loading && (SavedId == null || initialized);
            refresh.Enabled = !busy && !loading && SavedId != null;
        }

        private static Label AddField(TableLayoutPanel layout, string text, Control field, int row)
        {
            var label = new Label { Text = text, AutoSize = true, Anchor = AnchorStyles.Left };
            field.AccessibleName = text;
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.Controls.Add(label, 0, row);
            layout.Controls.Add(field, 1, row);
            return label;
        }

        private static void AddWide(TableLayoutPanel layout, Control control, int row, RowStyle style)
        {
            layout.RowStyles.Add(style);
            layout.Controls.Add(control, 0, row);
            layout.SetColumnSpan(control, 2);
        }

        private static void AddMetadata(List<string> lines, string label, string value)
        {
            if (value.Length != 0)
                lines.Add(label + " — " + value);
        }

        private static string FormatBytes(string value)
        {
            decimal bytes;
            if (!decimal.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out bytes))
                return "";
            string[] units = { "Б", "КиБ", "МиБ", "ГиБ", "ТиБ" };
            int unit = 0;
            while (bytes >= 1024 && unit < units.Length - 1)
            {
                unit++;
                bytes /= 1024;
            }
            return bytes.ToString("0.##") + " " + units[unit];
        }
    }
}
