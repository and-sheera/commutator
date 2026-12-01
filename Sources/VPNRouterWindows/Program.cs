using System;
using System.IO;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Commutator
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            if (args.Length == 1 && args[0] == "--service")
            {
                using (var service = new RoutingService())
                    ServiceBase.Run(service);
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            bool firstInstance;
            using (var instance = new Mutex(true, @"Local\Commutator.Windows", out firstInstance))
            {
                if (!firstInstance)
                {
                    MessageBox.Show("Коммутатор уже открыт.", "Коммутатор");
                    return;
                }

                try
                {
                    using (var window = new MainWindow())
                        Application.Run(window);
                }
                finally
                {
                    instance.ReleaseMutex();
                }
            }
        }
    }

    internal sealed class MainWindow : Form
    {
        private const string NoProfile = "Профиль не выбран";
        private readonly ComboBox personalProfile = new ComboBox { Dock = DockStyle.Top, DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox workProfile = new ComboBox { Dock = DockStyle.Top, DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly TextBox workDomain = new TextBox { Dock = DockStyle.Top, AccessibleName = "Домен для направления «Работа»" };
        private readonly TextBox directDomain = new TextBox { Dock = DockStyle.Top, AccessibleName = "Домен для направления «Напрямую»" };
        private readonly Button toggleRouting = new Button { AutoSize = true, Text = "Включить маршрутизацию" };
        private readonly Button manageProfiles = new Button { AutoSize = true, Text = "Профили OpenVPN…" };
        private readonly Label status = new Label { AutoSize = true, Text = "Проверка службы Коммутатора…" };
        private readonly System.Windows.Forms.Timer poll = new System.Windows.Forms.Timer { Interval = 750 };
        private string phase = RoutingController.Off;
        private string commandError;
        private Task pollRequest = Task.FromResult(0);
        private bool serviceAvailable, actionPending, closeAfterStop;

        public MainWindow()
        {
            Text = "Коммутатор";
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Font;
            var layout = new TableLayoutPanel { AutoSize = true, ColumnCount = 1, Dock = DockStyle.Fill };
            layout.Controls.Add(new Label { AutoSize = true, Text = "Рабочий профиль OpenVPN (необязательно)" });
            layout.Controls.Add(workProfile);
            layout.Controls.Add(new Label { AutoSize = true, Text = "Домен для «Работы»" });
            layout.Controls.Add(workDomain);
            layout.Controls.Add(new Label { AutoSize = true, Text = "Личный профиль OpenVPN (остальные сайты)" });
            layout.Controls.Add(personalProfile);
            layout.Controls.Add(new Label { AutoSize = true, Text = "Домен для «Напрямую» (необязательно)" });
            layout.Controls.Add(directDomain);
            layout.Controls.Add(manageProfiles);
            layout.Controls.Add(toggleRouting);
            layout.Controls.Add(status);
            Controls.Add(layout);
            AcceptButton = toggleRouting;
            personalProfile.Items.Add(NoProfile);
            workProfile.Items.Add(NoProfile);
            personalProfile.SelectedIndex = workProfile.SelectedIndex = 0;
            personalProfile.SelectedIndexChanged += (sender, args) => RestoreControls();
            workProfile.SelectedIndexChanged += (sender, args) => RestoreControls();
            toggleRouting.Click += async (sender, args) => await ToggleAsync();
            manageProfiles.Click += async (sender, args) => await ManageProfilesAsync();
            poll.Tick += async (sender, args) => await PollAsync();
            Shown += async (sender, args) =>
            {
                poll.Start();
                await PollAsync();
            };
            RestoreControls();
        }

        private async Task ToggleAsync()
        {
            if (actionPending)
                return;
            string work = ProfileName(workProfile);
            var request = phase == RoutingController.Off
                ? new[] { "start", ProfileName(personalProfile), work, work.Length == 0 ? "" : workDomain.Text, directDomain.Text }
                : new[] { "stop" };
            actionPending = true;
            RestoreControls();
            try
            {
                await pollRequest;
                if (!IsDisposed && serviceAvailable)
                    await ExchangeAsync(request);
            }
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
                pollRequest = ExchangeAsync(stop ? "stop" : "status");
            }
            return pollRequest;
        }

        private async Task ExchangeAsync(params string[] request)
        {
            if (request[0] != "status")
                commandError = null;
            try
            {
                var response = await RoutingService.SendAsync(request);
                if (IsDisposed)
                    return;
                if (response.Length != 4)
                    throw new InvalidDataException();
                if (!serviceAvailable)
                    await LoadProfilesAsync();
                if (IsDisposed)
                    return;
                serviceAvailable = true;
                phase = response[0];
                string message = phase == RoutingController.Off && commandError != null ? commandError : response[1];
                if (response[2].Length != 0)
                    message += Environment.NewLine + "Личный VPN — " + response[2];
                if (response[3].Length != 0)
                    message += Environment.NewLine + "Рабочий VPN — " + response[3];
                status.Text = message;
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

        private async Task LoadProfilesAsync()
        {
            var profiles = await ProfileChoice.ListAsync();
            if (IsDisposed)
                return;
            foreach (var list in new[] { personalProfile, workProfile })
            {
                string selected = ProfileName(list);
                list.Items.Clear();
                list.Items.Add(NoProfile);
                int index = 0;
                foreach (var profile in profiles)
                {
                    int added = list.Items.Add(profile.Editable ? (object)profile : profile.Id);
                    if (profile.Id == selected)
                        index = added;
                }
                list.SelectedIndex = index;
            }
        }

        private async Task ManageProfilesAsync()
        {
            if (actionPending)
                return;
            actionPending = true;
            RestoreControls();
            try
            {
                await pollRequest;
                if (IsDisposed || !serviceAvailable || phase != RoutingController.Off)
                    return;
                using (var window = new ProfilesWindow())
                    window.ShowDialog(this);
                await LoadProfilesAsync();
            }
            catch (Exception error) { ProfilesWindow.ShowError(this, error); }
            finally
            {
                actionPending = false;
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

        private static string ProfileName(ComboBox selection)
        {
            if (selection.SelectedIndex <= 0)
                return "";
            var profile = selection.SelectedItem as ProfileChoice;
            return profile == null ? (string)selection.SelectedItem : profile.Id;
        }

        private void RestoreControls()
        {
            bool canEdit = serviceAvailable && !actionPending && phase == RoutingController.Off;
            personalProfile.Enabled = workProfile.Enabled = directDomain.Enabled = manageProfiles.Enabled = canEdit;
            workDomain.Enabled = canEdit && workProfile.SelectedIndex > 0;
            toggleRouting.Enabled = serviceAvailable && !actionPending && phase != RoutingController.Stopping &&
                (phase != RoutingController.Off || personalProfile.SelectedIndex > 0);
            switch (phase)
            {
                case RoutingController.Active:
                case RoutingController.Stopping:
                    toggleRouting.Text = "Выключить маршрутизацию";
                    break;
                case RoutingController.CleanupRequired:
                    toggleRouting.Text = "Повторить выключение";
                    break;
                default:
                    toggleRouting.Text = "Включить маршрутизацию";
                    break;
            }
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
            if (!args.Cancel && serviceAvailable && (phase != RoutingController.Off || actionPending))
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
