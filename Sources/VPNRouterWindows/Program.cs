using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Commutator
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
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
        private readonly Button chooseProfile = new Button { AutoSize = true, Text = "Выбрать профиль OpenVPN…" };
        private readonly Button toggleRouting = new Button { AutoSize = true, Text = "Включить маршрутизацию", Enabled = false };
        private readonly Label selectedProfile = new Label { AutoSize = true, Text = "Профиль не выбран" };
        private readonly Button chooseWorkProfile = new Button { AutoSize = true, Text = "Выбрать рабочий профиль OpenVPN…" };
        private readonly Button clearWorkProfile = new Button { AutoSize = true, Text = "Убрать рабочий профиль", Enabled = false };
        private readonly Label selectedWorkProfile = new Label { AutoSize = true, Text = "Профиль не выбран" };
        private readonly Label status = new Label { AutoSize = true, Text = "Маршрутизация выключена" };
        private readonly TextBox workDomain = new TextBox { Dock = DockStyle.Top, AccessibleName = "Домен для направления «Работа»", Enabled = false };
        private readonly TextBox directDomain = new TextBox { Dock = DockStyle.Top, AccessibleName = "Домен для направления «Напрямую»" };
        private string profile, workProfile;
        private CancellationTokenSource session;
        private Func<Task> retryCleanup;
        private bool closeAfterStop;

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
            layout.Controls.Add(new Label { AutoSize = true, Text = "Работа" });
            layout.Controls.Add(chooseWorkProfile);
            layout.Controls.Add(selectedWorkProfile);
            layout.Controls.Add(clearWorkProfile);
            layout.Controls.Add(new Label { AutoSize = true, Text = "Домен для «Работы»" });
            layout.Controls.Add(workDomain);
            layout.Controls.Add(new Label { AutoSize = true, Text = "Личный IPv4-трафик (остальные сайты)" });
            layout.Controls.Add(chooseProfile);
            layout.Controls.Add(selectedProfile);
            layout.Controls.Add(new Label { AutoSize = true, Text = "Домен для «Напрямую» (необязательно)" });
            layout.Controls.Add(directDomain);
            layout.Controls.Add(toggleRouting);
            layout.Controls.Add(status);
            Controls.Add(layout);
            AcceptButton = toggleRouting;
            chooseProfile.Click += ChooseProfile;
            chooseWorkProfile.Click += ChooseProfile;
            clearWorkProfile.Click += (sender, args) =>
            {
                workProfile = null;
                selectedWorkProfile.Text = "Профиль не выбран";
                RestoreControls();
            };
            toggleRouting.Click += ToggleRouting;
        }

        private void ChooseProfile(object sender, EventArgs args)
        {
            using (var dialog = new OpenFileDialog
            {
                Title = "Выберите доверенный тестовый профиль OpenVPN",
                Filter = "Профили OpenVPN (*.ovpn)|*.ovpn",
                CheckFileExists = true,
                RestoreDirectory = true
            })
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                if (sender == chooseWorkProfile)
                {
                    workProfile = dialog.FileName;
                    selectedWorkProfile.Text = Path.GetFileName(workProfile);
                }
                else
                {
                    profile = dialog.FileName;
                    selectedProfile.Text = Path.GetFileName(profile);
                }
                RestoreControls();
            }
        }

        private async void ToggleRouting(object sender, EventArgs args)
        {
            if (retryCleanup != null)
            {
                await RetryCleanupAsync();
                return;
            }

            if (session != null)
            {
                StopRouting();
                return;
            }

            string domain, work = "";
            TextBox domainField = workProfile == null ? directDomain : workDomain;
            try
            {
                if (workProfile != null)
                {
                    work = DomainRules.Normalize(workDomain.Text);
                    if (work.Length == 0)
                        throw new OpenVpnSessionException("Укажите домен для «Работы».");
                    if (string.Equals(profile, workProfile, StringComparison.OrdinalIgnoreCase))
                        throw new OpenVpnSessionException("Выберите отдельные профили для «Работы» и «Личного».");
                }
                domainField = directDomain;
                domain = DomainRules.Normalize(directDomain.Text);
            }
            catch (OpenVpnSessionException error)
            {
                status.Text = error.Message;
                domainField.Focus();
                return;
            }

            session = new CancellationTokenSource();
            EnableSettings(false);
            toggleRouting.Text = "Выключить маршрутизацию";
            status.Text = "Подключение к OpenVPN…";
            bool stoppedCleanly = false;
            try
            {
                Action<string> showStatus = message => status.Text = message;
                if (workProfile != null)
                    await OpenVpnSession.RunWithWorkAsync(profile, workProfile, work, domain, session.Token, showStatus);
                else if (domain.Length == 0)
                    await OpenVpnSession.RunAsync(profile, session.Token, showStatus);
                else
                    await OpenVpnSession.RunWithDirectDomainAsync(profile, domain, session.Token, showStatus);
                status.Text = "Маршрутизация выключена";
                stoppedCleanly = true;
            }
            catch (OpenVpnSessionException error)
            {
                status.Text = error.Message;
                retryCleanup = error.RetryCleanup;
            }
            catch (TimeoutException)
            {
                status.Text = "Служба OpenVPN не ответила. Проверьте, что она запущена.";
            }
            catch (Exception error)
            {
                status.Text = "Ошибка Windows при работе с OpenVPN (0x" + error.HResult.ToString("X8") + ").";
            }
            finally
            {
                session.Dispose();
                session = null;
                RestoreControls();
                bool shouldClose = closeAfterStop && stoppedCleanly;
                closeAfterStop = false;
                if (shouldClose)
                    Close();
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs args)
        {
            base.OnFormClosing(args);
            if (session != null)
            {
                args.Cancel = true;
                closeAfterStop = true;
                StopRouting();
            }
            else if (retryCleanup != null)
            {
                args.Cancel = true;
                closeAfterStop = true;
                if (toggleRouting.Enabled)
                    BeginInvoke(new Action(toggleRouting.PerformClick));
            }
        }

        private async Task RetryCleanupAsync()
        {
            toggleRouting.Enabled = false;
            status.Text = "Выключение маршрутизации…";
            try
            {
                await retryCleanup();
                retryCleanup = null;
                status.Text = "Маршрутизация выключена";
            }
            catch (OpenVpnSessionException error)
            {
                status.Text = error.Message;
            }
            catch (Exception error)
            {
                status.Text = "Ошибка Windows при восстановлении DNS и маршрутов (0x" + error.HResult.ToString("X8") + ").";
            }
            finally
            {
                RestoreControls();
                if (closeAfterStop && retryCleanup == null)
                    Close();
            }
        }

        private void RestoreControls()
        {
            bool cleanupPending = retryCleanup != null;
            EnableSettings(!cleanupPending);
            toggleRouting.Enabled = cleanupPending || profile != null;
            toggleRouting.Text = cleanupPending ? "Повторить выключение" : "Включить маршрутизацию";
        }

        private void EnableSettings(bool enabled)
        {
            chooseProfile.Enabled = enabled;
            chooseWorkProfile.Enabled = enabled;
            clearWorkProfile.Enabled = enabled && workProfile != null;
            workDomain.Enabled = enabled && workProfile != null;
            directDomain.Enabled = enabled;
        }

        private void StopRouting()
        {
            toggleRouting.Enabled = false;
            status.Text = "Выключение маршрутизации…";
            session.Cancel();
        }
    }
}
