using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace CommutatorInstaller
{
    internal static class Program
    {
        private const string Title = "Установка Коммутатора";

        [STAThread]
        private static int Main(string[] arguments)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    bool administrator = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                    if (arguments.Length == 2 && arguments[0] == "--install" && administrator)
                        return Run(new SecurityIdentifier(arguments[1]), true, true);
                    Version updateVersion;
                    if (arguments.Length == 4 && arguments[0] == "--update" && administrator &&
                        Version.TryParse(arguments[2], out updateVersion) &&
                        updateVersion == Assembly.GetExecutingAssembly().GetName().Version &&
                        (arguments[3] == "resume" || arguments[3] == "off"))
                        return Run(new SecurityIdentifier(arguments[1]), true, true, updateVersion, arguments[3] == "resume");
                    if (arguments.Length != 0)
                        throw new InvalidOperationException("Запустите установщик обычным способом.");
                    return Run(identity.User, administrator, false);
                }
            }
            catch (Exception error)
            {
                MessageBox.Show(error.Message, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }

        private static int Run(SecurityIdentifier operatorSid, bool administrator, bool confirmed,
            Version updateVersion = null, bool resumeRouting = false)
        {
            string account = operatorSid.Translate(typeof(NTAccount)).Value;
            using (var window = new Form
            {
                Text = Title, StartPosition = FormStartPosition.CenterScreen, FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false, MinimizeBox = false, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Font = SystemFonts.MessageBoxFont
            })
            using (var layout = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(20) })
            using (var description = new Label
            {
                Text = (updateVersion == null ? "Коммутатор установит VPN-движки и драйверы." :
                    "Коммутатор обновит окно и системную службу.") + "\r\nОператор: " + account, AutoSize = true
            })
            using (var status = new Label { AutoSize = true })
            using (var progress = new ProgressBar { Width = 400, Style = ProgressBarStyle.Marquee, Visible = false })
            using (var install = new Button { Text = "Установить", AutoSize = true })
            using (var cancel = new Button { Text = "Отмена", AutoSize = true })
            using (var buttons = new FlowLayoutPanel { AutoSize = true })
            {
                int exitCode = 0;
                bool installing = false;
                window.SuspendLayout();
                buttons.Controls.Add(install);
                buttons.Controls.Add(cancel);
                layout.Controls.Add(description);
                layout.Controls.Add(status);
                layout.Controls.Add(progress);
                layout.Controls.Add(buttons);
                window.Controls.Add(layout);
                window.AcceptButton = install;
                window.CancelButton = cancel;
                cancel.Click += (sender, args) => window.Close();
                window.FormClosing += (sender, args) => { if (installing) args.Cancel = true; };

                install.Click += async (sender, args) =>
                {
                    if (!administrator)
                    {
                        try
                        {
                            using (Process.Start(new ProcessStartInfo(Application.ExecutablePath, "--install " + operatorSid.Value)
                            { UseShellExecute = true, Verb = "runas" })) { }
                            window.Close();
                        }
                        catch (Win32Exception error)
                        {
                            if (error.NativeErrorCode != 1223)
                                MessageBox.Show(window, error.Message, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                        }
                        return;
                    }

                    installing = true;
                    install.Enabled = cancel.Enabled = false;
                    progress.Visible = true;
                    status.Text = "Подготовка пакета…";
                    var reporter = new Progress<string>(message => status.Text = message);
                    try
                    {
                        exitCode = await Task.Run(() => Install(operatorSid, reporter, updateVersion, resumeRouting));
                    }
                    catch (Exception error)
                    {
                        exitCode = 1;
                        string recovery = updateVersion == null ? "" : "\r\nОткройте «Коммутатор» из меню «Пуск».";
                        MessageBox.Show(window, error.Message + recovery, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                    finally
                    {
                        installing = false;
                        progress.Visible = false;
                    }
                    if (exitCode == 0 || exitCode == 3010)
                    {
                        string next = exitCode == 3010 ? "Перезагрузите компьютер. Затем откройте" : "Откройте";
                        string result = updateVersion == null ? "Коммутатор установлен. " : "Коммутатор обновлён. ";
                        MessageBox.Show(window, result + next + " «Коммутатор» из меню «Пуск».",
                            Title, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    window.Close();
                };
                if (confirmed)
                    window.Shown += (sender, args) => install.PerformClick();
                window.AutoScaleDimensions = new SizeF(96, 96);
                window.AutoScaleMode = AutoScaleMode.Dpi;
                window.ResumeLayout(true);
                Application.Run(window);
                return exitCode;
            }
        }

        private static int Install(SecurityIdentifier operatorSid, IProgress<string> progress, Version updateVersion, bool resumeRouting)
        {
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string staging = Path.Combine(programFiles, "Commutator-Setup-" + Guid.NewGuid().ToString("N"));
            var permissions = new DirectorySecurity();
            permissions.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
            var assembly = Assembly.GetExecutingAssembly();
            string[] resources = assembly.GetManifestResourceNames();
            Directory.CreateDirectory(staging, permissions);
            try
            {
                foreach (string resource in resources)
                {
                    if (Path.GetFileName(resource) != resource)
                        throw new InvalidDataException("Пакет содержит недопустимое имя файла.");
                    using (Stream input = assembly.GetManifestResourceStream(resource))
                    using (var output = new FileStream(Path.Combine(staging, resource), FileMode.CreateNew, FileAccess.Write))
                        input.CopyTo(output);
                }
                string powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
                string script = Path.Combine(staging, "windows-package.ps1");
                string arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" +
                    script + "\" -Install -OperatorSid " + operatorSid.Value + " -PublisherSource \"" + assembly.Location + "\"";
                if (updateVersion != null)
                    arguments += " -UpdateVersion " + updateVersion.ToString(4) + (resumeRouting ? " -ResumeRouting" : "");
                var start = new ProcessStartInfo(powershell, arguments)
                {
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8, WorkingDirectory = staging
                };
                using (var process = Process.Start(start))
                {
                    process.OutputDataReceived += (sender, args) =>
                    {
                        if (!String.IsNullOrWhiteSpace(args.Data))
                            progress.Report(args.Data);
                    };
                    process.BeginOutputReadLine();
                    Task<string> errors = process.StandardError.ReadToEndAsync();
                    process.WaitForExit();
                    if (process.ExitCode != 0 && process.ExitCode != 3010)
                    {
                        string message = errors.GetAwaiter().GetResult().Trim();
                        throw new InvalidOperationException(message.Length > 0 ? message : "Установка завершилась ошибкой.");
                    }
                    return process.ExitCode;
                }
            }
            finally
            {
                // Update keeps its backups only if restoration itself failed.
                if (!File.Exists(Path.Combine(staging, "KeepRollback")))
                {
                    foreach (string file in Directory.EnumerateFiles(staging))
                        File.Delete(file);
                    Directory.Delete(staging);
                }
            }
        }
    }
}
