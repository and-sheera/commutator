using System;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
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
                using (RoutingService.OwnNetwork(RoutingService.Catalog))
                using (var service = new RoutingService())
                    ServiceBase.Run(service);
                return;
            }
            if (args.Length == 1 && args[0] == "--recover-network")
            {
                Environment.ExitCode = 1;
                try
                {
                    using (var identity = WindowsIdentity.GetCurrent())
                        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return;
                    RoutingService.RecoverNetwork();
                    Environment.ExitCode = 0;
                }
                catch (Exception) { /* The maintenance script checks the exit code and keeps the installation. */ }
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length >= 1 && args[0] == "--desktop-client")
            {
                int parentId;
                if (args.Length == 1)
                    DesktopClient.Run();
                else if (args.Length == 3 && args[1] == "--parent" && Int32.TryParse(args[2], out parentId) && parentId > 0)
                    DesktopClient.Run(parentId);
                return;
            }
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

}
