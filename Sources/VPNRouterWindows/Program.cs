using System;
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
                using (var service = new RoutingService())
                    ServiceBase.Run(service);
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length >= 1 && args[0] == "--desktop-client")
            {
                DesktopClient.Run(args.Length == 2 && args[1] == "--tray");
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
