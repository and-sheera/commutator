using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace Commutator
{
    internal sealed class WindowsTray : IDisposable
    {
        private readonly Icon icon;
        private readonly NotifyIcon notification;
        private readonly string activationEvent;
        private readonly ContextMenuStrip menu = new ContextMenuStrip();
        private readonly Queue<TrayCommand> commands = new Queue<TrayCommand>();
        private string currentStatus;
        private RoutingHealth currentHealth;
        private TrayDirection[] currentDirections = Array.Empty<TrayDirection>();
        private bool currentRunning, currentCanToggle;

        public WindowsTray()
        {
            activationEvent = Environment.GetEnvironmentVariable("COMMUTATOR_DESKTOP_ACTIVATION_EVENT")
                ?? @"Local\Commutator.Desktop.Activate";
            using (var stream = typeof(WindowsTray).Assembly.GetManifestResourceStream("Commutator.AppIcon.png"))
            using (var original = new Bitmap(stream))
            using (var bitmap = new Bitmap(original, SystemInformation.SmallIconSize))
            {
                IntPtr handle = bitmap.GetHicon();
                try { icon = (Icon)Icon.FromHandle(handle).Clone(); }
                finally { DestroyIcon(handle); }
            }
            notification = new NotifyIcon { Icon = icon, ContextMenuStrip = menu };
            notification.MouseClick += (sender, click) => { if (click.Button == MouseButtons.Left) OpenWindow(); };
            notification.BalloonTipClicked += (sender, args) => OpenWindow();
            Update("Подключение к службе…", RoutingHealth.Initial, false, false, Array.Empty<TrayDirection>());
            notification.Visible = true;
        }

        public void Update(string status, RoutingHealth health, bool running, bool canToggle, TrayDirection[] directions)
        {
            string tooltip = "Коммутатор · " + status;
            if (status == currentStatus && health == currentHealth && running == currentRunning &&
                canToggle == currentCanToggle && directions.SequenceEqual(currentDirections))
                return;
            // NotifyIcon on .NET Framework accepts at most 63 UTF-16 code units.
            notification.Text = tooltip.Length <= 63 ? tooltip : tooltip.Substring(0, char.IsHighSurrogate(tooltip[61]) ? 61 : 62) + "…";
            if (currentHealth != RoutingHealth.Initial)
            {
                bool changed = currentHealth != health && (health == RoutingHealth.Connected || health == RoutingHealth.Partial ||
                    health == RoutingHealth.Disconnected || health == RoutingHealth.Failed || health == RoutingHealth.Cleanup ||
                    health == RoutingHealth.Offline);
                var previous = currentDirections.ToDictionary(direction => direction.Id, StringComparer.Ordinal);
                var changedDirections = directions.Where(direction =>
                {
                    TrayDirection before;
                    return direction.Enabled && previous.TryGetValue(direction.Id, out before) &&
                        before.Enabled && before.Health != "" && direction.Health != "" && before.Health != direction.Health;
                }).ToArray();
                if (changed || changedDirections.Length != 0)
                    notification.ShowBalloonTip(5000, "Коммутатор",
                        changedDirections.Length == 1 ? changedDirections[0].Name + " · " + changedDirections[0].Detail : status,
                        health == RoutingHealth.Connected ? ToolTipIcon.Info : ToolTipIcon.Warning);
            }
            currentStatus = status;
            currentHealth = health;
            currentDirections = directions;
            currentRunning = running;
            currentCanToggle = canToggle;
            RebuildMenu();
        }

        private void RebuildMenu()
        {
            var oldItems = menu.Items.Cast<ToolStripItem>().ToArray();
            menu.Items.Clear();
            foreach (var item in oldItems)
                item.Dispose();
            menu.Items.Add(new ToolStripMenuItem("Открыть Коммутатор", null, (sender, args) => OpenWindow()));
            menu.Items.Add(new ToolStripMenuItem(currentStatus) { Enabled = false });
            menu.Items.Add(new ToolStripMenuItem(currentRunning ? "Выключить маршрутизацию" : "Включить маршрутизацию", null,
                (sender, args) => Enqueue("set_routing", "", !currentRunning)) { Enabled = currentCanToggle });
            if (currentDirections.Length != 0)
            {
                var submenu = new ToolStripMenuItem("Направления");
                foreach (var direction in currentDirections)
                    submenu.DropDownItems.Add(new ToolStripMenuItem(direction.Name + " · " + direction.Detail, null,
                        (sender, args) => Enqueue("set_direction", direction.Id, !direction.Enabled))
                    {
                        Checked = direction.Enabled,
                        Enabled = direction.CanToggle
                    });
                menu.Items.Add(submenu);
            }
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(new ToolStripMenuItem("О программе", null, (sender, args) => Enqueue("about")));
            menu.Items.Add(new ToolStripMenuItem("Выйти из приложения", null, (sender, args) => Enqueue("exit")));
        }

        private void OpenWindow()
        {
            EventWaitHandle activation;
            if (EventWaitHandle.TryOpenExisting(activationEvent, out activation))
                using (activation)
                    activation.Set();
        }

        private void Enqueue(string operation, string id = "", bool enabled = false)
        {
            if (commands.Count < RoutingDirections.MaxDirections)
                commands.Enqueue(new TrayCommand { op = operation, id = id, enabled = enabled });
        }

        public TrayCommand TakeAction()
        {
            return commands.Count == 0 ? null : commands.Dequeue();
        }

        public void Dispose()
        {
            notification.Dispose();
            menu.Dispose();
            icon.Dispose();
        }

        [DllImport("user32.dll")]
        private static extern bool DestroyIcon(IntPtr handle);

        public sealed class TrayCommand
        {
            public string op { get; set; }
            public string id { get; set; }
            public bool enabled { get; set; }
        }
    }

    internal struct TrayDirection : IEquatable<TrayDirection>
    {
        public string Id, Name, Detail, Health;
        public bool Enabled, CanToggle;

        public bool Equals(TrayDirection other)
        {
            return Id == other.Id && Name == other.Name && Detail == other.Detail && Health == other.Health &&
                Enabled == other.Enabled && CanToggle == other.CanToggle;
        }
    }
}
