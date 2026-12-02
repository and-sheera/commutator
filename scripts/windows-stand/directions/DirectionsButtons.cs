using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class DirectionsButtons
{
    private static Form window;
    private static string report, runId;
    private static readonly string Install = @"C:\Program Files\Commutator";

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--check-host")
            return File.Exists(PowerShellPath()) ? 0 : 1;
        if (args.Length != 2 || (args[1] != "window" && args[1] != "restore"))
            return 2;
        runId = args[0];
        report = Path.Combine(Install, "Checks", "evidence", "directions-" + runId + "-" + args[1] + ".txt");
        using (var identity = WindowsIdentity.GetCurrent())
            if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("Run the window as the standard test operator.");
        Application.EnableVisualStyles();
        var assembly = Assembly.LoadFrom(Path.Combine(Install, "Commutator.exe"));
        window = (Form)Activator.CreateInstance(assembly.GetType("Commutator.MainWindow", true), true);
        int result = 1;
        window.Shown += async (sender, eventArgs) =>
        {
            try
            {
                await Wait(() => Control<Button>("add").Enabled, "load directions");
                if (args[1] == "restore")
                    VerifySaved();
                else
                    await ExerciseAsync();
                result = 0;
            }
            catch (Exception error) { Log(error.ToString()); }
            if (result != 0)
            {
                try { LogDiagnostics(await ReadDiagnosticsAsync(assembly)); }
                catch (Exception diagnosticError) { Log("Could not read DNS diagnostics: " + diagnosticError.GetType().Name); }
            }
            var toggle = Control<Button>("toggleRouting");
            if (toggle.Enabled && (toggle.Text.Contains("Выключить") || toggle.Text.Contains("Повторить")))
            {
                toggle.PerformClick();
                try { await Wait(() => toggle.Text == "Включить маршрутизацию" && Pids().Length == 0, "stop"); }
                catch (Exception error) { Log(error.ToString()); result = 1; }
            }
            if (result == 0)
            {
                Log("PASS");
                window.Close();
            }
            else
                window.Dispose();
        };
        Application.Run(window);
        return result;
    }

    private static async Task ExerciseAsync()
    {
        var list = Control<ListBox>("list");
        while (list.Items.Count != 0)
        {
            list.SelectedIndex = 0;
            Control<Button>("remove").PerformClick();
        }
        Add("Personal test", "directions-0.ovpn", "");
        Add("Work test", "directions-1.ovpn", "work.direct.commutator.test");
        Add("Third test", "directions-2.ovpn", "third.commutator.test");
        await Apply();
        Control<Button>("toggleRouting").PerformClick();
        await WaitForRouting();
        var before = Pids();
        if (before.Length != 3)
            throw new InvalidOperationException("Expected 3 processes.");
        Log("Three active: " + string.Join(",", before));
        await Task.Run(() =>
        {
            Probe("initial-personal", "site.commutator.test", "198.51.100.20");
            Probe("vpn-fallback", "direct.commutator.test", "198.51.100.21");
            Probe("initial-work", "work.direct.commutator.test", "198.51.100.22");
            Probe("initial-third", "third.commutator.test", "198.51.100.23");
        });
        await Task.Run(() =>
        {
            string host = "conflict-third-" + runId + ".third.commutator.test";
            string command = "try { Resolve-DnsName -DnsOnly -Type A " + host + " -ErrorAction Stop | Out-Null; exit 2 } " +
                "catch { if ($_.FullyQualifiedErrorId -like 'RCODE_SERVER_FAILURE,*') { exit 0 }; throw }";
            Run(PowerShellPath(), "-NoProfile -Command \"" + command + "\"", 12000);
        });
        var diagnostics = await ReadDiagnosticsAsync(window.GetType().Assembly);
        if (!diagnostics.Any(entry => entry.StartsWith("AddressConflict interface=", StringComparison.Ordinal)) ||
            !diagnostics.Any(entry => entry.StartsWith("AnswerRejected interface=", StringComparison.Ordinal)))
            throw new InvalidOperationException("The refused DNS answer did not report its cause.");
        LogDiagnostics(diagnostics);

        Add("Shared test", "directions-2.ovpn", "shared.third.commutator.test");
        await Apply();
        await Task.Delay(1500);
        if (!Pids().SequenceEqual(before))
            throw new InvalidOperationException("Sharing third profile changed the process list.");
        Log("Shared third profile: " + string.Join(",", Pids()));
        Control<Button>("remove").PerformClick();
        await Apply();

        list.SelectedIndex = 2;
        Control<CheckBox>("enabled").Checked = false;
        await Apply();
        await Wait(() => Pids().Length == 2, "third stopped");
        var retained = Pids();
        if (retained.Except(before).Any())
            throw new InvalidOperationException("An unchanged process restarted.");
        Log("Retained after disabling third: " + string.Join(",", retained));
        await Task.Run(() =>
        {
            Probe("retained-personal", "site.commutator.test", "198.51.100.20");
            Probe("retained-work", "work.direct.commutator.test", "198.51.100.22");
        });
        Control<CheckBox>("enabled").Checked = true;
        await Apply();
        await Wait(() => Pids().Length == 3 && Control<Label>("directionStatus").Text == "Подключён", "third reconnected");
        await WaitForRouting();
        if (Pids().Length != 3 || retained.Except(Pids()).Any())
            throw new InvalidOperationException("Re-enabling third changed another process.");
        var reenabled = Pids();
        Log("Re-enabled: " + string.Join(",", reenabled));

        Add("Direct test", null, "");
        Control<RadioButton>("fallback").PerformClick();
        Control<Button>("up").PerformClick();
        await Apply();
        await WaitForRouting();
        await Task.Delay(1500);
        await Task.Run(() => Probe("direct-fallback", "direct.commutator.test", "198.51.100.21"));
        if (!Pids().SequenceEqual(reenabled))
            throw new InvalidOperationException("Changing the fallback restarted a VPN.");
        VerifySaved();
    }

    private static void VerifySaved()
    {
        var list = Control<ListBox>("list");
        if (list.Items.Count != 4 || !list.Items[0].ToString().StartsWith("Personal test") ||
            !list.Items[1].ToString().StartsWith("Work test") ||
            !list.Items[2].ToString().StartsWith("Direct test") ||
            !list.Items[2].ToString().Contains("Остальной трафик") ||
            !list.Items[3].ToString().StartsWith("Third test") || list.Items.Cast<object>().Any(item => item.ToString().Contains("Выключено")))
            throw new InvalidOperationException("Saved directions, order, enabled flags or fallback differ.");
        var profiles = new[] { "directions-0.ovpn", "directions-1.ovpn", "Прямой выход", "directions-2.ovpn" };
        var domains = new[] { "", "work.direct.commutator.test", "", "third.commutator.test" };
        for (int i = 0; i < profiles.Length; i++)
        {
            list.SelectedIndex = i;
            if (Control<ComboBox>("profile").SelectedItem.ToString() != profiles[i] ||
                Control<TextBox>("domain").Text != domains[i])
                throw new InvalidOperationException("Saved profile or domain differs at direction " + i);
        }
        Log("Saved names, order, enabled flags, profiles, domains and fallback verified");
    }

    private static void Add(string displayName, string selected, string rule)
    {
        Control<Button>("add").PerformClick();
        Control<TextBox>("name").Text = displayName;
        var profiles = Control<ComboBox>("profile");
        profiles.SelectedIndex = selected == null ? 1 : profiles.FindStringExact(selected);
        if (profiles.SelectedIndex < 1)
            throw new InvalidOperationException("Fixture profile missing: " + selected);
        Control<TextBox>("domain").Text = rule;
        Control<CheckBox>("enabled").Checked = true;
    }

    private static async Task Apply()
    {
        var button = Control<Button>("apply");
        if (!button.Enabled)
            throw new InvalidOperationException("Apply is disabled.");
        button.PerformClick();
        await Wait(() => Control<Button>("add").Enabled && !button.Enabled, "settings applied");
    }

    private static Task WaitForRouting()
    {
        return Wait(() => Control<Label>("status").Text == "Маршрутизация IPv4 включена", "routing ready");
    }

    private static async Task Wait(Func<bool> ready, string action)
    {
        var timer = Stopwatch.StartNew();
        while (!ready())
        {
            if (timer.Elapsed > TimeSpan.FromSeconds(60))
                throw new TimeoutException(action + ": " + Control<Label>("status").Text + " / " + Control<Label>("directionStatus").Text);
            await Task.Delay(150);
        }
    }

    private static T Control<T>(string field) where T : Control
    {
        return (T)window.GetType().GetField(field, BindingFlags.NonPublic | BindingFlags.Instance).GetValue(window);
    }

    private static int[] Pids()
    {
        return Process.GetProcessesByName("openvpn").Select(process => { using (process) return process.Id; }).OrderBy(pid => pid).ToArray();
    }

    private static void Probe(string label, string domain, string ip)
    {
        string host = label + "-" + runId + "." + domain;
        string result = Run(PowerShellPath(), "-NoProfile -Command \"(Resolve-DnsName -DnsOnly -Type A " + host +
            " -ErrorAction Stop).IPAddress\"", 12000);
        if (result.Trim() != ip)
            throw new InvalidOperationException("Unexpected system DNS for " + host + ": " + result);
        string curl = Path.Combine(Install, "Checks", "stand-curl.exe");
        string ca = Path.Combine(Install, "Checks", "ca.crt");
        string text = Run(curl, "--noproxy * --connect-timeout 4 --max-time 8 -4 --cacert \"" + ca + "\" https://" + host + "/", 12000);
        if (!text.Contains("commutator-stand"))
            throw new InvalidOperationException("HTTPS response differs for " + host + ": " + text);
        Log(host + " DNS " + result.Trim() + " HTTPS OK");
    }

    private static string PowerShellPath()
    {
        return Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
    }

    private static async Task<string[]> ReadDiagnosticsAsync(Assembly assembly)
    {
        var send = assembly.GetType("Commutator.RoutingService", true).GetMethod("SendAsync");
        var result = await (Task<string[]>)send.Invoke(null, new object[] { new[] { "directions.dns-diagnostics" } });
        if (result.Length == 0 || result[0] != "dns-diagnostics")
            throw new InvalidDataException("Unexpected DNS diagnostics response.");
        return result.Skip(1).ToArray();
    }

    private static void LogDiagnostics(string[] diagnostics)
    {
        foreach (var entry in diagnostics)
            Log("DNS diagnostic: " + entry);
    }

    private static string Run(string path, string arguments, int timeout)
    {
        var options = new ProcessStartInfo(path, arguments) { CreateNoWindow = true, UseShellExecute = false,
            RedirectStandardOutput = true, RedirectStandardError = true };
        using (var process = Process.Start(options))
        {
            if (!process.WaitForExit(timeout))
            {
                process.Kill();
                throw new TimeoutException(path);
            }
            string text = process.StandardOutput.ReadToEnd();
            if (process.ExitCode != 0)
                throw new InvalidOperationException(path + ": " + process.StandardError.ReadToEnd());
            return text;
        }
    }

    private static void Log(string text)
    {
        File.AppendAllText(report, text + Environment.NewLine);
    }
}
