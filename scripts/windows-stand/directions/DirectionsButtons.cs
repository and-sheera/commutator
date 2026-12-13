using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class DirectionsButtons
{
    private static Form window;
    private static string report, runId;
    private static int nextHttpsPort = 41000;
    private static readonly string Install = @"C:\Program Files\Commutator";
    private const string WorkRules = "work.direct.commutator.test\r\n198.51.100.24/29\r\n198.51.100.35";
    private const string ThirdRules = "third.commutator.test\r\n198.51.100.24/30";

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
                try
                {
                    Log(Run(PowerShellPath(), "-NoProfile -Command \"Get-NetIPAddress -AddressFamily IPv4 | Out-String; " +
                        "Get-NetRoute -AddressFamily IPv4 | Select-Object ifIndex,DestinationPrefix,NextHop,RouteMetric | Format-Table | Out-String\"", 12000));
                }
                catch (Exception diagnosticError) { Log("Could not read route state: " + diagnosticError.GetType().Name); }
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
                if (args[1] == "window")
                    try { await Task.Run(() => ProbeIPv6("after", true)); }
                    catch (Exception error) { Log(error.ToString()); result = 1; }
            }
            if (result == 0)
            {
                Log("PASS");
                window.Close();
            }
            else
            {
                Log("FAIL");
                window.Dispose();
            }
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
        Add("Work test", "directions-1.ovpn", WorkRules);
        Add("Third test", "directions-2.ovpn", ThirdRules);
        await Apply();
        await Task.Run(() => ProbeIPv6("before", true));
        Control<Button>("toggleRouting").PerformClick();
        await WaitForRouting();
        var before = Pids();
        if (before.Length != 3)
            throw new InvalidOperationException("Expected 3 processes.");
        Log("Three active: " + string.Join(",", before));
        await Task.Run(() =>
        {
            Probe("initial-personal", "site.commutator.test", "198.51.100.20", "personal");
            Probe("vpn-fallback", "direct.commutator.test", "198.51.100.21", "personal");
            Probe("initial-work", "work.direct.commutator.test", "198.51.100.22", "work");
            Probe("known-alias", "work.direct.commutator.test", "198.51.100.36", "work");
            Probe("initial-third", "third.commutator.test", "198.51.100.23", "third");
            ProbePinned("pushed-ip", "198.51.100.33", "work");
            Probe("pushed", "server.commutator.test", "198.51.100.33", "work");
            ProbePinned("profile", "198.51.100.34", "work");
            ProbePinned("overlap-work", "198.51.100.25", "work");
        });
        var reported = await SendAsync(window.GetType().Assembly, "directions.server-rules", "directions-1.ovpn");
        if (!new[] { "server.commutator.test", "198.51.100.33", "198.51.100.34" }.All(reported.Contains))
            throw new InvalidOperationException("The window could not retrieve the pushed domain and both OpenVPN routes.");

        list.SelectedIndex = 2;
        Control<TextBox>("rules").AppendText("\r\ndirect.commutator.test");
        await Apply();
        await Task.Run(() => Probe("overlapping-suffix", "work.direct.commutator.test", "198.51.100.22", "work"));
        var knownAge = Stopwatch.StartNew();
        Control<TextBox>("rules").Text = ThirdRules;
        await Apply();
        using (var socket = new TcpClient())
        {
            socket.ReceiveTimeout = 3500;
            socket.SendTimeout = 3500;
            await socket.ConnectAsync("198.51.100.25", 8443);
            await Task.Run(() => CheckEcho(socket, true));
            Control<Button>("up").PerformClick();
            await Apply();
            await Task.Run(() => CheckEcho(socket, false));
        }
        await Task.Run(() => ProbePinned("overlap-third", "198.51.100.25", "third"));
        Control<Button>("down").PerformClick();
        await Apply();
        list.SelectedIndex = 1;
        Control<TextBox>("rules").AppendText("\r\n198.51.100.21");
        await Apply();
        await Task.Run(() => ProbePinned("new-work-rule", "198.51.100.21", "work"));
        Control<TextBox>("rules").Text = WorkRules;
        await Apply();
        await Task.Run(() =>
        {
            // Refresh the first claim immediately before the conflicting answer, regardless of UI latency.
            Probe("shared-first", "site.commutator.test", "198.51.100.20", "personal");
            ProbeBlockedDns("conflict-third", "third.commutator.test");
            ProbePinned("conflict-address", "198.51.100.20", "blocked");
            ProbeBlockedDns("conflict-personal", "site.commutator.test");
        });
        var sharedAge = Stopwatch.StartNew();
        await Task.Run(() => ProbeIPv6("active", false));

        var untilKnownExpires = TimeSpan.FromSeconds(75) - knownAge.Elapsed;
        if (untilKnownExpires > TimeSpan.Zero)
            await Task.Delay(untilKnownExpires);
        Log("PAUSE WORK VPN");
        await Wait(() => Control<Label>("directionStatus").Text.Contains("Трафик заблокирован"), "work VPN outage");
        await Task.Run(() =>
        {
            ProbeBlockedDns("blocked", "work.direct.commutator.test");
            ProbePinned("blocked-known", "198.51.100.22", "blocked");
            ProbePinned("blocked-IP-rule", "198.51.100.35", "blocked");
            Probe("during-outage", "third.commutator.test", "198.51.100.23", "third");
            // Keep the new live claim separate from the work address used for the fallback test.
            ProbePinned("expired-alias", "198.51.100.36", "blocked");
            ProbeBlockedDns("outage-alias", "third.commutator.test");
            ProbePinned("outage-alias-address", "198.51.100.36", "blocked");
            ProbeIPv6("blocked", false);
        });
        Control<CheckBox>("blockWhenDown").Checked = false;
        await Apply();
        await Wait(() => Control<Label>("directionStatus").Text.Contains("Прямой выход"), "direct path during outage");
        await Task.Run(() =>
        {
            Probe("direct-on-outage", "work.direct.commutator.test", "198.51.100.22", "outer");
            ProbePinned("direct-IP-rule", "198.51.100.35", "outer");
        });
        Control<CheckBox>("blockWhenDown").Checked = true;
        await Apply();
        Log("RESUME WORK VPN");
        await WaitForRouting();
        await Task.Run(() =>
        {
            Probe("reconnected", "work.direct.commutator.test", "198.51.100.22", "work");
            Probe("restored-alias", "third.commutator.test", "198.51.100.36", "third");
            ProbePinned("restored-IP-rule", "198.51.100.35", "work");
        });
        var remaining = TimeSpan.FromSeconds(75) - sharedAge.Elapsed;
        if (remaining > TimeSpan.Zero)
            await Task.Delay(remaining);
        await Task.Run(() => Probe("expired-shared", "site.commutator.test", "198.51.100.20", "personal"));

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
            Probe("retained-personal", "site.commutator.test", "198.51.100.20", "personal");
            Probe("retained-work", "work.direct.commutator.test", "198.51.100.22", "work");
        });
        Control<CheckBox>("enabled").Checked = true;
        await Apply();
        await Wait(() => Pids().Length == 3 && Control<Label>("directionStatus").Text == "Подключён", "third reconnected");
        await WaitForRouting();
        if (Pids().Length != 3 || retained.Except(Pids()).Any())
            throw new InvalidOperationException("Re-enabling third changed another process.");
        var reenabled = Pids();
        Log("Re-enabled: " + string.Join(",", reenabled));

        Add("Direct test", null, "direct.commutator.test");
        await Apply();
        await WaitForRouting();
        if (!list.Items[0].ToString().Contains("Остальной трафик"))
            throw new InvalidOperationException("Expected the personal VPN to carry the remaining traffic.");
        await Task.Run(() =>
        {
            Probe("gateway-direct", "direct.commutator.test", "198.51.100.21", "outer");
            Probe("gateway-work", "work.direct.commutator.test", "198.51.100.22", "work");
            Probe("gateway-rest", "site.commutator.test", "198.51.100.20", "personal");
        });
        Control<TextBox>("rules").Clear();
        Control<RadioButton>("fallback").PerformClick();
        Control<Button>("up").PerformClick();
        await Apply();
        await WaitForRouting();
        await Task.Delay(1500);
        await Task.Run(() => Probe("direct-fallback", "direct.commutator.test", "198.51.100.21", "outer"));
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
        var domains = new[] { "", WorkRules, "", ThirdRules };
        for (int i = 0; i < profiles.Length; i++)
        {
            list.SelectedIndex = i;
            if (Control<ComboBox>("profile").SelectedItem.ToString() != profiles[i] ||
                Control<TextBox>("rules").Text != domains[i])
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
        Control<TextBox>("rules").Text = rule;
        Control<CheckBox>("enabled").Checked = true;
    }

    private static async Task Apply()
    {
        var button = Control<Button>("apply");
        if (!button.Enabled)
            throw new InvalidOperationException("Apply is disabled.");
        button.PerformClick();
        await Wait(() => Control<Button>("add").Enabled && !button.Enabled &&
            Control<Label>("status").Text != "Применение настроек…", "settings applied");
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
            if (timer.Elapsed > TimeSpan.FromSeconds(90))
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

    private static void Probe(string label, string domain, string ip, string expectedInterface)
    {
        string host = label + "-" + runId + "." + domain;
        string result = Run(PowerShellPath(), "-NoProfile -Command \"(Resolve-DnsName -DnsOnly -Type A " + host +
            " -ErrorAction Stop).IPAddress\"", 12000);
        if (result.Trim() != ip)
            throw new InvalidOperationException("Unexpected system DNS for " + host + ": " + result);
        ProbeHttps(host, "-4", expectedInterface);
        Log(host + " DNS " + result.Trim() + " HTTPS OK");
    }

    private static void ProbePinned(string label, string address, string expectedInterface)
    {
        string host = label + "-" + runId + ".site.commutator.test";
        ProbeHttps(host, "-4 --resolve " + host + ":443:" + address, expectedInterface);
    }

    private static void CheckEcho(TcpClient socket, bool allowed)
    {
        byte[] payload = Encoding.ASCII.GetBytes("commutator\n");
        var stream = socket.GetStream();
        bool echoed = false;
        try
        {
            stream.Write(payload, 0, payload.Length);
            echoed = stream.ReadByte() == payload[0];
            // Drain the first reply before sending again on the same connection.
            if (echoed)
                for (int i = 1; i < payload.Length; i++)
                    if (stream.ReadByte() != payload[i])
                        throw new InvalidDataException("Unexpected echo payload.");
        }
        catch (IOException)
        {
            if (allowed)
                throw;
        }
        if (echoed != allowed)
            throw new InvalidOperationException("The established TCP connection did not follow the updated routing policy.");
        Log(allowed ? "Established TCP before priority change" : "Established TCP blocked after priority change");
    }

    private static void ProbeBlockedDns(string label, string domain)
    {
        string host = label + "-" + runId + "." + domain;
        string command = "try { Resolve-DnsName -DnsOnly -Type A " + host + " -ErrorAction Stop | Out-Null; exit 2 } " +
            "catch { if ($_.FullyQualifiedErrorId -like 'RCODE_SERVER_FAILURE,*') { exit 0 }; throw }";
        Run(PowerShellPath(), "-NoProfile -Command \"" + command + "\"", 12000);
        Log(host + " DNS SERVFAIL");
    }

    // While routing runs, DNS reaches only the service's proxy, so a direct query is refused even
    // when IPv6 itself goes out directly with the rest of the traffic, as on the Mac.
    private static void ProbeIPv6(string label, bool allowed)
    {
        ProbeIPv6(label, allowed, allowed);
    }

    private static void ProbeIPv6(string label, bool allowed, bool dnsAllowed)
    {
        string host = label + "-ipv6-" + runId + ".site.commutator.test";
        int code;
        string result = Run(Path.Combine(Environment.SystemDirectory, "nslookup.exe"),
            "-timeout=2 -retry=1 -type=A " + host + " 2001:db8:88::1", 12000, out code);
        if (result.Contains("198.51.100.20") != dnsAllowed)
            throw new InvalidOperationException("Unexpected IPv6 DNS result for " + host + ": " + result);
        ProbeHttps(host, "-6 --resolve " + host + ":443:[2001:db8:88::20]", allowed ? "outer" : "blocked");
    }

    private static void ProbeHttps(string host, string path, string expectedInterface)
    {
        string curl = Path.Combine(Install, "Checks", "stand-curl.exe");
        string ca = Path.Combine(Install, "Checks", "ca.crt");
        int code, port = ++nextHttpsPort;
        bool allowed = expectedInterface != "blocked";
        string text = Run(curl, "--noproxy * --connect-timeout 4 --max-time 8 --local-port " + port + " " + path +
            " --cacert \"" + ca + "\" https://" + host + "/", 12000, out code);
        if (allowed ? code != 0 || !text.Contains("commutator-stand") : code != 7 && code != 28)
            throw new InvalidOperationException("Unexpected HTTPS result for " + host + ": " + text);
        Log(host + (allowed ? " HTTPS OK" : " HTTPS blocked"));
        Log("SYN " + port + " " + expectedInterface + " " + host);
    }

    private static string PowerShellPath()
    {
        return Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
    }

    private static async Task<string[]> ReadDiagnosticsAsync(Assembly assembly)
    {
        var result = await SendAsync(assembly, "directions.dns-diagnostics");
        if (result.Length == 0 || result[0] != "dns-diagnostics")
            throw new InvalidDataException("Unexpected DNS diagnostics response.");
        return result.Skip(1).ToArray();
    }

    private static Task<string[]> SendAsync(Assembly assembly, params string[] command)
    {
        var send = assembly.GetType("Commutator.RoutingService", true).GetMethod("SendAsync");
        return (Task<string[]>)send.Invoke(null, new object[] { command });
    }

    private static void LogDiagnostics(string[] diagnostics)
    {
        foreach (var entry in diagnostics)
            Log("DNS diagnostic: " + entry);
    }

    private static string Run(string path, string arguments, int timeout)
    {
        int code;
        string text = Run(path, arguments, timeout, out code);
        if (code != 0)
            throw new InvalidOperationException(path + ": " + text);
        return text;
    }

    private static string Run(string path, string arguments, int timeout, out int code)
    {
        var options = new ProcessStartInfo(path, arguments) { CreateNoWindow = true, UseShellExecute = false,
            RedirectStandardOutput = true, RedirectStandardError = true };
        using (var process = Process.Start(options))
        {
            var output = process.StandardOutput.ReadToEndAsync();
            var errors = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeout))
            {
                process.Kill();
                throw new TimeoutException(path);
            }
            string text = output.GetAwaiter().GetResult();
            code = process.ExitCode;
            return code == 0 ? text : text + errors.GetAwaiter().GetResult();
        }
    }

    private static void Log(string text)
    {
        File.AppendAllText(report, text + Environment.NewLine);
    }
}
