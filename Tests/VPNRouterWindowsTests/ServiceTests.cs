using System;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal static class ServiceTests
    {
        private static int Main()
        {
            string catalog = Path.Combine(Path.GetTempPath(), "commutator-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(catalog);
            try
            {
                File.WriteAllText(Path.Combine(catalog, "personal.ovpn"), "");
                File.WriteAllText(Path.Combine(catalog, "work.ovpn"), "");
                RejectsPathsAndUnknownCommands(catalog);
                Console.WriteLine("OK: service accepts only installed profiles and supported commands.");
                ReportsBothTunnelsAndRetriesCleanup(catalog);
                Console.WriteLine("OK: both tunnel states are visible and failed cleanup can be retried.");
                ReportsStartupErrorAfterRollback(catalog);
                Console.WriteLine("OK: connection errors are reported after rollback.");
                SavesProfilesAcrossServiceRestarts(catalog);
                Console.WriteLine("OK: OpenVPN profiles can be imported, edited, selected and deleted.");
                AuthenticatesPipeAndRecoversAfterStalledClient(catalog).GetAwaiter().GetResult();
                Console.WriteLine("OK: pipe enforces operator access, verifies the server, and recovers after timeout.");
                return 0;
            }
            finally
            {
                File.Delete(Path.Combine(catalog, "personal.ovpn"));
                File.Delete(Path.Combine(catalog, "work.ovpn"));
                Directory.Delete(catalog);
            }
        }

        private static void SavesProfilesAcrossServiceRestarts(string catalog)
        {
            const string config = "client\ndev tun\npersist-tun\nauth-nocache\nremote first.example 1194\nremote second.example 443 tcp\nauth-user-pass\n"
                + "<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n-----END ENCRYPTED PRIVATE KEY-----\n</key>\n";
            string launched = null;
            bool retryNetworkCleanup = false;
            RunRouting run = (personal, work, workDomain, directDomain, stop, status) =>
            {
                string runtime = File.ReadAllText(personal);
                if (!runtime.Contains("remote second.example 443 tcp4-client\n") || runtime.Contains("remote first.example"))
                    throw new InvalidOperationException("OpenVPN must use the selected server for this session.");
                if (!runtime.Contains("persist-key\n") || !runtime.Contains("pull-filter ignore persist-tun\n") ||
                    runtime.Contains("\npersist-tun\n"))
                    throw new InvalidOperationException("A soft restart must keep the key and reopen the adapter.");
                string directory = Path.GetDirectoryName(personal);
                Equal("login\nupdated-password\n", File.ReadAllText(Path.Combine(directory, "auth.txt")));
                Equal("key-password\n", File.ReadAllText(Path.Combine(directory, "key.txt")));
                launched = personal;
                if (retryNetworkCleanup)
                    throw new OpenVpnSessionException("DNS cleanup failed", () => Task.FromResult(0));
                return Task.FromResult(0);
            };
            var service = new RoutingController(catalog, run);
            Reject(() => service.Dispatch(new[] { "profile.inspect", config + "plugin unsafe.dll\n" }));
            Reject(() => service.Dispatch(new[] { "profile.inspect", config + "ca external.crt\n" }));
            Reject(() => service.Dispatch(new[] { "profile.inspect", "client\ndev tap\nremote first.example\n" }));
            Reject(() => service.Dispatch(new[] { "profile.inspect", config.Replace("</key>", "</key> extra") }));
            var draft = service.Dispatch(new[] { "profile.inspect", config });
            Equal("1", draft[1]);
            Equal("1", draft[2]);
            Equal("second.example 443 tcp4-client", draft[5]);
            string id = service.Dispatch(new[] { "profile.import", "Мой VPN", config, "0", "login", "initial-password", "key-password" })[1];
            try
            {
                string path = Path.Combine(catalog, Path.ChangeExtension(id, ".profile"));
                string encrypted = Encoding.UTF8.GetString(File.ReadAllBytes(path));
                if (encrypted.Contains("first.example") || encrypted.Contains("key-password") || encrypted.Contains("initial-password"))
                    throw new InvalidOperationException("The saved profile contains unencrypted credentials or configuration.");
                service = new RoutingController(catalog, run);
                var details = service.Dispatch(new[] { "profile.details", id });
                Equal("Мой VPN", details[3]);
                if (string.Join("|", details).Contains("key-password") || string.Join("|", details).Contains("initial-password"))
                    throw new InvalidOperationException("Profile details disclosed credentials.");
                Reject(() => service.Dispatch(new[] { "profile.update", id, "Новый VPN", "99", "", "invalid-change", "" }));
                service.Dispatch(new[] { "profile.update", id, "Новый VPN", "1", "", "updated-password", "" });
                service = new RoutingController(catalog, run);
                Equal("Новый VPN", service.Dispatch(new[] { "profile.details", id })[3]);
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    launched = null;
                    service.Dispatch(new[] { "start", id, "", "", "" });
                    WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "off");
                    if (launched == null || Directory.Exists(Path.GetDirectoryName(launched)))
                        throw new InvalidOperationException("Profile failed to start or left decrypted files after stopping.");
                }
                retryNetworkCleanup = true;
                service.Dispatch(new[] { "start", id, "", "", "" });
                WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "cleanup");
                if (Directory.Exists(Path.GetDirectoryName(launched)))
                    throw new InvalidOperationException("A failed network cleanup left decrypted profile files.");
                service.Dispatch(new[] { "stop" });
                WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "off");
            }
            finally
            {
                service.Dispatch(new[] { "profile.delete", id });
            }
            Reject(() => new RoutingController(catalog, run).Dispatch(new[] { "profile.details", id }));
            Equal("0", Directory.GetFiles(catalog, "*.profile").Length.ToString());
        }

        private static void ReportsBothTunnelsAndRetriesCleanup(string catalog)
        {
            int retries = 0;
            var service = new RoutingController(catalog, async (personal, work, workDomain, directDomain, stop, status) =>
            {
                Equal(Path.Combine(catalog, "personal.ovpn"), personal);
                Equal(Path.Combine(catalog, "work.ovpn"), work);
                Equal("work.test", workDomain);
                Equal("direct.test", directDomain);
                status("Ready", true, true);
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
                throw new OpenVpnSessionException("Cleanup error", () =>
                {
                    if (Interlocked.Increment(ref retries) == 1)
                        throw new OpenVpnSessionException("Still busy");
                    return Task.FromResult(0);
                });
            });
            Equal("active", service.Dispatch(new[] { "start", "personal.ovpn", "work.ovpn", "Work.Test.", "Direct.Test" })[0]);
            WaitUntil(() => service.Dispatch(new[] { "status" })[1] == "Ready");
            var connected = service.Dispatch(new[] { "status" });
            Equal("Подключён", connected[2]);
            Equal("Подключён", connected[3]);
            Reject(() => service.Dispatch(new[] { "start", "personal.ovpn", "", "", "" }));
            service.Dispatch(new[] { "stop" });
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "cleanup");
            Equal("Cleanup error", service.Dispatch(new[] { "status" })[1]);
            Reject(() => service.Dispatch(new[] { "start", "personal.ovpn", "", "", "" }));
            service.Dispatch(new[] { "stop" });
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] != "stopping");
            Equal("cleanup", service.Dispatch(new[] { "status" })[0]);
            Equal("Still busy", service.Dispatch(new[] { "status" })[1]);
            service.Dispatch(new[] { "stop" });
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "off");
            Equal("2", retries.ToString());
        }

        private static void ReportsStartupErrorAfterRollback(string catalog)
        {
            int outstanding = 0;
            var service = new RoutingController(catalog, (personal, work, workDomain, directDomain, stop, status) =>
            {
                try
                {
                    Interlocked.Increment(ref outstanding);
                    throw new OpenVpnSessionException("Startup error");
                }
                finally { Interlocked.Decrement(ref outstanding); }
            });
            service.Dispatch(new[] { "start", "personal.ovpn", "", "", "" });
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "off");
            Equal("Startup error", service.Dispatch(new[] { "status" })[1]);
            Equal("0", outstanding.ToString());
        }

        private static async Task AuthenticatesPipeAndRecoversAfterStalledClient(string catalog)
        {
            var service = new RoutingController(catalog, (personal, work, workDomain, directDomain, stop, status) =>
            {
                throw new InvalidOperationException("The pipe test must never start routing.");
            });
            string pipeName = "Commutator.Tests." + Guid.NewGuid().ToString("N");
            var denied = new SecurityIdentifier("S-1-5-21-1-1-1-9999");
            using (var stop = new CancellationTokenSource())
            {
                var server = RoutingPipe.ListenAsync(RoutingPipe.Create(pipeName, denied), denied, service, stop.Token);
                try
                {
                    await RoutingPipe.SendAsync(pipeName, handle => true, "status");
                    throw new InvalidOperationException("Pipe accepted a client outside the assigned group.");
                }
                catch (UnauthorizedAccessException) { }
                finally
                {
                    stop.Cancel();
                    if (!server.Wait(5000))
                        throw new TimeoutException("Pipe did not stop.");
                }
            }

            var group = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
            using (var stop = new CancellationTokenSource())
            {
                var server = RoutingPipe.ListenAsync(RoutingPipe.Create(pipeName, group), group, service, stop.Token);
                try
                {
                    try
                    {
                        await RoutingPipe.SendAsync(pipeName, handle => false, "start", "personal.ovpn", "", "", "");
                        throw new InvalidOperationException("Client accepted an unverified server.");
                    }
                    catch (OpenVpnSessionException) { }
                    using (var idle = new NamedPipeClientStream(".", pipeName, RoutingPipe.ClientRights,
                        PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None))
                    {
                        idle.Connect(1500);
                        await Task.Delay(3100);
                        var status = await RoutingPipe.SendAsync(pipeName, handle => true, "status");
                        Equal("off", status[0]);
                    }
                    string large = "client\ndev tun\nremote test.example\n#" + new string('x', 64 * 1024);
                    var draft = await RoutingPipe.SendAsync(pipeName, handle => true, "profile.inspect", large);
                    Equal("test.example", draft[4]);
                }
                finally
                {
                    stop.Cancel();
                    if (!server.Wait(5000))
                        throw new TimeoutException("Pipe did not stop.");
                }
            }
        }

        private static void RejectsPathsAndUnknownCommands(string catalog)
        {
            var service = new RoutingController(catalog, (personal, work, workDomain, directDomain, stop, status) =>
            {
                throw new InvalidOperationException("Rejected commands must never start routing.");
            });
            Reject(() => service.Dispatch(new[] { "start", @"..\personal.ovpn", "", "", "" }));
            Reject(() => service.Dispatch(new[] { "start", "missing.ovpn", "", "", "" }));
            Reject(() => service.Dispatch(new[] { "start", "personal.ovpn", "work.ovpn", "", "" }));
            Reject(() => service.Dispatch(new[] { "start", "personal.ovpn", "PERSONAL.ovpn", "work.test", "" }));
            Reject(() => service.Dispatch(new[] { "route", "delete", "0.0.0.0" }));
            Equal("off", service.Dispatch(new[] { "status" })[0]);
        }

        private static void Reject(Action action)
        {
            try { action(); }
            catch (OpenVpnSessionException) { return; }
            throw new InvalidOperationException("The service accepted an invalid command.");
        }

        private static void Equal(string expected, string actual)
        {
            if (actual != expected)
                throw new InvalidOperationException("Expected " + expected + ", got " + actual);
        }

        private static void WaitUntil(Func<bool> ready)
        {
            if (!SpinWait.SpinUntil(ready, 3000))
                throw new TimeoutException("Service did not reach the expected state.");
        }
    }
}
