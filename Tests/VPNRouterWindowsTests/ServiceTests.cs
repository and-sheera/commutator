using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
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
                File.WriteAllText(Path.Combine(catalog, "third.ovpn"), "");
                RejectsPathsAndUnknownCommands(catalog);
                Console.WriteLine("OK: service accepts only installed profiles and supported commands.");
                AppliesDirectionsWithoutRestartingSharedOrUnchangedTunnels(catalog);
                Console.WriteLine("OK: directions keep existing tunnels, share profiles, preserve priority and persist the fallback.");
                ReportsBoundedDnsDiagnostics(catalog);
                Console.WriteLine("OK: DNS diagnostics are bounded and reset for each routing session.");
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
                File.Delete(Path.Combine(catalog, "third.ovpn"));
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
                Directory.Delete(catalog);
            }
        }

        private static void ReportsBoundedDnsDiagnostics(string catalog)
        {
            int starts = 0;
            var service = new RoutingController(catalog, (updates, stop, status) =>
            {
                if (Interlocked.Increment(ref starts) == 1)
                    for (int i = 0; i < 40; i++)
                    {
                        updates.Diagnostics.Record(DnsFailure.AddRoute, 7, 5000 + i);
                        updates.Diagnostics.Record(DnsFailure.AddRoute, 7, 5000 + i);
                    }
                return Task.FromResult(0);
            });
            service.Dispatch(new[] { "directions.start" });
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "off");
            var report = service.Dispatch(new[] { "directions.dns-diagnostics" });
            Equal("dns-diagnostics", report[0]);
            Equal("33", report.Length.ToString());
            Equal("AddRoute interface=7 code=5008", report[1]);
            Equal("AddRoute interface=7 code=5039", report[32]);
            service.Dispatch(new[] { "directions.start" });
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "off");
            Equal("1", service.Dispatch(new[] { "directions.dns-diagnostics" }).Length.ToString());
        }

        private static void AppliesDirectionsWithoutRestartingSharedOrUnchangedTunnels(string catalog)
        {
            var pool = new TunnelPool<object>();
            int started = 0, stopped = 0, applied = 0;
            RoutingDirections observed = null;
            RunDirections run = async (updates, stop, report) =>
            {
                RoutingDirections previous = null;
                while (!stop.IsCancellationRequested)
                {
                    var current = updates.Current;
                    if (current != previous)
                    {
                        await pool.ApplyAsync(current.TunnelProfiles,
                            profile => { started++; return Task.FromResult(new object()); },
                            tunnel => { stopped++; return Task.FromResult(0); });
                        observed = previous = current;
                        Interlocked.Increment(ref applied);
                    }
                    Thread.Sleep(10);
                }
            };
            var service = new RoutingController(catalog, run);
            var first = new[] { "directions.apply", "home",
                "office", "Работа", "1", "work.ovpn", "work.test",
                "home", "Личный", "1", "personal.ovpn", "",
                "shared", "Общий VPN", "1", "WORK.ovpn", "shared.test" };
            service.Dispatch(first);
            service.Dispatch(new[] { "directions.start" });
            WaitUntil(() => Volatile.Read(ref applied) == 1);
            Equal("2", started.ToString());
            Equal(Path.Combine(catalog, "work.ovpn"), observed.Classify("www.work.test"));
            Equal(Path.Combine(catalog, "personal.ovpn"), observed.Classify("outside.test"));
            var home = pool.Items[Path.Combine(catalog, "personal.ovpn")];

            var office = pool.Items[Path.Combine(catalog, "work.ovpn")];
            var changed = (string[])first.Clone();
            changed[8] = "Дом";
            changed[16] = "new.test";
            service.Dispatch(changed);
            WaitUntil(() => Volatile.Read(ref applied) == 2);
            Equal("2", started.ToString());
            Equal("0", stopped.ToString());

            if (!ReferenceEquals(home, pool.Items[Path.Combine(catalog, "personal.ovpn")]) ||
                !ReferenceEquals(office, pool.Items[Path.Combine(catalog, "work.ovpn")]))
                throw new Exception("Unchanged tunnels must keep their identity.");

            changed[15] = "third.ovpn";
            service.Dispatch(changed);
            WaitUntil(() => Volatile.Read(ref applied) == 3);
            Equal("3", started.ToString());
            Equal("0", stopped.ToString());
            Equal(Path.Combine(catalog, "third.ovpn"), observed.Classify("new.test"));
            var third = pool.Items[Path.Combine(catalog, "third.ovpn")];

            changed[5] = RoutingDirections.Direct;
            changed[6] = "new.test";
            service.Dispatch(changed);
            WaitUntil(() => Volatile.Read(ref applied) == 4);
            Equal("1", stopped.ToString());
            Equal(RoutingDirections.Direct, observed.Classify("new.test"));
            if (!ReferenceEquals(home, pool.Items[Path.Combine(catalog, "personal.ovpn")]) ||
                !ReferenceEquals(third, pool.Items[Path.Combine(catalog, "third.ovpn")]))
                throw new Exception("Both unaffected tunnels must keep their identity.");

            changed[1] = "office";
            changed[14] = "0";
            service.Dispatch(changed);
            WaitUntil(() => Volatile.Read(ref applied) == 5);
            Equal("2", stopped.ToString());
            Equal(RoutingDirections.Direct, observed.Classify("outside.test"));
            service.BeginShutdown().GetAwaiter().GetResult();
            service.ConfirmShutdown();
            var reopened = new RoutingController(catalog, run).Dispatch(new[] { "directions.get" });
            Equal("office", reopened[1]);
            Equal("Дом", reopened[8]);
            File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
        }

        private static void SavesProfilesAcrossServiceRestarts(string catalog)
        {
            const string config = "client\ndev tun\npersist-tun\nauth-nocache\nremote first.example 1194\nremote second.example 443 tcp\nauth-user-pass\n"
                + "<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n-----END ENCRYPTED PRIVATE KEY-----\n</key>\n";
            RunDirections run = (updates, stop, status) =>
            {
                var files = new List<string>();
                string personal = new OpenVpnProfiles(catalog).Prepare(updates.Current.TunnelProfiles.Single(), files, host =>
                {
                    Equal("second.example", host);
                    return new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.2") };
                });
                try
                {
                    string runtime = File.ReadAllText(personal);
                    if (!runtime.Contains("remote 192.0.2.1 443 tcp4-client\nremote 192.0.2.2 443 tcp4-client\n") ||
                        runtime.Contains("remote first.example"))
                        throw new InvalidOperationException("OpenVPN must use the selected server for this session.");
                    if (!runtime.Contains("persist-key\n") || !runtime.Contains("pull-filter ignore persist-tun\n") ||
                        runtime.Contains("\npersist-tun\n"))
                        throw new InvalidOperationException("A soft restart must keep the key and reopen the adapter.");
                    string directory = Path.GetDirectoryName(personal);
                    Equal("login\nupdated-password\n", File.ReadAllText(Path.Combine(directory, "auth.txt")));
                    Equal("key-password\n", File.ReadAllText(Path.Combine(directory, "key.txt")));
                    status("Prepared profile", Array.Empty<string>());
                    stop.WaitHandle.WaitOne();
                    return Task.FromResult(0);
                }
                finally { OpenVpnProfiles.ClearRuntimeDirectories(files); }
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
                service.Dispatch(new[] { "start", id, "", "", "" });
                WaitUntil(() => service.Dispatch(new[] { "status" })[1] == "Prepared profile");
                service.Dispatch(new[] { "stop" });
                WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "off");
                Equal("0", Directory.GetDirectories(catalog, "run-*").Length.ToString());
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
            var service = new RoutingController(catalog, async (updates, stop, status) =>
            {
                Equal(Path.Combine(catalog, "personal.ovpn"), updates.Current.Classify("other.test"));
                Equal(Path.Combine(catalog, "work.ovpn"), updates.Current.Classify("work.test"));
                Equal(RoutingDirections.Direct, updates.Current.Classify("direct.test"));
                status("Ready", new[] { "work", "Подключён", "direct", "Подключён", "personal", "Подключён" });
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
            var service = new RoutingController(catalog, (updates, stop, status) =>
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
            var service = new RoutingController(catalog, (updates, stop, status) =>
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
            var service = new RoutingController(catalog, (updates, stop, status) =>
            {
                throw new InvalidOperationException("Rejected commands must never start routing.");
            });
            Reject(() => service.Dispatch(new[] { "start", @"..\personal.ovpn", "", "", "" }));
            Reject(() => service.Dispatch(new[] { "start", "missing.ovpn", "", "", "" }));
            Reject(() => service.Dispatch(new[] { "start", "personal.ovpn", "work.ovpn", "", "" }));
            Reject(() => service.Dispatch(new[] { "start", "personal.ovpn", "PERSONAL.ovpn", "work.test", "" }));
            Reject(() => service.Dispatch(new[] { "directions.apply", "home",
                "home", "Дом", "1", @"..\personal.ovpn", "" }));
            Reject(() => service.Dispatch(new[] { "directions.apply", "home",
                "home", "Дом", "1", "personal.ovpn", "", "home", "Другое", "1", "direct", "" }));
            Reject(() => service.Dispatch(new[] { "directions.apply", "missing",
                "home", "Дом", "1", "personal.ovpn", "" }));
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
