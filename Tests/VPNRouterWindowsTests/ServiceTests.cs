using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Commutator
{
    internal static partial class ServiceTests
    {
        private static readonly SecurityIdentifier Alice = new SecurityIdentifier("S-1-5-21-1-2-3-1001");
        private static readonly SecurityIdentifier Bob = new SecurityIdentifier("S-1-5-21-1-2-3-1002");

        // Single-operator scenarios all use the same authenticated caller.
        private static string[] Dispatch(this RoutingController service, string[] request)
        {
            return service.Dispatch(request, Alice);
        }

        private static void CheckTunCapture()
        {
            var rows = new uint[] { 0, 64, 128, 192 }.Select(d =>
                new IPv4Route { InterfaceIndex = 42, Destination = d, Mask = 192 }).ToArray();
            if (!UnifiedTun.Captures(rows, 42) || UnifiedTun.Captures(rows.Take(3), 42) ||
                UnifiedTun.Captures(rows.Concat(new[] { new IPv4Route { InterfaceIndex = 99, Mask = 192 } }), 42))
                throw new Exception("Ambiguous capture accepted");
        }

        private static int Main(string[] args)
        {
            if (args.SequenceEqual(new[] { "--check-updates" }))
            {
                SelectsOnlyNewerWindowsReleaseAssets();
                AsksBeforeUpdatingAndUninstallingLikeTheMac();
                Console.WriteLine("OK: Windows release selection, confirmation and package integrity.");
                return 0;
            }
            if (args.SequenceEqual(new[] { "--check-independent-dns" }))
            {
                CheckIndependentReactiveDns();
                return 0;
            }
            if (args.SequenceEqual(new[] { "--check-independent" }))
            {
                CheckMihomoMonitor();
                CheckIndependent();
                return 0;
            }
#if MIHOMO_TEST
            if (args.SequenceEqual(new[] { "--check-mihomo-guard" }) || args.SequenceEqual(new[] { "--check-mihomo" }))
            {
                CheckMihomoGuard();
                CheckMihomoTransitions();
                if (args[0] == "--check-mihomo")
                {
                    ChecksFixedOrderAndSavedDirections(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")));
                    Console.WriteLine("OK: all six fixed route orders preserve assignments and the active plan.");
                    CheckUnifiedMihomoPlan();
                }
                Console.WriteLine("Mihomo tests passed.");
                return 0;
            }
#endif
            // Standalone reproducer for the proposed blocking DNS startup check.
            // The diagnostic monitor deliberately does not gate policy activation.
            if (args.SequenceEqual(new[] { "--check-initial-dns" }))
            {
                WaitsForInitialDnsReply();
                return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-traffic" }))
            {
                RecordsBothTcpTables();
                CountsObservedConnectionsByInterface();
                SkipsLocalAndDuplicateTraffic();
                RecordsConnectionsWithTheirRoutes();
                string trafficCatalog = Path.Combine(Path.GetTempPath(), "commutator-traffic-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(trafficCatalog);
                try { KeepsTrafficInMemoryAndOutOfTheReport(trafficCatalog); }
                finally { Directory.Delete(trafficCatalog, true); }
                ReportsRecordedTrafficToTheWindow();
                Console.WriteLine("OK: «Трафик» records TCP over IPv4 and IPv6 with owner and route, in memory and out of the log.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-diagnostics" }))
            {
                ExplainsRejectedNetworkRule();
                ChecksImplicitExitWhileRouteIsPending();
                ChecksDirectExitWithoutIPv6();
                ChecksFailedGatewayLookup();
                ChecksUnrelatedExpiry();
                ReportsMissingIPv6Gateway(true);
                ReportsMissingIPv6Gateway(false);
                ChecksProbeAttribution();
                ChecksLastDnsFailure();
                CoalescesDnsBurst();
                SeparatesDnsExchanges();
                RejectsStaleSharedAnswers();
                AbsorbsDistinctDnsBurst();
                WaitsForDnsCapacityWithinDeadline();
                ChecksAsyncDnsTransport();
                HandlesDnsBurst();
                ChecksDnsRetryAndRecovery();
                ChecksDnsDeadline();
                ExplainsSitePolicyAndDns();
                RequiresConfirmedDirections();
                ChecksWireGuardAddresses();
                ChecksInitialLaunches();
                ChecksStartupTimings();
                ChecksHandshakeReadFailures();
                ChecksEndpointStartupWithMixedDns();
                PreparesTrustedConnectionBeforeDns();
                WaitsForInitialTunnels(true);
                WaitsForInitialTunnels(false);
                WaitsForInitialResolverRoute();
                EndsInitialResolverWait();
                RejectsWrongInitialResolverRoute();
                EndsInitialWaitOnFailureOrCancellation();
                ReportsACheckedSiteToTheWindow();
                LogsManualSiteChecks();
                AddsCheckedHostsThroughTheDesktopClient();
                Console.WriteLine("OK: site diagnostics separate policy, DNS and TCP.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-operators" }))
            {
                ForgetsUnownedLoginAfterBoot();
                RejectsDamagedRoutingIntent();
                ChecksOperatorAgainWhenNetworkReturns();
                RestoresAnIndirectOperatorAfterMembershipIsConfirmed();
                RestoresOnlyForTheOperatorWhoEnabledRouting();
                KeepsRecoveryEventsUntilManualStart();
                DoesNotBorrowAnotherOperatorsLogin();
                Console.WriteLine("OK: only the operator who enabled routing controls its boot policy.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-handoff" }))
            {
                RestartsAfterInteractiveOpenVpnOutlivesService();
                ChecksWakeStability();
                ChecksResumeProbe();
                ChecksSelectiveResume();
                ChecksDnsLifetime();
                ChecksInterruptedDnsInstallation();
                ChecksDnsHandoff();
                ChecksStartNetwork();
                ChecksPrivateAdapterStartup();
                RestoresOnlyOwnedTapDns();
                RejectsUnconfirmedEndpointRoutes();
                foreach (WireGuardWake trial in Enum.GetValues(typeof(WireGuardWake)))
                    WaitsForWireGuardAfterSleep(trial);
                foreach (string address in new[] { "203.0.113.42", "2001:db8::42" })
                {
                    ProtectsNetworkHandoff(IPAddress.Parse(address));
                    foreach (bool direct in new[] { false, true })
                        ProtectsServiceRestart(IPAddress.Parse(address), direct);
                }
                KeepsWorkingTunnelAcrossOutages();
                KeepsStartedTunnelsDuringDnsRetry();
                SharesEndpointRetriesWithRunningTunnel();
                Console.WriteLine("OK: protected paths survive network changes and wake.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-packets" }))
            {
                ChecksPacketPaths();
                ChecksUdpPeers();
                ChecksPacketHandoff();
                ChecksNetworkHandoff();
                ChecksGatewayHandoff();
                ChecksRemovedSiteNetwork();
                ChecksPacketExceptions();
                Console.WriteLine("OK: IPv4 and IPv6 packet paths for TCP, UDP and QUIC.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-dns-isolation" }))
            {
                ChecksSharedResolverIsolation();
                RequiresExplicitTunnelDns();
                ChecksDnsSocketIsolation();
                Console.WriteLine("OK: protected DNS stays on its tunnel or fails closed.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-shared-ip" }))
            {
                ChecksSharedAddressIsolation();
                ChecksConflictDiagnostics();
                ChecksConflictAlternatives();
                ChecksDirectConflictAlternative();
                ChecksConflictOnResolver();
                ChecksInvalidAddressOwner();
                ChecksConflictRecovery();
                ChecksSharedAddressRuleChanges();
                Console.WriteLine("OK: conflicting A and AAAA answers block the address before SERVFAIL.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--routing-failures" }))
            {
                DetectsDirectExitDuringHandoff();
                RetriesFailedRouteAndFilterChanges();
                RejectsLateAnswersAfterAdapterChange();
                RestartsRoutingFromTheSavedJournal();
                KeepsGuardUntilExplicitStop();
                DefersGuardRemovalUntilStartupCleanup();
                RestrictsBootstrapTraffic();
                RecoversNetworkOnlyAfterCleanup();
                HoldsGuardDuringLegacyRollback();
                UsesOnePolicyForBothFamiliesAndDns();
                BlocksOnInvalidCoreReply();
                RevokesOldPermissionsWhenLayoutFails();
                Console.WriteLine("OK: routing failures and transitions are checked without network access.");
                if (args.Length != 0) return 0;
            }
            RefreshesDesktopOverviewChecks();
            ChecksDesktopNoticeOutcomes();
            Console.WriteLine("OK: overview checks refresh on request and when routing changes.");
            DescribesSavedVpnsAndTheirActions();
            Console.WriteLine("OK: the VPN page gets servers, login state, subscription and pings, and its actions reach the service.");
            PingsAListOneServerAtATime();
            PingsTheSelectedTunnelWithoutFallingBackToTheServer();
            Console.WriteLine("OK: a list of servers is pinged a few at a time and counted.");
            Console.WriteLine("OK: a checked site comes to the window as its address, answer, way and shared address.");
            AnswersPollsWhileAnotherRequestWaits();
            Console.WriteLine("OK: the desktop client answers polls during a dialog or a site check and numbers its replies.");
            SendsOpenVpnServerRulesWhileRoutingRuns();
            CopiesTheLogWithVersionsKindsAndChecksOnly();
            Console.WriteLine("OK: the window's log and its copy carry versions, states, VPN kinds and DNS checks, no names of VPNs.");
            ServesGeneralSettingsLikeTheMac();
            Console.WriteLine("OK: «Общие» keep the tray icon, one subscription User-Agent and refuse what Windows lacks.");
            AsksBeforeUpdatingAndUninstallingLikeTheMac();
            Console.WriteLine("OK: release notes, the update question and uninstall follow the Mac and trust only this copy's uninstaller.");
            AnswersQuestionsByButtonPlace();
            Console.WriteLine("OK: the window gets what the OpenVPN server sent and the answers to its questions.");
            if (args.SequenceEqual(new[] { "--overview" }))
                return 0;
            WaitsForAScannerBeforeReplacingAFile();
            Console.WriteLine("OK: a saved file waits for an antivirus scan to finish and stays intact if it does not.");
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
                LogsDirectionSwitchesWhileAnotherVpnStaysConnected(catalog);
                Console.WriteLine("OK: the log reports disabling and re-enabling one direction while the other stays connected.");
                Console.WriteLine("OK: directions keep existing tunnels, share profiles, preserve priority and persist the fallback.");
                PersistsRoutingRulesAndOutagePolicy(catalog);
                ChoosesDirectionsByPriority(catalog);
                ChecksDirectionOrdersAndOutages();
                ChecksExtraDirectionsAndSharedProfiles();
                ChecksSharedAndUnreachableAddresses(catalog);
                Console.WriteLine("OK: every order of work, personal and direct keeps its priority and outage policy for DNS, IPv4 and IPv6.");
                FollowsTheMacPolicyReference(catalog);
                Console.WriteLine("OK: directions follow the Mac policy for nested networks, the rest, no direction for the rest and a direction without a VPN.");
                ReadsOpenVpnRulesAcrossReconnects(catalog);
                ImportsCompatibleOpenVpnClientOptions();
                Console.WriteLine("OK: OpenVPN passes compatible client options and rejects service policy overrides.");
                CapsTrackedDnsAnswers();
                RoutesKnownAddressAcrossExpiryAndOutage();
                Console.WriteLine("OK: rule lists, DNS suffixes, shared addresses, overlapping networks and OpenVPN rule updates.");
                RoutesIPv6LikeTheMac(catalog);
                Console.WriteLine("OK: IPv6 follows the directions as on the Mac: per-VPN support, direct exit, the rest, outages and AAAA answers.");
                ResolvesLocalSitesWithoutRoutingLoopback(catalog);
                Console.WriteLine("OK: DNS answers for local sites leave loopback to Windows.");
                ChecksFixedOrderAndSavedDirections(catalog);
                Console.WriteLine("OK: fixed Windows order and custom v1/v2 directions.");
                TransfersRouteDraftsBetweenWindows();
                MatchesLiteralDirectionNamesIgnoringOnlyCase();
                RejectsInvalidRouteTransfersWithoutChangingTheDraft();
                Console.WriteLine("OK: Windows route transfers update drafts atomically and omit connection settings.");
                ReportsBoundedDnsDiagnostics(catalog);
                ReportsDnsRouteSelectionWithoutAddresses(catalog);
                KeepsGatewayDnsOnThePhysicalInterface(catalog);
                Console.WriteLine("OK: a gateway that serves DNS uses an on-link route and the proxy's bound interface.");
                Console.WriteLine("OK: DNS diagnostics are bounded and reset for each routing session.");
                ReportsDiagnosticStateWithoutPrivateNames(catalog);
                Console.WriteLine("OK: the diagnostic report includes engine and DNS status without private data.");
                ChecksEachDirectionThroughItsOwnResolver(catalog);
                ChecksTheServerOnlyWhereTheEngineCan(catalog);
                Console.WriteLine("OK: a direction's check names its way and its DNS, and the server check is offered only for Xray.");
                ReportsBothTunnelsAndRetriesCleanup(catalog);
                Console.WriteLine("OK: both tunnel states are visible and the desktop can turn routing off after a cleanup failure.");
                ReportsStartupErrorAfterRollback(catalog);
                Console.WriteLine("OK: connection errors are reported after rollback.");
                SavesProfilesAcrossServiceRestarts(catalog);
                Console.WriteLine("OK: OpenVPN profiles can be imported, edited, selected and deleted.");
                ChangesProfilesWhileRoutingRuns(catalog);
                Console.WriteLine("OK: VPNs change while routing runs and only the tunnels of a changed profile restart.");
                ReplacesProfilesKeepingLoginAndDirections(catalog);
                Console.WriteLine("OK: a replaced profile is checked as an import and keeps its name, login and server.");
                SavesWireGuardProfilesAcrossServiceRestarts(catalog);
                Console.WriteLine("OK: WireGuard and Amnezia share the saved profile and direction workflow.");
                SavesXrayProfilesAcrossServiceRestarts(catalog);
                Console.WriteLine("OK: direct Xray links persist and can be assigned alongside OpenVPN.");
                SavesXraySubscriptionServersAcrossRefreshAndRestart(catalog);
                Console.WriteLine("OK: Xray subscriptions preserve per-direction servers, refresh on schedule and report failures.");
                SharesOneUserAgentAcrossSubscriptions(catalog);
                Console.WriteLine("OK: one User-Agent loads every subscription, as on the Mac.");
                SelectsOnlyNewerWindowsReleaseAssets();
                ReportsFailedRoutingResume(catalog);
                ResumesAndRestartsLikeTheMac(catalog);
                Console.WriteLine("OK: routing resumes after a restart, after a boot only with the window at login, and restarts on a new network.");
                ResumesAfterWakeWithoutTheOldGateway(catalog);
                Console.WriteLine("OK: routing resumes after wake when Windows removed the old gateway.");
                ResumesAfterWakeWhenNetworkDnsIsLate(catalog);
                Console.WriteLine("OK: routing resumes after wake when the ordinary network's DNS is late.");
                TellsTheServiceAboutLaunchAtLogin();
                Console.WriteLine("OK: the client tells the service both values of the window at login.");
                Console.WriteLine("OK: Windows updates select newer stable releases with the expected asset and SHA-256.");
                Console.WriteLine("OK: a routing failure during update is reported before setup commits the version.");
                AuthenticatesPipeAndRecoversAfterStalledClient(catalog).GetAwaiter().GetResult();
                Console.WriteLine("OK: pipe enforces and revokes operator access in the same session, verifies the server, and recovers after timeout.");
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

        private static void WaitsForAScannerBeforeReplacingAFile()
        {
            string directory = Path.Combine(Path.GetTempPath(), "commutator-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            string target = Path.Combine(directory, "settings"), temporary = target + ".tmp";
            try
            {
                File.WriteAllText(target, "old");
                File.WriteAllText(temporary, "new");
                // The antivirus race behind 1175 cannot be reproduced on demand; a reader without delete sharing
                // gives the same retryable failure (32) for as long as it holds the file.
                var scan = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                var release = Task.Delay(300).ContinueWith(_ => scan.Dispose());
                AtomicFile.Commit(temporary, target, true);
                release.GetAwaiter().GetResult();
                Equal("new", File.ReadAllText(target));
                Equal("False", File.Exists(temporary).ToString());

                File.WriteAllText(temporary, "newer");
                using (new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    try
                    {
                        AtomicFile.Commit(temporary, target, true, TimeSpan.FromMilliseconds(200));
                        throw new Exception("A file held past the limit must not be reported as saved.");
                    }
                    catch (IOException) { }
                }
                Equal("new", File.ReadAllText(target));
                Equal("newer", File.ReadAllText(temporary));
            }
            finally
            {
                File.Delete(temporary);
                File.Delete(target);
                Directory.Delete(directory);
            }
        }

        private static void SendsOpenVpnServerRulesWhileRoutingRuns()
        {
            bool running = false;
            var client = new DesktopClient(fields =>
            {
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status":
                        return running ? new[] { "active", "VPN включён", "Connected", "0" } :
                            new[] { "off", "VPN выключен", "Offline", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles", "office.ovpn", "Офис", "1" };
                    case "profile.details": return new[] { "profile", "0", "0", "Офис", "office.example 1194", "0" };
                    case "profile.login": return new[] { "login", "0", "0", "0" };
                    case "directions.server-rules":
                        Equal("office.ovpn", fields[1]);
                        return new[] { "server-rules", "corp.example", "10.8.0.0/16" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => null);
            var json = new JavaScriptSerializer();
            Func<Dictionary<string, object>> office = () =>
            {
                var state = (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(
                    client.Reply("{\"op\":\"snapshot\"}"))["state"];
                return (Dictionary<string, object>)((System.Collections.ArrayList)state["choices"])[0];
            };
            if (office()["server_rules"] != null)
                throw new Exception("Server rules must wait for the connection.");
            running = true;
            var rules = (Dictionary<string, object>)office()["server_rules"];
            Equal("10.8.0.0/16", string.Join(",", ((System.Collections.ArrayList)rules["networks"]).Cast<string>()));
            Equal("corp.example", string.Join(",", ((System.Collections.ArrayList)rules["domains"]).Cast<string>()));
        }

        private static void ServesGeneralSettingsLikeTheMac()
        {
            var sent = new List<string>();
            var client = new DesktopClient(fields =>
            {
                sent.Add(string.Join("|", fields));
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "Happ/1.0" };
                    case "subscription.set-agent": return new[] { "agent", fields[1] };
                    case "directions.desktop-status": return new[] { "off", "VPN выключен", "Offline", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => null);
            client.SettingsKey = @"Software\Commutator.Tests\" + Guid.NewGuid().ToString("N");
            var json = new JavaScriptSerializer();
            Func<string, Dictionary<string, object>> reply = line => json.Deserialize<Dictionary<string, object>>(client.Reply(line));
            try
            {
                var state = (Dictionary<string, object>)reply("{\"op\":\"snapshot\"}")["state"];
                Equal("True", state["tray_visible"].ToString());
                Equal("True", state["subscription_agent_supported"].ToString());
                Equal("Happ/1.0", (string)state["subscription_agent"]);
                Equal("Commutator/Windows", (string)state["default_user_agent"]);
                if (!(state["uninstall_supported"] is bool))
                    throw new Exception("The window must know whether this copy can uninstall itself.");

                // The icon's choice outlives the window, per user.
                reply("{\"op\":\"set_tray\",\"enabled\":false}");
                state = (Dictionary<string, object>)reply("{\"op\":\"snapshot\"}")["state"];
                Equal("False", state["tray_visible"].ToString());
                reply("{\"op\":\"set_tray\",\"enabled\":true}");
                Equal("True", client.TrayVisible().ToString());

                reply("{\"op\":\"set_subscription_agent\",\"text\":\"Happ/2.0\"}");
                Equal("subscription.set-agent|Happ/2.0", sent.Last(line => line.StartsWith("subscription.set-agent", StringComparison.Ordinal)));

                Equal("Действие недоступно в Windows.", (string)reply("{\"op\":\"manage\",\"task\":\"update\"}")["error"]);
                Equal("Сначала проверьте наличие обновления.", (string)reply("{\"op\":\"release_notes\"}")["error"]);
            }
            finally
            {
                Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(client.SettingsKey, false);
            }

            // A service from before the shared User-Agent hides the row instead of failing the window.
            var older = new DesktopClient(fields =>
            {
                switch (fields[0])
                {
                    case "subscription.agent": throw new OpenVpnSessionException("Служба Коммутатора не распознала команду подписки.");
                    case "directions.desktop-status": return new[] { "off", "VPN выключен", "Offline", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => null);
            var olderState = (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(
                older.Reply("{\"op\":\"snapshot\"}"))["state"];
            Equal("False", olderState["subscription_agent_supported"].ToString());
        }

        private static void AsksBeforeUpdatingAndUninstallingLikeTheMac()
        {
            // «Что нового в версии N» from the release found.
            const string digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            string json = "[{\"tag_name\":\"v2.1.0\",\"body\":\"  Исправлен импорт.\\n\",\"assets\":[{\"name\":\"Commutator-Setup-x64.exe\"," +
                "\"size\":123,\"digest\":\"" + digest + "\",\"browser_download_url\":" +
                "\"https://github.com/and-sheera/commutator/releases/download/v2.1.0/Commutator-Setup-x64.exe\"}]}]";
            Equal("Исправлен импорт.", WindowsRelease.Find(json, new Version(2, 0)).Notes);
            string full = new string('а', 5000);
            var release = WindowsRelease.Find(json.Replace("Исправлен импорт.", full), new Version(2, 0));
            var client = new DesktopClient(fields =>
            {
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status": return new[] { "off", "", "Offline", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => null, updater: new WindowsUpdater(release));
            string poll = client.Reply("{\"op\":\"poll\"}");
            if (poll.Contains(full) || new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(poll)["state"] == null)
                throw new Exception("Polling should return the state without the release body.");
            var reply = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(client.Reply("{\"op\":\"release_notes\"}"));
            var notes = (Dictionary<string, object>)reply["release_notes"];
            Equal("2.1.0", (string)notes["version"]);
            if ((string)notes["text"] != full)
                throw new Exception("The window needs the complete release notes.");

            string package = Path.GetTempFileName();
            try
            {
                File.WriteAllText(package, "abc");
                var ready = WindowsRelease.Find(json.Replace("\"size\":123", "\"size\":3").Replace(digest,
                    "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), new Version(2, 0));
                int launches = 0, checks = 0;
                bool running = true;
                var updater = new WindowsUpdater(ready, package, start =>
                {
                    if (!start.Arguments.Contains(" -UpdateSha256 " + ready.Sha256 + " "))
                        throw new Exception("The protected installer copy needs the confirmed digest.");
                    launches++;
                    if (launches == 1) throw new System.ComponentModel.Win32Exception(1223);
                    return System.Diagnostics.Process.GetCurrentProcess();
                });
                var desktop = new DesktopClient(fields =>
                {
                    Equal("directions.desktop-status", fields[0]);
                    checks++;
                    return new[] { running ? "active" : "off", "", "", "0" };
                }, null, updater: updater, parentId: 123);
                var serializer = new JavaScriptSerializer();
                Func<string, Dictionary<string, object>> install = token => serializer.Deserialize<Dictionary<string, object>>(
                    desktop.Reply(serializer.Serialize(new { op = "update_install", version = "2.1.0", confirmation = token })));
                var question = install(null);
                string confirmation = (string)question["confirm_update"];
                if (String.IsNullOrEmpty(confirmation) || (bool)question["quit"] || launches != 0 || checks != 1)
                    throw new Exception("With VPN on Slint must confirm before elevation.");
                var denied = install(confirmation);
                if ((bool)denied["quit"] || launches != 1 || checks != 2 ||
                    !(bool)((Dictionary<string, object>)denied["update"])["can_install"])
                    throw new Exception("Cancelled elevation must leave the package ready.");
                running = false;
                if ((bool)install(confirmation)["quit"] || launches != 1)
                    throw new Exception("A stale answer cannot launch the installer even with VPN off.");
                if (!(bool)install(null)["quit"] || launches != 2)
                    throw new Exception("With VPN off retry launches without a question.");
                running = true;
                confirmation = (string)install(null)["confirm_update"];
                File.WriteAllText(package, "xyz");
                if ((bool)install(confirmation)["quit"] || launches != 2)
                    throw new Exception("A changed package must not launch after confirmation.");
            }
            finally { File.Delete(package); }

            // Only the uninstaller the package recorded for this very copy.
            const string programFiles = @"C:\Program Files";
            const string app = @"C:\Program Files\Commutator\";
            const string uninstaller = @"C:\Program Files\Commutator Uninstall\unins000.exe";
            Equal(uninstaller, WindowsUninstaller.Find("\"" + uninstaller + "\"", @"C:\Program Files\Commutator", app, programFiles));
            const string registered = "\"" + uninstaller + "\" /SILENT /NORESTART /CONFIRM=1";
            Equal(uninstaller, WindowsUninstaller.Find(registered, app, app, programFiles));
            if (WindowsUninstaller.Find(registered + " /EXTRA", app, app, programFiles) != null ||
                WindowsUninstaller.Find(registered, app, @"C:\Stand", programFiles) != null ||
                WindowsUninstaller.Find(registered.Replace("Program Files", "Users\\Public"), app, app, programFiles) != null)
                throw new Exception("Only the exact Settings command for this copy is allowed.");
            if (WindowsUninstaller.Find("\"" + uninstaller + "\"", @"C:\Program Files\Commutator", @"C:\Stand\Commutator\", programFiles) != null ||
                WindowsUninstaller.Find(@"C:\Users\Public\unins000.exe", @"C:\Program Files\Commutator", app, programFiles) != null ||
                WindowsUninstaller.Find("", @"C:\Program Files\Commutator", app, programFiles) != null)
                throw new Exception("Another copy's or another path's uninstaller must not run elevated.");
            // A folder an operator can change would let UAC run their file.
            if (!WindowsUninstaller.AdministratorsOnly(Environment.SystemDirectory))
                throw new Exception("System32 is changed only by administrators.");
            string own = Path.Combine(Path.GetTempPath(), "commutator-acl-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(own);
            try
            {
                if (WindowsUninstaller.AdministratorsOnly(own))
                    throw new Exception("A folder the user owns is not administrators-only.");
            }
            finally { Directory.Delete(own); }
        }

        private static void CopiesTheLogWithVersionsKindsAndChecksOnly()
        {
            // The window's state needs no VPNs here; the copy lists the kinds of these.
            bool copying = false;
            var client = new DesktopClient(fields =>
            {
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status": return new[] { "off", "VPN выключен", "Offline", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list":
                        return !copying ? new[] { "profiles" } : new[] { "profiles", "managed-" + new string('a', 32) + ".ovpn", "Офис office.example", "1",
                            "managed-" + new string('b', 32) + ".conf", "Дом", "1", "managed-" + new string('c', 32) + ".xray", "Ссылка", "1",
                            "managed-" + new string('d', 32) + ".xsub", "Подписка", "2" };
                    case "directions.diagnostic-report":
                        return new[] { "diagnostic-report", "1.2.3", "Маршрутизация: подключена · «Работа» (OpenVPN): подключён",
                            "10:00:00 UTC Ready", "NoResolvers interface=17 code=0" };
                    case "directions.dns-check":
                        return new[] { "dns-check", "Проверка DNS: Работа · VPN подключён · DNS VPN отвечает." };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => null);
            var json = new JavaScriptSerializer();
            string polled = client.Reply("{\"op\":\"poll\",\"view_log\":true}");
            var log = json.Deserialize<Dictionary<string, object>>(polled)["log"] as Dictionary<string, object>;
            if (log == null)
                throw new Exception("The log was not sent: " + polled);
            Equal("Коммутатор " + typeof(DesktopClient).Assembly.GetName().Version.ToString(3) +
                ", служба 1.2.3\nМаршрутизация: подключена · «Работа» (OpenVPN): подключён", (string)log["summary"]);
            Equal("10:00:00 UTC Ready|NoResolvers interface=17 code=0",
                string.Join("|", ((System.Collections.ArrayList)log["lines"]).Cast<string>()));

            copying = true;
            var preview = json.Deserialize<Dictionary<string, object>>(client.Reply(json.Serialize(new {
                op = "preview_log", text = log["summary"], lines = new[] { "[Внимание] Нет пути", "198.51.100.8", "NoResolvers interface=17 code=0" }
            })));
            var text = preview["report"] as string;
            if (text == null || !text.Contains("Проверка DNS: Работа") || text.Contains("198.51.100.8") ||
                !text.EndsWith("[Внимание] Нет пути\nадрес#1\nNoResolvers interface=17 code=0", StringComparison.Ordinal))
                throw new Exception("The preview must include checks and redacted lines in their original order.");
            var report = client.LogReport((string)log["summary"], new[] { "NoResolvers interface=17 code=0" })
                .Split(new[] { Environment.NewLine }, StringSplitOptions.None);
            Equal("6", report.Length.ToString());
            Equal("Маршрутизация: подключена · «Работа» (OpenVPN): подключён", report[1]);
            if (!report[2].StartsWith("Windows ", StringComparison.Ordinal) ||
                !report[2].Contains(" · VPN: OpenVPN, AmneziaWG, Xray, Xray · сформировано "))
                throw new Exception("The copy names the system and VPN kinds: " + report[2]);
            Equal("Проверка DNS: Работа · VPN подключён · DNS VPN отвечает.", report[3]);
            Equal("", report[4]);
            Equal("NoResolvers interface=17 code=0", report[5]);
            var extended = client.LogReport("Диагностика", new[] { "conflict ip=203.0.113.42 ip=2001:db8::1 peer 198.51.100.8" });
            if (!extended.Contains(" ip=203.0.113.42 ip=2001:db8::1") || extended.Contains("198.51.100.8"))
                throw new Exception("Only explicit diagnostic IP fields should be retained.");
            if (report.Any(line => line.Contains("Офис") || line.Contains(".example") || line.Contains("Ссылка") || line.Contains("Подписка")))
                throw new Exception("The copied log named a VPN.");

            // Whatever an engine line carries, the copy hides server addresses, keys, mail and certificate
            // fields, and keeps one alias per address so a route and a handshake still tie together.
            string key = Convert.ToBase64String(Enumerable.Repeat((byte)7, 32).ToArray());
            foreach (bool full in new[] { false, true })
            {
                string sensitive = "198.51.100.8 PrivateKey = " + key + " emailAddress=admin@acme.example";
                var lines = new List<string> { "[Внимание] " + sensitive };
                if (full) lines.AddRange(new[] { "", "Исходные записи", sensitive });
                var result = json.Deserialize<Dictionary<string, object>>(client.Reply(json.Serialize(new {
                    op = "preview_log", text = log["summary"], lines = lines
                })));
                var body = (string)result["report"];
                if (!body.Contains("[Внимание]") || body.Contains("198.51.100.8") || body.Contains(key) ||
                    body.Contains(".example") || body.Contains("Подписка") || body.Contains("Офис"))
                    throw new Exception("The log preview exposed private data.");
            }
            var engine = client.LogReport("Маршрутизация: подключена", new[]
            {
                "handshake with 198.51.100.8:51820 PrivateKey = " + key,
                "route 198.51.100.8 via 10.8.0.1, CN=Acme CA, emailAddress=admin@acme.example",
                "peer [2001:db8::8]:51820"
            }).Split(new[] { Environment.NewLine }, StringSplitOptions.None);
            string tail = string.Join("|", engine.Skip(engine.Length - 3));
            Equal("handshake with адрес#1:51820 PrivateKey = BwcH…|route адрес#1 via 10.8.0.1, CN=<скрыто>, emailAddress=<скрыто>|" +
                "peer [адрес#2]:51820", tail);
            if (engine.Any(line => line.Contains("198.51.100.8") || line.Contains(key) || line.Contains("acme.example")))
                throw new Exception("The copied log exposed a server address, a key or a mail address.");
        }

        private static void AnswersQuestionsByButtonPlace()
        {
            Equal("0", DesktopClient.Answer(System.Windows.Forms.DialogResult.OK, 2).ToString());
            Equal("1", DesktopClient.Answer(System.Windows.Forms.DialogResult.Cancel, 2).ToString());
            Equal("0", DesktopClient.Answer(System.Windows.Forms.DialogResult.Yes, 3).ToString());
            Equal("1", DesktopClient.Answer(System.Windows.Forms.DialogResult.No, 3).ToString());
            Equal("2", DesktopClient.Answer(System.Windows.Forms.DialogResult.Cancel, 3).ToString());
        }

        private sealed class StartingTunnel : RoutingTunnel
        {
            private int remaining;
            public StartingTunnel(uint index, int polls, string dns)
            {
                remaining = polls;
                Upstream = new DnsUpstream(index) { AdapterDns = new[] { IPAddress.Parse(dns) } };
                Endpoints.Add(IPAddress.Parse("192.0.2.1"), () => { });
            }

            public override bool Refresh(Action<IPAddress> reserve)
            {
                bool previous = Upstream.Connected;
                Upstream.Connected = --remaining <= 0;
                return previous != Upstream.Connected;
            }

            public bool Exited;
            public int Disposals;
            public override bool HasExited { get { return Exited; } }
            public override Task<string> ExitMessageAsync() { throw new NotSupportedException(); }
            public override bool IsRestored() { return true; }
            public override Task WaitForExitAsync() { return Task.CompletedTask; }
            public override void Dispose() { Disposals++; }
        }

        private static void ChecksHandshakeReadFailures()
        {
            var log = new List<string>();
            var state = new WireGuardTunnel.HandshakeMonitor();
            var failed = WireGuardTunnel.HandshakeRead.Failure("exit", 7);
            var fresh = WireGuardTunnel.HandshakeRead.Parse("private-peer\t910\r\n");
            var zero = WireGuardTunnel.HandshakeRead.Parse("private-peer\t0\n");
            if (!state.Observe(failed, 71, log.Add) || state.IsFresh(1000))
                throw new Exception("Startup without a handshake must stay closed.");
            state.Observe(fresh, 71, log.Add);
            if (!state.IsFresh(1000) || !state.Observe(failed, 71, log.Add) ||
                !state.IsFresh(1001) || state.IsFresh(1090))
                throw new Exception("A failed read changed the original handshake lifetime.");
            state.Observe(fresh, 71, log.Add);
            if (!state.IsFresh(1005) || !log.Any(s => s.Contains("exit") && s.Contains("код=7")) ||
                !log.Any(s => s.Contains("восстановлено")))
                throw new Exception("Missing handshake recovery evidence.");
            state.Observe(failed, 71, log.Add);
            if (state.Observe(failed, 71, log.Add) || state.IsFresh(1006))
                throw new Exception("Repeated failures must close the path.");
            state.Observe(fresh, 71, log.Add);
            if (state.Observe(zero, 71, log.Add) || state.IsFresh(1007))
                throw new Exception("A confirmed zero must immediately close the path.");
            state.Observe(WireGuardTunnel.HandshakeRead.Parse("private-peer\tbad"), 71, log.Add);
            if (state.IsFresh(1008) || log.Any(s => s.Contains("private-peer")) || !log.Any(s => s.Contains("format")))
                throw new Exception("Malformed handshake output was accepted or logged.");
        }

        private static void ChecksInitialLaunches()
        {
            Func<Task> retry = () => Task.CompletedTask;
            Func<string, Task> stop = key => { throw new Exception("Unexpected stop."); };
            foreach (bool initial in new[] { true, false })
            {
                var pool = new TunnelPool<string>(new EndpointRetries());
                var release = new TaskCompletionSource<bool>();
                int started = 0;
                var run = pool.ApplyAsync(new[] { "a", "b", "c", "d", "e", "A" }, async (key, token) =>
                {
                    Interlocked.Increment(ref started);
                    await release.Task;
                    return key;
                }, stop, null, initial ? retry : null, CancellationToken.None);
                if (started != (initial ? 4 : 1) || run.IsCompleted)
                    throw new Exception("Wrong startup concurrency.");
                release.SetResult(true);
                if (!run.GetAwaiter().GetResult() || started != 5 || pool.Items.Count != 5)
                    throw new Exception("Duplicate or missing tunnel.");
            }

            foreach (bool cancel in new[] { false, true })
            using (var source = new CancellationTokenSource())
            {
                var pool = new TunnelPool<string>(new EndpointRetries());
                var drained = new TaskCompletionSource<bool>();
                var interrupted = new TaskCompletionSource<bool>();
                var failure = new TaskCompletionSource<string>();
                var run = pool.ApplyAsync(new[] { "slow", "fails" }, async (key, token) =>
                {
                    if (key == "fails") return await failure.Task;
                    using (token.Register(() => interrupted.TrySetResult(true)))
                        await drained.Task;
                    token.ThrowIfCancellationRequested();
                    return key;
                }, stop, null, retry, source.Token);
                if (cancel) { source.Cancel(); failure.SetCanceled(); }
                else failure.SetException(new VpnEndpointRoutePendingException());
                if (!interrupted.Task.Wait(3000) || run.IsCompleted)
                    throw new Exception("Cleanup can race an unfinished adapter.");
                drained.SetResult(true);
                try { run.GetAwaiter().GetResult(); throw new Exception("Swallowed startup error."); }
                catch (VpnEndpointRoutePendingException) { if (cancel) throw; }
                catch (OperationCanceledException) { if (!cancel) throw; }
            }

            var delayed = new TaskCompletionSource<string>();
            var partial = new TunnelPool<string>(new EndpointRetries());
            int lookup = 0, retries = 0;
            var pending = partial.ApplyAsync(new[] { "work", "dns" }, (key, token) =>
            {
                if (key == "work") return delayed.Task;
                if (++lookup == 1) return Task.FromException<string>(new VpnEndpointDnsException());
                return Task.FromResult(key);
            }, stop, null, () =>
            {
                if (!partial.Items.ContainsKey("work")) throw new Exception("Premature DNS retry.");
                retries++;
                return Task.CompletedTask;
            }, CancellationToken.None);
            delayed.SetResult("running");
            if (!pending.GetAwaiter().GetResult() || retries != 1 || lookup != 2 || partial.Items.Count != 2)
                throw new Exception("DNS retry did not retain the successful engine.");
        }

        private static void ChecksStartupTimings()
        {
            var ready = new StartingTunnel(11, 1, "198.51.100.53");
            var slow = new StartingTunnel(12, 3, "198.51.100.54");
            var failed = new StartingTunnel(13, 3, "198.51.100.55") { Exited = true };
            var group = new[] { ready, slow, failed };
            var log = new List<string>();
            foreach (var tunnel in group) tunnel.EngineStarted(System.Diagnostics.Stopwatch.StartNew(), log.Add);
            if (log.Count != 3 || log.Any(line => !line.Contains(" · запуск=")))
                throw new Exception("Missing engine launch duration.");
            log.Clear();
            OpenVpnSession.PrepareTunnelsAsync(group, null, () => true, CancellationToken.None, 0, log.Add)
                .GetAwaiter().GetResult();
            if (log.Count != 3 || !log[0].Contains("if=11 · готов") || !log[1].Contains("истекло ожидание") ||
                !log[2].Contains("отказ") || log.Any(line => line.Contains("198.51.") || !line.EndsWith(" мс")) ||
                group.Any(tunnel => tunnel.Starting))
                throw new Exception("Wrong startup log: " + string.Join("|", log));
            var addresses = new[] { IPAddress.Parse("192.0.2.11"), IPAddress.Parse("2001:db8::11") };
            ready.ReserveAddresses(addresses, Array.Empty<RoutingTunnel>());
            foreach (var address in addresses)
            {
                try { slow.ReserveAddresses(new[] { address }, new[] { ready }); throw new Exception("Overlapping address."); }
                catch (OpenVpnSessionException) { }
            }
            if (WireGuardTunnel.PollMilliseconds(true, 1) != 500 || WireGuardTunnel.PollMilliseconds(true, 8) != 500 ||
                WireGuardTunnel.PollMilliseconds(true, 9) != 2000 || WireGuardTunnel.PollMilliseconds(false, 1) != 2000 ||
                WireGuardTunnel.PollMilliseconds(true, 0) != 2000)
                throw new Exception("Fast handshake polling must be bounded and limited to startup.");
        }

        private static void ChecksWireGuardAddresses()
        {
            var v4 = IPAddress.Parse("192.0.2.7");
            var v6 = IPAddress.Parse("2001:db8::7");
            var addresses = new[] { v4, v6 };
            foreach (var address in addresses)
                foreach (DuplicateAddressDetectionState state in Enum.GetValues(typeof(DuplicateAddressDetectionState)))
                {
                    var actual = WireGuardTunnel.AddressState(addresses, candidate =>
                        candidate.Equals(address) ? state : DuplicateAddressDetectionState.Preferred);
                    Equal(state.ToString(), actual.ToString());
                }
            var conflict = WireGuardTunnel.AddressState(addresses, address => address.Equals(v4) ?
                DuplicateAddressDetectionState.Tentative : DuplicateAddressDetectionState.Duplicate);
            Equal("Duplicate", conflict.ToString());
            var diagnostics = new DnsDiagnostics();
            diagnostics.RecordTunnelAddress(55, conflict);
            if (!diagnostics.Snapshot().Single().EndsWith("TunnelAddressUnavailable interface=55 code=0 addressState=Duplicate",
                StringComparison.Ordinal))
                throw new Exception("Missing address conflict in diagnostics.");
        }

        private static byte[] MixedEndpointAnswer(byte[] request, IPAddress ipv4)
        {
            var reply = AnswerWithAddress(request, ipv4);
            reply[7] = 2;
            return reply.Concat(new byte[] { 0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16 })
                .Concat(IPAddress.Parse("2001:db8::1").GetAddressBytes()).ToArray();
        }

        private static void ChecksEndpointStartupWithMixedDns()
        {
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
                MixedEndpointAnswer(request, IPAddress.Parse("192.0.2.9"))))
                Equal("192.0.2.9", trial.Session.ResolveEndpoints("vpn.test", CancellationToken.None).Single().ToString());
        }

        private static void PreparesTrustedConnectionBeforeDns()
        {
            using (var trial = new RoutingTrial())
            {
                var profiles = new VpnProfiles(trial.folder);
                var original = Path.Combine(trial.folder, "nested.ovpn");
                var files = new List<string>();
                const string block = "<connection>\r\n  remote vpn.example 1194 udp\r\n</connection>\r\n";
                const string source = "client\r\n" + block + "ca relative.crt\r\n";
                var server = IPAddress.Parse("192.0.2.10");
                IPv4Network[] networks;
                File.WriteAllText(original, source);
                try
                {
                    int lookups = 0;
                    var reserved = new List<IPAddress>();
                    string runtime = profiles.PrepareTrusted(original, files, host =>
                    {
                        Equal("vpn.example", host);
                        lookups++;
                        return new[] { server };
                    }, out networks, reserved.Add);
                    Equal("1", lookups.ToString());
                    Equal("192.0.2.10", reserved.Single().ToString());
                    Equal(source, File.ReadAllText(original));
                    Equal(source.Replace("vpn.example", server.ToString()), File.ReadAllText(runtime));

                    // A connection accepts only one remote. Keep OpenVPN's own address
                    // selection when the answer or the administrator's layout is ambiguous.
                    Equal(original, profiles.PrepareTrusted(original, files,
                        host => new[] { server, IPAddress.Parse("192.0.2.11") }, out networks, reserved.Add));
                    var attempted = new List<IPAddress>();
                    Equal(original, profiles.PrepareTrusted(original, files,
                        host => new[] { server, IPAddress.Parse("192.0.2.11") }, out networks, address =>
                        {
                            attempted.Add(address);
                            if (!address.Equals(server)) throw new VpnEndpointRoutePendingException();
                        }));
                    Equal("192.0.2.10,192.0.2.11", string.Join(",", attempted));
                    File.WriteAllText(original, source.Replace("vpn.example", server.ToString()));
                    Equal(original, profiles.PrepareTrusted(original, files,
                        host => SplitDnsProxy.ResolveEndpoints(host, 7, Array.Empty<IPAddress>(), CancellationToken.None),
                        out networks, reserved.Add));
                    Equal(original, profiles.PrepareTrusted(original, files, host => new[] { server }, out networks,
                        address => { throw new VpnEndpointRoutePendingException(); }));
                    foreach (string advanced in new[] { source + block, source + "config other.ovpn\n",
                        source + "socks-proxy proxy.example 1080\n", source + "remote-random-hostname\n",
                        source + "<connection>\nremote \"other.example\" 443\n</connection>\n",
                        source.Replace("  remote", "  http-proxy proxy.example 8080\r\n  remote") })
                    {
                        File.WriteAllText(original, advanced);
                        Equal(original, profiles.PrepareTrusted(original, files, host => new[] { server }, out networks, reserved.Add));
                        Equal(original, profiles.PrepareTrusted(original, files,
                            host => { throw new VpnEndpointDnsException(); }, out networks, reserved.Add));
                    }
                }
                finally { VpnProfiles.ClearRuntimeDirectories(files); }
            }
        }

        private static void WaitsForInitialTunnels(bool workFirst)
        {
            using (var trial = new RoutingTrial())
            {
                var work = new StartingTunnel(11, workFirst ? 1 : 3, "198.51.100.53");
                var personal = new StartingTunnel(12, workFirst ? 3 : 1, "198.51.100.54");
                trial.Network.StartingResolver = personal.Upstream.AdapterDns.Single();
                trial.Network.HostUnreachableLookups = 1;
                var tunnels = new[] { work, personal };
                string firstDns = "";
                var service = new RoutingController(trial.folder, async (updates, stop, status) =>
                {
                    var settings = updates.Current;
                    if (!await OpenVpnSession.PrepareTunnelsAsync(tunnels, (tunnel, address) => { },
                        () => settings == updates.Current, stop))
                        return;
                    var paths = new Dictionary<string, DnsUpstream> {
                        { settings.Items[0].Profile, work.Upstream }, { settings.Items[1].Profile, personal.Upstream }
                    };
                    if (!await trial.Session.ConfigureInitialAsync(settings, paths, () => settings == updates.Current, stop,
                        () => { foreach (var tunnel in tunnels) tunnel.Refresh(null); }))
                        return;
                    firstDns = string.Join("|", new[] { RoutingTrial.Work, RoutingTrial.Personal, RoutingTrial.Direct }
                        .Select(name => trial.Session.SelectDns(name).Servers.Single().Index));
                    updates.Applied = settings;
                    updates.Health = settings.Items.ToDictionary(item => item.Id, item =>
                        trial.Session.DecisionFor(item).Health(item.Profile == RoutingDirections.Direct ||
                            paths[item.Profile].Servers.Length != 0));
                    status("State", Array.Empty<string>());
                    updates.InitialPolicy.TrySetResult(true);
                    await Task.Delay(Timeout.Infinite, stop);
                }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: trial.Network.SetGuard);
                try
                {
                    File.WriteAllText(Path.Combine(trial.folder, "work.ovpn"), "");
                    string personalId = "managed-" + Guid.NewGuid().ToString("N");
                    File.WriteAllText(Path.Combine(trial.folder, personalId + ".wgprofile"), "");
                    service.Dispatch(new[] { "directions.apply.v2", "personal",
                        "work", "Работа", "1", "work.ovpn", "0", "work.test",
                        "personal", "Личный", "1", personalId + ".conf", "1", "",
                        "direct", "Напрямую", "1", "direct", "1", RoutingTrial.Direct });
                    service.StartSavedDirections(Alice).GetAwaiter().GetResult();
                    var first = service.Dispatch(new[] { "directions.desktop-status" });
                    Equal("Connected|Ready|Ready|Ready", first[2] + "|" + first[6] + "|" + first[9] + "|" + first[12]);
                    Equal("11|12|7", firstDns);
                    Equal("0", trial.Diagnostics.Snapshot().Length.ToString());
                    var report = service.Dispatch(new[] { "directions.diagnostic-report" });
                    if (report.Any(line => line.Contains("работает частично")) ||
                        !report[2].Contains("«Личный» (AmneziaWG): подключён"))
                        throw new Exception("Unexpected initial VPN status: " + report[2]);
                }
                finally { service.BeginShutdown().GetAwaiter().GetResult(); }
            }
        }

        private static void WaitsForInitialDnsReply()
        {
            int calls = 0;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                if (Interlocked.Increment(ref calls) == 1) throw new IOException();
                return AnswerA(request, "203.0.113.42");
            }))
            {
                var settings = new RoutingDirections("personal", new[] {
                    new RoutingDirection("personal", "Личный", true, "personal.conf", "")
                });
                var tunnel = new DnsUpstream(12) { Connected = true, SupportsIPv6 = true,
                    AdapterDns = new[] { IPAddress.Parse("198.51.100.54") } };
                var paths = new Dictionary<string, DnsUpstream> { { "personal.conf", tunnel } };
                var startup = trial.Session.ConfigureInitialAsync(settings, paths, () => true, CancellationToken.None, () => { });
                if (startup.IsCompleted && calls == 0)
                    throw new Exception("Startup returned before DNS answered: probes=" + calls +
                        " fallback=" + trial.Network.Policy.Fallback);
                if (!startup.GetAwaiter().GetResult() || calls != 2)
                    throw new Exception("Startup did not wait for a usable DNS response.");
            }
        }

        private static void WaitsForInitialResolverRoute()
        {
            using (var trial = new RoutingTrial())
            {
                var resolver = IPAddress.Parse("198.51.100.54");
                var personal = new DnsUpstream(55) { Connected = true, AdapterDns = new[] { resolver } };
                var settings = new RoutingDirections("personal", new[] {
                    new RoutingDirection("personal", "Личный", true, "personal.conf", "")
                });
                trial.Network.StartingResolver = resolver;
                trial.Network.HostUnreachableLookups = 4;
                var paths = new Dictionary<string, DnsUpstream> { { "personal.conf", personal } };
                bool refreshed = false;
                var startup = trial.Session.ConfigureInitialAsync(settings, paths, () => true, CancellationToken.None,
                    () => refreshed = true);
                if (trial.Session.SelectUpstream(RoutingTrial.Personal) != null || trial.Network.Policy.Fallback != 0)
                    throw new Exception("Traffic or DNS was published before Windows selected the resolver route.");
                if (!startup.GetAwaiter().GetResult() || !refreshed) throw new Exception("Tunnel readiness was not rechecked.");
                if (personal.Servers.Length == 0 || trial.Session.PendingDirections().Any() ||
                    trial.Diagnostics.Snapshot().Length != 0)
                    throw new Exception("Premature DNS startup: " + string.Join(" | ", trial.Diagnostics.Snapshot()));
                Equal("55", personal.Servers.Single().Index.ToString());
                Equal("DirectionInterface 55 personal", trial.Session.DiagnosticInterfaces(settings.Items).Single());
                Equal("0", trial.Network.CapturedRouteTables.ToString());

                // A later failure on the same adapter must be visible immediately.
                trial.Network.HostUnreachableLookups = 20;
                trial.Session.Configure(settings, paths);
                Equal("0", personal.Servers.Length.ToString());
                Equal("1", trial.Network.CapturedRouteTables.ToString());
                if (!trial.Session.DiagnosticInterfaces(settings.Items).Contains("DirectionDnsUnavailable personal"))
                    throw new Exception("The log must report the current resolver state.");
                var moved = new RoutingDirections("other", new[] {
                    new RoutingDirection("other", "Другое", true, "personal.conf", "")
                });
                trial.Session.Configure(moved, paths);
                if (trial.Session.DiagnosticInterfaces(moved.Items).Any(s => s.StartsWith("DirectionInterface ")))
                    throw new Exception("An old event was attributed to another direction.");
            }
        }

        private static void EndsInitialResolverWait()
        {
            using (var trial = new RoutingTrial())
            using (var stop = new CancellationTokenSource())
            {
                var resolver = IPAddress.Parse("198.51.100.54");
                var personal = new DnsUpstream(55) { Connected = true, AdapterDns = new[] { resolver } };
                var settings = new RoutingDirections("personal", new[] {
                    new RoutingDirection("personal", "Личный", true, "personal.conf", "")
                });
                var paths = new Dictionary<string, DnsUpstream> { { "personal.conf", personal } };
                trial.Network.StartingResolver = resolver;
                trial.Network.HostUnreachableLookups = 100;
                Action unexpected = () => { throw new Exception("Refreshed a cancelled session."); };
                var pending = trial.Session.ConfigureInitialAsync(settings, paths, () => true, stop.Token, unexpected);
                stop.Cancel();
                try { pending.GetAwaiter().GetResult(); throw new Exception("Ignored cancellation during DNS startup."); }
                catch (OperationCanceledException) { }

                bool current = true;
                pending = trial.Session.ConfigureInitialAsync(settings, paths, () => current, CancellationToken.None, unexpected);
                current = false;
                if (pending.GetAwaiter().GetResult() || trial.Network.Policy.Fallback != 0 ||
                    trial.Session.SelectUpstream(RoutingTrial.Personal) != null || trial.Diagnostics.Snapshot().Any())
                    throw new Exception("A superseded configuration published routes or DNS.");

                if (!trial.Session.ConfigureInitialAsync(settings, paths, () => true, CancellationToken.None, () => { }, timeoutMs: 0)
                    .GetAwaiter().GetResult() || trial.Session.SelectUpstream(RoutingTrial.Personal).Servers.Any() ||
                    !trial.Session.PendingDirections().Contains(settings.Items[0]))
                    throw new Exception("A persistent DNS failure must leave the direction pending without a resolver.");
                var report = trial.Diagnostics.Snapshot();
                if (!report.Any(line => line.Contains("RouteNotSelected interface=55 code=1232")) ||
                    !report.Any(line => line.Contains("ResolverRouteSnapshot interface=55") && line.Contains("exactRouteCode=0")))
                    throw new Exception("A persistent route failure lost its diagnostics.");
                trial.Network.HostUnreachableLookups = 0;
                trial.Session.RetryRoutes();
                Equal("55", personal.Servers.Single().Index.ToString());
                if (!trial.Diagnostics.Snapshot().Any(line => line.Contains("ResolverRouteRecovered interface=55")))
                    throw new Exception("Missing resolver recovery after timeout.");
            }
        }

        private static void RejectsWrongInitialResolverRoute()
        {
            using (var trial = new RoutingTrial())
            {
                var resolver = IPAddress.Parse("198.51.100.54");
                var personal = new DnsUpstream(55) { Connected = true, AdapterDns = new[] { resolver } };
                var settings = new RoutingDirections("personal", new[] {
                    new RoutingDirection("personal", "Личный", true, "personal.conf", "")
                });
                trial.Network.RedirectedHost = resolver;
                var paths = new Dictionary<string, DnsUpstream> { { "personal.conf", personal } };
                var startup = trial.Session.ConfigureInitialAsync(settings, paths, () => true, CancellationToken.None,
                    () => { throw new Exception("A different interface must not trigger the startup wait."); });
                if (!startup.GetAwaiter().GetResult() || personal.Servers.Any() ||
                    !trial.Diagnostics.Snapshot().Any(line => line.Contains("ResolverRouteNotSelected interface=55") &&
                        line.Contains("selectedInterface=25")))
                    throw new Exception("A resolver on the wrong interface was accepted or not reported.");
                trial.Session.RetryRoutes();
                if (personal.Servers.Any() || !trial.Session.PendingDirections().Contains(settings.Items[0]))
                    throw new Exception("A persistent resolver mismatch opened the tunnel.");
                trial.Network.RedirectedHost = null;
                trial.Session.RetryRoutes();
                Equal("55", personal.Servers.Single().Index.ToString());
                if (trial.Session.PendingDirections().Any())
                    throw new Exception("DNS was not restored after Windows selected the tunnel.");
            }
        }

        private static void EndsInitialWaitOnFailureOrCancellation()
        {
            var ready = new StartingTunnel(11, 1, "198.51.100.53");
            var delayed = new StartingTunnel(12, 2, "198.51.100.54");
            var tunnels = new[] { ready, delayed };
            Action<RoutingTunnel, IPAddress> reserve = (tunnel, address) => { };
            if (!OpenVpnSession.PrepareTunnelsAsync(tunnels, reserve, () => true, CancellationToken.None, timeoutMs: 0)
                .GetAwaiter().GetResult() || !ready.Upstream.Connected || delayed.Upstream.Connected)
                throw new Exception("The deadline must preserve the working tunnel and report the outage.");
            delayed.Refresh(null);
            if (!delayed.Upstream.Connected) throw new Exception("A late handshake could not recover.");

            var failed = new StartingTunnel(12, 2, "198.51.100.54") { Exited = true };
            if (!OpenVpnSession.PrepareTunnelsAsync(new[] { failed }, reserve, () => true, CancellationToken.None)
                .GetAwaiter().GetResult() || failed.Upstream.Connected)
                throw new Exception("An exited engine should not delay startup.");
            var waiting = new StartingTunnel(12, 3, "198.51.100.54");
            using (var stop = new CancellationTokenSource())
            {
                var pending = OpenVpnSession.PrepareTunnelsAsync(new[] { waiting }, reserve, () => true, stop.Token);
                stop.Cancel();
                try { pending.GetAwaiter().GetResult(); throw new Exception("Ignored stop during startup."); }
                catch (OperationCanceledException) { }
            }
            if (OpenVpnSession.PrepareTunnelsAsync(new[] { waiting }, reserve, () => false, CancellationToken.None)
                .GetAwaiter().GetResult())
                throw new Exception("Superseded settings reached initial routing.");
        }

        private static void RequiresConfirmedDirections()
        {
            using (var trial = new RoutingTrial())
            {
                var settings = new RoutingDirections("work", new[] {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "") });
                File.WriteAllText(Path.Combine(trial.folder, "work.ovpn"), "");
                var started = new TaskCompletionSource<Action<DirectionHealth>>();
                var service = new RoutingController(trial.folder, (updates, stop, status) =>
                {
                    status("Starting", Array.Empty<string>());
                    started.SetResult(health =>
                    {
                        updates.Applied = updates.Current;
                        updates.Health = new Dictionary<string, DirectionHealth> { { "work", health } };
                        status("State", new[] { "work", "Private detail" });
                    });
                    return Task.Delay(Timeout.Infinite, stop);
                }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: trial.Network.SetGuard);
                try
                {
                    service.Dispatch(settings.Fields("directions.apply.v2"));
                    service.Dispatch(new[] { "directions.start" });
                    var report = started.Task.GetAwaiter().GetResult();
                    Func<string[]> desktop = () => service.Dispatch(new[] { "directions.desktop-status" });
                    Equal("Starting", desktop()[2]);
                    Equal("Guarded", desktop()[6]);
                    Func<int> timings = () => service.Dispatch(new[] { "directions.diagnostic-report" })
                        .Count(line => line.Contains("все направления готовы · от начала включения="));
                    Equal("0", timings().ToString());
                    report(DirectionHealth.Ready);
                    report(DirectionHealth.Ready);
                    Equal("1", timings().ToString());
                    Equal("Connected", desktop()[2]);
                    Equal("Ready", desktop()[6]);
                    service.Dispatch(settings.Fields("directions.apply.v2"));
                    Equal("Starting", desktop()[2]);
                    Equal("Connecting", desktop()[6]);
                    string summary = service.Dispatch(new[] { "directions.diagnostic-report" })[2];
                    if (summary.Contains("подключён") || summary.Contains("Private detail"))
                        throw new Exception("Stale or private detail in log summary: " + summary);
                    report(DirectionHealth.Blocked);
                    Equal("Disconnected", desktop()[2]);
                    Equal("Blocked", desktop()[6]);
                    report(DirectionHealth.DirectFallback);
                    Equal("DirectFallback", desktop()[6]);
                    service.Dispatch(new[] { "directions.stop" });
                    WaitUntil(() => desktop()[2] == "Off");
                    Equal("напрямую: VPN выключен", service.Dispatch(new[] { "directions.site-route", "", "203.0.113.42" })[0]);
                }
                finally { service.BeginShutdown().GetAwaiter().GetResult(); }
            }
        }

        private static void ChecksImplicitExitWhileRouteIsPending()
        {
            using (var trial = new RoutingTrial())
            {
                var disabled = new RoutingDirection("rest", "Остальное", false, "work.ovpn", "");
                var session = trial.Session;
                session.Configure(new RoutingDirections(disabled.Id, new[] { disabled }), new Dictionary<string, DnsUpstream>());
                trial.Network.RedirectedHost = trial.Site;
                Reject(trial.HoldAnswer(RoutingTrial.Personal));
                if (!session.PendingDirections().Contains(null))
                    throw new Exception("The implicit direct exit is still waiting for its host route.");
                Equal("заблокировано: маршрут ещё не подтверждён", session.DescribeSite(RoutingTrial.Personal, "")[0]);
                trial.Network.RedirectedHost = null;
                session.RetryRoutes();
                Equal("0", session.PendingDirections().Count.ToString());
                Equal("напрямую", session.DescribeSite(RoutingTrial.Personal, trial.Site.ToString())[0]);
            }
        }

        private static void ChecksDirectExitWithoutIPv6()
        {
            using (var trial = new RoutingTrial(gateway6: IPv6Gateway.Read(() => null)))
            {
                var session = trial.Session;
                var direct = new RoutingDirection("direct", "Напрямую", true, "direct", "");
                session.Configure(new RoutingDirections(direct.Id, new[] { direct }), new Dictionary<string, DnsUpstream>());
                var upstream = session.SelectUpstream(RoutingTrial.Direct);
                var site6 = IPAddress.Parse("2001:db8::7");
                Action answer = () => session.AcceptAnswers(RoutingTrial.Direct, upstream, upstream.Servers, new[] { site6 });
                answer();
                Equal("7", trial.Network.Paths[site6]);
                Equal("0", session.PendingDirections().Count.ToString());
                trial.Network.Unreachable = site6;
                answer();
                Equal("заблокировано: нет маршрута IPv6 в обычной сети", session.DescribeSite(RoutingTrial.Direct, "")[0]);
                trial.Answer(RoutingTrial.Direct);
                Equal("напрямую", session.DescribeSite(RoutingTrial.Direct, "")[0]);
                answer();
                session.AcceptAnswers(RoutingTrial.Direct, upstream, upstream.Servers, new[] { trial.Site, site6 });
                for (int i = 0; i < 10; i++) session.RetryRoutes();
                Equal("0", session.PendingDirections().Count.ToString());
                Equal("0", trial.Network.Paths[site6]);
                Equal("7", trial.Network.Paths[trial.Site]);
                Equal("заблокировано: нет маршрута IPv6 в обычной сети", session.DescribeSite("", site6.ToString())[0]);
                Equal("1", trial.Diagnostics.Snapshot().Count(line => line.Contains("NoIPv6Gateway interface=7")).ToString());
                if (trial.Diagnostics.Snapshot().Any(line => line.Contains("RouteNotSelected ") || line.Contains("AnswerBlocked")))
                    throw new Exception("Unavailable direct IPv6 should not fill the DNS log.");
                trial.Advance(70);
                session.MaintainBindings();
                Equal("0", session.PendingDirections().Count.ToString());
                Equal("0", trial.Network.Paths[site6]);
                trial.Network.Unreachable = null;
                trial.Network.RedirectedHost = site6;
                Reject(answer);
                Equal("1", session.PendingDirections().Count.ToString());
                Equal("0", trial.Network.Paths[site6]);
                trial.Network.RedirectedHost = null;
                session.RetryRoutes();
                Equal("0", session.PendingDirections().Count.ToString());
                Equal("7", trial.Network.Paths[site6]);
            }
            using (var trial = new RoutingTrial())
            {
                trial.Configure(11);
                var upstream = trial.Session.SelectUpstream(RoutingTrial.Direct);
                var site6 = IPAddress.Parse("2001:db8::7");
                trial.Network.Unreachable = site6;
                Reject(() => trial.Session.AcceptAnswers(RoutingTrial.Direct, upstream, upstream.Servers, new[] { site6 }));
                Equal("1", trial.Session.PendingDirections().Count.ToString());
                Equal("0", trial.Network.Paths[site6]);
            }
        }

        private static void ChecksFailedGatewayLookup()
        {
            var failed = IPv6Gateway.Read(() => { throw new System.ComponentModel.Win32Exception(5); });
            using (var trial = new RoutingTrial(gateway6: failed))
            {
                trial.Configure(11, supportsIPv6: false);
                var session = trial.Session;
                var direct = session.SelectUpstream(RoutingTrial.Direct);
                var site = IPAddress.Parse("2001:db8::7");
                trial.Network.Unreachable = site;
                Reject(() => session.AcceptAnswers(RoutingTrial.Direct, direct, direct.Servers, new[] { site }));
                Equal("0", trial.Network.Paths[site]);
                Equal("1", session.PendingDirections().Count.ToString());
                if (session.ReportedNoGateway6 || !trial.Diagnostics.Snapshot().Any(line =>
                    line.Contains("IPv6GatewayLookupFailed interface=7 code=5")))
                    throw new Exception("A failed lookup cannot establish that the gateway is absent.");
                trial.Network.Unreachable = null;
                session.RetryRoutes();
                Equal("7", trial.Network.Paths[site]);
            }
        }

        private static void ChecksUnrelatedExpiry()
        {
            using (var trial = new RoutingTrial(gateway6: new IPv6Gateway(null)))
            {
                var session = trial.Session;
                var direct = new RoutingDirection("direct", "Напрямую", true, "direct", "");
                var settings = new RoutingDirections(direct.Id, new[] { direct });
                session.Configure(settings, new Dictionary<string, DnsUpstream>());
                var upstream = session.SelectUpstream(RoutingTrial.Direct);
                var site = IPAddress.Parse("2001:db8::7");
                trial.Network.Unreachable = site;
                session.AcceptAnswers(RoutingTrial.Direct, upstream, upstream.Servers, new[] { site });
                trial.Advance(70);
                session.MaintainBindings();
                trial.Network.IPv6Lookups = trial.Network.IPv6Invalidations = 0;
                for (int i = 0; i < 3; i++)
                {
                    trial.Answer(RoutingTrial.Direct);
                    trial.Advance(70);
                    session.MaintainBindings();
                    Equal("0", trial.Network.Paths[site]);
                }
                Equal("0|0", trial.Network.IPv6Lookups + "|" + trial.Network.IPv6Invalidations);
                trial.Network.Unreachable = null;
                session.AcceptAnswers(RoutingTrial.Direct, upstream, upstream.Servers, new[] { site });
                Equal("7", trial.Network.Paths[site]);
            }
        }

        private static void ReportsMissingIPv6Gateway(bool explicitExit)
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-direct-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            var network = new FakeRouting { Physical = 7, Unreachable = IPAddress.Parse("2001:db8::7") };
            var service = new RoutingController(folder, async (updates, stop, status) =>
            {
                var session = new SplitRoutingSession(folder, new IPv4Route { InterfaceIndex = 7 }, new IPv6Gateway(null),
                    new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, network);
                updates.BeginSession(session);
                try
                {
                    updates.Applied = updates.Current;
                    session.Configure(updates.Applied, new Dictionary<string, DnsUpstream>());
                    var direct = session.SelectUpstream(RoutingTrial.Direct);
                    session.AcceptAnswers(RoutingTrial.Direct, direct, direct.Servers, new[] { network.Unreachable });
                    var health = session.PendingDirections().Any() ? DirectionHealth.Pending : DirectionHealth.Ready;
                    updates.Health = updates.Applied.Items.Where(item => item.Enabled).ToDictionary(item => item.Id, item => health);
                    status("Ready", explicitExit ? new[] { "direct", "Подключён" } : Array.Empty<string>());
                    await Task.Delay(Timeout.Infinite, stop);
                }
                finally { updates.EndSession(); }
            }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: network.SetGuard);
            try
            {
                service.Dispatch(new[] { "directions.apply.v2", "direct", "direct", "Напрямую", explicitExit ? "1" : "0", "direct", "1", "" });
                service.Dispatch(new[] { "directions.start" });
                WaitUntil(() => service.Dispatch(new[] { "directions.desktop-status" })[2] == "Connected");
                var report = service.Dispatch(new[] { "directions.diagnostic-report" });
                var label = explicitExit ? "«Напрямую»: без VPN" : "Остальной трафик напрямую";
                if (!report[2].Contains(label + " · нет шлюза IPv6 в обычной сети"))
                    throw new Exception("Missing direct IPv6 limitation in diagnostics.");
                var status = service.Dispatch(new[] { "directions.desktop-status" });
                Equal(explicitExit ? "direct" : "", status[4]);
                Equal("NoIPv6Gateway", status[5]);
                var client = new DesktopClient(fields => service.Dispatch(fields), uri => null);
                var reply = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(client.Reply("{\"op\":\"poll\",\"view_log\":true}"));
                var state = (Dictionary<string, object>)reply["state"];
                var log = (Dictionary<string, object>)reply["log"];
                if (explicitExit) Equal("7", ((Dictionary<string, object>)log["interfaces"])["direct"].ToString());
                if (!explicitExit)
                {
                    Equal("нет шлюза IPv6 в обычной сети", (string)state["fallback_warning"]);
                    return;
                }
                Equal("", (string)state["fallback_warning"]);
                var row = (Dictionary<string, object>)((System.Collections.ArrayList)state["routes"])[0];
                var tunnel = (Dictionary<string, object>)row["tunnel"];
                Equal("protected|connected|нет шлюза IPv6 в обычной сети", state["phase"] + "|" + tunnel["phase"] + "|" + tunnel["traffic"]);
            }
            finally
            {
                service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static byte[] Resolve(this DnsForwarder forwarder, byte[] query, bool tcp, CancellationToken stop)
        {
            return forwarder.ResolveAsync(query, tcp, stop).GetAwaiter().GetResult();
        }

        private static void ChecksDnsRetryAndRecovery()
        {
            var calls = new List<string>();
            int timeouts = 2;
            Action onQuery = null;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                calls.Add(index + (tcp ? " TCP" : " UDP"));
                progress.Step = tcp ? DnsStep.Connect : DnsStep.Receive;
                if (onQuery != null) onQuery();
                if (timeouts-- > 0) throw new System.Net.Sockets.SocketException(10060);
                return AnswerA(request, "203.0.113.42");
            }))
            {
                trial.Configure(11);
                var session = trial.Session;
                var packet = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                Func<int> resolve = () => session.Forwarder.Resolve(packet, false, CancellationToken.None)[3] & 15;
                int result = resolve();
                if (result != 0 || string.Join(", ", calls) != "12 UDP, 12 UDP, 12 TCP")
                    throw new Exception("DNS timeout: code=" + result + " calls=" + string.Join(", ", calls));
                calls.Clear();
                timeouts = 3;
                Equal("2", resolve().ToString());
                Equal("12 UDP, 12 UDP, 12 TCP", string.Join(", ", calls));
                Equal("0", resolve().ToString());
                var log = string.Join(" ", trial.Diagnostics.Snapshot());
                if (!log.Contains("DnsRecovered interface=12") || !log.Contains("retries=4") ||
                    !log.Contains("timeouts=5") || log.Contains(".test") || log.Contains("203.0.113"))
                    throw new Exception("Missing DNS recovery or unsafe counters.");
                calls.Clear();
                timeouts = 1;
                Equal("0", resolve().ToString());
                Equal("12 UDP, 12 UDP", string.Join(", ", calls));
                calls.Clear();
                timeouts = 1;
                Equal("2", (session.Forwarder.Resolve(packet, true, CancellationToken.None)[3] & 15).ToString());
                Equal("12 TCP", string.Join(", ", calls));
                var detailed = trial.Diagnostics.Snapshot(extended: true);
                if (!detailed.Any(line => line.Contains("transport=Tcp") &&
                    line.Contains("probe=False qtype=1 input=Udp step=Connect retries=2 timeouts=3")) ||
                    !detailed.Any(line => line.Contains("input=Tcp step=Connect retries=0 timeouts=1") &&
                    line.Contains("deadlineExpired=False")) || detailed.Any(line => line.Contains(".test")))
                    throw new Exception("DNS timeouts lost the original transport or exposed a name.");
                calls.Clear();
                timeouts = 1;
                onQuery = () => trial.Network.RedirectedHost = session.SelectUpstream(RoutingTrial.Personal).Servers[0].Address;
                Equal("2", resolve().ToString());
                Equal("12 UDP", string.Join(", ", calls));
                trial.Network.RedirectedHost = null;
                using (var cancel = new CancellationTokenSource())
                {
                    onQuery = () => { cancel.Cancel(); throw new System.Net.Sockets.SocketException(10004); };
                    try { session.Forwarder.Resolve(packet, false, cancel.Token); }
                    catch (OperationCanceledException) { }
                    if (trial.Diagnostics.Snapshot().Any(line => line.Contains("10004")))
                        throw new Exception("Shutdown became a resolver failure.");
                }
                calls.Clear();
                timeouts = 1;
                onQuery = () => trial.Configure(11);
                Equal("2", resolve().ToString());
                Equal("12 UDP", string.Join(", ", calls));

                var work = new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test");
                var tunnel = new DnsUpstream(11) { Connected = true, AdapterDns = new[] {
                    IPAddress.Parse("198.51.100.53"), IPAddress.Parse("198.51.100.54") } };
                session.Configure(new RoutingDirections("work", new[] { work }),
                    new Dictionary<string, DnsUpstream> { { work.Profile, tunnel } });
                calls.Clear();
                onQuery = null;
                timeouts = 3;
                Equal("0", resolve().ToString());
                Equal("11 UDP, 11 UDP, 11 TCP, 11 UDP", string.Join(", ", calls));
                if (!trial.Diagnostics.Snapshot().Any(line => line.Contains("DnsRecovered interface=11")))
                    throw new Exception("Recovery on the tunnel's second resolver was lost.");
            }
        }

        private static void ChecksDnsDeadline()
        {
            var calls = new List<string>();
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                calls.Add(index + (tcp ? " TCP" : " UDP"));
                progress.Step = DnsStep.Receive;
                if (!stop.WaitHandle.WaitOne(3000)) throw new Exception("DNS attempt had no deadline.");
                throw new System.Net.Sockets.SocketException(10004);
            }))
            {
                trial.Configure(11);
                var clock = System.Diagnostics.Stopwatch.StartNew();
                var result = trial.Session.CheckConnection(new RoutingDirection("personal", "Личный", true,
                    "personal.ovpn", ""), CancellationToken.None);
                if (clock.ElapsedMilliseconds > SplitDnsProxy.TimeoutMilliseconds + 750 || !result.Contains("не ответил"))
                    throw new Exception("Unbounded DNS probe.");
                Equal("12 UDP, 12 UDP, 12 TCP", string.Join(", ", calls));
                var events = trial.Diagnostics.Snapshot();
                if (events.Any(line => line.Contains("10004")) ||
                    events.Count(line => line.Contains("Socket interface=12 code=10060")) != 1)
                    throw new Exception("A timed out probe must report a single timeout.");
                if (!trial.Diagnostics.Snapshot(extended: true).Any(line => line.Contains("probe=True") &&
                    line.Contains("step=Receive") && line.Contains("deadlineExpired=True") &&
                    line.Contains("attemptBudgetMs=") && line.Contains("elapsedMs=")))
                    throw new Exception("Missing DNS receive deadline details.");
            }
        }

        private static void ChecksProbeAttribution()
        {
            var log = new List<string>();
            var probe = new ConnectivityTrace(new[] { RoutingTrial.Personal }, log.Add);
            var ip = IPAddress.Parse("203.0.113.42");
            var before = DateTime.UtcNow.AddSeconds(-1);
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
                AnswerA(request, ip.ToString())))
            {
                trial.Configure(11);
                trial.Diagnostics.Connectivity = probe;
                foreach (string name in new[] { "other.test", RoutingTrial.Personal })
                {
                    var query = DnsQuestion.AddressQuery(name);
                    var answer = trial.Session.Forwarder.ResolveAsync(query, false, CancellationToken.None).GetAwaiter().GetResult();
                    DnsQuestion.Read(query).ValidateResponse(query, answer);
                }
            }
            if (log.Count != 1 || !log[0].Contains("dnsIf=12") || log[0].Contains(RoutingTrial.Personal))
                throw new Exception("NCSI DNS observation is missing or exposes names");
            var now = DateTime.UtcNow;
            Equal("web-address", probe.Match(now, ip, 6, 80));
            Equal("unverified-http", probe.Match(before, ip, 6, 80));
            Equal("unverified-http", probe.Match(now.AddMinutes(3), ip, 6, 80));
            Equal("unverified-dns", probe.Match(now, ip, 17, 53));
            Equal("сбор событий отключён · 0x80320013", ConnectivityTrace.ReadError(0x80320013));
            if (probe.Match(now, ip, 17, 80) != null || probe.Match(now, ip, 6, 443) != null)
                throw new Exception("Unrelated connection reported as an NCSI candidate");
            LeakProtection.CheckEventLayout();
            var group = new Guid("9820aa55-4437-4466-94b9-740f372e6d13");
            var guard = LeakProtection.GuardRules().First(rule => rule.Blocks);
            Equal("commutator-base", LeakProtection.ClassifyFilter(group, guard.Key, guard.Layer, 0x1001, "Commutator"));
            Equal("commutator-policy", LeakProtection.ClassifyFilter(group, Guid.Empty, guard.Layer, 0x1001, "Commutator"));
            Equal("other", LeakProtection.ClassifyFilter(Guid.Empty, guard.Key, guard.Layer, 0x1001, "Commutator"));
            Equal("unknown", LeakProtection.ClassifyFilter(group, guard.Key, guard.Layer, 0x1002, "Commutator"));
            Equal("unknown-removed", LeakProtection.UnknownOwner(0x80320003));
        }

        private static void CoalescesDnsBurst()
        {
            int calls = 0;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                Interlocked.Increment(ref calls);
                return AnswerA(request, "203.0.113.42");
            }))
            {
                trial.Configure(11);
                var session = trial.Session;
                var upstream = session.SelectUpstream(RoutingTrial.Personal);
                var query = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                var requests = Enumerable.Range(0, 93).Select(id =>
                {
                    var packet = (byte[])query.Clone();
                    packet[0] = (byte)id;
                    packet[1] = (byte)(255 - id);
                    return packet;
                }).ToArray();
                for (int i = 0; i < DnsUpstream.ConcurrentQueries; i++) upstream.Requests.Wait();
                var replies = requests.Select(packet =>
                    session.Forwarder.ResolveAsync(packet, false, CancellationToken.None)).ToArray();
                upstream.Requests.Release(DnsUpstream.ConcurrentQueries);
                var answers = Task.WhenAll(replies).GetAwaiter().GetResult();
                int failures = answers.Count(answer => (answer[3] & 15) == 2);
                if (failures != 0 || calls != 1)
                    throw new Exception("DNS burst: SERVFAIL=" + failures + " calls=" + calls + " " +
                        string.Join(" ", trial.Diagnostics.Snapshot()));
                for (int i = 0; i < answers.Length; i++)
                    DnsQuestion.Read(requests[i]).ValidateResponse(requests[i], answers[i]);
                Equal(DnsUpstream.ConcurrentQueries.ToString(), upstream.Requests.CurrentCount.ToString());
            }
        }

        private static void SeparatesDnsExchanges()
        {
            int calls = 0;
            Action duringExchange = null;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                calls++;
                var action = duringExchange;
                duringExchange = null;
                if (action != null) action();
                return AnswerWithAddress(request, request[request.Length - 3] == 28
                    ? IPAddress.IPv6Loopback : IPAddress.Loopback);
            }))
            {
                trial.Configure(11);
                var forwarder = trial.Session.Forwarder;
                var query = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                var otherId = (byte[])query.Clone();
                otherId[1] ^= 1;
                var ipv6 = (byte[])query.Clone();
                ipv6[ipv6.Length - 3] = 28;
                var flags = (byte[])query.Clone();
                flags[3] ^= 0x10;
                Task<byte[]> joined = null;
                duringExchange = () =>
                {
                    joined = forwarder.ResolveAsync(otherId, false, CancellationToken.None);
                    if (joined.IsCompleted) throw new Exception("Duplicate DNS query did not wait for the reply.");
                    foreach (var independent in new[] {
                        forwarder.ResolveAsync(query, true, CancellationToken.None),
                        forwarder.ResolveAsync(ipv6, false, CancellationToken.None),
                        forwarder.ResolveAsync(flags, false, CancellationToken.None) })
                        if (!independent.IsCompleted || (independent.Result[3] & 15) != 0)
                            throw new Exception("Different DNS requests shared a reply.");
                };
                var first = forwarder.Resolve(query, false, CancellationToken.None);
                DnsQuestion.Read(otherId).ValidateResponse(otherId, joined.Result);
                DnsQuestion.Read(query).ValidateResponse(query, first);
                Equal("4", calls.ToString());
                if (!trial.Diagnostics.Snapshot().Any(line => line.Contains("joined=1") && line.Contains("received=5") &&
                    line.Contains("fallback=5") && line.Contains("A=4 AAAA=1")))
                    throw new Exception("The diagnostic log lost the duplicate DNS request.");
                duringExchange = () =>
                {
                    joined = forwarder.ResolveAsync(otherId, false, CancellationToken.None);
                    throw new IOException();
                };
                Equal("2", (forwarder.Resolve(query, false, CancellationToken.None)[3] & 15).ToString());
                Equal("2", (joined.Result[3] & 15).ToString());
                DnsQuestion.Read(otherId).ValidateResponse(otherId, joined.Result);
                // The direct upstream survives Configure, but its policy generation changes.
                query = DnsQuestion.AddressQuery(RoutingTrial.Direct);
                otherId = (byte[])query.Clone();
                otherId[0] ^= 1;
                duringExchange = () =>
                {
                    joined = forwarder.ResolveAsync(otherId, false, CancellationToken.None);
                    trial.Configure(11);
                    var fresh = forwarder.ResolveAsync(query, false, CancellationToken.None);
                    if (!fresh.IsCompleted || (fresh.Result[3] & 15) != 0)
                        throw new Exception("A new policy reused an old DNS exchange.");
                };
                Equal("2", (forwarder.Resolve(query, false, CancellationToken.None)[3] & 15).ToString());
                Equal("2", (joined.Result[3] & 15).ToString());
                Equal("7", calls.ToString());
            }
        }

        private static void RejectsStaleSharedAnswers()
        {
            using (var trial = new RoutingTrial())
            {
                trial.Configure(11);
                var selection = trial.Session.SelectDns(RoutingTrial.Personal);
                var addresses = new[] { trial.Site };
                trial.Answer(RoutingTrial.Personal);
                if (!trial.Session.CanShareAnswer(selection, addresses))
                    throw new Exception("A current DNS answer was rejected.");
                Reject(() => trial.Answer(RoutingTrial.Work));
                if (trial.Session.CanShareAnswer(selection, addresses))
                    throw new Exception("An address blocked by a later conflict escaped to a DNS waiter.");
            }
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
                AnswerA(request, "203.0.113.42")))
            {
                trial.Configure(11);
                trial.Answer(RoutingTrial.Work);
                var query = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                Equal("2", (trial.Session.Forwarder.Resolve(query, false, CancellationToken.None)[3] & 15).ToString());
                var log = trial.Diagnostics.Snapshot();
                if (log.Count(line => line.Contains("AnswerBlocked interface=12 code=0 reason=conflict family=IPv4")) != 1 ||
                    log.Any(line => line.Contains("AnswerRejected")))
                    throw new Exception("DNS conflict must have one specific cause.");
                var conflict = trial.Diagnostics.Snapshot(extended: true).Single(line => line.Contains("reason=conflict"));
                if (!conflict.Contains("ip=203.0.113.42") || !conflict.Contains("paths=11,12") || conflict.Contains(".test"))
                    throw new Exception("Missing conflicting paths: " + conflict);
            }
        }

        private static void AbsorbsDistinctDnsBurst()
        {
            int calls = 0;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                Interlocked.Increment(ref calls);
                return AnswerA(request, "203.0.113.42");
            }))
            {
                trial.Configure(11);
                var session = trial.Session;
                var upstream = session.SelectUpstream(RoutingTrial.Personal);
                for (int i = 0; i < DnsUpstream.ConcurrentQueries; i++) upstream.Requests.Wait();
                var replies = Enumerable.Range(0, 93).Select(i => session.Forwarder.ResolveAsync(
                    DnsQuestion.AddressQuery("h" + i + ".test"), false, CancellationToken.None)).ToArray();
                if (replies.Any(reply => reply.IsCompleted)) throw new Exception("DNS burst did not fit in the queue.");
                upstream.Requests.Release(DnsUpstream.ConcurrentQueries);
                var answers = Task.WhenAll(replies).GetAwaiter().GetResult();
                Equal("93", calls.ToString());
                Equal("12", trial.Network.Paths[trial.Site]);
                if (answers.Any(answer => (answer[3] & 15) != 0))
                    throw new Exception("Short DNS burst rejected.");
            }
        }

        private static void WaitsForDnsCapacityWithinDeadline()
        {
            int calls = 0;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                if (index != 12 || progress.Budget > 630)
                    throw new Exception("DNS escaped the original route or shared time budget.");
                Interlocked.Increment(ref calls);
                return AnswerA(request, "203.0.113.42");
            }))
            {
                trial.Configure(11);
                var session = trial.Session;
                var upstream = session.SelectUpstream(RoutingTrial.Personal);
                for (int i = 0; i < DnsUpstream.ConcurrentQueries; i++) upstream.Requests.Wait();
                var replies = Enumerable.Range(0, 15).Select(i => session.Forwarder.ResolveAsync(
                    DnsQuestion.AddressQuery("burst" + i + ".test"), false, CancellationToken.None)).ToArray();
                var duplicate = session.Forwarder.ResolveAsync(DnsQuestion.AddressQuery("burst1.test"), false, CancellationToken.None);
                var pending = trial.Diagnostics.Snapshot().Single(s => s.Contains("DnsStats"));
                Thread.Sleep(900);
                upstream.Requests.Release(DnsUpstream.ConcurrentQueries);
                var answers = Task.WhenAll(replies.Concat(new[] { duplicate })).GetAwaiter().GetResult();
                Equal("0", answers.Count(r => (r[3] & 15) != 0).ToString());
                Equal("15", calls.ToString());
                var stats = trial.Diagnostics.Snapshot().Single(s => s.Contains("DnsStats"));
                if (!pending.Contains("active=16 ") || !pending.Contains("queued=15 ") ||
                    !stats.Contains("active=0 ") || !stats.Contains("queued=0 ") ||
                    !stats.Contains("peakQueued=15 ") || !stats.Contains("waits=15 ") ||
                    !stats.Contains("joined=1 ") || !stats.Contains("busy=0 ") ||
                    int.Parse(stats.Split(' ').Single(field => field.StartsWith("maxWaitMs=")).Split('=')[1]) < 750)
                    throw new Exception("Wrong DNS load statistics: " + stats);
            }
        }

        private static void ChecksLastDnsFailure()
        {
            using (var trial = new RoutingTrial())
            {
                trial.Configure(11);
                var upstream = trial.Session.SelectUpstream(RoutingTrial.Personal);
                var query = new DnsSelection(upstream, "private.example");
                var stats = trial.Diagnostics;
                stats.RecordExchange(query, 1, 0, 0, 2, 0, 0);
                stats.RecordExchange(query, 1, 0, 0, 3, 0, 0);
                stats.RecordExchange(new DnsSelection(upstream), 1, 0, 0, 5, 0, 0);
                var row = stats.Snapshot().Single(s => s.Contains("DnsStats"));
                if (!row.Contains("failed=1 lastFailure=2 ") || row.Contains("private.example"))
                    throw new Exception("Last client DNS failure was lost or exposed a name.");
                stats.RecordExchange(query, 1, 0, 1, -1, 0, 0);
                if (!stats.Snapshot().Any(s => s.Contains("failed=2 lastFailure=no-reply ")))
                    throw new Exception("Missing DNS reply must differ from an error reply.");
            }
        }

        private static void ChecksAsyncDnsTransport()
        {
            var packet = DnsQuestion.AddressQuery("frame.test");
            var frame = new MemoryStream();
            SplitDnsProxy.WriteFrameAsync(frame, packet, CancellationToken.None).GetAwaiter().GetResult();
            frame.Write(new byte[] { 0, 12, 13 }, 0, 3);
            frame.Position = 0;
            if (!SplitDnsProxy.ReadFrameAsync(frame, CancellationToken.None).GetAwaiter().GetResult().SequenceEqual(packet))
                throw new Exception("DNS frame changed.");
            try
            {
                SplitDnsProxy.ReadFrameAsync(frame, CancellationToken.None).GetAwaiter().GetResult();
                throw new Exception("Truncated DNS frame accepted.");
            }
            catch (EndOfStreamException) { }

            var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            int calls = 0;
            using (var trial = new RoutingTrial(asyncQuery: async (server, index, request, tcp, stop, progress) =>
            {
                if (index == 11) return AnswerA(request, "203.0.113.43");
                Interlocked.Increment(ref calls);
                await gate.Task.ConfigureAwait(false);
                return AnswerA(request, "203.0.113.42");
            }))
            {
                trial.Configure(11);
                var forwarder = trial.Session.Forwarder;
                Func<string, Task<byte[]>> ask = name => forwarder.ResolveAsync(
                    DnsQuestion.AddressQuery(name), false, CancellationToken.None);
                var pending = Enumerable.Range(0, DnsUpstream.ConcurrentQueries).Select(i => ask("p" + i + ".test")).ToArray();
                var extra = ask("extra.test");
                var duplicate = ask("extra.test");
                if (extra.IsCompleted || duplicate.IsCompleted || pending.Any(t => t.IsCompleted))
                    throw new Exception("Pending DNS sockets must yield to the listener.");
                Equal("0", (ask(RoutingTrial.Work).GetAwaiter().GetResult()[3] & 15).ToString());
                gate.SetResult(true);
                var result = Task.WhenAll(pending.Concat(new[] { extra, duplicate })).GetAwaiter().GetResult();
                Equal("0", result.Count(r => (r[3] & 15) != 0).ToString());
                Equal((DnsUpstream.ConcurrentQueries + 1).ToString(), calls.ToString());
                var stats = trial.Diagnostics.Snapshot().Single(s => s.Contains("DnsStats interface=12 "));
                if (!stats.Contains("peakActive=16 ") || !stats.Contains("peakQueued=1 ") ||
                    !stats.Contains("waits=1 ") || !stats.Contains("joined=1 "))
                    throw new Exception("Async DNS queue statistics: " + stats);
            }
        }

        private static void HandlesDnsBurst()
        {
            int calls = 0;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                Interlocked.Increment(ref calls);
                return AnswerA(request, index == 12 ? "203.0.113.42" : "203.0.113.43");
            }))
            {
                trial.Configure(11);
                var session = trial.Session;
                var upstream = session.SelectUpstream(RoutingTrial.Personal);
                var query = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                for (int i = 0; i < DnsUpstream.ConcurrentQueries; i++) upstream.Requests.Wait();
                var waiting = session.Forwarder.ResolveAsync(query, false, CancellationToken.None);
                upstream.Requests.Release();
                Equal("0", (waiting.GetAwaiter().GetResult()[3] & 15).ToString());
                Equal("12", trial.Network.Paths[trial.Site]);
                upstream.Requests.Wait();
                using (var stop = new CancellationTokenSource())
                {
                    var duplicates = Enumerable.Range(0, DnsUpstream.ClientCapacity)
                        .Select(i => session.Forwarder.ResolveAsync(query, false, stop.Token)).ToArray();
                    var excess = session.Forwarder.ResolveAsync(query, false, stop.Token);
                    if (!excess.IsCompleted || (excess.Result[3] & 15) != 2)
                        throw new Exception("DNS duplicates exhausted the listener.");
                    stop.Cancel();
                    try { Task.WhenAll(duplicates).GetAwaiter().GetResult(); }
                    catch (OperationCanceledException) { }
                    if (!duplicates.All(task => task.IsCanceled)) throw new Exception("Shared DNS waits did not stop.");
                }
                using (var stop = new CancellationTokenSource())
                {
                    var queued = Enumerable.Range(0, DnsUpstream.QueueCapacity)
                        .Select(i => session.Forwarder.ResolveAsync(DnsQuestion.AddressQuery("h" + i + ".test"),
                            true, stop.Token)).ToArray();
                    var excess = session.Forwarder.ResolveAsync(query, false, CancellationToken.None);
                    if (!excess.IsCompleted) throw new Exception("DNS queue exceeded its bound.");
                    Equal("2", (excess.Result[3] & 15).ToString());
                    Equal("0", (session.Forwarder.Resolve(DnsQuestion.AddressQuery(RoutingTrial.Work), false,
                        CancellationToken.None)[3] & 15).ToString());
                    stop.Cancel();
                    try { Task.WhenAll(queued).GetAwaiter().GetResult(); }
                    catch (OperationCanceledException) { }
                    if (!queued.All(task => task.IsCanceled)) throw new Exception("DNS waits did not stop.");
                }
                var timeout = session.Forwarder.ResolveAsync(query, false, CancellationToken.None);
                var repeat = session.Forwarder.ResolveAsync(query, false, CancellationToken.None);
                Equal("2", (timeout.Result[3] & 15).ToString());
                Equal("2", (repeat.Result[3] & 15).ToString());
                var busy = trial.Diagnostics.Snapshot().Where(line => line.Contains("Busy interface=12")).ToArray();
                if (!busy.Any(line => line.Contains("queue=full")) ||
                    !busy.Any(line => line.Contains("queue=timeout") && line.Contains("count=2")) ||
                    !busy.Any(line => line.Contains("queue=clients")))
                    throw new Exception("DNS saturation was not reported.");
                if (!trial.Diagnostics.Snapshot(extended: true).Any(line => line.Contains("queue=timeout") &&
                    line.Contains("active=16 queued=0 waitMs=")))
                    throw new Exception("DNS queue timeout without a load snapshot.");
                waiting = session.Forwarder.ResolveAsync(query, true, CancellationToken.None);
                trial.Configure(11);
                upstream.Requests.Release(DnsUpstream.ConcurrentQueries);
                Equal("2", (waiting.GetAwaiter().GetResult()[3] & 15).ToString());
                Equal("2", calls.ToString());
                Equal(DnsUpstream.ClientCapacity.ToString(), upstream.Clients.CurrentCount.ToString());
                Equal(DnsUpstream.ConcurrentQueries.ToString(), upstream.Requests.CurrentCount.ToString());
            }
        }

        private static void ExplainsRejectedNetworkRule()
        {
            using (var trial = new RoutingTrial(socketQuery: (ip, index, request, tcp, stop, progress) =>
                AnswerA(request, "203.0.113.42")))
            {
                var session = trial.Session;
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn", "203.0.113.0/24");
                var direct = new RoutingDirection("direct", "Напрямую", true, "direct", RoutingTrial.Direct);
                session.Configure(new RoutingDirections("", new[] { work, direct }), new Dictionary<string, DnsUpstream>
                {
                    { work.Profile, new DnsUpstream(11) { Connected = true } }
                });
                trial.Network.RedirectedHost = trial.Site;
                session.Forwarder.Resolve(DnsQuestion.AddressQuery(RoutingTrial.Direct), false, CancellationToken.None);
                var result = session.DescribeSite(RoutingTrial.Direct, "");
                Equal("заблокировано: маршрут ещё не подтверждён", result[0]);
                Equal("Работа|203.0.113.0/24|DNS обычной сети · интерфейс 7|интерфейс 7", string.Join("|", result.Skip(3)));
            }
        }

        private static void ExplainsSitePolicyAndDns()
        {
            using (var trial = new RoutingTrial(socketQuery: (ip, index, request, tcp, stop, progress) =>
                AnswerA(request, "203.0.113.42")))
            {
                trial.Configure(11);
                var session = trial.Session;
                Func<string> describe = () => string.Join("|", session.DescribeSite(RoutingTrial.Work, trial.Site.ToString()));
                Equal("через «Личный»|12||Личный|остальной трафик|DNS VPN · интерфейс 11|нет наблюдения", describe());
                session.Forwarder.Resolve(DnsQuestion.AddressQuery(RoutingTrial.Work), false, CancellationToken.None);
                Equal("через «Работа»|11||Работа|work.test|DNS VPN · интерфейс 11|интерфейс 11", describe());
                trial.Configure(13);
                Equal("через «Работа»|13||Работа|work.test|DNS VPN · интерфейс 13|нет наблюдения", describe());
                var client = new DesktopClient(fields => session.DescribeSite(fields[1], fields[2]), uri => null);
                client.ResolveHost = name => new[] { trial.Site };
                client.ConnectSite = ip => new DesktopClient.SiteConnection { Index = 7, Adapter = "Wi-Fi", Milliseconds = 42 };
                Func<string> check = () => client.Reply("{\"op\":\"check_site\",\"text\":\"private.work.test\"}");
                var site = (Dictionary<string, object>)new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(check())["site"];
                var path = (Dictionary<string, object>)site["path"];
                Equal("13|7|Wi-Fi|42", string.Join("|", path["expected"], path["actual"], path["adapter"], site["milliseconds"]));
                Reject(trial.HoldAnswer(RoutingTrial.Direct));
                client.ResolveHost = name => Array.Empty<IPAddress>();
                Equal("", session.DescribeSite("", trial.Site.ToString())[4]);
                string conflict = check();
                if (!conflict.Contains("общем IP") || !conflict.Contains("work.test") ||
                    !conflict.Contains("интерфейс 13") || conflict.Contains(RoutingTrial.Direct))
                    throw new Exception("Explain the conflict for this name alone: " + conflict);
                trial.Configure(13, sharedDns: true);
                if (!check().Contains("DNS недоступен"))
                    throw new Exception("A resolver without a usable path is unavailable.");
                if (trial.Diagnostics.Snapshot().Any(line => line.Contains(".test") || line.Contains("203.0.113")))
                    throw new Exception("Site diagnostics escaped into the log.");
            }
        }

        private static void LogsManualSiteChecks()
        {
            int lookups = 0, connections = 0;
            var client = new DesktopClient(fields =>
            {
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status": return new[] { "off", "VPN выключен", "Offline", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles" };
                    case "directions.dns-check": return new[] { "dns-check" };
                    case "directions.start": return new[] { "active" };
                    case "directions.diagnostic-report": return new[] { "diagnostic-report", "1.1.1", "Маршрутизация: выключена" };
                    case "directions.site-route":
                        return new[] { "через «Работа»", "3", "", "Работа", "OpenVPN · secret.test",
                            "DNS VPN · интерфейс 71", "интерфейс 71" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => null);
            client.ResolveHost = name => ++lookups == 1 ? new[] { IPAddress.Parse("203.0.113.42") } : Array.Empty<IPAddress>();
            client.ConnectSite = address => ++connections == 1 ?
                new DesktopClient.SiteConnection { Index = 3, Adapter = "private-adapter", Milliseconds = 42 } : null;
            var json = new JavaScriptSerializer();
            Func<string[]> lines = () =>
            {
                var polled = json.Deserialize<Dictionary<string, object>>(client.Reply("{\"op\":\"poll\",\"view_log\":true}"));
                return ((System.Collections.ArrayList)((Dictionary<string, object>)polled["log"])["lines"]).Cast<string>().ToArray();
            };
            Equal("0", lines().Length.ToString());
            foreach (string input in new[] { "https://private.secret.test/path?token=hidden", "2001:db8::1", "missing.test" })
                client.Reply(json.Serialize(new { op = "check_site", text = input }));
            var log = lines();
            Equal("3", log.Length.ToString());
            var copy = client.LogReport("Диагностика", log);
            if (!log[0].Contains("Проверка сайта") || !copy.Contains("ip=203.0.113.42") ||
                !log[0].Contains("TCP · интерфейс 3 · 42 мс") || !log[0].Contains("по правилам интерфейс 3") ||
                !log[0].Contains("DNS VPN · интерфейс 71") || !log[0].Contains("последний ответ DNS · интерфейс 71") ||
                !log[1].Contains("ip=2001:db8::1") || !log[1].Contains("DNS не требуется") || !log[1].Contains("TCP не подключён") ||
                !log[2].Contains("адрес не получен") || log[2].Contains("TCP не подключён") ||
                log.Any(line => line.Contains(".test") || line.Contains("hidden") || line.Contains("private-adapter")))
                throw new Exception("Wrong site diagnostics: " + copy);
            Equal("3", lines().Length.ToString());
            Equal("2|2", lookups + "|" + connections);
            client.Reply("{\"op\":\"set_routing\",\"enabled\":true}");
            Equal("0", lines().Length.ToString());
        }

        private static void ReportsACheckedSiteToTheWindow()
        {
            string[] asked = null;
            var client = new DesktopClient(fields =>
            {
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status": return new[] { "active", "VPN включён", "Connected", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles" };
                    case "directions.site-route":
                        asked = fields;
                        return new[] { "через «Работа»", "", "shared" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => { throw new IOException("offline"); });
            var json = new JavaScriptSerializer();
            client.ConnectSite = address => null;
            var reply = json.Deserialize<Dictionary<string, object>>(
                client.Reply("{\"op\":\"check_site\",\"text\":\" 192.0.2.1 \"}"));
            var site = (Dictionary<string, object>)reply["site"];
            Equal("192.0.2.1", (string)site["host"]);
            Equal("192.0.2.1", (string)site["address"]);
            Equal("False", site["connected"].ToString());
            Equal("через «Работа»", (string)site["via"]);
            if (!site.ContainsKey("path"))
                throw new Exception("Windows policy must not be presented as an OS route.");
            Equal("True", site["shared"].ToString());
            if (site["milliseconds"] != null)
                throw new Exception("A site that did not answer has no time.");
            Equal("192.0.2.1", (string)reply["site_rule_host"]);
            Equal("", asked[1]);
            Equal("192.0.2.1", asked[2]);

            // An IPv6 address is checked the same way, as on the Mac.
            reply = json.Deserialize<Dictionary<string, object>>(
                client.Reply("{\"op\":\"check_site\",\"text\":\"[2001:db8::1]\"}"));
            site = (Dictionary<string, object>)reply["site"];
            Equal("2001:db8::1", (string)site["host"]);
            Equal("2001:db8::1", (string)site["address"]);
            Equal("2001:db8::1", (string)reply["site_rule_host"]);
            Equal("", asked[1]);
            Equal("False", site["connected"].ToString());
            Equal("через «Работа»", (string)site["via"]);
            Equal("2001:db8::1", asked[2]);
            foreach (string input in new[] { "1.2.3", "https://1.2.3/", "https://192.0.2.010/" })
            {
                asked = null;
                var invalid = json.Deserialize<Dictionary<string, object>>(client.Reply(json.Serialize(new { op = "check_site", text = input })));
                if (invalid["error"] == null || asked != null)
                    throw new Exception("An invalid IPv4 address must not turn into a different host: " + input);
            }
            foreach (string input in new[] { "https://192.0.2.10:443/path", "https://[2001:0DB8::1]/" })
            {
                reply = json.Deserialize<Dictionary<string, object>>(client.Reply(json.Serialize(new { op = "check_site", text = input })));
                Equal(input.Contains("[") ? "2001:db8::1" : "192.0.2.10", (string)reply["site_rule_host"]);
            }
        }

        private static void DescribesSavedVpnsAndTheirActions()
        {
            string ovpn = "managed-" + new string('a', 32) + ".ovpn", wg = "managed-" + new string('b', 32) + ".conf",
                xray = "managed-" + new string('c', 32) + ".xray", sub = "managed-" + new string('d', 32) + ".xsub",
                server = "managed-" + new string('d', 32) + "-" + new string('e', 32) + ".xray";
            var sent = new List<string>();
            var client = new DesktopClient(fields =>
            {
                lock (sent)
                    sent.Add(string.Join("|", fields));
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status": return new[] { "off", "VPN выключен", "Offline", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles", ovpn, "Работа", "1", wg, "Дом", "1", xray, "Ссылка", "1", sub, "Провайдер", "2" };
                    case "profile.details":
                        if (fields[1] == ovpn)
                            return new[] { "profile", "1", "0", "Работа", "first.example 1194 udp", "second.example 443 tcp4-client", "1" };
                        if (fields[1] == wg)
                            return new[] { "wireguard-profile", "0", "0", "Дом", "AmneziaWG", "wg.example:51820" };
                        return new[] { "xray-profile", "0", "0", "Ссылка", "VLESS", "x.example:443" };
                    case "profile.login": return new[] { "login", "1", "0", "0" };
                    case "subscription.details":
                        return new[] { "subscription", "Провайдер", "1", "", "Title", "Подписка: active\nНовости", "1073741824", "10737418240",
                            "1798000000", "12", "https://support.example", "https://provider.example", "",
                            server, "Германия · Hysteria2 · h.example:8443", "0" };
                    case "profile.inspect": return new[] { "wireguard-profile", "0", "0", "", "AmneziaWG", "n.example:1" };
                    case "profile.import": return new[] { "saved", wg };
                    case "subscription.import": return new[] { "saved", sub };
                    case "profile.update":
                    case "profile.delete":
                    case "profile.replace":
                        return new[] { "saved", fields[1] };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => { throw new IOException("offline"); }, target => target.port == 0 ? 12 : 34);
            var json = new JavaScriptSerializer();
            Func<string, Dictionary<string, object>> reply = request =>
                json.Deserialize<Dictionary<string, object>>(client.Reply(request));
            Func<Dictionary<string, object>, string, Dictionary<string, object>> profile = (state, id) =>
                ((System.Collections.ArrayList)state["profiles"]).Cast<Dictionary<string, object>>().Single(item => (string)item["id"] == id);

            var snapshot = (Dictionary<string, object>)reply("{\"op\":\"snapshot\"}")["state"];
            var work = profile(snapshot, ovpn);
            Equal("openvpn", (string)work["kind"]);
            Equal("first.example:1194 · UDP|second.example:443 · TCP", string.Join("|", ((System.Collections.ArrayList)work["remotes"]).Cast<string>()));
            Equal("1", work["remote"].ToString());
            Equal("True|True|False", work["needs_login"] + "|" + work["has_username"] + "|" + work["has_password"]);
            Equal("second.example", (string)((Dictionary<string, object>)work["ping"])["host"]);
            var home = profile(snapshot, wg);
            Equal("AmneziaWG", (string)home["detail"]);
            Equal(wg + "|wg.example", (string)((Dictionary<string, object>)home["ping"])["key"]);
            var link = profile(snapshot, xray);
            var linkServer = (Dictionary<string, object>)((System.Collections.ArrayList)link["servers"])[0];
            Equal("x.example:443", (string)((Dictionary<string, object>)linkServer["ping"])["key"]);
            Equal("443", ((Dictionary<string, object>)linkServer["ping"])["port"].ToString());
            var provider = profile(snapshot, sub);
            Equal("True", provider["busy"].ToString());
            Equal("1073741824|10737418240|1798000000", provider["used"] + "|" + provider["total"] + "|" + provider["expires_at"]);
            Equal("https://support.example", (string)provider["support_url"]);
            var hysteria = (Dictionary<string, object>)((System.Collections.ArrayList)provider["servers"])[0];
            Equal("Германия|Hysteria2", hysteria["name"] + "|" + hysteria["protocol"]);
            Equal("True", ((Dictionary<string, object>)hysteria["ping"])["udp"].ToString());
            int detailCalls = sent.Count(line => line.StartsWith("profile.details|", StringComparison.Ordinal));
            reply("{\"op\":\"poll\"}");
            Equal(detailCalls.ToString(), sent.Count(line => line.StartsWith("profile.details|", StringComparison.Ordinal)).ToString());

            reply("{\"op\":\"save_credentials\",\"id\":\"" + ovpn + "\",\"username\":\"user\",\"password\":\"secret\"}");
            Equal("profile.update|" + ovpn + "|Работа|1|user|secret|", sent.Last(line => line.StartsWith("profile.update", StringComparison.Ordinal)));
            reply("{\"op\":\"prefer_remote\",\"id\":\"" + ovpn + "\",\"index\":0}");
            Equal("profile.update|" + ovpn + "|Работа|0|||", sent.Last(line => line.StartsWith("profile.update", StringComparison.Ordinal)));
            reply("{\"op\":\"snapshot\"}");
            if (sent.Count(line => line.StartsWith("profile.details|" + ovpn, StringComparison.Ordinal)) < 4)
                throw new Exception("A changed profile must be read again.");

            var added = (Dictionary<string, object>)reply("{\"op\":\"import_link\",\"source\":\" https://sub.example/x \"}")["imported"];
            Equal(sub + "|xray", added["id"] + "|" + added["kind"]);
            Equal("subscription.import|Подписка Xray|https://sub.example/x|", sent.Last(line => line.StartsWith("subscription.import", StringComparison.Ordinal)));
            added = (Dictionary<string, object>)reply("{\"op\":\"import_link\",\"source\":\"vpn://abc\"}")["imported"];
            Equal(wg + "|amneziawg", added["id"] + "|" + added["kind"]);
            Equal("profile.import|Новый VPN|vpn://abc|0|||", sent.Last(line => line.StartsWith("profile.import", StringComparison.Ordinal)));
            var refused = reply("{\"op\":\"import_path\",\"text\":\"C:\\\\profile.txt\"}");
            Equal("Подходят файлы .ovpn и .conf", (string)refused["error"]);
            refused = reply("{\"op\":\"open_url\",\"text\":\"http://provider.example\"}");
            if (!((string)refused["error"]).Contains("https://"))
                throw new Exception("Only https pages may open.");
            var replaced = reply("{\"op\":\"replace_profile\",\"id\":\"" + ovpn + "\",\"text\":\"client\\ndev tun\\n\"}");
            Equal("True", replaced["replaced"].ToString());
            Equal("profile.replace|" + ovpn + "|client\ndev tun\n", sent.Last(line => line.StartsWith("profile.replace", StringComparison.Ordinal)));
            refused = reply("{\"op\":\"replace_profile\",\"id\":\"" + ovpn + "\",\"text\":\" \"}");
            Equal("Вставьте текст профиля или выберите файл.", (string)refused["error"]);
            refused = reply("{\"op\":\"replace_path\",\"id\":\"" + ovpn + "\",\"text\":\"C:\\\\profile.txt\"}");
            Equal("Подходят файлы .ovpn и .conf", (string)refused["error"]);
            reply("{\"op\":\"delete_profile\",\"id\":\"" + wg + "\"}");
            Equal("profile.delete|" + wg, sent.Last(line => line.StartsWith("profile.delete", StringComparison.Ordinal)));
        }

        private static void PingsAListOneServerAtATime()
        {
            var gate = new ManualResetEventSlim();
            int running = 0, most = 0;
            var pings = new DesktopPings(target =>
            {
                int now = Interlocked.Increment(ref running);
                lock (gate)
                    most = Math.Max(most, now);
                gate.Wait(5000);
                Interlocked.Decrement(ref running);
                return target.key == "silent" ? (long?)null : 40;
            });
            var targets = Enumerable.Range(0, 7).Select(i => new DesktopPings.Target { key = "s" + i, host = "s" + i + ".example", port = 443 })
                .Concat(new[] { new DesktopPings.Target { key = "silent", host = "silent.example" } }).ToArray();
            pings.Start(targets, "sub");
            pings.Start(new[] { new DesktopPings.Target { key = "other", host = "other.example" } }, "sub2");
            SpinWait.SpinUntil(() => Volatile.Read(ref running) == 5, 3000);
            var batch = new JavaScriptSerializer().Serialize(pings.Batch());
            Equal("{\"id\":\"sub\",\"done\":0,\"total\":8}", batch);
            Equal("8", pings.Running().Length.ToString());
            gate.Set();
            if (!SpinWait.SpinUntil(() => pings.Batch() == null, 5000))
                throw new Exception("The batch must end.");
            Equal("5", most.ToString());
            var results = pings.Results();
            Equal("8", results.Count.ToString());
            Equal("40", results["s3"].Milliseconds.ToString());
            Equal("True", (!results["silent"].Milliseconds.HasValue).ToString());
            if (results.ContainsKey("other"))
                throw new Exception("A second list waits for the first.");
        }

        private static void PingsTheSelectedTunnelWithoutFallingBackToTheServer()
        {
            uint? currentInterface = null;
            int serverCalls = 0, tunnelCalls = 0;
            var pings = new DesktopPings(
                target => { serverCalls++; return 17; },
                profile =>
                {
                    Equal("test.conf", profile);
                    return currentInterface;
                },
                index =>
                {
                    Equal("23", index.ToString());
                    tunnelCalls++;
                    return 41;
                });
            var targets = new[] { new DesktopPings.Target { key = "test.conf|vpn.example", host = "vpn.example" } };
            Func<DesktopPings.Result> check = () =>
            {
                pings.Start(targets, "", "test.conf");
                WaitUntil(() => pings.Running().Length == 0);
                return pings.Results()[targets[0].key];
            };

            var server = check();
            Equal("17", server.Milliseconds.ToString());
            Equal("", server.Path);
            currentInterface = 23;
            var tunnel = check();
            Equal("41", tunnel.Milliseconds.ToString());
            Equal("tunnel", tunnel.Path);
            currentInterface = 0;
            var unavailable = check();
            Equal("unavailable", unavailable.Path);
            Equal("False", unavailable.Milliseconds.HasValue.ToString());
            Equal("1", serverCalls.ToString());
            Equal("1", tunnelCalls.ToString());
        }

        private static void ChecksDesktopTrayPoll()
        {
            string publication = "one";
            var calls = new List<string>();
            var client = new DesktopClient(fields =>
            {
                calls.Add(fields[0]);
                switch (fields[0])
                {
                    case "directions.desktop-status":
                        if (publication == null) throw new IOException();
                        return new[] { "active", "", "Connected", "0", "@publication", publication, "",
                            "@protection", "mihomo", "active" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles", "sub", "Подписка", "2" };
                    case "subscription.agent": return new[] { "agent", "" };
                    case "subscription.details": return new[] { "subscription", "Подписка", "0", "", "", "", "", "", "", "12", "", "", "",
                        "old", "A · VLESS · old.example:443", "1", "current", "B · VLESS · new.example:443", "0" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            });
            var json = new JavaScriptSerializer();
            Func<int, int, Dictionary<string, object>> poll = (seq, since) =>
                (Dictionary<string, object>)json.DeserializeObject(client.Reply(json.Serialize(new { op = "poll", seq, tray_since = since })));
            var state = (Dictionary<string, object>)poll(1, 0)["state"];
            var choices = ((object[])state["choices"]).Cast<Dictionary<string, object>>().ToArray();
            Equal("current", (string)choices[0]["default_target"]);
            Equal("True", choices[1]["unavailable"].ToString());
            Equal("new.example:443", (string)((Dictionary<string, object>)choices[2]["ping"])["key"]);
            calls.Clear();
            if (poll(2, 1)["state"] != null || poll(3, 1)["state"] != null)
                throw new Exception("Repeated tray snapshot");
            Equal("directions.desktop-status|directions.desktop-status", String.Join("|", calls));
            publication = "two";
            if (poll(4, 1)["state"] == null || poll(5, 1)["state"] == null || poll(6, 0)["state"] == null)
                throw new Exception("Missed change, discarded poll or reopened window");
            publication = null;
            Equal("True", poll(7, 6)["unavailable"].ToString());
            publication = "two";
            if (poll(8, 6)["state"] == null) throw new Exception("Missing snapshot after reconnect");
        }

        private static void RefreshesDesktopOverviewChecks()
        {
            bool running = false, ready = false;
            string publication = "one";
            int foreignCalls = 0;
            var client = new DesktopClient(fields =>
            {
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status":
                        return running ? new[] { "active", "VPN включён", "Connected", "0", "@publication", publication, "",
                            "@protection", "mihomo_independent", "active", "personal", "", ready ? "Ready" : "Connecting" } :
                            new[] { "off", "VPN выключен", "Offline", "0", "@protection", "mihomo_independent", "off" };
                    case "directions.get.v2": return new RoutingDirections("personal", new[] {
                        new RoutingDirection("personal", "Личный", true, "personal.conf", "")
                    }).Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles" };
                    case "directions.site-route":
                        if (running) return new SiteRoute { Direction = "Напрямую", Dns = "Mihomo" }.Fields("Предварительный выбор");
                        return new[] { "через «Работа»", "" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri =>
            {
                if (uri.Host == "cloudflare.com")
                    return new OverviewChecks.Response("ip=203.0.113." + Interlocked.Increment(ref foreignCalls) + "\nloc=DE\n");
                if (uri.Host == "yandex.ru")
                    return new OverviewChecks.Response(running ? "127.0.0.1" : "\"198.51.100.8\"", "192.0.2.9", "192.0.2.11");
                return new OverviewChecks.Response("{\"country\":\"RU\",\"city\":\"Москва\",\"org\":\"Example Network\"}");
            });
            var json = new JavaScriptSerializer();
            Func<string, Dictionary<string, object>> state = operation =>
            {
                string reply = client.Reply("{\"op\":\"" + operation + "\"}");
                var snapshot = json.Deserialize<Dictionary<string, object>>(reply)["state"] as Dictionary<string, object>;
                if (snapshot == null)
                    throw new Exception("Missing state for " + operation + ": " + reply);
                return snapshot;
            };
            Func<string, Dictionary<string, object>> wait = address =>
            {
                Dictionary<string, object> result = null;
                bool received = SpinWait.SpinUntil(() =>
                {
                    result = state("poll");
                    return (string)((Dictionary<string, object>)result["foreign_check"])["address"] == address;
                }, 3000);
                if (!received)
                    throw new Exception("Expected overview result for " + address);
                return result;
            };
            Equal("True", state("snapshot")["checks_supported"].ToString());
            ChecksDesktopTrayPoll();
            Equal("", (string)((Dictionary<string, object>)state("poll")["foreign_check"])["status"]);
            Equal("0", foreignCalls.ToString());
            state("check_connection");
            var first = wait("203.0.113.1");
            var domestic = (Dictionary<string, object>)first["domestic_check"];
            Equal("198.51.100.8", (string)domestic["address"]);
            Equal("RU, Москва", (string)domestic["location"]);
            Equal("Example Network", (string)domestic["provider"]);
            if (!((string)domestic["route"]).Contains("по правилам — через «Работа»"))
                throw new Exception("The route for the HTTPS connection was missing.");
            if (!((string)domestic["duration"]).EndsWith(" мс") || String.IsNullOrEmpty((string)first["checked_at"]))
                throw new Exception("The displayed probe time was missing.");
            state("check_connection");
            wait("203.0.113.2");
            running = true;
            Equal("", (string)state("poll")["checked_at"]);
            Equal("", (string)((Dictionary<string, object>)state("poll")["foreign_check"])["address"]);
            Equal("2", foreignCalls.ToString());
            state("check_connection");
            var local = (Dictionary<string, object>)wait("203.0.113.3")["domestic_check"];
            Equal("По правилам — Напрямую", (string)local["route"]);
            Equal("Локальный адрес", (string)local["status"]);
            Equal("", (string)local["address"]);
            Equal("", (string)local["provider"]);
            Equal("3", foreignCalls.ToString());
            publication = "two";
            Equal("", (string)state("poll")["checked_at"]);
            Equal("3", foreignCalls.ToString());
            // A fresh user has automatic checks enabled. Use a missing test key and
            // mocked HTTP only, never the operator's settings or a live endpoint.
            client.SettingsKey = @"Software\Commutator.Tests\" + Guid.NewGuid().ToString("N");
            running = false;
            Equal("True", state("snapshot")["auto_checks"].ToString());
            Equal("", (string)((Dictionary<string, object>)state("poll")["foreign_check"])["status"]);
            running = true;
            Equal("", (string)((Dictionary<string, object>)state("poll")["foreign_check"])["status"]);
            ready = true;
            wait("203.0.113.4");
            state("poll");
            Equal("4", foreignCalls.ToString());
            running = false;
            Equal("", (string)((Dictionary<string, object>)state("poll")["foreign_check"])["status"]);
            running = true;
            wait("203.0.113.5");
            Equal("5", foreignCalls.ToString());
            int probes = 0;
            var automatic = new OverviewChecks(uri =>
            {
                if (uri.Host == "ipinfo.io") return null;
                Interlocked.Increment(ref probes);
                return new OverviewChecks.Response(uri.Host == "cloudflare.com" ? "ip=192.0.2.1" : "192.0.2.2");
            }, null);
            automatic.Observe("off", false);
            automatic.Observe("starting", true, true, false);
            automatic.Observe("blocked", false, true, false);
            if (automatic.PendingCheck != null) throw new Exception("Checks ran before a stable opt-in");
            foreach (string path in new[] { "active", "new rules", "new publication" })
            {
                automatic.Observe(path, false, true);
                var once = automatic.PendingCheck;
                if (once == null || !once.Wait(3000)) throw new Exception("Missing automatic check");
                automatic.Observe(path, false, true);
                if (automatic.PendingCheck != once) throw new Exception("Polling restarted checks");
            }
            Equal("6", probes.ToString());
            using (var started = new CountdownEvent(2))
            using (var release = new ManualResetEventSlim())
            {
                int locations = 0;
                var checks = new OverviewChecks(uri =>
                {
                    if (uri.Host == "ipinfo.io") { Interlocked.Increment(ref locations); return null; }
                    started.Signal();
                    release.Wait(5000);
                    return new OverviewChecks.Response(uri.Host == "cloudflare.com" ? "ip=192.0.2.1" : "192.0.2.2");
                }, null);
                checks.Observe("active-a", true);
                var previous = checks.PendingCheck;
                if (!started.Wait(3000)) throw new Exception("HTTPS checks did not start");
                Equal("", checks.Observe("active-b", false).Foreign.status);
                release.Set();
                if (!SpinWait.SpinUntil(() => previous.IsCompleted, 3000) || !previous.IsCanceled || locations != 0)
                    throw new Exception("An obsolete IP check continued to geolocation");
            }
        }

        private static void ChecksDesktopNoticeOutcomes()
        {
            var json = new JavaScriptSerializer();
            var outcomes = new DesktopClient(fields =>
            {
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status": return new[] { "active", "", "Disconnected", "0",
                        "work", "same detail", "Blocked", "home", "same detail", "DirectFallback",
                        "rest", "same detail", "DnsUnavailable" };
                    case "directions.get.v2": return new[] { "directions.v2", "",
                        "work", "Работа", "1", "vpn", "0", "", "home", "Дом", "1", "vpn", "1", "",
                        "rest", "Остальное", "1", "direct", "0", "" };
                    case "profiles.list": return new[] { "profiles" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => null);
            var snapshot = json.DeserializeObject(outcomes.Reply("{\"op\":\"poll\"}")) as Dictionary<string, object>;
            var routes = (object[])((Dictionary<string, object>)snapshot["state"])["routes"];
            Equal("blocked|direct|dns_unavailable", String.Join("|", routes.Cast<Dictionary<string, object>>()
                .Select(row => ((Dictionary<string, object>)row["tunnel"])["outcome"])));
        }

        private static void AddsCheckedHostsThroughTheDesktopClient()
        {
            string catalog = Path.Combine(Path.GetTempPath(), "commutator-overview-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(catalog);
            try
            {
                var service = new RoutingController(catalog, (updates, stop, report) =>
                {
                    throw new Exception("The overview rule must not start routing.");
                });
                service.Dispatch(new[] { "directions.apply.v2", "personal",
                    "work", "Работа", "0", "", "1", "existing.example",
                    "personal", "Личный", "0", "", "1", "" });
                File.WriteAllText(Path.Combine(catalog, RoutingDirections.FileName), String.Join("\0", new[] {
                    "directions.v2", "personal", "work", "Работа", "0", "", "1", "existing.example",
                    "personal", "Личный", "0", "removed.ovpn", "1", "" }), OpenVpnProfile.Utf8);
                var client = new DesktopClient(fields =>
                {
                    if (fields[0] != "directions.add-site-rule.v2")
                        throw new IOException("Synthetic client refresh failure after saving a rule.");
                    return service.Dispatch(fields);
                }, uri => null);
                var json = new JavaScriptSerializer();
                Func<string, Dictionary<string, object>> add = id => json.Deserialize<Dictionary<string, object>>(
                    client.Reply("{\"op\":\"add_site_rule\",\"id\":\"" + id + "\",\"text\":\"Check.Example.\"}"));

                var added = add("work");
                Equal("check.example", (string)((Dictionary<string, object>)added["site_rule"])["host"]);
                Equal("work", (string)((Dictionary<string, object>)added["site_rule"])["id"]);
                if (add("work")["error"] != null || add("personal")["error"] == null)
                    throw new Exception("Repeated or ineligible overview rule request was handled incorrectly.");
                var saved = RoutingDirections.Parse(service.Dispatch(new[] { "directions.get.v2" }), id => id);
                Equal("existing.example\ncheck.example", saved.Items[0].RuleText);
                Equal("", saved.Items[1].RuleText);

                Func<string, string> append = host => service.Dispatch(new[] { "directions.add-site-rule.v2", "work", host })[0];
                Equal("2001:db8::7", append(" 2001:0DB8:0:0::7 "));
                Equal("2001:db8::7", append("2001:db8::7"));
                Equal("192.0.2.7", append("192.0.2.7"));
                foreach (string invalid in new[] { "1.2.3", "2001:::7", "a.test\nb.test", "192.0.2.0/24", "localhost" })
                    Reject(() => append(invalid));
                Reject(() => service.Dispatch(new[] { "directions.add-site-rule.v2", "personal", "2001:db8::7" }));
                Reject(() => service.Dispatch(new[] { "directions.add-site-rule.v2", "missing", "192.0.2.7" }));
                saved = RoutingDirections.Parse(service.Dispatch(new[] { "directions.get.v2" }), id => id);
                Equal("existing.example\ncheck.example\n2001:db8::7\n192.0.2.7", saved.Items[0].RuleText);

                service.Dispatch(new[] { "directions.apply.v2", "personal",
                    "work", "Работа", "0", "", "1", "192.0.2.7/32\n2001:0db8::7/128",
                    "other", "Другие", "0", "", "1", string.Join("\n", Enumerable.Repeat("example.org", 498)),
                    "personal", "Личный", "0", "", "1", "parked.example" });
                Equal("192.0.2.7", append("192.0.2.7"));
                Equal("2001:db8::7", append("2001:db8::7"));
                Equal("Разрешено не более 500 правил", Refusal(() => append("2001:db8::8")));
                saved = RoutingDirections.Parse(service.Dispatch(new[] { "directions.get.v2" }), id => id);
                Equal("192.0.2.7/32\n2001:0db8::7/128", saved.Items[0].RuleText);
                Equal("parked.example", saved.Items[2].RuleText);
            }
            finally
            {
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
                Directory.Delete(catalog);
            }
        }

        private static void AnswersPollsWhileAnotherRequestWaits()
        {
            // A dialog stays open, or a site check waits on DNS, until this gate opens.
            using (var held = new ManualResetEventSlim())
            using (var release = new ManualResetEventSlim())
            {
                var replies = new System.Collections.Concurrent.BlockingCollection<string>();
                var input = new StringReader("{\"seq\":1,\"op\":\"import_file\",\"id\":\"work\"}\n{\"seq\":2,\"op\":\"poll\"}\n");
                var serving = Task.Run(() => DesktopClient.Serve(input, replies.Add, line =>
                {
                    if (line.Contains("import_file"))
                    {
                        held.Set();
                        release.Wait();
                    }
                    return line;
                }));
                if (!held.Wait(5000))
                    throw new Exception("The slow request did not start.");
                string first;
                if (!replies.TryTake(out first, 5000) || !first.Contains("\"poll\""))
                    throw new Exception("A poll waited behind an open dialog: " + first);
                release.Set();
                string second;
                if (!replies.TryTake(out second, 5000) || !second.Contains("import_file"))
                    throw new Exception("The slow request never answered: " + second);
                serving.Wait(5000);
            }

            var client = new DesktopClient(fields =>
            {
                if (fields[0] == "directions.desktop-status")
                    throw new IOException("Synthetic service timeout.");
                throw new Exception("Unexpected command: " + fields[0]);
            }, uri => null);
            var json = new JavaScriptSerializer();
            var reply = json.Deserialize<Dictionary<string, object>>(client.Reply("{\"seq\":7,\"op\":\"poll\",\"id\":\"work\"}"));
            Equal("7", reply["seq"].ToString());
            Equal("True", reply["unavailable"].ToString());
        }

        private static void SelectsOnlyNewerWindowsReleaseAssets()
        {
            const string digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            Func<string, bool, string, string, string> release = (tag, preview, repository, hash) =>
                "{\"tag_name\":\"" + tag + "\",\"prerelease\":" + (preview ? "true" : "false") +
                ",\"assets\":[{\"name\":\"Commutator-Setup-x64.exe\",\"size\":123,\"digest\":\"" + hash +
                "\",\"browser_download_url\":\"https://github.com/" + repository +
                "/releases/download/" + tag + "/Commutator-Setup-x64.exe\"}]}";
            const string official = "and-sheera/commutator";
            string json = "[" + String.Join(",", new[] {
                "{\"tag_name\":\"v4.0.0\",\"assets\":[]}",
                release("v3.0.0", true, official, digest),
                release("v2.8.0", false, "other/commutator", digest),
                release("v2.7.0", false, official, ""),
                release("v2.1.0", false, official, digest),
                release("v2.2.0", false, official, digest),
                release("v2.0.0", false, official, digest)
            }) + "]";
            const string asset = "Commutator-Setup-x64.exe";
            Equal(asset, WindowsRelease.PackageName);
            foreach (var legacy in new[] { "Commutator-Mihomo-Independent-Setup-x64.exe", "Commutator-Mihomo-Unified-Setup-x64.exe" })
            {
                if (WindowsRelease.Find(json.Replace(asset, legacy), new Version(2, 0)) != null ||
                    WindowsRelease.Find(json.Replace("/" + asset, "/" + legacy), new Version(2, 0)) != null)
                    throw new Exception("A legacy package or mismatched download URL was offered");
            }
            var available = WindowsRelease.Find(json, new Version(2, 0, 0, 0));
            Equal("https://github.com/" + official + "/releases/download/v2.2.0/" + asset, available.Download.AbsoluteUri);
            Equal("2.2.0.0", available.Version.ToString());
            if (available.Length != 123)
                throw new Exception("The Windows release lost its declared asset size.");
            Equal(digest.Substring(7), available.Sha256);
            if (WindowsRelease.Find(json, new Version(2, 2)) != null)
                throw new Exception("An equal Windows release was offered as an update.");
        }

        // RouterDaemon on the Mac: «Включить» outlives a service restart, a boot brings it back only
        // when the window opens at login, a new network restarts the session and a failed start is
        // retried only on a different network.
        private static void ResumesAndRestartsLikeTheMac(string catalog)
        {
            string boot = Guid.NewGuid().ToString("N"), network = "net-a";
            int runs = 0;
            bool failing = false;
            var ended = new System.Collections.Concurrent.ConcurrentBag<int>();
            RunDirections run = (updates, stop, status) =>
            {
                int number = Interlocked.Increment(ref runs);
                if (failing)
                    return Task.Run(() => { throw new OpenVpnSessionException("Synthetic failure"); });
                updates.Applied = updates.Current;
                status("Routing rules applied", Array.Empty<string>());
                updates.InitialPolicy.TrySetResult(true);
                return Task.Delay(Timeout.Infinite, stop).ContinueWith(task => ended.Add(number));
            };
            string enabled = Path.Combine(catalog, "routing-enabled");
            File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
            Func<RoutingController> make = () =>
            {
                var service = new RoutingController(catalog, run, bootId: () => boot, networkIdentity: () => network,
                    scheduleRecovery: FastRecovery);
                service.RestoreNetwork(user => user == Alice, () => { });
                return service;
            };
            Func<RoutingController, string> phase = item => item.Dispatch(new[] { "directions.status" })[0];
            Action<Func<bool>, string> wait = (condition, what) =>
            {
                if (!SpinWait.SpinUntil(condition, 5000))
                    throw new Exception(what);
            };
            var controllers = new List<RoutingController>();
            Func<RoutingController> next = () => { var item = make(); controllers.Add(item); return item; };
            try
            {
                var service = next();
                service.Dispatch(new[] { "directions.start" });
                wait(() => runs == 1 && phase(service) == "active", "Routing did not start.");

                // Our own tunnels and DNS leave the network as it was: nothing restarts.
                service.NetworkChanged();
                Thread.Sleep(100);
                Equal("1", runs.ToString());

                network = "net-b";
                service.NetworkChanged();
                wait(() => runs == 2 && ended.Contains(1) && phase(service) == "active", "A new network must restart routing.");

                network = null;
                service.NetworkChanged();
                wait(() => phase(service) == "off" && ended.Contains(2), "Losing the network must stop the old session.");
                Equal("Нет подключения к сети. Маршрутизация включится, когда сеть появится.",
                    service.Dispatch(new[] { "directions.status" })[1]);
                network = "net-c";
                service.NetworkChanged();
                wait(() => runs == 3 && phase(service) == "active", "Routing must come back with the network.");

                // A service restart in the same boot brings «Включить» back.
                service.BeginShutdown().GetAwaiter().GetResult();
                if (!File.Exists(enabled))
                    throw new Exception("A shutdown must keep the user's «Включить».");
                service = next();
                service.ResumeIfWanted();
                wait(() => runs == 4 && phase(service) == "active", "Routing must resume after a service restart.");

                // A new boot without the window at login waits for «Включить».
                service.BeginShutdown().GetAwaiter().GetResult();
                boot = Guid.NewGuid().ToString("N");
                service = next();
                if (service.ResumeIfWanted().Result || File.Exists(enabled))
                    throw new Exception("A new boot must not start routing unseen.");
                if (!service.Dispatch(new[] { "directions.diagnostic-report" }).Any(line =>
                    line.Contains("Новая загрузка Windows: VPN не включается сам — окно не открывается при входе")))
                    throw new Exception("The log must say why routing stayed off.");

                // With the window at login it comes back by itself.
                Equal("login|1", string.Join("|", service.Dispatch(new[] { "routing.launch-at-login", "1" })));
                service.Dispatch(new[] { "directions.start" });
                wait(() => runs == 5 && phase(service) == "active", "Routing did not start.");
                service.BeginShutdown().GetAwaiter().GetResult();
                boot = Guid.NewGuid().ToString("N");
                service = next();
                service.ResumeIfWanted();
                wait(() => runs == 6 && phase(service) == "active", "The window at login brings routing back after a boot.");
                Reject(() => service.Dispatch(new[] { "routing.launch-at-login", "yes" }));
                Equal("login|0", string.Join("|", service.Dispatch(new[] { "routing.launch-at-login", "0" })));

                // Only the user's «Выключить» forgets it.
                service.Dispatch(new[] { "directions.stop" });
                wait(() => phase(service) == "off", "Routing did not stop.");
                if (File.Exists(enabled) || next().ResumeIfWanted().Result)
                    throw new Exception("«Выключить» must outlive the service too.");

                // A start that fails is retried once the network differs, not on our own changes.
                failing = true;
                service.Dispatch(new[] { "directions.start" });
                wait(() => runs == 7 && phase(service) == "off", "The failing start did not end.");
                service.NetworkChanged();
                wait(() => runs == 8 && phase(service) == "off", "A failed start is retried on the next look.");
                service.NetworkChanged();
                Thread.Sleep(100);
                Equal("8", runs.ToString());
                network = "net-d";
                service.NetworkChanged();
                wait(() => runs == 9 && phase(service) == "off", "A different network retries a failed start.");
            }
            finally
            {
                foreach (var item in controllers)
                    item.BeginShutdown().GetAwaiter().GetResult();
                File.Delete(enabled);
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
            }
        }

        // Keep the actual sequence of samples and shorten the clock in unrelated handoff tests.
        private static void FastRecovery(int delay, Action check)
        {
            Task.Delay(delay == 500 ? 5 : delay).ContinueWith(_ => check(), TaskScheduler.Default);
        }

        private static void ChecksPrivateAdapterStartup()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-tap-" + Guid.NewGuid().ToString("N"));
            string engine = Path.Combine(folder, "OpenVPN");
            string tool = Path.Combine(engine, "tapctl.exe");
            string marker = Path.Combine(folder, "private-engines");
            Directory.CreateDirectory(engine);
            try
            {
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Commutator TAP", "Commutator TAP 2" };
                int repairs = 0;
                Action<CancellationToken> ensure = stop => OpenVpnSession.EnsurePrivateAdaptersAsync(folder, () => names,
                    () => Task.FromResult(++repairs), stop).GetAwaiter().GetResult();
                File.WriteAllText(tool, "");
                File.WriteAllText(marker, "2");
                ensure(CancellationToken.None);
                if (repairs != 0) throw new Exception("Healthy TAP adapters triggered PowerShell repair.");
                names.Remove("Commutator TAP");
                names.Add("Commutator TAP 3");
                ensure(CancellationToken.None);
                Equal("1", repairs.ToString());
                names.Add("Commutator TAP");
                ensure(CancellationToken.None);
                Equal("1", repairs.ToString());
                File.WriteAllText(marker, "0");
                ensure(CancellationToken.None);
                File.WriteAllText(marker, "bad");
                ensure(CancellationToken.None);
                File.WriteAllText(marker, "2");
                File.Delete(tool);
                ensure(CancellationToken.None);
                Equal("4", repairs.ToString());
                try { ensure(new CancellationToken(true)); throw new Exception("Cancelled startup continued."); }
                catch (OperationCanceledException) { }
                Equal("4", repairs.ToString());
            }
            finally { Directory.Delete(folder, true); }
        }

        private static void ChecksStartNetwork()
        {
            foreach (string change in new[] { "switch", "reset", "lost" })
                ChecksInterruptedStart(change);
            ChecksOfflineStart();
        }

        private static void ChecksInterruptedStart(string change)
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-start-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            string network = "original";
            var pending = new Queue<Action>();
            var opening = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            GuardMode guard = GuardMode.Off;
            int starts = 0;
            var service = new RoutingController(folder, async (updates, stop, status) =>
            {
                Interlocked.Increment(ref starts);
                opening.TrySetResult(true);
                await release.Task;
                updates.Applied = updates.Current;
                status("Ready", Array.Empty<string>());
                updates.InitialPolicy.TrySetResult(true);
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
            }, bootId: () => "boot", networkIdentity: () => network, setGuard: mode => guard = mode,
                scheduleRecovery: (ms, check) => pending.Enqueue(check));
            Func<string[]> snapshot = () => service.Dispatch(new[] { "directions.status" });
            try
            {
                var ready = service.StartSavedDirections(Alice);
                opening.Task.GetAwaiter().GetResult();
                // The worker may finish before Windows delivers an address notification.
                bool wifi = false;
                var events = new WindowsNetworkEvents(service, service.NetworkChanged, () => wifi);
                events.Receive(WindowsNetworkEvents.Wifi, 4003, DateTime.UtcNow, 5, 4);
                wifi = true;
                events.Receive(WindowsNetworkEvents.Wifi, 4003, DateTime.UtcNow.AddMinutes(-1), 5, 4);
                events.Receive(WindowsNetworkEvents.Wifi, 4003, DateTime.UtcNow, 5, 2);
                if (ready.IsCompleted) throw new Exception("Stale, unrelated or roaming notification stopped startup.");
                if (change == "reset") events.Receive(WindowsNetworkEvents.Wifi, 4003, DateTime.UtcNow, 5, 4);
                else network = change == "lost" ? null : "different";
                release.TrySetResult(true);
                if (ready.GetAwaiter().GetResult())
                    throw new Exception("Stale startup confirmed after physical network change.");
                WaitUntil(() => snapshot()[0] == "cleanup");
                if (guard == GuardMode.Off || starts != 1)
                    throw new Exception("Startup retry bypassed guard or stability checks.");
                if (network == null)
                {
                    pending.Dequeue()();
                    Equal("1", starts.ToString());
                    network = "original";
                    pending.Dequeue()();
                }
                pending.Dequeue()();
                if (snapshot()[0] != "active") throw new Exception("A stable network should need only one confirmation.");
                WaitUntil(() => snapshot()[1] == "Ready");
                Equal("2", starts.ToString());
                events.Dispose();
            }
            finally
            {
                release.TrySetResult(true);
                service.Dispatch(new[] { "directions.stop" });
                service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private sealed class TestDns : IDnsListener, IDnsPolicy
        {
            public int Opens, Installs, Checks, Restores, Closes;
            public bool FailRestore, FailCheck;
            public Task Installation = Task.FromResult(0);
            public bool IsRunning { get { return Opens > Closes; } }
            public IDnsListener Open(RoutingDns dns) { Opens++; return this; }
            public Task StartAsync() { Installs++; return Installation; }
            public Task VerifyAsync()
            {
                Checks++;
                if (FailCheck) throw new OpenVpnSessionException("Policy changed");
                return Task.FromResult(0);
            }
            public Task RestoreAsync()
            {
                Restores++;
                if (FailRestore) throw new OpenVpnSessionException("Restore failed");
                return Task.FromResult(0);
            }
            public Task StopAsync() { Closes++; return Task.FromResult(0); }
        }

        private static void ChecksDnsHandoff()
        {
            var system = new TestDns();
            var dns = new RoutingDns(system, system.Open);
            dns.PrepareAsync().GetAwaiter().GetResult();
            var query = DnsQuestion.AddressQuery(RoutingTrial.Personal);
            var failure = DnsQuestion.Read(query).Failure(query);
            var delayed = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            var invoked = new TaskCompletionSource<bool>();
            using (var old = new RoutingTrial(asyncQuery: (server, index, request, tcp, stop, progress) =>
            {
                invoked.TrySetResult(true);
                return delayed.Task;
            }))
            using (var next = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
                AnswerA(request, "203.0.113.43")))
            {
                old.Configure(11);
                next.Configure(13);
                Func<RoutingDns.Binding, bool, Task<byte[]>> resolve = (path, tcp) => dns.ResolveAsync(path, query, tcp);
                foreach (bool tcp in new[] { false, true })
                    if (!resolve(dns.Current, tcp).Result.SequenceEqual(failure))
                        throw new Exception("DNS escaped while waiting for routes.");
                Equal("2", dns.Attach(old.Session.Forwarder).ToString());
                var previous = dns.Current;
                var pending = resolve(previous, false);
                if (!invoked.Task.Wait(2000)) throw new Exception("Missing DNS request.");
                dns.Detach();
                delayed.SetResult(AnswerA(query, "203.0.113.42"));
                if (!pending.Result.SequenceEqual(failure)) throw new Exception("Stale DNS reply after detach.");
                dns.Drained.GetAwaiter().GetResult();
                dns.PrepareAsync().GetAwaiter().GetResult();
                Equal("1", dns.Attach(next.Session.Forwarder).ToString());
                if (!resolve(previous, true).Result.SequenceEqual(failure) ||
                    !resolve(null, false).Result.SequenceEqual(failure))
                    throw new Exception("A queued request crossed DNS sessions.");
                Equal("203.0.113.43", DnsQuestion.Read(query).ValidateResponse(query, resolve(dns.Current, true).Result).Single().ToString());
                dns.Detach();
                system.FailCheck = true;
                try { dns.PrepareAsync().GetAwaiter().GetResult(); throw new Exception("Reused unverified policy."); }
                catch (OpenVpnSessionException) { }
                try { dns.Attach(next.Session.Forwarder); throw new Exception("Attached after verification failed."); }
                catch (OpenVpnSessionException) { }
                dns.StopAsync().GetAwaiter().GetResult();
            }
            Equal("1/1/2/1/1", string.Join("/", system.Opens, system.Installs, system.Checks, system.Restores, system.Closes));
        }

        private static void ChecksInterruptedDnsInstallation()
        {
            var folder = Path.Combine(Path.GetTempPath(), "commutator-dns-cancel-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var install = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var system = new TestDns { Installation = install.Task };
            GuardMode guard = GuardMode.Off;
            var service = new RoutingController(folder, async (updates, stop, status) =>
            {
                entered.SetResult(true);
                await Task.Delay(Timeout.Infinite, stop);
            }, networkIdentity: () => "wifi", setGuard: mode => guard = mode,
                dns: new RoutingDns(system, system.Open));
            try
            {
                var ready = service.StartSavedDirections(Alice);
                if (!entered.Task.Wait(3000)) throw new Exception("Tunnel preparation did not overlap DNS installation.");
                service.Dispatch(new[] { "directions.stop" });
                var stopped = service.BeginShutdown();
                if (stopped.IsCompleted || system.Restores != 0 || guard == GuardMode.Off || !system.IsRunning)
                    throw new Exception("Cancelled installation raced DNS restoration.");
                install.SetException(new OpenVpnSessionException("Partial DNS install"));
                if (!stopped.Wait(3000) || ready.Result || guard != GuardMode.Off ||
                    system.Restores != 1 || system.IsRunning)
                    throw new Exception("Partial DNS install was not rolled back under the guard.");
            }
            finally
            {
                install.TrySetResult(true);
                service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static void ChecksResumeProbe()
        {
            var engine = new StartingTunnel(55, 0, "198.51.100.54");
            FakeRouting network = null;
            int calls = 0;
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                if (index != 55 || !network.Paths[server].ControlOnly || network.Paths[server].Index != index ||
                    network.Guard == GuardMode.Off || network.Route(server.ToString()) != "55 via 0.0.0.0")
                    throw new Exception("Recovery allowed application traffic or selected another network.");
                var answer = AnswerA(request, "203.0.113.42");
                if (++calls == 1) answer[0] ^= 1;
                if (calls == 3) network.ReusedIndex = 55;
                return answer;
            }))
            {
                network = trial.Network;
                Func<bool> confirm = () => OpenVpnSession.ConfirmTunnelAsync(engine, address => { },
                    token => trial.Session.ProbeTunnelAsync("personal.conf", engine.Upstream, token),
                    CancellationToken.None, graceMs: 0).GetAwaiter().GetResult();
                if (confirm() || !confirm() || confirm() || confirm() || calls != 3)
                    throw new Exception("Old handshake, mismatched DNS answer or recycled adapter was accepted.");
                network.ReusedIndex = 0;
                engine.Upstream.AdapterDns = new[] { IPAddress.Parse("192.0.2.53") };
                if (confirm() || calls != 3 || network.Routes.Count != 0 || network.Paths.Count != 0)
                    throw new Exception("A probe leaked a route or used the physical resolver.");
            }
            using (var cancel = new CancellationTokenSource())
            using (var trial = new RoutingTrial(socketQuery: (server, index, request, tcp, stop, progress) =>
            {
                cancel.Cancel();
                return AnswerA(request, "203.0.113.42");
            }))
            {
                engine.Upstream.AdapterDns = new[] { IPAddress.Parse("198.51.100.54") };
                try
                {
                    trial.Session.ProbeTunnelAsync("personal.conf", engine.Upstream, cancel.Token).GetAwaiter().GetResult();
                    throw new Exception("Late reply survived cancellation.");
                }
                catch (OperationCanceledException) { }
                if (trial.Network.Routes.Count != 0 || trial.Network.Paths.Count != 0)
                    throw new Exception("Cancelled probe left permissions behind.");
            }
        }

        private static void ChecksSelectiveResume()
        {
            var waiting = new TaskCompletionSource<byte[]>();
            byte[] query = null;
            int calls = 0;
            using (var trial = new RoutingTrial(asyncQuery: (server, index, request, tcp, stop, progress) =>
            {
                calls++;
                if (index == 3)
                {
                    query = request;
                    return waiting.Task;
                }
                if (index != 55) throw new Exception("Probed an edited profile.");
                throw new IOException();
            }))
            {
                var pool = new TunnelPool<RoutingTunnel>(new EndpointRetries());
                var work = new StartingTunnel(3, 0, "198.51.100.55");
                var personal = new StartingTunnel(55, 0, "198.51.100.54");
                var modified = new StartingTunnel(56, 0, "198.51.100.56");
                pool.Adopt("a", work);
                pool.Adopt("b", personal);
                pool.Adopt("c", modified);
                var desired = new HashSet<string>(pool.Items.Keys);
                foreach (var engine in pool.Items.Values)
                {
                    engine.Fingerprint = "old";
                    engine.Pinned = engine.Endpoints.Keys.ToArray();
                    engine.Endpoints.Clear();
                }
                var checking = OpenVpnSession.CheckRetainedAsync(pool.Items, desired, key => key == "c" ? "new" : "old",
                    (engine, ip) => engine.Endpoints.Add(ip, () => { }), trial.Session, s => { }, CancellationToken.None, 0);
                if (calls != 2 || checking.IsCompleted || modified.Endpoints.Count != 0)
                    throw new Exception("Serialized recovery or granted transport to a stale profile.");
                if (trial.Session.ProbeTunnelAsync("other", new DnsUpstream(60) { AdapterDns = work.Upstream.AdapterDns },
                    CancellationToken.None).Result || trial.Network.Paths[work.Upstream.AdapterDns[0]].Index != 3)
                    throw new Exception("A concurrent probe took over another tunnel's resolver.");
                waiting.SetResult(AnswerA(query, "203.0.113.42"));
                var restart = new HashSet<string>(checking.GetAwaiter().GetResult());
                if (!restart.SetEquals(new[] { "b", "c" })) throw new Exception("Wrong recovery targets.");
                pool.ApplyAsync(desired, key => Task.FromResult<RoutingTunnel>(new StartingTunnel(75, 0, "198.51.100.75")),
                    item => item.StopAsync(s => { }), restart).GetAwaiter().GetResult();
                if (pool.Items["a"] != work || work.Disposals != 0 || personal.Disposals != 1 || modified.Disposals != 1 ||
                    trial.Network.Routes.Count != 0 || trial.Network.Paths.Count != 0)
                    throw new Exception("Recovery disturbed the healthy tunnel or retained probe permissions.");
            }
        }

        private static void ChecksDnsLifetime()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-dns-life-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            var system = new TestDns();
            var dns = new RoutingDns(system, system.Open);
            string network = "wifi";
            var pending = new Queue<Action>();
            GuardMode guard = GuardMode.Off;
            var service = new RoutingController(folder, async (updates, stop, status) =>
            {
                if (guard == GuardMode.Off || !system.IsRunning || updates.Dns != dns)
                    throw new Exception("Missing guarded DNS before VPN.");
                await updates.DnsReady;
                updates.Applied = updates.Current;
                status("Ready", Array.Empty<string>());
                updates.InitialPolicy.TrySetResult(true);
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
            }, networkIdentity: () => network, setGuard: mode =>
            {
                if (mode == GuardMode.Off && system.IsRunning) throw new Exception("Guard removed before DNS cleanup.");
                guard = mode;
            }, scheduleRecovery: (ms, check) => pending.Enqueue(check), dns: dns);
            Func<string[]> snapshot = () => service.Dispatch(new[] { "directions.status" });
            try
            {
                if (!service.StartSavedDirections(Alice).Result) throw new Exception("Startup failed.");
                foreach (bool sleep in new[] { true, false })
                {
                    if (sleep) service.SetSuspended(true);
                    else { network = null; service.NetworkChanged(); }
                    WaitUntil(() => snapshot()[0] == "cleanup");
                    if (guard == GuardMode.Off || !system.IsRunning || system.Restores != 0)
                        throw new Exception("DNS released while protected.");
                    if (sleep) service.SetSuspended(false);
                    network = "wifi";
                    while (snapshot()[0] != "active") pending.Dequeue()();
                    WaitUntil(() => snapshot()[1] == "Ready");
                }
                Equal("1/1/2", string.Join("/", system.Opens, system.Installs, system.Checks));
                network = null;
                service.NetworkChanged();
                WaitUntil(() => snapshot()[0] == "cleanup");
                system.FailRestore = true;
                service.Dispatch(new[] { "directions.stop" });
                WaitUntil(() => snapshot()[0] == "cleanup" && system.Restores == 1);
                if (guard == GuardMode.Off || !system.IsRunning) throw new Exception("Unsafe DNS rollback.");
                system.FailRestore = false;
                service.Dispatch(new[] { "directions.stop" });
                WaitUntil(() => snapshot()[0] == "off");
                if (guard != GuardMode.Off || system.IsRunning) throw new Exception("DNS leaked after explicit stop.");
                network = "wifi";
                if (!service.StartSavedDirections(Alice).Result) throw new Exception("Second startup failed.");
                service.BeginShutdown().GetAwaiter().GetResult();
                if (guard == GuardMode.Off || system.IsRunning || system.Closes != 2)
                    throw new Exception("Service exit released the guard or left the listener running.");
            }
            finally
            {
                system.FailRestore = false;
                service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static void ChecksOfflineStart()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-offline-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            string network = null;
            int starts = 0;
            var pending = new Queue<Action>();
            GuardMode guard = GuardMode.Off;
            var service = new RoutingController(folder, async (updates, stop, status) =>
            {
                Interlocked.Increment(ref starts);
                updates.Applied = updates.Current;
                status("Ready", Array.Empty<string>());
                updates.InitialPolicy.TrySetResult(true);
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
            }, bootId: () => "boot", networkIdentity: () =>
            {
                if (guard == GuardMode.Off) throw new Exception("Network read before guard.");
                return network;
            }, setGuard: mode => guard = mode, scheduleRecovery: (ms, check) => pending.Enqueue(check));
            Func<string[]> snapshot = () => service.Dispatch(new[] { "directions.status" });
            try
            {
                service.StartSavedDirections(Alice);
                if (starts != 0 || guard == GuardMode.Off || snapshot()[0] != "cleanup")
                    throw new Exception("Unprotected or premature offline start.");
                network = "wifi";
                pending.Dequeue()(); // Fallback poll without an address notification.
                pending.Dequeue()(); // Same network, confirmed.
                WaitUntil(() => snapshot()[1] == "Ready");
                network = null;
                service.NetworkChanged();
                WaitUntil(() => snapshot()[0] == "cleanup");
                if (guard == GuardMode.Off) throw new Exception("Protection lost while offline.");
                network = "wifi";
                pending.Dequeue()();
                pending.Dequeue()();
                if (snapshot()[0] != "active") throw new Exception("Repeated outages added a startup penalty.");
                WaitUntil(() => snapshot()[1] == "Ready");
                Equal("2", starts.ToString());
                network = null;
                service.NetworkChanged();
                WaitUntil(() => snapshot()[0] == "cleanup");
                service.Dispatch(new[] { "directions.stop" });
                network = "wifi";
                pending.Dequeue()();
                if (starts != 2 || guard != GuardMode.Off) throw new Exception("Stale network wait after manual stop.");
            }
            finally
            {
                service.Dispatch(new[] { "directions.stop" });
                service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static void ChecksWakeStability()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-wake-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            string network = "wifi";
            int starts = 0;
            var pending = new Queue<Action>();
            Action tick = () => pending.Dequeue()();
            RoutingUpdates current = null;
            GuardMode guard = GuardMode.Off;
            var service = new RoutingController(folder, async (updates, stop, status) =>
            {
                current = updates;
                Interlocked.Increment(ref starts);
                updates.Applied = updates.Current;
                status("Ready", Array.Empty<string>());
                updates.InitialPolicy.TrySetResult(true);
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
            }, bootId: () => "boot", networkIdentity: () => network, setGuard: mode => guard = mode,
                scheduleRecovery: (ms, check) => pending.Enqueue(check));
            Func<string> phase = () => service.Dispatch(new[] { "directions.status" })[0];
            try
            {
                service.StartSavedDirections(Alice).GetAwaiter().GetResult();
                var events = new WindowsNetworkEvents(service, service.QueueNetworkChange);
                events.Receive("other", 506, null, null);
                Equal("active", phase());
                events.Receive(WindowsNetworkEvents.Power, 506, null, 12);
                events.Receive(WindowsNetworkEvents.Power, 506, null, 12);
                Equal("active", phase());
                Equal("0", pending.Count.ToString());
                events.Receive(WindowsNetworkEvents.Power, 507, null, 1);
                events.Receive(WindowsNetworkEvents.Power, 507, null, 1);
                Equal("1", pending.Count.ToString());
                tick();
                if (phase() != "active" || starts != 1 || guard == GuardMode.Off ||
                    !current.TakeWakeCheck() || current.TakeWakeCheck() || !current.ConfirmWake())
                    throw new Exception("Screen cycle restarted a healthy session or missed its check.");
                service.SetSuspended(true);
                service.SetSuspended(true);
                WaitUntil(() => phase() == "cleanup");
                events.Receive(WindowsNetworkEvents.Power, 507, null, 1);
                Equal("0", pending.Count.ToString());
                events.Receive(WindowsNetworkEvents.Power, 172, null, 1);
                events.Receive(WindowsNetworkEvents.Wifi, 8003, null, 0);
                Equal("0", pending.Count.ToString());
                service.SetSuspended(false);
                events.Receive(WindowsNetworkEvents.Power, 507, null, 1);
                events.Receive(WindowsNetworkEvents.Wifi, 8001, null, null);
                for (int i = 0; i < 10; i++) service.QueueNetworkChange();
                Equal("1", pending.Count.ToString());
                tick();
                for (int i = 0; i < 10; i++) service.QueueNetworkChange();
                Equal("1", pending.Count.ToString());
                if (phase() == "active" || guard == GuardMode.Off)
                    throw new Exception("VPN restarted on the first transient gateway after wake.");
                network = null;
                tick();
                Equal("cleanup", phase());
                if (guard == GuardMode.Off) throw new Exception("Guard released while waiting for Wi-Fi.");
                network = "wifi";
                tick(); // No address notification for the restored gateway.
                network = "other wifi";
                tick();
                // Windows reported a disconnect even though no poll caught the missing gateway.
                events.Receive(WindowsNetworkEvents.Wifi, 8003, null, 13);
                tick(); // Old confirmation was invalidated.
                Equal("cleanup", phase());
                tick(); // First new observation.
                Equal("cleanup", phase());
                tick();
                WaitUntil(() => starts == 2 && phase() == "active");
                var log = service.Dispatch(new[] { "directions.diagnostic-report" });
                if (log.Count(line => line.Contains("Переход в сон")) != 1 ||
                    !log.Any(line => line.Contains("событие=8003")) || !log.Any(line => line.Contains("событие=507")) ||
                    log.Any(line => line.Contains("other wifi")))
                    throw new Exception("Wrong sleep history or leaked Wi-Fi name.");
                // A second sleep during confirmation invalidates the sampled gateway.
                network = null;
                events.Receive(WindowsNetworkEvents.Wifi, 4003, null, 5);
                tick();
                WaitUntil(() => phase() == "cleanup");
                network = "wifi";
                events.Receive(WindowsNetworkEvents.Wifi, 8001, null, null);
                tick(); // The superseded offline poll must not confirm the gateway.
                tick(); // First new sample.
                events.Receive(WindowsNetworkEvents.Power, 506, null, 12);
                service.SetSuspended(true);
                tick();
                Equal("0", pending.Count.ToString());
                if (starts != 2 || guard == GuardMode.Off) throw new Exception("Stale resume during second sleep.");
                service.SetSuspended(false);
                events.Receive(WindowsNetworkEvents.Power, 507, null, 1);
                tick();
                Equal("cleanup", phase());
                // Manual stop during confirmation must cancel the delayed callback.
                service.Dispatch(new[] { "directions.stop" });
                tick();
                Equal("off", phase());
                if (starts != 2 || guard != GuardMode.Off) throw new Exception("A stale timer reversed manual stop.");
                events.Dispose();
                events.Receive(WindowsNetworkEvents.Power, 506, null, 12);
                service.StartSavedDirections(Alice).GetAwaiter().GetResult();
            }
            finally
            {
                service.Dispatch(new[] { "directions.stop" });
                service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static void ResumesAfterWakeWithoutTheOldGateway(string catalog)
        {
            var oldGateway = new IPv4Route { InterfaceIndex = 7, NextHop = 0x0100000A, Metric1 = 25 };
            var newGateway = new IPv4Route { InterfaceIndex = 8, NextHop = 0x0101A8C0, Metric1 = 25 };
            var routes = new[] { oldGateway };
            string network = "before sleep";
            var service = new RoutingController(catalog, async (updates, stop, status) =>
            {
                var baseline = routes;
                updates.Applied = updates.Current;
                updates.Health = updates.Current.Items.Where(item => item.Enabled).ToDictionary(item => item.Id, item => DirectionHealth.Ready);
                status("Ready", Array.Empty<string>());
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }

                Func<Task> cleanup = () =>
                {
                    OpenVpnSession.VerifyCleanup(baseline, baseline, Array.Empty<RoutingTunnel>(), routes);
                    return Task.FromResult(0);
                };
                try { await cleanup(); }
                catch (OpenVpnSessionException error) { throw new OpenVpnSessionException(error.Message, cleanup); }
            }, bootId: () => "same boot", networkIdentity: () => network, scheduleRecovery: FastRecovery);
            Func<string[]> desktop = () => service.Dispatch(new[] { "directions.desktop-status" });
            try
            {
                service.Dispatch(new[] { "directions.start" });
                WaitUntil(() => desktop()[2] == "Connected");

                routes = Array.Empty<IPv4Route>();
                network = null;
                service.NetworkChanged();
                WaitUntil(() => desktop()[2] != "Stopping");
                Equal("Off", desktop()[2]);

                routes = new[] { newGateway };
                network = "after wake";
                service.NetworkChanged();
                WaitUntil(() => desktop()[2] == "Connected");
            }
            finally
            {
                service.Dispatch(new[] { "directions.stop" });
                service.BeginShutdown().GetAwaiter().GetResult();
            }
        }

        private static void ResumesAfterWakeWhenNetworkDnsIsLate(string catalog)
        {
            const string dnsError = "Не удалось разрешить имя сервера VPN через обычную сеть.";
            string network = "before sleep";
            int starts = 0;
            bool dnsUnavailable = false;
            var service = new RoutingController(catalog, async (updates, stop, status) =>
            {
                if (Interlocked.Increment(ref starts) == 2 || dnsUnavailable)
                    SplitDnsProxy.ResolveEndpoints("vpn.example", 7, Array.Empty<IPAddress>(), stop);
                updates.Applied = updates.Current;
                updates.Health = updates.Current.Items.Where(item => item.Enabled).ToDictionary(item => item.Id, item => DirectionHealth.Ready);
                status("Ready", Array.Empty<string>());
                updates.InitialPolicy.TrySetResult(true);
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
            }, bootId: () => "same boot", networkIdentity: () => network, scheduleRecovery: FastRecovery);
            Func<string[]> desktop = () => service.Dispatch(new[] { "directions.desktop-status" });
            try
            {
                service.Dispatch(new[] { "directions.start" });
                WaitUntil(() => desktop()[2] == "Connected");

                network = null;
                service.NetworkChanged();
                WaitUntil(() => desktop()[2] == "Off");

                network = "after wake";
                service.NetworkChanged();
                if (!SpinWait.SpinUntil(() => new[] { "Connected", "Failed" }.Contains(desktop()[2]), 10000))
                    throw new TimeoutException("Routing did not complete after wake.");
                var recovered = desktop();
                Equal("Connected|Ready", recovered[2] + "|" + recovered[1]);
                Equal("3", starts.ToString());

                dnsUnavailable = true;
                network = "DNS remains unavailable";
                service.NetworkChanged();
                if (!SpinWait.SpinUntil(() => desktop()[2] == "Failed", 10000))
                    throw new TimeoutException("Routing did not report the persistent DNS failure.");
                Equal(dnsError, desktop()[1]);
                Equal("6", starts.ToString());
                service.NetworkChanged();
                Equal("Failed", desktop()[2]);

                network = "new network without DNS";
                service.NetworkChanged();
                WaitUntil(() => Volatile.Read(ref starts) == 7);
                service.Dispatch(new[] { "directions.stop" });
                service.BeginShutdown().GetAwaiter().GetResult();
                Equal("Off", desktop()[2]);
                Equal("7", starts.ToString());
            }
            finally
            {
                service.Dispatch(new[] { "directions.stop" });
                service.BeginShutdown().GetAwaiter().GetResult();
            }
        }

        private static void TellsTheServiceAboutLaunchAtLogin()
        {
            var sent = new List<string>();
            var client = new DesktopClient(fields =>
            {
                sent.Add(string.Join("|", fields));
                if (fields[0] == "routing.launch-at-login")
                    return new[] { "login", fields[1] };
                throw new Exception("Unexpected command: " + fields[0]);
            }, uri => null);
            client.RunKey = @"Software\Commutator.Tests\" + Guid.NewGuid().ToString("N");
            try
            {
                client.SyncLogin();
                client.Reply("{\"op\":\"set_login\",\"enabled\":true}");
                client.SyncLogin();
                client.Reply("{\"op\":\"set_login\",\"enabled\":false}");
                Equal("routing.launch-at-login|0,routing.launch-at-login|1,routing.launch-at-login|1,routing.launch-at-login|0",
                    string.Join(",", sent.Where(line => line.StartsWith("routing.", StringComparison.Ordinal))));
            }
            finally
            {
                Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(client.RunKey, false);
            }
        }

        private static void ReportsFailedRoutingResume(string catalog)
        {
            // An update from an older service has only the current boot ID.
            string boot = Guid.NewGuid().ToString("N");
            File.WriteAllText(Path.Combine(catalog, "routing-enabled"), boot);
            var service = new RoutingController(catalog, (updates, stop, report) =>
            {
                throw new OpenVpnSessionException("Synthetic network startup failure");
            }, bootId: () => boot, networkIdentity: () => "ethernet");
            service.RestoreNetwork(user => user == Alice, () => { });
            var ready = service.ResumeSavedDirections();
            if (!ready.Wait(3000) || ready.Result)
                throw new Exception("Routing startup failure was not reported.");
            Equal("Synthetic network startup failure", service.Dispatch(new[] { "directions.status" })[1]);
            service.Dispatch(new[] { "directions.stop" });
        }

        private static void SavesXraySubscriptionServersAcrossRefreshAndRestart(string catalog)
        {
            const string first = "vless://11111111-1111-4111-8111-111111111111@first.example:443#First";
            const string second = "trojan://synthetic@second.example:443#Second";
            string body = first + "\n" + second;
            string agent = null;
            int fetches = 0;
            var headers = new WebHeaderCollection { { "profile-title", "Test provider" },
                { "subscription-userinfo", "upload=1; download=2; total=100; expire=1900000000" },
                { "profile-update-interval", "4" } };
            Func<string, string, XraySubscriptionSnapshot> fetch = (url, userAgent) =>
            {
                agent = userAgent;
                Interlocked.Increment(ref fetches);
                Equal("https://provider.example/token", url);
                return XraySubscriptionSnapshot.Parse(body, headers);
            };
            string[] running = null;
            RoutingUpdates activeUpdates = null;
            RunDirections run = (updates, stop, status) =>
            {
                activeUpdates = updates;
                running = updates.Current.TunnelProfiles.ToArray();
                updates.Applied = updates.Current;
                status("Routing rules applied", Array.Empty<string>());
                updates.InitialPolicy.TrySetResult(true);
                return Task.Delay(Timeout.Infinite, stop);
            };
            var controller = new RoutingController(catalog, run, fetch);
            string id = controller.Dispatch(new[] { "subscription.import", "Test", "https://provider.example/token", "TestClient/1" })[1];
            try
            {
                var details = WaitForSubscription(controller, id);
                Equal("TestClient/1", agent);
                Equal("Test provider", details[4]);
                Equal("3", details[6]);
                Equal("4", details[9]);
                if (details.Any(field => field.Contains("provider.example/token") || field.Contains("trojan://")))
                    throw new Exception("Subscription details must not include subscription credentials or server links.");
                string firstId = details[13], secondId = details[16];
                controller.Dispatch(new RoutingDirections("personal", new[]
                {
                    new RoutingDirection("work", "Работа", true, firstId, "first.example"),
                    new RoutingDirection("personal", "Личный", true, secondId, "")
                }).Fields("directions.apply.v2"));
                controller = new RoutingController(catalog, run, fetch);
                var ready = controller.StartSavedDirections(Alice);
                if (!ready.Wait(3000) || !ready.Result)
                    throw new Exception("Routing did not start.");
                Equal(firstId + "," + secondId, string.Join(",", running));
                var original = activeUpdates.Current;

                body = Convert.ToBase64String(Encoding.UTF8.GetBytes(second + "-renamed\n" + first)).TrimEnd('=');
                controller.Dispatch(new[] { "subscription.refresh", id });
                details = WaitForSubscription(controller, id);
                Equal(secondId, details[13]);
                Equal(firstId, details[16]);
                if (!details[14].StartsWith("Second-renamed", StringComparison.Ordinal))
                    throw new Exception("Renaming an unchanged outbound must preserve the direction selection.");
                if (activeUpdates.Current != original)
                    throw new Exception("Renaming and reordering must not change active tunnels.");

                body = "{\"remarks\":\"Second-renamed\",\"inbounds\":[{\"tag\":\"from-provider\"}],\"outbounds\":[" +
                    "{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"second.example\",\"port\":443,\"password\":\"rotated\"}]}," +
                    "\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"masterKeyLog\":\"from-provider\"}," +
                    "\"sockopt\":{\"dialerProxy\":\"frag\",\"interface\":\"from-provider\"}}}," +
                    "{\"tag\":\"frag\",\"protocol\":\"freedom\",\"settings\":{\"fragment\":{\"packets\":\"tlshello\",\"length\":\"100-200\"}}}]}";
                int before = fetches;
                controller.RefreshDueSubscriptions(DateTimeOffset.UtcNow.AddHours(3));
                Equal("0", controller.Dispatch(new[] { "subscription.details", id })[2]);
                if (fetches != before)
                    throw new Exception("The provider's update interval has not elapsed.");
                controller.RefreshDueSubscriptions(DateTimeOffset.UtcNow.AddHours(5));
                details = WaitForSubscription(controller, id);
                Equal(secondId, details[13]);
                Equal(firstId, details[16]);
                Equal("1", details[18]);
                var profiles = new VpnProfiles(catalog);
                var profile = profiles.ReadXray(secondId);
                Equal("second.example", profile.Host);
                Equal("first.example", profiles.ReadXray(firstId).Host);
                string runtime = profile.RuntimeConfig(IPAddress.Parse("192.0.2.1"), "synthetic-tun", "synthetic-lan",
                    IPAddress.Parse("198.18.0.1"), 1234, "test-user", "test-password");
                if (!runtime.Contains("\"dialerProxy\":\"fragment\"") || !runtime.Contains("\"password\":\"rotated\"") ||
                    !runtime.Contains("\"protocol\":\"freedom\"") || runtime.Contains("from-provider"))
                    throw new Exception("JSON subscriptions must run the sanitized proxy and its fragmentation hop.");
                if (activeUpdates.Current == original)
                    throw new Exception("Rotating the active server configuration must request reconciliation.");

                body = "invalid";
                controller.Dispatch(new[] { "subscription.update", id, "Test", "TestClient/2" });
                details = WaitForSubscription(controller, id);
                Equal("TestClient/2", agent);
                if (details[3].Length == 0 || details[3].Contains("provider.example"))
                    throw new Exception("Expected a visible error without the subscription address.");
                Equal(secondId, details[13]);
                Equal(firstId, details[16]);
                Reject(() => controller.Dispatch(new[] { "subscription.delete", id }));
                controller.Dispatch(new[] { "directions.stop" });
                controller.BeginShutdown().GetAwaiter().GetResult();
            }
            finally
            {
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
                File.Delete(Path.Combine(catalog, "subscription-agent"));
                new VpnProfiles(catalog).Delete(id);
            }
        }

        private static void SharesOneUserAgentAcrossSubscriptions(string catalog)
        {
            var fetched = new System.Collections.Concurrent.ConcurrentQueue<string>();
            Func<string, string, XraySubscriptionSnapshot> fetch = (url, userAgent) =>
            {
                fetched.Enqueue(url + " " + userAgent);
                return XraySubscriptionSnapshot.Parse("vless://11111111-1111-4111-8111-111111111111@one.example:443#One",
                    new WebHeaderCollection());
            };
            RunDirections run = (updates, stop, status) => Task.Delay(Timeout.Infinite, stop);
            var controller = new RoutingController(catalog, run, fetch);
            string agentFile = Path.Combine(catalog, "subscription-agent");
            Equal("", controller.Dispatch(new[] { "subscription.agent" })[1]);
            // A subscription from before the shared User-Agent keeps the one it had.
            string first = controller.Dispatch(new[] { "subscription.import", "First", "https://one.example/a", "Old/1" })[1];
            string second = controller.Dispatch(new[] { "subscription.import", "Second", "https://two.example/b", "" })[1];
            try
            {
                WaitForSubscription(controller, first);
                WaitForSubscription(controller, second);
                Equal("agent|Old/1", string.Join("|", controller.Dispatch(new[] { "subscription.agent" })));
                if (!fetched.Contains("https://two.example/b Old/1"))
                    throw new Exception("Every subscription loads with the one User-Agent.");

                // Reading the second card must not decrypt the first profile again.
                // A failed initial lookup in a fresh service must remain retryable.
                var fresh = new RoutingController(catalog, run, fetch);
                using (File.Open(Path.Combine(catalog, Path.ChangeExtension(first, ".xsubprofile")),
                    FileMode.Open, FileAccess.Read, FileShare.None))
                {
                    Equal("Old/1", controller.Dispatch(new[] { "subscription.details", second })[12]);
                    Equal("", fresh.Dispatch(new[] { "subscription.agent" })[1]);
                }
                Equal("Old/1", fresh.Dispatch(new[] { "subscription.agent" })[1]);
                controller.Dispatch(new[] { "subscription.delete", first });
                Equal("", controller.Dispatch(new[] { "subscription.details", second })[12]);
                first = controller.Dispatch(new[] { "subscription.import", "First", "https://one.example/a", "Old/1" })[1];
                WaitForSubscription(controller, first);
                Equal("Old/1", controller.Dispatch(new[] { "subscription.agent" })[1]);

                Reject(() => controller.Dispatch(new[] { "subscription.set-agent", "Хапп" }));
                string before = string.Join(",", fetched);
                Equal("agent|Happ/2.0", string.Join("|", controller.Dispatch(new[] { "subscription.set-agent", "  Happ/2.0 " })));
                WaitForSubscription(controller, first);
                WaitForSubscription(controller, second);
                var after = fetched.Skip(before.Split(',').Length).ToArray();
                Equal("https://one.example/a Happ/2.0,https://two.example/b Happ/2.0",
                    string.Join(",", after.OrderBy(line => line, StringComparer.Ordinal)));
                Equal("Happ/2.0", controller.Dispatch(new[] { "subscription.details", second })[12]);
                Equal("agent|Happ/2.0", string.Join("|",
                    new RoutingController(catalog, run, fetch).Dispatch(new[] { "subscription.agent" })));

                // Empty is the default, sent as Commutator/Windows.
                Equal("agent|", string.Join("|", controller.Dispatch(new[] { "subscription.set-agent", "" })));
                WaitForSubscription(controller, first);
                WaitForSubscription(controller, second);
                Equal("agent|", string.Join("|", controller.Dispatch(new[] { "subscription.agent" })));
                Equal("Commutator/Windows", XraySubscription.DefaultUserAgent);
            }
            finally
            {
                controller.BeginShutdown().GetAwaiter().GetResult();
                new VpnProfiles(catalog).Delete(first);
                new VpnProfiles(catalog).Delete(second);
                File.Delete(agentFile);
            }
        }

        private static string[] WaitForSubscription(RoutingController controller, string id)
        {
            string[] details = null;
            if (!SpinWait.SpinUntil(() =>
            {
                details = controller.Dispatch(new[] { "subscription.details", id });
                return details[2] == "0";
            }, 3000))
                throw new Exception("Subscription refresh did not finish.");
            return details;
        }

        private static void ChecksFixedOrderAndSavedDirections(string catalog)
        {
            // Fixed Windows order, with the shared LegacyIDs and defaults.
            var defaults = new RoutingController(catalog, (updates, stop, report) => Task.FromResult(0))
                .Dispatch(new[] { "directions.get.v2" });
            Equal("directions.v2\0c0de0000-0000-4000-8000-000000000013\0" +
                "c0de0000-0000-4000-8000-000000000011\0Работа\00\0\01\0\0" +
                "c0de0000-0000-4000-8000-000000000012\0Напрямую\01\0direct\01\0.ru\n.su\n.рф\0" +
                "c0de0000-0000-4000-8000-000000000013\0Личный\00\0\01\0",
                string.Join("\0", defaults));

            var rows = new[] {
                new[] { defaults[2], "Офис", "1", "work.ovpn", "1", "work.test" },
                new[] { defaults[8], "Сеть", "1", "direct", "1", "direct.test" },
                new[] { defaults[14], "Дом", "1", "home.ovpn", "0", "" }
            };
            var expected = defaults.Take(2).Concat(rows.SelectMany(row => row)).ToArray();
            var plan = RoutingDirections.Parse(expected, id => id);
            foreach (var first in rows)
            foreach (var second in rows.Where(row => row != first))
            {
                var third = rows.Single(row => row != first && row != second);
                var fields = defaults.Take(2).Concat(first).Concat(second).Concat(third).ToArray();
                var savedPlan = RoutingDirections.Parse(fields, id => id);
                Equal(string.Join("\0", expected), string.Join("\0", savedPlan.Fields("directions.v2")));
                if (!savedPlan.SameMihomoPlan(plan.Validated().Resolve(id => id)))
                    throw new Exception("Saving unchanged fixed routes would restart Mihomo");
            }

            var v1 = RoutingDirections.Parse(new[] { "directions", "home",
                "office", "Работа", "1", "work.ovpn", "Corp.Example",
                "home", "Личный", "1", "personal.ovpn", "" }, profile => profile);
            Equal("office,home|Corp.Example,|home", string.Join(",", v1.Items.Select(item => item.Id)) + "|" +
                string.Join(",", v1.Items.Select(item => item.RuleText)) + "|" + v1.Fallback);
            var stored = new[] { "directions.v2", "rest",
                "office", "Работа", "1", "work.ovpn", "0", "office.test\n192.0.2.0/24\n2001:db8::/32",
                "rest", "Остальное", "1", "direct", "1", "kept for later" };
            Equal(string.Join("\0", stored), string.Join("\0", RoutingDirections.Parse(stored, profile => profile).Fields("directions.v2")));
        }

        private static void TransfersRouteDraftsBetweenWindows()
        {
            var source = new RoutingDirections("work", new[]
            {
                new RoutingDirection("work", "Работа", true, "source.ovpn", "corp.example.com\n10.0.0.0/8"),
                new RoutingDirection("direct", "Напрямую", true, "direct", ""),
                new RoutingDirection("custom", "openvpn", true, "direct", ".рф\n192.0.2.7")
            });
            string exported = source.ExportRoutes();
            // One format with the Mac: either imports the other's export.
            Equal("# Коммутатор: маршруты. Импорт — в разделе «Маршруты».\n" +
                "[Работа]\ncorp.example.com\n10.0.0.0/8\n[Напрямую]\n[openvpn]\n.рф\n192.0.2.7\n", exported);
            var empty = new RoutingDirections("", Array.Empty<RoutingDirection>());
            var newDraft = empty.ImportRoutes(exported.Replace("\n", "\r\n"));
            Equal(exported, newDraft.ExportRoutes());
            // As on the Mac, an import never picks the direction for the rest.
            Equal("", newDraft.Fallback);
            foreach (var item in newDraft.Items)
                if (item.Enabled || item.Profile.Length != 0)
                    throw new Exception("A new direction must be off and have no VPN.");

            var draft = new RoutingDirections("local", new[]
            {
                new RoutingDirection("local", "Моё", true, "direct", "local.test"),
                new RoutingDirection("work", "РАБОТА", true, "work.ovpn", "unsaved.test", false),
                new RoutingDirection("direct", "Напрямую", false, "direct", "old.test")
            });
            var imported = draft.ImportRoutes(exported);
            Equal("local", imported.Fallback);
            Equal("local,work,direct", string.Join(",", imported.Items.Take(3).Select(item => item.Id)));
            Equal("local.test", imported.Items[0].RuleText);
            Equal("РАБОТА", imported.Items[1].Name);
            Equal("corp.example.com\n10.0.0.0/8", imported.Items[1].RuleText);
            Equal("work.ovpn", imported.Items[1].Profile);
            if (!imported.Items[1].Enabled || imported.Items[1].BlockWhenDown)
                throw new Exception("Import must keep direction settings.");
            Equal("", imported.Items[2].RuleText);
            Equal("openvpn", imported.Items[3].Name);
            Equal(".рф\n192.0.2.7", imported.Items[3].RuleText);
            var repeated = imported.ImportRoutes(exported);
            Equal(string.Join(",", imported.Fields("directions.v2")), string.Join(",", repeated.Fields("directions.v2")));
        }

        private static void RejectsInvalidRouteTransfersWithoutChangingTheDraft()
        {
            var draft = RoutingDirections.Default().ImportRoutes("[Работа]\nunsaved.test\n");
            string before = draft.ExportRoutes();
            foreach (string text in new[] { "", "# Коммутатор: маршруты.\n", "random text\n[Работа]\nexample.org", "[ ]\n" })
                Reject(() => draft.ImportRoutes(text));

            var large = draft.ImportRoutes("[Напрямую]\n" + string.Join("\n", Enumerable.Range(1, 300).Select(i => "host" + i + ".test")));
            Reject(() => large.ImportRoutes("[Работа]\n" + string.Join("\n", Enumerable.Range(1, 201).Select(i => "host" + i + ".test"))));
            Equal("unsaved.test", large.Items[0].RuleText);

            const string invalidRule = "not a site!";
            try
            {
                draft.ImportRoutes("[Работа]\nreplacement.test\n[Новое]\n" + invalidRule);
                throw new Exception("A line that is not a rule must be rejected.");
            }
            catch (OpenVpnSessionException error)
            {
                if (!error.Message.Contains("Новое") || !error.Message.Contains(invalidRule))
                    throw new Exception("The error must identify the direction and the line.");
            }
            Equal(before, draft.ExportRoutes());

            // A Mac export keeps links intact in the draft and applies both address families.
            var mac = draft.ImportRoutes("# Коммутатор: маршруты. Импорт — в разделе «Маршруты».\r\n[Работа]\n" +
                "2001:db8::/32\n# пометка\nhttps://wiki.corp.example/page\n10.0.0.0/8\n");
            Equal("2001:db8::/32\nhttps://wiki.corp.example/page\n10.0.0.0/8", mac.Items[0].RuleText);
            var applied = DirectionRules.Parse(mac.Validated().Items[0].RuleText);
            Equal("wiki.corp.example", string.Join(",", applied.Domains));
            Equal("10.0.0.0/8", string.Join(",", applied.Networks.Select(network => network.ToString())));
            Equal("2001:db8::/32", applied.Networks6.Single().ToString());
            Equal("3", applied.Count.ToString());
        }

        private static void MatchesLiteralDirectionNamesIgnoringOnlyCase()
        {
            var draft = new RoutingDirections("", Array.Empty<RoutingDirection>()).ImportRoutes("[cœur]\nheart.test\n[coeur]\nold.test\n");
            var imported = draft.ImportRoutes("[COEUR]\nnew.test\n");
            Equal("heart.test", imported.Items[0].RuleText);
            Equal("new.test", imported.Items[1].RuleText);

            var literalNames = new RoutingDirections("direct", new[]
            {
                new RoutingDirection("direct", "Напрямую", true, "direct", "local.test"),
                new RoutingDirection("custom", "Direct", false, "", "old.test")
            });
            var literal = literalNames.ImportRoutes("[direct]\nnew.test\n");
            Equal("local.test", literal.Items[0].RuleText);
            Equal("new.test", literal.Items[1].RuleText);
            Equal("Напрямую,Direct", string.Join(",", literalNames.ImportRoutes(literalNames.ExportRoutes()).Items.Select(item => item.Name)));

            var repeatedNames = new RoutingDirections("", new[]
            {
                new RoutingDirection("first", "coeur", false, "", "old.test"),
                new RoutingDirection("second", "COEUR", false, "", "other.test")
            });
            Reject(() => repeatedNames.ImportRoutes("[coeur]\nnew.test\n"));
        }

        private static void PersistsRoutingRulesAndOutagePolicy(string catalog)
        {
            RunDirections run = (updates, stop, report) => Task.FromResult(0);
            var service = new RoutingController(catalog, run);
            service.Dispatch(new[] { "directions.apply.v2", "rest",
                "office", "Работа", "1", "work.ovpn", "0", "*.office.test\r\n192.0.2.19/24\n203.0.113.8",
                "rest", "Остальной трафик", "1", "direct", "1", "" });
            var saved = new RoutingController(catalog, run).Dispatch(new[] { "directions.get.v2" });
            Equal("0", saved[6]);
            // Kept as written, as on the Mac; policy reads the normalized form.
            Equal("*.office.test\n192.0.2.19/24\n203.0.113.8", saved[7]);
            var toggled = service.Dispatch(new[] { "directions.set-enabled.v2", "office", "0" });
            saved[4] = "0";
            Equal(String.Join("\0", saved), String.Join("\0", toggled));
            Reject(() => service.Dispatch(new[] { "directions.set-enabled.v2", "missing", "1" }));
            Reject(() => service.Dispatch(new[] { "directions.apply.v2", "",
                "office", "Работа", "1", "work.ovpn", "1", "0.0.0.0/1" }));
            // The rest's direction applies no rules, so its kept list waits unchecked, as on the Mac.
            service.Dispatch(new[] { "directions.apply.v2", "office",
                "office", "Работа", "1", "work.ovpn", "1", "0.0.0.0/1" });
            File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
        }

        // RouterDaemon.policy on the Mac: each destination goes the way the highest direction
        // claiming it says (NetworkClaims), a direction without a VPN never goes direct, the rest's
        // direction keeps the server's routes but not the user's rules, and with no direction for
        // the rest it goes straight out.
        private static void FollowsTheMacPolicyReference(string catalog)
        {
            Func<RoutingDirection[], string, RoutingPolicy> make = (items, fallback) => new RoutingPolicy(
                new RoutingDirections(fallback, items), profile => profile == "rest.ovpn"
                    ? DirectionRules.Parse("pushed.test\n198.51.100.0/24") : DirectionRules.Empty);
            Func<RoutingPolicy, uint, string> owner = (policy, address) =>
            {
                var direction = policy.ForAddress(address);
                return direction == null ? "" : direction.Id;
            };
            Func<RoutingPolicy, uint, string> laid = (policy, address) =>
                string.Join(",", policy.Networks(Array.Empty<IPPrefix>()).Where(pair => pair.Key.Contains(address))
                    .Select(pair => pair.Value.Id));

            // A higher, narrower network wins inside a lower, wider one; a lower network inside a
            // higher one adds nothing. The laid-out filters agree with the choice per address.
            var nested = make(new[]
            {
                new RoutingDirection("narrow", "Узкое", true, "a.ovpn", "10.1.0.0/16"),
                new RoutingDirection("wide", "Широкое", true, "b.ovpn", "10.0.0.0/8\n10.1.2.0/24\nnamed.test"),
                new RoutingDirection("off", "Выключено", false, "c.ovpn", "10.2.0.0/16")
            }, "");
            foreach (var pair in new[] { Tuple.Create(0x0a010203u, "narrow"), Tuple.Create(0x0a020304u, "wide"),
                Tuple.Create(0x0b000001u, "") })
            {
                Equal(pair.Item2, owner(nested, pair.Item1));
                Equal(pair.Item2, laid(nested, pair.Item1));
            }

            // A site's name of a lower direction does not take an address from a higher network.
            Equal("narrow", nested.ForAddress(0x0a010203, "named.test").Id);

            // No direction for the rest: what no rule claims goes straight out.
            if (nested.Fallback != null) throw new Exception("No direction was chosen for the rest.");
            Equal("direct", TestDecision(nested.ForName("unclaimed.test"), profile => false).Profile);

            // The rest's direction: its own list waits, what its server pushed applies.
            var rest = make(new[]
            {
                new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test"),
                new RoutingDirection("rest", "Остальное", true, "rest.ovpn", "kept.test\n203.0.113.0/24")
            }, "rest");
            Equal("rest", rest.ForName("kept.test").Id);
            Equal("rest", rest.ForName("x.pushed.test").Id);
            Equal("rest", laid(rest, 0xc6336401));
            Equal("", laid(rest, 0xcb007101));

            // A direction on without a VPN is unavailable: blocked even when it may go direct.
            foreach (bool block in new[] { true, false })
            {
                var unset = make(new[] { new RoutingDirection("work", "Работа", true, "", "work.test", block) }, "");
                Equal(null, TestDecision(unset.ForName("work.test"), profile => true).Profile);
            }
            var waiting = make(new[] { new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test", false) }, "");
            Equal("direct", TestDecision(waiting.ForName("work.test"), profile => false).Profile);

            // The service saves such a direction, as the Mac does, but routing does not start with it.
            RunDirections run = (updates, stop, status) => Task.Delay(Timeout.Infinite, stop);
            var service = new RoutingController(catalog, run);
            try
            {
                service.Dispatch(new[] { "directions.apply.v2", "",
                    "work", "Работа", "1", "", "1", "work.test",
                    "home", "Личный", "0", "", "1", "" });
                var error = Refusal(() => service.Dispatch(new[] { "directions.start" }));
                Equal("Направлению «Работа» не выбран VPN: выберите его на странице «Маршруты» или выключите направление", error);
                Equal("off", service.Dispatch(new[] { "directions.status" })[0]);
                Equal("Сначала выберите VPN для «Личный» на странице «Маршруты»",
                    Refusal(() => service.Dispatch(new[] { "directions.set-enabled.v2", "home", "1" })));
            }
            finally
            {
                service.BeginShutdown().GetAwaiter().GetResult();
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
            }
        }

        private static void ChoosesDirectionsByPriority(string catalog)
        {
            RunDirections run = (updates, stop, status) => Task.FromResult(0);
            var service = new RoutingController(catalog, run);
            var result = service.Dispatch(new[] { "directions.apply.v2", "rest",
                "first", "Первое", "1", "work.ovpn", "1", "office.test\n192.0.2.0/25",
                "second", "Второе", "1", "personal.ovpn", "0", "sub.office.test\ncdn.test\n192.0.2.0/24",
                "rest", "Остальное", "1", "direct", "1", "ignored.test" });
            var settings = RoutingDirections.Parse(result, profile => profile);
            var announced = DirectionRules.Parse("pushed.test\n203.0.113.8");
            Func<RoutingDirections, RoutingPolicy> makePolicy = directions => new RoutingPolicy(directions,
                profile => profile == "work.ovpn" ? announced : DirectionRules.Empty);
            var policy = makePolicy(settings);
            Equal("first", policy.ForName("sub.office.test").Id);
            Equal("second", policy.ForName("notanoffice.test.cdn.test").Id);
            Equal("rest", policy.ForName("notanoffice.test").Id);
            Equal("rest", policy.ForName("ignored.test").Id);
            Equal("first", policy.ForName("service.pushed.test").Id);
            Equal("first", policy.ForAddress(0xcb007108).Id);
            Equal("first", policy.ForAddress(0xc0000280, "office.test").Id);
            Equal("second", policy.ForAddress(0xc0000280, "cdn.test").Id);
            Equal("first", policy.ForAddress(0xc000027f, "cdn.test").Id);
            Equal(null, TestDecision(policy.ForAddress(0xc000027f), profile => false).Profile);
            Equal(null, TestDecision(policy.ForName("office.test"), profile => false).Resolver);
            Equal("direct", TestDecision(policy.ForName("cdn.test"), profile => false).Profile);
            var connectedWithoutDns = TestDecision(policy.ForName("office.test"), profile => true, false);
            Equal("work.ovpn", connectedWithoutDns.Profile);
            Equal(null, connectedWithoutDns.Resolver);
            Equal("work.ovpn", TestDecision(policy.ForName("office.test"), profile => true).Resolver);
            var networks = policy.Networks(new[] { IPPrefix.From(new IPv4Network(0xc0000201, 32)) }).ToArray();
            Equal("first", networks.Single(pair => pair.Key.Contains(0xc000027f)).Value.Id);
            Equal("second", networks.Single(pair => pair.Key.Contains(0xc0000280)).Value.Id);
            if (networks.Any(pair => pair.Key.Contains(0xc0000201)))
                throw new Exception("A reserved transport endpoint must have priority over network rules.");
            var reordered = makePolicy(new RoutingDirections(settings.Fallback, settings.Items.Reverse().ToArray()));
            Equal("second", reordered.ForName("sub.office.test").Id);
            Equal("second", reordered.ForAddress(0xc000027f, "office.test").Id);
            File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
        }

        private sealed class PolicyCases
        {
            public Dictionary<string, string[]> Rules { get; set; }
            public DirectionOrder[] Orders { get; set; }
            public VpnState[] States { get; set; }
            public Dictionary<string, object>[] Decisions { get; set; }
        }

        private sealed class DirectionOrder
        {
            public string[] Ids { get; set; }
            public Dictionary<string, string> Winners { get; set; }
        }

        private sealed class VpnState
        {
            public bool Up { get; set; }
            public bool Block { get; set; }
            public string Reason { get; set; }
            public Dictionary<string, string> Expected { get; set; }
        }

        private static void ChecksDirectionOrdersAndOutages()
        {
            PolicyCases cases;
            using (var stream = typeof(ServiceTests).Assembly.GetManifestResourceStream("policy.json"))
            using (var reader = new StreamReader(stream))
                cases = new JavaScriptSerializer().Deserialize<PolicyCases>(reader.ReadToEnd());

            foreach (var input in cases.Decisions)
            {
                var expected = (Dictionary<string, object>)input["expected"];
                input.Remove("expected");
                var actual = (Dictionary<string, object>)RoutingCore.Call("route_decision", input);
                foreach (var pair in expected)
                    Equal((string)pair.Value, (string)actual[pair.Key]);
            }

            var ipv4 = IPAddress.Parse("192.0.2.42");
            var ipv6 = IPAddress.Parse("2001:db8:1::42");
            int checkedCases = 0;
            foreach (var work in cases.States)
            foreach (var personal in cases.States)
            {
                var directions = new Dictionary<string, RoutingDirection>
                {
                    { "work", new RoutingDirection("work", "Работа", true, "work.ovpn",
                        string.Join("\n", cases.Rules["work"]), work.Block) },
                    { "personal", new RoutingDirection("personal", "Личный", true, "personal.ovpn",
                        string.Join("\n", cases.Rules["personal"]), personal.Block) },
                    { "direct", new RoutingDirection("direct", "Напрямую", true, "direct",
                        string.Join("\n", cases.Rules["direct"])) }
                };
                var tunnels = new Dictionary<string, DnsUpstream>
                {
                    { "work.ovpn", new DnsUpstream(11) { Connected = work.Up, SupportsIPv6 = true,
                        AdapterDns = new[] { IPAddress.Parse("192.0.2.53") } } },
                    { "personal.ovpn", new DnsUpstream(12) { Connected = personal.Up, SupportsIPv6 = true,
                        AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } } }
                };
                var expected = new Dictionary<string, string>
                {
                    { "work", work.Expected["work"] }, { "personal", personal.Expected["personal"] },
                    { "direct", "direct" }, { "none", "direct" }
                };
                var reasons = new Dictionary<string, string>
                {
                    { "work", work.Reason }, { "personal", personal.Reason }, { "direct", "normal" }, { "none", "normal" }
                };
                foreach (var order in cases.Orders)
                foreach (var row in order.Winners)
                {
                    var items = order.Ids.Select(id => directions[id]).ToArray();
                    var settings = new RoutingDirections(row.Key == "none" ? "" : row.Key, items);
                    var policy = new RoutingPolicy(settings, profile => DirectionRules.Empty, tunnels);
                    var matched = policy.ForName("api.dev.office.test");
                    var outside = policy.ForName("outside.test");
                    Equal(row.Value, matched.Id);
                    Equal(row.Key, outside == null ? "none" : outside.Id);
                    var filters = policy.Networks(Array.Empty<IPPrefix>()).ToArray();
                    foreach (var address in new[] { ipv4, ipv6 })
                    {
                        var owner = policy.ForAddress(address);
                        var filter = filters.Single(pair => pair.Key.Contains(address)).Value;
                        Equal(row.Value, owner.Id);
                        Equal(row.Value, filter.Id);
                        bool v6 = address.Equals(ipv6);
                        CheckTrafficAndDns(expected[row.Value], policy.DecisionFor(owner, v6));
                        CheckTrafficAndDns(expected[row.Value], policy.DecisionFor(filter, v6));
                        CheckTrafficAndDns(expected[row.Value], policy.DecisionFor(matched, v6));
                        CheckTrafficAndDns(expected[row.Key], policy.DecisionFor(outside, v6));
                        Equal(reasons[row.Value], policy.DecisionFor(matched, v6).Reason.ToString().ToLowerInvariant());
                        Equal(reasons[row.Key], policy.DecisionFor(outside, v6).Reason.ToString().ToLowerInvariant());
                    }
                    checkedCases++;
                }
            }
            Equal("384", checkedCases.ToString());
        }

        private static RoutingDecision TestDecision(RoutingDirection direction, Func<string, bool> connected, bool ownDns = true)
        {
            var tunnel = new DnsUpstream(11) { Connected = direction != null && connected(direction.Profile) };
            if (ownDns) tunnel.AdapterDns = new[] { IPAddress.Parse("192.0.2.53") };
            return RoutingDecision.Evaluate(direction, tunnel, 4, RoutingCore.Call);
        }

        private static void CheckTrafficAndDns(string expected, RoutingDecision decision)
        {
            string profile = expected == null || expected == "direct" ? expected : expected + ".ovpn";
            Equal(profile, decision.Profile);
            Equal(profile, decision.Resolver);
            if (decision == RoutingDecision.Failed) throw new Exception("Invalid core reply.");
        }

        private static void ChecksExtraDirectionsAndSharedProfiles()
        {
            var pushed = DirectionRules.Parse("pushed.test\n198.51.100.0/24");
            var work = new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test");
            var personal = new RoutingDirection("personal", "Личный", true, "personal.ovpn", "work.test");
            var direct = new RoutingDirection("direct", "Напрямую", true, "direct", "api.pushed.test\n198.51.100.42");
            var off = new RoutingDirection("off", "Выключено", false, "direct", "work.test\nextra.test");
            var extra = new RoutingDirection("extra", "Проект", true, "work.ovpn", "extra.test", false);
            var unset = new RoutingDirection("unset", "Без VPN", true, "", "unset.test", false);
            Func<RoutingDirection[], RoutingPolicy> make = items => new RoutingPolicy(
                new RoutingDirections("personal", items), profile => profile == "personal.ovpn" ? pushed : DirectionRules.Empty);

            // The fallback still receives server rules. Moving an exception above it must win.
            var policy = make(new[] { off, personal, direct, work, extra, unset });
            Equal("personal", policy.ForName("api.pushed.test").Id);
            Equal("personal", policy.ForAddress(IPAddress.Parse("198.51.100.42")).Id);
            var reordered = make(new[] { direct, personal, work });
            Equal("direct", reordered.ForName("api.pushed.test").Id);
            Equal("direct", reordered.ForAddress(IPAddress.Parse("198.51.100.42")).Id);

            // Only work and extra share a tunnel. Their outage settings remain independent.
            foreach (var row in new[]
            {
                new { Site = "work.test", Owner = "work", Up = "work", Down = (string)null },
                new { Site = "extra.test", Owner = "extra", Up = "work", Down = "direct" },
                new { Site = "unset.test", Owner = "unset", Up = (string)null, Down = (string)null },
                new { Site = "outside.test", Owner = "personal", Up = "personal", Down = "personal" }
            })
            {
                var match = policy.ForName(row.Site);
                Equal(row.Owner, match.Id);
                CheckTrafficAndDns(row.Up, TestDecision(match, profile => true));
                CheckTrafficAndDns(row.Down, TestDecision(match, profile => profile != "work.ovpn"));
            }

            var disabled = new RoutingDirection("personal", "Личный", false, "personal.ovpn", "work.test");
            var withoutRest = make(new[] { disabled, work });
            Equal("work", withoutRest.ForName("work.test").Id);
            foreach (var match in new[] { withoutRest.ForName("outside.test"), withoutRest.ForName("api.pushed.test"),
                withoutRest.ForAddress(IPAddress.Parse("198.51.100.42")) })
            {
                if (match != null) throw new Exception("A disabled fallback claimed traffic.");
                CheckTrafficAndDns("direct", TestDecision(match, profile => false));
            }
        }

        private static void ImportsCompatibleOpenVpnClientOptions()
        {
            const string client = "client\ndev tun\nproto udp\nremote vpn.example 1194\nremote-cert-tls server\n";
            const string options = "setenv opt block-outside-dns\nsetenv opt server-poll-timeout 15\n" +
                "ping-exit 60\nsession-timeout 7200\nreneg-bytes 1048576\nreneg-pkts 1000\n" +
                "hand-window 45\ntran-window 120\ntls-timeout 2\ntls-cert-profile preferred\n" +
                "tun-mtu-extra 32\nrcvbuf 262144\nsndbuf 262144\nsocket-flags TCP_NODELAY\n" +
                "replay-window 128 15\nmute-replay-warnings\ntls-exit\ntopology subnet\n";
            const string fingerprint = "<peer-fingerprint>\n" +
                "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\n" +
                "</peer-fingerprint>\n";
            string runtime = OpenVpnProfile.Parse(client + options + fingerprint).RuntimeConfig(0);
            foreach (string line in options.TrimEnd('\n').Split('\n').Skip(1))
            {
                string[] fields = line.Replace("setenv opt ", "").Split(' ');
                string expected = fields[0] + string.Concat(fields.Skip(1).Select(value => " \"" + value + "\""));
                if (!runtime.Contains("\n" + expected + "\n"))
                    throw new InvalidOperationException("OpenVPN must receive " + fields[0] + ".");
            }
            if (!runtime.Contains(fingerprint) || runtime.Contains("block-outside-dns"))
                throw new InvalidOperationException("OpenVPN must keep certificate pins and leave DNS policy to the service.");

            foreach (string option in new[] { "plugin unsafe.dll", "up unsafe.cmd", "ca external.crt", "http-proxy proxy.example 8080" })
            {
                Reject(() => OpenVpnProfile.Parse(client + option + "\n"));
                Reject(() => OpenVpnProfile.Parse(client + "setenv opt " + option + "\n"));
            }
            // The shared core drops what the service owns, as the Mac did, instead of refusing the profile.
            foreach (string option in new[] { "redirect-gateway def1", "dhcp-option DNS 192.0.2.1", "pull-filter ignore route",
                "auth-retry interact", "setenv arbitrary value", "setenv opt", "script-security 2", "verb 4" })
            {
                string kept = OpenVpnProfile.Parse(client + option + "\n").RuntimeConfig(0);
                if (kept.Contains(option) || kept.Contains("auth-retry") || kept.Contains("setenv"))
                    throw new InvalidOperationException("OpenVPN must not receive " + option + ".");
            }

            string defaultRuntime = OpenVpnProfile.Parse(client + "ping 10\n").RuntimeConfig(0);
            if (defaultRuntime.Contains("ping-restart") || defaultRuntime.Contains("connect-retry") ||
                defaultRuntime.Contains("persist-remote-ip"))
                throw new Exception("Service overrode the native OpenVPN retry policy");
            string custom = OpenVpnProfile.Parse(client + "persist-tun\npersist-remote-ip\nconnect-retry 4 25\n" +
                "connect-retry-max 7\nping-restart 90\n").RuntimeConfig(0);
            foreach (var option in new[] { "persist-tun", "persist-remote-ip", "connect-retry \"4\" \"25\"",
                "connect-retry-max \"7\"", "ping-restart \"90\"" })
                if (!custom.Contains("\n" + option + "\n")) throw new Exception("Lost OpenVPN option " + option);
            foreach (string timeout in new[] { "keepalive 10 900", "ping-restart 900", "ping-exit 900" })
            {
                string customRuntime = OpenVpnProfile.Parse(client + timeout + "\ninactive 3600\n").RuntimeConfig(0);
                if (customRuntime.Contains("\nping-restart 30\n"))
                    throw new InvalidOperationException("The default restart delay must not override " + timeout + ".");
            }
        }

        private static void ReadsOpenVpnRulesAcrossReconnects(string catalog)
        {
            const string source = "client\nremote vpn.example\nroute 192.0.2.19 255.255.255.0\n";
            var profile = OpenVpnProfile.Parse(source);
            if (profile.RuntimeConfig(0).Contains("route 192.0.2.19"))
                throw new Exception("OpenVPN must leave profile routes to the service.");
            // net_gateway leaves through the ordinary network, not the direction's tunnel.
            Equal("192.0.2.0/24", string.Join(",", OpenVpnProfile.Parse(source + "route 198.51.100.10 255.255.255.255 net_gateway\n")
                .Networks.Select(network => network.ToString())));
            Reject(() => OpenVpnProfile.Parse(source + "route 198.51.100.10 255.255.255.255 vpn_gateway invalid\n"));
            string path = Path.Combine(catalog, "test-openvpn.log");
            var reader = new OpenVpnRuleReader(path, profile.Networks);
            try
            {
                File.WriteAllText(path, "UDPv4 link remote: [AF_INET]203.0.113.40:1194\r\n" +
                    "PUSH: Received control message: 'PUSH_REPLY,route 198.51.100.9,route-gateway 10.1.0.1,push-continuation 2'\r\n" +
                    "PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.1.0.2 255.255.255.0,dhcp-option DOMAIN corp.test,auth-token hidden,push-continuation 1'\r\n" +
                    "Initialization Sequence Completed");
                reader.Read();
                Equal("203.0.113.40", reader.RemoteAddress.ToString());
                if (reader.Connected)
                    throw new Exception("An incomplete log line must not make a tunnel available.");
                File.AppendAllText(path, "\r\n");
                reader.Read();
                if (!reader.Connected)
                    throw new Exception("Tunnel readiness must be independent of DNS addresses.");
                Equal("corp.test\n192.0.2.0/24\n198.51.100.9", reader.Rules.ToString());
                Equal("10.1.0.1", reader.TunnelGateway.ToString());
                File.AppendAllText(path, "SIGUSR1[soft,ping-restart] received, process restarting\n");
                reader.Read();
                if (reader.Connected)
                    throw new Exception("A restarting tunnel must become unavailable.");
                if (reader.TunnelGateway != null)
                    throw new Exception("A restarting tunnel must forget the prior gateway.");
                Equal("corp.test\n192.0.2.0/24\n198.51.100.9", reader.Rules.ToString());
                File.AppendAllText(path, "PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.2.0.2 10.2.0.1,dhcp-option DOMAIN-SEARCH new.test'\n" +
                    "Initialization Sequence Completed\n");
                reader.Read();
                Equal("new.test\n192.0.2.0/24", reader.Rules.ToString());
                Equal("10.2.0.1", reader.TunnelGateway.ToString());
                File.AppendAllText(path, "VERIFY ERROR: depth=0, CN=private.example\nTLS Error: TLS handshake failed\n");
                reader.Read();
                Equal("OpenVPN не прошёл проверку сертификата сервера. Проверьте дату и время Windows и актуальность профиля.", reader.FailureMessage);
                File.AppendAllText(path, "Initialization Sequence Completed\n");
                reader.Read();
                Equal(null, reader.FailureMessage);
                File.AppendAllText(path, "AUTH: Received control message: AUTH_FAILED,Data channel cipher negotiation failed (no shared cipher)\n");
                reader.Read();
                Equal("OpenVPN и сервер не согласовали алгоритм шифрования. Запросите актуальный профиль у администратора VPN.", reader.FailureMessage);
            }
            finally { File.Delete(path); }
        }

        private static void RoutesKnownAddressAcrossExpiryAndOutage()
        {
            var settings = RoutingDirections.Parse(new[] { "directions.v2", "rest",
                "office", "Работа", "1", "work.ovpn", "1", "office.test",
                "other", "Другой VPN", "1", "other.ovpn", "1", "other.test",
                "rest", "Остальной трафик", "1", "direct", "1", "" }, profile => profile);
            var office = new DnsUpstream(11) { Connected = true };
            Func<RoutingPolicy> current = () => new RoutingPolicy(settings, profile => DirectionRules.Empty,
                new Dictionary<string, DnsUpstream> { { "work.ovpn", office },
                    { "other.ovpn", new DnsUpstream(12) { Connected = true } } });
            var policy = current();
            var binding = new DnsAddressBinding();
            var address = IPAddress.Parse("192.0.2.10");
            var now = new DateTime(2026, 12, 2, 0, 0, 0, DateTimeKind.Utc);

            binding.Observe("office.test", now);
            binding.Maintain(now.AddSeconds(59), false);
            Equal("work.ovpn", binding.Resolve(address, policy).Decision.Profile);
            binding.Maintain(now.AddSeconds(60), false);
            Equal("direct", binding.Resolve(address, policy).Decision.Profile);
            office.Connected = false;
            policy = current();
            Equal(null, binding.Resolve(address, policy).Decision.Profile);
            binding.Observe("other.test", now.AddSeconds(61));
            Equal("Conflict", binding.Resolve(address, policy).Decision.Reason.ToString());
            office.Connected = true;
            Equal("other.ovpn", binding.Resolve(address, current()).Decision.Profile);
        }

        private static void DetectsDirectExitDuringHandoff()
        {
            var host = IPAddress.Parse("203.0.113.42");
            var row = new ManagedRoute { Address = host, Prefix = 32, Index = 11, NextHop = IPAddress.Any };
            foreach (bool leak in new[] { false, true })
            {
                var system = new FakeRouting { Physical = 7, Watched = host };
                system.Install(Array.Empty<IPAddress>(), null);
                system.AddRoute(row);
                system.AllowDestinations(11, new[] { host });
                system.ExpectExit(11);
                system.AllowDestinations(0, new[] { host });
                system.RemoveOwnedRoute(row);
                if (leak) system.AllowDestinations(7, new[] { host });
                system.AllowDestinations(0, new[] { host });
                system.AddRoute(row);
                system.AllowDestinations(11, new[] { host });
                system.ExpectExit(11);
                var unsafeStep = system.History.FirstOrDefault(step => step.Direct);
                Equal(leak ? "allow" : null, unsafeStep == null ? null : unsafeStep.Operation);
            }
        }

        private struct FilterPermission
        {
            public readonly uint? Index;
            public readonly bool ControlOnly;

            public FilterPermission(uint index, bool allowTraffic = true)
            {
                Index = index;
                ControlOnly = !allowTraffic;
            }

            // A missing filter session leaves the selected route unrestricted. A control-only
            // permission never grants access to the application whose path we are watching.
            public bool Allows(uint selected)
            {
                return !Index.HasValue || (!ControlOnly && Index == selected && selected != 0);
            }

            public override string ToString()
            {
                return Index.HasValue ? Index.Value.ToString() + (ControlOnly ? " control" : "") : "unfiltered";
            }
        }

        private sealed class RoutingStep
        {
            public DateTime At;
            public string Operation;
            public FilterPermission Permission;
            public uint Selected, Physical, Error;
            public IPAddress Address;
            public uint Exit { get { return Permission.Allows(Selected) ? Selected : 0; } }
            public bool Direct { get { return Exit != 0 && Exit == Physical; } }
        }

        private sealed class FakeRouting : IRoutingSystem, IRoutingFilters
        {
            public IPAddress Watched;
            public IPAddress Unreachable;
            public IPAddress StartingResolver;
            public int HostUnreachableLookups;
            public int IPv6Lookups, IPv6Invalidations;
            public IPAddress FailNextAdd, FailNextRemoval;
            public IPAddress FailNextPermit;
            public uint AddError = 5;
            public bool FailNextPolicy;
            public bool RejectPolicies;
            public bool FailNextClose;
            public readonly List<RoutingStep> History = new List<RoutingStep>();
            private bool installed;
            public GuardMode Guard;
            public readonly Dictionary<Guid, Guid> BaseFilters = new Dictionary<Guid, Guid>();
            public bool FailRemoval { get; set; }
            public bool FailPersistence { get; set; }
            public void SetGuard(GuardMode mode)
            {
                if (mode == GuardMode.RestoreAtBoot && FailPersistence)
                    throw new OpenVpnSessionException("Сбой установки постоянного фильтра.");
                if (mode == GuardMode.Off && FailRemoval)
                    throw new OpenVpnSessionException("Сбой удаления фильтра.");
                var records = LeakProtection.GuardRules().ToDictionary(rule => rule.Key, rule => rule.Layer);
                foreach (var pair in records)
                {
                    if (mode == GuardMode.Off) BaseFilters.Remove(pair.Key);
                    else BaseFilters[pair.Key] = pair.Value;
                }
                Guard = mode;
                Record("guard");
            }
            public DateTime Clock = new DateTime(2026, 12, 9, 0, 0, 0, DateTimeKind.Utc);
            public readonly HashSet<ManagedRoute> Routes = new HashSet<ManagedRoute>();
            public readonly Dictionary<IPAddress, FilterPermission> Paths = new Dictionary<IPAddress, FilterPermission>();
            public readonly List<IPAddress> Open = new List<IPAddress>();
            public readonly HashSet<IPAddress> UdpPeers = new HashSet<IPAddress>();
            public bool CannotListUdp;
            public uint ReusedIndex;
            public bool IsCurrentAdapter(uint index) { return index != ReusedIndex; }
            public FilterPolicy Policy;
            private uint physical;
            public uint Physical
            {
                get { return physical; }
                set { physical = value; Record("network"); }
            }
            public IPAddress RedirectedHost;
            public bool DropRedirectedHostRoute;
            public int CapturedRouteTables;

            public DateTime Now { get { return Clock; } }

            public void ExpectExit(uint expected)
            {
                var step = History.Last();
                if (step.Exit != expected)
                    throw new Exception(string.Format("Expected exit {0} after {1}, selected {2}, permission {3}.",
                        expected, step.Operation, step.Selected, step.Permission));
            }

            private IEnumerable<LeakProtection.PathRule> RulesFor(IPAddress host)
            {
                FilterPermission path;
                if (Paths.TryGetValue(host, out path))
                    foreach (var rule in LeakProtection.PathRule.For(LeakProtection.Destination.Host, path.Index.Value,
                        !path.ControlOnly, resolvers.Contains(host)))
                        yield return rule;
                if (Policy == null) yield break;
                foreach (var network in Policy.Networks.Where(pair => pair.Key.Contains(host)))
                    foreach (var rule in LeakProtection.PathRule.For(LeakProtection.Destination.Network, network.Value))
                        yield return rule;
                var fallback = IPPrefix.Host(host).IsIPv6 ? Policy.Fallback6 : Policy.Fallback;
                foreach (var rule in LeakProtection.PathRule.For(LeakProtection.Destination.Fallback, fallback))
                    yield return rule;
            }

            // A socket keeps its original local interface, even when Windows
            // selects a different outbound interface for its next datagram.
            public bool CanSend(IPAddress host, uint source, uint outgoing, bool udp, int port,
                string application = "browser.exe", bool system = false, bool packetOnly = false)
            {
                if (IPAddress.IsLoopback(host)) return true;
                if (Policy != null && LeakProtection.LinkScope6.Any(prefix => prefix.Contains(host))) return true;
                if (Policy != null && LeakProtection.UniqueLocal6.Contains(host) && !Paths.ContainsKey(host) &&
                    !Policy.Networks.Keys.Any(prefix => prefix.Contains(host)) && outgoing == Physical && source == Physical) return true;
                var matches = RulesFor(host).Where(rule => rule.Index == 0 ||
                    (rule.Index == source && (rule.Layer != LeakProtection.Stage.Packet || rule.Index == outgoing)))
                    .OrderByDescending(rule => rule.Weight).ToArray();
                if (matches.Any(rule => rule.Weight == LeakProtection.ClosedHostWeight ||
                    (rule.Layer == LeakProtection.Stage.BlockNonDns && port != 53))) return false;
                if (installed && system && source == Physical && BootstrapAllowed(application, host, port, udp))
                    return outgoing == Physical;
                if (system && application == Proxy && port == 53 && resolvers.Contains(host))
                    return PermissionFor(host).Index == outgoing && source == outgoing;
                if (port == 53) return false;
                if (!packetOnly && matches.FirstOrDefault(rule => rule.Layer == LeakProtection.Stage.Ale).Index == 0) return false;
                return matches.FirstOrDefault(rule => rule.Layer == LeakProtection.Stage.Packet).Index != 0;
            }

            public void ExpectSitePackets(IPAddress host, uint permitted)
            {
                foreach (uint source in new uint[] { 7, 11, 12, 13, 25 })
                foreach (uint outgoing in new uint[] { 7, 11, 12, 13, 25 })
                foreach (var protocol in new[] { "TCP", "UDP", "QUIC" })
                foreach (bool repeat in new[] { false, true })
                {
                    bool sent = CanSend(host, source, outgoing, protocol != "TCP", protocol == "UDP" ? 3478 : 443,
                        packetOnly: repeat);
                    if (sent != (source == permitted && outgoing == permitted))
                        throw new Exception(string.Format("{0} to {1} from {2} via {3}: allowed={4}, expected path {5}.",
                            protocol, host, source, outgoing, sent, permitted));
                }
            }

            private FilterPermission PermissionFor(IPAddress host)
            {
                if (!installed) return Guard == GuardMode.Off ? default(FilterPermission) : new FilterPermission(0);
                FilterPermission path;
                if (Paths.TryGetValue(host, out path)) return path;
                if (Policy == null) return new FilterPermission(0);
                uint fallback = IPPrefix.Host(host).IsIPv6 ? Policy.Fallback6 : Policy.Fallback;
                return new FilterPermission(Policy.Networks.Where(pair => pair.Key.Contains(host))
                    .Select(pair => pair.Value).Distinct().DefaultIfEmpty(fallback).Single());
            }

            // Snapshot after each operation, including those that change the default path
            // without touching the watched host. Never reconstruct old steps from live tables.
            public void Record(string operation, uint error = 0, IPAddress address = null)
            {
                if (Watched == null) return;
                History.Add(new RoutingStep { At = Clock, Operation = operation, Error = error, Address = address, Physical = Physical,
                    Selected = BestRoute(Watched).Index, Permission = PermissionFor(Watched) });
            }

            public RouteSelection BestRoute(IPAddress address)
            {
                if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6) IPv6Lookups++;
                if (address.Equals(Unreachable)) return new RouteSelection(1231, 0, -1);
                if (address.Equals(StartingResolver) && HostUnreachableLookups > 0 &&
                    Routes.Any(route => route.IsHost && route.Address.Equals(address)))
                {
                    HostUnreachableLookups--;
                    return new RouteSelection(1232, 0, -1);
                }
                if (address.Equals(RedirectedHost))
                    return new RouteSelection(0, 25, 1);
                var best = Routes.Where(route => new IPPrefix(route.Address, route.Prefix).Contains(address))
                    .OrderByDescending(route => route.Prefix).Select(route => (ManagedRoute?)route).FirstOrDefault();
                if (best == null)
                    return new RouteSelection(0, Physical, 0);
                return new RouteSelection(0, best.Value.Index, best.Value.Prefix);
            }

            public RouteSelection BestRouteOnInterface(IPAddress address, uint index)
            {
                return Routes.Where(route => route.Index == index && new IPPrefix(route.Address, route.Prefix).Contains(address))
                    .OrderByDescending(route => route.Prefix).Select(route => new RouteSelection(0, route.Index, route.Prefix))
                    .DefaultIfEmpty(new RouteSelection(1168, 0, -1)).First();
            }

            public RouteTableSnapshot CaptureRouteTable(ManagedRoute expected, RouteSelection selected)
            {
                CapturedRouteTables++;
                var matching = Routes.Where(route => new IPPrefix(route.Address, route.Prefix).Contains(expected.Address))
                    .OrderByDescending(route => route.Prefix).ToArray();
                var bound = matching.Where(route => route.Index == expected.Index)
                    .Select(route => new RouteSelection(0, route.Index, route.Prefix)).DefaultIfEmpty(new RouteSelection(1168, 0, -1)).First();
                var candidates = matching.Select(route => new RouteCandidate(route.Index, route.Prefix, 2718, 3,
                    uint.MaxValue, route.NextHop.Equals(IPAddress.Any), route.NextHop.Equals(expected.NextHop))).ToArray();
                return new RouteTableSnapshot(Routes.Contains(expected) ? 0u : 1168u, bound, 0, matching.Length, candidates);
            }

            public bool HasOtherRoute(IPPrefix destination, uint index)
            {
                return destination.Prefix == 1 && Routes.Any(r => r.Index != index &&
                    r.Prefix == destination.Prefix && r.Address.Equals(destination.Address));
            }
            public bool RouteExists(ManagedRoute route) { return Routes.Contains(route); }
            private static bool ConsumeFailure(ref IPAddress target, ManagedRoute route)
            {
                if (!route.Address.Equals(target)) return false;
                target = null;
                return true;
            }

            public uint AddRoute(ManagedRoute route)
            {
                uint result = ConsumeFailure(ref FailNextAdd, route) ? AddError : 0u;
                if (result == 0 && (!DropRedirectedHostRoute || !route.Address.Equals(RedirectedHost)))
                    Routes.Add(route);
                Record("add", result, route.Address);
                return result;
            }
            public uint RemoveOwnedRoute(ManagedRoute route)
            {
                uint result = ConsumeFailure(ref FailNextRemoval, route) ? 5u : Routes.Remove(route) ? 0u : 1168u;
                Record("remove", result, route.Address);
                return result;
            }
            public ICollection<IPAddress> OpenConnections() { return Open.ToArray(); }
            public bool AddUdpPeers(ICollection<IPAddress> open)
            {
                foreach (var address in UdpPeers) open.Add(address);
                return !CannotListUdp;
            }
            public IRoutingFilters OpenFilters(uint networkIndex) { return this; }

            private readonly List<TransportPermission> transports = new List<TransportPermission>();
            private readonly HashSet<IPAddress> resolvers = new HashSet<IPAddress>();
            private IPAddress[] bootstrapDns;
            public string Proxy;
            public bool BootstrapAllowed(string app, IPAddress server, int port, bool udp)
            {
                return installed && ((app == Proxy && port == 53 && bootstrapDns.Contains(server)) ||
                    transports.Any(rule => rule.Executable == app && rule.Endpoint.Equals(server) && (!rule.UdpOnly || udp)));
            }

            public bool DnsDeferred;
            public void Install(IPAddress[] networkDns, string proxyPath, bool deferDns = false)
            {
                DnsDeferred = deferDns;
                Proxy = proxyPath;
                bootstrapDns = networkDns;
                installed = true;
                Record("install");
            }
            public Action AllowTransport(TransportPermission rule)
            {
                transports.Add(rule);
                return () => transports.Remove(rule);
            }
            public void Close()
            {
                if (FailNextClose)
                {
                    FailNextClose = false;
                    Record("close", 5);
                    throw new OpenVpnSessionException("Сбой закрытия сеанса WFP.");
                }
                transports.Clear();
                resolvers.Clear();
                installed = false;
                Paths.Clear();
                Policy = null;
                Record("close");
            }

            public void SetPolicy(FilterPolicy policy, IEnumerable<IPAddress> invalidate)
            {
                // A failed filter transaction leaves both the previous policy and host rules intact.
                if (FailNextPolicy || RejectPolicies)
                {
                    FailNextPolicy = false;
                    Record("policy", 5);
                    throw new OpenVpnSessionException("Ошибка сетевой фильтрации Windows (0x00000005).");
                }
                Policy = policy;
                foreach (var address in invalidate)
                {
                    if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6) IPv6Invalidations++;
                    resolvers.Remove(address);
                    Paths[address] = new FilterPermission(0);
                }
                Record("policy");
            }

            public void ForgetDestinations(IEnumerable<IPAddress> addresses)
            {
                foreach (var address in addresses.ToArray())
                {
                    resolvers.Remove(address);
                    Paths.Remove(address);
                }
                Record("forget");
            }

            public void AllowDestinations(uint index, IEnumerable<IPAddress> destinations, bool resolver = false, bool allowTraffic = true)
            {
                if (index != 0 && FailNextPermit != null && destinations.Contains(FailNextPermit))
                {
                    FailNextPermit = null;
                    Record("allow", 5);
                    throw new OpenVpnSessionException("Сбой разрешения WFP.");
                }
                foreach (var address in destinations.ToArray())
                {
                    if (index == 0 && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6) IPv6Invalidations++;
                    if (resolver) resolvers.Add(address);
                    else resolvers.Remove(address);
                    Paths[address] = new FilterPermission(index, allowTraffic);
                }
                Record("allow");
            }

            public string Route(string destination)
            {
                IPPrefix prefix;
                IPPrefix.TryParse(destination, out prefix);
                var found = Routes.Where(route => route.Address.Equals(prefix.Address) && route.Prefix == prefix.Prefix)
                    .Select(route => route.Index + " via " + route.NextHop).ToArray();
                return string.Join(",", found);
            }

            public string Networks6()
            {
                return string.Join(" ", Policy.Networks.Where(pair => pair.Key.IsIPv6).OrderBy(pair => pair.Key.ToString(), StringComparer.Ordinal)
                    .Select(pair => pair.Key + "=" + pair.Value));
            }
        }

        private sealed class RoutingTrial : IDisposable
        {
            public const string Work = "private.work.test", Direct = "direct.test", Personal = "outside.test";
            public readonly IPAddress Site = IPAddress.Parse("203.0.113.42");
            private readonly IPAddress networkDns = IPAddress.Parse("192.0.2.53");
            private readonly IPAddress secondaryDns;
            internal readonly string folder = Path.Combine(Path.GetTempPath(), "commutator-routing-" + Guid.NewGuid().ToString("N"));
            public readonly FakeRouting Network = new FakeRouting { Physical = 7 };
            public SplitRoutingSession Session { get; private set; }

            private readonly Func<string, object, object> decide;
            private readonly DnsSocketQuery socketQuery;
            public readonly DnsDiagnostics Diagnostics = new DnsDiagnostics();

            private readonly IPv6Gateway gateway6;
            public RoutingTrial(Func<string, object, object> decide = null,
                Func<IPAddress, uint, byte[], bool, CancellationToken, DnsForwarder.ExchangeProgress, byte[]> socketQuery = null,
                IPv6Gateway? gateway6 = null, DnsSocketQuery asyncQuery = null, IPAddress secondaryDns = null, RoutingMemory memory = null)
            {
                this.secondaryDns = secondaryDns;
                this.gateway6 = gateway6 ?? new IPv6Gateway(IPAddress.Parse("fe80::1"));
                this.decide = decide;
                this.socketQuery = asyncQuery;
                if (socketQuery != null)
                    this.socketQuery = (ip, index, packet, tcp, stop, progress) =>
                        Task.FromResult(socketQuery(ip, index, packet, tcp, stop, progress));
                Network.Watched = Site;
                Start(memory);
                Directory.CreateDirectory(folder);
            }

            private void Start(RoutingMemory memory = null)
            {
                Network.SetGuard(GuardMode.UntilReboot);
                var gateway = new IPv4Route { InterfaceIndex = Network.Physical,
                    NextHop = BitConverter.ToUInt32(IPAddress.Parse("192.0.2.1").GetAddressBytes(), 0) };
                var resolvers = secondaryDns == null ? new[] { networkDns } : new[] { networkDns, secondaryDns };
                Session = new SplitRoutingSession(folder, gateway, gateway6, resolvers,
                    Diagnostics, Network, decide, socketQuery);
                Session.InstallProtection(memory);
            }

            public void Restart(RoutingMemory memory = null)
            {
                // Losing the process drops dynamic filters but leaves the OS routes and journal.
                // Calling StopAsync here would silently turn a crash into a graceful shutdown.
                Network.Close();
                SplitRoutingSession.ClearPreviousRoutes(folder, Network);
                Start(memory);
            }

            public void Advance(int seconds)
            {
                Network.Clock = Network.Clock.AddSeconds(seconds);
                Network.Record("clock");
            }

            public void Configure(uint workIndex, bool sharedDns = false, bool connected = true, bool supportsIPv6 = true,
                bool personalConnected = true)
            {
                var settings = new RoutingDirections("personal", new[]
                {
                    new RoutingDirection("direct", "Напрямую", true, "direct", Direct),
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test"),
                    new RoutingDirection("personal", "Личный", true, "personal.ovpn", "")
                });
                var work = new DnsUpstream(workIndex) { Connected = connected, SupportsIPv6 = supportsIPv6,
                    AdapterDns = new[] { sharedDns ? networkDns : IPAddress.Parse("198.51.100.53") } };
                Session.Configure(settings, new Dictionary<string, DnsUpstream>
                {
                    { "work.ovpn", work }, { "personal.ovpn", new DnsUpstream(12) { Connected = personalConnected,
                        SupportsIPv6 = supportsIPv6, AdapterDns = new[] { IPAddress.Parse("198.51.100.54") } } }
                });
            }

            public void Answer(string name)
            {
                var deliver = HoldAnswer(name);
                deliver();
            }

            // Hold the original resolver list across a policy change, just as the proxy does
            // while waiting for an answer. No sockets or wall-clock delays participate.
            public Action HoldAnswer(string name)
            {
                var upstream = Session.SelectUpstream(name);
                if (upstream == null) throw new Exception("Test query blocked for " + name);
                var servers = upstream.Servers;
                if (servers.Length == 0) throw new Exception("No test resolver for " + name);
                Network.Record("query", address: servers[0].Address);
                return () =>
                {
                    try { Session.AcceptAnswers(name, upstream, servers, new[] { Site }); }
                    catch (OpenVpnSessionException)
                    {
                        Network.Record("rejected");
                        throw;
                    }
                    Network.Record("answered");
                };
            }

            public void Dispose()
            {
                try { Session.StopAsync().GetAwaiter().GetResult(); }
                finally
                {
                    Session.RemoveProtection();
                    Network.SetGuard(GuardMode.Off);
                    Directory.Delete(folder, true);
                }
            }
        }

        private static void ChecksUdpPeers()
        {
            // Synthetic FWPS_ALE_ENDPOINT_PROPERTIES0. WFP stores IPv4 as a
            // host-order integer and IPv6 as 16 bytes, including mapped IPv4.
            foreach (var ip in new[] { "203.0.113.42", "2001:db8:7::42", "::ffff:203.0.113.42" })
            {
                var address = IPAddress.Parse(ip);
                var bytes = address.GetAddressBytes();
                var record = new byte[96];
                if (bytes.Length == 4) Array.Reverse(bytes);
                else record[8] = 1;
                bytes.CopyTo(record, 28);
                var pinned = GCHandle.Alloc(record, GCHandleType.Pinned);
                try
                {
                    var expected = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
                    Equal(expected.ToString(), LeakProtection.UdpPeer(pinned.AddrOfPinnedObject()).ToString());
                }
                finally { pinned.Free(); }
            }
        }

        private static void ChecksPacketPaths()
        {
            foreach (var site in new[] { IPAddress.Parse("2001:db8::42"), IPAddress.Parse("203.0.113.42") })
            using (var trial = new RoutingTrial())
            {
                var network = trial.Network;
                network.Watched = site;
                trial.Configure(11);
                Action answer = () =>
                {
                    var server = trial.Session.SelectUpstream(RoutingTrial.Work);
                    trial.Session.AcceptAnswers(RoutingTrial.Work, server, server.Servers, new[] { site });
                };
                network.RedirectedHost = site;
                Reject(answer);
                network.ExpectSitePackets(site, 0);
                network.RedirectedHost = null;
                trial.Session.RetryRoutes();
                answer();
                network.ExpectSitePackets(site, 11);

                network.Open.Add(site);
                network.RedirectedHost = site;
                Reject(answer);
                network.ExpectSitePackets(site, 0);
                network.RedirectedHost = null;
                trial.Session.RetryRoutes();
                network.ExpectSitePackets(site, 11);
                network.Open.Clear();
                network.UdpPeers.Add(site);
                trial.Advance(61);
                trial.Session.MaintainBindings();
                network.ExpectSitePackets(site, 11);
                network.UdpPeers.Clear();
                network.CannotListUdp = true;
                trial.Advance(61);
                trial.Session.MaintainBindings();
                network.ExpectSitePackets(site, 11);
                network.CannotListUdp = false;
                trial.Advance(10);
                trial.Session.MaintainBindings();
                network.ExpectSitePackets(site, 12);
            }
        }

        private static void ChecksPacketHandoff()
        {
            foreach (var site in new[] { IPAddress.Parse("203.0.113.42"), IPAddress.Parse("2001:db8::42") })
            using (var trial = new RoutingTrial())
            {
                var session = trial.Session;
                var network = trial.Network;
                network.Watched = site;
                trial.Configure(11);
                var work = session.SelectUpstream(RoutingTrial.Work);
                Action answer = () => session.AcceptAnswers(RoutingTrial.Work, work, work.Servers, new[] { site });
                network.FailNextAdd = site;
                Reject(answer);
                network.ExpectSitePackets(site, 0);
                network.FailNextAdd = site;
                var other = session.SelectUpstream(RoutingTrial.Personal);
                var unrelated = IPAddress.Parse("198.51.100.77");
                session.AcceptAnswers(RoutingTrial.Personal, other, other.Servers, new[] { unrelated });
                network.ExpectSitePackets(unrelated, 12);
                network.ExpectSitePackets(site, 0);
                network.AddError = 1168;
                network.FailNextAdd = site;
                session.RetryRoutes();
                network.ExpectSitePackets(site, 0);
                session.RetryRoutes();
                network.ExpectSitePackets(site, 11);

                network.Open.Add(site);
                network.RedirectedHost = site;
                session.RetryRoutes();
                network.ExpectSitePackets(site, 0);
                network.RedirectedHost = null;
                session.RetryRoutes();
                network.ExpectSitePackets(site, 11);

                network.FailNextPolicy = true;
                Reject(() => trial.Configure(13));
                network.ExpectSitePackets(site, 0);
                network.FailNextPermit = site;
                Reject(() => trial.Configure(13));
                network.ExpectSitePackets(site, 0);
                trial.Configure(13);
                network.ExpectSitePackets(site, 13);
                network.ReusedIndex = 13;
                session.RetryRoutes();
                network.ExpectSitePackets(site, 0);
                network.ExpectSitePackets(unrelated, 12);
                trial.Configure(13);
                network.ExpectSitePackets(site, 0);
                network.ReusedIndex = 0;
                trial.Configure(13, supportsIPv6: false);
                network.ExpectSitePackets(site, IPPrefix.Host(site).IsIPv6 ? 0u : 13u);
                foreach (uint reused in new uint[] { 7, 12 })
                {
                    trial.Configure(reused);
                    network.ExpectSitePackets(site, 0);
                    if (session.SelectUpstream(RoutingTrial.Work) != null)
                        throw new Exception("A VPN cannot borrow the physical adapter or another VPN's adapter.");
                }
                trial.Configure(11);
                network.ExpectSitePackets(site, 11);
            }
        }

        private static void ChecksNetworkHandoff()
        {
            foreach (bool ipv6 in new[] { false, true })
            foreach (bool fallback in new[] { false, true })
            using (var trial = new RoutingTrial())
            {
                var network = trial.Network;
                var site = IPAddress.Parse(ipv6 ? "2001:db8::42" : "203.0.113.42");
                network.Watched = site;
                var prefix = ipv6 ? "2001:db8::/32" : "203.0.113.0/24";
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn", prefix);
                var personal = new RoutingDirection("personal", "Личный", true, "personal.ovpn", prefix);
                var tunnels = new Dictionary<string, DnsUpstream> {
                    { work.Profile, new DnsUpstream(11) { Connected = true, SupportsIPv6 = true } },
                    { personal.Profile, new DnsUpstream(12) { Connected = true, SupportsIPv6 = true } }
                };
                Action<RoutingDirection, RoutingDirection> configure = (first, second) =>
                    trial.Session.Configure(fallback ? new RoutingDirections(first.Id, new[] { first })
                        : new RoutingDirections("", new[] { first, second }), tunnels);
                configure(work, personal);
                network.ExpectSitePackets(site, 11);
                int start = network.History.Count;
                network.Open.Add(site);
                network.AddError = 1168;
                network.FailNextAdd = IPAddress.Parse(fallback ? (ipv6 ? "::" : "128.0.0.0") : prefix.Split('/')[0]);
                configure(personal, work);
                network.ExpectSitePackets(site, 0);
                Equal("заблокировано: маршрут ещё не подтверждён", trial.Session.DescribeSite("", site.ToString())[0]);
                if (network.History.Skip(start).Any(step => step.Permission.Index != 0))
                    throw new Exception("A route was not yet ready when its permission changed.");
                trial.Session.RetryRoutes();
                network.ExpectSitePackets(site, 12);
                Equal("через «Личный»", trial.Session.DescribeSite("", site.ToString())[0]);
                network.ExpectExit(12);
                network.FailNextPolicy = true;
                Reject(() => configure(work, personal));
                network.ExpectSitePackets(site, 0);
                configure(work, personal);
                network.ExpectSitePackets(site, 11);
                network.RejectPolicies = true;
                Reject(() => configure(personal, work));
                network.ExpectSitePackets(site, 0);
                network.ExpectExit(0);
                if (network.Guard == GuardMode.Off) throw new Exception("Lost the base guard after WFP failure.");
            }
        }

        private static void ChecksGatewayHandoff()
        {
            foreach (string rule in new[] { "work.test", "203.0.113.0/24", "" })
            using (var trial = new RoutingTrial())
            {
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn", rule);
                var tunnel = new DnsUpstream(11) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } };
                Action configure = () => trial.Session.Configure(new RoutingDirections(rule == "" ? work.Id : "", new[] { work }),
                    new Dictionary<string, DnsUpstream> { { work.Profile, tunnel } });
                configure();
                if (rule == "work.test") trial.Answer(RoutingTrial.Work);
                var network = trial.Network;
                network.ExpectSitePackets(trial.Site, 11);
                int start = network.History.Count;
                tunnel.NextHop = 1;
                configure();
                var removal = network.History.Skip(start).First(step => step.Operation == "remove");
                if (removal.Permission.Index != 0)
                    throw new Exception("Traffic was still allowed during a gateway change on the same adapter.");
                network.ExpectSitePackets(trial.Site, 11);
            }
        }

        private static void ChecksRemovedSiteNetwork()
        {
            foreach (bool ipv6 in new[] { false, true })
            using (var trial = new RoutingTrial())
            {
                var site = ipv6 ? IPAddress.Parse("2001:db8::42") : trial.Site;
                var network = trial.Network;
                network.Watched = site;
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn",
                    "work.test\n" + (ipv6 ? "2001:db8::/32" : "203.0.113.0/24"));
                trial.Session.Configure(new RoutingDirections("", new[] { work }), new Dictionary<string, DnsUpstream> {
                    { work.Profile, new DnsUpstream(11) { Connected = true, SupportsIPv6 = true,
                        AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } } }
                });
                var server = trial.Session.SelectUpstream(RoutingTrial.Work);
                trial.Session.AcceptAnswers(RoutingTrial.Work, server, server.Servers, new[] { site });
                network.ExpectSitePackets(site, 11);
                network.Open.Add(site);
                network.FailNextAdd = site;
                network.AddError = 5;
                trial.Configure(11);
                network.ExpectSitePackets(site, 0);
                trial.Session.RetryRoutes();
                network.ExpectSitePackets(site, 11);
            }
        }

        private static void ChecksPacketExceptions()
        {
            using (var trial = new RoutingTrial())
            {
                var session = trial.Session;
                var network = trial.Network;
                trial.Configure(11, supportsIPv6: false);
                var work = session.SelectUpstream(RoutingTrial.Work);
                foreach (string local in new[] { "169.254.1.1", "224.0.0.1", "fe80::1", "ff02::1" })
                {
                    var site = IPAddress.Parse(local);
                    Reject(() => session.AcceptAnswers(RoutingTrial.Work, work, work.Servers, new[] { site }));
                    if (network.Paths.ContainsKey(site)) throw new Exception("A link-scoped address received a host permit.");
                }
                foreach (string local in new[] { "127.0.0.1", "::1", "fe80::1", "ff02::1", "fd00::7" })
                    if (!network.CanSend(IPAddress.Parse(local), 7, 7, true, 443))
                        throw new Exception("Local traffic was blocked: " + local);

                var v6 = IPAddress.Parse("fd00::7");
                session.AcceptAnswers(RoutingTrial.Work, work, work.Servers, new[] { v6, trial.Site });
                network.ExpectSitePackets(v6, 0);
                network.ExpectSitePackets(trial.Site, 11);

                var endpoint = IPAddress.Parse("192.0.2.8");
                var direct = session.SelectUpstream(RoutingTrial.Direct);
                session.AcceptAnswers(RoutingTrial.Direct, direct, direct.Servers, new[] { endpoint });
                network.Open.Add(endpoint);
                network.ExpectSitePackets(endpoint, 7);
                var release = session.ReserveTransport(new TransportPermission("wireguard.exe", endpoint, true));
                // The engine shares its IP path with the old socket. The changed
                // ALE policy must deny that socket when Windows reauthorizes it.
                foreach (bool udp in new[] { false, true })
                    if (network.CanSend(endpoint, 7, 7, udp, 443) ||
                        network.CanSend(endpoint, 11, 7, udp, 443, packetOnly: true))
                        throw new Exception("A browser kept access to a newly reserved VPN endpoint.");
                if (!network.CanSend(endpoint, 7, 7, udp: true, port: 51820, application: "wireguard.exe", system: true) ||
                    network.CanSend(endpoint, 7, 7, udp: true, port: 51820, application: "wireguard.exe", system: false) ||
                    network.CanSend(endpoint, 7, 7, udp: false, port: 51820, application: "wireguard.exe", system: true))
                    throw new Exception("A transport permit must be limited to the engine under LocalSystem.");
                release();
                if (network.CanSend(endpoint, 7, 7, udp: true, port: 51820, application: "wireguard.exe", system: true))
                    throw new Exception("The revoked transport permit is still active.");

                foreach (var server in new[] { work.Servers.Single(), session.SelectUpstream(RoutingTrial.Direct).Servers.Single() })
                foreach (bool udp in new[] { false, true })
                {
                    var host = server.Address;
                    uint index = server.Index;
                    if (!network.CanSend(host, index, index, udp, 53, network.Proxy, true) ||
                        network.CanSend(host, index, index, udp, 53, network.Proxy, false) ||
                        network.CanSend(host, index, index, udp, 53, "browser.exe", true) ||
                        network.CanSend(host, index, index, udp, 443, network.Proxy, true))
                        throw new Exception("Only the DNS proxy may use a resolver exception.");
                }
            }
        }

        private static void RetriesFailedRouteAndFilterChanges()
        {
            using (var trial = new RoutingTrial())
            {
                var network = trial.Network;
                trial.Configure(11);
                network.FailNextAdd = trial.Site;
                Reject(trial.HoldAnswer(RoutingTrial.Work));
                Equal("", network.Route("203.0.113.42/32"));
                Equal("0", network.Paths[trial.Site]);
                trial.Answer(RoutingTrial.Work);
                Equal("11", network.Paths[trial.Site]);

                network.FailNextRemoval = trial.Site;
                Reject(() => trial.Configure(13));
                Equal("11 via 0.0.0.0", network.Route("203.0.113.42/32"));
                Equal("0", network.Paths[trial.Site]);
                trial.Configure(13);
                network.ExpectExit(13);

                network.FailNextPolicy = true;
                Reject(() => trial.Configure(14));
                var failure = network.History.FindIndex(step => step.Operation == "policy" && step.Error == 5);
                if (failure < 1 || !network.History[failure].Permission.Equals(network.History[failure - 1].Permission))
                    throw new Exception("A failed filter transaction changed the watched permission.");
                trial.Configure(14);
                network.ExpectExit(14);
                // A retry can also report an already removed row (1168) from the same journal.
                Equal("add,remove,policy", string.Join(",", network.History.Where(step => step.Error == 5).Select(step => step.Operation)));
                if (network.History.Any(step => step.Direct)) throw new Exception("A retry allowed direct traffic.");
            }
        }

        private static void RejectsLateAnswersAfterAdapterChange()
        {
            using (var trial = new RoutingTrial())
            {
                var network = trial.Network;
                trial.Configure(11);
                var late = trial.HoldAnswer(RoutingTrial.Work);
                DateTime sent = network.Now;
                trial.Advance(3);
                trial.Configure(13);
                Reject(late);
                var rejected = network.History.Last();
                Equal("rejected", rejected.Operation);
                if (rejected.At != sent.AddSeconds(3) || network.Paths.ContainsKey(trial.Site) ||
                    network.Routes.Any(route => route.Address.Equals(trial.Site)))
                    throw new Exception("A stale DNS answer changed the new adapter's paths.");
                trial.Answer(RoutingTrial.Work);
                network.ExpectExit(13);
                if (network.History.Any(step => step.Direct)) throw new Exception("A stale answer allowed direct traffic.");
            }
        }

        private static void RestrictsBootstrapTraffic()
        {
            var descriptor = new System.Security.AccessControl.RawSecurityDescriptor(LeakProtection.DnsProxyAccess(), 0);
            var ace = (System.Security.AccessControl.CommonAce)descriptor.DiscretionaryAcl[0];
            if (descriptor.DiscretionaryAcl.Count != 1 || ace.AceType != System.Security.AccessControl.AceType.AccessAllowed ||
                ace.AccessMask != 1 || !ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.LocalSystemSid))
                throw new Exception("The same executable in the operator session must not inherit the DNS exception.");
            using (var trial = new RoutingTrial())
            {
                var network = trial.Network;
                var dns = IPAddress.Parse("192.0.2.53");
                var endpoint = IPAddress.Parse("192.0.2.8");
                var release = trial.Session.ReserveTransport(new TransportPermission("wireguard.exe", endpoint, true));
                if (!network.BootstrapAllowed(network.Proxy, dns, 53, false) ||
                    !network.BootstrapAllowed("wireguard.exe", endpoint, 443, true) ||
                    network.BootstrapAllowed("browser.exe", endpoint, 443, true) ||
                    network.BootstrapAllowed("wireguard.exe", endpoint, 443, false) ||
                    network.BootstrapAllowed("wireguard.exe", trial.Site, 443, true) ||
                    network.BootstrapAllowed(network.Proxy, trial.Site, 53, true) ||
                    network.BootstrapAllowed(network.Proxy, dns, 443, true) ||
                    network.BootstrapAllowed("browser.exe", dns, 53, true))
                    throw new Exception("Unexpected initial DNS or VPN transport permission.");
                release();
                if (network.BootstrapAllowed("wireguard.exe", endpoint, 443, true))
                    throw new Exception("A stopped tunnel retained its transport exception.");
                trial.Session.ReserveTransport(new TransportPermission("openvpn.exe", endpoint, false));
                trial.Restart();
                if (network.BootstrapAllowed("openvpn.exe", endpoint, 443, false))
                    throw new Exception("An old transport survived the crash.");
                network.ExpectExit(0);
            }
        }

        private static void HoldsGuardDuringLegacyRollback()
        {
            var network = new FakeRouting { Physical = 7, Watched = IPAddress.Parse("203.0.113.42") };
            network.SetGuard(GuardMode.UntilReboot);
            var dns = new[] { IPAddress.Parse("192.0.2.53") };
            bool fail = true;
            Action resume = () => LegacyRoutingRollback.ResumeWithDns(network, dns, "service.exe", () =>
            {
                if (!network.BootstrapAllowed("service.exe", dns[0], 53, true))
                    throw new Exception("The old service cannot resolve its VPN endpoint.");
                network.ExpectExit(0);
                if (fail) throw new OpenVpnSessionException("Старая служба не подтвердила политику.");
            }, network.SetGuard);
            Reject(resume);
            if (network.BootstrapAllowed("service.exe", dns[0], 53, true))
                throw new Exception("Temporary DNS was not closed on failure.");
            network.ExpectExit(0);
            fail = false;
            resume();
            Equal("Off", network.Guard.ToString());
            if (network.BootstrapAllowed("service.exe", dns[0], 53, true))
                throw new Exception("Temporary DNS was not closed after rollback.");
        }

        private static void RecoversNetworkOnlyAfterCleanup()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-recover-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                string marker = Path.Combine(folder, "routing-enabled");
                File.WriteAllText(marker, "boot");
                var network = new FakeRouting { Physical = 7, Watched = IPAddress.Parse("203.0.113.42") };
                var foreign = Guid.NewGuid();
                network.BaseFilters.Add(foreign, Guid.NewGuid());
                network.SetGuard(GuardMode.RestoreAtBoot);
                bool fail = true;
                int restored = 0;
                Action recover = () => RoutingService.RecoverNetwork(folder, () =>
                {
                    if (fail) throw new OpenVpnSessionException("Сбой восстановления DNS.");
                    restored++;
                }, network.SetGuard);
                using (RoutingService.OwnNetwork(folder))
                {
                    try { recover(); throw new Exception("Recovery ran while the service was active."); }
                    catch (IOException) { }
                }
                Reject(recover);
                if (!File.Exists(marker)) throw new Exception("A failed cleanup lost the enabled marker.");
                network.ExpectExit(0);
                fail = false;
                network.FailRemoval = true;
                Reject(recover);
                network.ExpectExit(0);
                network.FailRemoval = false;
                recover();
                recover();
                network.ExpectExit(7);
                if (File.Exists(marker) || restored != 3 || network.BaseFilters.Keys.Single() != foreign)
                    throw new Exception("Recovery did not complete idempotently.");
            }
            finally { Directory.Delete(folder, true); }
        }

        private static void DefersGuardRemovalUntilStartupCleanup()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-start-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                var network = new FakeRouting { Physical = 7, Watched = IPAddress.Parse("203.0.113.42") };
                network.SetGuard(GuardMode.UntilReboot);
                // A crash interrupted an explicit stop between forgetting intent and restoring DNS.
                var controller = new RoutingController(folder, (updates, stop, report) => Task.FromResult(0),
                    bootId: () => "one", networkIdentity: () => "ethernet", setGuard: network.SetGuard);
                network.ExpectExit(0);
                Reject(() => controller.RestoreNetwork(user => user == Alice, () => { throw new OpenVpnSessionException("Сбой очистки."); }));
                network.ExpectExit(0);
                var files = new List<string>();
                string directory = new VpnProfiles(folder).CreateRuntimeDirectory(files);
                string unknown = Path.Combine(directory, "unrelated");
                File.WriteAllText(unknown, "");
                Reject(() => controller.RestoreNetwork(user => user == Alice, () => network.ExpectExit(0)));
                network.ExpectExit(0);
                File.Delete(unknown);
                controller.RestoreNetwork(user => user == Alice, () => network.ExpectExit(0));
                network.ExpectExit(7);
            }
            finally { Directory.Delete(folder, true); }
        }

        private static void RestoresOnlyOwnedTapDns()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-tap-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                string id = Guid.NewGuid().ToString("B");
                const string name = "Commutator TAP 2";
                var dns = new[] { IPAddress.Parse("10.85.0.1") };
                var edited = new[] { IPAddress.Parse("10.85.0.9") };
                var empty = new OpenVpnTapDns(folder, id, name);
                empty.RecordFirst(Array.Empty<IPAddress>());
                empty.RecordFirst(edited);
                if (File.Exists(Path.Combine(folder, OpenVpnTapDns.FileName)))
                    throw new Exception("DNS added after connecting without DNS belongs to the administrator.");

                var tap = new OpenVpnTapDns(folder, id, name);
                tap.RecordFirst(dns);
                tap.RecordFirst(edited);
                var saved = File.ReadAllLines(Path.Combine(folder, OpenVpnTapDns.FileName));
                int resets = 0;
                Action reset = () => resets++;
                if (!OpenVpnTapDns.TryRestore(saved, Guid.NewGuid().ToString("B"), name, OperationalStatus.Down, dns, reset) ||
                    !OpenVpnTapDns.TryRestore(saved, id, "Other VPN", OperationalStatus.Down, dns, reset) ||
                    !OpenVpnTapDns.TryRestore(saved, id, name, OperationalStatus.Down, edited, reset) ||
                    !OpenVpnTapDns.TryRestore(saved, id, name, OperationalStatus.Down, new[] { dns[0], IPAddress.Loopback }, reset) ||
                    OpenVpnTapDns.TryRestore(saved, id, name, OperationalStatus.Up, dns, reset) || resets != 0)
                    throw new Exception("Leave changes intact and wait for the original TAP to disconnect.");
                if (!OpenVpnTapDns.TryRestore(saved, id, name.ToUpperInvariant(), OperationalStatus.Down, dns, reset) || resets != 1)
                    throw new Exception("Reset the original TAP only after it disconnects.");
                VpnProfiles.ClearRuntimeDirectories(new[] { folder });
                if (Directory.Exists(folder)) throw new Exception("Stale TAP DNS record after a normal stop.");
            }
            finally { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
        }

        private static void RestartsAfterInteractiveOpenVpnOutlivesService()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-crash-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                var files = new List<string>();
                string log = new VpnProfiles(folder).CreateRuntimeLog(files);
                string name = VpnProfiles.OpenVpnStopEvent(log);
                // Model the handles retained by the external engine, not by the crashed controller.
                using (var foreign = new EventWaitHandle(false, EventResetMode.ManualReset, "Commutator-run-" + Guid.NewGuid().ToString("N")))
                using (var ready = new ManualResetEventSlim())
                {
                    var engine = Task.Run(() =>
                    {
                        using (File.Open(log, FileMode.Create, FileAccess.Write, FileShare.Read))
                        {
                            using (var stop = new EventWaitHandle(false, EventResetMode.ManualReset, name))
                            {
                                ready.Set();
                                if (!stop.WaitOne(5000)) throw new Exception("Missing OpenVPN stop signal.");
                            }
                            // The event can disappear before Windows releases the log.
                            Thread.Sleep(200);
                        }
                    });
                    try
                    {
                        if (!ready.Wait(5000)) throw new Exception("OpenVPN fixture timed out.");
                        var replacement = new RoutingController(folder, (updates, token, report) => Task.FromResult(0),
                            setGuard: mode =>
                            {
                                if (mode == GuardMode.Off && Directory.Exists(files.Single()))
                                    throw new Exception("Guard removed before the previous OpenVPN released its log.");
                            });
                        replacement.RestoreNetwork(user => true, () => { });
                        if (Directory.Exists(files.Single()) || foreign.WaitOne(0))
                            throw new Exception("Startup must clean up only the interrupted session.");
                    }
                    finally
                    {
                        engine.GetAwaiter().GetResult();
                    }
                }
            }
            finally { Directory.Delete(folder, true); }
        }

        private static void RejectsUnconfirmedEndpointRoutes()
        {
            var endpoint = IPAddress.Parse("192.0.2.1");
            foreach (string fault in new[] { "wrong interface", "reused adapter", "add failed", "running" })
            using (var trial = new RoutingTrial())
            {
                var network = trial.Network;
                if (fault == "running") trial.Configure(11);
                if (fault == "wrong interface") network.RedirectedHost = endpoint;
                if (fault == "reused adapter") network.ReusedIndex = network.Physical;
                if (fault == "add failed") { network.FailNextAdd = endpoint; network.AddError = 1232; }
                network.StartingResolver = endpoint;
                network.HostUnreachableLookups = fault == "wrong interface" ? 0 : 1;
                try
                {
                    trial.Session.ReserveTransport(new TransportPermission("openvpn.exe", endpoint, false));
                    throw new Exception("Unexpected transport permit: " + fault);
                }
                catch (VpnEndpointPendingException) { throw new Exception("Unexpected endpoint retry: " + fault); }
                catch (OpenVpnSessionException) { }
            }
        }

        private sealed class TunnelService : WireGuardTunnel.ITunnelService
        {
            public const uint Stopped = 1, StopPending = 3, Running = 4;
            public string ImagePath { get; set; }
            public uint State { get; set; }
            public bool Deleted;
            public void RequestStop()
            {
                if (State != Running) throw new Exception("Repeated stop while the tunnel was stopping.");
                State = StopPending;
            }
            public void Delete()
            {
                if (State != Stopped) throw new Exception("Deleted a running tunnel.");
                Deleted = true;
            }
            public void Dispose() { }
        }

        private enum WireGuardWake { Resume, Cancel, ServiceTimeout, AdapterTimeout, ForeignService }

        private static void WaitsForWireGuardAfterSleep(WireGuardWake trial)
        {
            var folder = Path.Combine(Path.GetTempPath(), "commutator-wake-" + Guid.NewGuid().ToString("N"));
            try { CheckWireGuardWake(folder, trial); }
            finally { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
        }

        private static void CheckWireGuardWake(string folder, WireGuardWake trial)
        {
            const string name = "cmwg-0123456789";
            var path = Path.Combine(folder, name);
            Directory.CreateDirectory(path);
            File.WriteAllText(Path.Combine(folder, "private-engines"), "");
            var tunnel = new TunnelService {
                ImagePath = "\"" + folder + "\\AmneziaWG\\amneziawg.exe\" /tunnelservice \"" +
                    path + "\\" + name + ".conf\"",
                State = TunnelService.Running
            };
            var network = new FakeRouting { Physical = 7, Watched = IPAddress.Parse("203.0.113.42") };
            var wake = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var pending = new TaskCompletionSource<bool>();
            int starts = 0;
            long awake = 0;
            bool retry = false;
            if (trial == WireGuardWake.ForeignService)
                tunnel.ImagePath = tunnel.ImagePath.Replace("amneziawg.exe", "other.exe");
            Func<Task> cleanup = () => WireGuardTunnel.RemoveRuntimeAsync(path, serviceName =>
            {
                Equal("AmneziaWGTunnel$" + name, serviceName);
                return tunnel.Deleted ? null : tunnel;
            }, adapter =>
            {
                Equal(name, adapter);
                if (!tunnel.Deleted) throw new Exception("Checked the adapter before removing the service.");
                return !retry && (awake < 20000 || trial == WireGuardWake.AdapterTimeout);
            }, () => awake, async () =>
            {
                pending.TrySetResult(true);
                await wake.Task;
                network.ExpectExit(0);
                // The stand woke in STOP_PENDING after 43579 ms, only 3110 ms of them awake.
                awake = awake == 0 ? 3110 : awake + 1000;
                if (awake > 26000) throw new Exception("Unbounded wait for tunnel cleanup.");
                if (awake >= 10000 && trial != WireGuardWake.ServiceTimeout) tunnel.State = TunnelService.Stopped;
            });
            var service = new RoutingController(folder, async (updates, stop, status) =>
            {
                int attempt = Interlocked.Increment(ref starts);
                network.ExpectExit(0);
                if (attempt > 1 && Directory.Exists(path)) throw new Exception("Restart before cleanup.");
                updates.Applied = updates.Current;
                updates.Health = updates.Current.Items.Where(item => item.Enabled).ToDictionary(item => item.Id, item => DirectionHealth.Ready);
                status("Ready", Array.Empty<string>());
                updates.InitialPolicy.TrySetResult(true);
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
                if (attempt != 1) return;
                try { await cleanup(); }
                catch (OpenVpnSessionException error) { throw new OpenVpnSessionException(error.Message, cleanup); }
            }, bootId: () => "boot", networkIdentity: () => "wifi", setGuard: network.SetGuard,
                scheduleRecovery: FastRecovery);
            Func<string[]> desktop = () => service.Dispatch(new[] { "directions.desktop-status" });
            try
            {
                service.StartSavedDirections(Alice).GetAwaiter().GetResult();
                Equal("Connected", desktop()[2]);
                service.SetSuspended(true);
                if (trial != WireGuardWake.ForeignService) WaitUntil(() => pending.Task.IsCompleted);
                service.SetSuspended(false);
                service.NetworkChanged();
                network.ExpectExit(0);
                if (trial == WireGuardWake.Cancel) service.Dispatch(new[] { "directions.stop" });
                wake.SetResult(true);
                if (trial == WireGuardWake.Resume || trial == WireGuardWake.Cancel)
                {
                    WaitUntil(() => desktop()[2] == (trial == WireGuardWake.Resume ? "Connected" : "Off"));
                    service.NetworkChanged();
                    if (starts != (trial == WireGuardWake.Resume ? 2 : 1) || !tunnel.Deleted || awake < 20000 || Directory.Exists(path))
                        throw new Exception("Unexpected restart or incomplete WireGuard cleanup.");
                    return;
                }
                WaitUntil(() => desktop()[2] == "Cleanup");
                service.NetworkChanged();
                network.ExpectExit(0);
                if (starts != 1 || !Directory.Exists(path) || tunnel.Deleted != (trial == WireGuardWake.AdapterTimeout))
                    throw new Exception("A failed cleanup lost its protection or runtime.");
                if (trial == WireGuardWake.ForeignService)
                {
                    if (tunnel.State != TunnelService.Running || pending.Task.IsCompleted) throw new Exception("Stopped another service.");
                    return;
                }
                string message = desktop()[1];
                if (!message.Contains(trial == WireGuardWake.ServiceTimeout ? "Служба туннеля" : "адаптер") ||
                    message.Contains(name) || message.Contains(folder))
                    throw new Exception("Missing or identifying cleanup diagnostic.");
                retry = true;
                tunnel.State = TunnelService.Stopped;
                service.Dispatch(new[] { "directions.stop" });
                WaitUntil(() => desktop()[2] == "Off");
                network.ExpectExit(7);
                if (!tunnel.Deleted || Directory.Exists(path) || starts != 1)
                    throw new Exception("Explicit cleanup did not finish safely.");
            }
            finally
            {
                wake.TrySetResult(true);
                service.BeginShutdown().GetAwaiter().GetResult();
            }
        }

        private enum HandoffStage { Initial = 1, Replacement, FailedStart, Reconnected, LateDns, LateEndpoint, Awakened }

        private static void ProtectsNetworkHandoff(IPAddress site)
        {
            var folder = Path.Combine(Path.GetTempPath(), "commutator-handoff-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            var network = new FakeRouting { Physical = 7, Watched = site };
            string identity = "wifi";
            var cleanup = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var stopping = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            Action lateAnswer = null;
            Action lateStatus = null;
            int starts = 0;
            var service = new RoutingController(folder, async (updates, stop, status) =>
            {
                var stage = (HandoffStage)Interlocked.Increment(ref starts);
                var gateway = new IPv4Route { InterfaceIndex = network.Physical, NextHop = 0x0100000A };
                var session = new SplitRoutingSession(folder, gateway, new IPv6Gateway(IPAddress.Parse("fe80::1")),
                    new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, network);
                updates.BeginSession(session);
                try
                {
                    if (stage == HandoffStage.FailedStart) throw new OpenVpnSessionException("Synthetic failure");
                    if (stage >= HandoffStage.LateDns)
                    {
                        // On the stand the VPN server is also the gateway. Windows lists the
                        // on-link /32 before it can select it after the adapter comes back.
                        var endpoint = IPAddress.Parse("10.0.0.1");
                        network.StartingResolver = endpoint;
                        if (stage == HandoffStage.LateEndpoint) network.HostUnreachableLookups = 1;
                        var profile = Path.Combine(folder, "work.ovpn");
                        File.WriteAllText(profile, "<connection>\nremote vpn.example\n</connection>\n");
                        IPv4Network[] networks;
                        var files = new List<string>();
                        try
                        {
                            new VpnProfiles(folder).PrepareTrusted(profile, files, host =>
                            {
                                network.ExpectExit(0);
                                if (stage == HandoffStage.LateDns)
                                {
                                    network.Record("late DNS");
                                    throw new VpnEndpointDnsException();
                                }
                                return new[] { endpoint };
                            }, out networks, address =>
                            {
                                var release = session.ReserveTransport(new TransportPermission("openvpn.exe", address, false));
                                release();
                            });
                            if (stage != HandoffStage.Awakened)
                                throw new Exception("OpenVPN started before DNS and the endpoint route were ready.");
                        }
                        finally { VpnProfiles.ClearRuntimeDirectories(files); }
                    }
                    var work = new RoutingDirection("work", "Работа", true, "work.ovpn", "");
                    var tunnel = new DnsUpstream(10 + (uint)stage) { SupportsIPv6 = true,
                        AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } };
                    var settings = new RoutingDirections("", new[] { work });
                    var tunnels = new Dictionary<string, DnsUpstream> { { work.Profile, tunnel } };
                    if (stage != HandoffStage.Initial)
                    {
                        // OpenVPN starts without its pushed domains and routes.
                        session.Configure(settings, tunnels);
                        network.ExpectExit(0);
                        network.ExpectSitePackets(IPAddress.Parse("198.18.0.42"), 0);
                        if (session.SelectUpstream(RoutingTrial.Work) != null)
                            throw new Exception("A pushed DNS rule fell through to the physical network.");
                    }
                    tunnel.ServerRules = DirectionRules.Parse("work.test\n198.18.0.0/24");
                    tunnel.Connected = true;
                    session.Configure(settings, tunnels);
                    if (stage == HandoffStage.Initial)
                    {
                        stop.Register(() => network.Record("signal tunnel"));
                        var direct = session.SelectUpstream(RoutingTrial.Direct);
                        var servers = direct.Servers;
                        lateStatus = () => status("Stale", Array.Empty<string>());
                        lateAnswer = () => session.AcceptAnswers(RoutingTrial.Direct, direct, servers, new[] { site });
                        session.AcceptAnswers(RoutingTrial.Work, tunnel, tunnel.Servers, new[] { site });
                    }
                    status("Ready", Array.Empty<string>());
                    updates.InitialPolicy.TrySetResult(true);
                    try { await Task.Delay(Timeout.Infinite, stop); }
                    catch (OperationCanceledException) { }
                    if (stage == HandoffStage.Initial) await cleanup.Task;
                    if (stage == HandoffStage.Awakened) await stopping.Task;
                }
                finally
                {
                    updates.EndSession();
                    session.StopAsync().GetAwaiter().GetResult();
                }
            }, bootId: () => "boot", networkIdentity: () => identity, setGuard: network.SetGuard,
                scheduleRecovery: FastRecovery);
            try
            {
                service.StartSavedDirections(Alice).GetAwaiter().GetResult();
                network.ExpectExit(11);
                int start = network.History.Count;
                identity = "ethernet";
                network.Physical = 9;
                network.FailNextClose = true;
                network.FailNextPolicy = IPPrefix.Host(site).IsIPv6;
                service.NetworkChanged();
                network.ExpectExit(0);
                if (network.History.Single(step => step.Operation == "signal tunnel").Permission.Index != 0)
                    throw new Exception("The engine received the stop signal before revocation.");
                int before = network.History.Count;
                Reject(lateAnswer);
                if (network.History.Count != before) throw new Exception("Stale DNS changed the retiring session.");
                identity = "new wifi";
                network.Physical = 8;
                service.NetworkChanged();
                cleanup.TrySetResult(true);
                WaitUntil(() => starts == (int)HandoffStage.Replacement && service.Dispatch(new[] { "directions.status" })[1] == "Ready");
                var report = service.Dispatch(new[] { "directions.diagnostic-report" });
                if (report.Count(line => line.Contains("Изменилась сеть: перезапуск маршрутизации")) != 1 ||
                    report.Count(line => line.Contains("Восстановление включённой маршрутизации")) != 1)
                    throw new Exception("Network change and automatic recovery must survive the new session.");
                lateStatus();
                Equal("Ready", service.Dispatch(new[] { "directions.status" })[1]);
                Reject(lateAnswer);
                network.ExpectExit(12);
                if (network.History.Any(step => step.Operation == "install" && step.Physical == 9))
                    throw new Exception("Routing restarted on a superseded network.");

                identity = null;
                service.NetworkChanged();
                WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == "cleanup");
                network.ExpectExit(0);
                var waiting = service.Dispatch(new[] { "directions.diagnostic-report" });
                if (!waiting[2].Contains("ожидание сети") || !waiting[2].Contains("трафик заблокирован"))
                    throw new Exception("Guarded wait reported as a cleanup failure: " + waiting[2]);
                identity = "restored";
                service.NetworkChanged();
                WaitUntil(() => starts == (int)HandoffStage.FailedStart && service.Dispatch(new[] { "directions.status" })[0] == "cleanup");
                network.ExpectExit(0);
                // A failed attempt can recover on the same gateway after a real disconnect.
                identity = null;
                service.NetworkChanged();
                identity = "restored";
                service.NetworkChanged();
                WaitUntil(() => starts == (int)HandoffStage.Reconnected && service.Dispatch(new[] { "directions.status" })[1] == "Ready");
                if (!service.Dispatch(new[] { "directions.diagnostic-report" }).Any(line => line.Contains("Пропала сеть")))
                    throw new Exception("Network loss is missing after recovery.");
                network.ExpectExit(14);
                service.SetSuspended(true);
                WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == "cleanup");
                service.NetworkChanged();
                network.ExpectExit(0);
                Equal("cleanup", service.Dispatch(new[] { "directions.status" })[0]);
                service.SetSuspended(false);
                service.NetworkChanged();
                if (!SpinWait.SpinUntil(() => starts == (int)HandoffStage.Awakened &&
                    service.Dispatch(new[] { "directions.status" })[1] == "Ready", 9000))
                    throw new TimeoutException("Routing did not recover after late DNS and endpoint route 1232.");
                if (network.History.Single(step => step.Operation == "late DNS").Exit != 0)
                    throw new Exception("Traffic escaped while DNS was unavailable.");
                network.ExpectExit(17);
                var awake = service.Dispatch(new[] { "directions.diagnostic-report" });
                if (!awake.Any(line => line.Contains("Переход в сон")) || !awake.Any(line => line.Contains("Выход из сна")) ||
                    !awake.Any(line => line.Contains("Очистка завершена")) || awake.Any(line => line.Contains("new wifi")))
                    throw new Exception("Missing wake diagnostics or exposed raw network identity.");
                identity = "third wifi";
                service.NetworkChanged();
                service.Dispatch(new[] { "directions.stop" });
                network.ExpectExit(0);
                stopping.TrySetResult(true);
                WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == "off");
                network.ExpectExit(8);
                service.NetworkChanged();
                Equal("off", service.Dispatch(new[] { "directions.status" })[0]);
                Equal(HandoffStage.Awakened.ToString(), ((HandoffStage)starts).ToString());
                if (network.Routes.Count != 0 || network.Guard != GuardMode.Off || network.BaseFilters.Count != 0)
                    throw new Exception("Explicit stop did not restore the network.");
                if (network.History.Last().Operation != "guard" || network.History.Take(network.History.Count - 1)
                    .Skip(start).Any(step => step.Direct))
                    throw new Exception("A protected site fell through to direct traffic during handoff.");
            }
            finally
            {
                cleanup.TrySetResult(true);
                stopping.TrySetResult(true);
                service.Dispatch(new[] { "directions.stop" });
                service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static void KeepsWorkingTunnelAcrossOutages()
        {
            foreach (bool ipv6 in new[] { false, true })
            using (var trial = new RoutingTrial())
            {
                var session = trial.Session;
                var network = trial.Network;
                var work = ipv6 ? IPAddress.Parse("2001:db8::42") : trial.Site;
                var other = IPAddress.Parse(ipv6 ? "2001:db8::43" : "203.0.113.43");
                var direct = IPAddress.Parse(ipv6 ? "2001:db8::44" : "203.0.113.44");
                var rest = IPAddress.Parse(ipv6 ? "2001:db8::45" : "203.0.113.45");
                trial.Configure(11);
                Action<string, IPAddress> resolve = (name, address) =>
                {
                    var server = session.SelectUpstream(name);
                    session.AcceptAnswers(name, server, server.Servers, new[] { address });
                };
                resolve(RoutingTrial.Work, work);
                resolve(RoutingTrial.Personal, other);
                resolve(RoutingTrial.Direct, direct);
                network.Watched = other;
                int start = network.History.Count;
                trial.Configure(11, connected: false);
                network.ExpectSitePackets(work, 0);
                network.ExpectSitePackets(other, 12);
                network.ExpectSitePackets(rest, 12);
                if (network.History.Skip(start).Any(step => step.Exit != 12))
                    throw new Exception("A working tunnel lost its route while the other was down.");
                trial.Configure(11, connected: false, personalConnected: false);
                network.ExpectSitePackets(work, 0);
                network.ExpectSitePackets(other, 0);
                network.ExpectSitePackets(rest, 0);
                network.ExpectSitePackets(direct, 7);
                var dns = session.SelectUpstream(RoutingTrial.Direct).Servers.Single().Address;
                if (session.SelectUpstream(RoutingTrial.Work) != null || session.SelectUpstream(RoutingTrial.Personal) != null ||
                    !network.CanSend(dns, 7, 7, true, 53, network.Proxy, true) || network.CanSend(dns, 7, 7, true, 53))
                    throw new Exception("Only direct DNS from the proxy should survive both outages.");
                trial.Configure(13, personalConnected: false);
                network.ExpectSitePackets(work, 13);
                network.ExpectSitePackets(other, 0);
                trial.Configure(13);
                network.ExpectSitePackets(other, 12);
            }
        }

        private static void KeepsStartedTunnelsDuringDnsRetry()
        {
            foreach (int failures in new[] { 1, 2, 3 })
            foreach (bool first in new[] { false, true })
            using (var trial = new RoutingTrial())
            {
                const string source = "<connection>\nremote vpn.example 1194 udp\n</connection>\n";
                var profiles = new VpnProfiles(trial.folder);
                var original = Path.Combine(trial.folder, "personal.ovpn");
                File.WriteAllText(original, source);
                var files = new List<string>();
                var pool = new TunnelPool<string>(new EndpointRetries());
                var reserved = new List<IPAddress>();
                int healthy = 0, delayed = 0;
                Func<string, Task<string>> start = profile =>
                {
                    if (profile == "work")
                    {
                        healthy++;
                        return Task.FromResult("running");
                    }
                    IPv4Network[] networks;
                    string path = profiles.PrepareTrusted(profile, files, host =>
                    {
                        Equal("vpn.example", host);
                        if (++delayed <= failures) throw new VpnEndpointDnsException();
                        return new[] { IPAddress.Parse("192.0.2.10") };
                    }, out networks, reserved.Add);
                    if (path == original) throw new Exception("OpenVPN started without a pinned endpoint after a DNS failure.");
                    return Task.FromResult(path);
                };
                var desired = first ? new[] { original, "work" } : new[] { "work", original };
                bool complete = pool.ApplyAsync(desired, start, item => { throw new Exception("A working VPN was stopped."); },
                    beforeDnsRetry: () => Task.FromResult(0)).GetAwaiter().GetResult();
                bool recovers = failures < 3;
                if (complete != recovers || healthy != 1 || delayed != Math.Min(failures + 1, 3) ||
                    pool.Items["work"] != "running" || pool.Items.ContainsKey(original) != recovers || files.Count != (recovers ? 1 : 0))
                    throw new Exception("Only the profile waiting for DNS should be retried.");
                Equal(source, File.ReadAllText(original));
                Equal(recovers ? "192.0.2.10" : "", string.Join(",", reserved));
                if (recovers) Equal(source.Replace("vpn.example", "192.0.2.10"), File.ReadAllText(pool.Items[original]));
            }
        }

        private static void SharesEndpointRetriesWithRunningTunnel()
        {
            foreach (bool first in new[] { false, true })
            using (var trial = new RoutingTrial())
            {
                var profiles = new VpnProfiles(trial.folder);
                var original = Path.Combine(trial.folder, "personal.ovpn");
                File.WriteAllText(original, "<connection>\nremote vpn.example\n</connection>\n");
                int lookups = 0;
                var service = new RoutingController(trial.folder, async (updates, stop, status) =>
                {
                    var pool = new TunnelPool<string>(updates.EndpointRetries);
                    var desired = first ? new[] { original, "work" } : new[] { "work", original };
                    await pool.ApplyAsync(desired, profile =>
                    {
                        if (profile == "work") return Task.FromResult(profile);
                        IPv4Network[] networks;
                        return Task.FromResult(profiles.PrepareTrusted(profile, new List<string>(), host =>
                        {
                            if (++lookups <= 2) throw new VpnEndpointDnsException();
                            return new[] { IPAddress.Parse("192.0.2.10") };
                        }, out networks, address => { throw new VpnEndpointRoutePendingException(); }));
                    }, item => Task.FromResult(0), beforeDnsRetry: () => Task.FromResult(0));
                    updates.InitialPolicy.TrySetResult(true);
                }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: trial.Network.SetGuard);
                try
                {
                    if (service.StartSavedDirections(Alice).GetAwaiter().GetResult() || lookups != 3)
                        throw new Exception("DNS and route 1232 must share two retries even with a running VPN. Lookups: " + lookups);
                    trial.Network.ExpectExit(0);
                }
                finally { service.BeginShutdown().GetAwaiter().GetResult(); }
            }
        }

        private sealed class OperatorTrial : IDisposable
        {
            public readonly string Folder = Path.Combine(Path.GetTempPath(), "commutator-operators-" + Guid.NewGuid().ToString("N"));
            public readonly FakeRouting Network = new FakeRouting { Physical = 7, Watched = IPAddress.Parse("203.0.113.42") };
            public string Identity = "ethernet";
            public SecurityIdentifier[] Members = { Alice, Bob };
            public Func<SecurityIdentifier, bool?> Indirect = user => false;
            private string boot = Guid.NewGuid().ToString("N");
            private RoutingController service;
            public RunDirections Run;
            public byte[] Snapshot;
            public bool FailWrite;

            public OperatorTrial()
            {
                Directory.CreateDirectory(Folder);
            }

            public RoutingController Restart(bool reboot = false, RoutingDns dns = null)
            {
                if (service != null)
                {
                    var previous = Network.Guard;
                    service.BeginShutdown().GetAwaiter().GetResult();
                    if (previous != GuardMode.Off) Network.ExpectExit(0);
                }
                if (reboot)
                {
                    boot = Guid.NewGuid().ToString("N");
                    Snapshot = null;
                }
                service = new RoutingController(Folder, Run ?? ((updates, stop, report) =>
                {
                    Network.Record("prepare");
                    updates.InitialPolicy.TrySetResult(true);
                    return Task.Delay(Timeout.Infinite, stop);
                }), bootId: () => boot, networkIdentity: () => Identity, setGuard: Network.SetGuard, dns: dns,
                    checkpoint: new RoutingCheckpoint(() => Snapshot, data =>
                    {
                        if (FailWrite && data != null) throw new IOException();
                        Snapshot = data;
                    }));
                service.RestoreNetwork(user => LocalOperators.IsMember(user, Members, Indirect), () => Network.Record("restore"));
                return service;
            }

            public void Dispose()
            {
                if (service != null) service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(Folder, true);
            }
        }

        private static void ProtectsServiceRestart(IPAddress site, bool direct)
        {
            using (var trial = new OperatorTrial())
            {
                var network = trial.Network;
                network.Watched = site;
                SplitRoutingSession session = null;
                trial.Run = async (updates, stop, report) =>
                {
                    var gateway = new IPv4Route { InterfaceIndex = network.Physical, NextHop = 0x0100000A };
                    session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(IPAddress.Parse("fe80::1")),
                        new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, network);
                    updates.BeginSession(session);
                    updates.InitialPolicy.TrySetResult(true);
                    try { await Task.Delay(Timeout.Infinite, stop); }
                    catch (OperationCanceledException) { }
                    finally
                    {
                        updates.EndSession();
                        session.StopAsync().GetAwaiter().GetResult();
                    }
                };
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test");
                var other = new RoutingDirection("other", "Остальное", true, "other.ovpn", "");
                var settings = new RoutingDirections(direct ? "" : "other", new[] { work, other });
                bool connected = true;
                var pushed = DirectionRules.Parse("pushed.test\n198.18.0.0/24");
                Action<uint> configure = index => session.Configure(settings, new Dictionary<string, DnsUpstream>
                {
                    { work.Profile, new DnsUpstream(index) { Connected = connected, SupportsIPv6 = true,
                        ServerRules = connected ? pushed : DirectionRules.Empty,
                        AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } } },
                    { other.Profile, new DnsUpstream(12) { Connected = true, SupportsIPv6 = true,
                        AdapterDns = new[] { IPAddress.Parse("198.51.100.54") } } }
                });
                Action<string> answer = name =>
                {
                    var server = session.SelectUpstream(name);
                    session.AcceptAnswers(name, server, server.Servers, new[] { site });
                };
                trial.Restart().StartSavedDirections(Alice).GetAwaiter().GetResult();
                configure(11);
                answer(RoutingTrial.Work);
                network.ExpectSitePackets(site, 11);
                var snapshot = trial.Snapshot;
                network.Clock = network.Clock.AddSeconds(40);
                trial.Identity = "wifi";
                if (!trial.Restart().ResumeIfWanted().Result) throw new Exception("Service failed to resume.");
                if (snapshot != trial.Snapshot) throw new Exception("Handoff depended on orderly shutdown.");
                int start = network.History.Count;
                connected = false;
                configure(13);
                network.ExpectSitePackets(site, 0);
                network.ExpectSitePackets(IPAddress.Parse("198.18.0.42"), 0);
                if (session.SelectUpstream("pushed.test") != null)
                    throw new Exception("OpenVPN rules were lost before the next push.");
                connected = true;
                configure(13);
                network.ExpectSitePackets(site, 13);
                if (network.History.Skip(start).Any(step => step.Exit != 0 && step.Exit != 13))
                    throw new Exception("Cached traffic escaped before verification.");
                Reject(() => answer(RoutingTrial.Personal));
                if (!trial.Restart().ResumeSavedDirections().Result) throw new Exception("Update failed to resume.");
                configure(11);
                network.ExpectSitePackets(site, 0);
                // Only the first answer should expire. A restart must not renew its deadline.
                network.Clock = network.Clock.AddSeconds(25);
                session.MaintainBindings();
                network.ExpectSitePackets(site, direct ? 7u : 12u);
                Reject(() => answer(RoutingTrial.Work));
                network.ExpectSitePackets(site, 0);
                settings = new RoutingDirections(settings.Fallback, new[] { other });
                configure(11);
                network.ExpectSitePackets(site, direct ? 7u : 12u);
                trial.FailWrite = true;
                Reject(() => answer(RoutingTrial.Personal));
                network.ExpectExit(0);
                trial.FailWrite = false;
                trial.Snapshot[0] ^= 1;
                var service = trial.Restart();
                if (service.ResumeIfWanted().Result) throw new Exception("Corrupt checkpoint opened the fallback.");
                network.ExpectExit(0);
                Reject(() => service.ResumeSavedDirections());
                service.Dispatch(new[] { "directions.stop" }, Bob);
                if (trial.Snapshot != null) throw new Exception("Explicit stop retained cached sites.");
                network.ExpectExit(7);
                service.StartSavedDirections(Bob).GetAwaiter().GetResult();
                settings = new RoutingDirections(settings.Fallback, new[] { work, other });
                configure(11);
                network.ExpectSitePackets(site, direct ? 7u : 12u);
            }
        }

        private static void RestoresOnlyForTheOperatorWhoEnabledRouting()
        {
            using (var trial = new OperatorTrial())
            {
                var network = trial.Network;
                var service = trial.Restart();
                service.Dispatch(new[] { "routing.launch-at-login", "1" }, Alice);
                service.Dispatch(new[] { "directions.start" }, Alice);
                service.Dispatch(new[] { "routing.launch-at-login", "0" }, Bob);
                Equal("RestoreAtBoot", network.Guard.ToString());
                service = trial.Restart(reboot: true);
                Reject(() => service.Dispatch(new[] { "directions.start" }, Bob));
                Reject(() => service.Dispatch(new[] { "routing.launch-at-login", "0", Alice.Value }, Bob));
                if (!service.ResumeIfWanted().Result)
                    throw new Exception("Bob opening the window cancelled Alice's VPN.");
                trial.Members = new[] { Bob };
                service = trial.Restart();
                network.ExpectExit(7);
                if (service.ResumeIfWanted().Result || service.ResumeSavedDirections().Result)
                    throw new Exception("A revoked operator cannot restore VPN, including during an update.");
            }
        }

        private static void KeepsRecoveryEventsUntilManualStart()
        {
            using (var trial = new OperatorTrial())
            {
                trial.Restart().StartSavedDirections(Alice).GetAwaiter().GetResult();
                var service = trial.Restart();
                Func<bool> hasRecovery = () => service.Dispatch(new[] { "directions.diagnostic-report" })
                    .Any(line => line.Contains("Восстановление включённой маршрутизации"));
                if (!service.ResumeIfWanted().Result || !hasRecovery())
                    throw new Exception("Service restart is missing from the diagnostic report.");
                service.Dispatch(new[] { "directions.stop" }, Alice);
                WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == "off");
                service.StartSavedDirections(Bob).GetAwaiter().GetResult();
                if (hasRecovery()) throw new Exception("A manual start kept the previous operator's history.");
            }
        }

        private static void DoesNotBorrowAnotherOperatorsLogin()
        {
            using (var trial = new OperatorTrial())
            {
                var network = trial.Network;
                var service = trial.Restart();
                service.Dispatch(new[] { "routing.launch-at-login", "0" }, Bob);
                service.Dispatch(new[] { "routing.launch-at-login", "1" }, Alice);
                service.Dispatch(new[] { "directions.start" }, Bob);
                Equal("UntilReboot", network.Guard.ToString());
                service = trial.Restart();
                if (!service.ResumeSavedDirections().Result)
                    throw new Exception("An update must resume the current boot's VPN.");
                service.Dispatch(new[] { "routing.launch-at-login", "1" }, Alice);
                Equal("UntilReboot", network.Guard.ToString());
                service = trial.Restart(reboot: true);
                network.ExpectExit(7);
                if (service.ResumeIfWanted().Result)
                    throw new Exception("Bob borrowed Alice's launch preference.");

                service.Dispatch(new[] { "directions.start" }, Alice);
                Equal("RestoreAtBoot", network.Guard.ToString());
                service.Dispatch(new[] { "directions.stop" }, Bob);
                WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == "off");
                service = trial.Restart(reboot: true);
                if (service.ResumeIfWanted().Result || service.ResumeSavedDirections().Result)
                    throw new Exception("An explicit stop must cancel restoration for everyone.");
                network.ExpectExit(7);
            }
        }

        private static void RestoresAnIndirectOperatorAfterMembershipIsConfirmed()
        {
            using (var trial = new OperatorTrial())
            {
                var network = trial.Network;
                var service = trial.Restart();
                service.Dispatch(new[] { "directions.start" }, Alice);
                bool? membership = null;
                var group = new SecurityIdentifier("S-1-5-21-1-2-3-2000");
                trial.Members = new[] { group };
                trial.Indirect = account => account == Alice ? membership : false;
                service = trial.Restart();
                if (service.ResumeIfWanted().Result) throw new Exception("Unconfirmed operator started VPN.");
                network.ExpectExit(0);
                membership = true;
                if (!service.ResumeIfWanted().Result) throw new Exception("An indirect operator lost VPN on restart.");
            }
        }

        private static void ChecksOperatorAgainWhenNetworkReturns()
        {
            using (var trial = new OperatorTrial())
            {
                var network = trial.Network;
                var service = trial.Restart();
                service.Dispatch(new[] { "routing.launch-at-login", "1" }, Alice);
                service.Dispatch(new[] { "directions.start" }, Alice);
                trial.Identity = null;
                service = trial.Restart(reboot: true);
                if (service.ResumeIfWanted().Result) throw new Exception("No network yet.");
                network.ExpectExit(0);
                trial.Members = new[] { Bob };
                trial.Identity = "ethernet";
                service.NetworkChanged();
                Equal("off", service.Dispatch(new[] { "directions.status" }, Bob)[0]);
                network.ExpectExit(7);
            }
        }

        private static void RejectsDamagedRoutingIntent()
        {
            using (var trial = new OperatorTrial())
            {
                var network = trial.Network;
                var service = trial.Restart();
                service.Dispatch(new[] { "routing.launch-at-login", "1" }, Alice);
                File.WriteAllText(Path.Combine(trial.Folder, "routing-enabled"), "truncated\n" + Alice.Value);
                network.SetGuard(GuardMode.RestoreAtBoot);
                service = trial.Restart(reboot: true);
                if (service.ResumeIfWanted().Result)
                    throw new Exception("A damaged boot ID was accepted as an earlier boot.");
                network.ExpectExit(7);
            }
        }

        private static void ForgetsUnownedLoginAfterBoot()
        {
            using (var trial = new OperatorTrial())
            {
                var network = trial.Network;
                trial.Members = Array.Empty<SecurityIdentifier>();
                network.SetGuard(GuardMode.RestoreAtBoot);
                File.WriteAllText(Path.Combine(trial.Folder, "routing-enabled"), Guid.NewGuid().ToString("N"));
                File.WriteAllText(Path.Combine(trial.Folder, "launch-at-login"), "1");
                var service = trial.Restart(reboot: true);
                if (network.History.Single(step => step.Operation == "restore").Exit != 0)
                    throw new Exception("Stale protection was released before cleanup.");
                network.ExpectExit(7);
                if (service.ResumeIfWanted().Result)
                    throw new Exception("A legacy login marker cannot identify an operator.");
            }
        }

        private static void KeepsGuardUntilExplicitStop()
        {
            using (var trial = new OperatorTrial())
            {
                var network = trial.Network;
                var service = trial.Restart();
                service.StartSavedDirections(Alice).GetAwaiter().GetResult();
                network.ExpectExit(0);
                Equal("prepare", network.History.Last().Operation);
                Equal("UntilReboot", network.Guard.ToString());
                var original = network.BaseFilters.Keys.ToArray();
                var blocked = LeakProtection.GuardRules().Where(rule => rule.Blocks).Select(rule => rule.Layer).ToArray();
                if (blocked.Distinct().Count() != 6 ||
                    !blocked.Contains(new Guid("1e5c9fae-8a84-4135-a331-950b54229ecd")) ||
                    !blocked.Contains(new Guid("a3b3ab6b-3564-488c-9117-f34e82142763")))
                    throw new Exception("The guard must block both packet layers and all four ALE layers.");
                service = trial.Restart();
                service.ResumeIfWanted().GetAwaiter().GetResult();
                network.FailPersistence = true;
                Reject(() => service.Dispatch(new[] { "routing.launch-at-login", "1" }));
                Equal("UntilReboot", network.Guard.ToString());
                network.FailPersistence = false;
                service.Dispatch(new[] { "routing.launch-at-login", "1" });
                Equal("RestoreAtBoot", network.Guard.ToString());
                service = trial.Restart(reboot: true);
                network.ExpectExit(0);
                if (network.BaseFilters.Count != original.Length || !original.All(network.BaseFilters.ContainsKey))
                    throw new Exception("Restoring routing duplicated or replaced guard keys.");
                service.ResumeIfWanted().GetAwaiter().GetResult();
                network.FailRemoval = true;
                service.Dispatch(new[] { "directions.stop" });
                if (!SpinWait.SpinUntil(() => service.Dispatch(new[] { "directions.status" })[0] == "cleanup", 5000))
                    throw new Exception("Failed guard removal must remain retryable.");
                network.ExpectExit(0);
                network.FailRemoval = false;
                service.Dispatch(new[] { "directions.stop" });
                if (!SpinWait.SpinUntil(() => service.Dispatch(new[] { "directions.status" })[0] == "off", 5000))
                    throw new Exception("Retry must release the guard.");
                network.ExpectExit(7);
                service.Dispatch(new[] { "routing.launch-at-login", "0" });
                service.StartSavedDirections(Alice).GetAwaiter().GetResult();
                service = trial.Restart(reboot: true);
                network.ExpectExit(7);
                if (service.ResumeIfWanted().Result) throw new Exception("Unexpected resume.");
            }
        }

        private static void RestartsRoutingFromTheSavedJournal()
        {
            foreach (string watched in new[] { "203.0.113.42", "2001:db8::42" })
            using (var trial = new RoutingTrial())
            {
                var network = trial.Network;
                trial.Configure(11);
                trial.Answer(RoutingTrial.Work);
                network.ExpectExit(11);
                network.Physical = 9;
                int beforeCrash = network.History.Count;
                network.Watched = IPAddress.Parse(watched);
                trial.Restart();
                if (network.History.Skip(beforeCrash).Any(step => step.Exit != 0))
                    throw new Exception("Traffic escaped while the crashed session was being replaced.");
                network.Watched = trial.Site;
                if (!network.History.Any(step => step.Operation == "remove" && trial.Site.Equals(step.Address)) ||
                    network.Routes.Count != 0 || network.Paths.Count != 0)
                    throw new Exception("A replacement session must recover the previous routes before reconfiguration.");
                trial.Configure(13);
                trial.Answer(RoutingTrial.Work);
                network.ExpectExit(13);
                Equal("9", trial.Session.SelectUpstream(RoutingTrial.Direct).Servers.Single().Index.ToString());
            }
        }

        private static void UsesOnePolicyForBothFamiliesAndDns()
        {
            using (var trial = new RoutingTrial())
            {
                var session = trial.Session;
                var network = trial.Network;
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn",
                    "work.test\n2001:db8:1::/48\n203.0.113.0/24", false);
                var settings = new RoutingDirections("", new[] { work });
                var tunnel = new DnsUpstream(11) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } };
                var tunnels = new Dictionary<string, DnsUpstream> { { work.Profile, tunnel } };
                session.Configure(settings, tunnels);
                var late = trial.HoldAnswer(RoutingTrial.Work);
                tunnel.SupportsIPv6 = true;
                const string site6 = "2001:db8:1::42";
                Equal("заблокировано: VPN «Работа» не передаёт IPv6|", string.Join("|", session.DescribeSite("", site6).Take(2)));
                Equal("2001:db8:1::/48=0", network.Networks6());
                Equal("", network.Route("2001:db8:1::/48"));
                Equal("11 via 0.0.0.0", network.Route("203.0.113.0/24"));
                Equal("11", session.SelectUpstream(RoutingTrial.Work).Servers.Single().Index.ToString());
                session.Configure(settings, tunnels);
                Reject(late);
                Equal("через «Работа»|11", string.Join("|", session.DescribeSite("", site6).Take(2)));
                Equal("2001:db8:1::/48=11", network.Networks6());
                Equal("11 via ::", network.Route("2001:db8:1::/48"));
                trial.Answer(RoutingTrial.Work);
                network.ExpectExit(11);
            }
        }

        private static void BlocksOnInvalidCoreReply()
        {
            int failure = 0;
            using (var trial = new RoutingTrial((operation, request) =>
            {
                if (operation != "route_decision") return RoutingCore.Call(operation, request);
                var reply = (Dictionary<string, object>)RoutingCore.Call(operation, request);
                // Corrupt only IPv6. Both families and DNS must close together.
                if (failure == 4 && (string)reply["reason"] == "no_ipv6")
                    reply["reason"] = "unsupported_family";
                if ((string)reply["traffic"] != "tunnel") return reply;
                switch (failure)
                {
                    case 1: return null;
                    case 2: throw new InvalidDataException();
                    case 3: return new Dictionary<string, object> {
                        { "traffic", "direct" }, { "resolver", "network" }, { "reason", "normal" } };
                    default: return reply;
                }
            }))
            {
                var network = trial.Network;
                var session = trial.Session;
                trial.Configure(11);
                trial.Answer(RoutingTrial.Work);
                network.ExpectExit(11);
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn", "");
                Equal("Ready", session.DecisionFor(work).Health(true).ToString());
                for (failure = 1; failure <= 4; failure++)
                {
                    trial.Configure(11, supportsIPv6: failure != 4);
                    Equal("Blocked", session.DecisionFor(work).Health(true).ToString());
                    Equal("Не удалось определить путь. Трафик заблокирован.", session.CheckConnection(work, CancellationToken.None));
                    if (session.SelectUpstream(RoutingTrial.Work) != null)
                        throw new Exception("A failed decision must not authorize DNS.");
                    Equal("7", session.SelectUpstream(RoutingTrial.Direct).Index.ToString());
                    Equal("0", network.Paths[trial.Site]);
                    Equal("0", network.Policy.Fallback.ToString());
                    Equal("", network.Route("203.0.113.42/32"));
                    Equal("заблокировано: не удалось определить путь|",
                        string.Join("|", session.DescribeSite(RoutingTrial.Work, trial.Site.ToString()).Take(2)));
                }
                if (network.History.Any(step => step.Direct)) throw new Exception("Core failure allowed a direct exit.");
                failure = 0;
                trial.Configure(11);
                network.ExpectExit(11);
            }
        }

        private static void RevokesOldPermissionsWhenLayoutFails()
        {
            int failure = 0;
            using (var trial = new RoutingTrial((operation, request) =>
            {
                var reply = RoutingCore.Call(operation, request);
                if (operation != "layout_networks" || failure == 0) return reply;
                if (failure == 1) return null;
                var rows = (object[])reply;
                if (failure == 2) return Array.Empty<object>();
                var networks = rows.Cast<Dictionary<string, object>>().ToArray();
                if (failure == 3) networks.Single(row => (int)row["lane"] == 0)["lane"] = 1;
                if (failure == 4) networks.Single(row => (int)row["lane"] == 1)["network"] = "203.0.112.0/23";
                return rows;
            }))
            {
                var settings = new RoutingDirections("", new[] {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "203.0.113.0/24"),
                    new RoutingDirection("direct", "Напрямую", true, "direct", "203.0.112.0/23")
                });
                var tunnels = new Dictionary<string, DnsUpstream> {
                    { "work.ovpn", new DnsUpstream(11) { Connected = true } }
                };
                for (int fault = 1; fault <= 4; fault++)
                {
                    failure = 0;
                    trial.Configure(11);
                    trial.Answer(RoutingTrial.Direct);
                    trial.Network.ExpectExit(7);
                    failure = fault;
                    try
                    {
                        trial.Session.Configure(settings, tunnels);
                        throw new Exception("An invalid layout must not publish the new policy.");
                    }
                    catch (InvalidDataException) { }
                    trial.Network.ExpectExit(0);
                    Equal("0", trial.Network.Policy.Fallback.ToString());
                    if (trial.Session.SelectUpstream(RoutingTrial.Work) != null)
                        throw new Exception("An invalid layout must not authorize DNS.");
                }
                failure = 0;
                trial.Configure(11);
                trial.Network.ExpectExit(7);
            }
        }

        private static void ChecksDnsSocketIsolation()
        {
            var calls = new List<string>();
            Action onUdp = () => { };
            using (var trial = new RoutingTrial(socketQuery: (address, index, request, tcp, stop, progress) =>
            {
                calls.Add(index + (tcp ? " TCP" : " UDP"));
                if (!tcp) onUdp();
                var reply = (byte[])request.Clone();
                reply[2] = tcp ? (byte)0x81 : (byte)0x83;
                reply[3] = 0x80;
                return reply;
            }))
            {
                Action<string, int, bool, int, string> check = (name, type, tcp, code, expected) =>
                {
                    calls.Clear();
                    var query = DnsQuestion.AddressQuery(name);
                    int end = 12;
                    while (query[end] != 0) end += query[end] + 1;
                    query[end + 2] = (byte)type;
                    var reply = trial.Session.Forwarder.Resolve(query, tcp, CancellationToken.None);
                    Equal(code.ToString(), (reply[3] & 15).ToString());
                    Equal(expected, string.Join(", ", calls));
                };
                trial.Configure(11, sharedDns: true);
                foreach (int type in new[] { 1, 28 })
                {
                    check(RoutingTrial.Work, type, false, 2, "");
                    check(RoutingTrial.Work, type, true, 2, "");
                    check(RoutingTrial.Direct, type, false, 0, "7 UDP, 7 TCP");
                    check(RoutingTrial.Direct, type, true, 0, "7 TCP");
                }
                trial.Configure(11);
                foreach (int type in new[] { 1, 28 })
                    check(RoutingTrial.Work, type, false, 0, "11 UDP, 11 TCP");
                var work = trial.Session.SelectUpstream(RoutingTrial.Work);
                var resolver = work.Servers.Single().Address;
                work.Servers = new[] { new DnsServer(resolver, 7) };
                check(RoutingTrial.Work, 1, false, 2, "");
                trial.Configure(11);
                onUdp = () => trial.Network.RedirectedHost = resolver;
                check(RoutingTrial.Work, 28, false, 2, "11 UDP");
                trial.Network.RedirectedHost = null;
                onUdp = () => trial.Configure(11, sharedDns: true);
                check(RoutingTrial.Work, 1, false, 2, "11 UDP");
                trial.Configure(11);
                // Removing a VPN endpoint also removes its direct DNS exception, even
                // before the next Configure replaces the network resolver list.
                var endpoint = trial.Session.ResolveEndpoints("192.0.2.8", CancellationToken.None).Single();
                trial.Session.ReserveEndpoint(endpoint);
                onUdp = () => trial.Session.ReleaseEndpoint(endpoint);
                check(endpoint.ToString(), 1, false, 2, "7 UDP");
                onUdp = () => { throw new IOException("private.work.test 198.51.100.53 secret"); };
                check(RoutingTrial.Work, 1, false, 2, "11 UDP");
                var log = string.Join(" ", trial.Diagnostics.Snapshot());
                if (!log.Contains("candidateInterface=7 socketInterface=none") ||
                    !log.Contains("ResolverIo interface=11") || !log.Contains("socketInterface=11") ||
                    log.Contains("work.test") || log.Contains(resolver.ToString()) || log.Contains("secret"))
                    throw new Exception("Missing or unsafe DNS diagnostics.");
            }
        }

        private static void RequiresExplicitTunnelDns()
        {
            var requests = new List<string>();
            using (var trial = new RoutingTrial(socketQuery: (address, index, request, tcp, stop, progress) =>
            {
                requests.Add(address + " via " + index);
                throw new IOException();
            }))
            {
                var session = trial.Session;
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test");
                var soft = new RoutingDirection("soft", "Проект", true, "work.ovpn", "soft.test", false);
                var settings = new RoutingDirections("", new[] { work, soft });
                var tunnel = new DnsUpstream(11) { Connected = true };
                var tunnels = new Dictionary<string, DnsUpstream> { { work.Profile, tunnel } };
                session.Configure(settings, tunnels);
                Equal("work.ovpn", session.DecisionFor(work).Profile);
                if (session.SelectUpstream(RoutingTrial.Work) != null || session.SelectUpstream("soft.test") != null)
                    throw new Exception("A live VPN without a resolver must not use the network DNS.");
                Equal("VPN подключён · DNS VPN не настроен.", session.CheckConnection(work, CancellationToken.None));
                Equal("VPN подключён · DNS VPN не настроен. · Интерфейс трафика 11, интерфейс DNS 11, " +
                    "DNS-серверов доступно для запроса: 0 · Сокет DNS не использовался",
                    session.CheckConnection(work, CancellationToken.None, true));
                var query = DnsQuestion.AddressQuery(RoutingTrial.Work);
                Equal("2", (session.Forwarder.Resolve(query, false, CancellationToken.None)[3] & 15).ToString());
                Equal("0", requests.Count.ToString());
                if (!trial.Diagnostics.Snapshot().Any(line => line.Contains("NoUpstream interface=11 code=0 socketInterface=none")))
                    throw new Exception("A missing VPN resolver must retain its expected interface.");

                string path = Path.Combine(trial.folder, "work.ovpn.dns");
                File.WriteAllText(path, "127.0.0.1");
                session.Configure(settings, tunnels);
                if (session.SelectUpstream(RoutingTrial.Work) != null) throw new Exception("Invalid backup DNS.");
                var backup = IPAddress.Parse("198.51.100.54");
                File.WriteAllText(path, backup.ToString());
                session.Configure(settings, tunnels);
                var server = session.SelectUpstream(RoutingTrial.Work).Servers.Single();
                Equal("11", server.Index.ToString());
                Equal(backup.ToString(), server.Address.ToString());
                Equal("11 via 0.0.0.0", trial.Network.Route("198.51.100.54/32"));
                Equal("2", (session.Forwarder.Resolve(query, false, CancellationToken.None)[3] & 15).ToString());
                Equal("198.51.100.54 via 11", requests.Single());
                if (!session.CheckConnection(work, CancellationToken.None, true).Contains("Интерфейс сокета DNS 11"))
                    throw new Exception("Missing DNS socket interface.");
                Equal("198.51.100.54 via 11", requests[1]);
                trial.Network.RedirectedHost = backup;
                session.Configure(settings, tunnels);
                Equal("0", session.SelectUpstream("soft.test").Servers.Length.ToString());
                Equal("7", session.SelectUpstream(RoutingTrial.Direct).Servers.Single().Index.ToString());

                tunnel.AdapterDns = new[] { IPAddress.Parse("198.51.100.53") };
                session.Configure(settings, tunnels);
                Equal("198.51.100.53", tunnel.Servers.Single().Address.ToString());
                tunnel.Connected = false;
                session.Configure(settings, tunnels);
                if (session.SelectUpstream(RoutingTrial.Work) != null) throw new Exception("Blocked VPN allowed DNS.");
                Equal("7", session.SelectUpstream("soft.test").Servers.Single().Index.ToString());
            }
        }

        private static void ChecksSharedResolverIsolation()
        {
            using (var trial = new RoutingTrial(socketQuery: (address, index, query, tcp, stop, progress) =>
            {
                throw new Exception("A SOCKS query must not use a DNS socket.");
            }))
            {
                trial.Configure(11, sharedDns: true);
                var direct = trial.Session.SelectUpstream(RoutingTrial.Direct);
                Equal("7", direct.Servers.Single().Index.ToString());
                var work = trial.Session.SelectUpstream(RoutingTrial.Work);
                Equal("11", work.Index.ToString());
                Equal("0", work.Servers.Length.ToString());

                var resolver = IPAddress.Parse("198.51.100.53");
                var second = new DnsUpstream(12) { Connected = true, AdapterDns = new[] { resolver } };
                work.AdapterDns = new[] { resolver };
                var settings = new RoutingDirections("other", new[] {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test"),
                    new RoutingDirection("other", "Другой", true, "other.ovpn", "")
                });
                trial.Session.Configure(settings, new Dictionary<string, DnsUpstream> {
                    { "work.ovpn", work }, { "other.ovpn", second }
                });
                Equal("11", trial.Session.SelectUpstream(RoutingTrial.Work).Servers.Single().Index.ToString());
                Equal("0", trial.Session.SelectUpstream("outside.test").Servers.Length.ToString());

                // Each Xray tunnel reaches the same DNS address through its own SOCKS session.
                var queried = new List<uint>();
                foreach (var tunnel in new[] { work, second })
                {
                    tunnel.AdapterDns = Array.Empty<IPAddress>();
                    tunnel.TunnelResolvers = new[] { new DnsServer(resolver, tunnel.Index, (address, query, stop) =>
                    {
                        queried.Add(tunnel.Index);
                        return AnswerA(query, "127.0.0.1");
                    }) };
                }
                trial.Session.Configure(settings, new Dictionary<string, DnsUpstream> {
                    { "work.ovpn", work }, { "other.ovpn", second }
                });
                foreach (string name in new[] { RoutingTrial.Work, "outside.test" })
                {
                    var reply = trial.Session.Forwarder.Resolve(DnsQuestion.AddressQuery(name), false, CancellationToken.None);
                    Equal("0", (reply[3] & 15).ToString());
                }
                Equal("11,12", string.Join(",", queried));
            }
        }

        private static byte[] AnswerWithAddress(byte[] query, IPAddress site)
        {
            var bytes = site.GetAddressBytes();
            var reply = query.Concat(new byte[] { 0xc0, 12, 0, query[query.Length - 3], 0, 1, 0, 0, 0, 60,
                0, (byte)bytes.Length }).Concat(bytes).ToArray();
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[7] = 1;
            return reply;
        }

        private static void ChecksDirectConflictAlternative()
        {
            var secondary = IPAddress.Parse("192.0.2.54");
            var safe = IPAddress.Parse("203.0.113.43");
            foreach (bool loseRoute in new[] { false, true })
            {
                Action onFirst = null;
                var calls = new List<string>();
                using (var trial = new RoutingTrial(secondaryDns: secondary, socketQuery: (ip, index, request, tcp, stop, progress) =>
                {
                    calls.Add(index + "/" + ip);
                    if (ip.Equals(secondary)) return AnswerWithAddress(request, safe);
                    onFirst();
                    return AnswerA(request, "203.0.113.42");
                }))
                {
                    trial.Configure(11);
                    trial.Answer(RoutingTrial.Personal);
                    onFirst = () => { if (loseRoute) trial.Network.RedirectedHost = secondary; };
                    var query = DnsQuestion.AddressQuery(RoutingTrial.Direct);
                    var result = trial.Session.Forwarder.Resolve(query, false, CancellationToken.None);
                    Equal(loseRoute ? "2" : "0", (result[3] & 15).ToString());
                    Equal(loseRoute ? "7/192.0.2.53" : "7/192.0.2.53,7/192.0.2.54", string.Join(",", calls));
                    Equal("0", trial.Network.Paths[trial.Site]);
                    if (!loseRoute) Equal("7", trial.Network.Paths[safe]);
                }
            }
        }

        private static void ChecksConflictAlternatives()
        {
            foreach (bool ipv6 in new[] { false, true })
            foreach (string scenario in new[] { "success", "same", "empty", "negative", "invalid", "loopback",
                "changed", "wrong-route", "mixed", "single", "wrong-family", "reserved" })
            using (var trial = new RoutingTrial())
            {
                var session = trial.Session;
                var shared = ipv6 ? IPAddress.Parse("2001:db8::42") : trial.Site;
                var other = IPAddress.Parse(ipv6 ? "2001:db8::43" : "203.0.113.43");
                var calls = new List<IPAddress>();
                var primary = IPAddress.Parse("198.51.100.53");
                var secondary = IPAddress.Parse("198.51.100.54");
                Func<IPAddress, byte[], CancellationToken, byte[]> answer = (ip, request, stop) =>
                {
                    calls.Add(ip);
                    if (ip.Equals(primary))
                    {
                        if (scenario == "reserved") return AnswerWithAddress(request, ipv6 ? IPAddress.IPv6Any : IPAddress.Any);
                        return AnswerWithAddress(request, shared);
                    }
                    Equal("0", trial.Network.Paths[shared]);
                    var reply = AnswerWithAddress(request, other);
                    switch (scenario)
                    {
                        case "same": return AnswerWithAddress(request, shared);
                        case "negative":
                        case "empty":
                            reply = (byte[])request.Clone();
                            reply[2] = 0x81;
                            reply[3] = scenario == "empty" ? (byte)0x80 : (byte)0x83;
                            break;
                        case "loopback": return AnswerWithAddress(request, ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback);
                        case "invalid": reply[0] ^= 1; break;
                        case "changed": trial.Configure(11); break;
                        case "wrong-route": trial.Network.RedirectedHost = other; break;
                        case "mixed":
                            reply = reply.Concat(AnswerWithAddress(request, shared).Skip(request.Length)).ToArray();
                            reply[7] = 2;
                            break;
                        case "wrong-family":
                            var opposite = (byte[])request.Clone();
                            opposite[opposite.Length - 3] = ipv6 ? (byte)1 : (byte)28;
                            reply = request.Concat(AnswerWithAddress(opposite, ipv6 ? trial.Site : IPAddress.Parse("2001:db8::42"))
                                .Skip(request.Length)).ToArray();
                            reply[2] = 0x81;
                            reply[3] = 0x80;
                            reply[7] = 1;
                            break;
                    }
                    return reply;
                };
                var resolvers = new[] { new DnsServer(primary, 12, answer), new DnsServer(secondary, 12, answer) };
                var tunnel = new DnsUpstream(12) { Connected = true, SupportsIPv6 = true,
                    TunnelResolvers = resolvers.Take(scenario == "single" ? 1 : 2).ToArray() };
                var settings = new RoutingDirections("personal", new[] {
                    new RoutingDirection("direct", "Напрямую", true, "direct", RoutingTrial.Direct),
                    new RoutingDirection("personal", "Личный", true, "personal.ovpn", "") });
                session.Configure(settings, new Dictionary<string, DnsUpstream> { { "personal.ovpn", tunnel } });
                var direct = session.SelectUpstream(RoutingTrial.Direct);
                session.AcceptAnswers(RoutingTrial.Direct, direct, direct.Servers, new[] { shared });
                var query = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                if (ipv6) query[query.Length - 3] = 28;
                var result = session.Forwarder.Resolve(query, false, CancellationToken.None);
                bool success = scenario == "success";
                if ((result[3] & 15) != (success ? 0 : 2) ||
                    !calls.SequenceEqual(new[] { primary, secondary }.Take(scenario == "single" || scenario == "reserved" ? 1 : 2)))
                    throw new Exception("Unexpected conflict outcome: " + scenario + " ipv6=" + ipv6 + " calls=" + calls.Count);
                if (scenario != "reserved") Equal("0", trial.Network.Paths[shared]);
                if (success)
                {
                    Equal("12", trial.Network.Paths[other]);
                    if (!result.SequenceEqual(AnswerWithAddress(query, other)))
                        throw new Exception("Alternative DNS reply was spliced.");
                }
                if (trial.Diagnostics.Snapshot().Any(line => line.Contains("DnsAlternative interface=12")) != success)
                    throw new Exception("Wrong recovery marker: " + scenario);
            }
        }

        private static void ChecksConflictDiagnostics()
        {
            foreach (bool ipv6 in new[] { false, true })
            using (var trial = new RoutingTrial())
            {
                trial.Configure(11);
                var shared = ipv6 ? IPAddress.Parse("2001:db8::42") : trial.Site;
                var other = IPAddress.Parse(ipv6 ? "2001:db8::43" : "203.0.113.43");
                var session = trial.Session;
                var direct = session.SelectUpstream(RoutingTrial.Direct);
                var personal = session.SelectUpstream(RoutingTrial.Personal);
                session.AcceptAnswers(RoutingTrial.Direct, direct, direct.Servers, new[] { shared });
                Action conflict = () => session.AcceptAnswers(RoutingTrial.Personal, personal, personal.Servers,
                    new[] { other, shared, other, shared });
                Reject(conflict);
                var log = trial.Diagnostics.Snapshot();
                if (!log.Any(line => line.Contains("addresses=2 conflicts=1 usable=1")) ||
                    log.Any(line => line.Contains(".test") || line.Contains(shared.ToString()) || line.Contains(other.ToString())))
                    throw new Exception("Conflict counters leaked a site or counted duplicate addresses.");
                trial.Network.Open.Add(shared);
                trial.Network.Open.Add(shared);
                trial.Network.UdpPeers.Add(shared);
                trial.Advance(12);
                session.MaintainBindings();
                Reject(conflict);
                var details = trial.Diagnostics.Snapshot(extended: true);
                if (!details.Any(line => line.Contains("paths=7,12 rules=domain,fallback") &&
                    line.Contains("conflictReplies=2 conflictSeconds=12 sampledTcp=2")) ||
                    details.Any(line => line.Contains(".test")))
                    throw new Exception("Incomplete shared IP sample: " + string.Join(" ", details));
                trial.Network.Open.Clear();
                trial.Network.UdpPeers.Clear();
                trial.Advance(61);
                session.MaintainBindings();
                session.AcceptAnswers(RoutingTrial.Direct, direct, direct.Servers, new[] { shared });
                Reject(conflict);
                if (!trial.Diagnostics.Snapshot(extended: true).Last(line => line.Contains("reason=conflict"))
                    .Contains("conflictReplies=1 conflictSeconds=0"))
                    throw new Exception("Conflict duration survived expiry.");
            }
        }

        private static void ChecksSharedAddressIsolation()
        {
            var paths = new Dictionary<string, uint> {
                { RoutingTrial.Direct, 7 }, { RoutingTrial.Work, 11 }, { RoutingTrial.Personal, 12 }
            };
            foreach (var site in new[] { IPAddress.Parse("203.0.113.42"), IPAddress.Parse("2001:db8::42") })
            foreach (string first in paths.Keys)
            foreach (string second in paths.Keys.Where(name => name != first))
            using (var trial = new RoutingTrial(socketQuery: (server, index, query, tcp, stop, progress) => AnswerWithAddress(query, site)))
            {
                var network = trial.Network;
                network.Watched = site;
                trial.Configure(11);
                Func<string, string> resolve = name =>
                {
                    var query = DnsQuestion.AddressQuery(name);
                    if (IPPrefix.Host(site).IsIPv6) query[query.Length - 3] = 28;
                    var reply = trial.Session.Forwarder.Resolve(query, false, CancellationToken.None);
                    return (reply[3] & 15).ToString();
                };
                Equal("0", resolve(first));
                network.ExpectExit(paths[first]);
                network.Open.Add(site);
                int start = network.History.Count;
                Equal("2", resolve(second));
                Equal("0", network.Paths[site]);
                Equal("2", resolve(first));
                trial.Configure(11, connected: false);
                if (network.History.Skip(start).Any(step => step.Permission.Index != 0))
                    throw new Exception("A shared address remained accessible: " + first + " / " + second);

                // Neither site asks again. The old flow ends, but the fallback
                // still has to be verified before forgetting the host block.
                trial.Configure(11);
                network.Open.Clear();
                network.RedirectedHost = site;
                trial.Advance(61);
                trial.Session.MaintainBindings();
                Equal("0", network.Paths[site]);
                network.RedirectedHost = null;
                trial.Session.RetryRoutes();
                network.ExpectExit(12);
                if (network.Paths.ContainsKey(site))
                    throw new Exception("The expired conflict still overrides the fallback.");
            }
        }

        private static void ChecksConflictOnResolver()
        {
            using (var trial = new RoutingTrial())
            {
                var session = trial.Session;
                var network = trial.Network;
                trial.Configure(11);
                var direct = session.SelectUpstream(RoutingTrial.Direct);
                var work = session.SelectUpstream(RoutingTrial.Work);
                var resolver = direct.Servers.Single().Address;
                network.Watched = resolver;
                session.AcceptAnswers(RoutingTrial.Direct, direct, direct.Servers, new[] { resolver });
                network.ExpectExit(7);
                network.ExpectSitePackets(resolver, 7);
                network.Open.Add(resolver);
                Reject(() => session.AcceptAnswers(RoutingTrial.Work, work, work.Servers, new[] { resolver }));
                network.ExpectExit(0);
                network.ExpectSitePackets(resolver, 0);
                Equal("7 control", network.Paths[resolver]);
                Equal("conflict", session.DescribeSite("", resolver.ToString())[2]);
                Equal("7", direct.Servers.Single().Index.ToString());
                network.Open.Clear();
                trial.Advance(61);
                session.MaintainBindings();
                Equal("7 control", network.Paths[resolver]);
                Equal("7", direct.Servers.Single().Index.ToString());
            }
        }

        private static void ChecksInvalidAddressOwner()
        {
            using (var trial = new RoutingTrial((operation, request) =>
                operation == "address_owner" ? null : RoutingCore.Call(operation, request)))
            {
                trial.Configure(11);
                trial.Answer(RoutingTrial.Work);
                Reject(trial.HoldAnswer(RoutingTrial.Direct));
                trial.Network.ExpectExit(0);
                Equal("заблокировано: не удалось определить путь", trial.Session.DescribeSite("", trial.Site.ToString())[0]);
            }
        }

        private static void ChecksSharedAddressRuleChanges()
        {
            using (var trial = new RoutingTrial())
            {
                var session = trial.Session;
                var network = trial.Network;
                var tunnels = new Dictionary<string, DnsUpstream>(StringComparer.OrdinalIgnoreCase) {
                    { "work.ovpn", new DnsUpstream(11) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } } }
                };
                Action<string> configure = profile => session.Configure(new RoutingDirections("", new[] {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test"),
                    new RoutingDirection("extra", "Проект", true, profile, "extra.test"),
                    new RoutingDirection("direct", "Напрямую", true, "direct", RoutingTrial.Work)
                }), tunnels);
                configure("work.ovpn");
                trial.Answer(RoutingTrial.Work);
                trial.Answer("extra.test");
                network.ExpectExit(11);
                var samePath = session.DescribeSite("extra.test", trial.Site.ToString());
                Equal("через «Проект»|11|shared|Проект|extra.test", string.Join("|", samePath.Take(5)));
                network.Open.Add(trial.Site);
                configure("direct");
                network.ExpectExit(0);
                var byName = session.DescribeSite("extra.test", "");
                var byAddress = session.DescribeSite("", trial.Site.ToString());
                Equal("conflict", byName[2]);
                Equal(byAddress[0], byName[0]);
                if (!byName[0].Contains("все сайты") || byName[0].Contains(RoutingTrial.Work))
                    throw new Exception("Explain the shared block without disclosing other names.");
                configure("WORK.ovpn");
                network.ExpectExit(11);
            }
        }

        private static void ChecksConflictRecovery()
        {
            using (var trial = new RoutingTrial())
            {
                var network = trial.Network;
                trial.Configure(11);
                trial.Answer(RoutingTrial.Work);
                trial.Advance(20);
                Reject(trial.HoldAnswer(RoutingTrial.Direct));
                network.Open.Add(trial.Site);
                trial.Advance(70);
                trial.Session.MaintainBindings();
                Equal("0", network.Paths[trial.Site]);
                network.Open.Clear();
                trial.Advance(30);
                Reject(trial.HoldAnswer(RoutingTrial.Work));
                network.RedirectedHost = trial.Site;
                trial.Advance(31);
                trial.Session.MaintainBindings();
                Equal("0", network.Paths[trial.Site]);
                if (trial.Session.DescribeSite(RoutingTrial.Work, "")[0].Contains("общем IP"))
                    throw new Exception("An unconfirmed route is no longer a shared address conflict.");
                network.RedirectedHost = null;
                trial.Session.RetryRoutes();
                network.ExpectExit(11);
                trial.Advance(30);
                trial.Session.MaintainBindings();
                network.ExpectExit(12);
                trial.Configure(11, connected: false);
                network.ExpectExit(0);
                Reject(trial.HoldAnswer(RoutingTrial.Direct));
                network.ExpectExit(0);
                trial.Configure(13);
                network.ExpectExit(7);
            }
        }

        private static void ChecksSharedAndUnreachableAddresses(string catalog)
        {
            string folder = Path.Combine(catalog, "policy-answers");
            Directory.CreateDirectory(folder);
            var system = new FakeRouting { Physical = 7 };
            var gateway = new IPv4Route { InterfaceIndex = 7, NextHop = BitConverter.ToUInt32(IPAddress.Parse("192.0.2.1").GetAddressBytes(), 0) };
            var session = new SplitRoutingSession(folder, gateway, new IPv6Gateway(null), new[] { IPAddress.Parse("192.0.2.53") },
                new DnsDiagnostics(), system);
            try
            {
                session.InstallProtection();
                var resolver = IPAddress.Parse("198.51.100.53");
                var tunnel = new DnsUpstream(11) { Connected = true, AdapterDns = new[] { resolver } };
                var tunnels = new Dictionary<string, DnsUpstream> { { "work.ovpn", tunnel } };
                var settings = new RoutingDirections("", new[]
                {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test"),
                    new RoutingDirection("extra", "Проект", true, "work.ovpn", "extra.test", false)
                });
                session.Configure(settings, tunnels);
                var shared = IPAddress.Parse("203.0.113.42");
                foreach (string name in new[] { "work.test", "extra.test" })
                {
                    var upstream = session.SelectUpstream(name);
                    Equal("11", upstream.Servers.Single().Index.ToString());
                    session.AcceptAnswers(name, upstream, upstream.Servers, new[] { shared });
                    Equal("11", system.Paths[shared]);
                }

                // A route via another adapter cannot authorize a positive DNS answer.
                var unreachable = IPAddress.Parse("203.0.113.43");
                system.RedirectedHost = unreachable;
                Reject(() => session.AcceptAnswers("work.test", tunnel, tunnel.Servers, new[] { unreachable }));
                Equal("11", system.Paths[shared]);

                system.RedirectedHost = resolver;
                session.Configure(settings, tunnels);
                Equal("0", session.SelectUpstream("work.test").Servers.Length.ToString());
                Equal("7", session.SelectUpstream("outside.test").Servers.Single().Index.ToString());
            }
            finally
            {
                session.StopAsync().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static void ResolvesLocalSitesWithoutRoutingLoopback(string catalog)
        {
            string folder = Path.Combine(catalog, "dns-loopback");
            Directory.CreateDirectory(folder);
            var system = new FakeRouting { Physical = 7 };
            var nextHop = IPAddress.Parse("192.0.2.1");
            var gateway = new IPv4Route { InterfaceIndex = 7, NextHop = BitConverter.ToUInt32(nextHop.GetAddressBytes(), 0) };
            var session = new SplitRoutingSession(folder, gateway, new IPv6Gateway(null), Array.Empty<IPAddress>(),
                new DnsDiagnostics(), system);
            try
            {
                session.InstallProtection();
                var rest = new RoutingDirection("rest", "Остальное", true, "work.ovpn", "");
                var tunnel = new DnsUpstream(11) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } };
                session.Configure(new RoutingDirections("rest", new[] { rest }),
                    new[] { new KeyValuePair<string, DnsUpstream>("work.ovpn", tunnel) });

                var upstream = session.SelectUpstream("local.test");
                session.AcceptAnswers("local.test", upstream, upstream.Servers, new[] { IPAddress.Loopback });
                session.AcceptAnswers("local.test", upstream, upstream.Servers, new[] { IPAddress.IPv6Loopback });

                var routed = IPAddress.Parse("198.51.100.8");
                session.AcceptAnswers("local.test", upstream, upstream.Servers, new[] { IPAddress.Loopback, routed });
                Equal("11", system.Paths[routed]);
                if (system.Paths.Keys.Any(IPAddress.IsLoopback) || system.Routes.Any(route => IPAddress.IsLoopback(route.Address)))
                    throw new InvalidOperationException("The DNS answer must not create filters or routes for loopback.");

                Reject(() => session.AcceptAnswers("local.test", upstream, upstream.Servers,
                    new[] { IPAddress.Loopback.MapToIPv6() }));
                var endpoint = IPAddress.Parse("192.0.2.8");
                session.ResolveEndpoints(endpoint.ToString(), CancellationToken.None);
                session.ReserveEndpoint(endpoint);
                Equal("7 control", system.Paths[endpoint]);
                Reject(() => session.AcceptAnswers("local.test", upstream, upstream.Servers, new[] { endpoint }));
                upstream = session.SelectUpstream(endpoint.ToString());
                Reject(() => session.AcceptAnswers(endpoint.ToString(), upstream, upstream.Servers, new[] { IPAddress.Loopback }));
            }
            finally
            {
                session.StopAsync().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static void RoutesIPv6LikeTheMac(string catalog)
        {
            var system = new FakeRouting { Physical = 7 };
            string folder = Path.Combine(catalog, "ipv6");
            Directory.CreateDirectory(folder);
            var gateway = new IPv4Route { InterfaceIndex = 7, NextHop = BitConverter.ToUInt32(IPAddress.Parse("192.168.1.1").GetAddressBytes(), 0) };
            var session = new SplitRoutingSession(folder, gateway, new IPv6Gateway(IPAddress.Parse("fe80::1")), Array.Empty<IPAddress>(),
                new DnsDiagnostics(), system);
            session.InstallProtection();
            // «Работа» has a VPN with IPv6, «Дом» one without, «Офис» one that is down.
            var work = new DnsUpstream(11) { Connected = true, SupportsIPv6 = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } };
            var home = new DnsUpstream(12) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.54") } };
            var office = new DnsUpstream(13);
            var tunnels = new Dictionary<string, DnsUpstream> { { "work.ovpn", work }, { "home.ovpn", home }, { "office.ovpn", office } };
            Func<string, RoutingDirections> directions = fallback => new RoutingDirections(fallback, new[]
            {
                new RoutingDirection("work", "Работа", true, "work.ovpn", "2001:db8:1::/48\nwork.test"),
                new RoutingDirection("direct", "Напрямую", true, "direct", "2001:db8:2::/48\ndirect.test"),
                new RoutingDirection("home", "Дом", true, "home.ovpn", "2001:db8::/32\nhome.test"),
                new RoutingDirection("office", "Офис", true, "office.ovpn", "2001:db9:dead::/48"),
                new RoutingDirection("soft", "Мягкий", true, "office.ovpn", "2001:db9:beef::/48", blockWhenDown: false),
                new RoutingDirection("rest", "Остальное", true, "home.ovpn", "")
            });

            // The rest goes through a VPN without IPv6: its IPv6 is blocked, IPv4 takes the halves.
            session.Configure(directions("rest"), tunnels);
            Equal("12 0", system.Policy.Fallback + " " + system.Policy.Fallback6);
            Equal("", system.Route("::/1") + system.Route("8000::/1"));
            Equal("12 via 0.0.0.0", system.Route("0.0.0.0/1"));
            Equal("12", session.PingInterface("home.ovpn").ToString());
            Equal("0", session.PingInterface("work.ovpn").ToString());
            Equal("False", session.PingInterface("office.ovpn").HasValue.ToString());
            session.ReserveEndpoint(DesktopPings.TunnelAddress);
            Equal("0", session.PingInterface("home.ovpn").ToString());
            session.ReleaseEndpoint(DesktopPings.TunnelAddress);
            // Each direction's IPv6 goes where its VPN can carry it: into «Работа», out directly, or
            // nowhere for «Дом» and for «Офис» while it is down; «Мягкий» goes direct meanwhile.
            string laid = system.Networks6();
            foreach (string expected in new[] { "2001:db8:1::/48=11", "2001:db8:2::/48=7", "2001:db9:dead::/48=0", "2001:db9:beef::/48=7" })
                if (!laid.Split(' ').Contains(expected))
                    throw new InvalidOperationException("Missing " + expected + " in " + laid);
            if (system.Policy.Networks.Any(pair => pair.Key.IsIPv6 && pair.Value == 12))
                throw new InvalidOperationException("A VPN without IPv6 must not receive IPv6: " + laid);
            if (!system.Policy.Networks.Any(pair => pair.Key.IsIPv6 && pair.Value == 0 && pair.Key.Contains(IPAddress.Parse("2001:db8:3::1"))))
                throw new InvalidOperationException("«Дом» keeps its IPv6 network, blocked: " + laid);
            Equal("11 via ::", system.Route("2001:db8:1::/48"));
            Equal("7 via fe80::1", system.Route("2001:db8:2::/48"));
            Equal("7 via fe80::1", system.Route("2001:db9:beef::/48"));
            Equal("", system.Route("2001:db9:dead::/48") + system.Route("2001:db8::/32"));
            // The window explains an IPv6 address by the same rules: direct, blocked by an outage,
            // and blocked for a VPN without IPv6 even when the rest goes through it.
            Equal("напрямую|7", string.Join("|", session.DescribeSite("", "2001:db8:2::5").Take(2)));
            Equal("через «Работа»|11", string.Join("|", session.DescribeSite("", "2001:db8:1::5").Take(2)));
            Equal("заблокировано: VPN «Дом» не передаёт IPv6|", string.Join("|", session.DescribeSite("", "2001:db8:3::1").Take(2)));
            Equal("заблокировано: VPN «Офис» недоступен|", string.Join("|", session.DescribeSite("", "2001:db9:dead::1").Take(2)));
            Equal("напрямую: VPN «Мягкий» недоступен|7", string.Join("|", session.DescribeSite("", "2001:db9:beef::1").Take(2)));
            Equal("заблокировано: VPN «Остальное» не передаёт IPv6|", string.Join("|", session.DescribeSite("", "2001:db7::1").Take(2)));
            Equal("через «Остальное»|12", string.Join("|", session.DescribeSite("", "198.51.100.1").Take(2)));
            Equal("напрямую: локальный или служебный адрес|", string.Join("|", session.DescribeSite("", "fe80::1").Take(2)));
            // A VPN without IPv6 gets no IPv6 route at all, and nothing lets its IPv6 out elsewhere.
            if (system.Routes.Any(route => route.IsIPv6 && route.Index == 12) ||
                system.Policy.Networks.Any(pair => pair.Key.IsIPv6 && pair.Key.Contains(IPAddress.Parse("2001:db8:3::1")) && pair.Value != 0))
                throw new InvalidOperationException("IPv6 of a VPN without IPv6 must neither enter it nor leave around it.");

            // AAAA answers bind like A ones: a direct site gets its host route, a site of «Дом» is
            // blocked yet answered, so the client falls back to IPv4 at once.
            var directSite = IPAddress.Parse("2001:db9:1::5");
            var homeSite = IPAddress.Parse("2001:db9:2::7");
            var upstream = session.SelectUpstream("direct.test");
            session.AcceptAnswers("direct.test", upstream, upstream.Servers, new[] { directSite });
            upstream = session.SelectUpstream("home.test");
            session.AcceptAnswers("home.test", upstream, upstream.Servers, new[] { homeSite, IPAddress.Parse("192.0.2.7") });
            Equal("7", system.Paths[directSite]);
            Equal("7 via fe80::1", system.Route("2001:db9:1::5/128"));
            Equal("0", system.Paths[homeSite]);
            Equal("", system.Route("2001:db9:2::7/128"));
            Equal("12", system.Paths[IPAddress.Parse("192.0.2.7")]);
            // Link-local and multicast answers are refused; unique local ones keep their direction.
            upstream = session.SelectUpstream("work.test");
            foreach (string address in new[] { "fe80::9", "ff02::1" })
            {
                var local = IPAddress.Parse(address);
                Reject(() => session.AcceptAnswers("work.test", upstream, upstream.Servers, new[] { local }));
                if (system.Paths.ContainsKey(local)) throw new Exception("A link-local or multicast answer was bound.");
            }
            session.AcceptAnswers("work.test", upstream, upstream.Servers, new[] { IPAddress.Parse("fd00:1::9") });
            Equal("11", system.Paths[IPAddress.Parse("fd00:1::9")]);
            if (!LeakProtection.LinkScope6.Select(scope => scope.ToString()).SequenceEqual(new[] { "fe80::/10", "ff00::/8" }) ||
                LeakProtection.UniqueLocal6.ToString() != "fc00::/7" || LeakProtection.UniqueLocalWeight >= LeakProtection.NetworkWeight ||
                LeakProtection.UniqueLocalWeight <= LeakProtection.DefaultWeight)
                throw new InvalidOperationException("Link-local, multicast and unique local IPv6 must pass as on the Mac.");
            if (!File.ReadAllText(Path.Combine(folder, "routes6.v1")).Contains("2001:db9:1::5 7 fe80::1 128") ||
                File.ReadAllText(Path.Combine(folder, "routes.v1")).Contains(":"))
                throw new InvalidOperationException("IPv6 routes are journaled apart from IPv4 ones.");

            // The binding lasts its minute, then goes, with its route and its filters.
            system.Clock = system.Clock.AddSeconds(61);
            session.MaintainBindings();
            if (system.Paths.ContainsKey(directSite) || system.Paths.ContainsKey(homeSite) || system.Route("2001:db9:1::5/128").Length != 0)
                throw new InvalidOperationException("Expired AAAA bindings must go.");

            // The rest through a VPN with IPv6 takes ::/1 and 8000::/1 there; direct rest takes none.
            session.Configure(directions(""), tunnels);
            Equal("7 7", system.Policy.Fallback + " " + system.Policy.Fallback6);
            var withWork = new RoutingDirections("rest", directions("rest").Items.Select(item => item.Id == "rest"
                ? new RoutingDirection("rest", "Остальное", true, "work.ovpn", "") : item).ToArray());
            session.Configure(withWork, tunnels);
            Equal("11 11", system.Policy.Fallback + " " + system.Policy.Fallback6);
            Equal("11 via ::", system.Route("::/1"));
            Equal("11 via ::", system.Route("8000::/1"));
            Equal("через «Остальное»|11", string.Join("|", session.DescribeSite("", "2001:db7::1").Take(2)));
            // «Офис» comes up: without IPv6 support its network stays blocked rather than going around.
            office.Connected = true;
            session.Configure(withWork, tunnels);
            if (!system.Networks6().Split(' ').Contains("2001:db9:dead::/48=0"))
                throw new InvalidOperationException("A connected VPN without IPv6 must keep its IPv6 blocked.");
            session.StopAsync().GetAwaiter().GetResult();
            Equal("0", system.Routes.Count.ToString());
            Directory.Delete(folder, true);
        }

        private static void CapsTrackedDnsAnswers()
        {
            var answer = new byte[] {
                0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0,
                1, (byte)'a', 4, (byte)'t', (byte)'e', (byte)'s', (byte)'t', 0, 0, 1, 0, 1,
                0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 10,
                0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 15, 0, 4, 192, 0, 2, 11
            };
            var query = DnsQuestion.AddressQuery("a.test");
            Buffer.BlockCopy(query, 0, answer, 0, 2);
            var question = DnsQuestion.Read(query);
            question.CapAnswerTtl(answer, 60);
            Equal("60", DnsQuestion.ReadUInt16(answer, 32).ToString());
            Equal("15", DnsQuestion.ReadUInt16(answer, 48).ToString());
            Equal("192.0.2.10,192.0.2.11", string.Join(",", question.ValidateResponse(query, answer).Select(address => address.ToString())));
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
            var pattern = @"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} UTC AddRoute interface=7 code={0} count=2 last=";
            foreach (int i in new[] { 1, 32 })
                if (!System.Text.RegularExpressions.Regex.IsMatch(report[i], pattern.Replace("{0}", (5007 + i).ToString())))
                    throw new Exception("Missing DNS timestamp, code or repeat count: " + report[i]);
            service.Dispatch(new[] { "directions.start" });
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "off");
            Equal("1", service.Dispatch(new[] { "directions.dns-diagnostics" }).Length.ToString());
        }

        private static void KeepsGatewayDnsOnThePhysicalInterface(string catalog)
        {
            string folder = Path.Combine(catalog, "gateway-dns");
            Directory.CreateDirectory(folder);
            var resolver = IPAddress.Parse("192.0.2.1");
            var system = new FakeRouting { Physical = 7, RedirectedHost = resolver };
            var gateway = new IPv4Route { InterfaceIndex = 7, NextHop = BitConverter.ToUInt32(resolver.GetAddressBytes(), 0) };
            var diagnostics = new DnsDiagnostics();
            var session = new SplitRoutingSession(folder, gateway, new IPv6Gateway(null), new[] { resolver }, diagnostics, system);
            try
            {
                session.InstallProtection();
                var direct = new RoutingDirection("direct", "Напрямую", true, "direct", "direct.test");
                var rest = new RoutingDirection("rest", "Личный", true, "rest.conf", "");
                var settings = new RoutingDirections("rest", new[] { direct, rest });
                var tunnels = new[] { new KeyValuePair<string, DnsUpstream>("rest.conf", new DnsUpstream(25) {
                    Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.53") }
                }) };
                session.Configure(settings, tunnels);

                Equal("7 via 0.0.0.0", system.Route("192.0.2.1/32"));
                Equal("25", system.BestRoute(resolver).Index.ToString());
                var upstream = session.SelectUpstream("direct.test");
                var server = upstream.Servers.Single();
                Equal(resolver.ToString(), server.Address.ToString());
                Equal("7", server.Index.ToString());
                Equal("7 control", system.Paths[resolver]);
                system.ExpectSitePackets(resolver, 0);
                foreach (bool udp in new[] { false, true })
                    if (!system.CanSend(resolver, 7, 7, udp, 53, system.Proxy, true) ||
                        system.CanSend(resolver, 7, 7, udp, 53) || system.CanSend(resolver, 7, 25, udp, 53, system.Proxy, true))
                        throw new Exception("Only the DNS proxy on the physical adapter may use the gateway.");
                Equal("0", diagnostics.Snapshot().Length.ToString());

                // Even when two sites collide on the gateway, unrelated lookups
                // must still reach the DNS socket bound to the physical adapter.
                var personal = session.SelectUpstream("personal.test");
                Reject(() => session.AcceptAnswers("direct.test", upstream, upstream.Servers, new[] { resolver }));
                Equal("7 control", system.Paths[resolver]);
                Reject(() => session.AcceptAnswers("personal.test", personal, personal.Servers, new[] { resolver }));
                Equal("7 control", system.Paths[resolver]);
                Equal("7", upstream.Servers.Single().Index.ToString());
                system.Clock = system.Clock.AddSeconds(61);
                session.MaintainBindings();
                Equal("7", upstream.Servers.Single().Index.ToString());

                system.Routes.RemoveWhere(route => route.Address.Equals(resolver));
                system.DropRedirectedHostRoute = true;
                var link = new ManagedRoute { Address = IPAddress.Parse("192.0.2.0"), Prefix = 24, Index = 7, NextHop = IPAddress.Any };
                system.Routes.Add(link);
                session.Configure(settings, tunnels);
                Equal("24", system.BestRouteOnInterface(resolver, 7).Prefix.ToString());
                Equal("7", session.SelectUpstream("direct.test").Servers.Single().Index.ToString());

                system.Routes.Remove(link);
                session.Configure(settings, tunnels);
                Equal("0", session.SelectUpstream("direct.test").Servers.Length.ToString());
                if (!diagnostics.Snapshot().Any(line => line.Contains("ResolverRouteNotSelected interface=7")))
                    throw new InvalidOperationException("The proxy must report when the bound interface loses its route.");

                system.DropRedirectedHostRoute = false;
                session.RetryRoutes();
                Equal("7", session.SelectUpstream("direct.test").Servers.Single().Index.ToString());
            }
            finally
            {
                session.StopAsync().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static void ReportsDnsRouteSelectionWithoutAddresses(string catalog)
        {
            string folder = Path.Combine(catalog, "dns-route-diagnostics");
            Directory.CreateDirectory(folder);
            try { CheckDnsRouteSnapshots(folder); }
            finally { Directory.Delete(folder, true); }
        }

        private static void CheckDnsRouteSnapshots(string folder)
        {
            var resolver = IPAddress.Parse("192.0.2.53");
            var system = new FakeRouting { Physical = 7, RedirectedHost = resolver };
            var nextHop = IPAddress.Parse("192.0.2.1");
            var gateway = new IPv4Route { InterfaceIndex = 7, NextHop = BitConverter.ToUInt32(nextHop.GetAddressBytes(), 0) };
            var diagnostics = new DnsDiagnostics();
            var session = new SplitRoutingSession(folder, gateway, new IPv6Gateway(null), new[] { resolver }, diagnostics, system);
            session.InstallProtection();
            var direct = new RoutingDirection("direct", "Напрямую", true, "direct", "");
            var rest = new RoutingDirection("rest", "Личный", true, "rest.conf", "");
            session.Configure(new RoutingDirections("rest", new[] { direct, rest }),
                new[] { new KeyValuePair<string, DnsUpstream>("rest.conf", new DnsUpstream(25) { Connected = true }) });

            var report = diagnostics.Snapshot();
            foreach (var expected in new[]
            {
                "RouteNotSelected interface=7 code=0 family=IPv4 minimumPrefix=2 selectedInterface=25 selectedPrefix=1",
                "ResolverRouteNotSelected interface=7 code=0 family=IPv4 minimumPrefix=0 selectedInterface=25 selectedPrefix=1",
            })
                if (!report.Any(line => line.EndsWith(" " + expected, StringComparison.Ordinal)))
                    throw new Exception("Missing route selection detail: " + expected);
            if (report.Any(line => line.Contains(resolver.ToString()) || line.Contains(nextHop.ToString())))
                throw new Exception("DNS route logging exposed the resolver or gateway address.");
            if (!report.Any(line => line.Contains("ResolverRouteSnapshot interface=7") &&
                line.Contains("exactRouteCode=0") && line.Contains("boundPrefix=32") && line.Contains("tableCode=0") &&
                line.Contains("if=7/prefix=32") && line.Contains("if=25/prefix=1")))
                throw new Exception("The resolver failure must preserve the /32 and /1 rows: " + string.Join(" | ", report));
            Equal("Прямой выход · DNS обычной сети не ответил на тестовый запрос. · " +
                "Интерфейс трафика 7, интерфейс DNS 7, DNS-серверов доступно для запроса: 0 · Сокет DNS не использовался",
                session.CheckConnection(direct, CancellationToken.None, includeInterfaces: true));

            session.RetryRoutes();
            Equal("1", system.CapturedRouteTables.ToString());
            system.Routes.RemoveWhere(route => route.Address.Equals(resolver));
            system.DropRedirectedHostRoute = true;
            system.Clock = system.Clock.AddSeconds(5);
            session.RetryRoutes();
            for (int i = 0; i < 40; i++)
                diagnostics.Record(DnsFailure.Socket, 25, i);
            report = diagnostics.Snapshot();
            var client = new DesktopClient(fields =>
            {
                if (fields[0] == "directions.dns-check")
                    return new[] { "dns-check" };
                if (fields[0] == "profiles.list")
                    return new[] { "profiles" };
                throw new Exception("Unexpected command: " + fields[0]);
            }, uri => null);
            var missing = report.SingleOrDefault(line => line.Contains("ResolverRouteSnapshot interface=7") &&
                line.Contains("exactRouteCode=1168") && line.Contains("boundPrefix=-1") && line.Contains("if=25/prefix=1"));
            if (missing == null || !client.LogReport("Диагностика", report).Contains(missing))
                throw new Exception("The log lost the snapshot of the missing host route after a burst of socket errors.");

            system.DropRedirectedHostRoute = false;
            system.RedirectedHost = null;
            session.RetryRoutes();
            if (!diagnostics.Snapshot().Any(line => line.EndsWith("ResolverRouteRecovered interface=7 selectedPrefix=32", StringComparison.Ordinal)))
                throw new Exception("The resolver recovery was not recorded.");

            var host = IPAddress.Parse("203.0.113.43");
            system.RedirectedHost = host;
            var pinned = new RoutingDirection("direct", "Напрямую", true, "direct", host + "/32");
            session.Configure(new RoutingDirections("rest", new[] { pinned, rest }),
                new[] { new KeyValuePair<string, DnsUpstream>("rest.conf", new DnsUpstream(25) { Connected = true }) });
            if (!diagnostics.Snapshot(true).Any(line => line.Contains("RouteNotSelected interface=7") &&
                line.Contains("ip=" + host) && line.Contains("exactRouteCode=0") && line.Contains("boundPrefix=32") &&
                line.Contains("if=25/prefix=1")) || diagnostics.Snapshot().Any(line => line.Contains(host.ToString())))
                throw new Exception("Missing extended host route snapshot or address in ordinary diagnostics.");
            int samples = system.CapturedRouteTables;
            session.RetryRoutes();
            Equal(samples.ToString(), system.CapturedRouteTables.ToString());
        }

        private static void LogsDirectionSwitchesWhileAnotherVpnStaysConnected(string catalog)
        {
            var service = new RoutingController(catalog, async (updates, stop, report) =>
            {
                while (!stop.IsCancellationRequested)
                {
                    var current = updates.Current;
                    updates.Applied = current;
                    updates.Health = current.Items.Where(item => item.Enabled)
                        .ToDictionary(item => item.Id, item => DirectionHealth.Ready);
                    report("Ready", Array.Empty<string>());
                    await Task.Delay(10, stop);
                }
            });
            var settings = new[] { "directions.apply.v2", "home",
                "office", "Работа", "1", "work.ovpn", "1", "work.test",
                "home", "Личный", "1", "personal.ovpn", "1", "" };
            Func<string[]> log = () => service.Dispatch(new[] { "directions.diagnostic-report" });
            try
            {
                service.Dispatch(settings);
                service.Dispatch(new[] { "directions.start" });
                WaitUntil(() => log().Skip(3).Any(line => line.Contains("«Работа» (OpenVPN): подключён")));
                foreach (var enabled in new[] { false, true })
                {
                    var before = log().Length;
                    settings[4] = enabled ? "1" : "0";
                    service.Dispatch(settings);
                    WaitUntil(() => log().Length > before && log()[2].StartsWith("Маршрутизация: подключена"));
                    string expected = "Направление «Работа» " + (enabled ? "включено" : "выключено");
                    var change = log().Skip(before).ToArray();
                    if (change.Count(line => line.Contains(expected)) != 1 || !log()[2].Contains("«Личный» (OpenVPN): подключён"))
                        throw new Exception("Missing " + expected + ". New records: " + string.Join(" | ", change));
                }
            }
            finally
            {
                service.BeginShutdown().GetAwaiter().GetResult();
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
            }
        }

        private static void AppliesDirectionsWithoutRestartingSharedOrUnchangedTunnels(string catalog)
        {
            var pool = new TunnelPool<object>(new EndpointRetries());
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
            // A new install already has multi-line lists, which the one-rule window of old cannot edit.
            var first = new[] { "directions.apply.v2", "home",
                "office", "Работа", "1", "work.ovpn", "1", "work.test",
                "home", "Личный", "1", "personal.ovpn", "1", "",
                "shared", "Общий VPN", "1", "WORK.ovpn", "1", "shared.test" };
            service.Dispatch(first);
            service.Dispatch(new[] { "directions.start" });
            WaitUntil(() => Volatile.Read(ref applied) == 1);
            Equal("2", started.ToString());
            Equal(Path.Combine(catalog, "work.ovpn"), observed.Classify("www.work.test"));
            Equal(Path.Combine(catalog, "personal.ovpn"), observed.Classify("outside.test"));
            var home = pool.Items[Path.Combine(catalog, "personal.ovpn")];

            var office = pool.Items[Path.Combine(catalog, "work.ovpn")];
            var changed = (string[])first.Clone();
            changed[9] = "Дом";
            changed[19] = "new.test";
            service.Dispatch(changed);
            WaitUntil(() => Volatile.Read(ref applied) == 2);
            Equal("2", started.ToString());
            Equal("0", stopped.ToString());

            if (!ReferenceEquals(home, pool.Items[Path.Combine(catalog, "personal.ovpn")]) ||
                !ReferenceEquals(office, pool.Items[Path.Combine(catalog, "work.ovpn")]))
                throw new Exception("Unchanged tunnels must keep their identity.");

            changed[17] = "third.ovpn";
            service.Dispatch(changed);
            WaitUntil(() => Volatile.Read(ref applied) == 3);
            Equal("3", started.ToString());
            Equal("0", stopped.ToString());
            Equal(Path.Combine(catalog, "third.ovpn"), observed.Classify("new.test"));
            var third = pool.Items[Path.Combine(catalog, "third.ovpn")];

            changed[5] = RoutingDirections.Direct;
            changed[7] = "new.test";
            service.Dispatch(changed);
            WaitUntil(() => Volatile.Read(ref applied) == 4);
            Equal("1", stopped.ToString());
            Equal(RoutingDirections.Direct, observed.Classify("new.test"));
            if (!ReferenceEquals(home, pool.Items[Path.Combine(catalog, "personal.ovpn")]) ||
                !ReferenceEquals(third, pool.Items[Path.Combine(catalog, "third.ovpn")]))
                throw new Exception("Both unaffected tunnels must keep their identity.");

            changed[1] = "office";
            changed[16] = "0";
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
                + "inactive 3600\n"
                + "<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n-----END ENCRYPTED PRIVATE KEY-----\n</key>\n";
            RunDirections run = (updates, stop, status) =>
            {
                var files = new List<string>();
                var reserved = new List<IPAddress>();
                IPv4Network[] networks;
                IPAddress[] staticDns;
                string personal = new VpnProfiles(catalog).Prepare(updates.Current.TunnelProfiles.Single(), files, host =>
                {
                    Equal("second.example", host);
                    return new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.2") };
                }, out networks, out staticDns, reserved.Add);
                try
                {
                    Equal("192.0.2.1,192.0.2.2", string.Join(",", reserved));
                    string runtime = File.ReadAllText(personal);
                    if (!runtime.Contains("remote 192.0.2.1 443 tcp4-client\nremote 192.0.2.2 443 tcp4-client\n") ||
                        runtime.Contains("remote first.example"))
                        throw new InvalidOperationException("OpenVPN must use the selected server for this session.");
                    if (!runtime.Contains("persist-key\n") || !runtime.Contains("pull-filter ignore persist-tun\n") ||
                        runtime.Contains("\npersist-tun\n"))
                        throw new InvalidOperationException("A soft restart must keep the key and reopen the adapter.");
                    if (!runtime.Contains("\ninactive 3600\n"))
                        throw new InvalidOperationException("OpenVPN must keep the profile's inactivity timeout.");
                    string directory = Path.GetDirectoryName(personal);
                    Equal("login\nupdated-password\n", File.ReadAllText(Path.Combine(directory, "auth.txt")));
                    Equal("key-password\n", File.ReadAllText(Path.Combine(directory, "key.txt")));
                    status("Prepared profile", Array.Empty<string>());
                    stop.WaitHandle.WaitOne();
                    return Task.FromResult(0);
                }
                finally { VpnProfiles.ClearRuntimeDirectories(files); }
            };
            var service = new RoutingController(catalog, run);
            Reject(() => service.Dispatch(new[] { "profile.inspect", config + "plugin unsafe.dll\n" }));
            Reject(() => service.Dispatch(new[] { "profile.inspect", config + "ca external.crt\n" }));
            Reject(() => service.Dispatch(new[] { "profile.inspect", "client\ndev tap\nremote first.example\n" }));
            Reject(() => service.Dispatch(new[] { "profile.inspect", config.Replace("</key>", "</key> extra") }));
            var draft = service.Dispatch(new[] { "profile.inspect", config });
            service.Dispatch(new[] { "profile.inspect", config.Replace("inactive 3600", "inactive 3600 4096") });
            Reject(() => service.Dispatch(new[] { "profile.inspect", config.Replace("inactive 3600", "inactive 3600 external.txt") }));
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

            // A login given later, as on the Mac: kept without one, refused at start, then completed.
            id = service.Dispatch(new[] { "profile.import", "Без пароля", config, "0", "", "", "" })[1];
            try
            {
                Equal("login|0|0|0", string.Join("|", service.Dispatch(new[] { "profile.login", id })));
                var files = new List<string>();
                try
                {
                    IPv4Network[] networks;
                    IPAddress[] staticDns;
                    new VpnProfiles(catalog).Prepare(id, files, host => new[] { IPAddress.Parse("192.0.2.1") },
                        out networks, out staticDns, address => { throw new Exception("Reserved transport before checking the login."); });
                    throw new InvalidOperationException("A profile without its login must not start.");
                }
                catch (OpenVpnSessionException refused)
                {
                    if (!refused.Message.Contains("«Без пароля»") || !refused.Message.Contains("«VPN»"))
                        throw;
                }
                Equal("0", files.Count.ToString());
                service.Dispatch(new[] { "profile.update", id, "Без пароля", "0", "login", "password", "" });
                Equal("login|1|1|0", string.Join("|", service.Dispatch(new[] { "profile.login", id })));
                service.Dispatch(new[] { "profile.update", id, "Без пароля", "0", "", "", "key" });
                Equal("login|1|1|1", string.Join("|", service.Dispatch(new[] { "profile.login", id })));
                if (string.Join("|", service.Dispatch(new[] { "profile.login", id })).Contains("password"))
                    throw new InvalidOperationException("The login state disclosed a credential.");
            }
            finally { service.Dispatch(new[] { "profile.delete", id }); }
        }

        private static void ChangesProfilesWhileRoutingRuns(string catalog)
        {
            const string config = "client\ndev tun\nremote first.example 1194\nremote second.example 443 tcp\nauth-user-pass\n";
            var profiles = new VpnProfiles(catalog);
            var pool = new TunnelPool<object>(new EndpointRetries());
            var fingerprints = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int started = 0, stopped = 0, applied = 0;
            // The session's own rule: a tunnel restarts when its saved profile no longer matches.
            RunDirections run = async (updates, stop, report) =>
            {
                RoutingDirections previous = null;
                while (!stop.IsCancellationRequested)
                {
                    var current = updates.Current;
                    if (current != previous)
                    {
                        var desired = current.TunnelProfiles.ToArray();
                        var changed = VpnProfiles.Changed(pool.Items.Keys.Where(desired.Contains), fingerprints, profiles.Fingerprint);
                        await pool.ApplyAsync(desired,
                            profile =>
                            {
                                fingerprints[profile] = profiles.Fingerprint(profile);
                                Interlocked.Increment(ref started);
                                return Task.FromResult(new object());
                            },
                            tunnel => { Interlocked.Increment(ref stopped); return Task.FromResult(0); }, changed);
                        updates.Applied = previous = current;
                        Interlocked.Increment(ref applied);
                    }
                    Thread.Sleep(10);
                }
            };
            var service = new RoutingController(catalog, run);
            string work = service.Dispatch(new[] { "profile.import", "Работа", config, "0", "user", "first", "" })[1];
            string home = service.Dispatch(new[] { "profile.import", "Дом", config, "0", "user", "first", "" })[1];
            string spare = null;
            try
            {
                service.Dispatch(new RoutingDirections("home", new[]
                {
                    new RoutingDirection("work", "Работа", true, work, "work.test"),
                    new RoutingDirection("home", "Личный", true, home, "")
                }).Fields("directions.apply.v2"));
                service.Dispatch(new[] { "directions.start" });
                WaitUntil(() => Volatile.Read(ref applied) == 1);
                Equal("2", Volatile.Read(ref started).ToString());
                var homeTunnel = pool.Items[home];

                spare = service.Dispatch(new[] { "profile.import", "Запасной", config, "0", "", "", "" })[1];
                Equal("1", Volatile.Read(ref applied).ToString());

                // A new name is not a new connection.
                service.Dispatch(new[] { "profile.update", work, "Офис", "0", "", "", "" });
                WaitUntil(() => Volatile.Read(ref applied) == 2);
                Equal("0", Volatile.Read(ref stopped).ToString());

                service.Dispatch(new[] { "profile.update", work, "Офис", "0", "", "second", "" });
                WaitUntil(() => Volatile.Read(ref applied) == 3);
                Equal("1", Volatile.Read(ref stopped).ToString());
                Equal("3", Volatile.Read(ref started).ToString());
                if (!ReferenceEquals(homeTunnel, pool.Items[home]))
                    throw new Exception("A tunnel of another profile must keep running.");

                service.Dispatch(new[] { "profile.update", home, "Дом", "1", "", "", "" });
                WaitUntil(() => Volatile.Read(ref applied) == 4);
                Equal("2", Volatile.Read(ref stopped).ToString());

                service.Dispatch(new[] { "profile.replace", home, config.Replace("first.example", "third.example") });
                WaitUntil(() => Volatile.Read(ref applied) == 5);
                Equal("3", Volatile.Read(ref stopped).ToString());

                service.Dispatch(new[] { "profile.delete", spare });
                spare = null;
                Reject(() => service.Dispatch(new[] { "profile.delete", work }));
                service.Dispatch(new RoutingDirections("home", new[]
                {
                    new RoutingDirection("work", "Работа", false, "", "work.test"),
                    new RoutingDirection("home", "Личный", true, home, "")
                }).Fields("directions.apply.v2"));
                WaitUntil(() => Volatile.Read(ref applied) == 6);
                service.Dispatch(new[] { "profile.delete", work });
                work = null;
                Equal("4", Volatile.Read(ref stopped).ToString());
                Equal("active", service.Dispatch(new[] { "directions.status" })[0]);
            }
            finally
            {
                service.BeginShutdown().GetAwaiter().GetResult();
                service.ConfirmShutdown();
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
                foreach (string id in new[] { work, home, spare }.Where(id => id != null))
                    new RoutingController(catalog, run).Dispatch(new[] { "profile.delete", id });
            }
        }

        private static void ReplacesProfilesKeepingLoginAndDirections(string catalog)
        {
            const string config = "client\ndev tun\nremote first.example 1194\nremote second.example 443 tcp\nauth-user-pass\n";
            string key = Convert.ToBase64String(Enumerable.Repeat((byte)42, 32).ToArray());
            string publicKey = Convert.ToBase64String(Enumerable.Repeat((byte)31, 32).ToArray());
            Func<string, string> wireGuard = host => "[Interface]\nPrivateKey = " + key + "\nAddress = 10.1.1.2/32\n" +
                "[Peer]\nPublicKey = " + publicKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = " + host + ":51820\n";
            var service = new RoutingController(catalog, (updates, stop, status) => Task.FromResult(0));
            string work = service.Dispatch(new[] { "profile.import", "Работа", config, "1", "user", "secret", "" })[1];
            string home = service.Dispatch(new[] { "profile.import", "Дом", wireGuard("wg.example"), "0", "", "", "" })[1];
            try
            {
                // Checked as an import: another kind or a forbidden option leaves the saved profile as it was.
                Reject(() => service.Dispatch(new[] { "profile.replace", work, wireGuard("wg.example") }));
                Reject(() => service.Dispatch(new[] { "profile.replace", work, config + "plugin unsafe.dll\n" }));
                Reject(() => service.Dispatch(new[] { "profile.replace", work, "vless://00000000-0000-4000-8000-000000000001@x.example:443" }));
                Reject(() => service.Dispatch(new[] { "profile.replace", home, config }));
                Equal("first.example 1194", service.Dispatch(new[] { "profile.details", work })[4]);

                service.Dispatch(new[] { "profile.replace", work,
                    "client\ndev tun\nremote new.example 1194\nremote spare.example 443 tcp\nremote last.example 1195\nauth-user-pass\n" });
                var details = service.Dispatch(new[] { "profile.details", work });
                Equal("Работа", details[3]);
                Equal("new.example 1194", details[4]);
                Equal("1", details[details.Length - 1]);
                Equal("login|1|1|0", string.Join("|", service.Dispatch(new[] { "profile.login", work })));

                // The server tried first is gone: the first of the new profile is tried.
                service.Dispatch(new[] { "profile.replace", work, "client\ndev tun\nremote only.example 1194\nauth-user-pass\n" });
                details = service.Dispatch(new[] { "profile.details", work });
                Equal("0", details[details.Length - 1]);
                Equal("login|1|1|0", string.Join("|", service.Dispatch(new[] { "profile.login", work })));

                service.Dispatch(new[] { "profile.replace", home, wireGuard("other.example") });
                details = service.Dispatch(new[] { "profile.details", home });
                Equal("Дом", details[3]);
                Equal("other.example:51820", details[5]);
                Reject(() => service.Dispatch(new[] { "profile.replace", "managed-" + new string('9', 32) + ".ovpn", config }));
            }
            finally
            {
                service.Dispatch(new[] { "profile.delete", work });
                service.Dispatch(new[] { "profile.delete", home });
            }
        }

        private static void SavesWireGuardProfilesAcrossServiceRestarts(string catalog)
        {
            string key = Convert.ToBase64String(Enumerable.Repeat((byte)42, 32).ToArray());
            string publicKey = Convert.ToBase64String(Enumerable.Repeat((byte)31, 32).ToArray());
            string config = "[Interface]\nPrivateKey = " + key + "\nAddress = 10.1.1.2/24, fd00::2/128,\n" +
                "DNS = $PRIMARY_DNS, $SECONDARY_DNS,\nI2 =\nTable = auto\n" +
                "[Peer]\nPublicKey = " + publicKey + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = wg.example:51820\n";
            string wireGuard = config.Replace("DNS = $PRIMARY_DNS, $SECONDARY_DNS,\n", "");
            var service = new RoutingController(catalog, (updates, stop, status) => Task.FromResult(0));
            Equal("WireGuard", service.Dispatch(new[] { "profile.inspect", wireGuard })[4]);
            Reject(() => service.Dispatch(new[] { "profile.inspect", wireGuard.Replace("I2 =", "PostUp = forbidden") }));
            Reject(() => service.Dispatch(new[] { "profile.inspect", wireGuard.Replace("I2 =", "Table = off #\0PostUp = forbidden") }));
            string escapedConfig = config.Replace("I2 =", "Jc = 4\nJmin = 40\nJmax = 70").Replace("\n", "\\\\n");
            string json = "{\"containers\":[{\"container\":\"amnezia-awg2\",\"awg\":{\"last_config\":" +
                "\"{\\\"mtu\\\":\\\"1380\\\",\\\"config\\\":\\\"" + escapedConfig + "\\\"}\"}}]}";
            string link = AmneziaLink(json);
            Equal("AmneziaWG", service.Dispatch(new[] { "profile.inspect", link })[4]);
            string awg = service.Dispatch(new[] { "profile.import", "Личный VPN", link, "0", "", "", "" })[1];
            string wg = service.Dispatch(new[] { "profile.import", "VPN для сайтов", wireGuard, "0", "", "", "" })[1];
            try
            {
                var draft = new RoutingDirections("fallback", new[]
                {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test"),
                    new RoutingDirection("sites", "Сайты", true, wg, "sites.test"),
                    new RoutingDirection("fallback", "Личный", true, awg, "")
                });
                service.Dispatch(draft.Fields("directions.apply.v2"));
                service = new RoutingController(catalog, (updates, stop, status) => Task.FromResult(0));
                var reloaded = RoutingDirections.Parse(service.Dispatch(new[] { "directions.get.v2" }), id => id);
                Equal(wg, reloaded.Classify("sites.test"));
                Equal("work.ovpn", reloaded.Classify("work.test"));
                Equal(awg, reloaded.Classify("other.test"));
                string[] details = service.Dispatch(new[] { "profile.details", awg });
                Equal("Личный VPN", details[3]);
                if (string.Join("|", details).Contains(key) || service.Dispatch(new[] { "profiles.list" }).Contains(link))
                    throw new Exception("Profile responses must keep VPN secrets in the service.");
                var saved = new VpnProfiles(catalog).ReadWireGuard(awg);
                Equal("1.1.1.1,1.0.0.1", string.Join(",", saved.Dns.Select(address => address.ToString())));
                string runtime = saved.RuntimeConfig(IPAddress.Parse("192.0.2.6"));
                // The peer takes all IPv6 and the tunnel has an IPv6 address: IPv6 goes in, as on the Mac.
                Equal("True", saved.SupportsIPv6.ToString());
                foreach (string line in new[] { "Table = off", "Address = 10.1.1.2/32, fd00::2/128", "MTU = 1380", "Jc = 4",
                    "AllowedIPs = 0.0.0.0/0, ::/0", "Endpoint = 192.0.2.6:51820", "PersistentKeepalive = 25" })
                    if (!runtime.Split('\n').Contains(line))
                        throw new Exception("The runtime config did not preserve the expected VPN settings.");
                if (runtime.IndexOf("DNS", StringComparison.OrdinalIgnoreCase) >= 0 || runtime.Contains("Table = auto"))
                    throw new Exception("The tunnel engine must leave DNS and routes to the Commutator service.");
                // Without ::/0, or without an IPv6 address to send from, the tunnel carries no IPv6:
                // none of it reaches the engine, and the service blocks the direction's IPv6.
                foreach (string partial in new[] { wireGuard.Replace(", ::/0", ", 2001:db8::/32"), wireGuard.Replace(", fd00::2/128", "") })
                {
                    var profile = WireGuardProfile.Parse(partial);
                    string text6 = profile.RuntimeConfig(IPAddress.Parse("192.0.2.6"));
                    if (profile.SupportsIPv6 || text6.Contains("::") || text6.Contains("2001:db8"))
                        throw new Exception("A WireGuard profile without full IPv6 must keep IPv6 out of its tunnel.");
                }
                if (service.Dispatch(new[] { "profiles" }).Contains(awg))
                    throw new Exception("The legacy OpenVPN-only interface must list only OpenVPN profiles.");
                Reject(() => service.Dispatch(new[] { "profile.delete", awg }));
            }
            finally
            {
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
                service.Dispatch(new[] { "profile.delete", awg });
                service.Dispatch(new[] { "profile.delete", wg });
            }
        }

        private static void SavesXrayProfilesAcrossServiceRestarts(string catalog)
        {
            const string uuid = "00000000-0000-4000-8000-000000000001";
            string vmess = Convert.ToBase64String(Encoding.UTF8.GetBytes(
                "{\"add\":\"vpn.example\",\"port\":443,\"id\":\"" + uuid + "\",\"tls\":\"tls\"}"));
            string[] links = { "vless://" + uuid + "@vpn.example:443?security=tls",
                "hy2://test-secret@vpn.example:443,2000-3000", "trojan://test-secret@vpn.example:443",
                "ss://aes-128-gcm:test-secret@vpn.example:443", "vmess://" + vmess };
            string[] protocols = { "VLESS", "Hysteria2", "Trojan", "Shadowsocks", "VMess" };
            RunDirections run = (updates, stop, status) => Task.FromResult(0);
            var service = new RoutingController(catalog, run);
            var ids = new List<string>();
            try
            {
                for (int i = 0; i < links.Length; i++)
                {
                    Equal(protocols[i], service.Dispatch(new[] { "profile.inspect", links[i] })[4]);
                    ids.Add(service.Dispatch(new[] { "profile.import", protocols[i], links[i], "0", "", "", "" })[1]);
                }
                Reject(() => service.Dispatch(new[] { "profile.inspect", links[2] + "?allowInsecure=1" }));
                Equal("Trojan", service.Dispatch(new[] { "profile.inspect",
                    links[2] + "?allowInsecure=1&pinSHA256=" + new string('a', 64) })[4]);
                string split = links[0] + "&type=xhttp&extra=" + Uri.EscapeDataString(
                    "{\"downloadSettings\":{\"address\":\"download.example\",\"port\":443,\"network\":\"xhttp\"," +
                    "\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"download.example\",\"certificates\":[{\"certificateFile\":\"ignored\"}]}," +
                    "\"xhttpSettings\":{\"path\":\"/down\"}}}");
                Equal("VLESS", service.Dispatch(new[] { "profile.inspect", split })[4]);
                var downloadProfile = XrayProfile.Parse(split);
                Equal("download.example", downloadProfile.DownloadHost);
                string runtime = downloadProfile.RuntimeConfig(IPAddress.Parse("192.0.2.6"), "cmxray-test", "Ethernet",
                    IPAddress.Parse("198.18.0.1"), 38065, "test-user", "test-token", IPAddress.Parse("192.0.2.7"));
                foreach (string field in new[] { "\"address\":\"192.0.2.7\"", "\"serverName\":\"download.example\"", "\"interface\":\"Ethernet\"" })
                    if (!runtime.Contains(field))
                        throw new Exception("XHTTP download must use the reserved endpoint and preserve its TLS name.");
                if (runtime.Contains("certificateFile"))
                    throw new Exception("Direct links must not be allowed to load TLS files into the service.");
                var endpoint = IPAddress.Parse("192.0.2.6");
                var address = IPAddress.Parse("198.18.0.1");
                foreach (string transport in new[] { "ws", "httpupgrade" })
                {
                    var profile = XrayProfile.Parse(links[0] + "&type=" + transport + "&sni=tls.example");
                    if (!profile.RuntimeConfig(endpoint, "cmxray-test", "Ethernet", address, 38065, "user", "token")
                        .Contains("\"host\":\"tls.example\""))
                        throw new Exception("HTTP transports must keep the original virtual host when the dial address is pinned.");
                }
                var grpc = XrayProfile.Parse(links[0].Replace("security=tls", "type=grpc"));
                if (!grpc.RuntimeConfig(endpoint, "cmxray-test", "Ethernet", address, 38065, "user", "token")
                    .Contains("\"authority\":\"vpn.example\""))
                    throw new Exception("Cleartext gRPC must keep the original authority when the dial address is pinned.");
                Reject(() => service.Dispatch(new[] { "profile.inspect", links[0] + "&ech=https%3A%2F%2Fresolver.example%2Fdns-query" }));
                Reject(() => service.Dispatch(new[] { "profile.inspect", "https://vpn.example/subscription" }));
                var draft = new RoutingDirections("fallback", new[]
                {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test"),
                    new RoutingDirection("sites", "Сайты", true, ids[0], "sites.test"),
                    new RoutingDirection("fallback", "Личный", true, ids[2], "")
                });
                service.Dispatch(draft.Fields("directions.apply.v2"));
                service = new RoutingController(catalog, run);
                var settings = RoutingDirections.Parse(service.Dispatch(new[] { "directions.get.v2" }), id => id);
                Equal(ids[0], settings.Classify("sites.test"));
                Equal("work.ovpn", settings.Classify("work.test"));
                Equal(ids[2], settings.Classify("other.test"));
                foreach (string id in ids)
                {
                    string[] details = service.Dispatch(new[] { "profile.details", id });
                    Equal("vpn.example:443", details[5]);
                    if (details.Any(field => field.Contains("test-secret") || field.Contains(uuid)) ||
                        service.Dispatch(new[] { "profiles" }).Contains(id))
                        throw new Exception("Xray credentials stay in the service and profiles stay out of the legacy OpenVPN list.");
                }
            }
            finally
            {
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
                foreach (string id in ids)
                    service.Dispatch(new[] { "profile.delete", id });
            }
        }

        private static string AmneziaLink(string json)
        {
            byte[] data = Encoding.UTF8.GetBytes(json);
            using (var buffer = new MemoryStream())
            {
                byte[] size = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(data.Length));
                buffer.Write(size, 0, size.Length);
                buffer.WriteByte(0x78);
                buffer.WriteByte(0x9c);
                using (var compressed = new DeflateStream(buffer, CompressionMode.Compress, true))
                    compressed.Write(data, 0, data.Length);
                uint a = 1, b = 0;
                foreach (byte value in data)
                {
                    a = (a + value) % 65521;
                    b = (b + a) % 65521;
                }
                byte[] checksum = BitConverter.GetBytes(IPAddress.HostToNetworkOrder((int)((b << 16) | a)));
                buffer.Write(checksum, 0, checksum.Length);
                return "vpn://" + Convert.ToBase64String(buffer.ToArray()).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            }
        }

        private static TrafficConnection Connection(int pid, string local, string remote, int port)
        {
            return new TrafficConnection { Pid = pid, Local = IPAddress.Parse(local), Remote = IPAddress.Parse(remote), Port = port };
        }

        private static TrafficMonitor FakeTraffic(List<string> asked)
        {
            var adapters = new[]
            {
                new TrafficAdapter { Name = "Ethernet", Addresses = new[] { IPAddress.Parse("192.168.1.5") },
                    Supports = family => family == NetworkInterfaceComponent.IPv4, IPv4Index = () => 5 },
                new TrafficAdapter { Tunnel = true, Addresses = new[] { IPAddress.Parse("10.8.0.2") },
                    Supports = family => family == NetworkInterfaceComponent.IPv4, IPv4Index = () => 20 },
                new TrafficAdapter { Tunnel = true, Addresses = new[] { IPAddress.Parse("fd00::2") },
                    Supports = family => family == NetworkInterfaceComponent.IPv6, IPv6Index = () => 40,
                    IPv4Index = () => { throw new Exception("IPv6-only adapter has no IPv4 properties."); } },
                new TrafficAdapter { Name = "Другой VPN", Tunnel = true,
                    Addresses = new[] { IPAddress.Parse("10.9.0.2"), IPAddress.Parse("fd00::3") },
                    Supports = family => true, IPv4Index = () => 30, IPv6Index = () => 30 }
            };
            return new TrafficMonitor(
                pid => pid == 4 ? new TrafficOwner { App = "System", System = true } :
                    new TrafficOwner { App = "Safari", Path = @"C:\Program Files\Safari\safari.exe" },
                () => adapters,
                (address, found) =>
                {
                    asked.Add(address.ToString());
                    if (address.ToString() == "142.250.1.1")
                        found("lhr25s.1e100.net");
                },
                7);
        }

        private static TrafficRoutes Routes(bool ready, params uint[] tunnels)
        {
            return new TrafficRoutes
            {
                Tunnels = tunnels.ToDictionary(index => index, index => index == 20 ? "Работа" : "Дом"),
                Direct = 5,
                Ready = ready,
                Name = address => address.ToString() == "17.253.144.10" ? "apple.com" :
                    address.ToString() == "2001:db8::9" ? "private-v6.example" : null
            };
        }

        // Thirteen fields an entry: id, time, pid, app, path, system, component, address, port,
        // name, its source, route, early.
        private static string[][] TrafficRows(string[] fields)
        {
            Equal("0", (fields.Length % 13).ToString());
            return Enumerable.Range(0, fields.Length / 13).Select(row => fields.Skip(row * 13).Take(13).ToArray()).ToArray();
        }

        private static SystemTraffic.TcpTable TcpTables(byte[] ipv4, byte[] ipv6)
        {
            return delegate(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved)
            {
                if (tableClass != 5 || (family != 2 && family != 23))
                    throw new Exception("Expected a TCP table with owners.");
                byte[] bytes = family == 2 ? ipv4 : ipv6;
                if (bytes == null)
                    return 50;
                if (table == IntPtr.Zero || size < bytes.Length)
                {
                    size = bytes.Length;
                    return 122;
                }
                Marshal.Copy(bytes, 0, table, bytes.Length);
                return 0;
            };
        }

        private static readonly byte[] Tcp4Sample = {
            1,0,0,0,
            5,0,0,0, 192,168,1,5, 192,1,0,0, 192,0,2,8, 1,187,0,0, 100,0,0,0
        };

        private static readonly byte[] Tcp6Sample = {
            1,0,0,0,
            0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2, 0,0,0,0, 192,2,0,0,
            0x20,1,0xd,0xb8,0,0,0,0,0,0,0,0,0,0,0,9, 0,0,0,0, 32,251,0,0,
            3,0,0,0, 45,1,0,0
        };

        private static void RecordsBothTcpTables()
        {
            // MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID have different field orders.
            var ipv6 = Tcp6Sample;
            var sample = SystemTraffic.Connections(TcpTables(Tcp4Sample, ipv6)).Rows;
            var monitor = FakeTraffic(new List<string>());
            monitor.Record(sample, Routes(true, 20, 40), DateTime.UtcNow);
            var rows = TrafficRows(monitor.Fields());
            Equal("2", rows.Length.ToString());
            Equal("100|Safari|443|Напрямую (Ethernet)", DescribeTraffic(rows.Single(row => row[7] == "192.0.2.8")));
            Equal("301|Safari|8443|Дом", DescribeTraffic(rows.Single(row => row[7] == "2001:db8::9")));
            Equal("2001:db8::9", SystemTraffic.Connections(TcpTables(null, ipv6)).Rows.Single().Remote.ToString());
            Equal("192.0.2.8", SystemTraffic.Connections(TcpTables(Tcp4Sample, null)).Rows.Single().Remote.ToString());

            var routes = Routes(true, 20, 40);
            routes.DnsInterface = ip => 5;
            var epoch = monitor.RecordingEpoch;
            monitor.Pause();
            monitor.Clear();
            var snapshot = SystemTraffic.Connections(TcpTables(Tcp4Sample, ipv6));
            var own = Connection(7, "192.168.1.5", "192.0.2.9", 53);
            own.Established = true;
            snapshot.Rows.Add(own);
            var summary = monitor.Sample(snapshot, routes, DateTime.UtcNow, new TcpStatistics(), epoch);
            Equal("0", monitor.Count.ToString());
            if (!summary.Any(line => line.Contains("interface=5 connections=1 unique=1 dnsOther=0 dnsUnknown=0")))
                throw new Exception("Direct TCP and its DNS used the same adapter.");
        }

        private static void CountsObservedConnectionsByInterface()
        {
            string folder = Path.Combine(Path.GetTempPath(), "commutator-counts-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            var asked = new List<string>();
            var network = new FakeRouting { Physical = 5 };
            var v4 = (byte[])Tcp4Sample.Clone();
            IPAddress.Parse("10.8.0.2").GetAddressBytes().CopyTo(v4, 8);
            var parallel = (byte[])v4.Clone();
            parallel[13]++;
            var v6 = (byte[])Tcp6Sample.Clone();
            var sample = new TcpSample();
            SplitRoutingSession session = null;
            var service = new RoutingController(folder, async (updates, stop, status) =>
            {
                session = new SplitRoutingSession(folder, new IPv4Route { InterfaceIndex = 5 },
                    new IPv6Gateway(IPAddress.Parse("fe80::1")), new[] { IPAddress.Parse("192.0.2.53") },
                    updates.Diagnostics, network, socketQuery: (ip, index, request, tcp, cancel, progress) =>
                        Task.FromResult(AnswerA(request, "192.0.2.8")));
                updates.BeginSession(session);
                try
                {
                    session.Configure(updates.Current, new Dictionary<string, DnsUpstream> {
                        { updates.Current.Items[0].Profile, new DnsUpstream(20) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.53") } } },
                        { updates.Current.Items[1].Profile, new DnsUpstream(40) { Connected = true, AdapterDns = new[] { IPAddress.Parse("198.51.100.54") } } }
                    });
                    updates.Applied = updates.Current;
                    updates.InitialPolicy.TrySetResult(true);
                    await Task.Delay(Timeout.Infinite, stop);
                }
                finally { updates.EndSession(); }
            }, traffic: FakeTraffic(asked), trafficSample: () => sample, bootId: () => "one",
                networkIdentity: () => "ethernet", setGuard: network.SetGuard);
            Func<string[]> report = () => service.Dispatch(new[] { "directions.diagnostic-report" });
            Action<string> expect = fields =>
            {
                if (!report().Any(line => line.Contains("TcpStats " + fields)))
                    throw new Exception("Missing TCP counts: " + fields + " in " +
                        string.Join("|", report().Where(line => line.Contains("TcpStats"))));
            };
            try
            {
                foreach (string profile in new[] { "work.ovpn", "other.ovpn" })
                    File.WriteAllText(Path.Combine(folder, profile), "");
                service.Dispatch(new[] { "directions.apply.v2", "personal",
                    "work", "Работа", "1", "work.ovpn", "1", "192.0.2.8/32",
                    "personal", "Личный", "1", "other.ovpn", "1", "",
                    "direct", "Напрямую", "1", "direct", "1", RoutingTrial.Direct });
                if (!service.StartSavedDirections(Alice).GetAwaiter().GetResult()) throw new Exception("Start failed.");
                Action<string> answer = host => Equal("0", (session.Forwarder.Resolve(DnsQuestion.AddressQuery(host),
                    false, CancellationToken.None)[3] & 15).ToString());
                answer("secret.test");
                var both = SystemTraffic.Connections(TcpTables(v4, v6));
                both.Rows.AddRange(SystemTraffic.Connections(TcpTables(parallel, v6)).Rows);
                sample = both;
                service.SampleTraffic();
                sample = SystemTraffic.Connections(TcpTables(null, v6));
                service.SampleTraffic();
                sample = both;
                service.SampleTraffic();
                expect("interface=20 connections=2 unique=1 dnsOther=2 dnsUnknown=0");
                expect("interface=40 connections=0 unique=0 dnsOther=0 dnsUnknown=0");
                sample = new TcpSample();
                service.SampleTraffic();
                answer("shared.test");
                v6[52] = 5;
                sample = SystemTraffic.Connections(TcpTables(v4, v6));
                sample.Rows.AddRange(SystemTraffic.Connections(TcpTables(null, v6)).Rows);
                service.SampleTraffic();
                expect("interface=20 connections=3 unique=1 dnsOther=2 dnsUnknown=1");
                expect("interface=40 connections=1 unique=1 dnsOther=0 dnsUnknown=1");
                Equal("traffic|0", string.Join("|", service.Dispatch(new[] { "traffic.status" })));
                if (asked.Count != 0 || report().Any(line => line.Contains(".test") || line.Contains("192.0.2.8") ||
                    line.Contains("2001:db8::9") || line.Contains("Safari")))
                    throw new Exception("Counting TCP must not record traffic or request PTR names.");
                service.Dispatch(new[] { "directions.stop" });
                WaitUntil(() => service.Dispatch(new[] { "directions.status" })[0] == "off");
                sample = new TcpSample();
                service.StartSavedDirections(Alice).GetAwaiter().GetResult();
                service.SampleTraffic();
                expect("interface=20 connections=0 unique=0 dnsOther=0 dnsUnknown=0");
            }
            finally
            {
                service.Dispatch(new[] { "directions.stop" });
                service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(folder, true);
            }
        }

        private static string DescribeTraffic(string[] row)
        {
            return String.Join("|", row[2], row[3], row[8], row[11]);
        }

        private static void SkipsLocalAndDuplicateTraffic()
        {
            byte[] ipv6;
            using (var buffer = new MemoryStream())
            using (var table = new BinaryWriter(buffer))
            {
                var peers = new[] { "::ffff:192.0.2.8", "::ffff:127.0.0.1", "::", "::1", "fe80::1", "fd00::2", "fd00::3", "2001:db8::1" };
                table.Write(peers.Length);
                foreach (string peer in peers)
                {
                    var remote = IPAddress.Parse(peer);
                    table.Write(IPAddress.Parse(remote.IsIPv4MappedToIPv6 ? "::ffff:192.168.1.5" : "fd00::2").GetAddressBytes());
                    table.Write(0);
                    table.Write(0x01c0);
                    table.Write(remote.GetAddressBytes());
                    table.Write(0);
                    table.Write(0xbb01);
                    table.Write(peer == "2001:db8::1" ? 2 : 5);
                    table.Write(100);
                }
                ipv6 = buffer.ToArray();
            }
            var asked = new List<string>();
            var monitor = FakeTraffic(asked);
            var sample = SystemTraffic.Connections(TcpTables(Tcp4Sample, ipv6)).Rows;
            monitor.Record(sample, Routes(true), DateTime.UtcNow);
            Equal("192.0.2.8", String.Join("|", TrafficRows(monitor.Fields()).Select(row => row[7])));
            Equal("192.0.2.8", String.Join("|", asked));
        }

        private static void RecordsConnectionsWithTheirRoutes()
        {
            var asked = new List<string>();
            var monitor = FakeTraffic(asked);
            var start = new DateTime(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);
            // Before any tunnel is up: a direct connection was opened before VPN could take it.
            monitor.Record(new[]
            {
                Connection(100, "10.8.0.2", "17.253.144.10", 443),
                Connection(100, "192.168.1.5", "142.250.1.1", 443),
                Connection(4, "10.9.0.2", "149.154.167.50", 443),
                Connection(7, "10.7.0.2", "1.1.1.1", 853)
            }, Routes(false, 20), start);
            var rows = TrafficRows(monitor.Fields());
            Equal(4.ToString(), rows.Length.ToString());
            Func<string, string[]> row = address => rows.Single(fields => fields[7] == address);
            Equal("Safari|C:\\Program Files\\Safari\\safari.exe|0|0|apple.com|dns|Работа|",
                string.Join("|", row("17.253.144.10").Skip(3).Take(3).Concat(row("17.253.144.10").Skip(6).Take(1))
                    .Concat(row("17.253.144.10").Skip(9))));
            Equal("Напрямую (Ethernet)|before_tunnel", row("142.250.1.1")[11] + "|" + row("142.250.1.1")[12]);
            Equal("lhr25s.1e100.net|reverse", row("142.250.1.1")[9] + "|" + row("142.250.1.1")[10]);
            Equal("System|1|Чужой туннель (Другой VPN)|", row("149.154.167.50")[3] + "|" + row("149.154.167.50")[5] + "|" +
                row("149.154.167.50")[11] + "|" + row("149.154.167.50")[12]);
            Equal("1|Закрытый интерфейс (10.7.0.2)|||", row("1.1.1.1")[6] + "|" + row("1.1.1.1")[11] + "|" +
                row("1.1.1.1")[9] + "|" + row("1.1.1.1")[10] + "|" + row("1.1.1.1")[12]);
            Equal(new DateTimeOffset(start).ToUnixTimeMilliseconds().ToString(), row("1.1.1.1")[1]);
            if (asked.Contains("17.253.144.10"))
                throw new Exception("A name the service's DNS gave needs no reverse lookup.");

            // The same connections are news only after five quiet minutes; a new one after the
            // tunnel came up is no longer early, and another program's tunnel becomes ours once
            // the session names it.
            monitor.Record(new[]
            {
                Connection(100, "10.8.0.2", "17.253.144.10", 443),
                Connection(100, "192.168.1.5", "93.184.216.34", 80)
            }, Routes(true, 20, 30), start.AddSeconds(2));
            rows = TrafficRows(monitor.Fields());
            Equal("5", rows.Length.ToString());
            Equal("93.184.216.34|", rows[0][7] + "|" + rows[0][12]);
            Equal("Дом", row("149.154.167.50")[11]);
            monitor.Record(new[] { Connection(100, "10.8.0.2", "17.253.144.10", 443) }, Routes(true, 20), start.AddMinutes(8));
            Equal("6", TrafficRows(monitor.Fields()).Length.ToString());

            // Recording paused and resumed: what is open then was open before recording.
            monitor.Pause();
            monitor.Record(new[] { Connection(100, "192.168.1.5", "8.8.4.4", 443) }, Routes(true, 20), start.AddMinutes(9));
            Equal("before_recording", TrafficRows(monitor.Fields())[0][12]);

            // Capped, newest first.
            monitor.Record(Enumerable.Range(0, SystemTraffic.HistoryLimit + 50).Select(port =>
                Connection(100, "10.8.0.2", "10.0.0.1", port + 1)).ToArray(), Routes(true, 20), start.AddMinutes(10));
            Equal(SystemTraffic.HistoryLimit.ToString(), monitor.Count.ToString());
            monitor.Clear();
            Equal("0", monitor.Count.ToString());
        }

        private static void CheckTrafficPrivacy(RoutingController service, string catalog)
        {
            string[] sensitive = { "17.253.144.10", "apple.com", "Safari", "2001:db8::9", "private-v6.example" };
            if (service.Dispatch(new[] { "directions.diagnostic-report" }).Any(line => sensitive.Any(line.Contains)))
                throw new Exception("The diagnostic report included recorded traffic.");
            if (Directory.GetFiles(catalog, "*", SearchOption.AllDirectories).Any(path => sensitive.Any(File.ReadAllText(path).Contains)))
                throw new Exception("Recorded traffic reached the disk.");
        }

        private static void KeepsTrafficInMemoryAndOutOfTheReport(string catalog)
        {
            var asked = new List<string>();
            var monitor = FakeTraffic(asked);
            var service = new RoutingController(catalog, (updates, stop, status) => Task.FromResult(0), null,
                monitor, () => new TcpSample { Rows = { Connection(100, "10.8.0.2", "17.253.144.10", 443) } });
            try
            {
                Equal("traffic|0", string.Join("|", service.Dispatch(new[] { "traffic.status" })));
                Reject(() => service.Dispatch(new[] { "traffic.watch", "yes" }));
                Equal("traffic|1", string.Join("|", service.Dispatch(new[] { "traffic.watch", "1" })));
                // Kept across a restart of the service, as watchTraffic on the Mac.
                Equal("traffic|1", string.Join("|", new RoutingController(catalog, (updates, stop, status) => Task.FromResult(0), null,
                    FakeTraffic(asked)).Dispatch(new[] { "traffic.status" })));
                // Routing off: nothing is recorded.
                service.SampleTraffic();
                Equal("0", monitor.Count.ToString());

                monitor.Record(new[] {
                    Connection(100, "10.8.0.2", "17.253.144.10", 443),
                    Connection(301, "fd00::2", "2001:db8::9", 8443)
                }, Routes(true, 20, 40), DateTime.UtcNow);
                var recorded = TrafficRows(service.Dispatch(new[] { "traffic.status" }).Skip(2).ToArray());
                Equal("17.253.144.10|apple.com|Работа", recorded[0][7] + "|" + recorded[0][9] + "|" + recorded[0][11]);
                Equal("2001:db8::9|private-v6.example|Дом", recorded[1][7] + "|" + recorded[1][9] + "|" + recorded[1][11]);
                CheckTrafficPrivacy(service, catalog);
                Equal("traffic|1", string.Join("|", service.Dispatch(new[] { "traffic.clear" })));
                Equal("traffic|0", string.Join("|", service.Dispatch(new[] { "traffic.watch", "0" })));
                CheckTrafficPrivacy(service, catalog);
                if (File.Exists(Path.Combine(catalog, "traffic-watch")))
                    throw new Exception("Recording stayed on after it was switched off.");

                // «Добавить в направление» from «Трафик» takes an address as well as a site.
                var saved = RoutingDirections.Parse(service.Dispatch(new[] { "directions.get.v2" }), id => id);
                string target = saved.Items.First(item => item.Id != saved.Fallback).Id;
                Equal("17.253.144.10", service.Dispatch(new[] { "directions.add-site-rule.v2", target, " 17.253.144.10 " })[0]);
                Equal("17.253.144.10", service.Dispatch(new[] { "directions.add-site-rule.v2", target, "17.253.144.10" })[0]);
                var work = RoutingDirections.Parse(service.Dispatch(new[] { "directions.get.v2" }), id => id).Items.Single(item => item.Id == target);
                Equal("1", work.RuleText.Split('\n').Count(line => line == "17.253.144.10").ToString());
            }
            finally
            {
                service.Dispatch(new[] { "traffic.watch", "0" });
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
            }
        }

        private static void ReportsRecordedTrafficToTheWindow()
        {
            var sent = new List<string>();
            var client = new DesktopClient(fields =>
            {
                sent.Add(string.Join("|", fields));
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status": return new[] { "active", "VPN включён", "Connected", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles" };
                    case "traffic.status":
                    case "traffic.watch":
                    case "traffic.clear":
                        return new[] { "traffic", "1", "id1", "1796810400000", System.Diagnostics.Process.GetCurrentProcess().Id.ToString(),
                            "Safari", "C:\\safari.exe", "0", "0", "17.253.144.10", "443", "apple.com", "dns", "Напрямую (Ethernet)", "" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => null);
            var json = new JavaScriptSerializer();
            var state = (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(client.Reply("{\"op\":\"poll\"}"))["state"];
            Equal("True|0", state["traffic_supported"] + "|" + ((System.Collections.ArrayList)state["traffic"]).Count);
            // «Версия» in «Общие».
            Equal(typeof(DesktopClient).Assembly.GetName().Version.ToString(3), state["version"].ToString());
            if (sent.Any(line => line.StartsWith("traffic.", StringComparison.Ordinal)))
                throw new Exception("Traffic was asked while it was not shown.");
            state = (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(
                client.Reply("{\"op\":\"poll\",\"view_traffic\":true}"))["state"];
            Equal("True", state["watching_traffic"].ToString());
            var entry = (Dictionary<string, object>)((System.Collections.ArrayList)state["traffic"])[0];
            Equal("id1|Safari|Safari|tcp|apple.com|dns|True|False", string.Join("|", entry["id"], entry["app"], entry["process"],
                entry["proto"], entry["name"], entry["name_source"], entry["own_check"], entry["component"]));
            Equal("1796810400", entry["stamp"].ToString());
            client.Reply("{\"op\":\"set_traffic\",\"enabled\":false}");
            Equal("traffic.watch|0", sent.Last(line => line.StartsWith("traffic.watch", StringComparison.Ordinal)));
            client.Reply("{\"op\":\"clear_traffic\"}");
            Equal("traffic.clear", sent.Last(line => line.StartsWith("traffic.", StringComparison.Ordinal)));
        }

        private static void ReportsDiagnosticStateWithoutPrivateNames(string catalog)
        {
            var service = new RoutingController(catalog, async (updates, stop, status) =>
            {
                updates.Diagnostics.Record(DnsFailure.NoResolvers, 17);
                updates.Applied = updates.Current;
                updates.Health = new Dictionary<string, DirectionHealth> { { "personal", DirectionHealth.Ready } };
                status("private-server.example 198.51.100.8 sample-password", new[] { "personal", "private-site.example" });
                await Task.Delay(Timeout.Infinite, stop);
            });
            service.Dispatch(new[] { "start", "personal.ovpn", "", "", "" });
            try
            {
                WaitUntil(() => service.Dispatch(new[] { "status" })[1].StartsWith("private-server.example", StringComparison.Ordinal));
                var report = service.Dispatch(new[] { "directions.diagnostic-report" });
                Equal("diagnostic-report", report[0]);
                if (!report.Any(line => line.Contains("Маршрутизация: подключена") && line.Contains("«Личный» (OpenVPN): подключён")) ||
                    !report.Any(line => line.Contains("NoResolvers interface=17 code=0")))
                    throw new Exception("The diagnostic report omitted the engine or a DNS event.");
                if (report.Any(line => line.Contains(".example") || line.Contains("198.51.100.8") ||
                    line.Contains("sample-password") || line.Contains("personal.ovpn")))
                    throw new Exception("The diagnostic report exposed private configuration.");
                if (!System.Text.RegularExpressions.Regex.IsMatch(report[1], @"^\d+\.\d+\.\d+$"))
                    throw new Exception("The report starts with the service's version: " + report[1]);
                // The runner here has no routing session, so there is no resolver to ask.
                Equal("dns-check|Проверка DNS: маршрутизация не подключена.",
                    string.Join("|", service.Dispatch(new[] { "directions.dns-check" })));
                var window = service.Dispatch(new[] { "directions.desktop-status" });
                Equal("Connected", window[2]);
                Equal("Ready", window[6]);
            }
            finally
            {
                service.BeginShutdown().GetAwaiter().GetResult();
            }
        }

        // A DNS answer to one query: its question and one A record, as a resolver gives it.
        private static byte[] AnswerA(byte[] query, string address)
        {
            int end = 12;
            while (query[end] != 0)
                end += query[end] + 1;
            end += 5;
            var answer = new List<byte>(query.Take(end));
            answer[2] = 0x81;
            answer[3] = 0x80;
            answer[6] = 0;
            answer[7] = 1;
            answer[8] = answer[9] = answer[10] = answer[11] = 0;
            answer.AddRange(new byte[] { 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 });
            answer.AddRange(IPAddress.Parse(address).GetAddressBytes());
            return answer.ToArray();
        }

        private static void ChecksEachDirectionThroughItsOwnResolver(string catalog)
        {
            var system = new FakeRouting { Physical = 7 };
            string folder = Path.Combine(catalog, "connection-check");
            Directory.CreateDirectory(folder);
            var gateway = new IPv4Route { InterfaceIndex = 7, NextHop = BitConverter.ToUInt32(IPAddress.Parse("192.168.1.1").GetAddressBytes(), 0) };
            // No network DNS here: the direct way has nobody to ask, so its check says so.
            var session = new SplitRoutingSession(folder, gateway, new IPv6Gateway(null), Array.Empty<IPAddress>(), new DnsDiagnostics(), system);
            session.InstallProtection();
            try { CheckEachDirection(session); }
            finally { Directory.Delete(folder, true); }
        }

        private static void CheckEachDirection(SplitRoutingSession session)
        {
            int asked = 0;
            var work = new DnsUpstream(11)
            {
                Connected = true,
                TunnelResolvers = new[] { new DnsServer(IPAddress.Parse("10.8.0.1"), 11, (server, query, stop) =>
                {
                    Interlocked.Increment(ref asked);
                    return AnswerA(query, "192.0.2.10");
                }) }
            };
            var home = new DnsUpstream(12)
            {
                Connected = true,
                TunnelResolvers = new[] { new DnsServer(IPAddress.Parse("10.9.0.1"), 12, (server, query, stop) =>
                {
                    throw new IOException("The test resolver does not answer.");
                }) }
            };
            var tunnels = new Dictionary<string, DnsUpstream> { { "work.ovpn", work }, { "home.ovpn", home }, { "office.ovpn", new DnsUpstream(13) } };
            var settings = new RoutingDirections("home", new[]
            {
                new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test"),
                new RoutingDirection("direct", "Напрямую", true, "direct", "direct.test"),
                new RoutingDirection("office", "Офис", true, "office.ovpn", "office.test"),
                new RoutingDirection("soft", "Мягкий", true, "office.ovpn", "soft.test", blockWhenDown: false),
                new RoutingDirection("home", "Дом", true, "home.ovpn", "")
            });
            session.Configure(settings, tunnels);
            Func<string, string> check = id => session.CheckConnection(settings.Items.First(item => item.Id == id), CancellationToken.None);

            Equal("VPN подключён · DNS VPN отвечает.", check("work"));
            Equal("1", asked.ToString());
            Equal("VPN подключён · DNS VPN не ответил на тестовый запрос.", check("home"));
            Equal("VPN недоступен. Трафик заблокирован.", check("office"));
            Equal("VPN недоступен, используется прямой выход · DNS обычной сети не ответил на тестовый запрос.", check("soft"));
            Equal("Прямой выход · DNS обычной сети не ответил на тестовый запрос.", check("direct"));
            // A resolver busy with the user's own queries is not reported as down.
            for (int i = 0; i < DnsUpstream.ConcurrentQueries; i++)
                work.Requests.Wait(0);
            try { Equal("VPN подключён · DNS VPN обрабатывает другие запросы. Повторите проверку.", check("work")); }
            finally { work.Requests.Release(DnsUpstream.ConcurrentQueries); }
            Equal("1", asked.ToString());
            using (var stopped = new CancellationTokenSource())
            {
                stopped.Cancel();
                Equal("Маршрутизация сейчас меняется.", session.CheckConnection(settings.Items[0], stopped.Token));
            }
        }

        // A SOCKS5 door with a login, as Xray opens for the service's own checks.
        private sealed class SocksDoor : IDisposable
        {
            private readonly System.Net.Sockets.TcpListener listener =
                new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            public readonly string User = "probe", Password = "door-secret";
            public volatile string Answer = "HTTP/1.1 204 No Content\r\n\r\n";
            public int Requests;

            public SocksDoor()
            {
                listener.Start();
                Task.Run(() => Serve());
            }

            public int Port { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }

            private void Serve()
            {
                while (true)
                {
                    System.Net.Sockets.TcpClient client;
                    try { client = listener.AcceptTcpClient(); }
                    catch (System.Net.Sockets.SocketException) { return; }
                    catch (ObjectDisposedException) { return; }
                    catch (InvalidOperationException) { return; }
                    using (client)
                    using (var stream = client.GetStream())
                    {
                        try
                        {
                            Read(stream, 3);
                            stream.Write(new byte[] { 5, 2 }, 0, 2);
                            string user = Encoding.ASCII.GetString(Read(stream, Read(stream, 2)[1]));
                            string password = Encoding.ASCII.GetString(Read(stream, Read(stream, 1)[0]));
                            bool allowed = user == User && password == Password;
                            stream.Write(new byte[] { 1, (byte)(allowed ? 0 : 1) }, 0, 2);
                            if (!allowed)
                                continue;
                            var request = Read(stream, 5);
                            Read(stream, request[4] + 2);
                            stream.Write(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);
                            var http = new StringBuilder();
                            while (!http.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                                http.Append((char)Read(stream, 1)[0]);
                            Interlocked.Increment(ref Requests);
                            var reply = Encoding.ASCII.GetBytes(Answer);
                            stream.Write(reply, 0, reply.Length);
                        }
                        catch (IOException) { }
                    }
                }
            }

            private static byte[] Read(Stream stream, int count)
            {
                var buffer = new byte[count];
                for (int read = 0; read < count;)
                {
                    int got = stream.Read(buffer, read, count - read);
                    if (got == 0)
                        throw new IOException("The probe closed the connection.");
                    read += got;
                }
                return buffer;
            }

            public void Dispose() { listener.Stop(); }
        }

        private static void ChecksTheServerOnlyWhereTheEngineCan(string catalog)
        {
            var started = new TaskCompletionSource<RoutingUpdates>(TaskCreationOptions.RunContinuationsAsynchronously);
            var service = new RoutingController(catalog, async (updates, stop, status) =>
            {
                string folder = Path.Combine(catalog, "server-check");
                Directory.CreateDirectory(folder);
                var gateway = new IPv4Route { InterfaceIndex = 7, NextHop = BitConverter.ToUInt32(IPAddress.Parse("192.168.1.1").GetAddressBytes(), 0) };
                updates.BeginSession(new SplitRoutingSession(folder, gateway, new IPv6Gateway(null), Array.Empty<IPAddress>(), new DnsDiagnostics(),
                    new FakeRouting { Physical = 7 }));
                started.TrySetResult(updates);
                await Task.Delay(Timeout.Infinite, stop);
            });
            Equal("Маршрутизация ещё не подключена.", service.Dispatch(new[] { "directions.check-server", "personal" })[0]);
            service.Dispatch(new[] { "start", "personal.ovpn", "", "", "" });
            try
            {
                if (!started.Task.Wait(3000))
                    throw new TimeoutException("Routing did not start.");
                var updates = started.Task.Result;
                Equal("Направление выключено или недоступно.", service.Dispatch(new[] { "directions.check-connection", "work" })[0]);
                // OpenVPN, AmneziaWG and WireGuard have no server check of their own: only Xray answers one.
                Equal("Проверка сервера для этого направления пока недоступна.",
                    service.Dispatch(new[] { "directions.check-server", "personal" })[0]);
                string profile = updates.Current.Items.First(item => item.Id == "personal").Profile;
                using (var door = new SocksDoor())
                {
                    updates.XrayChecks = new Dictionary<string, XrayTunnel>(StringComparer.OrdinalIgnoreCase)
                    {
                        { profile, new XrayTunnel(door.Port, door.User, door.Password) }
                    };
                    Equal("Личный · Сервер Xray ответил.", service.Dispatch(new[] { "directions.check-server", "personal" })[0]);
                    door.Answer = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
                    Equal("Личный · Сервер Xray не ответил на тестовый запрос.",
                        service.Dispatch(new[] { "directions.check-server", "personal" })[0]);
                    Equal("2", door.Requests.ToString());
                    // A door the service did not open, or a wrong login, is no answer either.
                    updates.XrayChecks = new Dictionary<string, XrayTunnel>(StringComparer.OrdinalIgnoreCase)
                    {
                        { profile, new XrayTunnel(door.Port, door.User, "wrong") }
                    };
                    Equal("Личный · Сервер Xray не ответил на тестовый запрос.",
                        service.Dispatch(new[] { "directions.check-server", "personal" })[0]);
                    Equal("2", door.Requests.ToString());
                }
            }
            finally
            {
                service.BeginShutdown().GetAwaiter().GetResult();
                string folder = Path.Combine(catalog, "server-check");
                if (Directory.Exists(folder))
                    Directory.Delete(folder, true);
            }
        }

        private static void ReportsBothTunnelsAndRetriesCleanup(string catalog)
        {
            int retries = 0;
            string network = "before sleep";
            var baseline = new[] { new IPv4Route { InterfaceIndex = 7, NextHop = 0x0100000A, Metric1 = 25 } };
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
                    OpenVpnSession.VerifyCleanup(baseline, baseline, Array.Empty<RoutingTunnel>(), Array.Empty<IPv4Route>());
                    return Task.FromResult(0);
                });
            }, networkIdentity: () => network);
            var client = new DesktopClient(service.Dispatch, uri => null);
            var json = new JavaScriptSerializer();
            const string turnOff = "{\"op\":\"set_routing\",\"enabled\":false}";
            Equal("active", service.Dispatch(new[] { "start", "personal.ovpn", "work.ovpn", "Work.Test.", "Direct.Test" })[0]);
            WaitUntil(() => service.Dispatch(new[] { "status" })[1] == "Ready");
            var connected = service.Dispatch(new[] { "status" });
            Equal("Подключён", connected[2]);
            Equal("Подключён", connected[3]);
            Reject(() => service.Dispatch(new[] { "start", "personal.ovpn", "", "", "" }));
            network = null;
            service.NetworkChanged();
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "cleanup");
            Equal("Cleanup error", service.Dispatch(new[] { "status" })[1]);
            Reject(() => service.Dispatch(new[] { "start", "personal.ovpn", "", "", "" }));
            var snapshot = json.Deserialize<Dictionary<string, object>>(client.Reply("{\"op\":\"snapshot\"}"));
            var state = (Dictionary<string, object>)snapshot["state"];
            Equal("cleanup|True|True", string.Join("|", state["phase"], state["running"], state["can_toggle"]));

            Equal(null, (string)json.Deserialize<Dictionary<string, object>>(client.Reply(turnOff))["error"]);
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] != "stopping");
            Equal("cleanup", service.Dispatch(new[] { "status" })[0]);
            Equal("Still busy", service.Dispatch(new[] { "status" })[1]);
            Equal(null, (string)json.Deserialize<Dictionary<string, object>>(client.Reply(turnOff))["error"]);
            WaitUntil(() => service.Dispatch(new[] { "status" })[0] == "off");
            Equal("2", retries.ToString());

            network = "after wake";
            service.NetworkChanged();
            Equal("off", service.Dispatch(new[] { "status" })[0]);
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
            var nobody = new SecurityIdentifier[0];
            using (var stop = new CancellationTokenSource())
            {
                var server = RoutingPipe.ListenAsync(RoutingPipe.Create(pipeName, denied, nobody), () => nobody, service, stop.Token);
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

            SecurityIdentifier user;
            using (var identity = WindowsIdentity.GetCurrent())
                user = identity.User;
            // The token does not contain the pipe's operator group SID, as after a fresh install.
            var members = new[] { user };
            var currentMembers = members;
            using (var stop = new CancellationTokenSource())
            {
                var pipe = RoutingPipe.Create(pipeName, denied, members);
                // The service creates its pipe before restoring the network. A polling
                // client can time out and close it before the first accept.
                using (var early = new NamedPipeClientStream(".", pipeName, RoutingPipe.ClientRights,
                    PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None))
                    early.Connect(1500);
                var server = RoutingPipe.ListenAsync(pipe,
                    () => Volatile.Read(ref currentMembers), service, stop.Token);
                try
                {
                    var initial = await RoutingPipe.SendAsync(pipeName, handle => true, "status");
                    Equal("off", initial[0]);
                    try
                    {
                        await RoutingPipe.SendAsync(pipeName, handle => true, "routing.launch-at-login", "1", Alice.Value);
                        throw new InvalidOperationException("The pipe accepted an operator identity from the client.");
                    }
                    catch (OpenVpnSessionException) { }
                    Volatile.Write(ref currentMembers, nobody);
                    try
                    {
                        await RoutingPipe.SendAsync(pipeName, handle => true, "routing.launch-at-login", "1");
                        throw new InvalidOperationException("A revoked operator changed launch preferences.");
                    }
                    catch (UnauthorizedAccessException) { }
                    try
                    {
                        await RoutingPipe.SendAsync(pipeName, handle => true, "status");
                        throw new InvalidOperationException("Pipe accepted a removed operator.");
                    }
                    catch (UnauthorizedAccessException) { }
                    // Recorded connections are the operators' alone.
                    try
                    {
                        await RoutingPipe.SendAsync(pipeName, handle => true, "traffic.status");
                        throw new InvalidOperationException("Pipe gave traffic to a removed operator.");
                    }
                    catch (UnauthorizedAccessException) { }
                    Volatile.Write(ref currentMembers, members);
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

        private static string Refusal(Action action)
        {
            try { action(); }
            catch (OpenVpnSessionException error) { return error.Message; }
            throw new InvalidOperationException("The service accepted an invalid command.");
        }

        private static void Reject(Action action)
        {
            try { action(); }
            catch (OpenVpnSessionException) { return; }
            throw new InvalidOperationException("The service accepted an invalid command.");
        }

        private static void Equal(string expected, FilterPermission actual)
        {
            Equal(expected, actual.ToString());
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
