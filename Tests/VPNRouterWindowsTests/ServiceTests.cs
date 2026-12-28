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
using EngineMonitor = Commutator.SplitRoutingSession.EngineMonitor;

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
            if (args.SequenceEqual(new[] { "--check-dns-deadline" }))
            {
                ChecksDnsDeadline();
                Console.WriteLine("OK: independent TXT probes share the deadline on loopback.");
                return 0;
            }
            if (args.SequenceEqual(new[] { "--check-independent" }))
            {
                CheckMihomoMonitor();
                CheckIndependent();
                return 0;
            }
#if MIHOMO_TEST
            if (args.SequenceEqual(new[] { "--check-stock-cache" }))
            {
                CheckStockCache(80);
                return 0;
            }
            if (args.SequenceEqual(new[] { "--check-mihomo-guard" }) || args.SequenceEqual(new[] { "--check-mihomo" }))
            {
                WcmBadStateTrackingTests.Run();
                CheckMihomoGuard();
                CheckMihomoTransitions();
                if (args[0] == "--check-mihomo")
                {
                    CheckStockCache(3);
                    ChecksFixedOrderAndSavedDirections(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")));
                    Console.WriteLine("OK: all six fixed route orders preserve assignments and the active plan.");
                    CheckUnifiedMihomoPlan();
                }
                Console.WriteLine("Mihomo tests passed.");
                return 0;
            }
#endif
            if (args.SequenceEqual(new[] { "--check-initial-dns" }))
            {
                OpensWithoutInitialDnsProbe();
                Console.WriteLine("OK: local admission without an external DNS probe.");
                return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-traffic" }))
            {
                RecordsBothTcpTables();
                CountsMihomoFlowsByExit();
                SkipsLocalAndDuplicateTraffic();
                RecordsConnectionsWithTheirRoutes();
                string trafficCatalog = Path.Combine(Path.GetTempPath(), "commutator-traffic-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(trafficCatalog);
                try { KeepsTrafficInMemoryAndOutOfTheReport(trafficCatalog); }
                finally { Directory.Delete(trafficCatalog, true); }
                ReportsRecordedTrafficToTheWindow();
                Console.WriteLine("OK: Mihomo counts TCP and UDP by exit and keeps recorded traffic out of the log and off disk.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-diagnostics" }))
            {
                ExplainsRejectedNetworkRule();
                ChecksImplicitExitWhileRouteIsPending();
                ChecksDirectExitWithoutIPv6();
                ChecksFailedGatewayLookup();
                ChecksUnrelatedExpiry();
                ChecksDirectIPv6Policy(true);
                ChecksDirectIPv6Policy(false);
                ChecksProbeAttribution();
                ChecksLastDnsFailure();
                ChecksConcurrentAliases();
                SeparatesDnsExchanges();
                RejectsStaleSharedAnswers();
                AbsorbsDistinctDnsBurst();
                BoundsInFlightAliasReservations();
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
                OpensWithoutInitialDnsProbe();
                WaitsForInitialTunnels(true);
                WaitsForInitialTunnels(false);
                ChecksTapAndEndpointBeforeAdmission();
                RejectsObsoleteOrCancelledAdmission();
                RejectsReusedTunBeforeAdmission();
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
                WcmBadStateTrackingTests.Run();
                RestartsAfterInteractiveOpenVpnOutlivesService();
                ChecksWakeStability();
                ChecksResumeProbe();
                ChecksSelectiveResume();
                ChecksDnsLifetime();
                CheckIndependentSleep();
                CheckLiveMihomoRecovery();
                ChecksInterruptedDnsInstallation();
                ChecksDnsHandoff();
                ChecksStartNetwork();
                ChecksPrivateAdapterStartup();
                RestoresOnlyOwnedTapDns();
                RejectsUnconfirmedEndpointRoutes();
                foreach (WireGuardWake trial in Enum.GetValues(typeof(WireGuardWake)))
                    WaitsForWireGuardAfterSleep(trial);
                foreach (string address in new[] { "203.0.113.42", "2001:db8::42" })
                    ProtectsNetworkHandoff(IPAddress.Parse(address));
                CheckMihomoCrash();
                ProtectsServiceRestart();
                CheckMihomoTransitions();
                CheckMihomoEndpointRetry();
                KeepsWorkingTunnelAcrossOutages();
                KeepsStartedTunnelsDuringDnsRetry();
                SharesMihomoEndpointRetries();
                Console.WriteLine("OK: protected paths survive network changes and wake.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-packets" }))
            {
                CheckTunCapture();
                LeakProtection.CheckMihomoFilters();
                CheckOpenVpnPaths();
                ChecksPacketPaths();
                ChecksUdpPeers();
                ChecksPacketHandoff();
                ChecksNetworkHandoff();
                ChecksGatewayHandoff();
                ChecksRemovedSiteNetwork();
                ChecksPacketExceptions();
                Console.WriteLine("OK: Mihomo IPv4 TUN and engine paths, IPv6 guard, TCP, UDP and QUIC.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-dns-isolation" }))
            {
                ChecksSharedResolverIsolation();
                RequiresExplicitTunnelDns();
                ChecksClientDnsIsolation();
                Console.WriteLine("OK: protected DNS stays on its tunnel or fails closed.");
                if (args.Length != 0) return 0;
            }
            if (args.Length == 0 || args.SequenceEqual(new[] { "--check-shared-ip" }))
            {
                ChecksSharedAddressIsolation();
                ChecksConflictDiagnostics();
                RejectsInvalidAliasReplies();
                RejectsAliasesOutsideClientPool();
                RejectsResolverAddressAsAlias();
                SeparatesUnknownAndMismatchedExits();
                ChecksIndependentDnsReadmission();
                ChecksSharedAddressRuleChanges();
                Console.WriteLine("OK: shared IPs keep distinct exits, invalid FakeIP replies and stale grants fail closed.");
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
                ChecksMihomoRulesAndAddressFamilies();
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
                Console.WriteLine("OK: the shared policy model checks priority and outages in every direction order.");
                FollowsTheMacPolicyReference(catalog);
                Console.WriteLine("OK: directions follow the Mac policy for nested networks, the rest, no direction for the rest and a direction without a VPN.");
                ReadsOpenVpnRulesAcrossReconnects(catalog);
                ImportsCompatibleOpenVpnClientOptions();
                Console.WriteLine("OK: OpenVPN passes compatible client options and rejects service policy overrides.");
                CapsTrackedDnsAnswers();
                RoutesKnownAddressAcrossExpiryAndOutage();
                Console.WriteLine("OK: rule lists, DNS suffixes, shared addresses, overlapping networks and OpenVPN rule updates.");
                ChecksMihomoIPv6Policy();
                Console.WriteLine("OK: Mihomo blocks external IPv6 and handles AAAA locally across direction outages.");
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
                ChecksDirectionStatusWithoutProbes();
                ChecksPassiveMihomoCommands(catalog);
                Console.WriteLine("OK: direction status follows client permissions without extra DNS or server probes.");
                ReportsBothTunnelsAndRetriesCleanup(catalog);
                Console.WriteLine("OK: both tunnel states are visible and the desktop can turn routing off after a cleanup failure.");
                ReportsStartupErrorAfterRollback(catalog);
                Console.WriteLine("OK: connection errors are reported after rollback.");
                SavesProfilesAcrossServiceRestarts(catalog);
                Console.WriteLine("OK: OpenVPN profiles can be imported, edited, selected and deleted.");
                ChangesProfilesWhileRoutingRuns(catalog);
                Console.WriteLine("OK: profile renames preserve the active plan and connection edits update it.");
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
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName + ".before-fixed"));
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
            if (extended.Contains("203.0.113.42") || extended.Contains("2001:db8::1") ||
                extended.Contains("198.51.100.8") || !extended.Contains("ip=адрес#"))
                throw new Exception("The copied report must also mask explicit diagnostic IP fields.");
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
                var network = new FakeRouting { Physical = 7 };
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
                    if (!work.Upstream.Connected || !personal.Upstream.Connected ||
                        updates.Session != null || network.Guard == GuardMode.Off)
                        throw new Exception("Premature initial admission.");
                    PublishTestSession(updates, trial.folder, network, stop);
                    updates.Applied = settings;
                    updates.Health = settings.Items.Where(d => d.Enabled).ToDictionary(d => d.Id, d => DirectionHealth.Ready);
                    status("State", Array.Empty<string>());
                    updates.InitialPolicy.TrySetResult(true);
                    await Task.Delay(Timeout.Infinite, stop);
                }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: network.SetGuard, dns: TestListener());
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
                    int publication = Array.IndexOf(first, "@publication");
                    if (publication < 0 || string.IsNullOrEmpty(first[publication + 1]))
                        throw new Exception("Missing client publication.");
                    Equal("0", trial.Diagnostics.Snapshot().Length.ToString());
                    var report = service.Dispatch(new[] { "directions.diagnostic-report" });
                    if (report.Any(line => line.Contains("работает частично")) ||
                        !report[2].Contains("«Личный» (AmneziaWG): подключён"))
                        throw new Exception("Unexpected initial VPN status: " + report[2]);
                }
                finally { service.BeginShutdown().GetAwaiter().GetResult(); }
            }
        }

        private static void OpensWithoutInitialDnsProbe()
        {
            using (var trial = new MihomoTrial(false))
            using (var stop = new CancellationTokenSource(5000))
            {
                trial.Expect(RoutingTrial.Work, null);
                trial.Reader.TestSelect = delegate { };
                bool admitted = false;
                try
                {
                    trial.Reader.TestIndependent(trial.Updates, (text, states) =>
                    {
                        if (trial.Calls != 0 || !trial.Session.MihomoPublished ||
                            trial.Updates.Health.Values.Any(value => value != DirectionHealth.Ready))
                            throw new Exception("Startup sent an external probe or did not publish every path.");
                        trial.Expect(RoutingTrial.Work, "198.19.0.4");
                        admitted = true;
                        stop.Cancel();
                    }, stop.Token).GetAwaiter().GetResult();
                }
                catch (OperationCanceledException) { if (!admitted) throw; }
                if (!admitted || trial.Calls != 1) throw new Exception("Expected exactly one client DNS exchange.");
            }
        }

        private static void ChecksTapAndEndpointBeforeAdmission()
        {
            // The local TAP and the endpoint pin must be ready before the first
            // publication. Mihomo owns the DNS route inside that tunnel.
            using (var trial = new RoutingTrial())
            {
                var log = Path.Combine(trial.folder, "initial.log");
                File.WriteAllText(log, "UDPv4 link remote: [AF_INET]192.0.2.8:1194\n" + TapPush);
                var reader = new SplitRoutingSession.VirtualAdapter(trial.Session, null) {
                    TestExchange = q => { throw new Exception("Probe before route confirmation."); }
                };
                var tunnel = new OpenVpnSession.Tunnel(new OpenVpnRuleReader(log, Array.Empty<IPv4Network>()), 17);
                var endpoint = tunnel.Endpoints.Keys.Single();
                trial.Session.ReserveEndpoint(endpoint);
                reader.BindTestOpenVpn(tunnel);
                trial.Network.Routes.RemoveWhere(r => r.IsHost && r.Address.Equals(endpoint));
                trial.Network.RedirectedHost = endpoint;
                var updates = new RoutingUpdates(RoutingDirections.Default());
                bool failed;
                if (reader.CheckTunnels(updates, true, out failed, true) == null || trial.Session.MihomoPublished)
                    throw new Exception("Accepted a VPN endpoint on an unconfirmed interface.");
                trial.Network.RedirectedHost = null;
                if (reader.CheckTunnels(updates, true, out failed, true) != null ||
                    !trial.Network.BestRoute(endpoint).UsesAdapter(trial.Network.Physical, 32) ||
                    trial.Network.Routes.Count(r => r.Prefix == 1 && r.Index == 17) != 2)
                    throw new Exception("Local TAP and endpoint path did not recover.");
            }
        }

        private static void RejectsObsoleteOrCancelledAdmission()
        {
            using (var trial = new MihomoTrial(false))
            using (var stop = new CancellationTokenSource())
            {
                var old = trial.Updates.Current;
                trial.Updates.Current = IndependentDirections();
                if (trial.Session.PublishTestPaths(trial.Reader, trial.Updates, old, old.TunnelProfiles, stop.Token))
                    throw new Exception("Obsolete startup opened clients.");
                stop.Cancel();
                if (trial.Session.PublishTestPaths(trial.Reader, trial.Updates, trial.Updates.Current,
                    old.TunnelProfiles, stop.Token)) throw new Exception("Cancelled startup opened clients.");
                trial.Expect(RoutingTrial.Work, null);
                if (trial.Calls != 0 || trial.Session.MihomoPublished || trial.Network.Guard == GuardMode.Off)
                    throw new Exception("Cancelled startup lost protection.");
            }
        }

        private static void RejectsReusedTunBeforeAdmission()
        {
            using (var trial = new MihomoTrial(false))
            {
                trial.Network.ReusedIndex = 20;
                try { trial.Publish("test", "wg"); throw new Exception("Accepted a reused TUN index."); }
                catch (MihomoStartupPendingException error)
                {
                    if (error.Reason != MihomoStartupPendingException.TunnelLost) throw;
                }
                trial.Expect(RoutingTrial.Work, null);
                if (trial.Calls != 0 || trial.Session.MihomoPublished || trial.Network.Guard == GuardMode.Off)
                    throw new Exception("Invalid TUN granted access.");
                trial.Network.ReusedIndex = 0;
                trial.Publish("test", "wg");
                trial.Expect(RoutingTrial.Work, "198.19.0.4");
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
                var settings = new RoutingDirections("", new[] {
                    new RoutingDirection("work", "Работа", true, "work.ovpn", "work.test") });
                File.WriteAllText(Path.Combine(trial.folder, "work.ovpn"), "");
                var network = new FakeRouting { Physical = 7 };
                var started = new TaskCompletionSource<Action<DirectionHealth>>();
                var service = new RoutingController(trial.folder, (updates, stop, status) =>
                {
                    status("Starting", Array.Empty<string>());
                    started.SetResult(health =>
                    {
                        if (health == DirectionHealth.Ready && updates.Session == null)
                            PublishTestSession(updates, trial.folder, network, stop);
                        updates.Applied = updates.Current;
                        updates.Health = new Dictionary<string, DirectionHealth> { { "work", health } };
                        status("State", new[] { "work", "Private detail" });
                    });
                    return Task.Delay(Timeout.Infinite, stop);
                }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: network.SetGuard, dns: TestListener());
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
                    Equal("Connected", desktop()[2]);
                    var changed = new RoutingDirections("", new[] {
                        new RoutingDirection("work", "Работа", true, "work.ovpn", "changed.test") });
                    service.Dispatch(changed.Fields("directions.apply.v2"));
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
            using (var trial = new MihomoTrial(false, new RoutingDirections("", Array.Empty<RoutingDirection>())))
            {
                var ip = "203.0.113.42";
                trial.Expect(RoutingTrial.Personal, null);
                if (trial.Session.DescribeSite("", ip)[1] != "" || trial.Calls != 0)
                    throw new Exception("A pending route reported a physical interface or sent DNS.");
                trial.Publish();
                CheckPreliminaryRule(trial.Session, "", ip, "Напрямую");
                trial.Expect(RoutingTrial.Personal, "198.19.0.4");
            }
        }

        private static void CheckBlockedIPv6(SplitRoutingSession session, string address)
        {
            var route = SiteRoute.Parse(session.DescribeSite("", address));
            if (route.Status != "blocked" || route.Expected != 0 || route.Description != "IPv6 заблокирован")
                throw new Exception("External IPv6 escaped the IPv4-only policy.");
        }

        private static void ChecksDirectExitWithoutIPv6()
        {
            using (var trial = new MihomoTrial())
            {
                CheckBlockedIPv6(trial.Session, "2001:db8::42");
                foreach (var type in new byte[] { 28, 64, 65 })
                foreach (bool tcp in new[] { false, true })
                {
                    var query = DnsQuestion.AddressQuery(RoutingTrial.Direct);
                    query[query.Length - 3] = type;
                    if (!trial.Ask(query, tcp).Result.SequenceEqual(DnsQuestion.Read(query).NoData(query)))
                        throw new Exception("AAAA, SVCB or HTTPS escaped local suppression.");
                }
                if (trial.Calls != 0) throw new Exception("Forwarded an unsupported address query.");
                trial.Expect(RoutingTrial.Direct, "198.19.0.4");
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
                trial.Configure(11);
                var site = IPAddress.Parse("2001:db8::42");
                trial.Network.Unreachable = site;
                trial.Network.IPv6Lookups = trial.Network.IPv6Invalidations = 0;
                for (int i = 0; i < 3; i++)
                {
                    trial.Answer(RoutingTrial.Direct);
                    trial.Advance(70);
                    trial.Session.MaintainBindings();
                    trial.Network.ExpectSitePackets(site, 0);
                    if (trial.Network.Paths.ContainsKey(trial.Site)) throw new Exception("Unexpired DNS host route.");
                }
                Equal("0|0", trial.Network.IPv6Lookups + "|" + trial.Network.IPv6Invalidations);
                trial.Network.Unreachable = null;
                CheckBlockedIPv6(trial.Session, site.ToString());
                trial.Network.ExpectSitePackets(site, 0);
            }
        }

        private static void ChecksDirectIPv6Policy(bool explicitExit)
        {
            var direct = new RoutingDirection("direct", "Напрямую", true, RoutingDirections.Direct, "direct.test");
            using (var trial = new MihomoTrial(settings: new RoutingDirections("",
                explicitExit ? new[] { direct } : Array.Empty<RoutingDirection>())))
            {
                CheckBlockedIPv6(trial.Session, "2001:db8:1::42");
                CheckPreliminaryRule(trial.Session, "direct.test", "203.0.113.42", "Напрямую");
                trial.Expect("direct.test", "198.19.0.4");
                if (!trial.Session.MihomoPublished || trial.Network.Guard == GuardMode.Off)
                    throw new Exception("IPv6 policy disrupted the direct IPv4 path.");
            }
        }

        private static byte[] Resolve(this DnsForwarder forwarder, byte[] query, bool tcp, CancellationToken stop)
        {
            return forwarder.ResolveAsync(query, tcp, stop).GetAwaiter().GetResult();
        }

        private static void ChecksDnsRetryAndRecovery()
        {
            // The first indication is an actual client failure. The controller's
            // retry schedule and lane recovery are exercised in CheckIndependentReactiveDns.
            using (var trial = new MihomoTrial())
            {
                trial.Exchange = packet => { throw new TimeoutException(); };
                trial.Expect(RoutingTrial.Work, null);
                if (trial.Calls != 1 || !trial.Session.MihomoPublished)
                    throw new Exception("A single client timeout retried the query or stopped the engine.");
                trial.Exchange = packet => Task.FromResult(AnswerA(packet, "198.19.0.5"));
                trial.Expect(RoutingTrial.Direct, "198.19.0.5");
                trial.Publish("wg");
                trial.Expect(RoutingTrial.Work, null);
                if (trial.Calls != 2) throw new Exception("Closed VPN forwarded a client request.");
                trial.Publish("test", "wg");
                trial.Exchange = packet => Task.FromResult(AnswerA(packet, "198.19.0.6"));
                trial.Expect(RoutingTrial.Work, "198.19.0.6");
            }
        }

        private static void ChecksDnsDeadline()
        {
            // Test real TCP framing, fresh TXT after 750 ms, the shared deadline,
            // SERVFAIL, and the absence of a retry after a fast positive response.
            using (var trial = new RoutingTrial())
            using (var stop = new CancellationTokenSource(15000))
                new SplitRoutingSession.VirtualAdapter(trial.Session, null)
                    .TestIndependentDns(stop.Token).GetAwaiter().GetResult();
        }

        private static void ChecksProbeAttribution()
        {
            var log = new List<string>();
            var probe = new ConnectivityTrace(new[] { RoutingTrial.Personal }, log.Add);
            var ip = IPAddress.Parse("203.0.113.42");
            var before = DateTime.UtcNow.AddSeconds(-1);
            if (!probe.IsWebHost(RoutingTrial.Personal) || probe.IsWebHost("other.test"))
                throw new Exception("Wrong NCSI host match.");
            // The trace consumes an observation. Client DNS no longer goes through a
            // per-adapter forwarder that could supply a physical interface index.
            var packet = DnsQuestion.AddressQuery(RoutingTrial.Personal);
            probe.RecordDns(12, 1, AnswerA(packet, ip.ToString()), new[] { ip });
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

        private static void ChecksConcurrentAliases()
        {
            using (var trial = new MihomoTrial())
            {
                var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                trial.Exchange = async packet => {
                    await release.Task;
                    return AnswerA(packet, "198.19.0.4");
                };
                var queries = Enumerable.Range(0, 96).Select(i => {
                    var q = DnsQuestion.AddressQuery(RoutingTrial.Work);
                    q[1] = (byte)i;
                    return q;
                }).ToArray();
                var replies = queries.Select((q, i) => trial.Ask(q, (i & 1) != 0)).ToArray();
                if (replies.Any(r => r.IsCompleted)) throw new Exception("A pending DNS exchange completed early.");
                release.SetResult(true);
                if (!Task.WaitAll(replies, 3000)) throw new TimeoutException("Pending DNS clients did not complete.");
                for (int i = 0; i < replies.Length; i++)
                    CheckAnswer(queries[i], replies[i].Result, "198.19.0.4");
            }
        }

        private static void SeparatesDnsExchanges()
        {
            using (var trial = new MihomoTrial())
            {
                var query = DnsQuestion.AddressQuery(RoutingTrial.Work);
                var other = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                other[0] = query[0];
                other[1] = query[1];
                var delayed = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                trial.Exchange = packet => delayed.Task;
                var first = trial.Ask(query);
                trial.Exchange = packet => Task.FromResult(AnswerA(packet, "198.19.0.5"));
                CheckAnswer(other, trial.Ask(other, true).Result, "198.19.0.5");
                if (first.IsCompleted) throw new Exception("Different names shared a DNS response.");
                delayed.SetResult(AnswerA(query, "198.19.0.4"));
                CheckAnswer(query, first.Result, "198.19.0.4");
                trial.Exchange = packet => Task.FromResult(AnswerA(other, "198.19.0.5"));
                CheckAnswer(query, trial.Ask(query).Result, null);
            }
        }

        private static void RejectsStaleSharedAnswers()
        {
            foreach (bool tcp in new[] { false, true })
            using (var trial = new MihomoTrial())
            {
                var work = DnsQuestion.AddressQuery(RoutingTrial.Work);
                var other = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                var delayed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                trial.Exchange = async packet => {
                    await delayed.Task;
                    return AnswerA(packet, DnsQuestion.Read(packet).Name == RoutingTrial.Work ? "198.19.0.4" : "198.19.0.5");
                };
                var stale = trial.Ask(work, tcp);
                var live = trial.Ask(other, tcp);
                trial.Publish("wg");
                trial.Publish("test", "wg");
                delayed.SetResult(true);
                CheckAnswer(work, stale.Result, null);
                CheckAnswer(other, live.Result, "198.19.0.5");
                trial.Expect(RoutingTrial.Work, "198.19.0.4", tcp);
            }
        }

        private static void AbsorbsDistinctDnsBurst()
        {
            using (var trial = new MihomoTrial())
            {
                var queries = Enumerable.Range(0, 128).Select(i => DnsQuestion.AddressQuery("host" + i + ".work.test")).ToArray();
                var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                trial.Exchange = async packet => {
                    int i = int.Parse(DnsQuestion.Read(packet).Name.Split('.')[0].Substring(4));
                    await release.Task;
                    return AnswerA(packet, "198.19.0." + (4 + i));
                };
                var pending = queries.Select((packet, i) => trial.Ask(packet, (i & 1) != 0)).ToArray();
                if (trial.Calls != queries.Length || pending.Any(t => t.IsCompleted))
                    throw new Exception("Dropped an in-flight client request.");
                release.SetResult(true);
                if (!Task.WaitAll(pending, 3000)) throw new TimeoutException("Distinct DNS burst stalled.");
                for (int i = 0; i < pending.Length; i++)
                    CheckAnswer(queries[i], pending[i].Result, "198.19.0." + (4 + i));
            }
        }

        private static void BoundsInFlightAliasReservations()
        {
            using (var trial = new MihomoTrial())
            {
                trial.Reader.TestCycle(10);
                var query = DnsQuestion.AddressQuery(RoutingTrial.Personal);
                var delayed = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                trial.Exchange = packet => delayed.Task;
                var last = trial.Ask(query);
                var work = DnsQuestion.AddressQuery(RoutingTrial.Work);
                var extra = trial.Ask(work);
                if (extra.IsCompleted || trial.Calls != 1) throw new Exception("Two clients raced the last slot.");
                trial.Exchange = packet => Task.FromResult(AnswerA(packet, "198.18.0.4"));
                delayed.SetResult(AnswerA(query, "198.18.0.14"));
                CheckAnswer(query, last.Result, "198.18.0.14");
                CheckAnswer(work, extra.Result, "198.18.0.4");
                if (!trial.Session.MihomoPublished || trial.Reader.InvalidPool) throw new Exception("Wrap stopped clients.");
            }
            using (var trial = new MihomoTrial())
            {
                trial.Reader.TestCycle(10);
                trial.Exchange = packet => { throw new TimeoutException(); };
                trial.Expect(RoutingTrial.Work, null);
                if (!trial.Reader.InvalidPool || trial.Session.MihomoPublished)
                    throw new Exception("Timeout while skipping a slot allowed another allocation.");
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

            using (var trial = new MihomoTrial())
            {
                var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                trial.Exchange = async request => { await gate.Task; return AnswerA(request, "198.19.0.4"); };
                var pending = trial.Ask(packet, true);
                if (pending.IsCompleted) throw new Exception("Pending DNS sockets must yield to the listener.");
                trial.Exchange = request => Task.FromResult(AnswerA(request, "198.19.0.5"));
                trial.Expect(RoutingTrial.Direct, "198.19.0.5");
                trial.Session.CloseClients();
                gate.SetResult(true);
                CheckAnswer(packet, pending.GetAwaiter().GetResult(), null);
            }
        }

        private static void HandlesDnsBurst()
        {
            using (var trial = new MihomoTrial())
            {
                var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                trial.Exchange = async packet => { await release.Task; return AnswerA(packet, "198.19.0.4"); };
                var query = DnsQuestion.AddressQuery(RoutingTrial.Work);
                var requests = Enumerable.Range(0, 32).Select(i => trial.Ask(query, i % 2 == 0)).ToArray();
                trial.Updates.Dns.Detach();
                if (trial.Updates.Dns.Drained.IsCompleted) throw new Exception("Forgot pending DNS clients.");
                release.SetResult(true);
                if (!trial.Updates.Dns.Drained.Wait(3000)) throw new TimeoutException("DNS handoff stalled.");
                foreach (var request in requests) CheckAnswer(query, request.Result, null);
                if (trial.Calls != 32) throw new Exception("Lost a DNS client during detach.");
            }
        }

        private static void CheckPreliminaryRule(SplitRoutingSession session, string name, string address, string direction)
        {
            var route = SiteRoute.Parse(session.DescribeSite(name, address));
            if (route.Direction != direction || route.Rule != "Предварительный выбор" || route.Dns != "Mihomo" ||
                route.Expected != 0 || route.Status != "" || route.Query != "нет наблюдения" ||
                !route.Description.Contains("фактический выход Mihomo не проверен"))
                throw new Exception("The rule was mistaken for a confirmed socket route: " + route.Description);
        }

        private static void ExplainsRejectedNetworkRule()
        {
            var work = new RoutingDirection("work", "Work", true, "test", "203.0.113.0/24\nwork.test");
            using (var trial = new MihomoTrial(settings: new RoutingDirections("", new[] { work })))
            {
                trial.Publish();
                CheckPreliminaryRule(trial.Session, "", "203.0.113.42", "Work");
                trial.Expect(RoutingTrial.Work, null);
                if (trial.Calls != 0 || !trial.Session.CheckConnection(work, true).Contains("заблокировано"))
                    throw new Exception("Rejected VPN rule fell through to direct.");
                trial.Expect(RoutingTrial.Direct, "198.19.0.4");
            }
        }

        private static void ExplainsSitePolicyAndDns()
        {
            using (var trial = new MihomoTrial())
            {
                var address = "198.19.0.4";
                CheckPreliminaryRule(trial.Session, RoutingTrial.Work, address, "Work");
                trial.Expect(RoutingTrial.Work, address);
                CheckPreliminaryRule(trial.Session, RoutingTrial.Work, address, "Work");
                CheckPreliminaryRule(trial.Session, RoutingTrial.Direct, address, "Direct");
                CheckPreliminaryRule(trial.Session, RoutingTrial.Personal, address, "Personal");
                var client = new DesktopClient(fields => trial.Session.DescribeSite(fields[1], fields[2]), uri => null);
                client.ResolveHost = name => new[] { IPAddress.Parse(address) };
                client.ConnectSite = ip => new DesktopClient.SiteConnection { Index = 20, Adapter = "TUN", Milliseconds = 42 };
                string result = client.Reply("{\"op\":\"check_site\",\"text\":\"private.work.test\"}");
                if (!result.Contains("Work") || !result.Contains("Mihomo") || result.Contains(RoutingTrial.Direct) ||
                    result.Contains("не совпадает"))
                    throw new Exception("Shared TUN was treated as a different exit.");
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
            if (!log[0].Contains("Проверка сайта") || !log[0].Contains("ip=203.0.113.42") ||
                copy.Contains("203.0.113.42") || copy.Contains("2001:db8::1") || !copy.Contains("ip=адрес#") ||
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
                if (uri.AbsoluteUri == "https://whatismyip.ru/api/ip")
                    return new OverviewChecks.Response(running ? "127.0.0.1" : "198.51.100.8\n", "192.0.2.9", "192.0.2.11");
                if (uri.AbsoluteUri == "https://curlmyip.ru/ip")
                    return new OverviewChecks.Response("::1", "192.0.2.9", "192.0.2.12");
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
            var initial = state("snapshot");
            Equal("True", initial["checks_supported"].ToString());
            Equal(((int)DateTimeOffset.Now.Offset.TotalSeconds).ToString(), initial["utc_offset"].ToString());
            ChecksDesktopTrayPoll();
            Equal("", (string)((Dictionary<string, object>)state("poll")["foreign_check"])["status"]);
            Equal("0", foreignCalls.ToString());
            state("check_connection");
            var first = wait("203.0.113.1");
            var domestic = (Dictionary<string, object>)first["domestic_check"];
            Equal("198.51.100.8", (string)domestic["address"]);
            Equal("False", domestic["fallback"].ToString());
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
            Equal("True", local["fallback"].ToString());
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
            foreach (string primary in new[] { null, "", "error", "404", "127.0.0.1", "::1", "::ffff:127.0.0.1" })
            {
                var requests = new List<string>();
                var retry = new OverviewChecks(uri =>
                {
                    if (uri.Host == "cloudflare.com") return null;
                    requests.Add(uri.AbsoluteUri);
                    if (uri.Host == "whatismyip.ru") return primary == null ? null : new OverviewChecks.Response(primary);
                    if (uri.Host == "curlmyip.ru") return new OverviewChecks.Response("203.0.113.7\r\n", "192.0.2.3", "192.0.2.4");
                    return null;
                }, (host, remote, source) => host + " " + remote + " " + source);
                retry.Observe("active", true);
                if (!retry.PendingCheck.Wait(3000)) throw new Exception("Missing domestic fallback");
                var result = retry.PendingCheck.Result.Domestic;
                Equal("https://whatismyip.ru/api/ip https://curlmyip.ru/ip https://ipinfo.io/203.0.113.7/json",
                    String.Join(" ", requests));
                Equal("203.0.113.7", result.address);
                Equal("True", result.fallback.ToString());
                Equal("curlmyip.ru 192.0.2.4 192.0.2.3", result.route);
            }
            using (var started = new CountdownEvent(2))
            using (var release = new ManualResetEventSlim())
            {
                int locations = 0;
                var checks = new OverviewChecks(uri =>
                {
                    if (uri.Host == "ipinfo.io") { Interlocked.Increment(ref locations); return null; }
                    started.Signal();
                    release.Wait(5000);
                    return new OverviewChecks.Response(uri.Host == "cloudflare.com" ? "ip=192.0.2.1" : "127.0.0.1");
                }, null);
                checks.Observe("active-a", true);
                var previous = checks.PendingCheck;
                if (!started.Wait(3000)) throw new Exception("HTTPS checks did not start");
                Equal("", checks.Observe("active-b", false).Foreign.status);
                release.Set();
                if (!SpinWait.SpinUntil(() => previous.IsCompleted, 3000) || !previous.IsCanceled || locations != 0)
                    throw new Exception("An obsolete IP check continued to fallback or geolocation");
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
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName + ".before-fixed"));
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
                bool dialogSta = false, pooledPoll = false;
                var serving = Task.Run(() => DesktopClient.Serve(input, replies.Add, request =>
                {
                    if (request.op == "import_file")
                    {
                        dialogSta = Thread.CurrentThread.GetApartmentState() == ApartmentState.STA;
                        held.Set();
                        release.Wait();
                    }
                    if (request.op == "poll") pooledPoll = Thread.CurrentThread.IsThreadPoolThread;
                    return request.op;
                }));
                if (!held.Wait(5000))
                    throw new Exception("The slow request did not start.");
                string first;
                if (!replies.TryTake(out first, 5000) || first != "poll")
                    throw new Exception("A poll waited behind an open dialog: " + first);
                release.Set();
                string second;
                if (!replies.TryTake(out second, 5000) || !second.Contains("import_file"))
                    throw new Exception("The slow request never answered: " + second);
                serving.Wait(5000);
                if (!pooledPoll || !dialogSta) throw new Exception("Poll or dialog ran on the wrong worker.");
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
            using (var old = new RoutingTrial())
            using (var next = new RoutingTrial())
            {
                byte[] request = null;
                var first = new SplitRoutingSession.VirtualAdapter(old.Session, null) {
                    TestExchange = packet => { request = packet; invoked.TrySetResult(true); return delayed.Task; }
                };
                var second = new SplitRoutingSession.VirtualAdapter(next.Session, null) {
                    TestExchange = packet => Task.FromResult(AnswerA(packet, "198.19.64.4"))
                };
                first.TestPool(0, "198.19.0.1/18");
                second.TestPool(8, "198.19.64.1/18");
                first.TestAccess();
                second.TestAccess();
                Func<RoutingDns.Binding, bool, Task<byte[]>> resolve = (path, tcp) => dns.ResolveAsync(path, query, tcp);
                foreach (bool tcp in new[] { false, true })
                    if (!resolve(dns.Current, tcp).Result.SequenceEqual(failure))
                        throw new Exception("DNS escaped while waiting for routes.");
                Equal("2", dns.Attach(old.Session.Forwarder).ToString());
                var previous = dns.Current;
                var pending = resolve(previous, false);
                if (!invoked.Task.Wait(2000)) throw new Exception("Missing DNS request.");
                dns.Detach();
                delayed.SetResult(AnswerA(request, "198.19.0.4"));
                if (!pending.Result.SequenceEqual(failure)) throw new Exception("Stale DNS reply after detach.");
                dns.Drained.GetAwaiter().GetResult();
                dns.PrepareAsync().GetAwaiter().GetResult();
                Equal("1", dns.Attach(next.Session.Forwarder).ToString());
                if (!resolve(previous, true).Result.SequenceEqual(failure) ||
                    !resolve(null, false).Result.SequenceEqual(failure))
                    throw new Exception("A queued request crossed DNS sessions.");
                Equal("198.19.64.4", DnsQuestion.Read(query).ValidateResponse(query, resolve(dns.Current, true).Result).Single().ToString());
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
                // This worker never publishes a TUN. Recovery must prepare a new listener
                // under the guard. CheckIndependentSleep covers the published session.
                if (updates.DeferDns)
                {
                    if (guard == GuardMode.Off || system.IsRunning) throw new Exception("Unsafe deferred DNS.");
                    RoutingController.PrepareDns(updates);
                    updates.DeferDns = false;
                }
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
                int restarts = 0;
                foreach (bool sleep in new[] { true, false })
                {
                    if (sleep) service.SetSuspended(true);
                    else { network = null; service.NetworkChanged(); }
                    WaitUntil(() => snapshot()[0] == "cleanup");
                    restarts++;
                    if (guard == GuardMode.Off || system.IsRunning || dns.Owned ||
                        system.Restores != restarts || system.Closes != restarts)
                        throw new Exception("Full restart retained DNS or dropped the guard.");
                    if (sleep) service.SetSuspended(false);
                    network = "wifi";
                    while (snapshot()[0] != "active") pending.Dequeue()();
                    WaitUntil(() => snapshot()[1] == "Ready");
                }
                Equal("3/3/0", string.Join("/", system.Opens, system.Installs, system.Checks));
                system.FailRestore = true;
                service.Dispatch(new[] { "directions.stop" });
                WaitUntil(() => snapshot()[0] == "cleanup" && system.Restores == 3);
                if (guard == GuardMode.Off || !system.IsRunning) throw new Exception("Unsafe DNS rollback.");
                system.FailRestore = false;
                service.Dispatch(new[] { "directions.stop" });
                WaitUntil(() => snapshot()[0] == "off");
                if (guard != GuardMode.Off || system.IsRunning) throw new Exception("DNS leaked after explicit stop.");
                network = "wifi";
                if (!service.StartSavedDirections(Alice).Result) throw new Exception("Second startup failed.");
                service.BeginShutdown().GetAwaiter().GetResult();
                if (guard == GuardMode.Off || system.IsRunning || system.Closes != 4)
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

        private static void CheckOfflineSession(string[] snapshot, FakeRouting system)
        {
            Equal("active|Disconnected|blocked", snapshot[0] + "|" + snapshot[2] + "|" + snapshot.Last());
            if (system.Guard == GuardMode.Off) throw new Exception("Protection lost before network recovery.");
        }

        private static void ResumesAfterWakeWithoutTheOldGateway(string catalog)
        {
            var oldGateway = new IPv4Route { InterfaceIndex = 7, NextHop = 0x0100000A, Metric1 = 25 };
            var newGateway = new IPv4Route { InterfaceIndex = 8, NextHop = 0x0101A8C0, Metric1 = 25 };
            var routes = new[] { oldGateway };
            string network = "before sleep";
            var system = new FakeRouting { Physical = 7 };
            var service = new RoutingController(catalog, async (updates, stop, status) =>
            {
                var baseline = routes;
                PublishTestSession(updates, catalog, system, stop);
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
            }, bootId: () => "same boot", networkIdentity: () => network, scheduleRecovery: FastRecovery,
                setGuard: system.SetGuard, dns: TestListener());
            Func<string[]> desktop = () => service.Dispatch(new[] { "directions.desktop-status" });
            try
            {
                service.Dispatch(new[] { "directions.start" });
                WaitUntil(() => desktop()[2] == "Connected");

                routes = Array.Empty<IPv4Route>();
                network = null;
                service.NetworkChanged();
                CheckOfflineSession(desktop(), system);

                routes = new[] { newGateway };
                system.Physical = newGateway.InterfaceIndex;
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
            var system = new FakeRouting { Physical = 7 };
            var service = new RoutingController(catalog, async (updates, stop, status) =>
            {
                if (Interlocked.Increment(ref starts) == 2 || dnsUnavailable)
                    SplitDnsProxy.ResolveEndpoints("vpn.example", 7, Array.Empty<IPAddress>(), stop);
                PublishTestSession(updates, catalog, system, stop);
                updates.Applied = updates.Current;
                updates.Health = updates.Current.Items.Where(item => item.Enabled).ToDictionary(item => item.Id, item => DirectionHealth.Ready);
                status("Ready", Array.Empty<string>());
                updates.InitialPolicy.TrySetResult(true);
                try { await Task.Delay(Timeout.Infinite, stop); }
                catch (OperationCanceledException) { }
            }, bootId: () => "same boot", networkIdentity: () => network, scheduleRecovery: FastRecovery,
                setGuard: system.SetGuard, dns: TestListener());
            Func<string[]> desktop = () => service.Dispatch(new[] { "directions.desktop-status" });
            try
            {
                service.Dispatch(new[] { "directions.start" });
                WaitUntil(() => desktop()[2] == "Connected");

                network = null;
                service.NetworkChanged();
                CheckOfflineSession(desktop(), system);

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
                if (!SpinWait.SpinUntil(() => desktop()[2] == "Cleanup" && desktop()[1].Contains(dnsError), 10000))
                    throw new TimeoutException("Routing did not report the persistent DNS failure.");
                if (system.Guard == GuardMode.Off) throw new Exception("Protection lost after repeated DNS failures.");
                Equal("6", starts.ToString());
                service.NetworkChanged();
                Equal("Cleanup", desktop()[2]);
                Equal("6", starts.ToString());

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
                File.WriteAllText(path, TapRestart);
                reader.Read();
                if (reader.Reconnecting) throw new Exception("Initial connection retry reported as recovery");
                File.AppendAllText(path, "UDPv4 link remote: [AF_INET]203.0.113.40:1194\r\n" +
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
                if (reader.Connected || !reader.Reconnecting)
                    throw new Exception("A restarting tunnel must become unavailable.");
                if (reader.TunnelGateway != null)
                    throw new Exception("A restarting tunnel must forget the prior gateway.");
                Equal("corp.test\n192.0.2.0/24\n198.51.100.9", reader.Rules.ToString());
                File.AppendAllText(path, "PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.2.0.2 10.2.0.1,dhcp-option DOMAIN-SEARCH new.test'\n" +
                    "Initialization Sequence Completed\n");
                reader.Read();
                Equal("new.test\n192.0.2.0/24", reader.Rules.ToString());
                Equal("10.2.0.1", reader.TunnelGateway.ToString());
                if (reader.Reconnecting) throw new Exception("Completed reconnect remained pending");
                File.AppendAllText(path, "SIGHUP[hard,] received, process restarting\n");
                reader.Read();
                if (!reader.Reconnecting) throw new Exception("Missed OpenVPN restart");
                File.AppendAllText(path, "VERIFY ERROR: depth=0, CN=private.example\nTLS Error: TLS handshake failed\n");
                reader.Read();
                if (reader.Reconnecting) throw new Exception("Reconnect hid a certificate error");
                Equal("OpenVPN не прошёл проверку сертификата сервера. Проверьте дату и время Windows и актуальность профиля.", reader.FailureMessage);
                File.AppendAllText(path, "Initialization Sequence Completed\n");
                reader.Read();
                Equal(null, reader.FailureMessage);
                File.AppendAllText(path, "SIGTERM[hard,] received, process exiting\n");
                reader.Read();
                if (reader.Reconnecting) throw new Exception("OpenVPN termination reported as recovery");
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
            public IPAddress BoundUnreachable;
            public bool DropRedirectedHostRoute;
            public int CapturedRouteTables;

            public DateTime Now { get { return Clock; } }
            public Func<uint, bool?> Connectivity;
            public bool? InternetAccess(uint index) { return Connectivity == null ? null : Connectivity(index); }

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
                if (address.Equals(BoundUnreachable)) return new RouteSelection(1168, 0, -1);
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
                // Expiry removes the explicit path. There is no implicit client grant
                // to the physical interface of the catch-all VPN.
                if (network.Paths.ContainsKey(site) || network.Guard == GuardMode.Off)
                    throw new Exception("Expired binding remained installed or lost its guard.");
                network.ExpectSitePackets(site, 0);
                answer();
                network.ExpectSitePackets(site, 11);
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
            foreach (bool fallback in new[] { false, true })
            using (var trial = new RoutingTrial())
            {
                var network = trial.Network;
                var site = trial.Site;
                var site6 = IPAddress.Parse("2001:db8::42");
                network.Watched = site;
                network.Open.Add(site);
                network.UdpPeers.Add(site6);
                var work = new RoutingDirection("work", "Работа", true, "work.ovpn",
                    fallback ? "" : "203.0.113.0/24\n2001:db8::/32");
                var settings = new RoutingDirections(fallback ? work.Id : "", new[] { work });
                Action<uint> configure = index => trial.Session.Configure(settings, new Dictionary<string, DnsUpstream> {
                    { work.Profile, new DnsUpstream(index) { Connected = true, SupportsIPv6 = true } }
                });
                // Mihomo selects the exit. Windows provides two IPv4 /1 routes for
                // the bound engine socket, never a prefix grant for applications.
                Action guarded = () =>
                {
                    if (network.Guard == GuardMode.Off) throw new Exception("Lost the base guard during a TAP change.");
                    network.ExpectSitePackets(site, 0);
                    network.ExpectSitePackets(site6, 0);
                };
                Action<uint> confirmed = index =>
                {
                    if (network.Routes.Count(r => r.Prefix == 1) != 2 ||
                        !network.BestRouteOnInterface(site, index).UsesAdapter(index, 1) ||
                        !network.BestRouteOnInterface(IPAddress.Parse("10.0.0.1"), index).UsesAdapter(index, 1))
                        throw new Exception("Missing bound TAP routes on adapter " + index);
                    guarded();
                };
                configure(11);
                confirmed(11);
                int start = network.History.Count;
                network.AddError = 1168;
                network.FailNextAdd = IPAddress.Parse("128.0.0.0");
                configure(12);
                guarded();
                if (network.FailNextAdd != null || network.BestRouteOnInterface(site, 12).UsesAdapter(12, 1))
                    throw new Exception("Missing failure of the replacement TAP route.");
                trial.Session.RetryRoutes();
                confirmed(12);
                network.FailNextPolicy = true;
                Reject(() => configure(11));
                guarded();
                configure(11);
                confirmed(11);
                network.RejectPolicies = true;
                Reject(() => configure(12));
                guarded();
                if (network.History.Skip(start).Any(step => step.Permission.Index != 0))
                    throw new Exception("Transient application access during a TAP change.");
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
                uint explicitHost = rule == "work.test" ? 11u : 0u;
                network.ExpectSitePackets(trial.Site, explicitHost);
                int start = network.History.Count;
                tunnel.NextHop = 1;
                configure();
                var removal = network.History.Skip(start).First(step => step.Operation == "remove");
                if (removal.Permission.Index != 0)
                    throw new Exception("Traffic was still allowed during a gateway change on the same adapter.");
                network.ExpectSitePackets(trial.Site, explicitHost);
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
                // The DNS host route already exists under the wider network.
                // Simulate its loss so replacing the prefix actually needs an add.
                network.Routes.RemoveWhere(route => route.IsHost && route.Address.Equals(site));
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
                // This cleanup fixture has no published Mihomo client paths.
                Equal("active", service.Dispatch(new[] { "directions.status" })[0]);
                Equal("Disconnected", desktop()[2]);
                service.SetSuspended(true);
                if (trial != WireGuardWake.ForeignService) WaitUntil(() => pending.Task.IsCompleted);
                service.SetSuspended(false);
                service.NetworkChanged();
                network.ExpectExit(0);
                if (trial == WireGuardWake.Cancel) service.Dispatch(new[] { "directions.stop" });
                wake.SetResult(true);
                if (trial == WireGuardWake.Resume || trial == WireGuardWake.Cancel)
                {
                    WaitUntil(() => trial == WireGuardWake.Resume
                        ? starts == 2 && service.Dispatch(new[] { "directions.status" })[0] == "active" &&
                            desktop()[2] == "Disconnected"
                        : desktop()[2] == "Off");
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
                        // A new session cannot inherit client grants from the last PUSH.
                        network.ExpectExit(0);
                        network.ExpectSitePackets(site, 0);
                        network.ExpectSitePackets(IPAddress.Parse("198.18.0.42"), 0);
                    }
                    tunnel.ServerRules = DirectionRules.Parse("work.test\n198.18.0.0/24");
                    tunnel.Connected = true;
                    session.Configure(settings, tunnels);
                    network.ExpectSitePackets(site, 0);
                    session.AcceptAnswers(RoutingTrial.Work, tunnel, tunnel.Servers, new[] { site });
                    if (stage == HandoffStage.Initial)
                    {
                        stop.Register(() => network.Record("signal tunnel"));
                        var direct = session.SelectUpstream(RoutingTrial.Direct);
                        var servers = direct.Servers;
                        lateStatus = () => status("Stale", Array.Empty<string>());
                        lateAnswer = () => session.AcceptAnswers(RoutingTrial.Direct, direct, servers, new[] { site });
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
                network.ExpectSitePackets(rest, 0);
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

        private static void SharesMihomoEndpointRetries()
        {
            // Profile lookup and the /32 pin run under one controller budget.
            // The test-only TunnelPool has its own retries and is checked separately.
            foreach (bool dnsFirst in new[] { false, true })
            using (var trial = new RoutingTrial())
            {
                var profiles = new VpnProfiles(trial.folder);
                var original = Path.Combine(trial.folder, "personal.ovpn");
                File.WriteAllText(original, "<connection>\nremote vpn.example\n</connection>\n");
                int attempts = 0, lookups = 0, pins = 0;
                var service = new RoutingController(trial.folder, (updates, stop, status) =>
                {
                    if (trial.Network.Guard == GuardMode.Off) throw new Exception("Unguarded endpoint retry.");
                    int attempt = ++attempts;
                    IPv4Network[] networks;
                    profiles.PrepareTrusted(original, new List<string>(), host =>
                    {
                        lookups++;
                        if ((attempt == 1) == dnsFirst) throw new VpnEndpointDnsException();
                        return new[] { IPAddress.Parse("192.0.2.10") };
                    }, out networks, address => { pins++; throw new VpnEndpointRoutePendingException(); });
                    throw new Exception("Started OpenVPN without a confirmed endpoint.");
                }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: trial.Network.SetGuard);
                try
                {
                    if (service.StartSavedDirections(Alice).Result || attempts != 3 || lookups != 3 ||
                        pins != (dnsFirst ? 2 : 1) || trial.Network.Guard == GuardMode.Off)
                        throw new Exception("DNS and route 1232 must share two controller retries.");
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
                if (reboot) boot = Guid.NewGuid().ToString("N");
                service = new RoutingController(Folder, Run ?? ((updates, stop, report) =>
                {
                    Network.Record("prepare");
                    updates.InitialPolicy.TrySetResult(true);
                    return Task.Delay(Timeout.Infinite, stop);
                }), bootId: () => boot, networkIdentity: () => Identity, setGuard: Network.SetGuard, dns: dns);
                service.RestoreNetwork(user => LocalOperators.IsMember(user, Members, Indirect), () => Network.Record("restore"));
                return service;
            }

            public void Dispose()
            {
                if (service != null) service.BeginShutdown().GetAwaiter().GetResult();
                Directory.Delete(Folder, true);
            }
        }

        private static void ProtectsServiceRestart()
        {
            // The old DNS grant must die even if a replacement engine starts
            // at the same address. An incompatible slot must never be published.
            using (var trial = new OperatorTrial())
            {
                var network = trial.Network;
                var listener = new TestDns();
                var dns = new RoutingDns(listener, listener.Open);
                int grants = 0, revoked = 0;
                string alias = "198.18.0.6";
                var query = DnsQuestion.AddressQuery(RoutingTrial.Work);
                var question = DnsQuestion.Read(query);
                trial.Run = async (updates, stop, report) =>
                {
                    if (network.Guard == GuardMode.Off || grants != revoked || dns.Current != null)
                        throw new Exception("Stale grant or DNS binding at service start.");
                    var gateway = new IPv4Route { InterfaceIndex = network.Physical, NextHop = 0x0100000A };
                    var session = new SplitRoutingSession(trial.Folder, gateway, new IPv6Gateway(null),
                        new[] { IPAddress.Parse("192.0.2.53") }, updates.Diagnostics, network);
                    updates.BeginSession(session);
                    try
                    {
                        var reader = new SplitRoutingSession.VirtualAdapter(session, null) {
                            TestExchange = packet => Task.FromResult(AnswerA(packet, alias))
                        };
                        reader.TestCycle(2);
                        if (updates.DeferDns)
                        {
                            RoutingController.PrepareDns(updates);
                            updates.DeferDns = false;
                        }
                        await updates.DnsReady;
                        if (!reader.OpenClients(updates, updates.Current, stop, () =>
                        {
                            if (!dns.Ready || network.Guard == GuardMode.Off) throw new Exception("Unsafe publication.");
                            grants++;
                            return () => revoked++;
                        })) throw new Exception("Missing client grant.");
                        updates.InitialPolicy.TrySetResult(true);
                        await Task.Delay(Timeout.Infinite, stop);
                    }
                    finally
                    {
                        updates.EndSession();
                        session.StopAsync().GetAwaiter().GetResult();
                    }
                };
                if (!trial.Restart(dns: dns).StartSavedDirections(Alice).Result) throw new Exception("Start failed.");
                var old = dns.Current;
                Func<RoutingDns.Binding, byte[]> resolve = path => dns.ResolveAsync(path, query, false).Result;
                Equal(alias, question.ValidateResponse(query, resolve(old)).Single().ToString());
                if (grants != 1 || revoked != 0) throw new Exception("Missing initial reservation.");
                var replacement = trial.Restart(dns: dns);
                if (!replacement.ResumeIfWanted().Result || grants != 2 || revoked != 1 || old == dns.Current)
                    throw new Exception("Service did not replace client access.");
                var failure = question.Failure(query);
                if (!resolve(old).SequenceEqual(failure)) throw new Exception("Stale DNS binding survived.");
                Equal(alias, question.ValidateResponse(query, resolve(dns.Current)).Single().ToString());
                alias = "198.18.0.4";
                if (!resolve(dns.Current).SequenceEqual(failure)) throw new Exception("Unexpected slot admitted.");
                replacement.Dispatch(new[] { "directions.stop" }, Alice);
                WaitUntil(() => network.Guard == GuardMode.Off);
                if (revoked != grants || dns.Owned || listener.Closes != 2)
                    throw new Exception("Explicit stop leaked client access or DNS.");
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

        private static void ChecksMihomoRulesAndAddressFamilies()
        {
            var work = new RoutingDirection("work", "Работа", true, "work.ovpn",
                "work.test\n2001:db8:1::/48\n203.0.113.0/24", false);
            using (var trial = new MihomoTrial(settings: new RoutingDirections("", new[] { work })))
            {
                CheckBlockedIPv6(trial.Session, "2001:db8:1::42");
                CheckPreliminaryRule(trial.Session, "", "203.0.113.42", "Работа");
                trial.Expect(RoutingTrial.Work, "198.19.0.4");
                trial.Publish();
                trial.Expect(RoutingTrial.Work, null);
                trial.Expect(RoutingTrial.Direct, "198.19.0.4");
                CheckBlockedIPv6(trial.Session, "2001:db8:1::42");
                Equal("2", trial.Calls.ToString());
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
                    Equal("Ожидание Mihomo.", session.CheckConnection(work, CancellationToken.None));
                    if (session.SelectUpstream(RoutingTrial.Work) != null)
                        throw new Exception("A failed decision must not authorize DNS.");
                    Equal("7", session.SelectUpstream(RoutingTrial.Direct).Index.ToString());
                    Equal("0", network.Paths[trial.Site]);
                    Equal("0", network.Policy.Fallback.ToString());
                    Equal("", network.Route("203.0.113.42/32"));
                    CheckPreliminaryRule(session, RoutingTrial.Work, trial.Site.ToString(), "Работа");
                    if (session.MihomoPublished) throw new Exception("Invalid core reply opened clients.");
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

        private static void ChecksClientDnsIsolation()
        {
            foreach (bool tcp in new[] { false, true })
            using (var trial = new MihomoTrial())
            {
                trial.Expect(RoutingTrial.Work, "198.19.0.4", tcp);
                trial.Publish("wg");
                trial.Expect(RoutingTrial.Work, null, tcp);
                trial.Expect("probe.commutator.test", null, tcp);
                trial.Expect("localhost", "127.0.0.1", tcp);
                Equal("1", trial.Calls.ToString());
                trial.Expect(RoutingTrial.Personal, "198.19.0.4", tcp);
                trial.Expect(RoutingTrial.Direct, "198.19.0.4", tcp);
                Equal("3", trial.Calls.ToString());
            }
        }

        private static void RequiresExplicitTunnelDns()
        {
            var work = new RoutingDirection("work", "Work", true, "work.ovpn", "work.test");
            var rules = new RoutingDirections("", new[] { work });
            using (var trial = new MihomoTrial(settings: rules))
            {
                var lanes = trial.Session.TestTapInputs(rules);
                var plan = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    physical = "Ethernet", device = "cmip-test", generation = 0, port = 1053,
                    probe = "sample.commutator.test", independent = true, idle = true, lanes
                });
                if (((string)plan["config"]).Contains("work.test") || ((object[])plan["checks"]).Length != 0)
                    throw new Exception("Unavailable Work retained a destination or probe");
                Equal("Рабочий VPN недоступен. Действуют остальные правила.", trial.Session.CheckConnection(work, true));
                trial.Expect(RoutingTrial.Work, "198.19.0.4");
                Equal("1", trial.Calls.ToString());
                trial.Expect(RoutingTrial.Direct, "198.19.0.4");
            }
            using (var trial = new RoutingTrial())
            {
                try { trial.Session.TestTapInputs(new RoutingDirections("work", new[] { work })); }
                catch (MihomoPlanException e)
                {
                    Equal(SplitRoutingSession.NoOpenVpnDns, e.Message);
                    return;
                }
                throw new Exception("A default OpenVPN exit without DNS was accepted.");
            }
        }

        private static void ChecksSharedResolverIsolation()
        {
            using (var trial = new RoutingTrial())
            {
                var rules = new RoutingDirections("", new[] {
                    new RoutingDirection("work", "Work", true, "work.ovpn", "work.test") });
                var lanes = trial.Session.TestTapInputs(rules, IPAddress.Parse("192.0.2.53"));
                var plan = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                    physical = "Ethernet", device = "cmip-test", generation = 0, port = 1053,
                    probe = "sample.commutator.test", independent = true, lanes
                });
                var config = (string)plan["config"];
                if (!config.Contains("udp://192.0.2.53:53#guard-lane-0") ||
                    !config.Contains("udp://192.0.2.53:53#lane-1"))
                    throw new Exception("Shared DNS lost the distinction between TAP and physical paths.");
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

        private static void RejectsAliasesOutsideClientPool()
        {
            using (var trial = new MihomoTrial())
            {
                foreach (string address in new[] { "198.19.0.0", "198.19.0.1", "198.19.0.2", "198.19.0.3",
                    "198.19.64.4", "198.18.0.4", "127.0.0.1", "203.0.113.42" })
                {
                    int before = trial.Calls;
                    trial.Exchange = packet => Task.FromResult(AnswerA(packet, address));
                    trial.Expect(RoutingTrial.Direct, null);
                    Equal("1", (trial.Calls - before).ToString());
                }
                trial.Exchange = packet => Task.FromResult(AnswerA(packet, "198.19.0.4"));
                trial.Expect(RoutingTrial.Direct, "198.19.0.4");
            }
        }

        private static void RejectsInvalidAliasReplies()
        {
            var invalid = new Func<byte[], byte[]>[] {
                packet => DnsQuestion.Read(packet).Failure(packet),
                packet => DnsQuestion.Read(packet).NoData(packet),
                packet => new byte[3],
                packet => {
                    var answer = AnswerA(packet, "198.19.0.4");
                    answer[0] ^= 1;
                    return answer;
                },
                packet => {
                    var answer = AnswerA(packet, "198.19.0.4");
                    answer[7] = 2;
                    return answer.Concat(AnswerA(packet, "198.19.0.5").Skip(answer.Length - 16)).ToArray();
                }
            };
            foreach (var reply in invalid)
            using (var trial = new MihomoTrial())
            {
                trial.Exchange = packet => Task.FromResult(reply(packet));
                trial.Expect(RoutingTrial.Work, null);
                Equal("1", trial.Calls.ToString());
                trial.Exchange = packet => Task.FromResult(AnswerA(packet, "198.19.0.5"));
                trial.Expect(RoutingTrial.Work, "198.19.0.5");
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

        private static EngineMonitor TestMonitor(RoutingDirections settings)
        {
            var lanes = settings.Items.Where(item => item.Enabled).Select((item, index) => new { item, index })
                .ToDictionary(pair => "lane-" + pair.index, pair => pair.item);
            var monitor = new EngineMonitor(lanes, new RoutingPolicy(settings, _ => DirectionRules.Empty));
            monitor.Reset(1, true);
            return monitor;
        }

        private static EngineMonitor.Flow TestFlow(string host, string protocol, params string[] chains)
        {
            return new EngineMonitor.Flow {
                id = Guid.NewGuid().ToString(), chains = chains,
                metadata = new EngineMonitor.Metadata {
                    host = host, sourceIP = "192.0.2.1", destinationIP = "203.0.113.42",
                    type = "Tun", network = protocol, destinationPort = 443
                }
            };
        }

        private static Dictionary<string, object>[] Observe(EngineMonitor monitor, params EngineMonitor.Flow[] flows)
        {
            monitor.Accept(new EngineMonitor.Batch { connections = flows }, () => new TcpSample(), true, 1);
            return new JavaScriptSerializer().Deserialize<Dictionary<string, object>[]>(monitor.Reply(true, true)[3]);
        }

        private static void ChecksSharedAddressIsolation()
        {
            var rows = Observe(TestMonitor(IndependentDirections()),
                TestFlow(RoutingTrial.Work, "tcp", "lane-0"),
                TestFlow(RoutingTrial.Personal, "udp", "lane-1"),
                TestFlow(RoutingTrial.Direct, "tcp", "lane-2"));
            Equal("Work|Personal|Direct", string.Join("|", rows.Select(row => (string)row["via"])));
            foreach (var row in rows)
            {
                Equal("203.0.113.42", (string)row["address"]);
                Equal((string)row["planned"], (string)row["via"]);
                if ((bool)row["mismatch"]) throw new Exception("A shared IP changed the observed exit.");
            }
        }

        private static void RejectsResolverAddressAsAlias()
        {
            using (var trial = new MihomoTrial())
            {
                trial.Exchange = packet => Task.FromResult(AnswerA(packet, "192.0.2.53"));
                trial.Expect(RoutingTrial.Work, null);
                trial.Expect(RoutingTrial.Personal, null);
                Equal("2", trial.Calls.ToString());
                trial.Exchange = packet => Task.FromResult(AnswerA(packet, "198.19.0.4"));
                trial.Expect(RoutingTrial.Direct, "198.19.0.4");
            }
        }

        private static void SeparatesUnknownAndMismatchedExits()
        {
            var rows = Observe(TestMonitor(IndependentDirections()),
                TestFlow(RoutingTrial.Work, "tcp", "unknown"),
                TestFlow(RoutingTrial.Work, "tcp", "lane-0", "lane-1"),
                TestFlow(RoutingTrial.Work, "tcp", "lane-1"));
            Equal("Не подтверждён|Не подтверждён|Personal", string.Join("|", rows.Select(row => (string)row["via"])));
            if ((bool)rows[0]["mismatch"] || (bool)rows[1]["mismatch"] || !(bool)rows[2]["mismatch"])
                throw new Exception("An unknown exit was mistaken for a confirmed rule mismatch.");
        }

        private static void ChecksSharedAddressRuleChanges()
        {
            using (var trial = new MihomoTrial())
            {
                var query = DnsQuestion.AddressQuery(RoutingTrial.Work);
                var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                trial.Exchange = async packet => { await release.Task; return AnswerA(packet, "198.19.0.4"); };
                var old = trial.Ask(query);
                if (old.IsCompleted || trial.Calls != 1) throw new Exception("Expected a pending query.");
                var items = trial.Updates.Current.Items.ToArray();
                items[0] = new RoutingDirection("work", "Work", true, "test", "changed.test");
                var changed = new RoutingDirections("home", items);
                trial.Updates.Current = changed;
                if (trial.Session.MihomoPublished) throw new Exception("Old plan still accepts traffic.");
                trial.Session.SetTestRules(changed);
                trial.Publish("wg");
                release.SetResult(true);
                CheckAnswer(query, old.Result, null);
                trial.Exchange = packet => Task.FromResult(AnswerA(packet, "198.19.0.5"));
                trial.Expect(RoutingTrial.Work, "198.19.0.5");
                trial.Expect("changed.test", null);
                Equal("2", trial.Calls.ToString());
            }
        }

        private static void ChecksIndependentDnsReadmission()
        {
            using (var trial = new MihomoTrial())
            {
                trial.Exchange = packet => Task.FromResult(AnswerA(packet,
                    DnsQuestion.Read(packet).Name == RoutingTrial.Work ? "198.19.0.4" : "198.19.0.5"));
                trial.Expect(RoutingTrial.Work, "198.19.0.4");
                trial.Publish("wg");
                trial.Expect(RoutingTrial.Work, null);
                trial.Expect(RoutingTrial.Personal, "198.19.0.5");
                trial.Publish();
                trial.Expect(RoutingTrial.Work, null);
                trial.Expect(RoutingTrial.Personal, null);
                trial.Expect(RoutingTrial.Direct, "198.19.0.5");
                trial.Publish("test", "wg");
                trial.Expect(RoutingTrial.Work, "198.19.0.4");
                trial.Expect(RoutingTrial.Personal, "198.19.0.5");
                Equal("5", trial.Calls.ToString());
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
                // The resolver's socket uses its bound path even when the global lookup selects the TUN.
                Equal("11", session.SelectUpstream("work.test").Servers.Single().Index.ToString());
                system.BoundUnreachable = resolver;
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

        private static void ChecksMihomoIPv6Policy()
        {
            using (var trial = new MihomoTrial())
            {
                foreach (var profiles in new[] { new[] { "test", "wg" }, new[] { "wg" },
                    new[] { "test" }, Array.Empty<string>() })
                {
                    trial.Publish(profiles);
                    CheckBlockedIPv6(trial.Session, "2001:db8::42");
                    foreach (var lane in new[] { RoutingTrial.Work, RoutingTrial.Direct, RoutingTrial.Personal })
                    {
                        bool open = lane == RoutingTrial.Direct || profiles.Contains(lane == RoutingTrial.Work ? "test" : "wg");
                        var query = DnsQuestion.AddressQuery(lane);
                        query[query.Length - 3] = 28;
                        var question = DnsQuestion.Read(query);
                        int before = trial.Calls;
                        foreach (bool tcp in new[] { false, true })
                            if (!trial.Ask(query, tcp).Result.SequenceEqual(open ? question.NoData(query) : question.Failure(query)))
                                throw new Exception("Unexpected AAAA response for an open or blocked direction.");
                        Equal(before.ToString(), trial.Calls.ToString());
                        trial.Expect(lane, open ? "198.19.0.4" : null);
                    }
                }
            }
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
            Action configure = () => session.Configure(new RoutingDirections("rest", new[] { direct, rest }),
                new[] { new KeyValuePair<string, DnsUpstream>("rest.conf", new DnsUpstream(25) { Connected = true }) });
            configure();
            if (system.CapturedRouteTables != 0)
                throw new Exception("A TUN default shadowed a valid bound DNS route.");
            system.BoundUnreachable = resolver;
            configure();
            var report = diagnostics.Snapshot();
            if (!report.Any(line => line.Contains("ResolverRouteNotSelected interface=7 code=1168")))
                throw new Exception("Missing bound DNS route failure: " + string.Join(" | ", report));
            if (report.Any(line => line.Contains(resolver.ToString()) || line.Contains(nextHop.ToString())))
                throw new Exception("DNS route logging exposed the resolver or gateway address.");
            if (!report.Any(line => line.Contains("ResolverRouteSnapshot interface=7") &&
                line.Contains("exactRouteCode=0") && line.Contains("boundPrefix=32") && line.Contains("tableCode=0") &&
                line.Contains("if=7/prefix=32") && line.Contains("if=25/prefix=1")))
                throw new Exception("The resolver failure must preserve the /32 and /1 rows: " + string.Join(" | ", report));
            Equal("Ожидание Mihomo.", session.CheckConnection(direct, false));

            configure();
            Equal("1", system.CapturedRouteTables.ToString());
            system.Routes.RemoveWhere(route => route.Address.Equals(resolver));
            system.DropRedirectedHostRoute = true;
            system.Clock = system.Clock.AddSeconds(5);
            configure();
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
            system.BoundUnreachable = null;
            system.RedirectedHost = null;
            configure();
            if (!diagnostics.Snapshot().Any(line => line.EndsWith("ResolverRouteRecovered interface=7 selectedPrefix=32", StringComparison.Ordinal)))
                throw new Exception("The resolver recovery was not recorded.");

            var host = IPAddress.Parse("203.0.113.43");
            system.RedirectedHost = host;
            // Only a transport endpoint needs a physical /32. Application rules live in Mihomo.
            Reject(() => session.ReserveEndpoint(host));
            if (!diagnostics.Snapshot(true).Any(line => line.Contains("RouteNotSelected interface=7") &&
                line.Contains("ip=" + host) && line.Contains("exactRouteCode=0") && line.Contains("boundPrefix=32") &&
                line.Contains("if=25/prefix=1")) || diagnostics.Snapshot().Any(line => line.Contains(host.ToString())))
                throw new Exception("Missing extended endpoint snapshot or address in ordinary diagnostics.");
            int samples = system.CapturedRouteTables;
            Reject(() => session.ReserveEndpoint(host));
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
                    if (!runtime.Contains("persist-key\n") || runtime.Contains("pull-filter ignore persist-tun\n") ||
                        !runtime.Contains("\npersist-tun\n"))
                        throw new InvalidOperationException("A soft restart must respect the profile's persist-tun.");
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
                Equal("Офис", service.Dispatch(new[] { "profile.details", work })[3]);
                Equal("1", Volatile.Read(ref applied).ToString());
                Equal("0", Volatile.Read(ref stopped).ToString());

                service.Dispatch(new[] { "profile.update", work, "Офис", "0", "", "second", "" });
                WaitUntil(() => Volatile.Read(ref applied) == 2);
                Equal("1", Volatile.Read(ref stopped).ToString());
                Equal("3", Volatile.Read(ref started).ToString());
                if (!ReferenceEquals(homeTunnel, pool.Items[home]))
                    throw new Exception("A tunnel of another profile must keep running.");

                service.Dispatch(new[] { "profile.update", home, "Дом", "1", "", "", "" });
                WaitUntil(() => Volatile.Read(ref applied) == 3);
                Equal("2", Volatile.Read(ref stopped).ToString());

                service.Dispatch(new[] { "profile.replace", home, config.Replace("first.example", "third.example") });
                WaitUntil(() => Volatile.Read(ref applied) == 4);
                Equal("3", Volatile.Read(ref stopped).ToString());

                service.Dispatch(new[] { "profile.delete", spare });
                spare = null;
                Reject(() => service.Dispatch(new[] { "profile.delete", work }));
                service.Dispatch(new RoutingDirections("home", new[]
                {
                    new RoutingDirection("work", "Работа", false, "", "work.test"),
                    new RoutingDirection("home", "Личный", true, home, "")
                }).Fields("directions.apply.v2"));
                WaitUntil(() => Volatile.Read(ref applied) == 5);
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

        private static void CountsMihomoFlowsByExit()
        {
            var monitor = TestMonitor(IndependentDirections());
            var work = TestFlow(RoutingTrial.Work, "tcp", "lane-0");
            var personal = TestFlow(RoutingTrial.Personal, "udp", "lane-1");
            var direct = TestFlow(RoutingTrial.Direct, "tcp", "lane-2");
            Observe(monitor, work, personal);
            work.download = 123;
            personal.upload = 456;
            Observe(monitor, work, personal, direct, TestFlow("unknown.test", "tcp", "unknown"));
            var reply = monitor.Reply(false, true);
            if (reply[3] != "[]" || reply[2].Contains(".test") || reply[2].Contains("203.0.113.42"))
                throw new Exception("Monitor counts exposed traffic details.");
            var snapshot = (Dictionary<string, object>)new JavaScriptSerializer()
                .Deserialize<Dictionary<string, object>>(reply[2])["sample"];
            Equal("4|1", snapshot["active"] + "|" + snapshot["unknown"]);
            var lanes = ((System.Collections.ArrayList)snapshot["lanes"]).Cast<Dictionary<string, object>>()
                .ToDictionary(row => (string)row["name"]);
            foreach (string name in new[] { "Work", "Personal", "Direct" })
                Equal("1|1", lanes[name]["active"] + "|" + lanes[name]["seen"]);
            if (Convert.ToDouble(lanes["Work"]["down"]) <= 0 || Convert.ToDouble(lanes["Personal"]["up"]) <= 0 ||
                Convert.ToDouble(lanes["Direct"]["down"]) != 0 || Convert.ToDouble(lanes["Direct"]["up"]) != 0)
                throw new Exception("Activity attributed to the wrong exit.");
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
            string[] sensitive = { "17.253.144.10", "apple.com", "192.0.2.1" };
            if (service.Dispatch(new[] { "directions.diagnostic-report" }).Any(line => sensitive.Any(line.Contains)))
                throw new Exception("The diagnostic report included recorded traffic.");
            if (Directory.GetFiles(catalog, "*", SearchOption.AllDirectories).Any(path => sensitive.Any(File.ReadAllText(path).Contains)))
                throw new Exception("Recorded traffic reached the disk.");
        }

        private static void KeepsTrafficInMemoryAndOutOfTheReport(string catalog)
        {
            var network = new FakeRouting { Physical = 7 };
            var ready = new TaskCompletionSource<EngineMonitor>();
            var service = new RoutingController(catalog, (updates, stop, status) =>
            {
                var reader = PublishTestSession(updates, catalog, network, stop);
                reader.Telemetry = TestMonitor(updates.Current);
                updates.Applied = updates.Current;
                updates.InitialPolicy.TrySetResult(true);
                status("Ready", Array.Empty<string>());
                ready.SetResult(reader.Telemetry);
                return Task.Delay(Timeout.Infinite, stop);
            }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: network.SetGuard, dns: TestListener());
            try
            {
                Equal("traffic|0", string.Join("|", service.Dispatch(new[] { "traffic.status" })));
                Reject(() => service.Dispatch(new[] { "traffic.watch", "yes" }));
                File.WriteAllText(Path.Combine(catalog, "personal.ovpn"), "");
                service.Dispatch(new[] { "start", "personal.ovpn", "", "", "" });
                if (!ready.Task.Wait(3000)) throw new TimeoutException("Monitor did not start.");
                if (service.TrafficTimerRunning) throw new Exception("Idle session started sampling.");
                service.Dispatch(new[] { "directions.diagnostic-report", "startup-dns" });
                if (!service.DiagnosticsRequested() || service.TrafficTimerRunning)
                    throw new Exception("The journal needs warnings, but not connection samples.");
                Equal("[]", service.Dispatch(new[] { "monitor.traffic" })[3]);
                if (service.TrafficTimerRunning) throw new Exception("Reading disabled traffic started sampling.");
                Equal("traffic|1", string.Join("|", service.Dispatch(new[] { "traffic.watch", "1" })));
                // Kept across a restart of the service, as watchTraffic on the Mac.
                var restarted = new RoutingController(catalog, (updates, stop, status) => Task.FromResult(0));
                Equal("traffic|1", string.Join("|", restarted.Dispatch(new[] { "traffic.status" })));
                Equal("[]", restarted.Dispatch(new[] { "monitor.traffic" })[3]);
                if (restarted.TrafficTimerRunning) throw new Exception("Stopped session started sampling.");
                var flow = TestFlow("apple.com", "tcp", "lane-0");
                if (!service.TrafficTimerRunning) throw new Exception("Recording did not start sampling.");
                flow.metadata.destinationIP = "17.253.144.10";
                Observe(ready.Task.Result, flow);
                Equal("traffic|1", string.Join("|", service.Dispatch(new[] { "traffic.status" })));
                Equal("[]", service.Dispatch(new[] { "monitor.status" })[3]);
                var first = service.Dispatch(new[] { "monitor.traffic" })[3];
                Equal(first, service.Dispatch(new[] { "monitor.traffic" })[3]);
                var recorded = new JavaScriptSerializer().Deserialize<Dictionary<string, object>[]>(first).Single();
                Equal("17.253.144.10|apple.com|Личный", recorded["address"] + "|" + recorded["name"] + "|" + recorded["via"]);
                var next = TestFlow("second.test", "udp", "lane-0");
                var updated = Observe(ready.Task.Result, next, flow);
                Equal("second.test|apple.com", string.Join("|", updated.Select(row => row["name"])));
                Equal("[]", service.Dispatch(new[] { "monitor.status" })[3]);
                CheckTrafficPrivacy(service, catalog);
                Equal("traffic|1", string.Join("|", service.Dispatch(new[] { "traffic.clear" })));
                Equal("[]", service.Dispatch(new[] { "monitor.traffic" })[3]);
                Equal("traffic|0", string.Join("|", service.Dispatch(new[] { "traffic.watch", "0" })));
                if (!service.TrafficTimerRunning) throw new Exception("Stopping recording disabled a requested monitor.");
                service.Dispatch(new[] { "directions.stop" });
                WaitUntil(() => service.Dispatch(new[] { "directions.desktop-status" })[2] == "Off");
                if (service.TrafficTimerRunning) throw new Exception("Stopped session kept sampling.");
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
                service.BeginShutdown().GetAwaiter().GetResult();
                File.Delete(Path.Combine(catalog, RoutingDirections.FileName));
            }
        }

        private static void ReportsRecordedTrafficToTheWindow()
        {
            var monitor = TestMonitor(IndependentDirections());
            bool recording = false;
            string fail = null;
            var flow = TestFlow(RoutingTrial.Work, "tcp", "lane-0");
            Observe(monitor, flow);
            var sent = new List<string>();
            var client = new DesktopClient(fields =>
            {
                sent.Add(string.Join("|", fields));
                if (fields[0] == fail) throw new IOException("Simulated pipe disconnect");
                switch (fields[0])
                {
                    case "subscription.agent": return new[] { "agent", "" };
                    case "directions.desktop-status": return new[] { "active", "VPN включён", "Connected", "0" };
                    case "directions.get.v2": return RoutingDirections.Default().Fields("directions.v2");
                    case "profiles.list": return new[] { "profiles" };
                    case "directions.diagnostic-report": return new[] { "diagnostic-report", "1", "Ready" };
                    case "monitor.status": return monitor.Reply(false, recording);
                    case "monitor.traffic": return monitor.Reply(true, recording);
                    case "traffic.watch":
                        recording = fields[1] == "1";
                        goto case "traffic.status";
                    case "traffic.status":
                    case "traffic.clear":
                        return new[] { "traffic", recording ? "1" : "0" };
                    default: throw new Exception("Unexpected command: " + fields[0]);
                }
            }, uri => null);
            var json = new JavaScriptSerializer();
            var state = (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(client.Reply("{\"op\":\"poll\"}"))["state"];
            Equal("True|0", state["traffic_supported"] + "|" + ((System.Collections.ArrayList)state["traffic"]).Count);
            // «Версия» in «Общие».
            Equal(typeof(DesktopClient).Assembly.GetName().Version.ToString(3), state["version"].ToString());
            if (sent.Any(line => line == "monitor.traffic" || line.StartsWith("traffic.", StringComparison.Ordinal)))
                throw new Exception("Traffic was asked while it was not shown.");
            var log = json.Deserialize<Dictionary<string, object>>(client.Reply("{\"op\":\"poll\",\"view_log\":true}"));
            if (log["log"] == null || ((Dictionary<string, object>)log["state"])["monitor"] != null)
                throw new Exception("The journal requires no monitor.");
            state = (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(
                client.Reply("{\"op\":\"poll\",\"view_traffic\":true}"))["state"];
            Equal("False", state["watching_traffic"].ToString());
            if (sent.Any(line => line.StartsWith("monitor.", StringComparison.Ordinal)))
                throw new Exception("An idle diagnostics view requested samples.");
            sent.Clear();
            log = json.Deserialize<Dictionary<string, object>>(
                client.Reply("{\"op\":\"poll\",\"view_log\":true,\"view_monitor\":true}"));
            if (log["log"] == null || ((Dictionary<string, object>)log["state"])["monitor"] == null)
                throw new Exception("Explicit monitoring must keep running on the journal.");
            Equal("1", sent.Count(line => line == "monitor.status").ToString());
            sent.Clear();
            state = (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(
                client.Reply("{\"op\":\"poll\",\"view_log\":true,\"view_monitor\":false}"))["state"];
            if (state["monitor"] != null || sent.Contains("monitor.status"))
                throw new Exception("A stopped monitor must not return its previous sample.");
            recording = true;
            state = (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(
                client.Reply("{\"op\":\"poll\",\"view_traffic\":true}"))["state"];
            if (state["monitor"] != null) throw new Exception("Traffic recording enabled the monitor.");
            Equal("True", state["watching_traffic"].ToString());
            Equal("1", sent.Count(line => line == "monitor.traffic").ToString());
            var entry = (Dictionary<string, object>)((System.Collections.ArrayList)state["traffic"])[0];
            Equal(Guid.Parse(flow.id).ToString("N"), (string)entry["id"]);
            Equal("tcp|private.work.test|Work|False", string.Join("|", entry["proto"], entry["name"],
                entry["via"], entry["mismatch"]));
            object previous = client.CachedTraffic;
            sent.Clear();
            state = (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(
                client.Reply("{\"op\":\"poll\",\"view_traffic\":true,\"view_monitor\":true}"))["state"];
            if (state["monitor"] == null || sent.Contains("monitor.status") || sent.Count(line => line == "monitor.traffic") != 1)
                throw new Exception("Recording and monitoring must use one response.");
            if (previous == null || !ReferenceEquals(previous, client.CachedTraffic))
                throw new Exception("Unchanged traffic was parsed again when monitoring started.");
            client.Reply("{\"op\":\"set_traffic\",\"enabled\":false}");
            if (client.CachedTraffic != null) throw new Exception("Stopped recording retained private rows.");
            Equal("traffic.watch|0", sent.Last(line => line.StartsWith("traffic.watch", StringComparison.Ordinal)));
            client.Reply("{\"op\":\"clear_traffic\"}");
            Equal("traffic.clear", sent.Last(line => line.StartsWith("traffic.", StringComparison.Ordinal)));
            if (sent.Contains("monitor.status") || sent.Count(line => line == "monitor.traffic") != 1)
                throw new Exception("Clearing or stopping recording unexpectedly started monitoring.");

            recording = true;
            Func<int, Dictionary<string, object>> poll = seq =>
                (Dictionary<string, object>)json.Deserialize<Dictionary<string, object>>(
                    client.Reply(json.Serialize(new { op = "poll", seq, view_traffic = true })))["state"];
            poll(1);
            previous = client.CachedTraffic;
            // Same row count, different connection. A cache key based on size is insufficient.
            monitor.Reset(1, true);
            Observe(monitor, TestFlow("other.test", "tcp", "lane-0"));
            var changed = (System.Collections.ArrayList)poll(2)["traffic"];
            Equal("other.test", (string)((Dictionary<string, object>)changed[0])["name"]);
            if (ReferenceEquals(previous, client.CachedTraffic))
                throw new Exception("Changing traffic reused stale rows.");
            client.Reply("{\"op\":\"snapshot\",\"seq\":4,\"view_log\":true}");
            if (client.CachedTraffic != null) throw new Exception("Leaving traffic retained private rows.");
            if (((System.Collections.ArrayList)poll(3)["traffic"]).Count != 0 || client.CachedTraffic != null)
                throw new Exception("A late traffic poll restored rows after leaving the view.");
            poll(5);
            client.Reply("{\"op\":\"clear_traffic\",\"seq\":7}");
            if (client.CachedTraffic != null || ((System.Collections.ArrayList)poll(6)["traffic"]).Count != 0)
                throw new Exception("Clearing connections retained traffic.");
            poll(8);
            fail = "monitor.traffic";
            if (((System.Collections.ArrayList)poll(9)["traffic"]).Count != 0 || client.CachedTraffic != null)
                throw new Exception("A failed history read retained traffic.");
            fail = null;
            poll(10);
            fail = "directions.desktop-status";
            if (poll(11) != null || client.CachedTraffic != null)
                throw new Exception("Losing the service retained traffic.");
        }

        private static void ReportsDiagnosticStateWithoutPrivateNames(string catalog)
        {
            var network = new FakeRouting { Physical = 7 };
            var service = new RoutingController(catalog, async (updates, stop, status) =>
            {
                PublishTestSession(updates, catalog, network, stop);
                updates.Diagnostics.Record(DnsFailure.NoResolvers, 17);
                updates.Applied = updates.Current;
                updates.Health = new Dictionary<string, DirectionHealth> { { "personal", DirectionHealth.Ready } };
                status("private-server.example 198.51.100.8 sample-password", new[] { "personal", "private-site.example" });
                await Task.Delay(Timeout.Infinite, stop);
            }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: network.SetGuard, dns: TestListener());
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
                Equal("dns-check|Проверка DNS: Личный · Mihomo · маршрут открыт. Доступность DNS при открытии не проверяется.",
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

        private static void ChecksDirectionStatusWithoutProbes()
        {
            using (var trial = new MihomoTrial(false))
            {
                var items = trial.Updates.Current.Items;
                Func<RoutingDirection, string> status = item => trial.Session.CheckConnection(item, trial.Session.MihomoPublished);
                foreach (var item in items) Equal("Ожидание Mihomo.", status(item));
                const string open = "Mihomo · маршрут открыт. Доступность DNS при открытии не проверяется.";
                const string blocked = "Направление заблокировано. Ожидание проверки VPN.";
                const string direct = "Mihomo · прямой DNS отдельно не проверялся.";
                trial.Publish("wg");
                Equal(blocked, status(items[0]));
                Equal(open, status(items[1]));
                Equal(direct, status(items[2]));
                trial.Publish("test");
                Equal(open, status(items[0]));
                Equal(blocked, status(items[1]));
                Equal(direct, status(items[2]));
                Equal("0", trial.Calls.ToString());
            }
        }

        private static void ChecksPassiveMihomoCommands(string catalog)
        {
            const string unavailable = "Проверка сервера для этого направления пока недоступна.";
            var network = new FakeRouting { Physical = 7 };
            int queries = 0;
            var service = new RoutingController(catalog, (updates, stop, status) =>
            {
                var reader = PublishTestSession(updates, catalog, network, stop);
                reader.TestExchange = packet => {
                    Interlocked.Increment(ref queries);
                    return Task.FromResult(AnswerA(packet, "198.19.0.4"));
                };
                updates.Applied = updates.Current;
                updates.Health = new Dictionary<string, DirectionHealth> { { "personal", DirectionHealth.Ready } };
                status("Ready", Array.Empty<string>());
                return Task.Delay(Timeout.Infinite, stop);
            }, bootId: () => "one", networkIdentity: () => "ethernet", setGuard: network.SetGuard, dns: TestListener());
            try
            {
                Equal(unavailable, service.Dispatch(new[] { "directions.check-server", "personal" })[0]);
                Equal("Маршрутизация ещё не подключена.", service.Dispatch(new[] { "directions.check-connection", "personal" })[0]);
                service.Dispatch(new[] { "start", "personal.ovpn", "", "", "" });
                WaitUntil(() => service.Dispatch(new[] { "directions.desktop-status" })[2] == "Connected");
                Equal("Направление выключено или недоступно.", service.Dispatch(new[] { "directions.check-connection", "work" })[0]);
                Equal(unavailable, service.Dispatch(new[] { "directions.check-server", "personal" })[0]);
                var line = service.Dispatch(new[] { "directions.check-connection", "personal" }).Single();
                Equal("Личный · Mihomo · маршрут открыт. Доступность DNS при открытии не проверяется.", line);
                Equal("dns-check|Проверка DNS: " + line, string.Join("|", service.Dispatch(new[] { "directions.dns-check" })));
                Equal("0", queries.ToString());
            }
            finally
            {
                service.Dispatch(new[] { "directions.stop" });
                service.BeginShutdown().GetAwaiter().GetResult();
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
