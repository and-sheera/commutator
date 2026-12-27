using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        internal const string EngineName = "Mihomo";
        internal const string EngineVersion = EngineName + " 1.19.35";

        // Only the unified build supplies credentials, in the service-only runtime directory.
        internal sealed partial class VirtualAdapter
        {
            private readonly SplitRoutingSession owner;
            private readonly LeakProtection filters;
            private readonly CancellationTokenSource lifetime = new CancellationTokenSource();
            private int dnsPort;
            private readonly string name = "cmip-" + Guid.NewGuid().ToString("N").Substring(0, 12);
            private string directory;
            private VpnProcess process;
            private volatile bool stopping;
            private readonly Stack<Action> engineGrants = new Stack<Action>();

            // Only a replacement inside the same WFP session needs explicit revocation.
            // Final shutdown disposes the entire dynamic session first.
            internal void RetirePlan()
            {
                Stop();
                lock (owner.gate)
                {
                    if (owner.retired || owner.protection != filters) throw new OperationCanceledException();
                    while (engineGrants.Count != 0) engineGrants.Pop()();
                }
            }

            internal VirtualAdapter(SplitRoutingSession owner, LeakProtection filters)
            {
                this.owner = owner;
                this.filters = filters;
            }

            internal RoutingDirection Work { get; private set; }

            // Kept only in this reader, bounded by the current FakeIP pool. Access under owner.gate.
            private readonly Dictionary<IPAddress, string> workAliases = new Dictionary<IPAddress, string>();
            internal IEnumerable<IPv4Network> ChangingAliases(Func<string, bool> moved)
            {
                return workAliases.Where(p => moved(p.Value)).Select(p => new IPv4Network(IPv4Network.Number(p.Key), 32));
            }

            internal static void WriteWorkRoutes(string folder, IPv4Network[] networks, bool replace)
            {
                WriteProvider(folder, "work-routes", networks.Select(n => IPPrefix.From(n).ToString()), replace);
            }

            internal static void WriteWorkDomains(string folder, string[] domains, bool replace)
            {
                WriteProvider(folder, "work-domains", domains.Select(d => "+." + d), replace);
            }

            private static void WriteProvider(string folder, string provider, IEnumerable<string> values, bool replace)
            {
                var path = Path.Combine(folder, provider + ".txt");
                var temp = Path.Combine(folder, provider + ".tmp");
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
                {
                    writer.WriteLine("# Commutator");
                    foreach (var value in values) writer.WriteLine(value);
                }
                AtomicFile.Commit(temp, path, replace);
            }

            internal void UpdateWorkRules(DirectionRules before, DirectionRules after, Func<string, bool> moved,
                CancellationToken stop)
            {
#if MIHOMO_TEST
                if (TestRoutes != null) { TestRoutes(before, after); return; }
#endif
                bool networks = !new HashSet<IPv4Network>(before.Networks).SetEquals(after.Networks);
                if (moved != null) WriteWorkDomains(directory, after.Domains, true);
                if (networks) WriteWorkRoutes(directory, after.Networks, true);
                Telemetry.UpdateWorkRoutes(process, before.Networks, after.Networks, stop, moved, after.Domains.Length);
            }

            private const string ConfigFile = "mihomo.json";
            private const string EngineHash = "C9FD94DDD922BBF0151D046F3B3DB4F4BE02DA9F8BFC32CF288ACDE0CD507F27";

            internal static FileStream OpenMihomo(string catalog)
            {
                string path = Path.Combine(catalog, "mihomo.exe");
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
                // Deny replacement or writes from the hash check through CreateProcess.
                var image = File.OpenRead(path);
                try
                {
                    using (var sha = new System.Security.Cryptography.SHA256Cng())
                        if (BitConverter.ToString(sha.ComputeHash(image)).Replace("-", "") != EngineHash)
                            throw new InvalidDataException();
                    return image;
                }
                catch { image.Dispose(); throw; }
            }

            internal long ImageMs { get; private set; }
            internal long ProcessMs { get; private set; }
            internal long ReadyMs { get; private set; }
            private const string WaitingForDns = "ожидание локального DNS";
            internal string StartupStage { get; set; }


            private string StartupError(Exception error, out bool exited)
            {
                string detail = RoutingJournal.Error(error);
                exited = false;
                try
                {
                    exited = process != null && process.WaitForExit(0);
                    if (exited) detail += " exit=" + process.ExitCode;
                }
                catch (System.ComponentModel.Win32Exception) { }
                return "Ошибка запуска " + EngineName + " · " + StartupStage + " · " + detail;
            }

            internal uint Start(string catalog, IPPrefix[] pools, CancellationToken stop, RoutingUpdates updates = null)
            {
                var elapsed = Stopwatch.StartNew();
                StartupStage = "подготовка файлов";
                if ((File.GetAttributes(catalog) & FileAttributes.ReparsePoint) != 0) throw new IOException();
                directory = Path.Combine(catalog, "run-" + Guid.NewGuid().ToString("N"));
                if ((Directory.CreateDirectory(directory).Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException();
                // CLI overrides include controller endpoints and post-up scripts.
                // Never inherit a machine-wide override in a LocalSystem child.
                if (Environment.GetEnvironmentVariables().Keys.Cast<string>().Any(key =>
                    key.StartsWith("CLASH_", StringComparison.OrdinalIgnoreCase) || key.StartsWith("MIHOMO_", StringComparison.OrdinalIgnoreCase))) throw new InvalidOperationException();
                StartupStage = "проверка установленного mihomo.exe";
                using (var image = OpenMihomo(catalog))
                {
                    ImageMs = elapsed.ElapsedMilliseconds;
                    Launch(image.Name, pools, stop, updates);
                }
                ProcessMs = elapsed.ElapsedMilliseconds - ImageMs;
                uint index = WaitForTun(pools, stop, updates);
                if (Work != null)
                {
                    StartupStage = "проверка сетей OpenVPN в Mihomo";
                    using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
                    {
                        deadline.CancelAfter(3000);
                        var rules = owner.policy.EngineRules(Work);
                        Telemetry.VerifyWorkRoutes(process, rules.Networks.Length, deadline.Token, rules.Domains.Length);
                    }
                }
                return index;
            }

            private void Launch(string executable, IPPrefix[] pools, CancellationToken stop, RoutingUpdates updates)
            {
                stop.ThrowIfCancellationRequested();
                StartupStage = "подготовка конфигурации";
                const string arguments = "-d . -f " + ConfigFile;
                if (unifiedPlan == null || updates == null) throw new InvalidDataException();
                string config = unifiedPlan;
                if (Work != null)
                {
                    var rules = owner.policy.EngineRules(Work);
                    WriteWorkRoutes(directory, rules.Networks, false);
                    WriteWorkDomains(directory, rules.Domains, false);
                }
                foreach (var ip in endpoints)
                    engineGrants.Push(owner.ReserveTransport(new TransportPermission(executable, ip, false)));
                stop.ThrowIfCancellationRequested();
                StartupStage = "защита портов DNS в WFP";
                lock (owner.gate)
                {
                    if (owner.retired) throw new OperationCanceledException();
                    engineGrants.Push(filters.ProtectNativeEngine(executable, dnsPort, Array.Empty<int>(), Telemetry == null ? 0 : Telemetry.Port));
                    if (owner.taps.Count != 0) engineGrants.Push(filters.PermitTapDns(owner.taps.Values));
                }
                StartupStage = "запись конфигурации";
                using (var stream = new FileStream(Path.Combine(directory, ConfigFile),
                    FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(false))) writer.Write(config);
                stop.ThrowIfCancellationRequested();
                StartupStage = "запуск процесса";
                // Recheck the link outside sessionGate, then commit only the current plan.
                if (!updates.ConfirmStartup() || !updates.TryCommitMihomo(owner, owner.configured, stop, ClaimCache, pool: true))
                    throw new OperationCanceledException();
                updates.Trace(EngineVersion + " · " + PoolUsage + " · DNS-путей VPN=" + checks.Length +
                    " · TAP=" + owner.taps.Count + " · прямой выход=" + (hasDirect ? "да" : "нет"));
                process = VpnProcess.Start(executable, arguments, directory);
            }

            private uint WaitForTun(IPPrefix[] pools, CancellationToken stop, RoutingUpdates updates)
            {
                StartupStage = "ожидание адаптера TUN";
                var timer = Stopwatch.StartNew();
                while (timer.Elapsed < TimeSpan.FromSeconds(15))
                {
                    stop.ThrowIfCancellationRequested();
                    if (updates.Current != owner.configured) throw new OperationCanceledException();
                    if (!Poll()) throw new IOException();
                    try
                    {
                        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
                            n.Name == name && n.OperationalStatus == OperationalStatus.Up);
                        if (adapter != null)
                        {
                            var properties = adapter.GetIPProperties();
                            if (pools.All(p => properties.UnicastAddresses.Any(a =>
                                a.Address.Equals(TunAddress(p)) &&
                                a.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred)))
                            {
                                int index = pools.Select(p => p.IsIPv6 ? properties.GetIPv6Properties().Index :
                                    properties.GetIPv4Properties().Index).Distinct().Single();
                                // Bind the index while the randomly named TUN still owns
                                // the expected address, before waiting for DNS.
                                if (index <= 0 || AdapterFailure((uint)index) != null) throw new IOException();
                                StartupStage = WaitingForDns;
                                if (index > 0 &&
                                    UnifiedTun.Captures(WindowsIPv4.ReadRoutes(), (uint)index) &&
                                    DnsReady(stop))
                                {
                                    File.Delete(Path.Combine(directory, ConfigFile));
                                    unifiedPlan = null;
                                    ReadyMs = timer.ElapsedMilliseconds;
                                    return (uint)index;
                                }
                            }
                        }
                    }
                    catch (NetworkInformationException) { }
                    stop.WaitHandle.WaitOne(100);
                }
                throw new TimeoutException();
            }


            internal bool Alive
            {
                get
                {
                    if (stopping) return false;
#if MIHOMO_TEST
                    if (TestExchange != null) return true;
#endif
                    return !process.WaitForExit(0);
                }
            }

            internal bool Poll()
            {
                lock (owner.gate)
                {
                    if (stopping) return false;
                    if (!Alive) throw new IOException();
                    return true;
                }
            }

            // Shutdown holds the routing lock. Never join pending DNS workers
            // that may still have to acquire the same lock.
            internal void Stop()
            {
                stopping = true;
                lifetime.Cancel();
                // EndSession closes all dynamic WFP filters before terminating the job.
                StopProcess();
            }

            private void StopProcess()
            {
                try
                {
                    if (process != null && !process.WaitForExit(0))
                    {
                        process.SignalStop();
                        bool clean = process.WaitForExit(2500);
                        if (!clean) process.Terminate();
                        if (!process.WaitForExit(5000)) throw new IOException();
                        if (clean && process.ExitCode == 0 && directory != null)
                        {
                            // Without a checkpoint the next session starts with an empty cache.
                            try { SaveCache(); }
                            catch (IOException) { }
                            catch (UnauthorizedAccessException) { }
                        }
                    }
                }
                finally
                {
                    if (process != null)
                    {
                        process.Dispose();
                        // Retrying directory cleanup must not wait on a disposed handle.
                        process = null;
                    }
                    {
                        if (directory != null) VpnProfiles.ClearRuntimeDirectories(new[] { directory });
                    }
                }
            }
        }
    }
}
