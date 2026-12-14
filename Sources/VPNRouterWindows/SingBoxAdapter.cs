#if SINGBOX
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
        private VirtualAdapter virtualAdapter;

        // Only the synthetic prefixes enter this TUN. The engine is never given
        // VPN credentials or a system default route. WFP checks each real exit.
        internal sealed partial class VirtualAdapter
        {
            private readonly SplitRoutingSession owner;
            private readonly LeakProtection filters;
            private readonly HashSet<TcpClient> peers = new HashSet<TcpClient>();
            private readonly CancellationTokenSource lifetime = new CancellationTokenSource();
            private readonly DnsForwarder forwarder;
            private Action withdrawEngine;
            private readonly string name = "cmip-" + Guid.NewGuid().ToString("N").Substring(0, 12);
            private string directory;
            private VpnProcess process;
            private volatile bool stopping, failed;

            internal VirtualAdapter(SplitRoutingSession owner, LeakProtection filters)
            {
                this.owner = owner;
                this.filters = filters;
                forwarder = new DnsForwarder(owner, owner.diagnostics, owner.querySocket);
            }

            private void Extract(string file)
            {
                using (var input = Assembly.GetExecutingAssembly().GetManifestResourceStream("Commutator." + file))
                using (var output = new FileStream(Path.Combine(directory, file), FileMode.CreateNew,
                    FileAccess.Write, FileShare.None)) input.CopyTo(output);
            }

            internal long ImageMs { get; private set; }
            internal long ProcessMs { get; private set; }
            internal long ReadyMs { get; private set; }
            internal string StartupStage { get; set; }

            internal string StartupError(Exception error)
            {
                string detail = RoutingJournal.Error(error);
                try
                {
                    if (process != null && process.WaitForExit(0)) detail += " exit=" + process.ExitCode;
                }
                catch (System.ComponentModel.Win32Exception) { }
                return "Ошибка запуска sing-box · " + StartupStage + " · " + detail;
            }

            internal uint Start(string catalog, IPPrefix[] pools, CancellationToken stop)
            {
                var elapsed = Stopwatch.StartNew();
                StartupStage = "подготовка файлов";
                if ((File.GetAttributes(catalog) & FileAttributes.ReparsePoint) != 0) throw new IOException();
                directory = Path.Combine(catalog, "run-" + Guid.NewGuid().ToString("N"));
                if ((Directory.CreateDirectory(directory).Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException();
                Extract("sing-box.exe");
                Extract("libcronet.dll");
                ImageMs = elapsed.ElapsedMilliseconds;
                stop.ThrowIfCancellationRequested();
                string executable = Path.Combine(directory, "sing-box.exe");
                StartupStage = "подготовка конфигурации";
                string config = Configuration(pools);
                StartupStage = "защита портов DNS в WFP";
                withdrawEngine = filters.ProtectNativeEngine(executable, dnsPort,
                    resolvers.Values.Select(l => ((IPEndPoint)l.LocalEndpoint).Port).ToArray());
                foreach (var pair in resolvers) AcceptQueries(pair.Key, pair.Value);
                StartupStage = "запись конфигурации";
                using (var stream = new FileStream(Path.Combine(directory, "sing-box.json"),
                    FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(false))) writer.Write(config);
                StartupStage = "запуск процесса";
                process = VpnProcess.Start(executable, "run -c sing-box.json", directory);
                ProcessMs = elapsed.ElapsedMilliseconds - ImageMs;

                StartupStage = "ожидание адаптера TUN";
                var timer = Stopwatch.StartNew();
                while (timer.Elapsed < TimeSpan.FromSeconds(15))
                {
                    stop.ThrowIfCancellationRequested();
                    if (!Poll()) throw new IOException();
                    try
                    {
                        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
                            n.Name == name && n.OperationalStatus == OperationalStatus.Up);
                        if (adapter != null)
                        {
                            var properties = adapter.GetIPProperties();
                            if (pools.All(p => properties.UnicastAddresses.Any(a => a.Address.Equals(p.Address) &&
                                a.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred)))
                            {
                                int index = pools.Select(p => p.IsIPv6 ? properties.GetIPv6Properties().Index :
                                    properties.GetIPv4Properties().Index).Distinct().Single();
                                StartupStage = "ожидание локального DNS";
                                if (index > 0 && DnsReady())
                                {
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

            internal int ProcessId { get { return process.ProcessId; } }

            internal bool MoreWork { get { return false; } }

            internal bool Alive
            {
                get
                {
                    if (stopping || failed) return false;
#if SINGBOX_TEST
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
                foreach (var channel in channels) if (channel != null) channel.Close();
                foreach (var listener in resolvers.Values) listener.Stop();
                lock (peers) foreach (var peer in peers.ToArray()) peer.Close();
                try
                {
                    if (withdrawEngine != null) filters.RevokeEngineHosts((ip, index) => true);
                }
                finally
                {
                    StopProcess();
                }
            }

            private void StopProcess()
            {
                try
                {
                    if (process != null && !process.WaitForExit(0))
                    {
                        process.SignalStop();
                        if (!process.WaitForExit(750)) process.Terminate();
                        if (!process.WaitForExit(5000)) throw new IOException();
                    }
                }
                finally
                {
                    if (process != null) process.Dispose();
                    try
                    {
                        if (withdrawEngine != null) withdrawEngine();
                    }
                    finally
                    {
                        if (directory != null) VpnProfiles.ClearRuntimeDirectories(new[] { directory });
                    }
                }
            }
        }
    }
}
#endif
