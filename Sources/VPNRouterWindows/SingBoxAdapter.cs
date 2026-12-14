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
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        private VirtualAdapter virtualAdapter;

        // Only the synthetic prefixes enter this TUN. The engine is never given
        // VPN credentials, a default route or a direct Internet outbound.
        internal sealed partial class VirtualAdapter
        {
            private readonly SplitRoutingSession owner;
            private readonly IVirtualConnector connector;
            private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            private readonly HashSet<TcpClient> peers = new HashSet<TcpClient>();
            private readonly string user = Secret(), password = Secret();
            private readonly string name = "cmip-" + Guid.NewGuid().ToString("N").Substring(0, 12);
            private string directory;
            private VpnProcess process;
            private Task accepting;
            private volatile bool stopping, failed;

            internal VirtualAdapter(SplitRoutingSession owner, IVirtualConnector connector)
            {
                this.owner = owner;
                this.connector = connector;
            }

            private static string Secret()
            {
                var bytes = new byte[24];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
                return Convert.ToBase64String(bytes);
            }

            private string Configuration(IPPrefix[] pools)
            {
                var tun = new
                {
                    type = "tun", tag = "aliases", interface_name = name,
                    address = pools.Select(p => p.Address + (p.IsIPv6 ? "/128" : "/32")).ToArray(),
                    mtu = 1500, auto_route = false, dns_mode = "disabled", stack = "gvisor"
                };
                var relay = new
                {
                    type = "socks", tag = "service", server = "127.0.0.1",
                    server_port = ((IPEndPoint)listener.LocalEndpoint).Port, version = "5",
                    username = user, password = password,
                    udp_over_tcp = new { enabled = true, version = 2 }
                };
                return new JavaScriptSerializer().Serialize(new
                {
                    log = new { disabled = true }, inbounds = new[] { tun },
                    outbounds = new[] { relay }, route = new { final = "service" }
                });
            }

            private void Extract(string file)
            {
                using (var input = Assembly.GetExecutingAssembly().GetManifestResourceStream("Commutator." + file))
                using (var output = new FileStream(Path.Combine(directory, file), FileMode.CreateNew,
                    FileAccess.Write, FileShare.None)) input.CopyTo(output);
            }

            internal uint Start(string catalog, IPPrefix[] pools, CancellationToken stop)
            {
                if ((File.GetAttributes(catalog) & FileAttributes.ReparsePoint) != 0) throw new IOException();
                directory = Path.Combine(catalog, "run-" + Guid.NewGuid().ToString("N"));
                if ((Directory.CreateDirectory(directory).Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException();
                Extract("sing-box.exe");
                Extract("libcronet.dll");
                stop.ThrowIfCancellationRequested();
                listener.ExclusiveAddressUse = true;
                listener.Start(256);
                accepting = AcceptPeers();
                using (var stream = new FileStream(Path.Combine(directory, "sing-box.json"),
                    FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(false))) writer.Write(Configuration(pools));
                process = VpnProcess.Start(Path.Combine(directory, "sing-box.exe"), "run -c sing-box.json", directory);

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
                                if (index > 0) return (uint)index;
                            }
                        }
                    }
                    catch (NetworkInformationException) { }
                    stop.WaitHandle.WaitOne(100);
                }
                throw new TimeoutException();
            }

            internal bool MoreWork { get { return false; } }

            internal bool Alive
            {
                get { return !stopping && !failed && !accepting.IsCompleted && !process.WaitForExit(0); }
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

            // Called under the session lock. Never join a relay that might be
            // waiting for that lock to check or relinquish its WFP reservation.
            internal void Stop()
            {
                stopping = true;
                listener.Stop();
                lock (peers) foreach (var peer in peers.ToArray()) peer.Close();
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
                    if (directory != null) VpnProfiles.ClearRuntimeDirectories(new[] { directory });
                }
            }
        }
    }
}
#endif
