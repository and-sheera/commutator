using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed class XrayTunnel : RoutingTunnel
    {
        private static readonly IPAddress[] Dns = { IPAddress.Parse("1.1.1.1"), IPAddress.Parse("8.8.8.8") };
        public const string RuntimeConfigFile = "xray.json";
        private const string ProbeHost = "cp.cloudflare.com";
        private readonly string name = "cmxray-" + Guid.NewGuid().ToString("N").Substring(0, 12);
        private readonly string user = Guid.NewGuid().ToString("N"), password = Guid.NewGuid().ToString("N");
        private readonly Stopwatch probeInterval = new Stopwatch();
        private readonly VpnProfiles profiles;
        private string adapterId;
        private int probePort, misses;
        private Task<bool> probe;
        private VpnProcess process;
        public string ProfileFingerprint { get; private set; }

        public XrayTunnel(VpnProfiles profiles) { this.profiles = profiles; Protocol = "Xray"; }

        protected override void StartChecking() { Refresh(null); }

        // The service tests stand a SOCKS door of their own in for the engine's.
        internal XrayTunnel(int probePort, string user, string password)
        {
            this.probePort = probePort;
            this.user = user;
            this.password = password;
        }

        public static string InstalledExecutable(string catalog)
        {
            // Restrict execution to the service's ACL-protected catalog because WFP permits the engine's transport.
            string directory = Path.Combine(catalog, "Xray");
            string path = Path.Combine(directory, "xray.exe"), dll = Path.Combine(directory, "wintun.dll");
            return Directory.Exists(directory) && File.Exists(path) && File.Exists(dll) &&
                new[] { catalog, directory, path, dll }.All(item => (File.GetAttributes(item) & FileAttributes.ReparsePoint) == 0) ? path : null;
        }

        public async Task StartAsync(string executable, XrayProfile profile, IPAddress endpoint, IPAddress download,
            uint networkIndex, CancellationToken stop, System.Collections.Generic.IEnumerable<RoutingTunnel> pending)
        {
            stop.ThrowIfCancellationRequested();
            ProfileFingerprint = profile.Fingerprint;
            var adapters = NetworkInterface.GetAllNetworkInterfaces();
            var physical = adapters.FirstOrDefault(adapter => adapter.Supports(NetworkInterfaceComponent.IPv4) &&
                adapter.GetIPProperties().GetIPv4Properties().Index == networkIndex);
            if (physical == null)
                throw new OpenVpnSessionException("Не найден адаптер обычной сети для Xray.");
            var occupied = adapters.SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses.Select(entry => entry.Address))
                .Concat(pending.SelectMany(item => item.ReservedAddresses))
                .ToArray();
            // Allocate a /30 per tunnel, in the same benchmarking range as the macOS implementation.
            var address = Enumerable.Range(0, 16384).Select(slot => new IPAddress(new byte[]
                { 198, 18, (byte)(slot / 64), (byte)(slot % 64 * 4 + 1) })).FirstOrDefault(candidate => !occupied.Contains(candidate));
            if (address == null)
                throw new OpenVpnSessionException("Не удалось выделить адрес туннеля Xray.");
            ReservedAddresses = new[] { address };
            // The previous Xray may not yet be listening on its assigned loopback port.
            var reserved = pending.OfType<XrayTunnel>().Select(item => item.probePort).ToArray();
            for (int attempt = 0; attempt < 16; ++attempt)
            {
                var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
                try
                {
                    listener.Start();
                    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                    if (reserved.Contains(port)) continue;
                    probePort = port;
                    break;
                }
                finally { listener.Stop(); }
            }
            if (probePort == 0) throw new OpenVpnSessionException("Не удалось выделить локальный порт Xray.");
            string config = Path.Combine(profiles.CreateRuntimeDirectory(RuntimeDirectories), RuntimeConfigFile);
            File.WriteAllText(config, profile.RuntimeConfig(endpoint, name, physical.Name, address, probePort, user, password, download),
                OpenVpnProfile.Utf8);
            try { process = VpnProcess.Start(executable, "run -c \"" + config + "\"", Path.GetDirectoryName(executable)); }
            catch (Win32Exception) { throw new OpenVpnSessionException("Не удалось запустить Xray. Проверьте установку движка."); }
            WasRequested = true;
            var timer = Stopwatch.StartNew();
            while (timer.ElapsedMilliseconds < 20000 && !HasExited)
            {
                stop.ThrowIfCancellationRequested();
                var adapter = FindAdapter();
                if (adapter != null && adapter.OperationalStatus == OperationalStatus.Up)
                {
                    var properties = adapter.GetIPProperties();
                    var ipv4 = properties.GetIPv4Properties();
                    if (ipv4 != null && properties.UnicastAddresses.Any(entry => entry.Address.Equals(address)))
                    {
                        adapterId = adapter.Id;
                        uint index = (uint)ipv4.Index;
                        Upstream = new DnsUpstream(index)
                        {
                            // Public resolver addresses can be identical across tunnels. The local SOCKS
                            // listener lets this direction reach them without competing for an IPv4 host route.
                            TunnelResolvers = Dns.Select(server => new DnsServer(server, index, ResolveDns)).ToArray()
                        };
                        return;
                    }
                }
                await Task.Delay(150, stop);
            }
            throw new OpenVpnSessionException("Xray не создал сетевой адаптер. Проверьте профиль и установку Xray и Wintun.");
        }

        public override bool HasExited { get { return process != null && process.WaitForExit(0); } }
        public override bool StartupFailed { get { return HasExited || misses >= 2; } }
        public override string DisconnectedMessage
        {
            get { return misses >= 2 ? "Сервер Xray не отвечает" : "Подключение к Xray…"; }
        }

        public override Task<string> ExitMessageAsync()
        {
            return Task.FromResult("Xray завершился. Проверьте профиль и перезапустите направление.");
        }

        public override bool Refresh(Action<IPAddress> reserve)
        {
            bool connected = Upstream.Connected;
            var adapter = FindAdapter();
            if (HasExited || adapter == null || adapter.Id != adapterId || adapter.OperationalStatus != OperationalStatus.Up)
                connected = false;
            else
            {
                if (probe != null && probe.IsCompleted)
                {
                    bool reachable = probe.GetAwaiter().GetResult();
                    misses = reachable ? 0 : misses + 1;
                    connected = reachable || (connected && misses < 2);
                    probe = null;
                }
                if (probe == null && (!probeInterval.IsRunning || probeInterval.ElapsedMilliseconds >= (connected ? 5000 : 1500)))
                {
                    probe = ProbeAsync();
                    probeInterval.Restart();
                }
            }
            bool changed = connected != Upstream.Connected;
            Upstream.Connected = connected;
            return changed;
        }

        public async Task<bool> ProbeAsync(int milliseconds = 4000, CancellationToken stop = default(CancellationToken))
        {
            using (var client = new TcpClient(AddressFamily.InterNetwork))
            {
                var request = RequestStatusAsync(client);
                using (var timer = CancellationTokenSource.CreateLinkedTokenSource(stop))
                {
                    if (await Task.WhenAny(request, Task.Delay(milliseconds, timer.Token)) != request)
                        client.Client.Close();
                    timer.Cancel();
                    return await request;
                }
            }
        }

        private async Task<bool> RequestStatusAsync(TcpClient client)
        {
            try
            {
                var target = new byte[] { 3, (byte)ProbeHost.Length }.Concat(Encoding.ASCII.GetBytes(ProbeHost))
                    .Concat(new byte[] { 0, 80 }).ToArray();
                using (var stream = await ConnectSocksAsync(client, target))
                {
                    await SendAsync(stream, Encoding.ASCII.GetBytes("GET /generate_204 HTTP/1.1\r\nHost: " + ProbeHost + "\r\nConnection: close\r\n\r\n"));
                    string status = Encoding.ASCII.GetString(await ReadAsync(stream, 13));
                    return status == "HTTP/1.1 204 " || status == "HTTP/1.0 204 ";
                }
            }
            catch (SocketException) { return false; }
            catch (IOException) { return false; }
            catch (InvalidOperationException) { return false; }
        }

        private byte[] ResolveDns(IPAddress address, byte[] request, CancellationToken stop)
        {
            try
            {
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
                // TcpClient.Close clears the socket while .NET Framework's ConnectAsync may still need it.
                using (deadline.Token.Register(client.Client.Close))
                {
                    deadline.CancelAfter(SplitDnsProxy.TimeoutMilliseconds);
                    var target = new byte[] { 1 }.Concat(address.GetAddressBytes()).Concat(new byte[] { 0, 53 }).ToArray();
                    using (var stream = ConnectSocksAsync(client, target).GetAwaiter().GetResult())
                    {
                        SplitDnsProxy.WriteFrame(stream, request);
                        return SplitDnsProxy.ReadFrame(stream);
                    }
                }
            }
            catch (InvalidOperationException error) { throw new IOException("The Xray DNS connection was closed.", error); }
        }

        private async Task<NetworkStream> ConnectSocksAsync(TcpClient client, byte[] target)
        {
            await client.ConnectAsync(IPAddress.Loopback, probePort);
            var stream = client.GetStream();
            await SendAsync(stream, new byte[] { 5, 1, 2 });
            var method = await ReadAsync(stream, 2);
            if (method[0] != 5 || method[1] != 2)
                throw new IOException();
            await SendAsync(stream, new byte[] { 1, (byte)user.Length }.Concat(Encoding.ASCII.GetBytes(user))
                .Concat(new[] { (byte)password.Length }).Concat(Encoding.ASCII.GetBytes(password)).ToArray());
            var auth = await ReadAsync(stream, 2);
            if (auth[0] != 1 || auth[1] != 0)
                throw new IOException();
            await SendAsync(stream, new byte[] { 5, 1, 0 }.Concat(target).ToArray());
            var reply = await ReadAsync(stream, 4);
            if (reply[0] != 5 || reply[1] != 0)
                throw new IOException();
            int boundSize;
            switch (reply[3])
            {
                case 1: boundSize = 4; break;
                case 3: boundSize = (await ReadAsync(stream, 1))[0]; break;
                case 4: boundSize = 16; break;
                default: throw new IOException();
            }
            await ReadAsync(stream, boundSize + 2);
            return stream;
        }

        private static Task SendAsync(NetworkStream stream, byte[] request)
        {
            return stream.WriteAsync(request, 0, request.Length);
        }

        private static async Task<byte[]> ReadAsync(NetworkStream stream, int length)
        {
            var data = new byte[length];
            int offset = 0;
            while (offset < length)
            {
                int count = await stream.ReadAsync(data, offset, length - offset);
                if (count == 0)
                    throw new EndOfStreamException();
                offset += count;
            }
            return data;
        }

        private NetworkInterface FindAdapter()
        {
            return NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(adapter => adapter.Name == name);
        }

        public override bool IsRestored() { return FindAdapter() == null; }

        public override void SignalStop()
        {
            if (process != null)
                process.SignalStop();
        }

        public override async Task WaitForExitAsync()
        {
            if (process == null)
                return;
            await Task.Run(() =>
            {
                if (!process.WaitForExit(5000))
                {
                    process.Terminate();
                    if (!process.WaitForExit(5000))
                        throw new OpenVpnSessionException("Не удалось остановить Xray. Повторите выключение.");
                }
            });
            if (probe != null)
                await probe;
            var timer = Stopwatch.StartNew();
            while (!IsRestored() && timer.ElapsedMilliseconds < 5000)
                await Task.Delay(100);
        }

        public override void Dispose()
        {
            if (process != null)
                process.Dispose();
        }
    }
}
