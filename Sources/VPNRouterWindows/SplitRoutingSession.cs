using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed class SplitRoutingSession
    {
        private const string RouteFile = "routes.v1";
        private const string DnsRule = "Commutator-Windows-DirectDomain-68df57e8";
        private const string RouteNotSelected = "Windows не выбрала маршрут нужного направления.";
        public const byte BindingLifetime = 60;
        private const uint NotFound = 1168, AlreadyExists = 5010;
        private static readonly IPAddress[] HalfNetworks = { IPAddress.Any, IPAddress.Parse("128.0.0.0") };
        private readonly object gate = new object();
        private readonly IPv4Route gateway;
        private readonly string routeFile;
        private readonly DnsUpstream direct;
        private readonly IPAddress[] networkDns;
        private readonly Dictionary<IPAddress, Binding> bindings = new Dictionary<IPAddress, Binding>();
        private readonly HashSet<IPAddress> pendingPaths = new HashSet<IPAddress>();
        private readonly HashSet<ManagedRoute> routes = new HashSet<ManagedRoute>();
        private readonly HashSet<ManagedRoute> retryRoutes = new HashSet<ManagedRoute>();
        private Dictionary<string, DnsUpstream> upstreams = new Dictionary<string, DnsUpstream>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<IPAddress, int> endpoints = new Dictionary<IPAddress, int>();
        private RoutingPolicy policy;
        private IReadOnlyDictionary<IPv4Network, uint> networks = new Dictionary<IPv4Network, uint>();
        private Dictionary<IPAddress, DnsUpstream> resolvers = new Dictionary<IPAddress, DnsUpstream>();
        private readonly Dictionary<string, IPAddress[]> endpointNames = new Dictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase);
        private HashSet<string> connected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private HashSet<string> ownDns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private bool policyReady;
        private DateTime nextMaintenance;
        private uint fallbackIndex;
        private bool policyAttempted;
        private SplitDnsProxy proxy;
        private readonly DnsDiagnostics diagnostics;
        private LeakProtection protection;

        private sealed class Binding
        {
            public AddressPath Path;
            public readonly Dictionary<string, DateTime> Names = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        }

        private sealed class AddressPath : IEquatable<AddressPath>
        {
            public readonly uint Index;
            public readonly bool Resolver, Traffic;

            public AddressPath(uint index, bool resolver, bool traffic)
            {
                Index = index;
                Resolver = resolver;
                Traffic = traffic;
            }

            public bool Equals(AddressPath other)
            {
                return other != null && Index == other.Index && Resolver == other.Resolver && Traffic == other.Traffic;
            }

            public override bool Equals(object other) { return Equals(other as AddressPath); }
            public override int GetHashCode() { return unchecked((int)Index * 4 + (Resolver ? 2 : 0) + (Traffic ? 1 : 0)); }
        }

        private struct ManagedRoute : IEquatable<ManagedRoute>
        {
            public IPAddress Address;
            public uint Index, NextHop;
            public byte Prefix;

            public bool Equals(ManagedRoute other)
            {
                return Address.Equals(other.Address) && Index == other.Index && NextHop == other.NextHop && Prefix == other.Prefix;
            }

            public override bool Equals(object other)
            {
                return other is ManagedRoute && Equals((ManagedRoute)other);
            }

            public override int GetHashCode()
            {
                return Address.GetHashCode() ^ Index.GetHashCode() ^ NextHop.GetHashCode() ^ Prefix;
            }
        }

        public SplitRoutingSession(string catalog, IPv4Route[] gateways, DnsDiagnostics diagnostics)
        {
            this.diagnostics = diagnostics;
            if (gateways.Length != 1)
                throw new OpenVpnSessionException("Для маршрутизации нужен один шлюз обычной сети IPv4.");
            gateway = gateways[0];
            routeFile = Path.Combine(catalog, RouteFile);
            direct = new DnsUpstream(gateway.InterfaceIndex);
            var properties = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.Supports(NetworkInterfaceComponent.IPv4))
                .Select(adapter => adapter.GetIPProperties())
                .FirstOrDefault(candidate => candidate.GetIPv4Properties().Index == direct.Index);
            networkDns = properties == null ? Array.Empty<IPAddress>() : WindowsIPv4.DnsServers(properties)
                .Where(address => !IPAddress.IsLoopback(address) && WindowsIPv4.UsesAdapter(address, direct.Index))
                .Distinct().ToArray();
        }

        public bool IsRunning { get { return proxy != null && proxy.IsRunning; } }
        public bool HasNetworkDns { get { return direct.Servers.Length != 0; } }

        public static Task ClearPreviousDnsRuleAsync()
        {
            return RunDnsCommandAsync("Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq '" + DnsRule +
                "' -and $_.Namespace -contains '.' -and $_.NameServers -contains '127.0.0.1' } | " +
                "ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force; Clear-DnsClientCache }",
                "Не удалось удалить временное правило системного DNS Коммутатора.");
        }

        public IPAddress[] ResolveEndpoints(string name, CancellationToken stop)
        {
            var addresses = SplitDnsProxy.ResolveEndpoints(name, direct.Index, networkDns, stop);
            lock (gate)
                endpointNames[name.TrimEnd('.')] = addresses;
            return addresses;
        }

        public void ReserveEndpoint(IPAddress endpoint)
        {
            lock (gate)
            {
                int count;
                if (IPAddress.IsLoopback(endpoint))
                    throw new OpenVpnSessionException("Не удалось закрепить сервер OpenVPN за обычной сетью.");
                endpoints.TryGetValue(endpoint, out count);
                if (count == 0)
                {
                    var binding = GetBinding(endpoint);
                    if (protection != null)
                    {
                        pendingPaths.Add(endpoint);
                        protection.AllowDestinations(0, new[] { endpoint });
                        RemoveRoutes(route => route.Address.Equals(endpoint) && route.Prefix == 32 && route.Index != direct.Index);
                    }
                    if (!EnsureRoute(endpoint, direct.Index, 32))
                        throw new OpenVpnSessionException("Не удалось закрепить сервер OpenVPN за обычной сетью.");
                    if (protection != null)
                        protection.AllowDestinations(direct.Index, new[] { endpoint }, allowTraffic: false);
                    binding.Path = new AddressPath(direct.Index, false, false);
                    pendingPaths.Remove(endpoint);
                }
                endpoints[endpoint] = count + 1;
            }
        }

        public void ReleaseEndpoint(IPAddress endpoint)
        {
            lock (gate)
            {
                if (endpoints[endpoint] > 1)
                    endpoints[endpoint]--;
                else
                {
                    if (protection == null)
                        RemoveRoutes(route => route.Address.Equals(endpoint) && route.Prefix == 32 && route.Index == direct.Index);
                    endpoints.Remove(endpoint);
                }
            }
        }

        public void InstallProtection(string openVpnPath)
        {
            using (var current = Process.GetCurrentProcess())
            {
                protection = new LeakProtection(gateway.InterfaceIndex);
                protection.Install(networkDns, openVpnPath, current.MainModule.FileName);
                foreach (var endpoint in endpoints.Keys)
                    protection.AllowDestinations(direct.Index, new[] { endpoint }, allowTraffic: false);
            }
        }

        public async Task StartDnsAsync()
        {
            proxy = new SplitDnsProxy(SelectUpstream, AcceptAnswers, diagnostics);
            policyAttempted = true;
            await RunDnsCommandAsync(
                "if (@(Get-DnsClientNrptPolicy -Effective).Count -ne 0) { exit 2 }; " +
                "Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -DisplayName '" + DnsRule + "'; " +
                "if (-not (Get-DnsClientNrptPolicy -Effective | Where-Object { " +
                "$_.Namespace -eq '.' -and $_.NameServers -contains '127.0.0.1' })) { exit 3 }; " +
                "Clear-DnsClientCache", "Не удалось включить системный DNS Коммутатора. Проверьте политики DNS стенда.");
            if (!proxy.IsRunning)
                throw new OpenVpnSessionException("Системный DNS Коммутатора остановился при настройке.");
        }

        public void Configure(RoutingDirections settings, IEnumerable<KeyValuePair<string, DnsUpstream>> tunnels)
        {
            lock (gate)
            {
                policyReady = false;
                upstreams = tunnels.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase);
                connected = new HashSet<string>(upstreams.Where(pair => pair.Value.Connected).Select(pair => pair.Key),
                    upstreams.Comparer);
                ownDns = new HashSet<string>(upstreams.Where(pair => pair.Value.AdapterDns.Length != 0).Select(pair => pair.Key),
                    upstreams.Comparer);
                policy = new RoutingPolicy(settings, profile =>
                {
                    DnsUpstream upstream;
                    if (!upstreams.TryGetValue(profile, out upstream))
                        return DirectionRules.Empty;
                    return new DirectionRules(upstream.ServerRules.Domains, upstream.ServerRules.Networks.Concat(upstream.AdapterDns
                        .Where(IsUnicast).Select(address => new IPv4Network(IPv4Network.Number(address), 32))));
                });
                fallbackIndex = PathIndex(policy.Fallback);
                resolvers = networkDns.ToDictionary(address => address, address => direct);
                foreach (var direction in settings.Items.Where(item => item.Enabled))
                {
                    DnsUpstream upstream;
                    if (!upstreams.TryGetValue(direction.Profile, out upstream) || !upstream.Connected)
                        continue;
                    foreach (var server in upstream.AdapterDns)
                        if (!resolvers.ContainsKey(server) && !endpoints.ContainsKey(server) && IsUnicast(server) &&
                            PathIndex(policy.ForAddress(IPv4Network.Number(server), Array.Empty<string>())) == upstream.Index)
                            resolvers.Add(server, upstream);
                }

                var exceptions = new[] { new IPv4Network(0x7f000000, 8) }.Concat(endpoints.Keys.Concat(networkDns)
                    .Select(address => new IPv4Network(IPv4Network.Number(address), 32)));
                networks = policy.Networks(exceptions).ToDictionary(pair => pair.Key, pair => PathIndex(pair.Value));
                foreach (var address in resolvers.Keys)
                    GetBinding(address);

                ApplyPaths(true);
                UpdateResolvers();
                policyReady = true;
            }
        }

        private void UpdateResolvers()
        {
            foreach (var upstream in upstreams.Values.Concat(new[] { direct }))
            {
                var addresses = upstream == direct ? networkDns : upstream.Connected ? upstream.AdapterDns : Array.Empty<IPAddress>();
                var servers = new List<DnsServer>();
                foreach (var address in addresses)
                {
                    DnsUpstream owner;
                    if (resolvers.TryGetValue(address, out owner) && bindings[address].Path.Resolver &&
                        WindowsIPv4.UsesAdapter(address, owner.Index))
                        servers.Add(new DnsServer(address, owner.Index));
                }
                if (!upstream.Servers.SequenceEqual(servers))
                    upstream.Servers = servers.ToArray();
            }
        }

        private bool IsEndpoint(string name)
        {
            IPAddress[] addresses;
            return endpointNames.TryGetValue(name, out addresses) && addresses.Any(endpoints.ContainsKey);
        }

        private uint PathIndex(RoutingDirection direction)
        {
            string profile = RoutingPolicy.TrafficProfile(direction, connected.Contains);
            return profile == null ? 0 : profile == RoutingDirections.Direct ? direct.Index : upstreams[profile].Index;
        }

        private DnsUpstream SelectUpstream(string name)
        {
            lock (gate)
            {
                if (!policyReady)
                    return null;
                if (IsEndpoint(name))
                    return direct;
                string path = RoutingPolicy.TrafficProfile(policy.ForName(name), connected.Contains);
                string resolver = RoutingPolicy.ResolverProfile(path, ownDns.Contains);
                return resolver == null ? null : resolver == RoutingDirections.Direct ? direct : upstreams[resolver];
            }
        }

        public static Task FlushDnsAsync()
        {
            return RunDnsCommandAsync("Clear-DnsClientCache", "Не удалось очистить кэш DNS Windows.");
        }

        private static bool IsUnicast(IPAddress address)
        {
            byte first = address.GetAddressBytes()[0];
            return first != 0 && first < 224 && !IPAddress.IsLoopback(address);
        }

        private Binding GetBinding(IPAddress address)
        {
            Binding binding;
            if (!bindings.TryGetValue(address, out binding))
            {
                binding = new Binding();
                bindings.Add(address, binding);
            }
            return binding;
        }

        private void AcceptAnswers(string name, DnsUpstream upstream, DnsServer[] servers, IPAddress[] answers)
        {
            lock (gate)
            {
                if (upstream != SelectUpstream(name) || !ReferenceEquals(upstream.Servers, servers))
                {
                    diagnostics.Record(DnsFailure.UpstreamChanged, upstream.Index);
                    throw new OpenVpnSessionException("DNS направления недоступен.");
                }

                var distinct = answers.Distinct().ToArray();
                bool endpoint = IsEndpoint(name);
                if (distinct.Any(address => !IsUnicast(address) || endpoints.ContainsKey(address) != endpoint))
                {
                    diagnostics.Record(DnsFailure.AddressConflict, upstream.Index);
                    throw new OpenVpnSessionException(RouteNotSelected);
                }
                if (endpoint)
                    return;

                var expires = DateTime.UtcNow.AddSeconds(BindingLifetime);
                foreach (var address in distinct)
                    GetBinding(address).Names[name] = expires;
                if (distinct.Length != 0 && ApplyPaths(false, distinct))
                    UpdateResolvers();
                foreach (var address in distinct)
                {
                    var path = bindings[address].Path;
                    if (path == null || path.Index == 0 || !path.Traffic || !WindowsIPv4.UsesAdapter(address, path.Index))
                        throw new OpenVpnSessionException(RouteNotSelected);
                }
            }
        }

        private AddressPath HostPath(IPAddress address, Binding binding)
        {
            if (endpoints.ContainsKey(address))
                return new AddressPath(direct.Index, networkDns.Contains(address), false);
            var names = binding.Names.Where(entry => entry.Value != DateTime.MinValue).Select(entry => entry.Key).ToArray();
            var expired = binding.Names.Where(entry => entry.Value == DateTime.MinValue).Select(entry => entry.Key);
            bool named;
            var direction = policy.ForKnownAddress(IPv4Network.Number(address), names, expired, connected.Contains, out named);
            uint index = PathIndex(direction);
            DnsUpstream resolver;
            if (resolvers.TryGetValue(address, out resolver) &&
                (resolver == direct || !named || index == resolver.Index))
            {
                // A resolver on the usual network is infrastructure. VPN resolvers may share a
                // route with traffic only when that traffic also belongs on their interface.
                bool traffic = named && index == resolver.Index;
                return new AddressPath(resolver.Index, true, traffic);
            }
            return named ? new AddressPath(index, false, true) : null;
        }

        private bool ApplyPaths(bool reconfigure, IEnumerable<IPAddress> affected = null)
        {
            var changes = new Dictionary<IPAddress, AddressPath>();
            var addresses = reconfigure ? bindings.Keys.AsEnumerable() : affected.Concat(pendingPaths).Distinct();
            foreach (var address in addresses)
            {
                var binding = bindings[address];
                var wanted = HostPath(address, binding);
                if (!Equals(wanted, binding.Path) || pendingPaths.Contains(address))
                    changes.Add(address, wanted);
            }
            if (!reconfigure && changes.Count == 0)
                return false;
            pendingPaths.UnionWith(changes.Keys);

            if (reconfigure)
            {
                protection.SetPolicy(fallbackIndex, upstreams.Values.Select(path => path.Index).Distinct(), networks, changes.Keys);
                ReplaceRoutes(changes);
            }
            else
            {
                protection.AllowDestinations(0, changes.Keys);
                ReplaceHostRoutes(changes);
            }

            protection.ForgetDestinations(changes.Where(pair => pair.Value == null).Select(pair => pair.Key));
            foreach (var group in changes.Where(pair => pair.Value != null).GroupBy(pair => pair.Value))
                protection.AllowDestinations(group.Key.Index, group.Select(pair => pair.Key), group.Key.Resolver, group.Key.Traffic);
            foreach (var pair in changes)
            {
                if (pair.Value == null && bindings[pair.Key].Names.Count == 0)
                    bindings.Remove(pair.Key);
                else
                    bindings[pair.Key].Path = pair.Value;
            }
            pendingPaths.ExceptWith(changes.Keys);
            return changes.Count != 0;
        }

        private void ReplaceRoutes(Dictionary<IPAddress, AddressPath> changes)
        {
            // Remove obsolete rows while the old and new interfaces are both blocked for changed hosts.
            var wantedRoutes = new HashSet<ManagedRoute>();
            if (fallbackIndex != 0 && fallbackIndex != direct.Index)
                foreach (var address in HalfNetworks)
                    wantedRoutes.Add(Route(address, fallbackIndex, 1));
            foreach (var pair in networks.Where(pair => pair.Value != 0))
                wantedRoutes.Add(Route(pair.Key.Address, pair.Value, pair.Key.Prefix));
            var hostPaths = new Dictionary<IPAddress, AddressPath>();
            foreach (var pair in bindings)
            {
                AddressPath path;
                if (!changes.TryGetValue(pair.Key, out path))
                    path = pair.Value.Path;
                if (path != null)
                    hostPaths.Add(pair.Key, path);
            }

            // A learned host can override a static /32 from a lower direction.
            wantedRoutes.RemoveWhere(route => HostRouteChanged(route, hostPaths));
            foreach (var pair in hostPaths.Where(pair => pair.Value.Index != 0))
                wantedRoutes.Add(Route(pair.Key, pair.Value.Index, 32));

            RemoveRoutes(route => !wantedRoutes.Contains(route));
            retryRoutes.IntersectWith(wantedRoutes);
            foreach (var route in wantedRoutes.OrderBy(route => route.Prefix))
                CheckRoute(route);
        }

        private static bool HostRouteChanged(ManagedRoute route, Dictionary<IPAddress, AddressPath> paths)
        {
            AddressPath path;
            return route.Prefix == 32 && paths.TryGetValue(route.Address, out path) && (path == null || path.Index != route.Index);
        }

        private void ReplaceHostRoutes(Dictionary<IPAddress, AddressPath> changes)
        {
            RemoveRoutes(route => HostRouteChanged(route, changes));
            retryRoutes.RemoveWhere(route => HostRouteChanged(route, changes));
            foreach (var pair in changes.Where(pair => pair.Value != null && pair.Value.Index != 0))
                CheckRoute(Route(pair.Key, pair.Value.Index, 32));
        }

        public void RetryRoutes()
        {
            lock (gate)
            {
                if (!policyReady || retryRoutes.Count == 0)
                    return;
                foreach (var route in retryRoutes.ToArray())
                    CheckRoute(route);
                UpdateResolvers();
            }
        }

        public void MaintainBindings()
        {
            lock (gate)
            {
                var now = DateTime.UtcNow;
                if (!policyReady || now < nextMaintenance)
                    return;
                nextMaintenance = now.AddSeconds(10);
                if (!bindings.Values.Any(binding => binding.Names.Values.Any(expiry => expiry != DateTime.MinValue)))
                    return;
                HashSet<IPAddress> open;
                try
                {
                    open = new HashSet<IPAddress>(IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections()
                        .Where(connection => connection.State != TcpState.Closed && connection.State != TcpState.TimeWait &&
                            connection.State != TcpState.DeleteTcb).Select(connection => connection.RemoteEndPoint.Address));
                }
                catch (NetworkInformationException)
                {
                    return;
                }
                bool changed = false;
                foreach (var pair in bindings.Where(pair => pair.Value.Names.Count != 0))
                {
                    // A client may still hold a known address while its protected direction is down.
                    if (pair.Value.Path != null && pair.Value.Path.Index == 0)
                        continue;
                    var names = pair.Value.Names;
                    bool inUse = open.Contains(pair.Key);
                    foreach (string name in names.Where(entry => entry.Value != DateTime.MinValue &&
                        (inUse || entry.Value <= now)).Select(entry => entry.Key).ToArray())
                    {
                        if (inUse)
                            names[name] = now.AddSeconds(BindingLifetime);
                        else
                        {
                            // Keep the address for an outage even after its ordinary routing claim expires.
                            names[name] = DateTime.MinValue;
                            changed = true;
                        }
                    }
                }
                // Expiry can uncover a static /32 that a learned address previously overrode.
                if (changed)
                {
                    ApplyPaths(true);
                    UpdateResolvers();
                }
            }
        }

        private void CheckRoute(ManagedRoute route)
        {
            if (EnsureRoute(route.Address, route.Index, route.Prefix))
                retryRoutes.Remove(route);
            else
                retryRoutes.Add(route);
        }

        private ManagedRoute Route(IPAddress address, uint index, byte prefix)
        {
            return new ManagedRoute { Address = address, Index = index, NextHop = NextHop(index), Prefix = prefix };
        }

        private bool EnsureRoute(IPAddress address, uint index, byte prefix)
        {
            if (prefix == 32 && !endpoints.ContainsKey(address) && WindowsIPv4.UsesAdapter(address, index, 2))
                return true;

            uint destination = BitConverter.ToUInt32(address.GetAddressBytes(), 0);
            uint mask = unchecked((uint)IPAddress.HostToNetworkOrder(-1 << (32 - prefix)));
            uint nextHop = NextHop(index);
            var matching = WindowsIPv4.ReadRoutes().Where(route => route.Destination == destination && route.Mask == mask).ToArray();
            var key = new ManagedRoute { Address = address, Index = index, NextHop = nextHop, Prefix = prefix };
            if (matching.Any(route => route.InterfaceIndex != index))
            {
                diagnostics.Record(DnsFailure.RouteConflict, index);
                return false;
            }
            // Look up the exact row with the same API used to create it.
            if (!WindowsIPv4.RouteExists(address, index, nextHop, prefix))
            {
                // Journal intent before calling Windows so cleanup can identify the row after a service crash.
                if (routes.Add(key))
                {
                    try { SaveRoutes(); }
                    catch
                    {
                        routes.Remove(key);
                        throw;
                    }
                }
                uint result = WindowsIPv4.AddRoute(address, index, nextHop, prefix);
                if (result == AlreadyExists && WindowsIPv4.RouteExists(address, index, nextHop, prefix))
                    result = 0;
                if (result != 0)
                {
                    diagnostics.Record(DnsFailure.AddRoute, index, result);
                    if (result == NotFound || result == AlreadyExists)
                        return false;
                    throw new OpenVpnSessionException(RouteNotSelected);
                }
            }
            bool selected = prefix != 32 || WindowsIPv4.UsesAdapter(address, index, 2);
            if (!selected)
                diagnostics.Record(DnsFailure.RouteNotSelected, index);
            return selected;
        }

        private void RemoveRoutes(Func<ManagedRoute, bool> predicate)
        {
            var removed = routes.Where(predicate).ToArray();
            foreach (var route in removed)
                RemoveOwnedRoute(route);
            if (removed.Length != 0)
            {
                routes.ExceptWith(removed);
                try { SaveRoutes(); }
                catch
                {
                    routes.UnionWith(removed);
                    throw;
                }
            }
        }

        private void SaveRoutes()
        {
            if (routes.Count == 0)
            {
                File.Delete(routeFile);
                return;
            }

            string temporary = routeFile + ".tmp";
            try
            {
                File.WriteAllLines(temporary, routes.Select(route => string.Format(CultureInfo.InvariantCulture,
                    "{0} {1} {2} {3}", route.Address, route.Index, route.NextHop, route.Prefix)), OpenVpnProfile.Utf8);
                AtomicFile.Commit(temporary, routeFile, File.Exists(routeFile));
            }
            finally { File.Delete(temporary); }
        }

        public static void ClearPreviousRoutes(string catalog)
        {
            string path = Path.Combine(catalog, RouteFile);
            if (File.Exists(path))
            {
                foreach (string line in File.ReadLines(path, OpenVpnProfile.Utf8))
                {
                    var fields = line.Split(' ');
                    IPAddress address;
                    uint index, nextHop;
                    byte prefix;
                    if (fields.Length != 4 || !IPAddress.TryParse(fields[0], out address) ||
                        address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                        !uint.TryParse(fields[1], out index) || index == 0 || !uint.TryParse(fields[2], out nextHop) ||
                        !byte.TryParse(fields[3], out prefix) || prefix < 1 || prefix > 32 ||
                        !new IPv4Network(IPv4Network.Number(address), prefix).Address.Equals(address))
                        throw new OpenVpnSessionException("Не удалось прочитать список временных маршрутов IPv4.");
                    RemoveOwnedRoute(new ManagedRoute { Address = address, Index = index, NextHop = nextHop, Prefix = prefix });
                }
                File.Delete(path);
            }
            File.Delete(path + ".tmp");
        }

        private static void RemoveOwnedRoute(ManagedRoute route)
        {
            uint result = WindowsIPv4.RemoveOwnedRoute(route.Address, route.Index, route.NextHop, route.Prefix);
            if (result != 0 && result != NotFound)
                throw new OpenVpnSessionException("Не удалось удалить временный маршрут IPv4.");
        }

        private uint NextHop(uint index)
        {
            return index == gateway.InterfaceIndex ? gateway.NextHop : 0;
        }

        public async Task StopAsync()
        {
            if (policyAttempted)
            {
                await ClearPreviousDnsRuleAsync();
                policyAttempted = false;
            }
            if (proxy != null)
            {
                var runningProxy = proxy;
                proxy = null;
                await runningProxy.StopAsync();
            }
            RemoveRoutes(route => true);
        }

        public void RemoveProtection()
        {
            if (protection != null)
            {
                protection.Close();
                protection = null;
            }
        }

        private static async Task RunDnsCommandAsync(string command, string failure)
        {
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes("$ErrorActionPreference = 'Stop'; " + command));
            var options = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -NonInteractive -EncodedCommand " + encoded)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var process = Process.Start(options))
            {
                await Task.WhenAll(process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
                await Task.Run(() => process.WaitForExit());
                if (process.ExitCode != 0)
                    throw new OpenVpnSessionException(failure);
            }
        }
    }
}
