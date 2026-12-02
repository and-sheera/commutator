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
        private const uint NotFound = 1168, AlreadyExists = 5010;
        private static readonly IPAddress[] HalfNetworks = { IPAddress.Any, IPAddress.Parse("128.0.0.0") };
        private readonly object gate = new object();
        private readonly IPv4Route gateway;
        private readonly string routeFile;
        private readonly DnsUpstream direct;
        private readonly IPAddress[] networkDns;
        private readonly Dictionary<IPAddress, Binding> bindings = new Dictionary<IPAddress, Binding>();
        private readonly HashSet<ManagedRoute> routes = new HashSet<ManagedRoute>();
        private Dictionary<string, DnsUpstream> upstreams = new Dictionary<string, DnsUpstream>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<IPAddress, int> endpoints = new Dictionary<IPAddress, int>();
        private RoutingDirections rules;
        private uint fallbackIndex;
        private bool policyAttempted;
        private SplitDnsProxy proxy;
        private readonly DnsDiagnostics diagnostics;
        private LeakProtection protection;

        private sealed class Binding
        {
            public DnsUpstream Upstream;
            public bool Resolver;
            public readonly HashSet<string> Names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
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

        public static Task ClearPreviousDnsRuleAsync()
        {
            return RunDnsCommandAsync("Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq '" + DnsRule +
                "' -and $_.Namespace -contains '.' -and $_.NameServers -contains '127.0.0.1' } | " +
                "ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force; Clear-DnsClientCache }",
                "Не удалось удалить временное правило системного DNS Коммутатора.");
        }

        public IPAddress[] ResolveEndpoints(string name, CancellationToken stop)
        {
            return SplitDnsProxy.ResolveEndpoints(name, direct.Index, networkDns, stop);
        }

        public void ReserveEndpoint(IPAddress endpoint)
        {
            lock (gate)
            {
                int count;
                Binding binding;
                if (IPAddress.IsLoopback(endpoint) ||
                    (bindings.TryGetValue(endpoint, out binding) &&
                     (binding.Upstream != direct || binding.Names.Count != 0)) ||
                    !EnsureRoute(endpoint, direct.Index, 32))
                    throw new OpenVpnSessionException("Не удалось закрепить сервер OpenVPN за обычной сетью.");
                endpoints.TryGetValue(endpoint, out count);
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
                    if (!bindings.ContainsKey(endpoint))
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
                var next = tunnels.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase);
                next.Add(RoutingDirections.Direct, direct);
                DnsUpstream fallback;
                next.TryGetValue(settings.FallbackProfile, out fallback);
                uint index = fallback == null ? 0 : fallback.Index;
                var stale = bindings.Where(pair =>
                {
                    var binding = pair.Value;
                    return binding.Upstream != null && (!next.ContainsValue(binding.Upstream) ||
                        binding.Names.Any(name =>
                        {
                            DnsUpstream selected;
                            return !next.TryGetValue(settings.Classify(name), out selected) || selected != binding.Upstream;
                        }));
                }).Select(pair => pair.Key).ToArray();

                if (index != fallbackIndex)
                {
                    var invalid = new HashSet<IPAddress>(stale);
                    // Preserve addresses that still belong to the former fallback before removing its /1 routes.
                    foreach (var pair in bindings.Where(pair => pair.Value.Upstream != null &&
                        pair.Value.Upstream.Index == fallbackIndex && !invalid.Contains(pair.Key)))
                    {
                        if (!EnsureRoute(pair.Key, fallbackIndex, 32))
                            throw new OpenVpnSessionException(RouteNotSelected);
                    }
                }
                if (index != fallbackIndex || !new HashSet<DnsUpstream>(next.Values).SetEquals(upstreams.Values) || stale.Length != 0)
                    protection.SetPolicy(index, next.Values.Where(path => path != direct).Select(path => path.Index), stale);
                rules = settings;
                upstreams = next;
                fallbackIndex = index;
                foreach (var address in stale)
                {
                    var binding = bindings[address];
                    binding.Upstream = null;
                    binding.Resolver = false;
                    binding.Names.Clear();
                }
                RemoveRoutes(route => route.Prefix == 1
                    ? route.Index != index
                    : bindings.ContainsKey(route.Address) && bindings[route.Address].Upstream == null && !endpoints.ContainsKey(route.Address));
            }
        }

        public static Task FlushDnsAsync()
        {
            return RunDnsCommandAsync("Clear-DnsClientCache", "Не удалось очистить кэш DNS Windows.");
        }

        public bool UpdateDns(DnsUpstream upstream, IPAddress[] servers)
        {
            lock (gate)
            {
                servers = servers ?? Array.Empty<IPAddress>();
                // Recheck routes even if OpenVPN reconnects with the same DNS addresses.
                if (servers.Length != 0)
                {
                    if (upstream != direct && upstream.Index == fallbackIndex &&
                        HalfNetworks.Any(address => !EnsureRoute(address, upstream.Index, 1)))
                        servers = Array.Empty<IPAddress>();
                    if (servers.Length != 0)
                    {
                        ForgetOldResolvers(upstream, servers);
                        if (!TryRegister(upstream, servers, null))
                            servers = Array.Empty<IPAddress>();
                    }
                    if (servers.Length != 0 && bindings.Where(pair => pair.Value.Upstream == upstream)
                        .Any(pair => !EnsureAddressPath(pair.Key, upstream)))
                        servers = Array.Empty<IPAddress>();
                }
                if (!upstream.Servers.SequenceEqual(servers))
                    upstream.Servers = servers;
                return servers.Length != 0;
            }
        }

        private void ForgetOldResolvers(DnsUpstream upstream, IPAddress[] servers)
        {
            var replaced = bindings.Where(pair => pair.Value.Upstream == upstream && pair.Value.Resolver &&
                !servers.Contains(pair.Key)).ToArray();
            if (replaced.Length == 0)
                return;
            var unused = replaced.Where(pair => pair.Value.Names.Count == 0 && !endpoints.ContainsKey(pair.Key))
                .Select(pair => pair.Key).ToArray();
            var stillUsed = replaced.Where(pair => !unused.Contains(pair.Key)).Select(pair => pair.Key).ToArray();
            protection.AllowDestinations(0, unused);
            protection.AllowDestinations(upstream.Index, stillUsed);
            foreach (var pair in replaced)
                pair.Value.Resolver = false;
            foreach (var address in unused)
                bindings[address].Upstream = null;
            RemoveRoutes(route => route.Prefix == 32 && unused.Contains(route.Address) && route.Index == upstream.Index);
        }

        public bool UpdateDirectDns()
        {
            return UpdateDns(direct, networkDns);
        }

        private DnsUpstream SelectUpstream(string name)
        {
            lock (gate)
            {
                DnsUpstream upstream;
                return upstreams.TryGetValue(rules.Classify(name), out upstream) ? upstream : null;
            }
        }

        private void AcceptAnswers(string name, DnsUpstream upstream, IPAddress[] servers, IPAddress[] answers)
        {
            lock (gate)
            {
                if (upstream != SelectUpstream(name) || !ReferenceEquals(upstream.Servers, servers))
                {
                    diagnostics.Record(DnsFailure.UpstreamChanged, upstream.Index);
                    throw new OpenVpnSessionException("DNS направления недоступен.");
                }
                if (!TryRegister(upstream, answers, name))
                    throw new OpenVpnSessionException(RouteNotSelected);
            }
        }

        private bool TryRegister(DnsUpstream upstream, IPAddress[] addresses, string name)
        {
            var distinct = addresses.Distinct().ToArray();
            foreach (var address in distinct)
            {
                byte first = address.GetAddressBytes()[0];
                Binding existing;
                if (first == 0 || first >= 224 || IPAddress.IsLoopback(address) ||
                    (endpoints.ContainsKey(address) && (upstream != direct || name != null)) ||
                    (bindings.TryGetValue(address, out existing) && existing.Upstream != null && existing.Upstream != upstream))
                {
                    diagnostics.Record(DnsFailure.AddressConflict, upstream.Index);
                    return false;
                }
            }
            bool resolver = name == null;
            var changed = distinct.Where(address => !bindings.ContainsKey(address) || bindings[address].Upstream == null ||
                (resolver ? !bindings[address].Resolver : bindings[address].Names.Count == 0)).ToArray();
            // Pin new addresses before creating routes or publishing a DNS answer. Track partial inserts for cleanup.
            foreach (var address in changed)
            {
                Binding previous;
                bool existing = bindings.TryGetValue(address, out previous) && previous.Upstream != null;
                bool dnsAllowed = resolver || (existing && previous.Resolver);
                bool trafficAllowed = !resolver || (existing && previous.Names.Count != 0);
                protection.AllowDestinations(upstream.Index, new[] { address }, dnsAllowed, trafficAllowed);
                if (!existing)
                    bindings[address] = new Binding { Upstream = upstream };
                bindings[address].Resolver = dnsAllowed;
            }
            foreach (var address in distinct)
            {
                if (name != null)
                    bindings[address].Names.Add(name);
                if (!EnsureAddressPath(address, upstream))
                    return false;
            }
            return true;
        }

        private bool EnsureAddressPath(IPAddress address, DnsUpstream upstream)
        {
            return (upstream.Index == fallbackIndex && WindowsIPv4.UsesAdapter(address, upstream.Index, upstream == direct ? 0 : 1)) ||
                EnsureRoute(address, upstream.Index, 32);
        }

        private bool EnsureRoute(IPAddress address, uint index, byte prefix)
        {
            if (prefix == 32 && WindowsIPv4.UsesAdapter(address, index, 2))
                return true;

            uint destination = BitConverter.ToUInt32(address.GetAddressBytes(), 0);
            uint mask = prefix == 32 ? uint.MaxValue : 128;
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
            bool selected = prefix == 1 || WindowsIPv4.UsesAdapter(address, index, 2);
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
                        !byte.TryParse(fields[3], out prefix) || (prefix != 1 && prefix != 32))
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
