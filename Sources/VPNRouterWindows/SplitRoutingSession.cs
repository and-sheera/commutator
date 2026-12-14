using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed class VpnEndpointRoutePendingException : VpnEndpointPendingException
    {
        public VpnEndpointRoutePendingException() : base("Не удалось закрепить сервер VPN за обычной сетью.") { }
    }

    // The first three fields are also understood by older desktop clients.
    internal sealed class SiteRoute
    {
        public string Description, Status = "", Direction = "", Rule = "", Dns = "DNS не требуется", Query = "нет наблюдения";
        public uint Expected;

        public string[] Fields(string description, uint index = 0)
        {
            return new[] { description, index == 0 ? "" : index.ToString(CultureInfo.InvariantCulture),
                Status, Direction, Rule, Dns, Query };
        }

        public static SiteRoute Parse(string[] fields)
        {
            if (fields.Length < 2) throw new InvalidDataException();
            var route = new SiteRoute { Description = fields[0], Status = fields.ElementAtOrDefault(2) ?? "" };
            UInt32.TryParse(fields[1], out route.Expected);
            if (fields.Length >= 7)
            {
                route.Direction = fields[3];
                route.Rule = fields[4];
                route.Dns = fields[5];
                route.Query = fields[6];
            }
            else route.Dns = "Назначение DNS неизвестно";
            return route;
        }
    }

    internal sealed partial class SplitRoutingSession
    {
        // IPv6 rows live in a file of their own: a version that knows only IPv4 refuses a list it
        // cannot read, and would then fail to start after a rollback.
        private const string RouteFile = "routes.v1", RouteFile6 = "routes6.v1";
        private const string RouteNotSelected = "Windows не выбрала маршрут нужного направления.";
        private const uint NotFound = 1168, AlreadyExists = 5010, NetworkUnreachable = 1231, HostUnreachable = 1232;
        private static readonly IPAddress[] HalfNetworks = { IPAddress.Any, IPAddress.Parse("128.0.0.0") };
        private static readonly IPAddress[] HalfNetworks6 = { IPAddress.IPv6Any, IPAddress.Parse("8000::") };
        private readonly object gate = new object();
        private readonly IRoutingSystem system;
        private readonly DnsSocketQuery querySocket;
        private readonly IPv4Route gateway;
        private readonly IPAddress gateway4;
        private readonly IPv6Gateway gateway6;
        private readonly string catalog, routeFile, routeFile6;
        private readonly DnsUpstream direct;
        private readonly IPAddress[] networkDns;
        private readonly Dictionary<IPAddress, Binding> bindings = new Dictionary<IPAddress, Binding>();
        private readonly HashSet<IPAddress> pendingPaths = new HashSet<IPAddress>();
        private readonly HashSet<ManagedRoute> routes = new HashSet<ManagedRoute>();
        private readonly HashSet<ManagedRoute> retryRoutes = new HashSet<ManagedRoute>();
        private readonly HashSet<IPAddress> probing = new HashSet<IPAddress>();
        private List<IPAddress> startingResolvers;
        private bool WaitingForResolvers { get { return startingResolvers != null && startingResolvers.Count != 0; } }
        private Dictionary<string, DnsUpstream> upstreams = new Dictionary<string, DnsUpstream>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<IPAddress, int> endpoints = new Dictionary<IPAddress, int>();
        private RoutingPolicy policy;
        private RoutingDirections configured;
        private HashSet<uint> rejectedAdapters;
        private IReadOnlyDictionary<IPPrefix, uint> networks = new Dictionary<IPPrefix, uint>();
        private FilterPolicy published = new FilterPolicy(0, 0, Array.Empty<DnsUpstream>(), new Dictionary<IPPrefix, uint>());
        private Dictionary<IPAddress, DnsUpstream> resolvers = new Dictionary<IPAddress, DnsUpstream>();
        private readonly Dictionary<IPAddress, DateTime> resolverRouteSnapshots = new Dictionary<IPAddress, DateTime>();
        private DateTime lastHostSnapshot;
        private readonly Dictionary<string, IPAddress[]> endpointNames = new Dictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase);
        private HashSet<string> connected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Func<string, object, object> policyCall;
        private bool policyReady;
        private DateTime nextMaintenance;
        private DateTime? tcpSampleTime;
        private uint fallbackIndex, fallbackIndex6;
        private volatile bool reportedNoGateway6;
        internal bool ReportedNoGateway6 { get { return reportedNoGateway6; } }
        private readonly DnsDiagnostics diagnostics;
        internal readonly DnsForwarder Forwarder;
        private IRoutingFilters protection;
        private bool retired;
        private RoutingMemory memory;

        private sealed class Binding
        {
            public AddressPath Path;
            public Conflict Conflict;
            public int SampledTcp;
#if FAKEIP
            public bool Restored;
#endif
            public readonly DnsAddressBinding Dns;
            public Dictionary<string, AnswerPath> Queries;
            public Binding(DnsAddressBinding dns = null) { Dns = dns ?? new DnsAddressBinding(); }
        }

        private sealed class AnswerPath
        {
            public uint Index;
            public bool Accepted;
            public string Description { get { return Index == 0 ? "через VPN без отдельного сокета DNS" : "интерфейс " + Index; } }
        }

        private sealed class Conflict
        {
            public DateTime Since;
            public long Replies;
        }

        private sealed class AddressPath : IEquatable<AddressPath>
        {
            public static readonly AddressPath Blocked = new AddressPath(0, false, false);
            // Return AAAA so clients can try IPv4, without granting an IPv6 permit.
            public static readonly AddressPath NoIPv6 = new AddressPath(0, false, true);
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

        public SplitRoutingSession(string catalog, IPv4Route[] gateways, DnsDiagnostics diagnostics)
            : this(catalog, OnlyGateway(gateways), WindowsIPv4.Gateway6(OnlyGateway(gateways).InterfaceIndex),
                NetworkDnsOf(OnlyGateway(gateways).InterfaceIndex), diagnostics, WindowsRoutingSystem.Instance)
        {
        }

        internal SplitRoutingSession(string catalog, IPv4Route gateway, IPv6Gateway gateway6, IPAddress[] networkDns,
            DnsDiagnostics diagnostics, IRoutingSystem system, Func<string, object, object> policyCall = null,
            DnsSocketQuery socketQuery = null)
        {
            this.policyCall = policyCall;
            this.catalog = catalog;
            this.system = system;
            this.diagnostics = diagnostics;
            querySocket = socketQuery ?? SplitDnsProxy.QueryServerAsync;
            Forwarder = new DnsForwarder(this, diagnostics, querySocket);
            this.gateway = gateway;
            gateway4 = new IPAddress((long)gateway.NextHop);
            this.gateway6 = gateway6;
            if (gateway6.Error.HasValue)
                diagnostics.Record(DnsFailure.IPv6GatewayLookupFailed, gateway.InterfaceIndex, gateway6.Error.Value);
            this.networkDns = networkDns;
            routeFile = Path.Combine(catalog, RouteFile);
            routeFile6 = Path.Combine(catalog, RouteFile6);
            direct = new DnsUpstream(gateway.InterfaceIndex);
        }

        private static IPv4Route OnlyGateway(IPv4Route[] gateways)
        {
            if (gateways.Length != 1)
                throw new OpenVpnSessionException("Для маршрутизации нужен один шлюз обычной сети IPv4.");
            return gateways[0];
        }

        internal static IPAddress[] NetworkDnsOf(uint index)
        {
            var properties = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.Supports(NetworkInterfaceComponent.IPv4))
                .Select(adapter => adapter.GetIPProperties())
                .FirstOrDefault(candidate => candidate.GetIPv4Properties().Index == index);
            return properties == null ? Array.Empty<IPAddress>() : WindowsIPv4.DnsServers(properties)
                .Where(address => !IPAddress.IsLoopback(address) && WindowsIPv4.UsesAdapter(address, index))
                .Distinct().ToArray();
        }

        public bool DnsPathsReady { get { lock (gate) return policyReady && protection != null && !retired; } }
        public bool HasNetworkDns { get { return direct.Servers.Length != 0; } }

        public IPAddress[] ResolveEndpoints(string name, CancellationToken stop, RoutingTunnel owner = null)
        {
            var addresses = SplitDnsProxy.ResolveEndpoints(name, direct.Index, networkDns, stop);
            if (owner != null) owner.Hosts[name.TrimEnd('.')] = addresses;
            lock (gate)
                endpointNames[name.TrimEnd('.')] = addresses;
            return addresses;
        }

        internal void RestoreHosts(RoutingTunnel tunnel)
        {
            lock (gate)
                foreach (var pair in tunnel.Hosts) endpointNames[pair.Key] = pair.Value;
        }

        // A pre-sleep handshake or OpenVPN log entry cannot prove this link
        // works. Only the service gets a DNS permit, on the original adapter.
        // No user routes, cached answers or regular forwarder are published.
        internal async Task<bool> ProbeTunnelAsync(string profile, DnsUpstream path, CancellationToken stop)
        {
            var servers = path.HasOwnDns ? path.AdapterDns : ReadFallbackDns(profile);
            foreach (var server in servers.Where(IsUnicast4))
            {
                stop.ThrowIfCancellationRequested();
                var route = new ManagedRoute { Address = server, Prefix = 32, Index = path.Index,
                    NextHop = new IPAddress((long)path.NextHop) };
                lock (gate)
                {
                    if (retired || protection == null || configured != null || path.Index == 0 ||
                        path.Index == direct.Index || !protection.IsCurrentAdapter(path.Index)) return false;
                    // Two VPNs may share a DNS address. A host route and its
                    // filters can belong to only one probe at a time.
                    if (endpoints.ContainsKey(server) || networkDns.Contains(server) || !probing.Add(server)) continue;
                }
                try
                {
                    lock (gate)
                    {
                        if (retired) return false;
                        if (!EnsureRoute(route) || !system.BestRouteOnInterface(server, path.Index).UsesAdapter(path.Index, 2))
                            continue;
                        protection.AllowDestinations(path.Index, new[] { server }, resolver: true, allowTraffic: false);
                    }
                    var query = DnsQuestion.AddressQuery("example.org");
                    using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
                    {
                        deadline.CancelAfter(SplitDnsProxy.TimeoutMilliseconds);
                        try
                        {
                            var answer = await querySocket(server, path.Index, query, false, deadline.Token,
                                new DnsForwarder.ExchangeProgress()).ConfigureAwait(false);
                            deadline.Token.ThrowIfCancellationRequested();
                            DnsQuestion.Read(query).ValidateResponse(query, answer);
                            lock (gate)
                                return !retired && protection.IsCurrentAdapter(path.Index) &&
                                    system.BestRouteOnInterface(server, path.Index).UsesAdapter(path.Index, 2);
                        }
                        catch (Exception error)
                        {
                            stop.ThrowIfCancellationRequested();
                            if (!(error is IOException || error is InvalidDataException || error is SocketException ||
                                error is ObjectDisposedException || error is OperationCanceledException)) throw;
                        }
                    }
                }
                finally
                {
                    lock (gate)
                    {
                        probing.Remove(server);
                        if (!retired) protection.ForgetDestinations(new[] { server });
                        RemoveRoutes(row => row.Equals(route));
                    }
                }
            }
            return false;
        }

        public void ReserveEndpoint(IPAddress endpoint)
        {
            lock (gate)
            {
                if (retired) throw new OpenVpnSessionException("Сеанс маршрутизации завершён.");
                int count;
                if (IPAddress.IsLoopback(endpoint) || probing.Contains(endpoint))
                    throw new OpenVpnSessionException("Не удалось закрепить сервер VPN за обычной сетью.");
#if FAKEIP
                if (VirtualAddress(endpoint)) throw new OpenVpnSessionException(RouteNotSelected);
#if SINGBOX
                if (virtualAdapter != null) virtualAdapter.RevokeChanged(new[] { endpoint });
#else
                CloseVirtualFlows(endpoint);
#endif
#endif
                endpoints.TryGetValue(endpoint, out count);
                if (count == 0)
                {
                    var binding = GetBinding(endpoint);
                    if (protection != null)
                    {
                        pendingPaths.Add(endpoint);
                        protection.AllowDestinations(0, new[] { endpoint });
                        RemoveRoutes(route => route.Address.Equals(endpoint) && route.IsHost && route.Index != direct.Index);
                    }
                    ManagedRoute pinned;
                    if (!TryRoute(endpoint, direct.Index, IPPrefix.HostPrefix(endpoint), out pinned) ||
                        !EnsureRoute(pinned, startingEndpoint: !policyReady))
                        throw new OpenVpnSessionException("Не удалось закрепить сервер VPN за обычной сетью.");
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
                        RemoveRoutes(route => route.Address.Equals(endpoint) && route.IsHost && route.Index == direct.Index);
                    endpoints.Remove(endpoint);
                }
            }
        }

        public void InstallProtection(RoutingMemory previous = null)
        {
            // A client may keep its address across Wi-Fi changes. Transfer only
            // the names and deadlines. The new policy must select fresh paths.
            memory = previous ?? new RoutingMemory();
            foreach (var pair in memory.Sites)
                bindings.Add(pair.Key, new Binding(pair.Value)
#if FAKEIP
                    { Restored = true }
#endif
                );
            using (var current = Process.GetCurrentProcess())
            {
                protection = system.OpenFilters(gateway.InterfaceIndex);
                protection.Install(networkDns, current.MainModule.FileName);
            }
        }

        public Action ReserveTransport(TransportPermission permission)
        {
            lock (gate)
            {
                var endpoint = permission.Endpoint;
                if (!IsUnicast4(endpoint) || string.IsNullOrEmpty(permission.Executable))
                    throw new OpenVpnSessionException("Не удалось определить транспорт VPN.");
                ReserveEndpoint(endpoint);
                Action revoke;
                try { revoke = protection.AllowTransport(permission); }
                catch { ReleaseEndpoint(endpoint); throw; }
                return () =>
                {
                    lock (gate)
                    {
                        // Closing the dynamic session has already removed all transport permits.
                        if (protection != null) revoke();
                        ReleaseEndpoint(endpoint);
                    }
                };
            }
        }

        // Only an administrator can opt a specific profile into a fallback. Never infer
        // a resolver from the physical network, another profile or the tunnel gateway.
        private IPAddress[] ReadFallbackDns(string profile)
        {
            try
            {
                var file = new FileInfo(Path.Combine(catalog, Path.GetFileName(profile) + ".dns"));
                uint address;
                if (file.Exists && (file.Attributes & FileAttributes.ReparsePoint) == 0 && file.Length <= 64 &&
                    IPv4Network.TryAddress(File.ReadAllText(file.FullName).Trim(), out address) &&
                    IPv4Network.IsUnicast(address) && (address >> 16) != 0xa9fe)
                    return new[] { new IPv4Network(address, 32).Address };
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return Array.Empty<IPAddress>();
        }

        private DirectionRules ServerRules(string profile)
        {
            DnsUpstream upstream;
            DirectionRules remembered;
            if (!memory.Rules.TryGetValue(profile, out remembered)) remembered = DirectionRules.Empty;
            if (!upstreams.TryGetValue(profile, out upstream)) return remembered;
            // Until OpenVPN finishes receiving the new push, its former rules
            // must still participate in the ordinary priority and outage policy.
            var rules = upstream.ServerRules;
            if (upstream.Connected) memory.Rules[profile] = rules;
            else if (remembered.Count != 0 && remembered != rules)
                rules = new DirectionRules(remembered.Domains.Concat(rules.Domains), remembered.Networks.Concat(rules.Networks),
                    remembered.Networks6.Concat(rules.Networks6));
            return new DirectionRules(rules.Domains, rules.Networks.Concat(upstream.RoutedDns
                .Where(IsUnicast4).Select(address => new IPv4Network(IPv4Network.Number(address), 32))),
                rules.Networks6);
        }

        internal async Task<bool> ConfigureInitialAsync(RoutingDirections settings,
            IEnumerable<KeyValuePair<string, DnsUpstream>> tunnels, Func<bool> isCurrent, CancellationToken stop,
            Action refreshTunnels, int timeoutMs = 3000)
        {
            // A handshake can precede Windows selecting the tunnel's newly installed DNS /32.
            // Keep the transition filters closed and wait outside the lock so shutdown can revoke them.
            var waiting = new List<IPAddress>();
            lock (gate)
            {
                stop.ThrowIfCancellationRequested();
                if (!isCurrent()) return false;
                startingResolvers = waiting;
                try { Configure(settings, tunnels); }
                finally { startingResolvers = null; }
            }
            if (waiting.Count == 0) return true;

            var elapsed = Stopwatch.StartNew();
            while (elapsed.ElapsedMilliseconds < timeoutMs)
            {
                await Task.Delay(250, stop);
                if (!isCurrent()) return false;
                if (!waiting.Any(address => system.BestRoute(address).Code == HostUnreachable))
                    break;
            }
            // Revalidate the whole policy, including adapter identity. Persistent failures
            // now follow the usual diagnostic and retry path.
            stop.ThrowIfCancellationRequested();
            if (!isCurrent()) return false;
            refreshTunnels();
            stop.ThrowIfCancellationRequested();
            if (!isCurrent()) return false;
            Configure(settings, tunnels);
            return true;
        }

        public void Configure(RoutingDirections settings, IEnumerable<KeyValuePair<string, DnsUpstream>> tunnels)
        {
            lock (gate)
            {
#if SINGBOX
                Dictionary<string, DnsUpstream> next;
                Dictionary<string, IPAddress[]> fallbackDns;
                object[] inputs;
                try
                {
                    next = tunnels.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase);
                    fallbackDns = next.ToDictionary(pair => pair.Key,
                        pair => pair.Value.HasOwnDns ? Array.Empty<IPAddress>() : ReadFallbackDns(pair.Key), next.Comparer);
                    inputs = NativeInputs(settings, next, fallbackDns);
                    if (KeepNative(inputs))
                    {
                        configured = settings;
                        if (nativeTrace != null) nativeTrace("План sing-box без изменений · процесс сохранён");
                        return;
                    }
                }
                catch
                {
                    policyReady = false;
                    try { DetachVirtualAdapter(); }
                    finally { if (protection != null && !retired) CloseUnconfirmedPolicy(); }
                    throw;
                }
                if (virtualAdapter != null && nativeTrace != null)
                    nativeTrace("Замена sing-box · изменились правила, туннели или доступность пути");
                nativeInputs = null;
#endif
#if FAKEIP
                DetachVirtualAdapter();
                BeginTcpGeneration();
#endif
                policyReady = false;
                foreach (var binding in bindings.Values) binding.Queries = null;
                if (retired || protection == null)
                    throw new OpenVpnSessionException("Сеанс сетевой фильтрации Windows остановлен.");
                // Invalidate in-flight queries even for tunnels removed by this configuration.
                foreach (var old in upstreams.Values)
                    old.Servers = Array.Empty<DnsServer>();
#if SINGBOX
                upstreams = next;
#else
                upstreams = tunnels.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase);
#endif
                foreach (var direction in settings.Items.Where(item => item.Enabled))
                {
                    var adapter = DiagnosticAdapter(direction);
                    if (adapter != null && adapter.Index != 0)
                        diagnostics.ObserveInterface(adapter.Index, direction.Id);
                }
                connected = new HashSet<string>(upstreams.Where(pair => pair.Value.Connected).Select(pair => pair.Key),
                    upstreams.Comparer);
                try
                {
                    foreach (var pair in upstreams)
#if SINGBOX
                        pair.Value.FallbackDns = fallbackDns[pair.Key];
#else
                        pair.Value.FallbackDns = pair.Value.HasOwnDns ? Array.Empty<IPAddress>() : ReadFallbackDns(pair.Key);
#endif
                    configured = settings;
                    rejectedAdapters = RejectedAdapters();
                    policy = new RoutingPolicy(settings, ServerRules, upstreams, policyCall, rejectedAdapters);
                    SaveBindings();
                    var exceptions = new[] { new IPPrefix(IPAddress.Parse("127.0.0.0"), 8) }
                        .Concat(endpoints.Keys.Concat(networkDns).Select(IPPrefix.Host));
                    networks = policy.Networks(exceptions).ToDictionary(pair => pair.Key,
                        pair => PathIndex(policy.DecisionFor(pair.Value, pair.Key.IsIPv6)));
                }
                catch
                {
                    CloseUnconfirmedPolicy();
                    throw;
                }
                fallbackIndex = PathIndex(policy.DecisionFor(policy.Fallback));
                fallbackIndex6 = PathIndex(policy.DecisionFor(policy.Fallback, true));
                // As the Mac warns: the rest goes through a VPN with IPv6, and direct IPv6 has no way out.
                if (fallbackIndex6 != 0 && fallbackIndex6 != direct.Index && gateway6.Missing)
                    ReportNoGateway6();
                var previousResolvers = resolvers;
                resolvers = networkDns.ToDictionary(address => address, address => direct);
                foreach (var direction in settings.Items.Where(item => item.Enabled))
                {
                    DnsUpstream upstream;
                    if (!upstreams.TryGetValue(direction.Profile, out upstream) || !upstream.Connected)
                        continue;
                    foreach (var server in upstream.RoutedDns)
                        if (!resolvers.ContainsKey(server) && !endpoints.ContainsKey(server) && IsUnicast4(server) &&
                            PathIndex(policy.DecisionFor(policy.ForAddress(server))) == upstream.Index)
                            resolvers.Add(server, upstream);
                }
                foreach (var address in resolverRouteSnapshots.Keys.ToArray())
                {
                    DnsUpstream owner;
                    if (!resolvers.TryGetValue(address, out owner) || previousResolvers[address].Index != owner.Index)
                        resolverRouteSnapshots.Remove(address);
                }

                foreach (var address in resolvers.Keys)
                    GetBinding(address);

                ApplyPaths(true);
                if (WaitingForResolvers) return;
                UpdateResolvers(newPolicy: true);
#if SINGBOX
                nativeInputs = inputs;
#endif
                policyReady = true;
            }
        }

        private void CloseUnconfirmedPolicy()
        {
            // Without a complete layout even a former direct exception may now be
            // protected. Reapply every invalidated host when the next plan succeeds.
            pendingPaths.UnionWith(bindings.Keys.Where(address => !endpoints.ContainsKey(address)));
            RevokeAfterFailure(() => InstallPolicy(new FilterPolicy(0, 0, TunnelAdapters(),
                new Dictionary<IPPrefix, uint>()), pendingPaths));
        }

        private void ReportNoGateway6()
        {
            if (reportedNoGateway6) return;
            diagnostics.Record(DnsFailure.NoIPv6Gateway, direct.Index);
            reportedNoGateway6 = true;
        }

        private void UpdateResolvers(bool newPolicy = false)
        {
            foreach (var upstream in upstreams.Values.Concat(new[] { direct }))
            {
                var addresses = upstream == direct ? networkDns : upstream.Connected ? upstream.RoutedDns : Array.Empty<IPAddress>();
                var servers = new List<DnsServer>();
                if (upstream.Connected && upstream.Index != direct.Index)
                    servers.AddRange(upstream.TunnelResolvers.Where(server =>
                        server.TunnelQuery != null && server.Index == upstream.Index && server.Index != 0));
                foreach (var address in addresses)
                {
                    if (CanUseResolver(upstream, address))
                        servers.Add(new DnsServer(address, upstream.Index));
                }
                // The proxy holds this exact array during a query. Reusing the same tunnel and
                // DNS addresses must not let an old answer bind hosts under a new policy.
                if (newPolicy || !upstream.Servers.SequenceEqual(servers))
                    upstream.Servers = servers.ToArray();
            }
        }

        private bool CanUseResolver(DnsUpstream upstream, IPAddress address)
        {
            DnsUpstream owner;
            if (!resolvers.TryGetValue(address, out owner)) return false;
            // A host route grants one interface. Never lend its owner's socket to
            // another tunnel, even when both advertise the same resolver address.
            if (owner != upstream || (upstream != direct && upstream.Index == direct.Index))
            {
                diagnostics.RejectResolver(upstream.Index, owner.Index);
                return false;
            }
            Binding binding;
            return bindings.TryGetValue(address, out binding) && binding.Path != null &&
                (binding.Path.Resolver || (upstream == direct && endpoints.ContainsKey(address))) &&
                binding.Path.Index == upstream.Index &&
                ResolverRouteIsUsable(address, upstream.Index);
        }

        private bool ResolverRouteIsUsable(IPAddress address, uint index)
        {
            // The DNS socket is bound to the physical interface. A VPN's unbound default must
            // not hide a reachable DNS gateway on that link.
            bool bound = IsGatewayDns(address, index);
            var selected = bound ? system.BestRouteOnInterface(address, index) : system.BestRoute(address);
            if (selected.UsesAdapter(index))
            {
                if (resolverRouteSnapshots.Remove(address))
                    diagnostics.RecordResolverRouteRecovered(selected);
                return true;
            }

            diagnostics.RecordRoute(DnsFailure.ResolverRouteNotSelected, index, address, 0, selected);
            // Capture the first failure and sample a persistent one without reading the whole table on every retry.
            var now = system.Now;
            DateTime last;
            ManagedRoute expected;
            if ((!resolverRouteSnapshots.TryGetValue(address, out last) || now - last >= TimeSpan.FromSeconds(5) || now < last) &&
                TryRoute(address, index, IPPrefix.HostPrefix(address), out expected))
            {
                resolverRouteSnapshots[address] = now;
                var unbound = bound ? system.BestRoute(address) : selected;
                diagnostics.RecordResolverRouteSnapshot(expected.Index, expected.Prefix, unbound,
                    system.CaptureRouteTable(expected, unbound));
            }
            return false;
        }

        private bool IsGatewayDns(IPAddress address, uint index)
        {
            return index == direct.Index && address.Equals(gateway4) && networkDns.Contains(address);
        }

        private bool IsEndpoint(string name)
        {
            IPAddress[] addresses;
            return endpointNames.TryGetValue(name, out addresses) && addresses.Any(endpoints.ContainsKey);
        }

        internal RoutingDecision DecisionFor(RoutingDirection direction)
        {
            lock (gate)
                return policyReady ? policy.DecisionFor(direction) : RoutingDecision.Failed;
        }

        // A running engine and usable DNS do not confirm a route still
        // withheld by the filters. Leave unaffected directions alone.
        internal HashSet<RoutingDirection> PendingDirections()
        {
            lock (gate)
            {
                var pending = new HashSet<RoutingDirection>();
                if (!policyReady) return pending;
                foreach (var route in retryRoutes)
                {
                    if (route.Prefix == 1) pending.Add(policy.Fallback);
                    else if (networks.ContainsKey(new IPPrefix(route.Address, route.Prefix)))
                        pending.Add(policy.ForAddress(route.Address));
                }
                foreach (var address in pendingPaths)
                {
                    Binding binding;
                    if (bindings.TryGetValue(address, out binding))
                        pending.Add(binding.Dns.Resolve(address, policy).Direction);
                }
                return pending;
            }
        }

        private bool StaticPathBlocked(IPAddress address, bool ipv6)
        {
            foreach (var pair in published.Networks)
                if (pair.Key.Contains(address)) return pair.Value == 0;
            return (ipv6 ? published.Fallback6 : published.Fallback) == 0;
        }

        private DnsUpstream Upstream(string profile)
        {
            return profile == null ? null : profile == RoutingDirections.Direct ? direct : upstreams[profile];
        }

        private uint PathIndex(RoutingDecision decision)
        {
            return decision.Profile == null ? 0 : Upstream(decision.Profile).Index;
        }

        // A connected profile must never fall back to a server ping when the address belongs
        // to a different route or is reserved for infrastructure.
        internal uint? PingInterface(string profile)
        {
            lock (gate)
            {
                if (!connected.Contains(profile))
                    return null;
                var target = DesktopPings.TunnelAddress;
                var index = upstreams[profile].Index;
                Binding binding;
                if (!policyReady || endpoints.ContainsKey(target) ||
                    (bindings.TryGetValue(target, out binding) && binding.Path != null &&
                     (!binding.Path.Traffic || binding.Path.Index != index)) ||
                    !system.BestRoute(target).UsesAdapter(index))
                    return 0;
                return index;
            }
        }

        private DnsUpstream DiagnosticAdapter(RoutingDirection item)
        {
            DnsUpstream upstream;
            return item.Profile == RoutingDirections.Direct ? direct :
                upstreams.TryGetValue(item.Profile, out upstream) ? upstream : null;
        }

        internal string[] DiagnosticInterfaces(IEnumerable<RoutingDirection> directions)
        {
            lock (gate)
            {
                var result = new List<string>();
                foreach (var item in directions.Where(d => d.Enabled))
                {
                    var upstream = DiagnosticAdapter(item);
                    if (upstream == null) continue;
                    if (diagnostics.Identifies(upstream.Index, item.Id))
                        result.Add("DirectionInterface " + upstream.Index.ToString(CultureInfo.InvariantCulture) + " " + item.Id);
                    if (policyReady && (upstream == direct || upstream.Connected) && upstream.Servers.Length == 0)
                        result.Add("DirectionDnsUnavailable " + item.Id);
                }
                return result.ToArray();
            }
        }

        // Snapshot only the resolvers chosen by the active policy. Never probe a
        // disconnected profile through the physical adapter or bind test answers.
        internal DnsSelection[] ProbeTargets(RoutingDirections settings)
        {
            lock (gate)
            {
                if (!policyReady) return Array.Empty<DnsSelection>();
                return settings.Items.Where(item => item.Enabled).Concat(new[] { policy.Fallback })
                    .Select(item => policy.DecisionFor(item)).Where(d => d != RoutingDecision.Failed && d.Resolver != null)
                    .Select(d => Upstream(d.Resolver)).Where(u => u != null).Distinct()
                    .Select(u => new DnsSelection(u)).ToArray();
            }
        }

        private static string DnsInterfaces(uint traffic, uint expected, int count, uint? socket)
        {
            return string.Format(CultureInfo.InvariantCulture,
                " · Интерфейс трафика {0}, интерфейс DNS {1}, DNS-серверов доступно для запроса: {2} · {3}",
                traffic, expected, count, socket.HasValue
                    ? "Интерфейс сокета DNS " + socket.Value : "Сокет DNS не использовался");
        }

        public string CheckConnection(RoutingDirection direction, CancellationToken stop, bool includeInterfaces = false)
        {
            DnsUpstream upstream;
            DnsSelection selection;
            RoutingDecision decision;
            RoutingPolicy checkedPolicy;
            uint trafficIndex;
            lock (gate)
            {
                if (!policyReady || stop.IsCancellationRequested)
                    return "Маршрутизация сейчас меняется.";
                checkedPolicy = policy;
                decision = policy.DecisionFor(direction);
                if (decision == RoutingDecision.Failed)
                    return "Не удалось определить путь. Трафик заблокирован.";
                upstream = Upstream(decision.Resolver);
                trafficIndex = PathIndex(decision);
                if (upstream == null && decision.Profile != null)
                    return "VPN подключён · DNS VPN не настроен." +
                        (includeInterfaces ? DnsInterfaces(trafficIndex, trafficIndex, 0, null) : "");
                if (upstream == null)
                    return "VPN недоступен. Трафик заблокирован.";
                selection = new DnsSelection(upstream);
            }
            string connection = decision.Profile != RoutingDirections.Direct ? "VPN подключён" :
                decision.Reason == RouteReason.Outage ? "VPN недоступен, используется прямой выход" : "Прямой выход";
            string dns = upstream == direct ? "DNS обычной сети" : "DNS VPN";
            uint? socketIndex;
            var result = Forwarder.CheckResolver(selection, stop, out socketIndex);
            lock (gate)
                if (!policyReady || policy != checkedPolicy) return "Маршрутизация сейчас меняется.";
            if (stop.IsCancellationRequested || result == DnsForwarder.ProbeResult.Changed)
                return "Маршрутизация сейчас меняется.";
            string interfaces = includeInterfaces ? DnsInterfaces(trafficIndex, upstream.Index,
                selection.Servers.Length, socketIndex) : "";
            if (result == DnsForwarder.ProbeResult.Busy)
                return connection + " · " + dns + " обрабатывает другие запросы. Повторите проверку." + interfaces;
            return connection + " · " + dns + (result == DnsForwarder.ProbeResult.Answered
                ? " отвечает." : " не ответил на тестовый запрос.") + interfaces;
        }

        // «Трафик»: the directions each tunnel interface carries, the main interface, and the names
        // this session's DNS gave addresses.
        public TrafficRoutes TrafficRoutes(IEnumerable<RoutingDirection> directions)
        {
            lock (gate)
            {
                var tunnels = new Dictionary<uint, string>();
                foreach (var group in directions.Where(direction => direction.Enabled && direction.Profile != RoutingDirections.Direct &&
                    direction.Profile.Length != 0)
                    .GroupBy(direction => direction.Profile, StringComparer.OrdinalIgnoreCase))
                {
                    DnsUpstream upstream;
                    if (upstreams.TryGetValue(group.Key, out upstream) && upstream.Index != 0)
                        tunnels[upstream.Index] = String.Join(", ", group.Select(direction => direction.Name));
                }
                var sampledPolicy = policy;
                return new TrafficRoutes { Tunnels = tunnels, Direct = direct.Index, Ready = connected.Count != 0,
#if FAKEIP
                    ObserveVirtual = (sample, adapters, pid, now) =>
                    {
                        lock (gate)
                            if (policyReady && !retired && policy == sampledPolicy)
                                SampleVirtualTcp(sample, adapters, pid, now, tunnels);
                    },
#endif
                    Name = NameOf, DnsInterface = address => ObservedDnsInterface(address, sampledPolicy) };
            }
        }

        private uint ObservedDnsInterface(IPAddress address, RoutingPolicy sampledPolicy)
        {
            lock (gate)
            {
                Binding binding;
                if (!policyReady || policy != sampledPolicy || !bindings.TryGetValue(address, out binding) ||
                    binding.Queries == null || pendingPaths.Contains(address) || binding.Path == null ||
                    !binding.Path.Traffic) return 0;
                // A TCP row carries no hostname. The latest name on a shared IP
                // may belong to a different application or a different resolver.
                var names = binding.Dns.LiveNames.Take(2).ToArray();
                AnswerPath answer;
                return names.Length == 1 && binding.Queries.TryGetValue(names[0], out answer) && answer.Accepted
                    ? answer.Index : 0;
            }
        }

        private string NameOf(IPAddress address)
        {
            lock (gate)
            {
                Binding binding;
#if SINGBOX
                if (virtualAdapter != null && VirtualAddress(address)) return virtualAdapter.AliasName(address);
                if (bindings.TryGetValue(address, out binding) && binding.Dns.ConflictSample().Length > 1) return null;
#endif
                return bindings.TryGetValue(address, out binding) ? binding.Dns.Latest : null;
            }
        }

        public string[] DescribeSite(string host, string ip)
        {
            IPAddress address = null;
            if (ip.Length > 0 && (!IPAddress.TryParse(ip, out address) ||
                (address.AddressFamily != AddressFamily.InterNetwork && address.AddressFamily != AddressFamily.InterNetworkV6)))
                throw new OpenVpnSessionException("Укажите IP-адрес.");
            host = DomainRules.Normalize(host);
            if (host.Length == 0 && address == null)
                throw new OpenVpnSessionException("Укажите сайт или IP-адрес.");
            lock (gate)
            {
                if (!policyReady)
                    return new[] { "маршрутизация сейчас меняется", "" };
                if (address != null && !IsUnicast(address))
                    return new[] { "напрямую: локальный или служебный адрес", "" };
                if ((host.Length > 0 && IsEndpoint(host)) || (address != null && endpoints.ContainsKey(address)))
                    return new[] { "напрямую: адрес сервера VPN", "" };
#if FAKEIP
                bool alias = address != null && VirtualAddress(address);
                if (alias)
                {
#if SINGBOX
                    if (virtualAdapter == null || !virtualAdapter.OwnsAlias(address, host) ||
                        confirmAlias == null || !confirmAlias(address))
                        return new SiteRoute { Status = "fakeip" }.Fields("путь FakeIP не подтверждён");
                    address = virtualAdapter.LastReal(host, address.AddressFamily);
#else
                    var table = virtualTables[IPPrefix.Host(address).IsIPv6 ? 1 : 0];
                    var target = table == null ? null : table.LookupAlias(address, VirtualTime);
                    if (target == null || !String.Equals(host, (string)target["name"], StringComparison.OrdinalIgnoreCase) ||
                        (confirmAlias != null && !confirmAlias(address)) ||
                        !IPAddress.TryParse((string)target["real"], out address) || VirtualPath(host, address) == 0)
                        return new SiteRoute { Status = "fakeip" }.Fields("путь FakeIP не подтверждён");
#endif
                }
#endif
                Binding binding = null;
                if (address == null
#if SINGBOX
                    && !alias
#endif
                    )
                {
                    // SERVFAIL leaves the client without the IP. Keep the rejected
                    // address here so a higher network rule still wins over a name.
                    IPAddress blockedIPv6 = null;
                    bool usable = false;
                    foreach (var pair in bindings.Where(item => item.Value.Dns.HasLiveName(host)))
                    {
                        var decision = pair.Value.Dns.Resolve(pair.Key, policy).Decision;
                        if (decision == RoutingDecision.Conflict || decision == RoutingDecision.Failed ||
                            pendingPaths.Contains(pair.Key) || pair.Value.Path == AddressPath.Blocked ||
                            (pair.Value.Path != null && !pair.Value.Path.Traffic))
                        {
                            address = pair.Key;
                            if (decision == RoutingDecision.Conflict) break;
                        }
                        else if (pair.Value.Path == AddressPath.NoIPv6)
                            blockedIPv6 = pair.Key;
                        else if (pair.Value.Path != null && pair.Value.Path.Traffic)
                            usable = true;
                    }
                    // A blocked AAAA can accompany a working A. Explain it only
                    // when there is no usable answer and no more specific denial.
                    if (address == null && !usable) address = blockedIPv6;
                }
                if (address != null) bindings.TryGetValue(address, out binding);
                bool live = binding != null && binding.Dns.HasLiveName(host);
                var match = binding == null ? null : binding.Dns.Resolve(address, policy);
                bool conflict = match != null && match.Decision == RoutingDecision.Conflict;
                bool failed = match != null && match.Decision == RoutingDecision.Failed;
                // Several names may use the same path through different directions.
                // Explain the checked name, while respecting the IP-wide block.
                var direction = address == null ? policy.ForName(host) :
                    live ? policy.ForAddress(address, host) :
                    match != null ? match.Direction : policy.ForAddress(address);
                bool ipv6 = address != null && address.AddressFamily == AddressFamily.InterNetworkV6;
                var selected = policy.DecisionFor(direction, ipv6);
                uint index = PathIndex(selected);
                string name = direction == null ? "" : "«" + direction.Name + "»";
                var reply = new SiteRoute { Direction = direction == null ? "" : direction.Name };
                if (!failed && (!conflict || live))
                    reply.Rule = policy.DescribeRule(direction, host, address, live || address == null);
                if (host.Length != 0)
                {
                    var selection = SelectDns(host);
                    var resolver = selection.Upstream;
                    reply.Dns = resolver == null || selection.Servers.Length == 0 ? "DNS недоступен" :
                        resolver == direct ? "DNS обычной сети" : "DNS VPN";
                    if (selection.ExpectedIndex != 0)
                        reply.Dns += " · интерфейс " + selection.ExpectedIndex;
                    AnswerPath query;
                    if (live && binding.Queries != null && binding.Queries.TryGetValue(host, out query))
                        reply.Query = query.Description;
                }
#if FAKEIP
                if (alias)
                {
                    reply.Status = "fakeip";
                    var path = index == direct.Index ? "напрямую" : "через " + name;
                    return reply.Fields(path + " · FakeIP", index);
                }
#endif
                if (conflict)
                {
                    reply.Status = SharedAddressConflict;
                    return reply.Fields("заблокировано: сайтам на общем IP нужны разные пути. " +
                        "Недоступны все сайты на этом адресе, даже из направления «Напрямую»");
                }
                if (failed || selected == RoutingDecision.Failed)
                    return reply.Fields("заблокировано: не удалось определить путь");
                if (ipv6 && index == direct.Index && gateway6.Missing && !pendingPaths.Contains(address) &&
                    binding != null && binding.Path == AddressPath.NoIPv6)
                    return reply.Fields("заблокировано: нет маршрута IPv6 в обычной сети");
                if (address != null && (pendingPaths.Contains(address) ||
                    (index != 0 && (binding == null || binding.Path == null) &&
                        StaticPathBlocked(address, ipv6))))
                    return reply.Fields("заблокировано: маршрут ещё не подтверждён");
                if (binding != null && binding.Path != null && binding.Path.Resolver && !binding.Path.Traffic)
                    return reply.Fields("адрес зарезервирован для DNS");
                if (host.Length != 0 && match != null && match.Named && binding.Dns.HasOtherLiveName(host))
                    reply.Status = "shared";
                string description = selected.Reason == RouteReason.NoIPv6 ? "заблокировано: VPN " + name + " не передаёт IPv6" :
                    selected.Reason == RouteReason.Unassigned ? "заблокировано: для " + name + " не выбран VPN" :
                    selected.Profile == null ? "заблокировано: VPN " + name + " недоступен" :
                    selected.Profile != RoutingDirections.Direct ? "через " + name :
                    selected.Reason == RouteReason.Outage ? "напрямую: VPN " + name + " недоступен" : "напрямую";
                return reply.Fields(description, index);
            }
        }

        internal DnsUpstream SelectUpstream(string name)
        {
            return SelectDns(name).Upstream;
        }

        internal DnsSelection SelectDns(string name)
        {
            lock (gate)
            {
                if (!policyReady) return new DnsSelection(null, name);
                if (IsEndpoint(name)) return new DnsSelection(direct, name, true);
                var direction = policy.ForName(name);
                var decision = policy.DecisionFor(direction);
                return new DnsSelection(Upstream(decision.Resolver), name, expectedIndex: PathIndex(decision),
                    isFallback: direction == policy.Fallback, directionId: direction == null ? null : direction.Id);
            }
        }

        private bool IsCurrentSelection(DnsSelection selection)
        {
            if (policyReady && selection.IsCurrent &&
                (selection.IsProbe || selection.IsEndpoint == IsEndpoint(selection.Name))) return true;
            diagnostics.Record(DnsFailure.UpstreamChanged, selection.Upstream.Index);
            return false;
        }

        internal bool CanShareAnswer(DnsSelection selection, IPAddress[] addresses)
        {
            lock (gate)
            {
                if (!IsCurrentSelection(selection)) return false;
                if (selection.IsEndpoint) return true;
                // A different name may have blocked the same address while this caller was waiting.
                foreach (var address in addresses)
                    if (!IPAddress.IsLoopback(address) && !CanReturnAddress(selection.Name, selection.Upstream, address))
                        return false;
                return true;
            }
        }

        private bool CanReturnAddress(string name, DnsUpstream upstream, IPAddress address)
        {
            Binding binding;
            if (bindings.TryGetValue(address, out binding) && binding.Dns.HasLiveName(name) &&
                binding.Path != null && binding.Path.Traffic && !pendingPaths.Contains(address)) return true;
            var reason = binding == null || !binding.Dns.HasLiveName(name) ? "expired" :
                pendingPaths.Contains(address) || binding.Path == null ? "pending" :
                binding.Dns.Resolve(address, policy).Decision == RoutingDecision.Conflict ? "conflict" :
                binding.Path.Resolver ? "reserved" : "policy";
            string paths = "";
            if (reason == "conflict")
            {
                var names = binding.Dns.ConflictSample();
                bool ipv6 = IPPrefix.Host(address).IsIPv6;
                paths = " namesSampled=" + names.Length + " paths=" + string.Join(",", names.Select(host =>
                    PathIndex(policy.DecisionFor(policy.ForAddress(address, host), ipv6))).Distinct().OrderBy(i => i));
            }
            diagnostics.RecordBlocked(upstream.Index, reason, address, paths);
            return false;
        }

        internal bool CanQuery(DnsSelection selection, DnsServer server)
        {
            lock (gate)
            {
                var upstream = selection.Upstream;
                if (!IsCurrentSelection(selection)) return false;
                if (server.Index == 0 || server.Index != upstream.Index || !protection.IsCurrentAdapter(server.Index) ||
                    (upstream != direct && (!upstream.Connected || upstream.Index == direct.Index)))
                {
                    diagnostics.RejectResolver(upstream.Index, server.Index);
                    return false;
                }
                if (server.TunnelQuery != null)
                    return upstream != direct && upstream.TunnelResolvers.Contains(server);
                return CanUseResolver(upstream, server.Address);
            }
        }

        public static Task FlushDnsAsync()
        {
            return WindowsDnsPolicy.FlushAsync();
        }

        // Addresses a name may bind: not loopback, link-local, multicast or an IPv4 address dressed as IPv6.
        // Unique local IPv6 may, so that a VPN's private network keeps its direction.
        internal static bool IsUnicast(IPAddress address)
        {
            if (address.AddressFamily == AddressFamily.InterNetwork)
                return IPv4Network.IsUnicast(IPv4Network.Number(address));
            if (address.AddressFamily != AddressFamily.InterNetworkV6 || address.IsIPv4MappedToIPv6 ||
                address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.IPv6Loopback))
                return false;
            return !LeakProtection.LinkScope6.Any(scope => scope.Contains(address));
        }

        // The proxy asks resolvers over IPv4 only.
        private static bool IsUnicast4(IPAddress address)
        {
            return address.AddressFamily == AddressFamily.InterNetwork && IsUnicast(address);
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

        private void SaveBindings()
        {
            // Commit before publishing a path or returning a DNS answer. SCM
            // may restart the process without ever calling OnStop.
            try { memory.Save(); }
            catch
            {
                RemoveProtection();
                throw;
            }
        }

        private sealed class PendingAnswer
        {
            public DnsSelection Selection;
            public DnsServer Server;
            public IPAddress[] Addresses;
            public CancellationToken Stop;
            public Exception Rejected;
            public bool Alternative;
            public AnswerPath Evidence;
#if FAKEIP
            public DnsForwarder.ExchangeProgress Progress;
            public bool Virtual;
#endif
        }

        private sealed class AnswerBatch
        {
            public readonly List<PendingAnswer> Items = new List<PendingAnswer>();
            public Task Commit;
        }

        private readonly Dictionary<DnsUpstream, AnswerBatch> batches = new Dictionary<DnsUpstream, AnswerBatch>();

        internal async Task AcceptAnswersAsync(DnsSelection selection, DnsServer server, IPAddress[] addresses,
            bool alternative, CancellationToken stop, DnsForwarder.ExchangeProgress progress)
        {
            var upstream = selection.Upstream;
            // Keep isolated replies synchronous. Under load collect only answers already
            // received on this upstream; no extra resolver slots or persistent reply cache.
            if (selection.IsEndpoint || addresses.Length == 0
#if !FAKEIP
                || upstream.Active < 4
#endif
                )
            {
                AcceptAnswers(selection.Name, upstream, selection.Servers, addresses, server, alternative);
                return;
            }
            var item = new PendingAnswer { Selection = selection, Server = server, Addresses = addresses,
                Alternative = alternative, Stop = stop };
#if FAKEIP
            item.Progress = progress;
            if (upstream.Active < 4)
                CommitGroup(upstream, new[] { item });
            else
#endif
                await JoinAnswerBatchAsync(upstream, item).ConfigureAwait(false);
            stop.ThrowIfCancellationRequested();
            if (item.Rejected != null) throw item.Rejected;
#if FAKEIP
            if (item.Virtual)
            {
                if (progress.VirtualResponse == null || progress.ConfirmVirtual(selection) != null)
                    throw new DnsAnswerBlockedException(RouteNotSelected);
                return;
            }
#endif
            if (!CanShareAnswer(selection, item.Addresses)) throw new DnsAnswerBlockedException(RouteNotSelected);
        }

        private async Task JoinAnswerBatchAsync(DnsUpstream upstream, PendingAnswer item)
        {
            AnswerBatch batch;
            lock (batches)
            {
                if (!batches.TryGetValue(upstream, out batch))
                {
                    batch = new AnswerBatch();
                    batches.Add(upstream, batch);
                    batch.Items.Add(item);
                    batch.Commit = CommitBurstAsync(upstream, batch);
                }
                else batch.Items.Add(item);
            }
            await batch.Commit.ConfigureAwait(false);
        }

        private async Task CommitBurstAsync(DnsUpstream upstream, AnswerBatch batch)
        {
            await Task.Delay(3).ConfigureAwait(false);
            lock (batches) batches.Remove(upstream);
            CommitGroup(upstream, batch.Items);
        }

        private void CommitGroup(DnsUpstream upstream, IList<PendingAnswer> items)
        {
            lock (gate)
            {
                var now = system.Now;
                foreach (var item in items)
                {
                    if (item.Stop.IsCancellationRequested) continue;
                    try
                    {
                        var selection = item.Selection;
                        if (!CanQuery(selection, item.Server)) throw new DnsAnswerBlockedException(RouteNotSelected);
                        var distinct = ValidateAnswer(selection.Name, upstream, selection.Servers, item.Addresses);
#if FAKEIP
                        item.Virtual = distinct.Any(NeedsVirtualAddress);
                        if (item.Virtual && (distinct.Length != item.Addresses.Distinct().Count() ||
                            !distinct.All(NeedsVirtualAddress) || !item.Progress.Question.IsAddressSet(distinct)))
                            throw new DnsAnswerBlockedException(RouteNotSelected);
#endif
                        item.Addresses = distinct;
                    }
                    catch (OpenVpnSessionException error) { item.Rejected = error; }
                }
                var affected = new HashSet<IPAddress>();
                int accepted = 0;
                foreach (var item in items)
                {
                    if (item.Rejected != null || item.Stop.IsCancellationRequested) continue;
                    accepted++;
                    item.Evidence = ObserveAnswer(item.Selection.Name, item.Addresses, item.Server, now);
                    affected.UnionWith(item.Addresses);
                }
                // All claims, including incompatible ones, must be durable and protected
                // before any caller can return an address. Fail the group on commit failure.
                if (affected.Count != 0)
                {
#if FAKEIP
                    CommitVirtualBatch(items, affected, upstream, accepted);
#else
                    CommitAnswers(affected, upstream, accepted);
#endif
                }
                foreach (var item in items)
                {
                    if (item.Rejected != null || item.Stop.IsCancellationRequested) continue;
                    try
                    {
#if FAKEIP
                        if (item.Virtual)
                        {
                            ConfirmVirtualAnswer(item, now);
                            continue;
                        }
#endif
                        ConfirmAnswer(item.Selection.Name, upstream, item.Addresses, item.Alternative, item.Evidence, now);
                    }
                    catch (OpenVpnSessionException error) { item.Rejected = error; }
                }
            }
        }

        internal void AcceptAnswers(string name, DnsUpstream upstream, DnsServer[] servers, IPAddress[] answers,
            DnsServer? answeredBy = null, bool alternative = false)
        {
            lock (gate)
            {
                var distinct = ValidateAnswer(name, upstream, servers, answers);
                if (distinct.Length == 0) return;
                var now = system.Now;
                var answer = ObserveAnswer(name, distinct, answeredBy, now);
                CommitAnswers(distinct, upstream, 1);
                ConfirmAnswer(name, upstream, distinct, alternative, answer, now);
            }
        }

        private IPAddress[] ValidateAnswer(string name, DnsUpstream upstream, DnsServer[] servers, IPAddress[] answers)
        {
            if (upstream != SelectUpstream(name) || !ReferenceEquals(upstream.Servers, servers))
            {
                diagnostics.Record(DnsFailure.UpstreamChanged, upstream.Index);
                throw new DnsAnswerBlockedException("DNS направления недоступен.");
            }

            bool endpoint = IsEndpoint(name);
            // VPN servers are reached over IPv4 only, so their IPv6 answers bind nothing.
            // Site loopback addresses can be returned as-is: Windows keeps them on this PC.
            var distinct = answers.Where(address => endpoint
                ? address.AddressFamily == AddressFamily.InterNetwork
                : address.IsIPv4MappedToIPv6 || !IPAddress.IsLoopback(address)).Distinct().ToArray();
#if FAKEIP
            if (distinct.Any(VirtualAddress)) throw new OpenVpnSessionException(RouteNotSelected);
#endif
            if (distinct.Any(address => !IsUnicast(address) || endpoints.ContainsKey(address) != endpoint ||
                (!endpoint && IPv4LinkLocal.Contains(address))))
            {
                diagnostics.Record(DnsFailure.AddressConflict, upstream.Index);
                throw new DnsAnswerBlockedException(RouteNotSelected);
            }
            return endpoint ? Array.Empty<IPAddress>() : distinct;
        }

        private AnswerPath ObserveAnswer(string name, IPAddress[] distinct, DnsServer? answeredBy, DateTime now)
        {
            var answer = answeredBy.HasValue ? new AnswerPath {
                Index = answeredBy.Value.TunnelQuery == null ? answeredBy.Value.Index : 0
            } : null;
            foreach (var address in distinct)
            {
                var binding = GetBinding(address);
                binding.Dns.Observe(name, now);
                memory.Sites[address] = binding.Dns;
                // This evidence belongs to a validated reply, not to the
                // selected resolver or a socket that failed to bind.
                if (answer != null)
                {
                    if (binding.Queries == null)
                        binding.Queries = new Dictionary<string, AnswerPath>(StringComparer.OrdinalIgnoreCase);
                    binding.Queries[name] = answer;
                }
                else if (binding.Queries != null) binding.Queries.Remove(name);
            }
            return answer;
        }

        private void CommitAnswers(IEnumerable<IPAddress> affected, DnsUpstream upstream, int count)
        {
            var timer = Stopwatch.StartNew();
            SaveBindings();
            diagnostics.RecordCommit(upstream.Index, count, timer.ElapsedMilliseconds);
            if (ApplyPaths(false, affected)) UpdateResolvers();
        }

        private void ConfirmAnswer(string name, DnsUpstream upstream, IPAddress[] distinct, bool alternative,
            AnswerPath answer, DateTime now)
        {
            if (distinct.Length != 0) CheckConflicts(upstream.Index, distinct, now);
            foreach (var address in distinct)
                if (!CanReturnAddress(name, upstream, address) ||
                    (alternative && bindings[address].Path.Index == 0))
                    throw new DnsAnswerBlockedException(RouteNotSelected);
            if (answer != null) answer.Accepted = true;
        }

        private void CheckConflicts(uint index, IPAddress[] addresses, DateTime now, bool resolved = false)
        {
            IPAddress first = null;
            bool retry = true;
            int conflicts = 0, usable = 0;
            foreach (var address in addresses)
            {
                var binding = bindings[address];
                if (binding.Conflict != null)
                {
                    if (first == null) first = address;
                    binding.Conflict.Replies++;
                    conflicts++;
                    if (binding.Path != AddressPath.Blocked || pendingPaths.Contains(address)) retry = false;
                }
                else if (binding.Path != null && binding.Path.Traffic && binding.Path.Index != 0 &&
                    !pendingPaths.Contains(address)) usable++;
            }
            if (first == null) return;

            var shared = bindings[first];
            var names = shared.Dns.ConflictSample();
            bool ipv6 = IPPrefix.Host(first).IsIPv6;
            var paths = names.Select(host => PathIndex(policy.DecisionFor(policy.ForAddress(first, host), ipv6)));
            var rules = names.Select(host => policy.RuleKind(first, host));
            bool recent = tcpSampleTime.HasValue && now >= tcpSampleTime.Value && now - tcpSampleTime.Value <= TimeSpan.FromSeconds(10);
            string counts = " addresses=" + addresses.Length + " conflicts=" + conflicts + " usable=" + usable;
            string sample = " namesSampled=" + names.Length + " paths=" + string.Join(",", paths.Distinct().OrderBy(i => i)) +
                " rules=" + string.Join(",", rules.Distinct().OrderBy(kind => kind)) +
                " conflictReplies=" + shared.Conflict.Replies +
                " conflictSeconds=" + Math.Max(0, (long)(now - shared.Conflict.Since).TotalSeconds) +
                " sampledTcp=" + (recent ? shared.SampledTcp.ToString(CultureInfo.InvariantCulture) : "unknown");
            diagnostics.RecordConflict(index, first, counts, sample, resolved);
            if (!resolved) throw new DnsConflictException(RouteNotSelected, retry && usable + conflicts == addresses.Length);
        }

        private static readonly IPPrefix IPv4LinkLocal = new IPPrefix(IPAddress.Parse("169.254.0.0"), 16);
        internal const string SharedAddressConflict = "conflict";

        private AddressPath HostPath(IPAddress address, Binding binding)
        {
            if (endpoints.ContainsKey(address))
                return new AddressPath(direct.Index, false, false);
            var match = binding.Dns.Resolve(address, policy);
            if (match.Decision != RoutingDecision.Conflict) binding.Conflict = null;
            else if (binding.Conflict == null) binding.Conflict = new Conflict { Since = system.Now };
#if FAKEIP
            // The very first answer must close the real IP. A later name then
            // changes only the binding set, never the existing proxy sockets.
            if (binding.Dns.HasLiveNames && NeedsVirtualAddress(address)) return AddressPath.Blocked;
#endif
            DnsUpstream resolver;
            if (match.Decision == RoutingDecision.Conflict || match.Decision == RoutingDecision.Failed)
                return resolvers.TryGetValue(address, out resolver)
                    ? new AddressPath(resolver.Index, true, false) : AddressPath.Blocked;
            bool named = match.Named;
            uint index = PathIndex(match.Decision);
            if (resolvers.TryGetValue(address, out resolver) &&
                (resolver == direct || !named || index == resolver.Index))
            {
                // A resolver on the usual network is infrastructure. VPN resolvers may share a
                // route with traffic only when that traffic also belongs on their interface.
                bool traffic = named && index == resolver.Index;
                return new AddressPath(resolver.Index, true, traffic);
            }
            if (!named) return null;
            // A VPN without IPv6 can answer AAAA under a host block. Direct
            // IPv6 needs a Windows lookup first: local routes may still work.
            if (index == 0)
                return match.Decision.Reason == RouteReason.NoIPv6 ? AddressPath.NoIPv6 : AddressPath.Blocked;
            return new AddressPath(index, false, true);
        }

        private bool ApplyPaths(bool reconfigure, IEnumerable<IPAddress> affected = null)
        {
            var changes = new Dictionary<IPAddress, AddressPath>();
            // A learned site may have used its network's route without needing
            // a host row. Close it before removing that route, even on the same VPN.
            var transition = reconfigure ? ConfirmedPolicy().DuringChangeFrom(published) : null;
            var withdrawn = reconfigure ? published.Networks.Where(pair => transition.Networks[pair.Key] != pair.Value)
                .Select(pair => pair.Key).ToArray() : Array.Empty<IPPrefix>();
            foreach (var address in affected ?? bindings.Keys)
            {
                var binding = bindings[address];
                var wanted = HostPath(address, binding);
                if (!Equals(wanted, binding.Path) || pendingPaths.Contains(address) ||
                    (reconfigure && wanted != null && !IPPrefix.Host(address).IsIPv6 && !transition.SameGateway(published, wanted.Index)) ||
                    (wanted != null && wanted.Traffic && wanted.Index != 0 &&
                     (withdrawn.Any(prefix => prefix.Contains(address)) ||
                      !UsesExpectedRoute(address, wanted.Index, DnsFailure.AnswerRouteNotSelected, system.BestRoute(address)))))
                    changes.Add(address, wanted);
            }
            if (!reconfigure && changes.Count == 0)
                return false;
#if FAKEIP
#if SINGBOX
            if (virtualAdapter != null) virtualAdapter.RevokeChanged(changes.Keys);
#else
            foreach (var address in changes.Keys) CloseVirtualFlows(address);
#endif
#endif
            pendingPaths.UnionWith(changes.Keys);
            try
            {
                PublishPaths(transition, changes);
            }
            catch
            {
                // A failed transaction leaves the old permits intact. A later
                // failure may instead have committed only some of the new ones.
                // Revoke both before handing the error back to the caller.
                RevokeAfterFailure(() => protection.AllowDestinations(0, pendingPaths));
                throw;
            }
            return changes.Count != 0;
        }

        private void RevokeAfterFailure(Action revoke)
        {
            if (protection == null) return;
            try { revoke(); }
            catch
            {
                // If WFP cannot even commit a denial, dropping the dynamic
                // session leaves only the independent base guard in force.
                policyReady = false;
                RemoveProtection();
                throw;
            }
        }

        private void InstallPolicy(FilterPolicy next, IEnumerable<IPAddress> invalidate)
        {
            protection.SetPolicy(next, invalidate);
            published = next;
        }

        private IEnumerable<DnsUpstream> TunnelAdapters()
        {
            return upstreams.Values.Where(path => path.Index != 0 && path.Index != direct.Index);
        }

        private HashSet<uint> RejectedAdapters()
        {
            var rejected = new HashSet<uint> { 0, direct.Index };
            foreach (var adapter in TunnelAdapters())
                if (adapter.Connected && !protection.IsCurrentAdapter(adapter.Index))
                    rejected.Add(adapter.Index);
            return rejected;
        }

        private FilterPolicy ConfirmedPolicy()
        {
            var confirmed = networks.ToDictionary(pair => pair.Key, pair =>
                pair.Key.IsIPv6 && pair.Value == direct.Index && gateway6.NextHop == null ? 0u : pair.Value);
            uint v4 = fallbackIndex, v6 = fallbackIndex6;
            foreach (var route in retryRoutes)
            {
                if (route.Prefix == 1)
                {
                    if (route.IsIPv6) v6 = 0;
                    else v4 = 0;
                }
                var prefix = new IPPrefix(route.Address, route.Prefix);
                if (confirmed.ContainsKey(prefix)) confirmed[prefix] = 0;
            }
            return new FilterPolicy(v4, v6, TunnelAdapters(), confirmed);
        }

        private void PublishPaths(FilterPolicy transition, Dictionary<IPAddress, AddressPath> changes)
        {
            if (transition != null)
            {
                try { InstallPolicy(transition, changes.Keys); }
                catch (OpenVpnSessionException)
                {
                    // Retry only the closing transaction. No route has moved yet.
                    RevokeAfterFailure(() => InstallPolicy(transition, changes.Keys));
                    throw;
                }
                ReplaceRoutes(changes);
                if (WaitingForResolvers) return;
                InstallPolicy(ConfirmedPolicy(), Array.Empty<IPAddress>());
            }
            else
            {
                protection.AllowDestinations(0, changes.Keys);
                ReplaceHostRoutes(changes);
            }

            // Removing a host block can expose a network rule or the fallback just as
            // granting a host permit can. Keep the block pending until Windows agrees.
            foreach (var address in changes.Keys.ToArray())
            {
                var next = changes[address];
                // A resolver-only socket is checked on its bound interface by CanUseResolver.
                if (next != null && !next.Traffic) continue;
                uint index = next == null
                    ? PathIndex(policy.DecisionFor(policy.ForAddress(address), IPPrefix.Host(address).IsIPv6))
                    : next.Index;
                if (index == 0) continue;
                if (!retryRoutes.Any(route => route.IsHost && route.Address.Equals(address)))
                {
                    var selected = system.BestRoute(address);
                    if (DirectIPv6Unreachable(address, index, selected))
                    {
                        // WFP already closed the host. Keep it closed without
                        // retrying a route we cannot install. A new answer or
                        // network session checks the path again before permitting it.
                        ReportNoGateway6();
                        changes[address] = AddressPath.NoIPv6;
                        continue;
                    }
                    if (UsesExpectedRoute(address, index, DnsFailure.RouteNotSelected, selected)) continue;
                }
                // A failed site check must not strand the DNS proxy behind the
                // temporary block when its bound route to the gateway still works.
                if (next != null && next.Resolver)
                    changes[address] = new AddressPath(index, true, false);
                else
                    changes.Remove(address);
            }
            protection.ForgetDestinations(changes.Where(pair => pair.Value == null).Select(pair => pair.Key));
            foreach (var group in changes.Where(pair => pair.Value != null && pair.Value.Index != 0).GroupBy(pair => pair.Value))
                protection.AllowDestinations(group.Key.Index, group.Select(pair => pair.Key), group.Key.Resolver, group.Key.Traffic);
            foreach (var pair in changes)
            {
                if (pair.Value == null && bindings[pair.Key].Dns.IsEmpty)
                    bindings.Remove(pair.Key);
                else
                    bindings[pair.Key].Path = pair.Value;
            }
            pendingPaths.ExceptWith(changes.Keys);
        }

        private void ReplaceRoutes(Dictionary<IPAddress, AddressPath> changes)
        {
            // Remove obsolete rows while the old and new interfaces are both blocked for changed hosts.
            var wantedRoutes = new HashSet<ManagedRoute>();
            Action<IPAddress, uint, byte> want = (address, index, prefix) =>
            {
                ManagedRoute route;
                if (TryRoute(address, index, prefix, out route))
                    wantedRoutes.Add(route);
            };
            if (fallbackIndex != 0 && fallbackIndex != direct.Index)
                foreach (var address in HalfNetworks)
                    want(address, fallbackIndex, 1);
            if (fallbackIndex6 != 0 && fallbackIndex6 != direct.Index)
                foreach (var address in HalfNetworks6)
                    want(address, fallbackIndex6, 1);
            foreach (var pair in networks.Where(pair => pair.Value != 0))
                want(pair.Key.Address, pair.Value, pair.Key.Prefix);
            var hostPaths = new Dictionary<IPAddress, AddressPath>();
            foreach (var pair in bindings)
            {
                AddressPath path;
                if (!changes.TryGetValue(pair.Key, out path))
                    path = pair.Value.Path;
                if (path != null)
                    hostPaths.Add(pair.Key, path);
            }

            // A learned host can override a static host route from a lower direction.
            wantedRoutes.RemoveWhere(route => HostRouteChanged(route, hostPaths));
#if FAKEIP
            // Restore the bound routes before accepting packets for cached aliases.
            foreach (var pair in hostPaths.Where(pair => pair.Value == AddressPath.Blocked))
                wantedRoutes.UnionWith(VirtualTunnelRoutes(pair.Key));
#endif
            foreach (var pair in hostPaths.Where(pair => pair.Value.Index != 0))
                want(pair.Key, pair.Value.Index, IPPrefix.HostPrefix(pair.Key));

            RemoveRoutes(route => !wantedRoutes.Contains(route));
            retryRoutes.IntersectWith(wantedRoutes);
            foreach (var route in wantedRoutes.OrderBy(route => route.Prefix))
                CheckRoute(route);
        }

        private bool HostRouteChanged(ManagedRoute route, Dictionary<IPAddress, AddressPath> paths)
        {
            AddressPath path;
            if (!route.IsHost || !paths.TryGetValue(route.Address, out path)) return false;
#if FAKEIP
            // A WFP block for applications must not withdraw a configured /32 or
            // /128 that the service itself needs on the selected tunnel.
            uint configuredIndex;
            if (path == AddressPath.Blocked && IsVirtualClaim(route.Address) &&
                networks.TryGetValue(IPPrefix.Host(route.Address), out configuredIndex) &&
                configuredIndex == route.Index) return false;
#endif
            return path == null || path.Index != route.Index;
        }

        private void ReplaceHostRoutes(Dictionary<IPAddress, AddressPath> changes)
        {
            RemoveRoutes(route => HostRouteChanged(route, changes));
            retryRoutes.RemoveWhere(route => HostRouteChanged(route, changes));
            foreach (var pair in changes.Where(pair => pair.Value != null && pair.Value.Index != 0))
            {
                ManagedRoute route;
                if (TryRoute(pair.Key, pair.Value.Index, IPPrefix.HostPrefix(pair.Key), out route))
                    CheckRoute(route);
            }
        }

        public void RetryRoutes()
        {
            lock (gate)
            {
                if (!policyReady)
                    return;
                if (!rejectedAdapters.SetEquals(RejectedAdapters()))
                {
                    Configure(configured, upstreams);
                    return;
                }
                // An existing flow may outlive the DNS query and a change of
                // best route. Revoke the host permit even without another lookup.
                foreach (var pair in bindings)
                {
                    var path = pair.Value.Path;
                    if (path != null && path.Traffic && path.Index != 0 &&
                        !system.BestRoute(pair.Key).UsesAdapter(path.Index))
                        pendingPaths.Add(pair.Key);
                }
                bool rebuild = retryRoutes.Any(route => !route.IsHost || networks.ContainsKey(IPPrefix.Host(route.Address))) ||
                    pendingPaths.Any(address => !bindings[address].Dns.HasLiveNames);
                if (pendingPaths.Count != 0 || rebuild)
                {
                    ApplyPaths(rebuild, rebuild ? null : pendingPaths);
                    UpdateResolvers();
                    return;
                }
                if (retryRoutes.Count == 0) return;
                foreach (var route in retryRoutes.ToArray())
                    CheckRoute(route);
                UpdateResolvers();
            }
        }

        public void MaintainBindings()
        {
            lock (gate)
            {
                var now = system.Now;
                if (!policyReady || now < nextMaintenance)
                    return;
                nextMaintenance = now.AddSeconds(10);
                if (!bindings.Values.Any(binding => binding.Dns.HasLiveNames))
                    return;
                // Reuse the maintenance sample. A DNS burst must never trigger a TCP table scan.
                var tcp = system.OpenConnections();
                tcpSampleTime = null;
                if (tcp == null) return;
                var open = new HashSet<IPAddress>(tcp);
                if (!protection.AddUdpPeers(open)) return;
#if FAKEIP && !SINGBOX
                MaintainVirtualFlows(open);
#endif
                tcpSampleTime = now;
                foreach (var binding in bindings.Values) binding.SampledTcp = 0;
                foreach (var remote in tcp)
                {
                    Binding binding;
                    if (bindings.TryGetValue(remote, out binding)) binding.SampledTcp++;
                }
                var expired = new List<IPAddress>();
                bool extended = false;
                foreach (var pair in bindings.Where(pair => pair.Value.Dns.HasLiveNames))
                {
                    // Outages retain their protection. A conflict still ages
                    // independently so one expired name can release another.
                    if (pair.Value.Path == AddressPath.Blocked &&
#if FAKEIP
                        !NeedsVirtualAddress(pair.Key) &&
#endif
                        pair.Value.Dns.Resolve(pair.Key, policy).Decision != RoutingDecision.Conflict)
                        continue;
                    bool inUse = open.Contains(pair.Key);
                    if (pair.Value.Dns.Maintain(now, inUse)) expired.Add(pair.Key);
                    extended |= inUse;
                }
#if SINGBOX
                if (virtualAdapter != null) virtualAdapter.RevokeExpired();
#endif
                if (extended || expired.Count != 0) SaveBindings();
                // Expiry can uncover a static host route that a learned address previously overrode.
                if (expired.Count != 0)
                {
                    ApplyPaths(expired.Any(address => networks.ContainsKey(IPPrefix.Host(address))), expired);
                    UpdateResolvers();
                }
            }
        }

        private void CheckRoute(ManagedRoute route)
        {
            bool gatewayDns = route.IsHost && IsGatewayDns(route.Address, route.Index) && !endpoints.ContainsKey(route.Address);
            if (EnsureRoute(route, gatewayDns))
                retryRoutes.Remove(route);
            else
                retryRoutes.Add(route);
        }

        // The IPv4 gateway is itself on-link. Using it as its own next hop can leave the host route
        // visible in the table while Windows selects the VPN's catch-all route.
        private bool TryRoute(IPAddress address, uint index, byte prefix, out ManagedRoute route)
        {
            bool v6 = address.AddressFamily == AddressFamily.InterNetworkV6;
            IPAddress nextHop;
            if (index == gateway.InterfaceIndex)
            {
                if (v6)
                    nextHop = gateway6.NextHop;
                else
                    nextHop = prefix == 32 && address.Equals(gateway4) ? IPAddress.Any : gateway4;
            }
            else
            {
                var tunnel = upstreams.Values.FirstOrDefault(path => path.Index == index);
                nextHop = v6 ? IPAddress.IPv6Any : new IPAddress((long)(tunnel == null ? 0 : tunnel.NextHop));
            }
            route = new ManagedRoute { Address = address, Index = index, NextHop = nextHop, Prefix = prefix };
            return nextHop != null;
        }

        private bool EnsureRoute(ManagedRoute route, bool interfaceBound = false, bool startingEndpoint = false)
        {
            if (route.IsHost && !endpoints.ContainsKey(route.Address) && system.BestRoute(route.Address).UsesAdapter(route.Index, 2))
                return true;

            if (system.HasOtherRoute(new IPPrefix(route.Address, route.Prefix), route.Index))
            {
                diagnostics.Record(DnsFailure.RouteConflict, route.Index);
                return false;
            }
            // Look up the exact row with the same API used to create it.
            if (!system.RouteExists(route))
            {
                // Journal intent before calling Windows so cleanup can identify the row after a service crash.
                if (routes.Add(route))
                {
                    try { SaveRoutes(); }
                    catch
                    {
                        routes.Remove(route);
                        throw;
                    }
                }
                uint result = system.AddRoute(route);
                if (result == AlreadyExists && system.RouteExists(route))
                    result = 0;
                if (result != 0)
                {
                    diagnostics.Record(DnsFailure.AddRoute, route.Index, result);
                    // Keep the failed destination closed and retry it without
                    // suspending DNS and routing for the other directions.
                    return false;
                }
            }
            if (!route.IsHost) return system.RouteExists(route);
            var selected = interfaceBound ? system.BestRouteOnInterface(route.Address, route.Index) : system.BestRoute(route.Address);
            // After link-up Windows can list the server /32 before it can select it.
            // Never grant transport on that evidence alone, even for the gateway itself.
            if (startingEndpoint && selected.Code == HostUnreachable && route.Index == direct.Index &&
                route.Address.AddressFamily == AddressFamily.InterNetwork && system.RouteExists(route) &&
                protection != null && protection.IsCurrentAdapter(route.Index))
                throw new VpnEndpointRoutePendingException();
            DnsUpstream resolver;
            if (startingResolvers != null && selected.Code == HostUnreachable && route.Index != direct.Index &&
                resolvers.TryGetValue(route.Address, out resolver) && resolver.Index == route.Index && system.RouteExists(route))
            {
                startingResolvers.Add(route.Address);
                return false;
            }
            return UsesExpectedRoute(route.Address, route.Index, DnsFailure.RouteNotSelected, selected, 2);
        }

        private bool DirectIPv6Unreachable(IPAddress address, uint index, RouteSelection selected)
        {
            return index == direct.Index && gateway6.Missing && address.AddressFamily == AddressFamily.InterNetworkV6 &&
                selected.Code == NetworkUnreachable && protection.IsCurrentAdapter(index);
        }

        private bool UsesExpectedRoute(IPAddress address, uint index, DnsFailure failure, RouteSelection selected, int minimumPrefix = 0)
        {
            if (selected.UsesAdapter(index, minimumPrefix) && protection.IsCurrentAdapter(index))
                return true;
            // Revoke the previous permit first. PublishPaths classifies the final route under the block.
            if (failure == DnsFailure.AnswerRouteNotSelected && DirectIPv6Unreachable(address, index, selected))
                return false;
            // A link flap can invalidate hundreds of hosts. Sample one table per
            // interval, independently of the dedicated resolver diagnostics.
            RouteTableSnapshot snapshot = null;
            if (failure == DnsFailure.RouteNotSelected && minimumPrefix == 2 && !resolvers.ContainsKey(address))
            {
                var now = system.Now;
                ManagedRoute expected;
                if ((now < lastHostSnapshot || now - lastHostSnapshot >= TimeSpan.FromSeconds(5)) &&
                    TryRoute(address, index, IPPrefix.HostPrefix(address), out expected))
                {
                    lastHostSnapshot = now;
                    snapshot = system.CaptureRouteTable(expected, selected);
                }
            }
            diagnostics.RecordRoute(failure, index, address, minimumPrefix, selected,
                selected.UsesAdapter(index, minimumPrefix) ? (bool?)false : null, snapshot);
            return false;
        }

        private void RemoveRoutes(Func<ManagedRoute, bool> predicate)
        {
            var removed = routes.Where(predicate).ToArray();
            foreach (var route in removed)
                RemoveOwnedRoute(system, route);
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
            SaveRoutes(routeFile, routes.Where(route => !route.IsIPv6), route => BitConverter.ToUInt32(route.NextHop.GetAddressBytes(), 0)
                .ToString(CultureInfo.InvariantCulture));
            SaveRoutes(routeFile6, routes.Where(route => route.IsIPv6), route => route.NextHop.ToString());
        }

        private static void SaveRoutes(string file, IEnumerable<ManagedRoute> rows, Func<ManagedRoute, string> nextHop)
        {
            var lines = rows.Select(route => string.Format(CultureInfo.InvariantCulture,
                "{0} {1} {2} {3}", route.Address, route.Index, nextHop(route), route.Prefix)).ToArray();
            if (lines.Length == 0)
            {
                File.Delete(file);
                return;
            }

            string temporary = file + ".tmp";
            try
            {
                File.WriteAllLines(temporary, lines, OpenVpnProfile.Utf8);
                AtomicFile.Commit(temporary, file, File.Exists(file));
            }
            finally { File.Delete(temporary); }
        }

        public static void ClearPreviousRoutes(string catalog)
        {
            ClearPreviousRoutes(catalog, WindowsRoutingSystem.Instance);
        }

        internal static void ClearPreviousRoutes(string catalog, IRoutingSystem system)
        {
            foreach (string name in new[] { RouteFile, RouteFile6 })
            {
                bool v6 = name == RouteFile6;
                string path = Path.Combine(catalog, name);
                if (File.Exists(path))
                {
                    foreach (string line in File.ReadLines(path, OpenVpnProfile.Utf8))
                    {
                        var fields = line.Split(' ');
                        IPAddress address, nextHop = null;
                        uint index, nextHop4;
                        byte prefix;
                        var family = v6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
                        bool hop = v6 ? fields.Length == 4 && IPAddress.TryParse(fields[2], out nextHop) && nextHop.AddressFamily == family
                            : fields.Length == 4 && uint.TryParse(fields[2], out nextHop4) && (nextHop = new IPAddress((long)nextHop4)) != null;
                        if (!hop || !IPAddress.TryParse(fields[0], out address) || address.AddressFamily != family ||
                            !uint.TryParse(fields[1], out index) || index == 0 ||
                            !byte.TryParse(fields[3], out prefix) || prefix < 1 || prefix > IPPrefix.HostPrefix(address) ||
                            !new IPPrefix(address, prefix).Address.Equals(address))
                            throw new OpenVpnSessionException("Не удалось прочитать список временных маршрутов.");
                        RemoveOwnedRoute(system, new ManagedRoute { Address = address, Index = index, NextHop = nextHop, Prefix = prefix });
                    }
                    File.Delete(path);
                }
                File.Delete(path + ".tmp");
            }
        }

        private static void RemoveOwnedRoute(IRoutingSystem system, ManagedRoute route)
        {
            uint result = system.RemoveOwnedRoute(route);
            if (result != 0 && result != NotFound)
                throw new OpenVpnSessionException("Не удалось удалить временный маршрут.");
        }

        public Task StopAsync()
        {
#if FAKEIP
            lock (gate) DetachVirtualAdapter();
#endif
            RemoveRoutes(route => true);
            return Task.FromResult(0);
        }

        public void RemoveProtection()
        {
            lock (gate)
            {
                // Invalidate in-flight DNS before releasing the lock, even if
                // closing WFP fails and cleanup has to retry.
#if FAKEIP
                DetachVirtualAdapter();
#endif
                retired = true;
                policyReady = false;
                if (protection != null)
                {
                    try { protection.Close(); }
                    catch (OpenVpnSessionException)
                    {
                        // The failed close can leave higher-weight permits above
                        // the base guard until cleanup retries the handle.
                        protection.SetPolicy(new FilterPolicy(0, 0, Array.Empty<DnsUpstream>(),
                            new Dictionary<IPPrefix, uint>()), bindings.Keys);
                        throw;
                    }
                }
                protection = null;
                bindings.Clear();
            }
        }

    }
}
