using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Stopwatch = System.Diagnostics.Stopwatch;

namespace Commutator
{
    // Only a failure specific to this attempt can become obsolete after an edit.
    // WFP, system DNS and cleanup errors must always reach the controller.
    internal sealed class MihomoPlanException : OpenVpnSessionException
    {
        internal const string DnsConflict = "Адрес сервера VPN совпадает с DNS OpenVPN.";
        internal MihomoPlanException(string message) : base(message) { }
    }

    internal sealed class MihomoStartupPendingException : VpnEndpointPendingException
    {
        internal const string TunnelLost = "Mihomo · потерян процесс или туннель";
        internal const string RouteLost = "Не удалось восстановить маршрут VPN на доступной сети";
        internal const string PoolInvalid = "Mihomo · нарушен порядок выдачи FakeIP";
        internal const string LostDns = "OpenVPN · пропал DNS работавшего VPN · весь трафик заблокирован";
        internal const string TapConflict = "OpenVPN · повтор без адресов DNS туннелей";
        internal const string EarlyExit = "Mihomo · процесс завершился при запуске";
        internal const string DnsTimeout = "Mihomo · тайм-аут локального DNS";
        internal const string TunTimeout = "Mihomo · тайм-аут готовности TUN";

        internal readonly string Reason;
        internal static MihomoStartupPendingException TapLost(string reason)
        {
            return new MihomoStartupPendingException(TunnelLost, "OpenVPN · " + reason);
        }
        internal MihomoStartupPendingException(string reason, string details = null) : base(details ?? reason)
        {
            Reason = reason;
        }
    }

    internal sealed class GuardReadbackException : OpenVpnSessionException
    {
        internal const string Warning = "Защита не подтверждена. Не удалось проверить базовые фильтры WFP.";
        internal GuardReadbackException() : base(Warning) { }
    }

    internal sealed partial class LeakProtection
    {
        // The persistent guard remains below this session. Applications may only
        // use the current TUN. Only the SYSTEM engine may take a direct exit.
        internal Action PermitTapDns(IEnumerable<SplitRoutingSession.TapPath> taps)
        {
            var ids = new List<ulong>();
            // Probes run before PublishMihomo. Only the SYSTEM engine may
            // contact the negotiated DNS servers on the verified TAP.
            Update(() =>
            {
                foreach (var tap in taps)
                {
                    if (tap.Index == networkIndex || !IsCurrentAdapter(tap.Index)) throw new InvalidDataException();
                    var luid = Luid(tap.Index);
                    foreach (var server in tap.Dns)
                    {
                        ids.AddRange(AllowService(enginePath, server, luid, dns: true));
                        ids.Add(Add(OutboundPacketV4, EssentialWeight, Permit, Number(LocalInterface, luid),
                            Scalar(InterfaceIndex, UInt32, tap.Index), Address(server)));
                    }
                }
            });
            return () => Update(() => Delete(ids));
        }

        // Verify the six base blocks on the same BFE transaction as the grants.
        // A saved intent or a previous successful SetGuard is not a readback.
        private static bool BaseBlock(GuardRule rule, Filter filter)
        {
            return rule.Blocks && filter.Key == rule.Key && filter.Layer == rule.Layer &&
                filter.Sublayer == sublayer && filter.Provider == IntPtr.Zero && filter.Display.Name == Name &&
                filter.Action.Type == Block && filter.ConditionCount == 0 &&
                (filter.Flags & ~Persistent) == ClearActionRight;
        }

        private void VerifyBaseBlocks()
        {
            uint? persistence = null;
            foreach (var rule in GuardRules().Where(r => r.Blocks))
            {
                var key = rule.Key;
                IntPtr entry;
                if (FwpmFilterGetByKey0(engine, ref key, out entry) != 0) throw new GuardReadbackException();
                try
                {
                    var filter = (Filter)Marshal.PtrToStructure(entry, typeof(Filter));
                    var flags = filter.Flags & Persistent;
                    if (!BaseBlock(rule, filter) || (persistence.HasValue && persistence.Value != flags))
                        throw new GuardReadbackException();
                    persistence = flags;
                }
                finally { FwpmFreeMemory0(ref entry); }
            }
        }

        private delegate void EmitRule(Guid layer, byte weight, uint action, params Condition[] conditions);

        // ALE checks the per-launch image and LocalSystem. The IP packet layer
        // has no application ID. Pin both interface identifiers there.
        private void MihomoPaths(uint tunIndex, bool direct, IEnumerable<SplitRoutingSession.TapPath> taps,
            IntPtr app, Func<uint, ulong> identity, EmitRule emit, IPPrefix[] local = null)
        {
            var tun = identity(tunIndex);
            if (tunIndex == 0 || tun == 0 || tunIndex == networkIndex || tun == networkLuid ||
                identity(networkIndex) != networkLuid || app == IntPtr.Zero) throw new InvalidDataException();
            emit(Connect, 15, Block, Number(LocalInterface, tun), Pointer(AppId, ByteBlob, app));
            emit(Connect, 15, Block, Number(LocalInterface, tun), Scalar(RemotePort, UInt16, DnsPort));
            foreach (var layer in AleLayers)
                foreach (var protocol in new[] { ProtocolType.Tcp, ProtocolType.Udp })
                    emit(layer, 3, Permit, Number(LocalInterface, tun),
                        Scalar(Protocol, UInt8, (uint)protocol), Scalar(RemotePort, UInt16, DnsPort, NotEqual));
            emit(OutboundPacketV4, 3, Permit, Number(LocalInterface, tun), Scalar(InterfaceIndex, UInt32, tunIndex));

            var exits = new HashSet<ulong> { tun, networkLuid };
            foreach (var tap in taps.Where(t => t.Dns.Length != 0))
            {
                var luid = identity(tap.Index);
                if (tap.Index == 0 || luid == 0 || !exits.Add(luid)) throw new InvalidDataException();
                MihomoExit(tap.Index, luid, app, emit);
            }
            if (direct) MihomoExit(networkIndex, networkLuid, app, emit);
            else if (local != null)
                foreach (var subnet in local)
                {
                    if (!PrivateLan(subnet)) throw new InvalidDataException();
                    MihomoExit(networkIndex, networkLuid, app, emit, subnet);
                }
        }

        // A connected prefix may be public, or wider than a private range.
        internal static bool PrivateLan(IPPrefix subnet)
        {
            if (subnet.IsIPv6) return false;
            var bytes = subnet.Address.GetAddressBytes();
            return bytes[0] == 10 && subnet.Prefix >= 8 ||
                bytes[0] == 172 && (bytes[1] & 240) == 16 && subnet.Prefix >= 12 ||
                bytes[0] == 192 && bytes[1] == 168 && subnet.Prefix >= 16 ||
                bytes[0] == 169 && bytes[1] == 254 && subnet.Prefix >= 16;
        }

        private void MihomoExit(uint index, ulong luid, IntPtr app, EmitRule emit, IPPrefix? subnet = null)
        {
            Func<Condition[], Condition[]> restrict = fields => subnet.HasValue
                ? fields.Concat(new[] { Address(subnet.Value) }).ToArray() : fields;
            foreach (var protocol in new[] { ProtocolType.Tcp, ProtocolType.Udp })
                emit(Connect, 3, Permit, restrict(new[] { Number(LocalInterface, luid),
                    Pointer(AppId, ByteBlob, app), SystemUser(), Scalar(Protocol, UInt8, (uint)protocol),
                    Scalar(RemotePort, UInt16, DnsPort, NotEqual) }));
            emit(OutboundPacketV4, 3, Permit, restrict(new[] { Number(LocalInterface, luid), Scalar(InterfaceIndex, UInt32, index) }));
            if (subnet.HasValue) return; // A private LAN cannot contain the FakeIP range.
            emit(OutboundPacketV4, 15, Block, Address(new IPPrefix(IPAddress.Parse("198.18.0.0"), 15)),
                Number(LocalInterface, luid));
        }

        // A packet on an old UDP association must not bypass a newly claimed subnet.
        // Leave these temporary blocks installed on failure until EndSession.
        internal Action BlockChangingNetworks(uint index, IEnumerable<IPv4Network> networks)
        {
            var ids = new List<ulong>();
            Update(() =>
            {
                VerifyBaseBlocks();
                var luid = Luid(index);
                if (luid == 0 || luid == networkLuid) throw new InvalidDataException();
                foreach (var net in networks)
                    ids.Add(Add(OutboundPacketV4, 15, Block, Number(LocalInterface, luid),
                        Scalar(InterfaceIndex, UInt32, index), Address(IPPrefix.From(net))));
            });
            return () => Update(() => Delete(ids));
        }

        internal Action PublishMihomo(uint tunIndex, bool direct, IPAddress[] resolvers,
            IEnumerable<SplitRoutingSession.TapPath> taps, IPPrefix[] local, List<ulong> previous = null)
        {
            var ids = new List<ulong>();
            if (enginePath == null) throw new InvalidDataException();
            IntPtr app = IntPtr.Zero;
            try
            {
                Check(FwpmGetAppIdFromFileName0(enginePath, out app));
                Update(() =>
                {
                    VerifyBaseBlocks();
                    if (previous != null) Delete(previous);
                    if (dnsBlockPending) AddDnsBlocks();
                    MihomoPaths(tunIndex, direct, taps, app, Luid,
                        (layer, weight, action, conditions) => ids.Add(Add(layer, weight, action, conditions)), local);
                    if (direct || local != null)
                        foreach (var dns in resolvers) ids.AddRange(AllowService(enginePath, dns, networkLuid, dns: true));
                });
                dnsBlockPending = false;
            }
            finally { if (app != IntPtr.Zero) FwpmFreeMemory0(ref app); }
            if (previous != null)
            {
                previous.Clear();
                previous.AddRange(ids);
            }
            return () =>
            {
                Update(() => Delete(ids));
                if (previous != null) previous.Clear();
            };
        }
    }

    internal sealed partial class RoutingUpdates
    {
        internal readonly SplitRoutingSession.MihomoRestarts Restarts = new SplitRoutingSession.MihomoRestarts();
        internal volatile bool GuardConfirmed;
        internal bool DeferDns;
        internal bool DnsPostponed { get { return DeferDns && !Dns.Owned; } }
        internal HashSet<string> RequiredTaps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        internal Func<bool> DiagnosticsRequested = () => false;

        // Never hold sessionGate while probing DNS or calling the controller.
        // The two identities cover both a new engine and an edit during a probe.
        internal bool TryCommitMihomo(SplitRoutingSession session, RoutingDirections settings,
            CancellationToken stop, Action commit, bool pool = false)
        {
            lock (sessionGate)
            {
                if (Stopping || stop.IsCancellationRequested || Session != session || Current != settings)
                    return false;
                if (!GuardConfirmed || (!Dns.Ready && !(pool && DnsPostponed)))
                    throw new OpenVpnSessionException("Базовая защита или системный DNS не подтверждены.");
                commit();
                return true;
            }
        }

        internal bool TryOpenMihomo(SplitRoutingSession session, RoutingDirections settings,
            CancellationToken stop, Action publish)
        {
            return TryCommitMihomo(session, settings, stop, () =>
            {
                // Attach while UnifiedDns still refuses all clients. A failed
                // attach must never leave even a temporary WFP permission.
                var binding = Dns.Current;
                if (binding == null)
                {
                    int refused = Dns.Attach(session.Forwarder);
                    Trace("Системный DNS · SERVFAIL до готовности=" + refused);
                }
                else if (binding.Forwarder != session.Forwarder)
                    throw new OpenVpnSessionException("Системный DNS подключён к другому сеансу.");
                try { publish(); }
                catch (GuardReadbackException) { GuardConfirmed = false; throw; }
            });
        }
    }

    internal sealed partial class SplitRoutingSession
    {
        // Recovery can reuse the same engine. A reply started before revocation
        // belongs to the old publication even if the reader is identical.
        private sealed partial class ClientAccess
        {
            internal readonly string Id = Guid.NewGuid().ToString("N");
            internal readonly VirtualAdapter Reader;
            internal ClientAccess(VirtualAdapter reader) { Reader = reader; }
        }
        private volatile ClientAccess access;
        internal bool MihomoPublished { get { return access != null; } }
        private bool publishedOnce;
        private volatile bool networkReady = true;
        private volatile int networkRevision;

        // A missing gateway cannot tell us whether the old network was replaced.
        // Revoke access without imposing a reconnect deadline on either engine.
        internal bool KeepNetwork(bool available)
        {
            lock (gate)
            {
                if (!available && (!publishedOnce || retired || WithdrawalFailed)) return false;
                if (available == networkReady) return true;
                networkReady = available;
                if (!available)
                {
                    networkRevision++;
                    CloseClients();
                }
                return true;
            }
        }

        internal string Publication { get { var active = access; return active == null ? "" : active.Id; } }
        private VirtualAdapter unified { get { var active = access; return active == null ? null : active.Reader; } }
        private readonly HashSet<string> unavailableDns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> probeTypes = new Dictionary<string, string>();
        private Action unpublish;
        internal const string Unconfirmed = "Защита не подтверждена. Не удалось снять разрешения WFP.";
        internal volatile bool WithdrawalFailed;
        // Client requests run concurrently. Only the existing verification loop
        // writes the health snapshot, including while client access is closed.
        private long dnsRequests, dnsDenied, dnsFailed, dnsTimeouts, dnsStale;
        private volatile Func<string> healthSnapshot;

        internal string MihomoSummary()
        {
            var health = healthSnapshot;
            if (health == null) return null;
            return health() + " · DNS · входящих=" + Interlocked.Read(ref dnsRequests) +
                " отклонено=" + Interlocked.Read(ref dnsDenied) +
                " сбоев=" + Interlocked.Read(ref dnsFailed) + " из них тайм-аутов=" + Interlocked.Read(ref dnsTimeouts) +
                " запоздалых ответов=" + Interlocked.Read(ref dnsStale);
        }

        internal void CloseClients()
        {
            lock (gate)
            {
                access = null;
                policyReady = false;
                if (unpublish == null) return;
                try { unpublish(); }
                catch { WithdrawalFailed = true; throw; }
                WithdrawalFailed = false;
                unpublish = null;
            }
        }

        private volatile Func<string, bool> changingDomains;

        private static bool SameLane(RoutingDirection left, RoutingDirection right)
        {
            return left == right || left != null && right != null && left.Id == right.Id;
        }

        private bool MovingName(string name)
        {
            var moving = changingDomains;
            return moving != null && moving(name);
        }

        internal async Task<byte[]> UnifiedDns(DnsQuestion question, byte[] query, CancellationToken stop)
        {
            Interlocked.Increment(ref dnsRequests);
            var active = access;
            LaneGrant grant = null;
            try
            {
                var lane = active == null || policy == null ? null : policy.ForName(question.Name);
                if (active != null) grant = active.Grant(lane);
                if (active == null || (blockedFallback != null && lane == blockedFallback) ||
                    grant == null || MovingName(question.Name) ||
                    BlockedName(policy, blockedIds, question.Name))
                {
                    Interlocked.Increment(ref dnsDenied);
                    return question.Failure(query);
                }
                var reply = await active.Reader.Forward(question, query, stop).ConfigureAwait(false);
                var current = access;
                if (current != null && grant == current.Grant(lane) && !MovingName(question.Name) &&
                    (policy == null || SameLane(policy.ForName(question.Name), lane)))
                {
                    if ((reply[3] & 15) == 2) grant.Suspect();
                    if ((reply[3] & 15) == 2) Interlocked.Increment(ref dnsFailed);
                    return reply;
                }
                Interlocked.Increment(ref dnsStale);
            }
            catch (Exception error)
            {
                stop.ThrowIfCancellationRequested();
                if (grant != null) grant.Suspect();
                Interlocked.Increment(ref dnsFailed);
                if (error is TimeoutException) Interlocked.Increment(ref dnsTimeouts);
            }
            return question.Failure(query);
        }

        private HashSet<string> blockedIds = new HashSet<string>(StringComparer.Ordinal);
        internal const string NoOpenVpnDns = "OpenVPN · нет DNS (dhcp-option DNS) · правила направления заблокированы";

        internal static bool BlockedName(RoutingPolicy rules, HashSet<string> blocked, string name)
        {
            if (blocked.Count == 0) return false;
            var lane = rules.ForName(name);
            return lane != null && blocked.Contains(lane.Id);
        }

        private sealed class PreparedMihomoProfile
        {
            internal string Kind, Source, Pin;
            internal string[] Dns;
        }

        private RoutingDirections engineSettings;
        private RoutingDirection blockedFallback;
        private bool idleWorkPlan;

        private bool WorkUsesOtherRules(RoutingDirection direction)
        {
            var work = configured == null ? null : configured.Visible.DedicatedWork;
            return direction != null && work != null && work.Id == direction.Id && policy != null &&
                !policy.EngineLanes.Any(d => d.Id == direction.Id);
        }

        private object[] Inputs(VpnProfiles profiles, RoutingDirections settings, CancellationToken stop, RoutingUpdates updates = null)
        {
            if (settings.Unassigned != null || (!settings.TunnelProfiles.Any() && settings.DisabledWork == null))
                throw new MihomoPlanException("Выберите VPN для включённых направлений.");
            configured = settings;
            var visible = settings.Visible;
            engineSettings = visible.WithReservedLanes(false);
            var work = visible.DedicatedWork;
            TapPath workTap;
            if (work != null && work.Enabled && taps.TryGetValue(work.Profile, out workTap) && workTap.Dns.Length == 0)
            {
                // Keep watching this TAP for a usable PUSH without claiming its destinations.
                engineSettings = new RoutingDirections(engineSettings.Fallback,
                    engineSettings.Items.Where(d => d != work).ToArray());
            }
            var blockedPersonal = visible.DisabledPersonal;
            policy = new RoutingPolicy(engineSettings, profile =>
                taps.ContainsKey(profile) ? taps[profile].Rules : DirectionRules.Empty);
            blockedFallback = blockedPersonal == null ? null : policy.Fallback;
            var result = new List<object>();
            idleWorkPlan = work != null && !visible.TunnelProfiles.Any(p => engineSettings.TunnelProfiles.Contains(p));
            if (idleWorkPlan && blockedPersonal == null)
            {
                // The core requires explicit denial of the unavailable exit in an idle
                // plan. This marker has no matches, so Direct remains usable.
                monitorRoutes["lane-0"] = work;
                result.Add(new { kind = "blocked", domains = Array.Empty<string>(), networks = Array.Empty<string>(), dns = Array.Empty<string>() });
            }
            var prepared = new Dictionary<string, PreparedMihomoProfile>();
            personalEndpoint = null;
            var subscriptions = new Dictionary<string, XraySubscription>();
            var pins = new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase);
            var directDns = networkDns.Select(ip => ip.ToString()).ToArray();
            // The final MATCH has no selectors. Keep the default VPN's server
            // rules at their original rank, before later exits and LAN names.
            var ordered = policy.EngineLanes.Concat(new[] { policy.Fallback }).ToArray();
            for (int i = 0; i < ordered.Length; i++)
            {
                var lane = ordered[i];
                var profile = lane == null ? RoutingDirections.Direct : lane.Profile;
                bool last = i == ordered.Length - 1;
                var rules = last ? DirectionRules.Empty : policy.EngineRules(lane);
                if (!last && lane == policy.Fallback && rules.Count == 0) continue;
                var domains = rules.Domains;
                var networks = rules.Networks.Select(net => IPPrefix.From(net).ToString()).ToArray();
                // Keep local suffixes shadowed by Work available if a later PUSH drops them.
                if (lane != null && lane == policy.LocalNames && !taps.ContainsKey(ordered[0].Profile))
                    domains = domains.Where(domain => policy.ForName(domain) == lane).ToArray();
                if (profile == RoutingDirections.Direct && lane != policy.Fallback && domains.Length + networks.Length == 0) continue;
                string key = "lane-" + result.Count;
                monitorRoutes[key] = lane;
                if (lane != null && blockedPersonal != null && lane.Id == blockedPersonal.Id)
                {
                    result.Add(new { kind = "blocked", domains, networks, dns = Array.Empty<string>() });
                    continue;
                }
                if (profile == RoutingDirections.Direct)
                {
                    string kind = lane != null && lane == policy.LocalNames ? "local" : "direct";
                    result.Add(new { domains, networks, kind, dns = directDns });
                    continue;
                }
                if (Path.IsPathRooted(profile)) throw new MihomoPlanException("Импортируйте профиль через «VPN».");
                TapPath tap;
                if (taps.TryGetValue(profile, out tap))
                {
                    probeTypes[key] = "OpenVPN";
                    if (tap.Dns.Length == 0)
                    {
                        if (lane == policy.Fallback) throw new MihomoPlanException(NoOpenVpnDns);
                        blockedIds.Add(lane.Id);
                        result.Add(new { kind = "blocked", domains, networks, dns = Array.Empty<string>() });
                    }
                    else result.Add(new { kind = "openvpn_adapter", domains, networks, adapter = tap.Adapter,
                        dns = tap.Dns.Select(ip => ip.ToString()).ToArray() });
                    continue;
                }
                PreparedMihomoProfile vpn;
                if (!prepared.TryGetValue(profile, out vpn))
                {
                    vpn = new PreparedMihomoProfile();
                    string host;
                    IPAddress[] servers;
                    if (VpnProfiles.IsWireGuard(profile))
                    {
                        var wg = profiles.ReadWireGuard(profile);
                        vpn.Kind = "wireguard";
                        vpn.Source = wg.Source;
                        host = wg.Host;
                        servers = wg.Dns.Length != 0 ? wg.Dns : ReadFallbackDns(profile);
                    }
                    else if (VpnProfiles.IsXray(profile))
                    {
                        var x = profiles.ReadXray(profile, subscriptions);
                        vpn.Kind = "xray";
                        vpn.Source = x.Source;
                        host = x.Host;
                        servers = ReadFallbackDns(profile);
                        if (servers.Length == 0) servers = new[] { IPAddress.Parse("1.1.1.1"), IPAddress.Parse("8.8.8.8") };
                    }
                    else throw new InvalidDataException();
                    IPAddress pin;
                    if (!pins.TryGetValue(host, out pin))
                    {
                        pin = ResolveEndpoints(host, stop, startup: updates).FirstOrDefault(OutsideTapDns);
                        if (pin == null) throw new MihomoPlanException(MihomoPlanException.DnsConflict);
                        pins.Add(host, pin);
                    }
                    vpn.Pin = pin.ToString();
                    vpn.Dns = servers.Select(ip => ip.ToString()).ToArray();
                    prepared.Add(profile, vpn);
                }
                if (last) personalEndpoint = IPAddress.Parse(vpn.Pin);
                probeTypes[key] = vpn.Kind == "wireguard" ? "AmneziaWG/WireGuard" : "Xray";
                result.Add(new { domains, networks, kind = vpn.Kind, source = vpn.Source, pin = vpn.Pin, dns = vpn.Dns });
            }
            return result.ToArray();
        }

        // A physical /32 for a transport must never take over a TAP resolver.
        private bool OutsideTapDns(IPAddress address)
        {
            return !taps.Values.Any(tap => tap.Dns.Contains(address));
        }

        internal bool LostTapDns(RoutingUpdates updates)
        {
            var work = updates.Current.Visible.DedicatedWork;
            return taps.Any(p => p.Value.Dns.Length == 0 && updates.RequiredTaps.Contains(p.Key) &&
                (work == null || work.Profile != p.Key));
        }

        // The old counter retires whole /18s. If an older version has run
        // since our last write, its larger reservation takes precedence.
        internal static int PoolCursor(int legacy, int blocks)
        {
            if (legacy < 0 || legacy > 8 || blocks < 0 || blocks > legacy * 8)
                throw new InvalidDataException();
            return (blocks + 7) / 8 == legacy ? blocks : legacy * 8;
        }

        internal sealed partial class VirtualAdapter
        {
            private string unifiedPlan;
            private string[] checks;
            private IPAddress[] endpoints;
            private bool hasDirect;
            private IPPrefix[] localSubnets;
            private IPPrefix activePool;
            private int startBlock;
            private int nextSlot;
            private bool wrapped;
            private readonly SemaphoreSlim allocation = new SemaphoreSlim(1, 1);
            private int highest, outstanding, capacity;
            private int queries;
            private volatile bool invalidPool;
            private const string PoolKey = "MihomoPool";
            private const string BlocksKey = "MihomoBlocks";
            private const string CursorKey = "MihomoCursorV2";
            private const string CycleKey = "MihomoCycleV3";
            private const string CheckpointKey = "MihomoCacheV3";
            private bool legacyOrder;
            private string checkpoint;
            private string CachePath { get { return Path.Combine(owner.catalog, "mihomo-fakeip.db"); } }

            internal string PoolUsage
            {
                get
                {
                    return "FakeIP · начало=" + (startBlock + 1) + "/64 · циклическая выдача" +
                        " · адресов=" + highest + "/" + capacity + " · запросов A=" + queries +
                        " · без подтверждения=" + outstanding;
                }
            }

            internal OpenVpnSessionException StartupFailure(Exception error)
            {
                bool exited;
                string details = StartupError(error, out exited);
                bool timeout = error is TimeoutException;
                if (!timeout && !(exited && (error is IOException || error is SocketException)))
                    return new OpenVpnSessionException(details);
                return new MihomoStartupPendingException(exited ? MihomoStartupPendingException.EarlyExit :
                    StartupStage == WaitingForDns ? MihomoStartupPendingException.DnsTimeout :
                    MihomoStartupPendingException.TunTimeout, details);
            }

            internal string CheckTunnels(RoutingUpdates updates, bool inspectAdapter, out bool routeFailed, bool repair = false)
            {
                if (!Alive)
                {
                    owner.CloseClients();
                    const string reason = "Mihomo · процесс завершился";
                    updates.Trace(reason);
                    if (!owner.publishedOnce) throw StartupFailure(new IOException());
                    throw new MihomoStartupPendingException(MihomoStartupPendingException.TunnelLost, reason);
                }
                string pending;
                try { pending = owner.PendingPath(inspectAdapter, repair, updates.Trace, out routeFailed); }
                catch (MihomoStartupPendingException error)
                {
                    owner.CloseClients();
                    updates.Trace(error.Message);
                    throw;
                }
                if (pending != null) owner.CloseClients();
                return pending;
            }

            internal IPPrefix PrepareUnified(object[] lanes, NetworkInterface physicalAdapter)
            {
                var socket = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
                try
                {
                    socket.Start();
                    dnsPort = ((IPEndPoint)socket.LocalEndpoint).Port;
                    if (string.IsNullOrEmpty(SystemNetwork.BootId())) throw new InvalidDataException();
                    using (var boot = Registry.LocalMachine.OpenSubKey(SystemNetwork.ServiceKey + @"\Boot", true))
                    {
                        startBlock = ReadCursor(boot, out legacyOrder);
                        var saved = boot.GetValue(CheckpointKey) as string;
                        if (saved != null && RestoreCheckpoint(saved, CachePath, startBlock, legacyOrder))
                            checkpoint = saved;
                        RoutingDirection first;
                        TapPath tap;
                        if (owner.monitorRoutes.TryGetValue("lane-0", out first) && first != null &&
                            first != owner.policy.Fallback && owner.taps.TryGetValue(first.Profile, out tap) &&
                            tap.Dns.Length != 0 && owner.monitorRoutes.Values.Count(d => d != null && d.Profile == first.Profile) == 1)
                            Work = first;
                        var plan = (Dictionary<string, object>)RoutingCore.Call("mihomo_plan", new {
                            independent = true, live_routes = Work != null, idle = owner.idleWorkPlan,
                            lanes, physical = physicalAdapter.Name, device = name, probe = ProbeHost(name), port = dnsPort,
                            stable_pool = true, legacy_order = legacyOrder, generation = startBlock / 8, block = startBlock % 8 });
                        unifiedPlan = (string)plan["config"];
                        // An older core can ignore an unknown input field. Never acknowledge
                        // a live update against a static plan.
                        if (Work != null && (!unifiedPlan.Contains("\"RULE-SET,work-routes,guard-lane-0\"") ||
                            !unifiedPlan.Contains("\"RULE-SET,work-domains,guard-lane-0\"")))
                            throw new InvalidDataException();
                        owner.BindExits((object[])plan["exits"]);
                        EnableMonitor();
                        endpoints = ((object[])plan["servers"]).Cast<string>().Select(IPAddress.Parse).Distinct().ToArray();
                        checks = ((object[])plan["checks"]).Cast<string>().ToArray();
                        hasDirect = (bool)plan["direct"];
                        if (!hasDirect && (bool)plan["local"])
                            localSubnets = physicalAdapter.GetIPProperties().UnicastAddresses
                                .Where(a => SystemNetwork.PreferredIPv4(a.Address, a.DuplicateAddressDetectionState))
                                .Select(a => new IPPrefix(a.Address, checked((byte)a.PrefixLength)))
                                .Where(LeakProtection.PrivateLan).Distinct().ToArray();
                        if ((checks.Length == 0 && !owner.idleWorkPlan) || !IPPrefix.TryParse((string)plan["pool"], out activePool))
                            throw new MihomoPlanException("Нет активного VPN с правилами или маршрутом для остального трафика.");
                        capacity = PoolCapacity(startBlock, activePool, legacyOrder);
                        if (!unifiedPlan.Contains("\"store-fake-ip\":true") ||
                            !unifiedPlan.Contains("\"DOMAIN-SUFFIX,slot.commutator.test,REJECT\""))
                            throw new InvalidDataException();
                        return activePool;
                    }
                }
                finally { socket.Stop(); }
            }

            internal static int PoolCapacity(int block, IPPrefix pool, bool legacy = true)
            {
                var b = pool.Address.GetAddressBytes();
                if (block < 0 || block >= 64 || b.Length != 4 || pool.Prefix < (legacy ? 18 : 15) || pool.Prefix > 21 ||
                    b[0] != 198 || b[1] != (legacy ? 19 - block / 32 : 18 + block / 32) || b[2] != (block % 32) * 8)
                    throw new InvalidDataException();
                return (1 << (32 - pool.Prefix)) - 5;
            }

            private static int ReadCursor(RegistryKey boot, out bool legacy)
            {
                var current = boot.GetValue(CycleKey);
                if (current != null)
                {
                    int value = (int)current;
                    legacy = value >= 128;
                    int first = value - (legacy ? 128 : 0);
                    if (first < 0 || first >= 64) throw new InvalidDataException();
                    return first;
                }
                // During the upgrade use an untouched aligned subrange when
                // one exists. The new cyclic base then stays fixed for this boot.
                int old = PoolCursor((int)boot.GetValue(PoolKey, 0), (int)boot.GetValue(BlocksKey, 0));
                var prior = boot.GetValue(CursorKey);
                legacy = old != 0;
                if (prior != null)
                {
                    int raw = (int)prior;
                    legacy = raw >= 128;
                    if (old != 64) throw new InvalidDataException();
                    old = raw - (legacy ? 128 : 0);
                    if (old < 1 || old > 64) throw new InvalidDataException();
                }
                if (old < 64) return old;
                legacy = false;
                return 0;
            }

            private static string Digest(string path)
            {
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
                using (var stream = File.OpenRead(path))
                using (var sha = SHA256.Create())
                {
                    if (stream.Length < 4096 || stream.Length > 256L * 1024 * 1024) throw new InvalidDataException();
                    return Convert.ToBase64String(sha.ComputeHash(stream));
                }
            }

            internal static bool RestoreCheckpoint(string saved, string path, int first, bool legacy)
            {
                try { return saved == (legacy ? "L:" : "A:") + first + ":" + Digest(path); }
                catch (Exception) { return false; }
            }

            private void ClaimCache()
            {
                using (var boot = Registry.LocalMachine.OpenSubKey(SystemNetwork.ServiceKey + @"\Boot", true))
                {
                    bool legacy;
                    if (ReadCursor(boot, out legacy) != startBlock || legacy != legacyOrder ||
                        (checkpoint != null && (string)boot.GetValue(CheckpointKey) != checkpoint))
                        throw new InvalidDataException();
                    // Consume the checkpoint before launch and fence older builds.
                    boot.DeleteValue(CheckpointKey, false);
                    boot.DeleteValue("MihomoCacheV2", false);
                    boot.SetValue(PoolKey, 8, RegistryValueKind.DWord);
                    boot.SetValue(BlocksKey, 64, RegistryValueKind.DWord);
                    boot.DeleteValue(CursorKey, false);
                    boot.SetValue(CycleKey, (legacyOrder ? 128 : 0) + startBlock, RegistryValueKind.DWord);
                    if (checkpoint != null)
                    {
                        var target = Path.Combine(directory, "cache.db");
                        File.Move(CachePath, target);
                        if (!RestoreCheckpoint(checkpoint, target, startBlock, legacyOrder)) throw new InvalidDataException();
                    }
                    else File.Delete(CachePath);
                }
            }

            private int PoolOffset(IPAddress alias)
            {
                var bytes = alias.GetAddressBytes();
                var network = activePool.Address.GetAddressBytes();
                return (bytes[1] - network[1]) * 65536 + (bytes[2] - network[2]) * 256 + bytes[3];
            }

            private void SaveCache()
            {
                if (checkpoint != null || highest <= 0 || outstanding != 0 || invalidPool) return;
                var path = Path.Combine(directory, "cache.db");
                string saved = (legacyOrder ? "L:" : "A:") + startBlock + ":" + Digest(path);
                using (var boot = Registry.LocalMachine.OpenSubKey(SystemNetwork.ServiceKey + @"\Boot", true))
                {
                    bool legacy;
                    if (ReadCursor(boot, out legacy) != startBlock || legacy != legacyOrder) return;
                    File.Move(path, CachePath);
                    boot.SetValue(CheckpointKey, saved, RegistryValueKind.String);
                }
            }

            private string Role(string host)
            {
                var policy = owner.policy;
                var lane = policy == null ? null : policy.ForName(host);
                if (lane == null || lane.Profile == RoutingDirections.Direct) return "direct";
                if (lane.Id == "work" || lane.Id == "c0de0000-0000-4000-8000-000000000011") return "work";
                return lane == policy.Fallback || lane.Id == "personal" ||
                    lane.Id == "c0de0000-0000-4000-8000-000000000013" ? "personal" : "work";
            }

            private bool Cycle(string role, int? answer)
            {
                var step = (Dictionary<string, object>)RoutingCore.Call("mihomo_cycle",
                    new { capacity, next = nextSlot, wrapped, role, answer });
                nextSlot = (int)step["next"];
                wrapped = (bool)step["wrapped"];
                return (bool)step["marker"];
            }

            private static byte[] Marker()
            {
                return DnsQuestion.AddressQuery(Guid.NewGuid().ToString("N") + ".slot.commutator.test");
            }

            // Only A queries can allocate. Keep the whole sequence exclusive,
            // including the rejected slots. TXT and the other families stay independent.
            private async Task<byte[]> Allocate(string host, byte[] request, CancellationToken stop)
            {
                await allocation.WaitAsync(stop).ConfigureAwait(false);
                try
                {
                    if (stopping || invalidPool) throw new OperationCanceledException();
                    var role = Role(host);
                    bool marker = Cycle(role, null);
                    for (int attempt = 0; attempt < 7; attempt++)
                    {
                        var q = marker ? Marker() : request;
                        var reply = await Exchange(q, stop).ConfigureAwait(false);
                        var alias = ReadAlias(DnsQuestion.Read(q), q, reply);
                        if (!activePool.Contains(alias)) throw new InvalidDataException();
                        int slot = PoolOffset(alias) - 4;
                        var skip = Cycle(role, slot);
                        if (!marker)
                        {
                            if (role != Role(host) || stopping) throw new InvalidDataException();
                            return reply;
                        }
                        marker = skip;
                    }
                    throw new InvalidDataException();
                }
                catch
                {
                    // A timed-out request can still reach the engine. A new
                    // request must never race it at an uncertain position.
                    invalidPool = true;
                    if (!stopping) lock (owner.gate) { if (owner.unified == this) owner.CloseClients(); }
                    throw;
                }
                finally { allocation.Release(); }
            }

            internal async Task<byte[]> Forward(DnsQuestion question, byte[] query, CancellationToken stop)
            {
                if (question.QueryType == 28 || question.QueryType == 64 || question.QueryType == 65)
                    return question.NoData(query);
                if (question.Name == "localhost" || question.Name.EndsWith(".localhost", StringComparison.Ordinal))
                    return question.QueryType == 1 ? DnsQuestion.DirectAnswer(query) : question.NoData(query);
                // Refuse the built-in LAN suffixes before FakeIP allocation.
                // A higher-priority explicit VPN rule still uses its own DNS.
                if (owner.networkDns.Length == 0 && owner.policy.ForName(question.Name) == owner.policy.LocalNames)
                    return question.Failure(query);
                if (question.Name.EndsWith(".commutator.test", StringComparison.Ordinal)) return question.Failure(query);
                if (question.QueryType == 1)
                {
                    if (question.Name == "key-offset-fake-ip" || question.Name == "key-cycle-fake-ip")
                        return question.Failure(query);
                    if (question.Name.IndexOf('\\') >= 0) return question.Failure(query);
                    lock (owner.gate)
                    {
                        if (invalidPool || stopping) return question.Failure(query);
                        queries++;
                        outstanding++;
                    }
                    var canonical = LeaseQuery(question.Name, false, query);
                    byte[] answer;
                    try
                    {
#if MIHOMO_TEST
                        if (TestAlias != null) answer = await TestAlias(canonical, stop).ConfigureAwait(false);
                        else
#endif
                            answer = await Allocate(question.Name, canonical, stop).ConfigureAwait(false);
                    }
                    finally { lock (owner.gate) { outstanding--; } }
                    var alias = ReadAlias(question, canonical, answer);
                    if (!activePool.Contains(alias)) return question.Failure(query);
                    int offset = PoolOffset(alias);
                    if (offset < 4 || offset - 3 > capacity) return question.Failure(query);
                    lock (owner.gate)
                    {
                        if (stopping) return question.Failure(query);
                        if (Work != null) workAliases[alias] = question.Name;
                        highest = Math.Max(highest, offset - 3);
                    }
                    return answer;
                }
                var response = await Exchange(query, stop).ConfigureAwait(false);
                question.ValidateResponse(query, response);
                return response;
            }

            internal bool InvalidPool { get { return invalidPool; } }

            private const string TimeoutReason = "тайм-аут";
            private const string TransportReason = "нет связи с локальным DNS Mihomo";
            private const string ServerReason = "SERVFAIL";

            private sealed class ProbeAttempt
            {
                internal int QueryBytes;
                internal int Stage;
                internal bool Cancelled;
                internal int Code;
                internal string Result = TimeoutReason;
                internal long Milliseconds;

                public override string ToString()
                {
                    var detail = Result == TimeoutReason ? TimeoutReason + (Stage == 2 ? " после отправки" :
                        Stage == 1 ? " при записи" : " при подключении") : Result ?? (Code == 3 ? "NXDOMAIN" : "ответ");
                    return detail + " за " + Milliseconds + " мс";
                }
            }

            // Both attempts can be in flight. Preserve the order of submission,
            // even if the second answer wins and cancels the first socket.
            private sealed class LaneCheck
            {
                internal readonly string Name;
                internal readonly List<ProbeAttempt> Attempts = new List<ProbeAttempt>(2);
                internal LaneCheck(string name) { Name = name; }

                internal string Describe(string result)
                {
                    return Name + " " + string.Join(" / ", Attempts.Select(a =>
                        a.Cancelled && result != TimeoutReason ? "отмена после ответа" : a.ToString()));
                }
            }
            internal string ProbeDetails { get; private set; }
            internal int ProbeRetries { get; private set; }

            // Only completed rounds count. Checkpoints share the bounded probe
            // journal so a long workday cannot crowd out changes of network.
            private const long SnapshotIntervalMs = 15 * 60 * 1000;
            private long totalMs, maxMs, nextSnapshot = SnapshotIntervalMs;
            private int rounds, failures, retries, recoveredRetries, outages;

            internal void RecordCheck(RoutingUpdates updates, long now, long elapsed, bool failed, bool wasOpen, bool localOnly = false)
            {
                rounds++;
                totalMs += elapsed;
                maxMs = Math.Max(maxMs, elapsed);
                if (!localOnly)
                {
                    retries += ProbeRetries;
                    if (!failed && ProbeRetries != 0) recoveredRetries++;
                }
                if (failed) failures++;
                if (failed && wasOpen) outages++;
                var counts = "Mihomo · сводка с запуска · проверок=" + rounds + " неудачных=" + failures +
                    " повторов DNS=" + retries + " блокировок после подключения=" + outages +
                    " успешных проверок с повтором=" + recoveredRetries;
                var timing = " · время проверок, мс · последняя=" + elapsed +
                    " средняя=" + totalMs / rounds + " максимум=" + maxMs;
                var since = Stopwatch.StartNew();
                owner.healthSnapshot = () => counts + " · от запуска=" +
                    (now + elapsed + since.ElapsedMilliseconds) / 1000 + " с" + timing + " · " + PoolUsage;
                if (now < nextSnapshot) return;
                updates.Probe(owner.MihomoSummary());
                nextSnapshot = now + SnapshotIntervalMs;
            }

            internal Task<string> RecentDrops(string catalog, DateTime lastSuccess, DateTime end, CancellationToken stop)
            {
                var since = lastSuccess > end.AddSeconds(-20) ? lastSuccess : end.AddSeconds(-20);
                var engine = Path.Combine(catalog, "mihomo.exe");
                bool openVpn = owner.taps.Count != 0;
                return Task.Run(() =>
                {
                    if (since >= end) return "WFP · время проверки изменилось";
                    var result = "WFP за " + (long)(end - since).TotalMilliseconds + " мс до блокировки · Mihomo · " +
                        LeakProtection.VpnDropSummary(engine, since, end, stop);
                    if (openVpn && !stop.IsCancellationRequested)
                        result += " · OpenVPN · " + LeakProtection.VpnDropSummary(
                            Path.Combine(catalog, "OpenVPN", "openvpn.exe"), since, end, stop);
                    return result;
                });
            }

            private async Task<string> ProbeOnce(LaneCheck lane, CancellationToken stop)
            {
                var attempt = new ProbeAttempt();
                lane.Attempts.Add(attempt);
                var clock = Stopwatch.StartNew();
                attempt.Result = await ExchangeProbe(lane.Name, stop, attempt).ConfigureAwait(false);
                attempt.Milliseconds = clock.ElapsedMilliseconds;
                return attempt.Result;
            }

            // Null means the bound resolver answered a new TXT question. FakeIP
            // and the engine's local A record cannot satisfy this probe.
            private async Task<string> ExchangeProbe(string lane, CancellationToken stop, ProbeAttempt attempt)
            {
                var packet = DnsQuestion.AddressQuery(Guid.NewGuid().ToString("N") + "." + lane + "." + ProbeHost(name));
                packet[packet.Length - 3] = 16;
                attempt.QueryBytes = packet.Length;
                byte[] answer;
                try { answer = await Exchange(packet, stop, progress: stage => attempt.Stage = stage).ConfigureAwait(false); }
                catch (OperationCanceledException) { attempt.Cancelled = true; return TimeoutReason; }
                catch (TimeoutException) { return TimeoutReason; }
                catch (SocketException) { return TransportReason; }
                catch (IOException) { return TransportReason; }
                catch (ObjectDisposedException) { return TransportReason; }
                try { DnsQuestion.Read(packet).ValidateResponse(packet, answer); }
                catch (InvalidDataException) { return "ответ не соответствует запросу"; }
                if ((answer[2] & 0x7a) != 0) return "неполный или неверный ответ";
                int code = answer[3] & 15;
                attempt.Code = code;
                if (code == 0 || code == 3) return null;
                return code == 2 ? ServerReason : "RCODE=" + code;
            }

            private static bool Transient(string reason)
            {
                return reason == TimeoutReason || reason == TransportReason || reason == ServerReason;
            }

            private async Task<string> ProbeLane(LaneCheck lane, CancellationToken stop, bool retryEarlyFailure)
            {
                stop.ThrowIfCancellationRequested();
                // Both attempts share the original two-second deadline. Keep a
                // slow first answer eligible while trying a fresh name on the
                // same lane, never another exit or the system resolver.
                using (var budget = CancellationTokenSource.CreateLinkedTokenSource(stop))
                {
                    budget.CancelAfter(2000);
                    using (var attempts = CancellationTokenSource.CreateLinkedTokenSource(budget.Token))
                    {
                        string result = await ProbeWithinBudget(lane, attempts, retryEarlyFailure).ConfigureAwait(false);
                        attempts.Cancel();
                        stop.ThrowIfCancellationRequested();
                        return budget.IsCancellationRequested ? TimeoutReason : result;
                    }
                }
            }

            private async Task<string> ProbeWithinBudget(LaneCheck lane, CancellationTokenSource attempts, bool retryEarlyFailure)
            {
                var token = attempts.Token;
                var first = ProbeOnce(lane, token);
                await Task.WhenAny(first, Task.Delay(750, token)).ConfigureAwait(false);
                if (first.IsCompleted)
                {
                    var initial = await first.ConfigureAwait(false);
                    if (!retryEarlyFailure || !Transient(initial)) return initial;
                }
                if (token.IsCancellationRequested) return TimeoutReason;
                var second = ProbeOnce(lane, token);
                var winner = await Task.WhenAny(first, second).ConfigureAwait(false);
                var other = winner == first ? second : first;
                var reason = await winner.ConfigureAwait(false);
                if (reason != null && (!retryEarlyFailure || Transient(reason))) return await other.ConfigureAwait(false);

                // Drain the cancelled loopback socket before returning.
                attempts.Cancel();
                await other.ConfigureAwait(false);
                return reason;
            }

            internal OpenVpnSessionException PoolFailure()
            {
                return new MihomoStartupPendingException(MihomoStartupPendingException.PoolInvalid);
            }

            internal string AdapterFailure(uint index, bool checkTaps = true)
            {
                lock (owner.gate)
                {
                    var active = owner.protection;
                    if (owner.retired || active == null) return "сеанс остановлен";
                    if (!active.IsCurrentAdapter(owner.direct.Index)) return "изменился обычный интерфейс";
                    if (index == owner.direct.Index || !active.IsCurrentAdapter(index))
                        throw new MihomoStartupPendingException(MihomoStartupPendingException.TunnelLost, "Mihomo · потерян адаптер TUN");
                    if (checkTaps && owner.taps.Values.Any(t => t.Index == index || t.Index == owner.direct.Index ||
                        !active.IsCurrentAdapter(t.Index))) return "изменился TAP";
                    return null;
                }
            }

            internal string PathFailure(uint index, bool checkTaps = true)
            {
                if (!Alive) return "процесс завершился";
                var change = AdapterFailure(index, checkTaps);
                if (change != null) return change;
#if MIHOMO_TEST
                if (TestPublish != null) return null;
#endif
                if (!UnifiedTun.Captures(WindowsIPv4.ReadRoutes(), index)) return "нет маршрутов TUN";
                if (!WindowsIPv4.UsesAdapter(FirstAddress(activePool), index)) return "изменился маршрут FakeIP";
                return null;
            }

            internal Task<string> Verify(Func<string> pathFailure, CancellationToken stop)
            {
                return VerifyOrClose(checks, pathFailure, stop);
            }

            private async Task<string> VerifyOrClose(string[] lanes, Func<string> pathFailure, CancellationToken stop)
            {
                owner.unavailableDns.Clear();
                ProbeDetails = null;
                ProbeRetries = 0;
                string failure;
                try { failure = await VerifyPaths(lanes, pathFailure, stop).ConfigureAwait(false); }
                catch
                {
                    owner.CloseClients();
                    throw;
                }
                if (failure != null) owner.CloseClients();
                return failure;
            }

            private async Task<string> VerifyPaths(string[] lanes, Func<string> pathFailure, CancellationToken stop)
            {
                stop.ThrowIfCancellationRequested();
                var path = pathFailure();
                if (path != null) return path;
                var round = lanes.Select(name => new LaneCheck(name)).ToArray();
                var results = await Task.WhenAll(round.Select(lane => ProbeLane(lane, stop, retryEarlyFailure: true))).ConfigureAwait(false);
                stop.ThrowIfCancellationRequested();
                path = pathFailure();
                if (path != null) return path;
                ProbeDetails = string.Join(" · ", round.Select((lane, i) => lane.Describe(results[i])));
                var errors = new List<string>();
                for (int i = 0; i < results.Length; ++i)
                {
                    if (round[i].Attempts.Count > 1) ProbeRetries++;
                    if (results[i] == null) continue;
                    RoutingDirection unavailable;
                    if (owner.monitorRoutes.TryGetValue(lanes[i], out unavailable) && unavailable != null)
                        owner.unavailableDns.Add(unavailable.Profile);
                    string kind;
                    var label = owner.probeTypes.TryGetValue(lanes[i], out kind) ? kind + " " + lanes[i] : lanes[i];
                    errors.Add(label + " · " + results[i]);
                }
                return errors.Count == 0 ? null : "DNS · " + string.Join(", ", errors);
            }

            internal static IPAddress FirstAddress(IPPrefix pool)
            {
                var address = pool.Address.GetAddressBytes();
                address[3] = 4;
                return new IPAddress(address);
            }

            internal Action Publish(uint index)
            {
                if (AdapterFailure(index) != null) throw new IOException();
#if MIHOMO_TEST
                if (TestPublish != null) return TestPublish();
#endif
                return filters.PublishMihomo(index, hasDirect, owner.networkDns, owner.taps.Values, localSubnets);
            }

            internal bool OpenClients(RoutingUpdates updates, RoutingDirections settings,
                CancellationToken stop, Func<Action> install, int verifiedRevision = 0)
            {
                bool granted = false;
                return updates.TryOpenMihomo(owner, settings, stop, () =>
                {
                    lock (owner.gate)
                    {
                        // A whole loss and return may fit inside one DNS probe.
                        if (!owner.networkReady || owner.networkRevision != verifiedRevision) return;
                        if (owner.LostTapDns(updates))
                            throw new OpenVpnSessionException("OpenVPN потерял DNS. Трафик заблокирован.");
                        if (owner.retired || owner.protection == null || owner.unpublish != null || InvalidPool)
                            throw new IOException();
                        if (!Alive) throw StartupFailure(new IOException());
                        foreach (var tap in owner.taps)
                            if (tap.Value.Dns.Length != 0) updates.RequiredTaps.Add(tap.Key);
                        owner.unpublish = install();
                        if (owner.unpublish == null) throw new IOException();
                        owner.access = new ClientAccess(this);
                        owner.policyReady = true;
                        owner.publishedOnce = true;
                        granted = true;
                    }
                }) && granted;
            }
        }

        private void ReportUnified(RoutingUpdates updates, RoutingDirections settings, bool ready, Action<string, string[]> status)
        {
            updates.ReportedSwitches = settings.Switches;
            var enabled = (updates.ReportedSwitches ?? settings).Items.Where(d => d.Enabled).ToArray();
            var work = settings.Visible.DedicatedWork;
            bool bypass = ready && work != null && work.Enabled && WorkUsesOtherRules(work);
            updates.Degraded = !ready || blockedIds.Count != 0 || bypass;
            updates.Health = enabled.ToDictionary(d => d.Id, d => blockedIds.Contains(d.Id)
                ? DirectionHealth.Blocked : bypass && d == work ? DirectionHealth.OtherRules : ready ? DirectionHealth.Ready :
                unavailableDns.Contains(d.Profile) ? DirectionHealth.DnsUnavailable : DirectionHealth.Guarded);
            if (ready) updates.Applied = settings;
            status(!ready ? "Проверка Mihomo · трафик заблокирован" : bypass
                ? "Маршрутизация работает частично · действуют остальные правила" : blockedIds.Count != 0
                ? "Маршрутизация работает частично · " + NoOpenVpnDns : "Маршрутизация IPv4 включена · Mihomo",
                enabled.SelectMany(d => new[] { d.Id, bypass && d == work ? "Действуют остальные правила" : blockedIds.Contains(d.Id) ? NoOpenVpnDns :
                    ready ? "Подключён" : unavailableDns.Contains(d.Profile)
                        ? "Проверка DNS не прошла · трафик заблокирован" : "Подключение · трафик заблокирован" }).ToArray());
        }

        // A live engine handles its own VPN connections, even during a long DNS
        // outage. An unknown DNS cursor requires a protected restart.
        internal sealed class MihomoRestarts
        {
            internal readonly HashSet<IPAddress> ExcludedTapDns = new HashSet<IPAddress>();
            internal RoutingDirections Plan { get; private set; }
            private bool rejected;
            private int attempts;
            private long? verifiedSince;

            internal bool RejectedBeforeEdit(RoutingDirections current)
            {
                return rejected && Plan != current;
            }

            internal void SelectPlan(RoutingDirections settings)
            {
                if (Plan == settings) return;
                Plan = settings;
                ExcludedTapDns.Clear();
                attempts = 0;
                Interrupt();
            }

            internal async Task Run(RoutingUpdates updates, CancellationToken stop, Action<string, string[]> status,
                RunDirections run)
            {
                while (!updates.Stopping)
                {
                    stop.ThrowIfCancellationRequested();
                    SelectPlan(updates.Current);
                    rejected = false;
                    OpenVpnSessionException failure = null;
                    try { await run(updates, stop, status); }
                    catch (VpnEndpointPendingException error) { failure = error; }
                    catch (MihomoPlanException error) { failure = error; }

                    // WFP, system DNS and cleanup failures propagate even after an edit.
                    stop.ThrowIfCancellationRequested();
                    if (updates.Stopping) return;
                    if (Plan != updates.Current)
                    {
                        updates.Trace("Mihomo · смена правил · запуск с новым планом");
                        continue;
                    }
                    if (failure == null) return;
                    if (failure is MihomoPlanException || !TryRestart())
                    {
                        rejected = true;
                        throw failure;
                    }
                    updates.Trace("Повтор запуска VPN · " + RoutingJournal.Error(failure) +
                        " · попытка=" + attempts + "/" + VpnEndpointPendingException.Retries);
                    await Task.Delay(VpnEndpointPendingException.RetryDelay, stop);
                    if (updates.Stopping || !updates.ConfirmWake()) return;
                }
            }

            internal bool TryRestart()
            {
                if (attempts >= VpnEndpointPendingException.Retries) return false;
                Interrupt();
                attempts++;
                return true;
            }

            // Power events can race an in-flight health check. Invalidate the
            // old interval immediately, before the delayed network observation.
            internal void Interrupt()
            {
                lock (this) verifiedSince = null;
            }

            internal void Verified(long now)
            {
                lock (this)
                {
                    if (!verifiedSince.HasValue) verifiedSince = now;
                    if (now - verifiedSince.Value < 300000) return;
                    attempts = 0;
                }
            }
        }

        // Keep the handle and the ordered cleanup alive across a failed close.
        // A retry must not stop a process twice or advance to a new session.
        internal static async Task FinishUnified(RoutingUpdates updates, Action stopEngine, Func<Task> cleanupTaps)
        {
            Func<Task> cleanup = async () =>
            {
                updates.EndSession();
                if (stopEngine != null)
                {
                    stopEngine();
                    stopEngine = null;
                }
                // A plan change or a lost tunnel can cancel the first publication
                // after Windows has already accepted the temporary DNS rule.
                if (updates.DeferDns && updates.Dns.Owned)
                    await updates.Dns.StopAsync().ConfigureAwait(false);
                await cleanupTaps().ConfigureAwait(false);
            };
            try { await cleanup().ConfigureAwait(false); }
            catch (Exception error)
            {
                var active = updates.Session;
                throw new OpenVpnSessionException(active != null && active.WithdrawalFailed
                    ? Unconfirmed : OpenVpnSession.FailureMessage(error), cleanup);
            }
        }

        internal static async Task RunUnified(string catalog, VpnProfiles profiles, RoutingUpdates updates,
            CancellationToken stop, Action<string,string[]> status)
        {
            var stage = Stopwatch.StartNew();
            if (!updates.DeferDns)
            {
                await updates.DnsReady;
                updates.Trace("Запуск · ожидание системного DNS · этап=" + stage.ElapsedMilliseconds + " мс");
            }
            var settings = updates.Restarts.Plan;
            if (settings != updates.Current || updates.Stopping) return;
            var baseline = WindowsIPv4.ReadRoutes();
            var routes = OpenVpnSession.CheckBaseline(baseline);
            var session = new SplitRoutingSession(catalog, routes, updates.Diagnostics);
            Action<bool> report = ready => session.ReportUnified(updates, settings, ready, status);
            report(false);
            VirtualAdapter reader = null;
            try
            {
                updates.BeginSession(session);
                stage.Restart();
                if (!await session.StartTaps(profiles, settings, updates, stop)) return;
                if (session.taps.Count != 0)
                    updates.Trace("Запуск · OpenVPN и TAP · этап=" + stage.ElapsedMilliseconds + " мс");
                while (settings == updates.Current && !updates.Stopping)
                {
                    stage.Restart();
                    if (settings != updates.Current) return;
                    var inputs = session.Inputs(profiles, settings, stop, updates);
                    if (session.blockedIds.Count != 0) updates.Trace(NoOpenVpnDns + " · направлений=" + session.blockedIds.Count);
                    var physical = NetworkInterface.GetAllNetworkInterfaces().Single(n =>
                        n.Supports(NetworkInterfaceComponent.IPv4) && n.GetIPProperties().GetIPv4Properties().Index == session.direct.Index);
                    reader = new VirtualAdapter(session, (LeakProtection)session.protection);
                    var pool = reader.PrepareUnified(inputs, physical);
                    if (updates.Current != settings) return;
                    updates.Trace("Запуск · подготовка правил Mihomo · этап=" + stage.ElapsedMilliseconds + " мс");
                    uint index;
                    try { index = reader.Start(catalog, new[] { pool }, stop, updates); }
                    catch (OperationCanceledException)
                    {
                        if (settings != updates.Current) return;
                        throw;
                    }
                    catch (VpnEndpointPendingException) { throw; }
                    catch (Exception error)
                    {
                        updates.Trace("Mihomo · Ошибка запуска · " + reader.StartupStage + " · " + RoutingJournal.Error(error));
                        throw reader.StartupFailure(error);
                    }
                    if (!WindowsIPv4.UsesAdapter(VirtualAdapter.FirstAddress(pool), index))
                    {
                        if (!reader.Alive) throw reader.StartupFailure(new IOException());
                        throw new OpenVpnSessionException("Маршрут FakeIP не подтверждён.");
                    }
                    updates.Trace("Запуск · Mihomo · файлы=" + reader.ImageMs + " мс · конфигурация, WFP и процесс=" +
                        reader.ProcessMs + " мс · TUN и локальный DNS=" + reader.ReadyMs + " мс · этап=" +
                        (reader.ImageMs + reader.ProcessMs + reader.ReadyMs) + " мс");
                    try
                    {
                        await session.MonitorIndependent(reader, index, updates, settings, status, stop);
                        return;
                    }
                    catch (TapPolicyChange change)
                    {
                        // MonitorIndependent's finally has withdrawn client grants. Keep the
                        // WFP session, DNS forwarder and live OpenVPN processes across plans.
                        if (settings != updates.Current || updates.Stopping) return;
                        stop.ThrowIfCancellationRequested();
                        report(false);
                        reader.RetirePlan();
                        reader = null;
                        session.ApplyTapPolicy(change, updates);
                    }
                    await session.WaitForRequiredTapDns(updates, settings, stop);
                }
            }
            catch (VpnEndpointPendingException)
            {
                if (session.publishedOnce && settings == updates.Current && !updates.Stopping)
                    report(false);
                throw;
            }
            finally
            {
                FinishUnified(updates, () => { if (reader != null) reader.Stop(); },
                    () => session.CleanupTaps(updates, baseline, routes)).GetAwaiter().GetResult();
            }
        }

#if MIHOMO_TEST
        // Legacy recovery fixture used by the shared guard tests only.
        private async Task MonitorUnified(VirtualAdapter reader, uint index,
            RoutingUpdates updates, RoutingDirections settings, Action<bool> report, CancellationToken stop)
        {
            var restarts = updates.Restarts;
            bool published = false;
            var stage = Stopwatch.StartNew();
            var waiting = Stopwatch.StartNew();
            const int pathCheckTicks = 40;
            int tick = 0, failedRounds = 0, routeFailures = 0;
            long blockedAt = 0;
            string lastFailure = null;
            DateTime lastGoodUtc = DateTime.MinValue;
            Task<string> drops = null;
            restarts.Interrupt();
            while (settings == updates.Current && !updates.Stopping)
            {
                stop.ThrowIfCancellationRequested();
                // Never wait on WFP enumeration in the health loop.
                if (drops != null && drops.IsCompleted)
                {
                    if (drops.Status == TaskStatus.RanToCompletion) updates.Trace(drops.Result);
                    else updates.Trace("WFP · нет данных о блокировках");
                    drops = null;
                }
                if (!updates.DeferDns && !updates.Dns.Ready) throw new OpenVpnSessionException("Системный DNS остановлен.");
                bool wake = updates.TakeWakeCheck();
                int revision = networkRevision;
                var inspectedAt = DateTime.UtcNow;
                long startedAt = stage.ElapsedMilliseconds;
                bool periodic = ++tick >= (networkReady ? pathCheckTicks : 4);
                bool verify = !published || !MihomoPublished || wake || periodic;
                const string noNetwork = "ожидание прежней сети";
                bool routeFailed = false;
                var pending = networkReady ? reader.CheckTunnels(updates, verify || tick % 4 == 0, out routeFailed, !published) : noNetwork;
                if (reader.InvalidPool)
                {
                    updates.Trace("Mihomo · нарушен порядок выдачи · " + reader.PoolUsage);
                    throw reader.PoolFailure();
                }
                if (!verify && pending == null)
                {
                    await Task.Delay(250, stop);
                    continue;
                }
                // A reconnecting TAP can outlast the Windows network notification.
                if (pending == null || wake || periodic)
                {
                    tick = 0;
                    if (!updates.ConfirmWake()) break;
                }
                if (!networkReady || revision != networkRevision || (published && !MihomoPublished))
                    pending = pending ?? noNetwork;
                // A live session only needs local checks. The DNS probe is an
                // admission check, including when reopening after a path loss.
                string failure = null;
                if (pending == null && published)
                {
                    try { pending = reader.PathFailure(index); }
                    catch { CloseClients(); throw; }
                    if (pending != null)
                    {
                        routeFailed = true;
                        CloseClients();
                    }
                }
                else if (pending == null)
                {
                    string path = null;
                    failure = await reader.Verify(() => path = reader.PathFailure(index), stop);
                    if (settings != updates.Current || updates.Stopping || !updates.ConfirmWake()) break;
                    pending = revision != networkRevision ? noNetwork : reader.CheckTunnels(updates, true, out routeFailed);
                    if (pending == null && path != null)
                    {
                        routeFailed = true;
                        pending = path;
                    }
                }
                // Only count failed service routes on a ready network. Sleeping,
                // offline time and OpenVPN handshakes never consume this budget.
                if (!routeFailed || !networkReady || wake || revision != networkRevision) routeFailures = 0;
                else if (++routeFailures >= pathCheckTicks)
                {
                    if (!updates.ConfirmWake()) break;
                    if (networkReady && revision == networkRevision)
                        throw new MihomoStartupPendingException(MihomoStartupPendingException.RouteLost);
                    routeFailures = 0;
                }
                long verifiedAt = stage.ElapsedMilliseconds;
                long elapsed = verifiedAt - startedAt;
                if (published || pending == null)
                    reader.RecordCheck(updates, verifiedAt, elapsed, pending != null || failure != null, published, localOnly: published);
                if (pending != null)
                {
                    unavailableDns.Clear();
                    if (pending != lastFailure || published)
                    {
                        updates.Trace("VPN · " + pending + " · ждём восстановления · трафик заблокирован");
                        if (published)
                        {
                            blockedAt = verifiedAt;
                            var activity = reader.Telemetry.FlowActivity();
                            if (activity != null) updates.Trace("Mihomo · " + activity);
                            if (drops == null && updates.DiagnosticsRequested())
                                drops = reader.RecentDrops(catalog, lastGoodUtc, inspectedAt, stop);
                        }
                        published = false;
                        restarts.Interrupt();
                        report(false);
                        lastFailure = pending;
                    }
                    await Task.Delay(250, stop);
                    continue;
                }
                if (failure != null)
                {
                    failedRounds++;
                    if (failure != lastFailure || waiting.ElapsedMilliseconds >= 30000) report(false);
                    lastFailure = failure;
                    if (waiting.ElapsedMilliseconds >= 30000)
                    {
                        updates.InitialPolicy.TrySetResult(false);
                        updates.Trace("Mihomo · " + failure + " · трафик заблокирован · проверка=" +
                            elapsed + " мс");
                        waiting.Restart();
                    }
                    if (reader.ProbeDetails != null && failedRounds <= 8)
                        updates.Trace("Mihomo · пробы DNS №" + failedRounds + " · " + reader.ProbeDetails);
                    // Keep the guard closed. Only another end-to-end check can reopen it.
                    await Task.Delay(failedRounds <= 3 ? 1500 : failedRounds <= 5 ? 3000 :
                        failedRounds <= 8 ? 6000 : 10000, stop);
                    continue;
                }
                if (wake && published)
                    updates.Trace("Mihomo · проверка после сна · адаптеры и маршруты подтверждены");
                if (failedRounds != 0)
                    updates.Trace("Mihomo · пробы DNS после восстановления · " + reader.ProbeDetails);
                lastGoodUtc = DateTime.UtcNow;
                failedRounds = 0;
                lastFailure = null;
                if (!published)
                {
                    bool starting = !publishedOnce;
                    if (updates.DeferDns)
                    {
                        stop.ThrowIfCancellationRequested();
                        updates.Trace("Системный DNS · VPN проверены, возвращаем перехват");
                        RoutingController.PrepareDns(updates);
                        await updates.DnsReady;
                        if (settings != updates.Current || updates.Stopping || !updates.ConfirmWake()) break;
                        if (reader.CheckTunnels(updates, true, out routeFailed) != null || reader.PathFailure(index) != null)
                        {
                            await updates.Dns.StopAsync();
                            continue;
                        }
                    }
                    if (!reader.OpenClients(updates, settings, stop, () => reader.Publish(index), revision))
                    {
                        if (revision != networkRevision) continue;
                        break;
                    }
                    updates.DeferDns = false;
                    restarts.ExcludedTapDns.Clear();
                    if (starting)
                    {
                        updates.Trace("Запуск · проверка VPN и открытие доступа · этап=" + stage.ElapsedMilliseconds + " мс");
                        updates.Probe("Mihomo · первые пробы DNS · " + reader.ProbeDetails);
                    }
                    else
                        updates.Trace("Mihomo · доступ восстановлен без перезапуска · блокировка=" +
                            (stage.ElapsedMilliseconds - blockedAt) + " мс");
                    waiting.Restart();
                    published = true;
                    report(true);
                    updates.Trace(blockedIds.Count == 0 ? "Mihomo · TUN и DNS каждого VPN ответили, маршрутизация включена" :
                        "Mihomo · TUN и DNS активных VPN проверены, часть направлений заблокирована");
                    updates.InitialPolicy.TrySetResult(true);
                }
                if (wake) restarts.Interrupt();
                if (MihomoPublished) restarts.Verified(stage.ElapsedMilliseconds);
                await Task.Delay(250, stop);
            }
        }
#endif
    }
}
