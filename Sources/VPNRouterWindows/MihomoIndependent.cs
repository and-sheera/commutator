using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        private volatile bool independentRunning;
        // Presentation only. OpenVPN can report ping-restart several seconds
        // after the initial publication on wake. Never extend a network deadline.
        private volatile Stopwatch wakeClock;
        private volatile bool waitingForOpenVpn;
        private int wakeRevision;

        internal void MarkWake()
        {
            if (!independentRunning) return;
            wakeRevision = networkRevision;
            wakeClock = Stopwatch.StartNew();
        }

        internal bool RecoveringAfterSleep
        {
            get
            {
                var since = wakeClock;
                return independentRunning && !powerPaused && since != null && since.ElapsedMilliseconds < 30000 &&
                    networkRevision == wakeRevision && (access == null || waitingForOpenVpn);
            }
        }

        private volatile bool powerPaused;
        internal bool PowerPaused { get { return powerPaused; } }

        internal bool PauseIndependent()
        {
            lock (gate)
            {
                // Only a live, previously admitted plan can resume in place.
                if (!independentRunning || !KeepNetwork(false)) return false;
                powerPaused = true;
                return true;
            }
        }

        internal void ResumeIndependent(RoutingUpdates updates)
        {
            MarkWake();
            // Only ConfirmWake may mark the network ready again.
            updates.RequestWakeCheck();
            powerPaused = false;
        }

        // Keep a different lease for each VPN. A late reply from a closed
        // VPN must fail even after it reopens, without losing other replies.
        private sealed class LaneGrant
        {
            private int suspect;
            internal void Suspect() { Interlocked.Exchange(ref suspect, 1); }
            internal bool TakeSignal() { return Interlocked.Exchange(ref suspect, 0) != 0; }
        }

        // The core may share a single proxy across several imported profiles.
        // Resolve grants by that proxy, without merging distinct physical exits.
        private Dictionary<string, string> canonicalProfiles =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        private void BindExits(object[] exits)
        {
            if (exits.Length != monitorRoutes.Count) throw new InvalidDataException();
            for (int i = 0; i < exits.Length; i++)
            {
                var direction = monitorRoutes["lane-" + i];
                if (direction == null || direction.Profile == RoutingDirections.Direct || exits[i] == null) continue;
                var primary = monitorRoutes[(string)exits[i]];
                if (primary == null || primary.Profile == RoutingDirections.Direct) throw new InvalidDataException();
                canonicalProfiles[direction.Profile] = primary.Profile;
            }
        }

        private sealed partial class ClientAccess
        {
            internal readonly Dictionary<string, LaneGrant> Grants;
            private readonly LaneGrant physical = new LaneGrant();
            private readonly Dictionary<string, string> profiles;

            internal ClientAccess(VirtualAdapter reader, ClientAccess previous, HashSet<string> allowed,
                Dictionary<string, string> profiles) : this(reader)
            {
                this.profiles = profiles;
                if (previous != null) physical = previous.physical;
                Grants = new Dictionary<string, LaneGrant>(StringComparer.OrdinalIgnoreCase);
                foreach (var profile in allowed)
                {
                    LaneGrant grant;
                    Grants.Add(profile, previous != null && previous.Grants.TryGetValue(profile, out grant)
                        ? grant : new LaneGrant());
                }
            }

            internal LaneGrant Grant(RoutingDirection lane)
            {
                if (Grants == null || lane == null || lane.Profile == RoutingDirections.Direct) return physical;
                LaneGrant grant;
                string primary;
                if (!profiles.TryGetValue(lane.Profile, out primary)) primary = lane.Profile;
                return Grants.TryGetValue(primary, out grant) ? grant : null;
            }
        }

        private bool DirectionAvailable(RoutingDirection direction)
        {
            var current = access;
            return current != null && current.Grant(direction) != null;
        }

        internal sealed partial class VirtualAdapter
        {
            private readonly List<ulong> independentFilters = new List<ulong>();
#if MIHOMO_TEST
            internal Action<string, bool> TestSelect;
            internal Func<string[], Action> TestIndependentPublish;
#endif
            internal string[] IndependentChecks { get { return checks; } }

            private int probeServerPort = 53;

            private async Task<EngineMonitor.Batch> ObserveSlowProbe(Func<bool> diagnostics, CancellationToken stop)
            {
                var child = process;
                if (child == null || Telemetry == null || diagnostics == null) return null;
                try
                {
                    // Sample the first UDP flow before the second TXT can make it ambiguous.
                    await Task.Delay(500, stop).ConfigureAwait(false);
                    if (!diagnostics()) return null;
                    return await Task.Run(() => Telemetry.ProbeSnapshot(child, stop), stop).ConfigureAwait(false);
                }
                catch (Exception) { return null; } // A diagnostic failure cannot affect admission.
            }

            // Recover each previously blocked VPN as soon as its own probe succeeds.
            private static async Task ReportReadyProbes(Task<string>[] probes, Action<int[]> ready, CancellationToken stop)
            {
                var pending = Enumerable.Range(0, probes.Length).ToList();
                while (pending.Count != 0)
                {
                    stop.ThrowIfCancellationRequested();
                    var finished = pending.Where(i => probes[i].IsCompleted).ToArray();
                    if (finished.Length == pending.Count) return; // Normal end-of-round commit.
                    var success = finished.Where(i => probes[i].GetAwaiter().GetResult() == null).ToArray();
                    if (success.Length != 0) ready(success);
                    foreach (var i in finished) pending.Remove(i);
                    await Task.WhenAny(pending.Select(i => probes[i])).ConfigureAwait(false);
                }
            }

            internal async Task<string[]> ProbeIndependent(IEnumerable<string> lanes, CancellationToken stop,
                Func<bool> diagnostics = null, Action<int[]> ready = null)
            {
                var round = lanes.Select(name => new LaneCheck(name)).ToArray();
                // Only a pending query gets a second attempt. An early failure
                // leaves the next round to the monitor after its five-second pause.
                var start = DateTime.UtcNow;
                string[] results;
                EngineMonitor.Batch snapshot;
                using (var observation = CancellationTokenSource.CreateLinkedTokenSource(stop))
                {
                    var probes = round.Select(lane => ProbeLane(lane, observation.Token, retryEarlyFailure: false)).ToArray();
                    var sample = ObserveSlowProbe(diagnostics, observation.Token);
                    try
                    {
                        if (ready != null) await ReportReadyProbes(probes, ready, stop).ConfigureAwait(false);
                        results = await Task.WhenAll(probes).ConfigureAwait(false);
                        // Never extend a DNS deadline for a busy controller.
                        snapshot = sample.Status == TaskStatus.RanToCompletion ? sample.Result : null;
                    }
                    finally { observation.Cancel(); }
                }
                stop.ThrowIfCancellationRequested();
                ProbeRetries = round.Count(lane => lane.Attempts.Count > 1);
                var end = DateTime.UtcNow;
                ProbeDetails = string.Join(" · ", round.Select((lane, i) => lane.Describe(results[i]) +
                    (results[i] == TimeoutReason && lane.Attempts[0].Stage == 2 ? " · " +
                        EngineMonitor.ProbeTransfer(snapshot, lane.Name, probeServerPort,
                            lane.Attempts[0].QueryBytes, start, end) : "")));
                return results;
            }

            internal void SelectIndependent(string lane, bool allow, CancellationToken stop)
            {
#if MIHOMO_TEST
                if (TestSelect != null) { TestSelect(lane, allow); return; }
#endif
                var child = process;
                Telemetry.SelectLane(child.ProcessId, () => !child.WaitForExit(0), lane, allow, stop);
            }

            internal Action PublishIndependent(uint index, HashSet<string> allowed)
            {
                var taps = owner.taps.Where(t => allowed.Contains(t.Key)).ToArray();
                // A disconnected TAP must not invalidate the TUN or a healthy VPN.
                if (AdapterFailure(index, checkTaps: false) != null || taps.Any(t => t.Value.Index == index ||
                    t.Value.Index == owner.direct.Index || !owner.protection.IsCurrentAdapter(t.Value.Index)))
                    throw new IOException();
#if MIHOMO_TEST
                if (TestIndependentPublish != null) return TestIndependentPublish(taps.Select(t => t.Key).ToArray());
#endif
                return filters.PublishMihomo(index, hasDirect, owner.networkDns, taps.Select(t => t.Value),
                    localSubnets, independentFilters);
            }
        }

        private bool IndependentTapReady(string profile, bool repair, bool inspect, string lane,
            RoutingUpdates updates, Stopwatch clock)
        {
            TapPath tap;
            if (!taps.TryGetValue(profile, out tap)) return true;
            var tunnel = tapProcesses[profile];
            string reason = IndependentTapWait(tap, tunnel, repair, inspect, updates);
            if (tunnel.HasExited && !tap.ExitObservedUtc.HasValue) tap.ExitObservedUtc = DateTime.UtcNow;
            // A blocked lane may never have had a grant on this network. Report
            // its progress independently of access changes, once per transition.
            if (tap.WaitReason != reason || tap.LastRevision != tunnel.PushRevision)
            {
                string state = reason == null ? "OpenVPN подключён · TAP и маршруты готовы" :
                    tunnel.HasExited ? "OpenVPN · процесс завершился" :
                    (tunnel.OpenVpnWait == null ? "OpenVPN · " : "OpenVPN переподключается · ") + reason;
                if (reason != null && !tunnel.HasExited && tunnel.OpenVpnWait != null && tunnel.RestartReason != null)
                    state += " · последний перезапуск · " + tunnel.RestartReason;
                if (reason != null && !tunnel.WaitingForReconnect) waitingForOpenVpn = false;
                tap.WaitReason = reason;
                tap.LastRevision = tunnel.PushRevision;
                updates.Trace(state + " · " + lane + " · if=" + tap.Index + " · PUSH=" + tap.LastRevision +
                    " · от начала наблюдения=" + clock.ElapsedMilliseconds + " мс");
            }
            return reason == null;
        }

        // A completed PUSH changes the plan, not the lifetime of the OpenVPN job.
        private sealed class TapPolicyChange : Exception
        {
            internal readonly TapPath Tap;
            internal readonly OpenVpnSession.Tunnel Tunnel;

            internal TapPolicyChange(TapPath tap, OpenVpnSession.Tunnel tunnel)
            {
                Tap = tap;
                Tunnel = tunnel;
            }
        }

        private bool CanUpdateWorkRules(TapPolicyChange change, RoutingDirection work)
        {
            if (work == null || taps[work.Profile] != change.Tap || tapProcesses[work.Profile] != change.Tunnel)
                return false;
            var tap = change.Tap;
            var tunnel = change.Tunnel;
            var rules = tunnel.Upstream.ServerRules;
            return tap.Index == tunnel.Index && tap.PushedDns.SequenceEqual(tunnel.PushedDns) &&
                tap.Rules.Networks6.SequenceEqual(rules.Networks6);
        }

        private void UpdateLiveRules(TapPolicyChange change, VirtualAdapter reader, uint index,
            RoutingUpdates updates, RoutingDirections settings, Action<string, string[]> status, CancellationToken stop)
        {
            var work = reader.Work;
            var tap = change.Tap;
            var rules = change.Tunnel.Upstream.ServerRules;
            var next = new RoutingPolicy(settings, profile => profile == work.Profile ? rules :
                taps.ContainsKey(profile) ? taps[profile].Rules : DirectionRules.Empty);
            var before = policy.EngineRules(work);
            var after = next.EngineRules(work);
            var changed = before.Networks.Except(after.Networks).Concat(after.Networks.Except(before.Networks)).ToArray();
            bool domains = !new HashSet<string>(before.Domains, StringComparer.OrdinalIgnoreCase).SetEquals(after.Domains);
            var previous = policy;
            Func<string, bool> moved = name => (previous.ForName(name) == work) != (next.ForName(name) == work);
            int revision = networkRevision;
            Action release;
            lock (gate)
            {
                if (powerPaused || !networkReady || retired || protection == null) return;
                if (domains)
                {
                    changingDomains = moved;
                    changed = changed.Concat(reader.ChangingAliases(moved)).Distinct().ToArray();
                }
#if MIHOMO_TEST
                if (reader.TestBlockRoutes != null) release = reader.TestBlockRoutes(changed);
                else
#endif
                    release = ((LeakProtection)protection).BlockChangingNetworks(index, changed);
            }
            // On failure the temporary blocks stay until the guard closes this session.
            // No controller I/O under gate. Publish only the remaining, already verified exits.
            var current = access;
            if (current != null && current.Grants.ContainsKey(work.Profile))
            {
                var other = new HashSet<string>(current.Grants.Keys, StringComparer.OrdinalIgnoreCase);
                other.Remove(work.Profile);
                if (!PublishIndependent(reader, index, updates, settings, revision, other, stop))
                {
                    lock (gate) { changingDomains = null; if (!retired && protection != null) release(); }
                    return;
                }
            }
            reader.SelectIndependent("lane-0", false, stop);
            if (current != null && current.Grants.ContainsKey(work.Profile))
                ReportIndependent(updates, settings, status, independentRetries);
            reader.UpdateWorkRules(before, after, domains ? moved : null, stop);
            lock (gate)
            {
                if (retired || protection == null) return;
                tap.Rules = rules;
                tap.LastRevision = -1;
                // The normal admission path must still recheck TAP, gateway and any DNS retry.
                policy = next;
                reader.Telemetry.UpdatePolicy(next);
                changingDomains = null;
                updates.ServerRules = taps.ToDictionary(p => p.Key, p => p.Value.Rules, StringComparer.OrdinalIgnoreCase);
                release();
            }
            updates.Trace("OpenVPN · новый PUSH · сетей с учётом правил=" + before.Networks.Length + "→" + after.Networks.Length +
                " · доменов=" + before.Domains.Length + "→" + after.Domains.Length +
                " · правила обновлены без перезапуска Mihomo");
        }

        private void ApplyTapPolicy(TapPolicyChange change, RoutingUpdates updates)
        {
            var tap = change.Tap;
            var tunnel = change.Tunnel;
            var profile = taps.Single(p => p.Value == tap).Key;
            if (access != null || WithdrawalFailed || tapProcesses[profile] != tunnel ||
                tunnel.Index != tap.Index || !tunnel.PushComplete || !tunnel.Upstream.Connected)
                throw new InvalidOperationException();
            var servers = TapDns(profile, tunnel.PushedDns, tap.StaticDns ?? Array.Empty<IPAddress>());
            var rules = tunnel.Upstream.ServerRules;
            var previous = tap.Rules;
            tap.Rules = rules;
            tap.PushedDns = tunnel.PushedDns;
            tap.Dns = servers;
            tap.Revision = tunnel.PushRevision;
            tap.LastRevision = -1;
            // Old in-flight DNS and telemetry retain their original lookup tables.
            monitorRoutes = new Dictionary<string, RoutingDirection>();
            canonicalProfiles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            blockedIds = new HashSet<string>(StringComparer.Ordinal);
            probeTypes.Clear();
            // Keep the old next hop until TapRouteFailure has removed its /1 routes.
            var excluded = updates.Restarts.ExcludedTapDns;
            excluded.Clear();
            foreach (var path in taps.Values) excluded.UnionWith(path.Dns);
            CheckTapEndpoints(tapProcesses.Values, excluded);
            updates.ServerRules = taps.ToDictionary(p => p.Key, p => p.Value.Rules, StringComparer.OrdinalIgnoreCase);
            updates.Trace("OpenVPN · новый PUSH · сетей=" + previous.Networks.Length + "→" + rules.Networks.Length +
                " · доменов=" + previous.Domains.Length + "→" + rules.Domains.Length +
                " · обновление Mihomo без остановки OpenVPN");
        }

        internal static string PushDnsSummary(IPAddress[] previous, IPAddress[] current)
        {
            string difference = previous.SequenceEqual(current) ? "адреса не изменились" :
                new HashSet<IPAddress>(previous).SetEquals(current) ? "изменился только порядок" : "адреса изменились";
            return "DNS от сервера · " + difference + " · количество=" + previous.Length + "→" + current.Length;
        }

        private string IndependentTapWait(TapPath tap, OpenVpnSession.Tunnel tunnel, bool repair, bool inspect,
            RoutingUpdates updates = null)
        {
            if (tunnel.HasExited) return "процесс завершился";
            if (!tunnel.TapConnected || !tunnel.PushComplete) return tunnel.OpenVpnWait ?? "ожидание PUSH";
            if (!inspect) return tap.Revision == tunnel.PushRevision ? null : "получен новый PUSH";
            tunnel.Refresh(ip => { throw new MihomoPlanException("Сервер OpenVPN изменился."); });
            if (!tunnel.Upstream.Connected || !tunnel.PushComplete)
                return tunnel.OpenVpnWait ?? tunnel.TapWait ?? "ожидание TAP и PUSH";
            if (updates != null && tap.DnsRevision != tunnel.PushRevision)
            {
                tap.DnsRevision = tunnel.PushRevision;
                updates.Trace("OpenVPN · PUSH=" + tap.DnsRevision + " · " + PushDnsSummary(tap.PushedDns, tunnel.PushedDns));
            }
            // A new server policy may change which names the other exits own.
            if (tap.Rules != tunnel.Upstream.ServerRules || !tap.PushedDns.SequenceEqual(tunnel.PushedDns))
                throw new TapPolicyChange(tap, tunnel);
            if (!repair && tap.Revision != tunnel.PushRevision) return "получен новый PUSH";
            var failure = TapRouteFailure(tap, repair, tunnel.Upstream.NextHop);
            if (failure != null) return failure;
            tap.Revision = tunnel.PushRevision;
            return null;
        }

        // A probe goes through mihomo.exe even when its exit is an OpenVPN TAP.
        // Keep only the time range of a failed round, not its questions or replies.
        private int probeRound, failedRound;
        private DateTime probeStart, probeEnd;
        private Task<string> probeDrops;
        private long nextProbeSample;
        private readonly Dictionary<string, bool> previousProbeFailures = new Dictionary<string, bool>();

        private void ReportIndependentProbes(RoutingUpdates updates, string details, string[] profiles, string[] results,
            DateTime start, DateTime end, long now)
        {
            probeRound++;
            bool changed = false;
            for (int i = 0; i < profiles.Length; i++)
            {
                bool previous;
                bool failure = results[i] != null;
                if (!previousProbeFailures.TryGetValue(profiles[i], out previous) || failure != previous)
                    changed = true;
                previousProbeFailures[profiles[i]] = failure;
            }
            bool failed = results.Any(r => r != null);
            if (changed || (failed && (probeRound <= 8 || now >= nextProbeSample)))
            {
                updates.Probe("Mihomo · пробы DNS №" + probeRound + " · " + details);
                nextProbeSample = now + 30000;
                if (failed && end > start && end - start <= TimeSpan.FromSeconds(20))
                {
                    failedRound = probeRound;
                    probeStart = start;
                    probeEnd = end;
                }
            }
        }

        private void ObserveProbeDrops(RoutingUpdates updates, CancellationToken stop)
        {
            if (probeDrops != null)
            {
                if (!probeDrops.IsCompleted) return;
                if (probeDrops.Status == TaskStatus.RanToCompletion) updates.Probe(probeDrops.Result);
                else if (probeDrops.IsFaulted) updates.Probe("WFP · Mihomo · нет данных");
                probeDrops = null;
            }
            if (failedRound == 0 || !updates.DiagnosticsRequested()) return;
            int round = failedRound;
            failedRound = 0;
            var start = probeStart;
            var end = probeEnd;
            if (DateTime.UtcNow - end > TimeSpan.FromSeconds(20)) return;
            probeDrops = Task.Run(() => "WFP · Mihomo · во время проверки DNS №" + round + " · " +
                ReadVpnDrops(Path.Combine(catalog, "mihomo.exe"), start, end, stop), stop);
        }

        // OpenVPN has its own transport grant, retained while clients are blocked.
        private Task<List<string>> openVpnDrops;
        private DateTime dropWindowStart = DateTime.UtcNow;
        private long nextDropCheck;
#if MIHOMO_TEST
        internal Func<string, DateTime, DateTime, CancellationToken, List<string>, string> TestVpnDrops;
#endif
        private string ReadVpnDrops(string executable, DateTime since, DateTime end, CancellationToken stop,
            List<string> details = null, IPAddress[] resolvers = null, int protocol = 0)
        {
#if MIHOMO_TEST
            if (TestVpnDrops != null) return TestVpnDrops(executable, since, end, stop, details);
#endif
            return LeakProtection.VpnDropSummary(executable, since, end, stop, details, resolvers, protocol);
        }

        // A successful FakeIP answer can precede a failed dial. Observe only existing
        // drops for this engine and the physical resolvers, outside the routing lock.
        private Task<string> dialDrops;
        private DateTime dialWindowStart = DateTime.UtcNow;
        private long nextDialRead;

        private void ObserveDialDrops(EngineMonitor monitor, RoutingUpdates updates, long now, CancellationToken stop)
        {
            if (dialDrops != null)
            {
                if (!dialDrops.IsCompleted) return;
                if (dialDrops.Status == TaskStatus.RanToCompletion) updates.Probe(dialDrops.Result);
                else if (dialDrops.IsFaulted) updates.Probe("WFP · Mihomo · DNS обычной сети · нет данных");
                dialDrops = null;
            }
            if (monitor == null || now < nextDialRead || !monitor.TakeDirectDnsIssue() ||
                !updates.DiagnosticsRequested() || networkDns.Length == 0) return;
            var end = DateTime.UtcNow;
            var since = end.AddSeconds(-15);
            if (since < dialWindowStart) since = dialWindowStart;
            if (since >= end) return;
            dialWindowStart = end;
            nextDialRead = now + 5000;
            dialDrops = Task.Run(() => "WFP · Mihomo · DNS обычной сети · порт 53 · " +
                since.ToString("HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture) + "–" +
                end.ToString("HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture) + " UTC · " +
                ReadVpnDrops(Path.Combine(catalog, "mihomo.exe"), since, end, stop, resolvers: networkDns), stop);
        }

        private void ObserveOpenVpnDrops(RoutingUpdates updates, long now, CancellationToken stop, bool waiting)
        {
            if (openVpnDrops != null)
            {
                if (!openVpnDrops.IsCompleted) return;
                if (openVpnDrops.Status == TaskStatus.RanToCompletion)
                    foreach (var line in openVpnDrops.Result) updates.Probe("WFP · OpenVPN · " + line);
                else if (openVpnDrops.IsFaulted) updates.Probe("WFP · OpenVPN · нет данных");
                openVpnDrops = null;
            }
            if (!waiting || now < nextDropCheck || !updates.DiagnosticsRequested()) return;
            DateTime end;
            lock (gate)
            {
                // RemoveProtection takes this lock before revoking transport access.
                if (retired || protection == null || !networkReady || WithdrawalFailed) return;
                end = DateTime.UtcNow;
            }
            // A 60-second ping-restart can hide the first lost packets. The
            // previous exclusive end also bounds the next read in this session.
            DateTime since = end.AddSeconds(-90);
            if (since < dropWindowStart) since = dropWindowStart;
            if (since >= end) return;
            dropWindowStart = end;
            nextDropCheck = now + 20000;
            openVpnDrops = Task.Run(() =>
            {
                var lines = new List<string>();
                var summary = ReadVpnDrops(Path.Combine(catalog, "OpenVPN", "openvpn.exe"), since, end, stop, lines);
                lines.Sort(StringComparer.Ordinal);
                lines.Insert(0, "отказы за " + (long)(end - since).TotalMilliseconds + " мс · " + summary);
                return lines;
            }, stop);
        }

        private bool PublishIndependent(VirtualAdapter reader, uint index, RoutingUpdates updates,
            RoutingDirections settings, int revision, HashSet<string> allowed, CancellationToken stop)
        {
            bool committed = false;
            return updates.TryOpenMihomo(this, settings, stop, () =>
            {
                lock (gate)
                {
                    if (!networkReady || networkRevision != revision || retired || protection == null) return;
                    if (!reader.Alive || reader.Exhausted) throw new IOException();
                    var next = new ClientAccess(reader, access, allowed, canonicalProfiles);
                    // Replace only our dynamic client grants in the same WFP transaction.
                    // The base blocks and the transports for reconnection stay installed.
                    unpublish = reader.PublishIndependent(index, allowed);
                    if (unpublish == null) throw new IOException();
                    foreach (var id in taps.Keys.Where(allowed.Contains)) updates.RequiredTaps.Add(id);
                    access = next;
                    independentRunning = policyReady = publishedOnce = committed = true;
                }
            }) && committed;
        }

        private void ReportIndependent(RoutingUpdates updates, RoutingDirections settings,
            Action<string, string[]> status, Dictionary<string, long> retry)
        {
            var active = access;
            var enabled = settings.Items.Where(d => d.Enabled).ToArray();
            var states = enabled.ToDictionary(d => d.Id, d => active == null ? DirectionHealth.Guarded :
                active.Grant(d) == null ? DirectionHealth.Blocked : DirectionHealth.Ready);
            updates.Degraded = states.Values.Any(value => value != DirectionHealth.Ready);
            waitingForOpenVpn = active != null && updates.Degraded && enabled.All(d =>
            {
                if (states[d.Id] == DirectionHealth.Ready) return true;
                OpenVpnSession.Tunnel tunnel;
                return !retry.ContainsKey(d.Profile) && tapProcesses.TryGetValue(d.Profile, out tunnel) &&
                    tunnel.WaitingForReconnect;
            });
            updates.Health = states;
            if (active != null) updates.Applied = settings;
            status(active == null ? "Ожидание сети · трафик заблокирован" : updates.Degraded
                ? "Маршрутизация работает частично · недоступные направления заблокированы"
                : "Маршрутизация IPv4 включена · раздельная защита",
                enabled.SelectMany(d => new[] { d.Id, states[d.Id] == DirectionHealth.Ready
                    ? "Подключён" : "Трафик заблокирован" }).ToArray());
        }

        private bool IndependentPathReady(VirtualAdapter reader, uint index, RoutingUpdates updates,
            bool repair, ref bool waiting)
        {
            string problem = reader.PathFailure(index, checkTaps: false) ?? EndpointRouteFailure(repair);
            if (problem == null)
            {
                if (waiting) updates.Trace("Mihomo · маршруты восстановлены · проверка направлений");
                waiting = false;
                return true;
            }
            // During standby Windows can lose a route before it loses the gateway.
            // Revoke the old publication once, then retry repairs under the base guard.
            if (!publishedOnce || (access != null && !KeepNetwork(false)))
                throw new MihomoStartupPendingException(MihomoStartupPendingException.RouteLost, problem);
            if (!waiting) updates.Trace("Mihomo · ожидание маршрутов под блокировкой WFP · " + problem);
            waiting = true;
            return false;
        }

        // Keep retry deadlines and negative results across a policy-only replacement.
        private readonly Stopwatch independentClock = new Stopwatch();
        private readonly Dictionary<string, long> independentRetries =
            new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        private async Task WaitForRequiredTapDns(RoutingUpdates updates, RoutingDirections settings, CancellationToken stop)
        {
            if (!LostTapDns(updates)) return;
            updates.Trace("OpenVPN · новый PUSH без обязательного DNS · ожидание под блокировкой WFP");
            while (LostTapDns(updates) && settings == updates.Current && !updates.Stopping)
            {
                stop.ThrowIfCancellationRequested();
                foreach (var pair in taps.Where(p => p.Value.Dns.Length == 0 && updates.RequiredTaps.Contains(p.Key)))
                {
                    var tunnel = tapProcesses[pair.Key];
                    if (tunnel.HasExited) throw MihomoStartupPendingException.TapLost("процесс завершился");
                    try { IndependentTapWait(pair.Value, tunnel, false, true, updates); }
                    catch (TapPolicyChange change) { ApplyTapPolicy(change, updates); }
                }
                if (LostTapDns(updates)) await Task.Delay(1000, stop);
            }
        }

        private void InspectBlockedTaps(RoutingUpdates updates = null)
        {
            // A TAP without DNS has no probe or selector. Still watch its
            // PUSH so a new policy invalidates the whole old plan.
            foreach (var pair in taps)
                if (pair.Value.Dns.Length == 0)
                    IndependentTapWait(pair.Value, tapProcesses[pair.Key], false, true, updates);
        }

        private async Task MonitorIndependent(VirtualAdapter reader, uint index, RoutingUpdates updates,
            RoutingDirections settings, Action<string, string[]> status, CancellationToken stop)
        {
            var lanes = reader.IndependentChecks.ToDictionary(key => monitorRoutes[key].Profile,
                key => key, StringComparer.OrdinalIgnoreCase);
            var clock = independentClock;
            clock.Start();
            Func<string, bool, bool, bool> tapReady = (profile, repair, inspect) =>
                IndependentTapReady(profile, repair, inspect, lanes[profile], updates, clock);
            var retry = independentRetries;
            healthSnapshot = () => "Mihomo · сводка с запуска · проверок=0 · от запуска=" +
                clock.ElapsedMilliseconds / 1000 + " с · " + reader.PoolUsage;
            int lastRevision = networkRevision;
            bool waitingForRoutes = false;
            long nextNetwork = 0, nextTap = 0;
            updates.Restarts.Interrupt();
            updates.Trace("Mihomo · раздельная защита направлений · без прямого резерва");
            try
            {
                while (settings == updates.Current && !updates.Stopping)
                {
                    try
                    {
                        stop.ThrowIfCancellationRequested();
                        if (powerPaused) { await Task.Delay(250, stop); continue; }
                        ObserveProbeDrops(updates, stop);
                        ObserveDialDrops(reader.Telemetry, updates, clock.ElapsedMilliseconds, stop);
                        if (!reader.Alive) throw new MihomoStartupPendingException(MihomoStartupPendingException.TunnelLost);
                        if (reader.Exhausted) throw reader.PoolFailure();
                        if (!updates.DeferDns && !updates.Dns.Ready) throw new OpenVpnSessionException("Системный DNS остановлен.");
                        bool wake = updates.TakeWakeCheck();
                        long now = clock.ElapsedMilliseconds;
                        bool inspect = wake || now >= nextNetwork;
                        if (inspect)
                        {
                            if (!updates.ConfirmWake()) break;
                            nextNetwork = now + (networkReady ? 10000 : 1000);
                        }
                        int revision = networkRevision;
                        if (powerPaused) continue;
                        if (lastRevision != revision)
                        {
                            lastRevision = revision;
                            // WFP has already revoked the entire previous publication.
                            foreach (var key in lanes.Values) reader.SelectIndependent(key, false, stop);
                            foreach (var tap in taps.Values) tap.LastRevision = -1;
                            // A network revision must not clear a confirmed DNS failure.
                            ReportIndependent(updates, settings, status, retry);
                            updates.Restarts.Interrupt();
                        }
                        if (!networkReady) { await Task.Delay(250, stop); continue; }
                        var current = access;
                        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        if (current != null) allowed.UnionWith(current.Grants.Keys);
                        bool inspectTap = inspect || now >= nextTap;
                        if (inspectTap) nextTap = now + 1000;
                        if (inspectTap) InspectBlockedTaps(updates);
                        var lost = allowed.Where(p => !tapReady(p, false, inspectTap)).ToArray();
                        if (lost.Length != 0)
                        {
                            ObserveOpenVpnDrops(updates, now, stop, waiting: true);
                            allowed.ExceptWith(lost);
                            // Withdraw TAP at packet level before asking Mihomo to close sockets.
                            if (!PublishIndependent(reader, index, updates, settings, revision, allowed, stop)) continue;
                            foreach (var profile in lost)
                            {
                                reader.SelectIndependent(lanes[profile], false, stop);
                                updates.Trace("OpenVPN · направление заблокировано · " + lanes[profile] +
                                    " · " + taps[profile].WaitReason);
                            }
                            ReportIndependent(updates, settings, status, retry);
                            current = access;
                        }
                        // Publish locally ready paths first, without waiting for any external DNS.
                        // Only a client DNS failure or a previously failed check requires a TXT.
                        var local = lanes.Keys.Where(p => !allowed.Contains(p) && !retry.ContainsKey(p) &&
                            (inspectTap || !taps.ContainsKey(p) || current == null) && tapReady(p, true, true)).ToArray();
                        // Capture only after withdrawing a lost grant and reading blocked TAPs.
                        if (inspectTap || lost.Length != 0) ObserveOpenVpnTransport(index, now, updates);
                        bool admitting = current == null || local.Length != 0;
                        var pending = admitting ? Array.Empty<string>() : lanes.Keys.Where(p =>
                        {
                            if (allowed.Contains(p)) return current.Grants[p].TakeSignal();
                            long due;
                            return retry.TryGetValue(p, out due) && now >= due && tapReady(p, true, true);
                        }).ToArray();
                        if (!networkReady || networkRevision != revision || current != access) continue;
                        if (taps.Count != 0)
                            ObserveOpenVpnDrops(updates, now, stop,
                                taps.Any(t => t.Value.WaitReason != null || retry.ContainsKey(t.Key)));
                        if ((admitting || inspect || pending.Length != 0) &&
                            !IndependentPathReady(reader, index, updates, current == null, ref waitingForRoutes))
                        {
                            nextNetwork = 0;
                            if (current == null) await Task.Delay(1000, stop);
                            continue;
                        }
                        if (admitting || pending.Length != 0)
                        {
                            Func<IEnumerable<string>, bool> publish = opening =>
                            {
                                if (!PublishIndependent(reader, index, updates, settings, revision, allowed, stop)) return false;
                                foreach (var profile in opening)
                                {
                                    reader.SelectIndependent(lanes[profile], true, stop);
                                    updates.Trace("Mihomo · направление открыто · " + lanes[profile]);
                                }
                                current = access;
                                if (current == null) return false;
                                updates.Restarts.ExcludedTapDns.Clear();
                                ReportIndependent(updates, settings, status, retry);
                                updates.InitialPolicy.TrySetResult(true);
                                return true;
                            };
                            // An unrelated blocked VPN never delays local admission.
                            Action<int[]> ready = null;
                            if (pending.Length > 1 && !updates.DeferDns && pending.Any(p => !allowed.Contains(p)))
                                ready = completed =>
                                {
                                    var opening = completed.Select(i => pending[i]).Where(p => !allowed.Contains(p)).ToArray();
                                    if (opening.Length == 0) return;
                                    if (settings != updates.Current || updates.Stopping || !updates.ConfirmWake() ||
                                        powerPaused || !networkReady || networkRevision != revision || current != access) return;
                                    if (!IndependentPathReady(reader, index, updates, current == null, ref waitingForRoutes)) return;
                                    var verified = opening.Where(p => tapReady(p, false, true)).ToArray();
                                    if (verified.Length == 0) return;
                                    allowed.UnionWith(verified);
                                    if (!publish(verified)) allowed.ExceptWith(verified);
                                };
                            var started = DateTime.UtcNow;
                            var results = admitting ? Array.Empty<string>() :
                                await reader.ProbeIndependent(pending.Select(p => lanes[p]), stop, updates.DiagnosticsRequested, ready);
                            var finished = DateTime.UtcNow;
                            stop.ThrowIfCancellationRequested();
                            if (settings != updates.Current || updates.Stopping || !updates.ConfirmWake()) break;
                            if (!networkReady || networkRevision != revision || current != access) continue;
                            if (updates.DeferDns)
                            {
                                RoutingController.PrepareDns(updates);
                                await updates.DnsReady;
                                updates.DeferDns = false;
                                if (settings != updates.Current || updates.Stopping || !updates.ConfirmWake()) break;
                                if (!networkReady || networkRevision != revision || current != access) continue;
                            }
                            if (!IndependentPathReady(reader, index, updates, current == null, ref waitingForRoutes))
                            {
                                nextNetwork = 0;
                                continue;
                            }
                            if (pending.Length != 0)
                                ReportIndependentProbes(updates, reader.ProbeDetails, pending, results,
                                    started, finished, now);
                            // Recheck after the system DNS handoff, which can overlap a TAP change.
                            var enable = local.Where(p => tapReady(p, false, true)).ToList();
                            allowed.UnionWith(enable);
                            var disable = new List<string>();
                            for (int i = 0; i < pending.Length; i++)
                            {
                                string profile = pending[i];
                                if (results[i] == null && tapReady(profile, false, true))
                                {
                                    retry.Remove(profile);
                                    if (allowed.Add(profile)) enable.Add(profile);
                                }
                                else
                                {
                                    if (allowed.Remove(profile)) disable.Add(profile);
                                    if (!retry.ContainsKey(profile))
                                        updates.Trace("Mihomo · направление заблокировано · " + lanes[profile] +
                                            " · " + (results[i] ?? "изменился TAP"));
                                    if (results[i] != null || retry.ContainsKey(profile))
                                        retry[profile] = clock.ElapsedMilliseconds + 5000;
                                }
                            }
                            if (current == null || disable.Count != 0 || enable.Count != 0)
                            {
                                foreach (var profile in disable) reader.SelectIndependent(lanes[profile], false, stop);
                                if (!publish(enable)) continue;
                            }
                            // A Direct-only publication is not a working VPN. Only count
                            // failures in this round and grants actually withdrawn by it.
                            if (pending.Length != 0)
                                reader.RecordCheck(updates, now, clock.ElapsedMilliseconds - now,
                                    pending.Any(retry.ContainsKey), disable.Count != 0);
                        }
                        if (MihomoPublished && !updates.Degraded) updates.Restarts.Verified(now);
                        else updates.Restarts.Interrupt();
                        await Task.Delay(250, stop);
                    }
                    catch (TapPolicyChange change)
                    {
                        if (!CanUpdateWorkRules(change, reader.Work)) throw;
                        if (settings != updates.Current || updates.Stopping) return;
                        stop.ThrowIfCancellationRequested();
                        UpdateLiveRules(change, reader, index, updates, settings, status, stop);
                        nextTap = nextNetwork = 0;
                    }
                }
            }
            finally
            {
                lock (gate)
                {
                    independentRunning = false;
                    CloseClients();
                }
            }
        }
    }
}
