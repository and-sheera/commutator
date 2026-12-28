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
        // A wake only bounds the time for showing a reconnect reported by OpenVPN.
        private volatile Stopwatch wakeClock;
        private volatile bool waitingForOpenVpn;
        private bool refreshWakeStatus;
        private const int WakeStatusMs = 30000;

        internal void MarkWake()
        {
            if (!independentRunning) return;
            wakeClock = Stopwatch.StartNew();
        }

        internal bool RecoveringAfterSleep
        {
            get
            {
                var since = wakeClock;
                return independentRunning && !powerPaused && since != null && since.ElapsedMilliseconds < WakeStatusMs &&
                    access != null && waitingForOpenVpn;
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
                foreach (var timer in opening.Values) timer.Stop();
                return true;
            }
        }

        internal void ResumeIndependent(RoutingUpdates updates)
        {
            MarkWake();
            lock (gate)
                foreach (var timer in opening.Values) timer.Start();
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

            // Only the monitor samples this. A new grant (wake, re-enable, readmission)
            // must establish its own baseline before it can report a loss.
            internal PersonalConnectivity Connectivity;
            internal bool Recovering { get { return Connectivity != null && Connectivity.Recovering; } }
        }

        internal sealed class PersonalConnectivity
        {
            private bool tunOnline, physicalOnlineWithTun;
            private int misses;
            internal bool Recovering { get; private set; }

            internal bool Observe(bool? tun, bool? physical, bool routeLost)
            {
                bool before = Recovering;
                if (tun == true)
                {
                    // Use the last healthy TUN sample. A physical NCSI loss from
                    // much earlier (e.g. when WFP was armed) is not new evidence.
                    tunOnline = true;
                    physicalOnlineWithTun = physical == true;
                    Recovering = false;
                }
                bool lost = tunOnline && tun == false && (routeLost || (physicalOnlineWithTun && physical == false));
                misses = lost ? misses + 1 : 0;
                if (misses >= 2) Recovering = true;
                return before != Recovering;
            }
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
                lock (selectorGate)
                {
                    if (allow && lane == owner.closedPersonalLane) return;
#if MIHOMO_TEST
                    if (TestSelect != null) { TestSelect(lane, allow); return; }
#endif
                    var child = process;
                    Telemetry.SelectLane(child.ProcessId, () => !child.WaitForExit(0), lane, allow, stop);
                }
            }

            private readonly object selectorGate = new object();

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
            OpenVpnSession.Tunnel tunnel;
            if (!tapProcesses.TryGetValue(profile, out tunnel)) return false;
            // Read the latest remote before distinguishing it from backups.
            string reason = IndependentTapWait(tap, tunnel, repair, inspect, updates);
            string route = inspect && publishedOnce && !tunnel.HasExited
                ? EndpointRouteFailure(repair, profile) : null;
            reason = reason ?? route;
            if (tunnel.HasExited && !tap.ExitObservedUtc.HasValue) tap.ExitObservedUtc = DateTime.UtcNow;
            // A blocked lane may never have had a grant on this network. Report
            // its progress independently of access changes, once per transition.
            if (tap.WaitReason != reason || tap.LastRevision != tunnel.PushRevision)
            {
                string state = reason == null ? "OpenVPN подключён · TAP и маршруты готовы" :
                    tunnel.HasExited ? "OpenVPN · процесс завершился" :
                    (tunnel.WaitingForReconnect ? "OpenVPN переподключается · " : "OpenVPN · ") + reason;
                if (reason != null && !tunnel.HasExited && tunnel.OpenVpnWait != null && tunnel.RestartReason != null)
                    state += " · последний перезапуск · " + tunnel.RestartReason;
                // A restart can begin or end while the TAP is already blocked.
                refreshWakeStatus = true;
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
                (tap.Revision != -1 || tap.Dns.SequenceEqual(TapDns(work.Profile, tunnel.PushedDns, tap.StaticDns))) &&
                tap.Rules.Networks6.SequenceEqual(rules.Networks6);
        }

        // While Work is unavailable keep its last PUSH for recovery, but remove
        // both providers from matching. Restore them only on verified admission.
        private void UpdateLiveRules(VirtualAdapter reader, uint index, RoutingUpdates updates,
            RoutingDirections settings, Action<string, string[]> status, CancellationToken stop,
            TapPolicyChange change = null, bool disableWork = false)
        {
            var work = reader.Work;
            var tap = taps[work.Profile];
            var rules = change == null ? tap.Rules : change.Tunnel.Upstream.ServerRules;
            if (change != null && !policy.EngineLanes.Contains(work))
            {
                // A fresh PUSH may precede a usable route or a successful DNS retry.
                tap.Rules = rules;
                tap.Revision = change.Tunnel.PushRevision;
                tap.LastRevision = -1;
                updates.ServerRules = taps.ToDictionary(p => p.Key, p => p.Value.Rules, StringComparer.OrdinalIgnoreCase);
                return;
            }
            var plan = engineSettings ?? settings;
            if (disableWork)
                plan = new RoutingDirections(plan.Fallback, plan.Items.Where(d => d != work).ToArray());
            var next = new RoutingPolicy(plan, profile => profile == work.Profile ? rules :
                taps.ContainsKey(profile) ? taps[profile].Rules : DirectionRules.Empty);
            var before = policy.EngineLanes.Contains(work) ? policy.EngineRules(work) : DirectionRules.Empty;
            var after = disableWork ? DirectionRules.Empty : next.EngineRules(work);
            var changed = before.Networks.Except(after.Networks).Concat(after.Networks.Except(before.Networks)).ToArray();
            bool domains = !new HashSet<string>(before.Domains, StringComparer.OrdinalIgnoreCase).SetEquals(after.Domains);
            var previous = policy;
            Func<string, bool> moved = name => (previous.ForName(name) == work) != (next.ForName(name) == work);
            int revision = networkRevision;
            Action release;
            lock (gate)
            {
                if (retired || protection == null || (change != null && (powerPaused || !networkReady))) return;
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
            if (change != null) reader.SelectIndependent("lane-0", false, stop);
            if (current != null && current.Grants.ContainsKey(work.Profile))
                ReportIndependent(updates, settings, status, independentRetries);
            reader.UpdateWorkRules(before, after, domains ? moved : null, stop);
            lock (gate)
            {
                if (retired || protection == null) return;
                if (change != null)
                {
                    tap.Rules = rules;
                    if (tap.Revision == -1) tap.Revision = change.Tunnel.PushRevision;
                    tap.LastRevision = -1;
                    updates.ServerRules = taps.ToDictionary(p => p.Key, p => p.Value.Rules, StringComparer.OrdinalIgnoreCase);
                }
                // The normal admission path must still recheck TAP, gateway and any DNS retry.
                policy = next;
                reader.Telemetry.UpdatePolicy(next);
                changingDomains = null;
                release();
            }
            updates.Trace("OpenVPN · " + (change == null ? "переключение" : "новый PUSH") +
                " · сетей с учётом правил=" + before.Networks.Length + "→" + after.Networks.Length +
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
            if (tap.Revision == -1 || tap.Rules != tunnel.Upstream.ServerRules || !tap.PushedDns.SequenceEqual(tunnel.PushedDns))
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

        private VirtualAdapter switchReader;
        private uint publishedTun;
        private volatile bool stopWork, startWork;
        private volatile string closedPersonalLane;
        private string personalLane, personalProfile;
        private IPAddress personalEndpoint;
        private int switchesChanged;
        // Presentation only. A manual start never grants access or extends a VPN deadline.
        private readonly Dictionary<string, Stopwatch> opening = new Dictionary<string, Stopwatch>();
        private const int OpeningStatusMs = 30000;

        // Called with sessionGate held. Revoke the TAP and invalidate outstanding
        // DNS replies before acknowledging the switch. Run selector I/O outside
        // both locks. Only the monitor owns the OpenVPN process.
        internal bool SwitchDirections(RoutingDirections settings, RoutingDirections next, out Action closeSelector)
        {
            closeSelector = null;
            lock (gate)
            {
                var reader = switchReader;
                if (!independentRunning || reader == null || retired || protection == null || WithdrawalFailed) return false;
                var previous = settings.Visible;
                bool workOff = next.DisabledWork != null, personalOff = next.DisabledPersonal != null;
                bool workChanged = workOff != (previous.DisabledWork != null);
                bool personalChanged = personalOff != (previous.DisabledPersonal != null);
                if ((!workChanged && !personalChanged) ||
                    (workChanged && (reader.Work == null || reader.Work.Id != next.Items[0].Id)) ||
                    (personalChanged && personalLane == null)) return false;
                if (access != null && ((workChanged && workOff) || (personalChanged && personalOff)))
                {
                    var remaining = new HashSet<string>(access.Grants.Keys, StringComparer.OrdinalIgnoreCase);
                    if (personalChanged && personalOff) remaining.Remove(personalProfile);
                    if (workChanged && workOff && remaining.Remove(reader.Work.Profile))
                        ReplaceGrants(reader, publishedTun, remaining);
                    else
                        access = new ClientAccess(reader, access, remaining, canonicalProfiles);
                }
                foreach (var item in next.Items)
                {
                    if (!item.Enabled) opening.Remove(item.Id);
                    else if (access != null && previous.Items.Any(d => d.Id == item.Id && !d.Enabled))
                        opening[item.Id] = Stopwatch.StartNew();
                }
                settings.Switches = next;
                if (workChanged)
                {
                    // A rapid off/on must still retire the old process and its flows.
                    if (workOff) stopWork = true;
                    startWork = !workOff;
                }
                if (personalChanged)
                {
                    string lane = personalLane;
                    closedPersonalLane = personalOff ? lane : null;
                    if (personalOff) closeSelector = () => reader.SelectIndependent(lane, false, CancellationToken.None);
                    Interlocked.Exchange(ref switchesChanged, 1);
                }
                return true;
            }
        }

        private void ReplaceGrants(VirtualAdapter reader, uint index, HashSet<string> allowed)
        {
            var next = new ClientAccess(reader, access, allowed, canonicalProfiles);
            var revoke = reader.PublishIndependent(index, allowed);
            if (revoke == null) throw new IOException();
            unpublish = revoke;
            access = next;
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
                    if (!reader.Alive || reader.InvalidPool) throw new IOException();
                    if (closedPersonalLane != null && allowed.Contains(personalProfile)) return;
                    if (reader.Work != null && (stopWork || settings.Visible.DisabledWork != null) &&
                        allowed.Contains(reader.Work.Profile)) return;
                    // Replace only our dynamic client grants in the same WFP transaction.
                    // The base blocks and the transports for reconnection stay installed.
                    ReplaceGrants(reader, index, allowed);
                    foreach (var id in taps.Keys.Where(allowed.Contains)) updates.RequiredTaps.Add(id);
                    switchReader = reader;
                    publishedTun = index;
                    independentRunning = policyReady = publishedOnce = committed = true;
                }
            }) && committed;
        }

        // Called by the monitor under gate. Only the monitor reads the TAP process map.
        private bool StillOpening(RoutingDirection direction, Dictionary<string, long> retry)
        {
            Stopwatch since;
            if (!opening.TryGetValue(direction.Id, out since) || since.ElapsedMilliseconds >= OpeningStatusMs ||
                retry.ContainsKey(direction.Profile)) return false;
            OpenVpnSession.Tunnel tunnel;
            return direction.Profile == personalProfile || startWork ||
                (tapProcesses.TryGetValue(direction.Profile, out tunnel) && !tunnel.ConnectionFailed);
        }

        // Presentation only. An unbound lookup can change while a live, bound socket
        // keeps working. Never withdraw a grant or modify DNS based on these hints.
        private bool ObservePersonalConnectivity(uint tun, RoutingUpdates updates)
        {
            var current = access;
            LaneGrant grant;
            if (personalLane == null || current == null || !current.Grants.TryGetValue(personalProfile, out grant))
                return false;
            var tunnel = system.InternetAccess(tun);
            var physical = system.InternetAccess(direct.Index);
            bool lost = false;
            if (tunnel == false && personalEndpoint != null)
            {
                var route = system.BestRoute(personalEndpoint);
                lost = route.Code == 1231 || route.Code == 1232 ||
                    (route.Code == 0 && !route.UsesAdapter(direct.Index, 32));
            }
            if (grant.Connectivity == null) grant.Connectivity = new PersonalConnectivity();
            if (!grant.Connectivity.Observe(tunnel, physical, lost) || current != access) return false;
            updates.Trace(grant.Connectivity.Recovering
                ? "Mihomo · связь через основной VPN не подтверждена · защита сохранена"
                : "Mihomo · Windows снова видит интернет на TUN");
            return true;
        }

        private void ReportIndependent(RoutingUpdates updates, RoutingDirections settings,
            Action<string, string[]> status, Dictionary<string, long> retry)
        {
            ClientAccess active;
            RoutingDirection[] enabled;
            Dictionary<string, DirectionHealth> states;
            lock (gate)
            {
                active = access;
                updates.ReportedSwitches = settings.Switches;
                enabled = settings.Visible.Items.Where(d => d.Enabled).ToArray();
                states = enabled.ToDictionary(d => d.Id, d => active == null ? DirectionHealth.Guarded :
                    active.Grant(d) != null ? DirectionHealth.Ready :
                    StillOpening(d, retry) ? DirectionHealth.Opening :
                    d == settings.Visible.DedicatedWork && !policy.EngineLanes.Any(l => l.Id == d.Id)
                        ? DirectionHealth.OtherRules : DirectionHealth.Blocked);
                // Guarded is a temporary withdrawal of the whole publication on
                // suspend. Only a live report can finish a manual start.
                if (active != null)
                    foreach (var d in enabled)
                        if (states[d.Id] != DirectionHealth.Opening) opening.Remove(d.Id);
            }
            refreshWakeStatus = false;
            bool personalRecovering = false;
            foreach (var direction in enabled)
            {
                if (states[direction.Id] != DirectionHealth.Ready) continue;
                if (personalLane != null && direction.Profile == personalProfile &&
                    active.Grant(direction).Recovering)
                {
                    personalRecovering = true;
                    states[direction.Id] = DirectionHealth.Recovering;
                }
            }
            updates.Degraded = states.Values.Any(value => value != DirectionHealth.Ready);
            waitingForOpenVpn = active != null && updates.Degraded && !personalRecovering && enabled.All(d =>
            {
                if (states[d.Id] == DirectionHealth.Ready) return true;
                OpenVpnSession.Tunnel tunnel;
                return (states[d.Id] == DirectionHealth.Blocked || states[d.Id] == DirectionHealth.OtherRules) &&
                    !retry.ContainsKey(d.Profile) &&
                    tapProcesses.TryGetValue(d.Profile, out tunnel) &&
                    tunnel.WaitingForReconnect;
            });
            updates.Health = states;
            if (active != null) updates.Applied = settings;
            status(active == null ? "Ожидание сети · трафик заблокирован" :
                enabled.Length == 0 ? "Все направления выключены" :
                RoutingUpdates.OpeningDirections(states.Values) ? "Подключение направления" :
                personalRecovering ? "Связь через основной VPN не подтверждена · защита сохранена" :
                waitingForOpenVpn && RecoveringAfterSleep ? "Восстановление соединения" :
                states.Values.Contains(DirectionHealth.OtherRules) ? "«Работа» недоступна · действуют остальные правила" : updates.Degraded
                ? "Маршрутизация работает частично · недоступные направления заблокированы"
                : "Маршрутизация IPv4 включена · раздельная защита",
                enabled.SelectMany(d => new[] { d.Id, states[d.Id] == DirectionHealth.Opening
                    ? "Подключение" : states[d.Id] == DirectionHealth.Recovering
                    ? "Восстановление соединения" : states[d.Id] == DirectionHealth.Ready
                    ? "Подключён" : states[d.Id] == DirectionHealth.OtherRules
                    ? "Действуют остальные правила" : "Трафик заблокирован" }).ToArray());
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
                // No monitor is running. DNS-less TAPs and shared servers are
                // checked by the common pass. Keep transports pinned under WFP.
                if (!updates.ConfirmWake()) return;
                if (networkReady && !powerPaused) EndpointRouteFailure(true);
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
            // Only a dedicated native fallback can be switched independently.
            // A proxy shared by two imported profiles must never be split here.
            personalProfile = personalLane = closedPersonalLane = null;
            var fallback = policy.Fallback;
            if (fallback != null && !taps.ContainsKey(fallback.Profile) && lanes.ContainsKey(fallback.Profile) &&
                !canonicalProfiles.Any(p => p.Key != fallback.Profile && p.Value == fallback.Profile) &&
                !settings.Items.Any(d => d.Id != fallback.Id && d.Enabled && d.Profile == fallback.Profile))
            {
                personalProfile = fallback.Profile;
                personalLane = lanes[personalProfile];
            }
            var clock = independentClock;
            clock.Start();
            Func<string, bool, bool, bool> tapReady = (profile, repair, inspect) =>
                lanes[profile] != closedPersonalLane && IndependentTapReady(profile, repair, inspect, lanes[profile], updates, clock);
            var retry = independentRetries;
            Action<bool> setWorkAvailable = available =>
            {
                var work = settings.Visible.DedicatedWork;
                if (reader.Work != null && work != null && work.Id == reader.Work.Id &&
                    policy.EngineLanes.Contains(reader.Work) != available)
                    UpdateLiveRules(reader, index, updates, settings, status, stop, disableWork: !available);
            };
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
                        if (stopWork)
                        {
                            lock (gate) stopWork = false;
                            string profile = reader.Work.Profile;
                            reader.SelectIndependent(lanes[profile], false, stop);
                            retry.Remove(profile);
                            updates.RequiredTaps.Remove(profile);
                            await StopWorkTap(profile, updates);
                            setWorkAvailable(false);
                            updates.Trace("OpenVPN · остановлен по команде");
                            ReportIndependent(updates, settings, status, retry);
                            continue;
                        }
                        if (powerPaused) { await Task.Delay(250, stop); continue; }
                        ObserveProbeDrops(updates, stop);
                        ObserveDialDrops(reader.Telemetry, updates, clock.ElapsedMilliseconds, stop);
                        if (!reader.Alive) throw new MihomoStartupPendingException(MihomoStartupPendingException.TunnelLost);
                        if (reader.InvalidPool) throw reader.PoolFailure();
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
                        if (startWork)
                        {
                            lock (gate)
                            {
                                if (stopWork || settings.Visible.DisabledWork != null) continue;
                                startWork = false;
                            }
                            await StartWorkTap(reader.Work.Profile, updates, stop);
                            ReportIndependent(updates, settings, status, retry);
                            nextTap = 0;
                            continue;
                        }
                        if (Interlocked.Exchange(ref switchesChanged, 0) != 0)
                            ReportIndependent(updates, settings, status, retry);
                        var current = access;
                        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        if (current != null) allowed.UnionWith(current.Grants.Keys);
                        bool inspectTap = inspect || now >= nextTap;
                        if (inspectTap) nextTap = now + 1000;
                        if (inspectTap) InspectBlockedTaps(updates);
                        var lost = allowed.Where(p => taps.ContainsKey(p) && !tapReady(p, false, inspectTap)).ToArray();
                        if (lost.Length != 0)
                        {
                            ObserveOpenVpnDrops(updates, now, stop, waiting: true);
                            allowed.ExceptWith(lost);
                            // Withdraw TAP at packet level before asking Mihomo to close sockets.
                            if (!PublishIndependent(reader, index, updates, settings, revision, allowed, stop)) continue;
                            // A sharing violation is inconclusive. Keep the affected TAP
                            // closed in WFP for one monitor tick before deleting its flows.
                            // A restart, policy change or route loss still invalidates them.
                            var busy = lost.Where(p => tapProcesses[p].LogBusy).ToArray();
                            if (busy.Length != 0)
                            {
                                await Task.Delay(250, stop);
                                if (settings != updates.Current || updates.Stopping || !updates.ConfirmWake()) break;
                                if (powerPaused || !networkReady || networkRevision != revision || access == null) continue;
                                var intact = busy.Where(p => tapReady(p, false, true)).ToArray();
                                if (intact.Length != 0)
                                {
                                    if (!IndependentPathReady(reader, index, updates, false, ref waitingForRoutes)) continue;
                                    allowed.UnionWith(intact);
                                    if (!PublishIndependent(reader, index, updates, settings, revision, allowed, stop)) continue;
                                    lost = lost.Except(intact).ToArray();
                                }
                            }
                            foreach (var profile in lost)
                            {
                                reader.SelectIndependent(lanes[profile], false, stop);
                                if (reader.Work != null && profile == reader.Work.Profile) setWorkAvailable(false);
                                updates.Trace("OpenVPN · направление недоступно · " + lanes[profile] +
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
                        if (tapProcesses.Count != 0)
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
                                bool workReady = reader.Work != null && allowed.Contains(reader.Work.Profile);
                                if (workReady) setWorkAvailable(true);
                                if (!PublishIndependent(reader, index, updates, settings, revision, allowed, stop)) return false;
                                if (!workReady) setWorkAvailable(false);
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
                        // Failed starts and timeouts do not change the grant set.
                        bool finishOpening;
                        lock (gate) finishOpening = opening.Count != 0 && settings.Visible.Items.Any(d =>
                            opening.ContainsKey(d.Id) && !StillOpening(d, retry));
                        bool connectivityChanged = inspectTap && ObservePersonalConnectivity(index, updates);
                        if ((refreshWakeStatus || finishOpening || connectivityChanged) && MihomoPublished)
                            ReportIndependent(updates, settings, status, retry);
                        if (MihomoPublished && (!updates.Degraded || updates.Health.Values.All(
                            h => h == DirectionHealth.Ready || h == DirectionHealth.Recovering)))
                            updates.Restarts.Verified(now);
                        else updates.Restarts.Interrupt();
                        await Task.Delay(250, stop);
                    }
                    catch (TapPolicyChange change)
                    {
                        if (stopWork) continue;
                        if (!CanUpdateWorkRules(change, reader.Work)) throw;
                        if (settings != updates.Current || updates.Stopping) return;
                        stop.ThrowIfCancellationRequested();
                        UpdateLiveRules(reader, index, updates, settings, status, stop, change);
                        nextTap = nextNetwork = 0;
                    }
                }
            }
            finally
            {
                lock (gate)
                {
                    independentRunning = false;
                    switchReader = null;
                    CloseClients();
                }
            }
        }
    }
}
