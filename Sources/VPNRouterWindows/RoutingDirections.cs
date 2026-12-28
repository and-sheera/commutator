using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed class RoutingDirection
    {
        public readonly string Id, Profile, RuleText;
        public volatile string Name;
        public readonly bool Enabled, BlockWhenDown;

        public RoutingDirection(string id, string name, bool enabled, string profile, string ruleText, bool blockWhenDown = true)
        {
            Id = id;
            Name = name;
            Enabled = enabled;
            Profile = profile;
            RuleText = ruleText;
            BlockWhenDown = blockWhenDown;
        }
    }

    internal sealed class RoutingDirections
    {
        public const string FileName = "directions.v1";
        public const string Direct = "direct";
        public const int MaxDirections = 128;
        /// Empty when nothing takes the rest: it then goes straight out, as on the Mac.
        public readonly string Fallback;
        public readonly RoutingDirection[] Items;

        // Keep the running plan and the rank of closed lanes. The desktop sees
        // the switches requested by the operator, including both off together.
        internal volatile RoutingDirections Switches;
        internal RoutingDirections Visible { get { return Switches ?? this; } }

        internal RoutingDirection DisabledPersonal
        {
            get
            {
                if (Fallback != "c0de0000-0000-4000-8000-000000000013" && Fallback != "personal" && Fallback != "home")
                    return null;
                var row = Items.FirstOrDefault(d => d.Id == Fallback && !d.Enabled);
                return row != null && row.Profile.Length != 0 && row.Profile != Direct ? row : null;
            }
        }

        internal RoutingDirection DedicatedWork
        {
            get
            {
                var work = Items.FirstOrDefault();
                return work != null && work.Id != Fallback &&
                    (work.Id == "c0de0000-0000-4000-8000-000000000011" || work.Id == "work") &&
                    work.Profile.EndsWith(".ovpn", StringComparison.OrdinalIgnoreCase) &&
                    !Items.Any(d => d != work && d.Enabled &&
                        string.Equals(d.Profile, work.Profile, StringComparison.OrdinalIgnoreCase)) ? work : null;
            }
        }

        internal RoutingDirection DisabledWork { get { return Items.Length != 0 && !Items[0].Enabled ? DedicatedWork : null; } }

        // Compare both switches against the loaded plan, but only Personal
        // keeps a deny rule when building a plan with the switch off.
        internal RoutingDirections WithReservedLanes(bool includeWork)
        {
            var work = includeWork ? DisabledWork : null;
            var personal = DisabledPersonal;
            if (work == null && personal == null) return this;
            return new RoutingDirections(Fallback, Items.Select(d => d != work && d != personal ? d :
                new RoutingDirection(d.Id, d.Name, true, d.Profile, d.RuleText, d.BlockWhenDown)).ToArray());
        }

        public RoutingDirections(string fallback, RoutingDirection[] items)
        {
            Fallback = fallback ?? "";
            Items = items;
            // Windows and Slint use the same fixed roles (settings::legacy).
            // Normalize old settings before comparing plans, without rewriting the catalog.
            if (items.Length == 3)
            {
                var work = Array.Find(items, d => d.Id == "c0de0000-0000-4000-8000-000000000011");
                var direct = Array.Find(items, d => d.Id == "c0de0000-0000-4000-8000-000000000012");
                var personal = Array.Find(items, d => d.Id == "c0de0000-0000-4000-8000-000000000013");
                if (work != null && direct != null && personal != null)
                    Items = new[] { work, direct, personal };
            }
        }

        /// A new install starts with the Mac's directions, under the same fixed ids.
        public static RoutingDirections Default()
        {
            return FromCore(RoutingCore.Call("defaults", null));
        }

        public static RoutingDirections Parse(string[] fields, Func<string, string> resolveProfile)
        {
            bool version2 = fields.Length != 0 && fields[0].EndsWith(".v2", StringComparison.Ordinal);
            int width = version2 ? 6 : 5;
            if (fields.Length < 2 || (fields.Length - 2) % width != 0 ||
                (fields.Length - 2) / width > MaxDirections)
                throw Invalid();
            var items = new List<RoutingDirection>();
            var ids = new HashSet<string>(StringComparer.Ordinal);
            int ruleCount = 0;
            for (int i = 2; i < fields.Length; i += width)
            {
                string id = fields[i], name = fields[i + 1].Trim(), enabled = fields[i + 2], profile = fields[i + 3];
                if (id.Length == 0 || id.Length > 64 || !id.All(c => c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') ||
                    !ids.Add(id) || name.Length == 0 || name.Length > 128 || name.Any(char.IsControl) ||
                    (enabled != "1" && enabled != "0"))
                    throw Invalid();
                if (profile.Length != 0 && profile != Direct)
                    profile = resolveProfile(profile);
                string block = version2 ? fields[i + 4] : "1";
                if (block != "0" && block != "1")
                    throw Invalid();
                string text = fields[i + (version2 ? 5 : 4)];
                // The rest's direction applies no rules, so its kept list is not checked either.
                if (id != fields[1])
                {
                    var rules = DirectionRules.Parse(text, name);
                    ruleCount += rules.Count;
                    CheckRuleLimit(ruleCount);
                    text = rules.ToString();
                }
                items.Add(new RoutingDirection(id, name, enabled == "1", profile, text, block == "1"));
            }
            if (fields[1].Length != 0 && !ids.Contains(fields[1]))
                throw Invalid();
            return new RoutingDirections(fields[1], items.ToArray());
        }

        public string[] Fields(string command)
        {
            bool version2 = command.EndsWith(".v2", StringComparison.Ordinal);
            return new[] { command, Fallback }.Concat(Items.SelectMany(item =>
                version2
                    ? new[] { item.Id, item.Name, item.Enabled ? "1" : "0", item.Profile, item.BlockWhenDown ? "1" : "0", item.RuleText }
                    : new[] { item.Id, item.Name, item.Enabled ? "1" : "0", item.Profile, FirstDomain(item.RuleText) })).ToArray();
        }

        // The one-rule window of old reads only the first site. The rest's kept list is unchecked.
        private static string FirstDomain(string text)
        {
            try { return DirectionRules.Parse(text).Domains.FirstOrDefault() ?? ""; }
            catch (OpenVpnSessionException) { return ""; }
        }

        /// These directions as the user's draft is applied: names, the rules of each and their
        /// total are checked with the Mac's messages, and nothing changes on an error.
        public RoutingDirections Validated()
        {
            return FromCore(RoutingCore.Call("apply_draft", ToCore()));
        }

        public string ExportRoutes()
        {
            return (string)RoutingCore.Call("export_routes", ToCore());
        }

        public RoutingDirections ImportRoutes(string text)
        {
            return FromCore(RoutingCore.Call("import_routes", new { settings = ToCore(), text = text ?? "" }));
        }

        private static void CheckRuleLimit(int count)
        {
            if (count > DirectionRules.Limit)
                throw new OpenVpnSessionException("Разрешено не более " + DirectionRules.Limit + " правил");
        }

        // The core names a direction's exit as "direct", "unset" or {"vpn": profile}; Windows keeps
        // the profile, "direct" or an empty string.
        private object ToCore()
        {
            return new Dictionary<string, object>
            {
                { "fallback", Fallback.Length == 0 ? null : Fallback },
                { "directions", Items.Select(item => new Dictionary<string, object>
                    {
                        { "id", item.Id },
                        { "name", item.Name },
                        { "exit", item.Profile == Direct ? (object)"direct" : item.Profile.Length == 0
                            ? (object)"unset" : new Dictionary<string, object> { { "vpn", item.Profile } } },
                        { "enabled", item.Enabled },
                        { "block_when_down", item.BlockWhenDown },
                        { "rules", item.RuleText }
                    }).ToArray() }
            };
        }

        private static RoutingDirections FromCore(object value)
        {
            var settings = (Dictionary<string, object>)value;
            var items = ((object[])settings["directions"]).Cast<Dictionary<string, object>>().Select(item =>
            {
                var vpn = item["exit"] as Dictionary<string, object>;
                string profile = vpn != null ? (string)vpn["vpn"] : (string)item["exit"] == "direct" ? Direct : "";
                return new RoutingDirection((string)item["id"], (string)item["name"], (bool)item["enabled"], profile,
                    (string)item["rules"], (bool)item["block_when_down"]);
            }).ToArray();
            object fallback;
            settings.TryGetValue("fallback", out fallback);
            return new RoutingDirections(fallback as string, items);
        }

        public RoutingDirections Resolve(Func<string, string> resolveProfile)
        {
            return new RoutingDirections(Fallback, Items.Select(item => new RoutingDirection(item.Id, item.Name, item.Enabled,
                item.Enabled && item.Profile != Direct && item.Profile.Length != 0 ? resolveProfile(item.Profile) : item.Profile,
                item.RuleText, item.BlockWhenDown)).ToArray());
        }

        /// A direction that is on without a VPN, as AppModel.brokenDirections: the Mac saves it, but
        /// does not start with it, and blocks its sites if it turns up while running.
        public RoutingDirection Unassigned
        {
            get { return Items.FirstOrDefault(item => item.Enabled && item.Profile.Length == 0); }
        }

        public string FallbackProfile
        {
            get
            {
                var item = Items.FirstOrDefault(candidate => candidate.Enabled && candidate.Id == Fallback);
                return item == null ? Direct : item.Profile;
            }
        }

        // Only active ordered rules affect the engine. A profile edit is
        // signalled separately, even if the profile ID remains unchanged.
        internal bool SameMihomoPlan(RoutingDirections other)
        {
            if (other == null) return false;
            var before = Items.Where(d => d.Enabled).ToArray();
            var after = other.Items.Where(d => d.Enabled).ToArray();
            return before.Length == after.Length && before.Zip(after, (a, b) =>
                a.Id == b.Id && a.Profile == b.Profile && (a.Id == Fallback) == (b.Id == other.Fallback) &&
                (a.Id == Fallback || a.RuleText == b.RuleText)).All(same => same);
        }

        internal void UpdateLabels(RoutingDirections other)
        {
            var labels = other.Items.Where(d => d.Enabled).ToDictionary(d => d.Id, d => d.Name);
            foreach (var item in Items.Where(d => d.Enabled)) item.Name = labels[item.Id];
        }

        public IEnumerable<string> TunnelProfiles
        {
            get
            {
                return Items.Where(item => item.Enabled && item.Profile != Direct && item.Profile.Length != 0)
                    .Select(item => item.Profile).Distinct(StringComparer.OrdinalIgnoreCase);
            }
        }

        // A disabled native proxy is still loaded until this plan is retired.
        // Profile or subscription edits must invalidate its cached credentials.
        internal IEnumerable<string> LoadedProfiles
        {
            get
            {
                var visible = Visible;
                var personal = visible.DisabledPersonal;
                return personal == null ? visible.TunnelProfiles :
                    visible.TunnelProfiles.Concat(Items.Where(d => d.Enabled && d.Id == personal.Id).Select(d => d.Profile));
            }
        }

        public string Classify(string name)
        {
            var direction = new RoutingPolicy(this, profile => DirectionRules.Empty).ForName(name);
            return direction == null ? Direct : direction.Profile;
        }

        private static OpenVpnSessionException Invalid()
        {
            return new OpenVpnSessionException("Проверьте названия, VPN и направление для остального трафика.");
        }
    }

    internal enum DirectionHealth { Connecting, Guarded, Pending, Ready, DnsUnavailable, Blocked, DirectFallback, Failed, Recovering, Opening, OtherRules }
    internal enum RoutingHealth { Initial, Offline, Off, Starting, Connected, Partial, Disconnected, Stopping, Cleanup, Failed }

#if MIHOMO_TEST
    // Kept only until the user's explicit stop. No routes, adapter indices,
    // resolver sockets or permissions may move between network sessions.
    internal sealed class RoutingMemory
    {
        public readonly Dictionary<IPAddress, DnsAddressBinding> Sites = new Dictionary<IPAddress, DnsAddressBinding>();
        public readonly Dictionary<string, DirectionRules> Rules = new Dictionary<string, DirectionRules>(StringComparer.OrdinalIgnoreCase);
        private readonly Action<RoutingMemory> save;

        public RoutingMemory(Action<RoutingMemory> save = null) { this.save = save; }

        public void Save()
        {
            if (save != null) save(this);
        }
    }

    // A partial start retries missing tunnels in place. A pending endpoint route
    // restarts the session, but both paths spend the same startup budget.
    internal sealed class EndpointRetries
    {
        private int remaining = VpnEndpointPendingException.Retries;

        public bool TryTake()
        {
            if (remaining == 0) return false;
            remaining--;
            return true;
        }
    }

#endif
    internal sealed partial class RoutingUpdates
    {
        internal static bool OpeningDirections(IEnumerable<DirectionHealth> states)
        {
            return states.Contains(DirectionHealth.Opening) &&
                states.All(h => h == DirectionHealth.Opening || h == DirectionHealth.Ready);
        }

#if MIHOMO_TEST
        public readonly EndpointRetries EndpointRetries = new EndpointRetries();
#endif
        // A settings replacement and admission of a verified generation must
        // have a single order, just like BeginSession and EndSession.
        private volatile RoutingDirections current;
        internal void ApplyDirections(RoutingDirections next)
        {
            Action closeSelector = null;
            lock (sessionGate)
            {
                var previous = current.Visible;
                bool sameRules = previous.WithReservedLanes(true).SameMihomoPlan(next.WithReservedLanes(true));
                if (previous.SameMihomoPlan(next) && sameRules)
                {
                    previous.UpdateLabels(next);
                    return;
                }
                if (sameRules && !Stopping && GuardConfirmed && Session != null)
                {
                    try
                    {
                        if (!Session.SwitchDirections(current, next, out closeSelector)) Current = next;
                    }
                    catch (Exception error)
                    {
                        // The saved edit still applies. Withdraw the full publication
                        // if WFP cannot confirm the narrower one.
                        if (error is GuardReadbackException) GuardConfirmed = false;
                        Trace("WFP · не удалось переключить направление · " + RoutingJournal.Error(error));
                        Current = next;
                    }
                }
                else Current = next;
            }
            // A native proxy has no TAP grant. Confirm REJECT and retire its
            // TCP/UDP flows before returning, without holding sessionGate.
            if (closeSelector == null) return;
            try { closeSelector(); }
            catch (Exception error)
            {
                Current = next;
                Trace("Mihomo · не подтверждена блокировка направления · " + RoutingJournal.Error(error));
            }
        }

        public RoutingDirections Current
        {
            get { return current; }
            set
            {
                lock (sessionGate)
                {
                    if (current == value) return;
                    current = value;
                    // The worker may still be awaiting DNS for the old plan.
                    // Invalidate it here, before acknowledging the edit.
                    if (Session == null) return;
                    try { Session.CloseClients(); }
                    catch (OpenVpnSessionException error)
                    {
                        // The settings are already durable. The worker retries
                        // withdrawal on exit before starting another generation.
                        Trace(SplitRoutingSession.Unconfirmed + " · " + RoutingJournal.Error(error));
                    }
                }
            }
        }
        public volatile RoutingDirections Applied;
        internal volatile RoutingDirections ReportedSwitches;
        public readonly TaskCompletionSource<bool> InitialPolicy = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly DnsDiagnostics Diagnostics = new DnsDiagnostics();
        internal RoutingDns Dns;
        internal Task DnsReady = Task.FromResult(0);
        public DateTime? TraceFromUtc;
        public Action<string> Trace = delegate { };
        public Func<bool> ConfirmStartup = () => true;
        internal Func<bool> ConfirmWake = () => true;
        private int wakeCheck;
        internal void RequestWakeCheck() { Interlocked.Exchange(ref wakeCheck, 1); }
        internal bool TakeWakeCheck() { return Interlocked.Exchange(ref wakeCheck, 0) != 0; }
        public Action<string> Probe = delegate { };
        public volatile IReadOnlyDictionary<string, DirectionHealth> Health =
            new Dictionary<string, DirectionHealth>(StringComparer.Ordinal);
        public volatile bool Degraded;
        private volatile SplitRoutingSession currentSession;
        public SplitRoutingSession Session { get { return currentSession; } }
        private readonly object sessionGate = new object();
        public volatile bool Stopping;

        public void BeginSession(SplitRoutingSession session)
        {
            lock (sessionGate)
            {
                if (Stopping) throw new OperationCanceledException();
                // EndSession must close the handle even if installation fails.
                try { session.InstallProtection(deferDns: DeferDns); }
                finally { currentSession = session; }
            }
        }

        public void EndSession(bool stop = false)
        {
            lock (sessionGate)
            {
                // A failed endpoint lookup may start another attempt, but a
                // cancelled generation must never install filters again.
                if (stop) Stopping = true;
                if (Session == null) return;
                if (Dns != null) Dns.Detach();
                // Stop, network changes and the worker all take this path.
                // If a transaction fails, still close the dynamic handle.
                try { Session.CloseClients(); }
                catch (OpenVpnSessionException error)
                {
                    Trace("WFP · закрытие сеанса после ошибки отзыва · " + RoutingJournal.Error(error));
                }
                Session.RemoveProtection();
                var summary = Session.MihomoSummary();
                if (summary != null) Probe(summary + " · конец сеанса");
                currentSession = null;
            }
        }
#if MIHOMO_TEST
        public volatile IReadOnlyDictionary<string, XrayTunnel> XrayChecks =
            new Dictionary<string, XrayTunnel>(StringComparer.OrdinalIgnoreCase);
#endif
        public volatile IReadOnlyDictionary<string, DirectionRules> ServerRules =
            new Dictionary<string, DirectionRules>(StringComparer.OrdinalIgnoreCase);

        public RoutingUpdates(RoutingDirections current) { Current = current; }
    }

    internal delegate Task RunDirections(RoutingUpdates updates, CancellationToken stop, Action<string, string[]> showStatus);

#if MIHOMO_TEST
    internal sealed class TunnelPool<T>
    {
        private const int MaxInitialStarts = 4;
        private readonly EndpointRetries retries;
        private readonly Dictionary<string, T> items = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
        public IReadOnlyDictionary<string, T> Items { get { return items; } }

        public TunnelPool(EndpointRetries retries)
        {
            this.retries = retries;
        }

        public void Adopt(string profile, T tunnel) { items.Add(profile, tunnel); }

        public Task<bool> ApplyAsync(IEnumerable<string> profiles, Func<string, Task<T>> start, Func<T, Task> stop,
            ISet<string> changedProfiles = null, Func<Task> beforeDnsRetry = null)
        {
            return ApplyAsync(profiles, (profile, token) => start(profile), stop, changedProfiles, beforeDnsRetry,
                CancellationToken.None);
        }

        public async Task<bool> ApplyAsync(IEnumerable<string> profiles, Func<string, CancellationToken, Task<T>> start,
            Func<T, Task> stop, ISet<string> changedProfiles, Func<Task> beforeDnsRetry, CancellationToken token)
        {
            var desired = new HashSet<string>(profiles, items.Comparer);
            foreach (string profile in items.Keys.Where(profile => !desired.Contains(profile) ||
                changedProfiles != null && changedProfiles.Contains(profile)).ToArray())
            {
                await stop(items[profile]);
                items.Remove(profile);
            }
            while (true)
            {
                var failed = await StartMissingAsync(desired.Where(key => !items.ContainsKey(key)).ToArray(),
                    start, beforeDnsRetry == null ? 1 : MaxInitialStarts, token);
                if (failed == null) return true;
                // With no running tunnel the controller can still refresh the
                // entire network snapshot. Otherwise retry only missing profiles.
                if (items.Count == 0) throw failed;
                if (beforeDnsRetry == null || !retries.TryTake()) return false;
                await beforeDnsRetry();
            }
        }

        private async Task<VpnEndpointDnsException> StartMissingAsync(string[] missing,
            Func<string, CancellationToken, Task<T>> start, int limit, CancellationToken token)
        {
            int next = 0;
            var active = new Dictionary<string, Task<T>>(items.Comparer);
            var completed = new Dictionary<string, T>(items.Comparer);
            VpnEndpointDnsException failed = null;
            using (var batch = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                ExceptionDispatchInfo failure = null;
                try
                {
                    while (next < missing.Length || active.Count != 0)
                    {
                        // One producer reserves adapters and endpoints before the first await.
                        // Only engine waits overlap. Live edits keep their sequential semantics.
                        while (next < missing.Length && active.Count < limit && !active.Values.Any(task => task.IsCompleted))
                        {
                            token.ThrowIfCancellationRequested();
                            string key = missing[next++];
                            try { active.Add(key, start(key, batch.Token)); }
                            catch (VpnEndpointDnsException error) { failed = error; }
                        }
                        if (active.Count == 0) continue;
                        var done = await Task.WhenAny(active.Values);
                        var profile = active.First(pair => pair.Value == done).Key;
                        active.Remove(profile);
                        try { completed.Add(profile, await done); }
                        catch (VpnEndpointDnsException error) { failed = error; }
                    }
                }
                catch (Exception error)
                {
                    failure = ExceptionDispatchInfo.Capture(error);
                    batch.Cancel();
                }
                if (failure != null)
                {
                    // No retry or cleanup may race an engine that is still creating its adapter.
                    try { await Task.WhenAll(active.Values); }
                    catch { /* Preserve the original failure. All engines are owned by pendingCleanup. */ }
                }
                // Keep the original iteration order regardless of which adapter came up first.
                foreach (string profile in missing)
                {
                    T item;
                    if (completed.TryGetValue(profile, out item)) items.Add(profile, item);
                }
                if (failure != null) failure.Throw();
                return failed;
            }
        }
    }
#endif
}
