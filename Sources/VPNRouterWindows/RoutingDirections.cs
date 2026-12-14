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
        public readonly string Id, Name, Profile, RuleText;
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

        public RoutingDirections(string fallback, RoutingDirection[] items)
        {
            Fallback = fallback ?? "";
            Items = items;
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

        public IEnumerable<string> TunnelProfiles
        {
            get
            {
                return Items.Where(item => item.Enabled && item.Profile != Direct && item.Profile.Length != 0)
                    .Select(item => item.Profile).Distinct(StringComparer.OrdinalIgnoreCase);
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

    internal enum DirectionHealth { Connecting, Guarded, Pending, Ready, DnsUnavailable, Blocked, DirectFallback, Failed }
    internal enum RoutingHealth { Initial, Offline, Off, Starting, Connected, Partial, Disconnected, Stopping, Cleanup, Failed }

    // Kept only until the user's explicit stop. No routes, adapter indices,
    // resolver sockets or permissions may move between network sessions.
    internal sealed class RoutingMemory
    {
        public readonly Dictionary<IPAddress, DnsAddressBinding> Sites = new Dictionary<IPAddress, DnsAddressBinding>();
        public readonly Dictionary<string, DirectionRules> Rules = new Dictionary<string, DirectionRules>(StringComparer.OrdinalIgnoreCase);
#if FAKEIP
#if SINGBOX
        internal readonly RoutingCheckpoint.LeasePages[] Pages = {
            new RoutingCheckpoint.LeasePages(), new RoutingCheckpoint.LeasePages()
        };
        internal readonly System.Text.StringBuilder[] Leases = {
            new System.Text.StringBuilder("new"), new System.Text.StringBuilder("new")
        };
#else
        internal string Virtual4 = "new", Virtual6 = "new";
#endif
        internal bool CanCheckpoint { get { return save != null; } }
#endif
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

    internal sealed class RoutingUpdates
    {
        public readonly EndpointRetries EndpointRetries = new EndpointRetries();
        public volatile RoutingDirections Current;
        public volatile RoutingDirections Applied;
        public readonly TaskCompletionSource<bool> InitialPolicy = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly DnsDiagnostics Diagnostics = new DnsDiagnostics();
        internal RoutingDns Dns;
        internal TunnelHandoff Handoff = new TunnelHandoff();
        internal volatile bool KeepTunnels;
        internal Task DnsReady = Task.FromResult(0);
        public DateTime? TraceFromUtc;
        public Action<string> Trace = delegate { };
        public Func<bool> ConfirmStartup = () => true;
        public Action<string> Probe = delegate { };
        public volatile IReadOnlyDictionary<string, DirectionHealth> Health =
            new Dictionary<string, DirectionHealth>(StringComparer.Ordinal);
        public volatile bool Degraded;
        private volatile SplitRoutingSession currentSession;
        public SplitRoutingSession Session { get { return currentSession; } }
        private readonly object sessionGate = new object();
        private readonly RoutingMemory memory;
        public volatile bool Stopping;

        public void BeginSession(SplitRoutingSession session)
        {
            lock (sessionGate)
            {
                if (Stopping) throw new OperationCanceledException();
                // Publish only after importing the bindings. A failed install
                // still needs its filter handle closed by EndSession.
                try { session.InstallProtection(memory); }
                finally { currentSession = session; }
            }
        }

        internal bool ActivateDns(SplitRoutingSession session, RoutingDirections settings)
        {
            lock (sessionGate)
            {
                if (Stopping || Session != session || Current != settings) return false;
                if (!session.DnsPathsReady) throw new OpenVpnSessionException("Маршруты DNS не подтверждены.");
                int refused = Dns.Attach(session.Forwarder);
                Trace("Системный DNS · маршруты подтверждены, запросы разрешены · SERVFAIL до готовности=" + refused);
                return true;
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
                Session.RemoveProtection();
                currentSession = null;
            }
        }
        public volatile IReadOnlyDictionary<string, XrayTunnel> XrayChecks =
            new Dictionary<string, XrayTunnel>(StringComparer.OrdinalIgnoreCase);
        public volatile IReadOnlyDictionary<string, DirectionRules> ServerRules =
            new Dictionary<string, DirectionRules>(StringComparer.OrdinalIgnoreCase);

        public RoutingUpdates(RoutingDirections current, RoutingMemory memory)
        {
            Current = current;
            this.memory = memory;
        }
    }

    internal delegate Task RunDirections(RoutingUpdates updates, CancellationToken stop, Action<string, string[]> showStatus);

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
}
