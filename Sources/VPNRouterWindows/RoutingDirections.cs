using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed class RoutingDirection
    {
        public readonly string Id, Name, Profile, Domain;
        public readonly bool Enabled;

        public RoutingDirection(string id, string name, bool enabled, string profile, string domain)
        {
            Id = id;
            Name = name;
            Enabled = enabled;
            Profile = profile;
            Domain = domain;
        }
    }

    internal sealed class RoutingDirections
    {
        public const string FileName = "directions.v1";
        public const string Direct = "direct";
        public const int MaxDirections = 128;
        private const int FieldsPerDirection = 5;
        public readonly string Fallback;
        public readonly RoutingDirection[] Items;

        public RoutingDirections(string fallback, RoutingDirection[] items)
        {
            Fallback = fallback;
            Items = items;
        }

        public static RoutingDirections Default()
        {
            return new RoutingDirections("personal", new[]
            {
                new RoutingDirection("work", "Работа", false, "", ""),
                new RoutingDirection("direct", "Напрямую", false, Direct, ""),
                new RoutingDirection("personal", "Личный", false, "", "")
            });
        }

        public static RoutingDirections Parse(string[] fields, Func<string, string> resolveProfile)
        {
            if (fields.Length < 2 || (fields.Length - 2) % FieldsPerDirection != 0 ||
                (fields.Length - 2) / FieldsPerDirection > MaxDirections)
                throw Invalid();
            var items = new List<RoutingDirection>();
            var ids = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 2; i < fields.Length; i += FieldsPerDirection)
            {
                string id = fields[i], name = fields[i + 1].Trim(), enabled = fields[i + 2], profile = fields[i + 3];
                if (id.Length == 0 || id.Length > 64 || !id.All(c => c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') ||
                    !ids.Add(id) || name.Length == 0 || name.Length > 128 || name.Any(char.IsControl) ||
                    (enabled != "1" && enabled != "0") || (enabled == "1" && profile.Length == 0))
                    throw Invalid();
                if (profile.Length != 0 && profile != Direct)
                    profile = resolveProfile(profile);
                items.Add(new RoutingDirection(id, name, enabled == "1", profile, DomainRules.Normalize(fields[i + 4])));
            }
            if (items.Count == 0 ? fields[1].Length != 0 : !ids.Contains(fields[1]))
                throw Invalid();
            return new RoutingDirections(fields[1], items.ToArray());
        }

        public string[] Fields(string command)
        {
            return new[] { command, Fallback }.Concat(Items.SelectMany(item =>
                new[] { item.Id, item.Name, item.Enabled ? "1" : "0", item.Profile, item.Domain })).ToArray();
        }

        public RoutingDirections Resolve(Func<string, string> resolveProfile)
        {
            return new RoutingDirections(Fallback, Items.Select(item => new RoutingDirection(item.Id, item.Name, item.Enabled,
                item.Enabled && item.Profile != Direct ? resolveProfile(item.Profile) : item.Profile, item.Domain)).ToArray());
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
            get { return Items.Where(item => item.Enabled && item.Profile != Direct).Select(item => item.Profile).Distinct(StringComparer.OrdinalIgnoreCase); }
        }

        public string Classify(string name)
        {
            foreach (var item in Items)
                if (item.Enabled && item.Id != Fallback && item.Domain.Length != 0 &&
                    (string.Equals(name, item.Domain, StringComparison.OrdinalIgnoreCase) ||
                     name.EndsWith("." + item.Domain, StringComparison.OrdinalIgnoreCase)))
                    return item.Profile;
            return FallbackProfile;
        }

        private static OpenVpnSessionException Invalid()
        {
            return new OpenVpnSessionException("Проверьте названия, VPN и направление для остального трафика.");
        }
    }

    internal sealed class RoutingUpdates
    {
        public volatile RoutingDirections Current;
        public readonly DnsDiagnostics Diagnostics = new DnsDiagnostics();

        public RoutingUpdates(RoutingDirections current)
        {
            Current = current;
        }
    }

    internal delegate Task RunDirections(RoutingUpdates updates, CancellationToken stop, Action<string, string[]> showStatus);

    internal sealed class TunnelPool<T>
    {
        private readonly Dictionary<string, T> items = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
        public IReadOnlyDictionary<string, T> Items { get { return items; } }

        public async Task ApplyAsync(IEnumerable<string> profiles, Func<string, Task<T>> start, Func<T, Task> stop)
        {
            var desired = new HashSet<string>(profiles, items.Comparer);
            foreach (string profile in items.Keys.Where(profile => !desired.Contains(profile)).ToArray())
            {
                await stop(items[profile]);
                items.Remove(profile);
            }
            foreach (string profile in desired)
            {
                if (items.ContainsKey(profile))
                    continue;
                var tunnel = await start(profile);
                items.Add(profile, tunnel);
            }
        }
    }
}
