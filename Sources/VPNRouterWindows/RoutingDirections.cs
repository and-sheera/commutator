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
        private const string TransferHeader = "# Коммутатор: маршруты. Импорт — в разделе «Маршруты».";
        private static readonly char[] TransferNewlines = { '\n', '\r', '\v', '\f', '\u0085', '\u2028', '\u2029' };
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
                    (enabled != "1" && enabled != "0") || (enabled == "1" && profile.Length == 0))
                    throw Invalid();
                if (profile.Length != 0 && profile != Direct)
                    profile = resolveProfile(profile);
                string block = version2 ? fields[i + 4] : "1";
                if (block != "0" && block != "1")
                    throw Invalid();
                string text = version2 ? fields[i + 5] : DomainRules.Normalize(fields[i + 4]);
                var rules = DirectionRules.Parse(text);
                ruleCount += rules.Domains.Length + rules.Networks.Length;
                CheckRuleLimit(ruleCount);
                items.Add(new RoutingDirection(id, name, enabled == "1", profile, rules.ToString(), block == "1"));
            }
            if (items.Count == 0 ? fields[1].Length != 0 : !ids.Contains(fields[1]))
                throw Invalid();
            return new RoutingDirections(fields[1], items.ToArray());
        }

        public string[] Fields(string command)
        {
            bool version2 = command.EndsWith(".v2", StringComparison.Ordinal);
            return new[] { command, Fallback }.Concat(Items.SelectMany(item =>
                version2
                    ? new[] { item.Id, item.Name, item.Enabled ? "1" : "0", item.Profile, item.BlockWhenDown ? "1" : "0", item.RuleText }
                    : new[] { item.Id, item.Name, item.Enabled ? "1" : "0", item.Profile, DirectionRules.Parse(item.RuleText).Domains.FirstOrDefault() ?? "" })).ToArray();
        }

        public string ExportRoutes()
        {
            var lines = new List<string> { TransferHeader };
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in Items)
            {
                string name = item.Name.Trim();
                CheckTransferName(name);
                if (name != LegacyTransferName(name))
                    throw new OpenVpnSessionException("Переименуйте направление «" + name + "». Это название использовалось в старом формате маршрутов.");
                if (!names.Add(name))
                    throw DuplicateTransferName(name);
                lines.Add("[" + name + "]");
                foreach (string line in TransferLines(item.RuleText))
                {
                    if (line[0] == '#' || IsTransferSection(line))
                        throw new OpenVpnSessionException("«" + name + "»: исправьте строку «" + line + "» перед копированием.");
                    lines.Add(line);
                }
            }
            return string.Join("\n", lines) + "\n";
        }

        public RoutingDirections ImportRoutes(string text)
        {
            var imported = new List<RoutingDirection>(Items);
            string name = null;
            var rules = new List<string>();
            foreach (string line in TransferLines(text))
            {
                if (line[0] == '#')
                    continue;
                if (IsTransferSection(line))
                {
                    if (name != null)
                        ImportSection(imported, name, rules);
                    name = line.Substring(1, line.Length - 2).Trim();
                    CheckTransferName(name);
                    rules.Clear();
                }
                else if (name == null)
                    throw InvalidTransfer();
                else
                    rules.Add(line);
            }
            if (name == null)
                throw InvalidTransfer();
            ImportSection(imported, name, rules);
            int ruleCount = 0;
            // Count retained rules first so a new overflow points to a direction from the paste.
            foreach (var item in imported.OrderBy(item => !Items.Contains(item)))
            {
                DirectionRules parsed;
                // Pasting can coexist with unrelated edits that still need fixing before Apply.
                try { parsed = DirectionRules.Parse(item.RuleText); }
                catch (OpenVpnSessionException) { continue; }
                ruleCount += parsed.Domains.Length + parsed.Networks.Length;
                CheckRuleLimit(ruleCount, item.Name);
            }

            return new RoutingDirections(Items.Length == 0 ? imported[0].Id : Fallback, imported.ToArray());
        }

        private static void ImportSection(List<RoutingDirection> imported, string name, List<string> rules)
        {
            int index = FindTransferDirection(imported, name);
            string legacyName = LegacyTransferName(name);
            if (index < 0 && name != legacyName)
            {
                name = legacyName;
                index = FindTransferDirection(imported, name);
            }
            string text = string.Join("\n", rules);
            // Validate with the same parser as Apply, and keep the original spelling in the draft.
            DirectionRules.Parse(text, name);

            if (index >= 0)
            {
                var existing = imported[index];
                imported[index] = new RoutingDirection(existing.Id, existing.Name, existing.Enabled, existing.Profile, text, existing.BlockWhenDown);
                return;
            }
            if (imported.Count == MaxDirections)
                throw new OpenVpnSessionException("Разрешено не более " + MaxDirections + " направлений.");
            imported.Add(new RoutingDirection(Guid.NewGuid().ToString("N"), name, false, "", text));
        }

        private static int FindTransferDirection(List<RoutingDirection> imported, string name)
        {
            Predicate<RoutingDirection> matches = item => string.Equals(item.Name.Trim(), name, StringComparison.OrdinalIgnoreCase);
            int index = imported.FindIndex(matches);
            if (index >= 0 && imported.FindIndex(index + 1, matches) >= 0)
                throw DuplicateTransferName(name);
            return index;
        }

        private static bool IsTransferSection(string line)
        {
            return line.Length > 2 && line[0] == '[' && line[line.Length - 1] == ']';
        }

        private static void CheckRuleLimit(int count, string directionName = null)
        {
            if (count > DirectionRules.Limit)
            {
                string context = directionName == null ? "" : "«" + directionName + "»: ";
                throw new OpenVpnSessionException(context + "Разрешено не более " + DirectionRules.Limit + " правил.");
            }
        }

        private static IEnumerable<string> TransferLines(string text)
        {
            return text.Split(TransferNewlines).Select(line => line.Trim()).Where(line => line.Length != 0);
        }

        private static string LegacyTransferName(string name)
        {
            // Mac still accepts the two section names used before directions had titles.
            switch (name.ToLowerInvariant())
            {
                case "openvpn": return "Работа";
                case "direct": return "Напрямую";
                default: return name;
            }
        }

        private static void CheckTransferName(string name)
        {
            if (name.Length == 0 || name.Length > 128 || name.Any(char.IsControl) || name.IndexOfAny(TransferNewlines) >= 0)
                throw new OpenVpnSessionException("Для переноса маршрутов укажите название направления длиной от 1 до 128 символов в одной строке.");
        }

        private static OpenVpnSessionException InvalidTransfer()
        {
            return new OpenVpnSessionException("В буфере обмена нет маршрутов Коммутатора. Сначала скопируйте их кнопкой «Скопировать маршруты».");
        }

        private static OpenVpnSessionException DuplicateTransferName(string name)
        {
            return new OpenVpnSessionException("Название направления «" + name + "» повторяется.");
        }

        public RoutingDirections Resolve(Func<string, string> resolveProfile)
        {
            return new RoutingDirections(Fallback, Items.Select(item => new RoutingDirection(item.Id, item.Name, item.Enabled,
                item.Enabled && item.Profile != Direct ? resolveProfile(item.Profile) : item.Profile, item.RuleText, item.BlockWhenDown)).ToArray());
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
            var direction = new RoutingPolicy(this, profile => DirectionRules.Empty).ForName(name);
            return direction == null ? Direct : direction.Profile;
        }

        private static OpenVpnSessionException Invalid()
        {
            return new OpenVpnSessionException("Проверьте названия, VPN и направление для остального трафика.");
        }
    }

    internal sealed class RoutingUpdates
    {
        public volatile RoutingDirections Current;
        public volatile RoutingDirections Applied;
        public readonly DnsDiagnostics Diagnostics = new DnsDiagnostics();
        public volatile IReadOnlyDictionary<string, DirectionRules> ServerRules =
            new Dictionary<string, DirectionRules>(StringComparer.OrdinalIgnoreCase);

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

        public async Task ApplyAsync(IEnumerable<string> profiles, Func<string, Task<T>> start, Func<T, Task> stop,
            ISet<string> changedProfiles = null)
        {
            var desired = new HashSet<string>(profiles, items.Comparer);
            foreach (string profile in items.Keys.Where(profile => !desired.Contains(profile) ||
                changedProfiles != null && changedProfiles.Contains(profile)).ToArray())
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
