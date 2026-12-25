import Foundation

public struct RuleSet: Sendable {
    public enum Match: Hashable, Sendable {
        /// A VPN server's own name: out through the network, whatever claims it.
        case endpoint
        case direction(UUID)
    }

    /// Rank is the route's place in the list: the lowest one matching wins,
    /// however much longer another route's match is.
    private let suffixes: Set<String>
    #if SINGBOX_NATIVE || MIHOMO_UNIFIED
    public let domainsByDirection: [UUID: [String]]
    private let localDomains: [String]

    public func isLocalDefault(_ name: String) -> Bool {
        guard classify(domain: name) == nil, let host = Self.normalizeDomain(name) else { return false }
        return localDomains.contains { host == $0 || host.hasSuffix("." + $0) }
    }
    #endif
    private let networks: [(cidr: CIDR, rank: Int)]
    private let order: [UUID]
    private let core: RoutingCore
    /// The VPN servers' own names. Direct even under a work suffix: the server
    /// pushes its domain, and a reconnect then looked its own name up through
    /// the very tunnel that was down.
    private let endpoints: Set<String>

    /// `lists` in priority order; the caller leaves out routes that are off.
    public init(lists: [(UUID, [RoutingRule])], endpoints: [String] = []) throws {
        guard lists.reduce(0, { $0 + $1.1.count }) <= 500 else {
            throw RouterErrorInfo(.invalidConfiguration, "Разрешено не более 500 правил")
        }
        var domains: [(String, Int)] = []
        var networks: [(CIDR, Int)] = []
        for (rank, list) in lists.enumerated() {
            // The core reads every rule, as for the window and for Windows: a site becomes its
            // ASCII form, an address or a network `address/prefix`.
            for rule in try RoutingDraft.parsed(list.1.filter(\.enabled).map(\.value).joined(separator: "\n")) {
                guard rule.kind != .domain else {
                    domains.append((rule.normalized, rank))
                    continue
                }
                guard let cidr = CIDR(rule.normalized) else {
                    throw RouterErrorInfo(.invalidConfiguration, "Некорректная сеть: \(rule.value)")
                }
                networks.append((cidr, rank))
            }
        }
        #if SINGBOX_NATIVE || MIHOMO_UNIFIED
        localDomains = try EngineLane.localDomains()
        domainsByDirection = Dictionary(grouping: domains, by: { lists[$0.1].0 })
            .mapValues { Set($0.map(\.0)).sorted() }
        #endif
        self.suffixes = Set(domains.map(\.0))
        self.networks = networks
        self.order = lists.map(\.0)
        self.core = RoutingCore(directionCount: lists.count, domains: domains, networks: networks)
        self.endpoints = Set(endpoints.compactMap(Self.normalizeDomain))
    }

    /// nil: no route claims it, so it goes wherever the rest goes.
    public func classify(domain raw: String) -> Match? {
        guard let domain = Self.normalizeDomain(raw) else { return nil }
        if endpoints.contains(domain) { return .endpoint }
        return core.domainRank(domain).map { .direction(order[$0]) }
    }

    public func classify(ip raw: String) -> UUID? {
        guard let address = IPAddress(raw) else { return nil }
        return core.addressRank(address).map { order[$0] }
    }

    /// Where a route stands in the list, for choosing between two that claim
    /// one address.
    public func rank(of direction: UUID) -> Int? { order.firstIndex(of: direction) }

    public var domainSuffixes: [String] {
        suffixes.union(endpoints).sorted()
    }

    public var explicitNetworks: [(CIDR, UUID)] { networks.map { ($0.cidr, order[$0.rank]) } }

    /// The lowercase ASCII form of a site name, as the core gives it; nil if it is not one.
    public static func normalizeDomain(_ raw: String) -> String? {
        try? CoreCall.run("normalize_domain", CoreCall.Text(text: raw), as: String.self)
    }

    public static func checkedHost(_ raw: String) -> String? {
        try? CheckedHost.read(raw, rules: []).host
    }
}

private struct CheckedHost: Decodable {
    let host: String
    let kind: RuleKind
    let existing: Int?

    static func read(_ host: String, rules: [RoutingRule]) throws -> CheckedHost {
        let text = rules.map(\.value).joined(separator: "\n")
        return try CoreCall.run("site_rule", ["host": host, "text": text], as: CheckedHost.self)
    }
}

extension Direction {
    public mutating func addCheckedHost(_ host: String) throws -> String {
        let rule = try CheckedHost.read(host, rules: rules)
        if let index = rule.existing {
            guard rules.indices.contains(index) else {
                throw RouterErrorInfo(.invalidConfiguration, "Не удалось определить правило направления.")
            }
            rules[index].enabled = true
        } else {
            rules.append(.init(kind: rule.kind, value: rule.host))
        }
        return rule.host
    }

    // The text editor carries no switches. Match duplicates in their old
    // order, even after inserting a neighbouring line.
    fileprivate var ruleSwitches: [String: [Bool]] {
        guard rules.contains(where: { !$0.enabled }) else { return [:] }
        return Dictionary(grouping: rules.reversed(), by: \.value).mapValues { $0.map(\.enabled) }
    }

    fileprivate mutating func restoreSwitches(_ switches: [String: [Bool]]) {
        guard !switches.isEmpty else { return }
        var remaining = switches
        for index in rules.indices {
            if let enabled = remaining[rules[index].value]?.popLast() {
                rules[index].enabled = enabled
            }
        }
    }

    public mutating func enableRule(_ value: String) {
        if let index = rules.firstIndex(where: { $0.value == value }) {
            rules[index].enabled = true
        }
    }
}

/// Only the window keeps the paused list. Keep the old simple-parked
/// representation whenever text alone can describe it.
public struct ParkedRules: Codable, Sendable {
    public private(set) var texts: [UUID: String] = [:]
    fileprivate var switches: [UUID: [String: [Bool]]] = [:]

    public init() {}

    private enum Keys: String, CodingKey { case texts, switches }

    public init(from decoder: Decoder) throws {
        if let old = try? [UUID: String](from: decoder) {
            texts = old
            return
        }
        let values = try decoder.container(keyedBy: Keys.self)
        texts = try values.decode([UUID: String].self, forKey: .texts)
        switches = try values.decode([UUID: [String: [Bool]]].self, forKey: .switches)
    }

    public func encode(to encoder: Encoder) throws {
        if switches.isEmpty { return try texts.encode(to: encoder) }
        var values = encoder.container(keyedBy: Keys.self)
        try values.encode(texts, forKey: .texts)
        try values.encode(switches, forKey: .switches)
    }

    public mutating func update(from draft: RoutingDraft, replacing settings: RouterSettings) {
        guard let id = draft.defaultDirection else { switches = [:]; return }
        texts[id] = draft.texts[id] ?? ""
        // Applying unrelated edits while the list is paused must keep its
        // switches, since the daemon no longer has the corresponding rules.
        guard id != settings.defaultDirection else { return }
        let flags = settings.directions.first(where: { $0.id == id })?.ruleSwitches ?? [:]
        switches = flags.isEmpty ? [:] : [id: flags]
    }
}

/// «Маршруты» as the user edits them, and the form they take on the clipboard.
/// Rules are text here; only «Применить» turns them into settings.
public struct RoutingDraft: Equatable, Sendable {
    /// Their `rules` stay empty: the text in `texts` is what counts.
    public var directions: [Direction]
    public var texts: [UUID: String]
    public var defaultDirection: UUID?

    public init(settings: RouterSettings) {
        directions = settings.directions.map { var direction = $0; direction.rules = []; return direction }
        texts = Dictionary(settings.directions.map { ($0.id, $0.rules.map(\.value).joined(separator: "\n")) }) { first, _ in first }
        defaultDirection = settings.defaultDirection
    }

    /// The draft the applied settings read back as: the list of the route that
    /// takes the rest is not in the settings (that route has no rules), so it
    /// comes from what the app kept aside, by that route's id. Marking a route
    /// for the rest and back again then loses nothing.
    public init(settings: RouterSettings, parked: [UUID: String]) {
        self.init(settings: settings)
        if let id = settings.defaultDirection { texts[id] = parked[id] ?? "" }
    }

    /// `settings` with these routes, as the core applies them, or an error naming
    /// the first problem — in which case nothing changes. The rest's route takes
    /// no rules: they would only reorder what it gets anyway, and the page does
    /// not show them.
    public func applied(to settings: RouterSettings, parked: ParkedRules = ParkedRules()) throws -> RouterSettings {
        var result = try RouterSettings(core: CoreCall.run("apply_draft", core(settings), as: CoreSettings.self))
        for index in result.directions.indices {
            let id = result.directions[index].id
            let switches = id == settings.defaultDirection ? parked.switches[id]
                : settings.directions.first(where: { $0.id == id })?.ruleSwitches
            result.directions[index].restoreSwitches(switches ?? [:])
        }
        return result
    }

    /// A link copied from the browser stands for its site:
    /// `https://cloudflare.com/cdn-cgi/trace` → `cloudflare.com`.
    public static func site(_ value: String) -> String {
        guard value.contains("://"), let host = URL(string: value)?.host(percentEncoded: false), !host.isEmpty else { return value }
        return host
    }

    /// Names and rules only: which VPN a route uses means nothing on another
    /// computer. The core refuses a line the import would misread.
    public func exported() throws -> String {
        try CoreCall.run("export_routes", core(RouterSettings(directions: [], defaultDirection: nil)), as: String.self)
    }

    private struct Import: Encodable {
        let settings: CoreSettings
        let text: String
    }

    /// This draft with an export's lists put in, by route name, as the core
    /// imports them. A route this Mac lacks is added off and without a VPN,
    /// until one is picked for it: run as "direct" it would send work sites out
    /// to the internet. Text that is not an export, or a list with a line that
    /// is not a rule, changes nothing and is the error.
    public func importing(_ text: String) throws -> RoutingDraft {
        let request = Import(settings: core(RouterSettings(directions: [], defaultDirection: nil)), text: text)
        return try RoutingDraft(core: CoreCall.run("import_routes", request, as: CoreSettings.self))
    }
}
