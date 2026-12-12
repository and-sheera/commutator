import Foundation

/// Settings in the shared core's form, rules as text one a line. The core lays out a new
/// install, reads what any version saved, and checks, exports and imports routes for both
/// platforms; Swift keeps its own types for the rest of the app.
struct CoreSettings: Codable {
    enum Exit: Codable {
        case direct, unset, vpn(String)

        private enum Keys: String, CodingKey { case vpn }

        init(from decoder: Decoder) throws {
            if let word = try? decoder.singleValueContainer().decode(String.self) {
                switch word {
                case "direct": self = .direct; return
                case "unset": self = .unset; return
                default: break
                }
            }
            self = .vpn(try decoder.container(keyedBy: Keys.self).decode(String.self, forKey: .vpn))
        }

        func encode(to encoder: Encoder) throws {
            switch self {
            case .direct:
                var value = encoder.singleValueContainer()
                try value.encode("direct")
            case .unset:
                var value = encoder.singleValueContainer()
                try value.encode("unset")
            case .vpn(let id):
                var value = encoder.container(keyedBy: Keys.self)
                try value.encode(id, forKey: .vpn)
            }
        }
    }

    struct Route: Codable {
        var id: String
        var name: String
        var exit: Exit
        var enabled: Bool
        var blockWhenDown: Bool
        var rules: String
        var server: ServerChoice?

        // CoreCall reads replies with snake_case keys already converted; requests go out as the
        // core spells them.
        private enum Keys: String, CodingKey { case id, name, exit, enabled, blockWhenDown, rules, server }
        private enum WireKeys: String, CodingKey {
            case id, name, exit, enabled, blockWhenDown = "block_when_down", rules, server
        }

        init(_ direction: Direction, rules: String) {
            id = direction.id.uuidString.lowercased()
            name = direction.name
            switch direction.path {
            case .direct: exit = .direct
            case .unset: exit = .unset
            case .vpn(let id): exit = .vpn(id.uuidString.lowercased())
            }
            enabled = direction.enabled
            blockWhenDown = direction.blockWhenDown
            self.rules = rules
            server = direction.server
        }

        init(from decoder: Decoder) throws {
            let values = try decoder.container(keyedBy: Keys.self)
            id = try values.decode(String.self, forKey: .id)
            name = try values.decode(String.self, forKey: .name)
            exit = try values.decode(Exit.self, forKey: .exit)
            enabled = try values.decode(Bool.self, forKey: .enabled)
            blockWhenDown = try values.decode(Bool.self, forKey: .blockWhenDown)
            rules = try values.decode(String.self, forKey: .rules)
            server = try values.decodeIfPresent(ServerChoice.self, forKey: .server)
        }

        func encode(to encoder: Encoder) throws {
            var values = encoder.container(keyedBy: WireKeys.self)
            try values.encode(id, forKey: .id)
            try values.encode(name, forKey: .name)
            try values.encode(exit, forKey: .exit)
            try values.encode(enabled, forKey: .enabled)
            try values.encode(blockWhenDown, forKey: .blockWhenDown)
            try values.encode(rules, forKey: .rules)
            try values.encodeIfPresent(server, forKey: .server)
        }

        /// The direction without its rules: the caller decides what its list becomes.
        func direction() throws -> Direction {
            guard let id = UUID(uuidString: id) else { throw CoreSettings.failure }
            let path: Direction.Path
            switch exit {
            case .direct: path = .direct
            case .unset: path = .unset
            case .vpn(let connection):
                guard let connection = UUID(uuidString: connection) else { throw CoreSettings.failure }
                path = .vpn(connection)
            }
            return Direction(id: id, name: name, path: path, server: server, enabled: enabled, blockWhenDown: blockWhenDown)
        }
    }

    var directions: [Route]
    // Only read_macos_settings returns the original list when it contains
    // disabled entries. Drafts and clipboard operations still use plain text.
    struct SavedRule: Decodable {
        let value: String
        let enabled: Bool
    }
    var savedRules: [String: [SavedRule]] = [:]
    var fallback: String?
    var launchAtLogin: Bool
    var watchTraffic: Bool
    var subscriptionUserAgent: String?

    private enum Keys: String, CodingKey { case directions, savedRules, fallback, launchAtLogin, watchTraffic, subscriptionUserAgent }
    private enum WireKeys: String, CodingKey {
        case directions, fallback, launchAtLogin = "launch_at_login", watchTraffic = "watch_traffic"
        case subscriptionUserAgent = "subscription_user_agent"
    }

    static let failure = RouterErrorInfo(.invalidConfiguration, "Ядро Коммутатора не смогло выполнить действие.")

    /// `settings` with these directions and lists in place of its own.
    init(_ settings: RouterSettings, directions: [Direction], texts: (Direction) -> String, fallback: UUID?) {
        self.directions = directions.map { Route($0, rules: texts($0)) }
        self.fallback = fallback?.uuidString.lowercased()
        launchAtLogin = settings.launchAtLogin
        watchTraffic = settings.watchTraffic
        subscriptionUserAgent = settings.subscriptionUserAgent
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: Keys.self)
        directions = try values.decode([Route].self, forKey: .directions)
        savedRules = try values.decodeIfPresent([String: [SavedRule]].self, forKey: .savedRules) ?? [:]
        fallback = try values.decodeIfPresent(String.self, forKey: .fallback)
        launchAtLogin = try values.decode(Bool.self, forKey: .launchAtLogin)
        watchTraffic = try values.decode(Bool.self, forKey: .watchTraffic)
        subscriptionUserAgent = try values.decodeIfPresent(String.self, forKey: .subscriptionUserAgent)
    }

    func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: WireKeys.self)
        try values.encode(directions, forKey: .directions)
        try values.encodeIfPresent(fallback, forKey: .fallback)
        try values.encode(launchAtLogin, forKey: .launchAtLogin)
        try values.encode(watchTraffic, forKey: .watchTraffic)
        try values.encodeIfPresent(subscriptionUserAgent, forKey: .subscriptionUserAgent)
    }

    var fallbackID: UUID? { fallback.flatMap(UUID.init(uuidString:)) }
}

/// One rule as the core reads it.
struct CoreRule: Decodable {
    var kind: RuleKind
    var value: String
    /// The ASCII form of a site, or `address/prefix` of an address or a network.
    var normalized: String
}

/// Any JSON, kept as it came, to hand on to the core.
enum SavedJSON: Codable {
    case null
    case bool(Bool)
    case integer(Int64)
    case number(Double)
    case string(String)
    case array([SavedJSON])
    case object([String: SavedJSON])

    private struct Key: CodingKey {
        let stringValue: String
        init(stringValue: String) { self.stringValue = stringValue }
        var intValue: Int? { nil }
        init?(intValue: Int) { nil }
    }

    init(from decoder: Decoder) throws {
        if let value = try? decoder.singleValueContainer() {
            if value.decodeNil() { self = .null; return }
            if let flag = try? value.decode(Bool.self) { self = .bool(flag); return }
            if let number = try? value.decode(Int64.self) { self = .integer(number); return }
            if let number = try? value.decode(Double.self) { self = .number(number); return }
            if let text = try? value.decode(String.self) { self = .string(text); return }
        }
        if var items = try? decoder.unkeyedContainer() {
            var array: [SavedJSON] = []
            while !items.isAtEnd { array.append(try items.decode(SavedJSON.self)) }
            self = .array(array)
            return
        }
        let fields = try decoder.container(keyedBy: Key.self)
        var object: [String: SavedJSON] = [:]
        for key in fields.allKeys { object[key.stringValue] = try fields.decode(SavedJSON.self, forKey: key) }
        self = .object(object)
    }

    func encode(to encoder: Encoder) throws {
        switch self {
        case .null:
            var value = encoder.singleValueContainer()
            try value.encodeNil()
        case .bool(let flag):
            var value = encoder.singleValueContainer()
            try value.encode(flag)
        case .integer(let number):
            var value = encoder.singleValueContainer()
            try value.encode(number)
        case .number(let number):
            var value = encoder.singleValueContainer()
            try value.encode(number)
        case .string(let text):
            var value = encoder.singleValueContainer()
            try value.encode(text)
        case .array(let array):
            var items = encoder.unkeyedContainer()
            for item in array { try items.encode(item) }
        case .object(let object):
            var fields = encoder.container(keyedBy: Key.self)
            for (key, item) in object { try fields.encode(item, forKey: Key(stringValue: key)) }
        }
    }
}

extension RouterSettings {
    /// The core's settings as the app keeps them. The rest's direction takes no rules: its list
    /// is kept aside by the app (`simple-parked`), unchecked, and the core hands it back as is.
    init(core: CoreSettings) throws {
        let fallback = core.fallbackID
        self.init(
            directions: try core.directions.map { route in
                var direction = try route.direction()
                if direction.id != fallback {
                    direction.rules = RoutingDraft.rules(route.rules, of: direction.id, saved: core.savedRules[route.id])
                }
                return direction
            },
            defaultDirection: fallback,
            launchAtLogin: core.launchAtLogin,
            watchTraffic: core.watchTraffic,
            subscriptionUserAgent: core.subscriptionUserAgent
        )
    }
}

extension RoutingDraft {
    /// The draft as the core takes it.
    func core(_ settings: RouterSettings) -> CoreSettings {
        CoreSettings(settings, directions: directions, texts: { texts[$0.id] ?? "" }, fallback: defaultDirection)
    }

    /// The core's settings as a draft: every list, the rest's one too, as text.
    init(core: CoreSettings) throws {
        let routes = try core.directions.map { ($0, try $0.direction()) }
        self.init(settings: RouterSettings(directions: routes.map { $0.1 }, defaultDirection: core.fallbackID))
        texts = Dictionary(routes.map { ($0.1.id, $0.0.rules) }) { first, _ in first }
    }

    /// A list as the core reads it: one rule a line, links reduced to their sites.
    static func parsed(_ text: String) throws -> [CoreRule] {
        try CoreCall.run("parse_rules", CoreCall.Text(text: text), as: [CoreRule].self)
    }

    /// A direction's list as rules. A line the core refuses stays, as a site, so settings an
    /// older version saved still load, and applying the list names that line.
    static func rules(_ text: String, of direction: UUID, saved: [CoreSettings.SavedRule]? = nil) -> [RoutingRule] {
        var result: [RoutingRule] = []
        // A saved value can expand to several lines or none. Keep its switch
        // with that value and assign stable ids across the entire direction.
        for entry in saved ?? [.init(value: text, enabled: true)] {
            let parsed = (try? Self.parsed(entry.value)) ?? entry.value.components(separatedBy: .newlines).flatMap { line in
                (try? Self.parsed(line)) ?? [CoreRule(kind: .domain, value: line.trimmingCharacters(in: .whitespaces), normalized: "")]
            }
            for rule in parsed {
                result.append(.init(id: ruleID(direction, result.count), kind: rule.kind, value: rule.value, enabled: entry.enabled))
            }
        }
        return result
    }

    /// Rule ids that read back the same each time the settings are read: the core keeps lists as
    /// text. The flipped version bits keep them apart from any direction's or VPN's id.
    static func ruleID(_ direction: UUID, _ index: Int) -> UUID {
        var bytes = withUnsafeBytes(of: direction.uuid) { Array($0) }
        bytes[6] ^= 0x80
        withUnsafeBytes(of: UInt32(truncatingIfNeeded: index).bigEndian) { number in
            for (offset, byte) in number.enumerated() { bytes[12 + offset] ^= byte }
        }
        return bytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
    }
}
