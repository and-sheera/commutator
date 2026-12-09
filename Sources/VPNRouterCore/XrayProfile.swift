import Foundation

/// One server the Xray exit can use, as the daemon stores it. Its outbounds are
/// cleaned on the way in, so rendering never meets anything a subscription
/// could have smuggled into a root process.
public struct XrayServer: Codable, Equatable, Sendable {
    public var name: String
    public var protocolName: String
    public var host: String
    public var port: Int
    /// A JSON array: the proxy outbound first, then a fragmenting hop if it dials through one.
    public var outbounds: String
    /// A server a route picked that the subscription no longer lists: its last config is kept,
    /// so the route's tunnel is never swapped behind the user's back. Absent in older state.
    public var unavailable: Bool?
}

/// What the app shows about the Xray exit. The servers' secrets stay in the daemon.
public struct XraySummary: Codable, Equatable, Sendable {
    public struct Server: Codable, Equatable, Sendable {
        public var name: String
        public var protocolName: String
        /// Where the app pings. An address, not a secret; optional because a
        /// daemon from before they were sent reports neither.
        public var host: String?
        public var port: Int?
        /// Gone from the subscription, kept for the route that picked it.
        public var unavailable: Bool?

        public init(name: String, protocolName: String, host: String? = nil, port: Int? = nil, unavailable: Bool? = nil) {
            self.name = name
            self.protocolName = protocolName
            self.host = host
            self.port = port
            self.unavailable = unavailable
        }

        public var protocolTitle: String {
            ["vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks", "hysteria": "Hysteria2"][protocolName]
                ?? protocolName
        }
    }

    public var servers: [Server]
    public var selected: Int
    public var title: String?
    public var fromSubscription: Bool
    public var updatedAt: Date?
    public var usedBytes: Int64?
    public var totalBytes: Int64?
    public var expiresAt: Date?
    public var userAgent: String?
    /// The provider's own words and pages, from the subscription's headers.
    public var announce: String?
    public var supportURL: URL?
    public var webPageURL: URL?

    public init(
        servers: [Server], selected: Int, title: String?, fromSubscription: Bool,
        updatedAt: Date?, usedBytes: Int64?, totalBytes: Int64?, expiresAt: Date?, userAgent: String? = nil,
        announce: String? = nil, supportURL: URL? = nil, webPageURL: URL? = nil
    ) {
        self.servers = servers
        self.selected = selected
        self.title = title
        self.fromSubscription = fromSubscription
        self.updatedAt = updatedAt
        self.usedBytes = usedBytes
        self.totalBytes = totalBytes
        self.expiresAt = expiresAt
        self.userAgent = userAgent
        self.announce = announce
        self.supportURL = supportURL
        self.webPageURL = webPageURL
    }
}

/// A change to one Xray connection: share links or an https subscription URL
/// to put there, or a subscription refresh. An id nothing has yet adds it.
/// Which server runs is each route's choice, in `Direction.server`.
public struct XrayUpdate: Codable, Sendable {
    public var connection: UUID
    public var source: String?
    public var refresh: Bool

    public init(connection: UUID, source: String? = nil, refresh: Bool = false) {
        self.connection = connection
        self.source = source
        self.refresh = refresh
    }
}

/// A fetched subscription and what its headers say about it.
public struct XraySubscription: Sendable {
    public var servers: [XrayServer]
    public var title: String?
    public var usedBytes: Int64?
    public var totalBytes: Int64?
    public var expiresAt: Date?
    /// Seconds, from the hours in `profile-update-interval`.
    public var updateInterval: TimeInterval?
    /// Why the entries we cannot run were dropped; names protocols, never secrets.
    public var skipped: [String] = []
    public var announce: String?
    public var supportURL: URL?
    public var webPageURL: URL?
}

/// The loopback SOCKS door that only the health check knows the password to.
public struct XrayProbe: Sendable {
    public var port: Int
    public var user: String
    public var password: String

    public init(port: Int, user: String, password: String) {
        self.port = port
        self.user = user
        self.password = password
    }
}

/// The shared core reads share links, full Xray configs and subscriptions for both services
/// against one list of what a server may set (local/rust-desktop-shell №04): tuning that only
/// shapes the proxy's own traffic passes, the rest is dropped, and what would read files, bind
/// sockets or dial through another hop refuses the entry. This side renders what Xray runs.
public enum XrayProfileParser {
    private struct Entry: Decodable {
        let name: String
        let `protocol`: String
        let host: String
        let port: Int
        let outbounds: String
    }

    private struct Parsed: Decodable {
        let servers: [Entry]
        let skipped: [String]
    }

    private struct Fetched: Decodable {
        let servers: [Entry]
        let skipped: [String]
        let title: String?
        let announce: String?
        let supportUrl: String?
        let webPageUrl: String?
        let used: Int64?
        let total: Int64?
        let expires: Int64?
        let hours: Double?
    }

    private struct Response: Encodable {
        let body: String
        let headers: [String: String]
    }

    private struct Known: Encodable {
        let name: String
        let fingerprint: String
        let identity: String
    }

    private struct Refresh: Encodable {
        let previous: [Known]
        let current: [Known]
        let assigned: [Int]
    }

    private struct Matched: Decodable {
        let matches: [Int?]
        let retained: [Int]
    }

    /// The TUN's own address: 198.18/15 is set aside for benchmarking, so it
    /// collides with no LAN and no corporate range. One /30 per slot: two Xray
    /// tunnels up at once must not claim the same address.
    static func gateway(slot: Int) -> String {
        let base = 4 * (slot % 16_384)
        return "198.18.\(base / 256).\(base % 256 + 1)/30"
    }

    // MARK: - Input

    /// Share links one per line, as pasted or as a subscription sends them —
    /// plain or base64 — or a Happ-style JSON array of full Xray configs.
    public static func servers(from text: String) throws -> [XrayServer] {
        try CoreCall.run("parse_xray", CoreCall.Text(text: text), as: Parsed.self).servers.map(server)
    }

    /// A subscription's body with what its headers say: `profile-title`,
    /// `subscription-userinfo`, `profile-update-interval`, `announce`,
    /// `support-url` and `profile-web-page-url`, as Happ reads them.
    public static func subscription(body: String, headers: [String: String]) throws -> XraySubscription {
        let fetched = try CoreCall.run("xray_subscription", Response(body: body, headers: headers), as: Fetched.self)
        var result = XraySubscription(servers: fetched.servers.map(server), skipped: fetched.skipped)
        result.title = fetched.title
        result.announce = fetched.announce
        result.supportURL = fetched.supportUrl.flatMap(URL.init(string:))
        result.webPageURL = fetched.webPageUrl.flatMap(URL.init(string:))
        result.usedBytes = fetched.used
        result.totalBytes = fetched.total
        result.expiresAt = fetched.expires.map { Date(timeIntervalSince1970: TimeInterval($0)) }
        result.updateInterval = fetched.hours.map { $0 * 3600 }
        return result
    }

    /// Which servers of a refreshed list are the old ones, and which picked ones to keep with
    /// their last config. A route here picks a server by protocol, address, port and name, so
    /// that is what tells them apart; the rule itself is the core's, as on Windows.
    public static func refresh(
        previous: [XrayServer], current: [XrayServer], assigned: [Int]
    ) throws -> (matches: [Int?], retained: [Int]) {
        func known(_ server: XrayServer) -> Known {
            let identity = "\(server.protocolName)\n\(server.host)\n\(server.port)\n\(server.name)"
            return Known(name: server.name, fingerprint: identity, identity: identity)
        }
        let request = Refresh(previous: previous.map(known), current: current.map(known), assigned: assigned)
        let matched = try CoreCall.run("match_xray_servers", request, as: Matched.self)
        return (matched.matches, matched.retained)
    }

    public static let defaultUserAgent = "VPNRouter/\(VPNRouterVersion.current)"

    /// Providers answer a client they do not know with a placeholder server, so
    /// the user may name the one they expect. It has to fit one header line.
    public static func userAgent(_ text: String) throws -> String? {
        let value = text.trimmingCharacters(in: .whitespaces)
        guard value.count <= 256, value.unicodeScalars.allSatisfy({ (0x20...0x7E).contains($0.value) }) else {
            throw RouterErrorInfo(.invalidConfiguration, "User-Agent — одна строка латиницей, не длиннее 256 символов")
        }
        return value.isEmpty ? nil : value
    }

    public static func server(fromLink link: String) throws -> XrayServer {
        server(try CoreCall.run("parse_xray_link", CoreCall.Text(text: link), as: Entry.self))
    }

    private static func server(_ entry: Entry) -> XrayServer {
        XrayServer(name: entry.name, protocolName: entry.protocol, host: entry.host, port: entry.port, outbounds: entry.outbounds)
    }

    // MARK: - Output

    /// The whole config Xray runs with: our TUN, our probe door, their server.
    public static func configuration(for server: XrayServer, interface: String, physicalInterface: String, probe: XrayProbe, slot: Int = 0) throws -> String {
        guard let outbounds = try? JSONSerialization.jsonObject(with: Data(server.outbounds.utf8)) as? [[String: Any]], !outbounds.isEmpty else {
            throw RouterErrorInfo(.invalidConfiguration, "Запись сервера Xray повреждена: добавьте его заново")
        }
        let config: [String: Any] = [
            // "info", not "warning": a tunnel that connects but carries nothing
            // says so only at this level, and the log is the one place to see it.
            "log": ["loglevel": "info"],
            "inbounds": [
                [
                    "tag": "tun", "protocol": "tun",
                    // Every outbound leaves on the physical interface whatever the
                    // routes say, so the tunnel can never swallow its own server.
                    "settings": ["name": interface, "mtu": 1500, "gateway": [gateway(slot: slot)], "autoOutboundsInterface": physicalInterface] as [String: Any],
                ],
                [
                    "tag": "probe", "protocol": "socks", "listen": "127.0.0.1", "port": probe.port,
                    "settings": ["auth": "password", "accounts": [["user": probe.user, "pass": probe.password]], "udp": false] as [String: Any],
                ],
            ] as [[String: Any]],
            "outbounds": outbounds,
        ]
        return String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys, .prettyPrinted]), as: UTF8.self)
    }
}
