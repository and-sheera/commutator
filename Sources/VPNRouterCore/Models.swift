import CryptoKit
import Foundation

/// The two kinds a profile file or pasted text can be; Xray arrives as links
/// through `XrayUpdate` instead.
public enum VPNKind: String, Codable, CaseIterable, Sendable {
    case openVPN
    case amneziaWG

    public var title: String { self == .openVPN ? "OpenVPN" : "AmneziaWG" }
}

/// The engine a pasted personal profile is for, so nobody has to pick a type
/// before adding one.
public enum ExitEngine: String, Codable, CaseIterable, Sendable {
    case amneziaWG, xray

    public var title: String { self == .amneziaWG ? "AmneziaWG" : "Xray" }

    /// Amnezia's vpn:// link and a WireGuard-style config are AmneziaWG,
    /// anything else is a share link or a subscription address.
    public init(profile text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        self = trimmed.lowercased().hasPrefix("vpn://") || trimmed.contains("[Interface]") ? .amneziaWG : .xray
    }
}

public enum TunnelPhase: String, Codable, Sendable {
    case disconnected, connecting, connected, reconnecting, error

    public var russianTitle: String {
        switch self {
        case .disconnected: "Не подключён"
        case .connecting: "Подключение"
        case .connected: "Подключён"
        case .reconnecting: "Переподключение"
        case .error: "Ошибка"
        }
    }

    /// Deleting the profile behind a tunnel that is up, coming up or
    /// recovering would pull the rug out from under a live connection.
    public var blocksDeletion: Bool { self == .connected || self == .connecting || self == .reconnecting }
}

public enum ProtectionState: String, Codable, Sendable {
    case off, starting, protected, degraded, error

    public var russianTitle: String {
        switch self {
        // Short: they share a line with a switch. And no "protection": the app
        // routes traffic, it is no antivirus.
        case .off: "Выключен"
        case .starting: "Подключается"
        case .protected: "Работает"
        case .degraded: "Работает частично"
        case .error: "Ошибка"
        }
    }

    /// Over the tunnels of the routes that are on; none means only routes
    /// without a VPN, which have nothing to be down.
    public static func evaluate(desiredEnabled: Bool, tunnels: [TunnelStatus]) -> Self {
        guard desiredEnabled else { return .off }
        if tunnels.allSatisfy({ $0.phase == .connected && $0.interfaceName != nil }) { return .protected }
        // One tunnel up while another is still on its first attempt is a
        // normal start: calling it «Работает частично» read as a failure.
        let phases = tunnels.map(\.phase)
        if phases.contains(.connecting), phases.allSatisfy({ $0 == .connecting || $0 == .connected }) { return .starting }
        return .degraded
    }
}

/// What an OpenVPN server sent at connect: its networks, its DNS and its
/// domains, shown on «Маршруты» so nobody retypes them as rules.
public struct PushedOptions: Codable, Equatable, Sendable {
    public var routes: [String]
    public var dns: [String]
    public var domains: [String]
    /// When the server last sent them: kept and shown after the VPN is off.
    public var receivedAt: Date?

    public init(routes: [String] = [], dns: [String] = [], domains: [String] = [], receivedAt: Date? = nil) {
        self.routes = routes
        self.dns = dns
        self.domains = domains
        self.receivedAt = receivedAt
    }
}

public struct TunnelStatus: Codable, Equatable, Sendable {
    public var phase: TunnelPhase
    public var interfaceName: String?
    public var message: String?
    public var changedAt: Date
    /// An address behind the tunnel for the app to ping, filled in by the daemon:
    /// the corporate DNS, for OpenVPN only.
    public var probeAddress: String?
    public var opening: Bool?
    /// Older daemons reported a separate per-tunnel wait for traffic after wake.
    public var confirmingAfterWake: Bool?

    public init(
        phase: TunnelPhase = .disconnected,
        interfaceName: String? = nil,
        message: String? = nil,
        changedAt: Date = Date()
    ) {
        self.phase = phase
        self.interfaceName = interfaceName
        self.message = message
        self.changedAt = changedAt
    }
}

/// A saved VPN as the app lists it on «VPN». Secrets stay in the daemon: the
/// password is only ever reported as there or not.
public struct ConnectionSummary: Codable, Equatable, Identifiable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case openVPN, amneziaWG, xray

        public var title: String {
            switch self {
            case .openVPN: "OpenVPN"
            case .amneziaWG: "AmneziaWG"
            case .xray: "Xray"
            }
        }
    }

    public var id: UUID
    public var kind: Kind
    public var title: String
    /// A non-secret second line: the server it dials.
    public var detail: String?
    /// A single, known protocol. Subscriptions with potentially mixed servers
    /// deliberately leave this empty.
    public var protocolTitle: String?
    /// OpenVPN: only a profile with `auth-user-pass` is ever asked for a login.
    public var needsLogin: Bool
    public var username: String?
    public var hasPassword: Bool
    /// OpenVPN: every server the profile names, and the one tried first.
    public var remotes: [OpenVPNRemote]?
    public var preferredRemote: OpenVPNRemote?
    /// OpenVPN: what its server last sent, and the `route` lines of the profile.
    public var pushed: PushedOptions?
    public var profileRoutes: [String]?
    public var xray: XraySummary?

    public init(
        id: UUID, kind: Kind, title: String, detail: String? = nil, protocolTitle: String? = nil,
        needsLogin: Bool = false, username: String? = nil, hasPassword: Bool = false,
        remotes: [OpenVPNRemote]? = nil, preferredRemote: OpenVPNRemote? = nil,
        pushed: PushedOptions? = nil, profileRoutes: [String]? = nil, xray: XraySummary? = nil
    ) {
        self.pushed = pushed
        self.profileRoutes = profileRoutes
        self.id = id
        self.kind = kind
        self.title = title
        self.detail = detail
        self.protocolTitle = protocolTitle
        self.needsLogin = needsLogin
        self.username = username
        self.hasPassword = hasPassword
        self.remotes = remotes
        self.preferredRemote = preferredRemote
        self.xray = xray
    }
}

public struct RouterStatus: Codable, Equatable, Sendable {
    /// A pending user command changes the switch immediately, while XPC
    /// can still report the last confirmed state to a simultaneous poll.
    public func desktopState(pending: Bool?) -> (phase: String, result: String?) {
        guard let pending, mihomoResult != nil else { return (protection.rawValue, mihomoResult) }
        if mihomoResult == "blocked" || protection == .error {
            return (protection.rawValue, mihomoResult)
        }
        return pending ? ("starting", "waiting") : ("stopping", "stopping")
    }

    public var mihomoResult: String?
    public var recoveringAfterSleep: Bool?
    /// PF is closed for sleep or the initial network check. Suppress transient notices only.
    public var checkingAfterWake: Bool?
    /// Present only on daemons that keep disabled routes in the Mihomo policy.
    public var fallbackBlocked: Bool?
    /// Dedicated OpenVPN is unavailable and its rules are absent from the live plan.
    public var workBypassed: Bool?
    public var appliedDirections: [UUID]?
    public var protection: ProtectionState
    /// The tunnel of each route that is on and has a VPN, by route id.
    public var tunnels: [UUID: TunnelStatus]
    public var desiredEnabled: Bool
    public var lastError: RouterErrorInfo?
    public var connections: [ConnectionSummary]

    public init(
        protection: ProtectionState = .off,
        tunnels: [UUID: TunnelStatus] = [:],
        desiredEnabled: Bool = false,
        lastError: RouterErrorInfo? = nil,
        connections: [ConnectionSummary] = []
    ) {
        self.protection = protection
        self.tunnels = tunnels
        self.desiredEnabled = desiredEnabled
        self.lastError = lastError
        self.connections = connections
    }
}

public enum RuleKind: String, Codable, CaseIterable, Sendable {
    case domain, ip, cidr
}

public struct RoutingRule: Identifiable, Codable, Hashable, Sendable {
    public var id: UUID
    public var kind: RuleKind
    public var value: String
    public var enabled: Bool

    public init(
        id: UUID = UUID(),
        kind: RuleKind,
        value: String,
        enabled: Bool = true
    ) {
        self.id = id
        self.kind = kind
        self.value = value
        self.enabled = enabled
    }
}

/// A subscription server, by what survives a refresh: its index does not.
public struct ServerChoice: Codable, Hashable, Sendable {
    public var name: String
    public var host: String
    /// Optional so a pick saved before they were kept still decodes; one
    /// without them matches the first server of that name and host.
    public var port: Int?
    public var protocolName: String?

    public init(name: String, host: String, port: Int? = nil, protocolName: String? = nil) {
        self.name = name
        self.host = host
        self.port = port
        self.protocolName = protocolName
    }

    public init(_ server: XraySummary.Server) {
        self.init(name: server.name, host: server.host ?? "", port: server.port, protocolName: server.protocolName)
    }

    /// One rule for the app and the daemon: a subscription may list servers
    /// that differ only by port or protocol.
    public func matches(name: String, host: String?, port: Int?, protocolName: String) -> Bool {
        name == self.name && (host ?? "") == self.host
            && (self.port == nil || port == self.port)
            && (self.protocolName == nil || protocolName == self.protocolName)
    }
}

/// A named list of sites and the VPN they go through. Routes are ordered: when
/// two claim the same site, the one higher on the list wins.
public struct Direction: Codable, Hashable, Identifiable, Sendable {
    public enum Path: Codable, Hashable, Sendable {
        /// No VPN: straight out through the network.
        case direct
        case vpn(UUID)
        /// Imported, or left by a deleted VPN. Never runs as "direct": that
        /// would send work sites out to the internet.
        case unset
    }

    public var id: UUID
    public var name: String
    public var path: Path
    /// A subscription's server; nil runs the one the subscription starts with.
    public var server: ServerChoice?
    public var rules: [RoutingRule]
    public var enabled: Bool
    /// The kill switch: while its VPN is down, blocked, or straight out until
    /// it is back.
    public var blockWhenDown: Bool

    public init(
        id: UUID = UUID(), name: String, path: Path, server: ServerChoice? = nil, rules: [RoutingRule] = [],
        enabled: Bool = true, blockWhenDown: Bool = true
    ) {
        self.id = id
        self.name = name
        self.path = path
        self.server = server
        self.rules = rules
        self.enabled = enabled
        self.blockWhenDown = blockWhenDown
    }

    public var connection: UUID? {
        if case .vpn(let id) = path { return id }
        return nil
    }
}

/// Fixed ids for what settings from before routes become, so the app and the
/// daemon, migrating each its own copy, arrive at the same routes.
public enum LegacyIDs {
    public static let openVPN = UUID(uuidString: "C0DE0000-0000-4000-8000-000000000001")!
    public static let amneziaWG = UUID(uuidString: "C0DE0000-0000-4000-8000-000000000002")!
    public static let xray = UUID(uuidString: "C0DE0000-0000-4000-8000-000000000003")!
    public static let work = UUID(uuidString: "C0DE0000-0000-4000-8000-000000000011")!
    public static let direct = UUID(uuidString: "C0DE0000-0000-4000-8000-000000000012")!
    public static let personal = UUID(uuidString: "C0DE0000-0000-4000-8000-000000000013")!
}

public struct RouterSettings: Codable, Equatable, Sendable {
    public var directions: [Direction]
    /// Takes what no rule claims. nil, or a route that is off, sends it
    /// straight out.
    public var defaultDirection: UUID?
    public var launchAtLogin: Bool

    /// Persist only the system's observed state, even if a separate XPC
    /// settings write succeeds after the login item operation has failed.
    public mutating func confirmLoginItem(requested: Bool, registered: Bool, needsApproval: Bool,
                                          failure: String? = nil) -> String? {
        launchAtLogin = registered
        if let failure { return "Автозапуск: \(failure)" }
        if requested && needsApproval {
            return "Разрешите автозапуск в настройках macOS и повторите включение."
        }
        return registered == requested ? nil : "macOS не подтвердила изменение автозапуска."
    }

    /// The «Трафик» tab records only when asked: nettop costs CPU for as long
    /// as it runs, and most days no one looks.
    public var watchTraffic: Bool
    /// What every subscription is fetched with; nil is ours.
    public var subscriptionUserAgent: String?

    /// A fresh install, as the core lays it out for both platforms: the same
    /// three routes settings from 1.0.7 become, so a newcomer starts where most
    /// end up. Work and personal wait, off, for a VPN: a route that is on yet
    /// cannot run would block «Включить». The personal one takes the rest; .ru
    /// and friends go direct.
    public init() { self = Self.fresh }

    // The core is linked in: a failure here is a build that cannot work at all.
    private static let fresh = try! RouterSettings(core: CoreCall.run("defaults", [String: String](), as: CoreSettings.self))

    public init(
        directions: [Direction],
        defaultDirection: UUID?,
        launchAtLogin: Bool = false,
        watchTraffic: Bool = false,
        subscriptionUserAgent: String? = nil
    ) {
        self.directions = directions
        self.defaultDirection = defaultDirection
        self.launchAtLogin = launchAtLogin
        self.watchTraffic = watchTraffic
        self.subscriptionUserAgent = subscriptionUserAgent
    }

    /// Routes whose VPN the daemon does not have wait, off, for another. Settings
    /// from 1.0.7 point work and personal at fixed ids whether or not that profile
    /// was ever saved: only the daemon knows, so this is how they carry over as they
    /// were — one VPN stays one, two stay two — instead of blocking «Включить».
    public func droppingMissing(live: Set<UUID>) -> RouterSettings {
        var result = self
        for index in result.directions.indices {
            guard let id = result.directions[index].connection, !live.contains(id) else { continue }
            result.directions[index].path = .unset
            result.directions[index].enabled = false
            result.directions[index].server = nil
        }
        return result
    }

    private enum CodingKeys: String, CodingKey {
        case directions, defaultDirection, launchAtLogin, watchTraffic, subscriptionUserAgent
    }

    /// Every form a Mac saved, from before routes on, read by the core as on
    /// Windows. Settings from before routes become work, direct and personal
    /// under LegacyIDs, in the order that keeps the old precedence.
    public init(from decoder: Decoder) throws {
        let saved = try SavedJSON(from: decoder)
        self = try RouterSettings(core: CoreCall.run("read_macos_settings", saved, as: CoreSettings.self))
    }

    public func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(directions, forKey: .directions)
        try values.encodeIfPresent(defaultDirection, forKey: .defaultDirection)
        try values.encode(launchAtLogin, forKey: .launchAtLogin)
        try values.encode(watchTraffic, forKey: .watchTraffic)
        try values.encodeIfPresent(subscriptionUserAgent, forKey: .subscriptionUserAgent)
    }

    /// The routes that are on, in their order.
    public var activeDirections: [Direction] { directions.filter(\.enabled) }

    /// What carries the rest, if a route that is on does.
    public var activeDefault: Direction? {
        let fallback = directions.firstIndex { $0.id == defaultDirection && $0.enabled }
        return RoutingCore.select(fallback: fallback).map { directions[$0] }
    }
}

public struct ProfilePayload: Codable, Sendable {
    public var kind: VPNKind
    public var configuration: String
    public var username: String?
    public var password: String?
    public var unsafeAuthorization: Data?
    /// Which saved VPN this is. One the daemon does not have yet is added under
    /// it: the app picks the id, so it knows it without asking.
    public var connection: UUID?

    public init(
        kind: VPNKind,
        configuration: String,
        username: String? = nil,
        password: String? = nil,
        unsafeAuthorization: Data? = nil,
        connection: UUID? = nil
    ) {
        self.kind = kind
        self.configuration = configuration
        self.username = username
        self.password = password
        self.unsafeAuthorization = unsafeAuthorization
        self.connection = connection
    }
}

/// A nil password means "keep the stored one": the app cannot show it, so an
/// empty field must never wipe it.
public struct CredentialsUpdate: Codable, Sendable {
    public var connection: UUID
    public var username: String?
    public var password: String?

    public init(connection: UUID, username: String?, password: String?) {
        self.connection = connection
        self.username = username
        self.password = password
    }
}

/// The OpenVPN server to try first; the rest follow in the profile's order.
public struct RemotePreference: Codable, Sendable {
    public var connection: UUID
    public var remote: OpenVPNRemote

    public init(connection: UUID, remote: OpenVPNRemote) {
        self.connection = connection
        self.remote = remote
    }
}

public enum RouterErrorCode: String, Codable, Sendable {
    case invalidConfiguration
    case authenticationRequired
    case unsafeProfileNeedsApproval
    case helperUnavailable
    case permissionDenied
    case conflictingVPN
    case dnsFailure
    case routingFailure
    case firewallFailure
    case tunnelFailure
    case missingTool
    case internalError
}

public struct RouterErrorInfo: Error, LocalizedError, Codable, Equatable, Sendable {
    public var code: RouterErrorCode
    public var message: String
    public var recoverable: Bool

    public init(_ code: RouterErrorCode, _ message: String, recoverable: Bool = false) {
        self.code = code
        self.message = message
        self.recoverable = recoverable
    }

    public var errorDescription: String? { message }
}

public enum VPNRouterVersion {
    public static let current = "1.1.2"

    /// Numeric per component: "1.0.10" is newer than "1.0.9". A leading "v"
    /// is the release tag's, not the version's.
    /// Up to four numbers, `v` allowed, compared as the core does on Windows:
    /// a preview tag is not a version an update may offer.
    public static func isNewer(_ candidate: String, than installed: String) -> Bool {
        struct Versions: Encodable { let candidate: String, installed: String }
        return (try? CoreCall.run("version_newer", Versions(candidate: candidate, installed: installed), as: Bool.self)) ?? false
    }
}

/// The release metadata alone cannot identify the bytes in the user's writable cache.
public struct ConfirmedUpdate: Codable, Sendable, Equatable {
    public let path: String
    private let sha256: Data

    public init(path: String, contents: Data) {
        self.path = path
        sha256 = Data(SHA256.hash(data: contents))
    }

    public func matches(_ contents: Data) -> Bool {
        sha256 == Data(SHA256.hash(data: contents))
    }
}

/// A release newer than the running copy, as GitHub's `releases/latest` names it.
public struct AppRelease: Codable, Sendable, Equatable {
    public var version: String
    public var notes: String
    public var packageURL: URL

    public init(version: String, notes: String, packageURL: URL) {
        self.version = version
        self.notes = notes
        self.packageURL = packageURL
    }

    public static let latestURL = URL(string: "https://api.github.com/repos/and-sheera/commutator/releases/latest")!

    /// Nil when the release is not newer or carries no package: a release
    /// published without its pkg has nothing to install yet.
    public static func parse(_ data: Data, installed: String) -> AppRelease? {
        struct Asset: Decodable { let name: String; let browser_download_url: URL }
        struct Latest: Decodable { let tag_name: String; let body: String?; let assets: [Asset] }
        guard let latest = try? JSONDecoder().decode(Latest.self, from: data),
              VPNRouterVersion.isNewer(latest.tag_name, than: installed),
              let package = latest.assets.first(where: { $0.name == "Commutator.pkg" })
        else { return nil }
        let version = latest.tag_name.hasPrefix("v") ? String(latest.tag_name.dropFirst()) : latest.tag_name
        return AppRelease(version: version, notes: latest.body ?? "", packageURL: package.browser_download_url)
    }
}

public struct EngineMonitor: Codable, Sendable {
    public struct Row: Codable, Sendable {
        public var name: String
        public var down = 0.0, up = 0.0
        public var active = 0, seen = 0, failed = 0
        public init(_ name: String) { self.name = name }
    }
    public struct Sample: Codable, Sendable {
        public let generation: String
        public let stamp: Int64
        public var valid = false
        public var down = 0.0, up = 0.0
        public var active = 0, unknown = 0
        public var lanes = [Row]()
        public init(generation: String, stamp: Int64) {
            self.generation = generation
            self.stamp = stamp
        }
    }
    public struct Problem: Codable, Sendable {
        public let lane: String, reason: String, time: String
        public var count: Int
        public init(lane: String, reason: String, time: String, count: Int) {
            self.lane = lane
            self.reason = reason
            self.time = time
            self.count = count
        }
    }
    public struct DNSIssue: Codable, Sendable {
        public let lane: String, reason: String
        public let count: Int, domains: Int, repeats: Int, unattributed: Int
        // Earlier daemons sent totals without the per-domain attempt counts.
        public let byDomain: String?
        private enum CodingKeys: String, CodingKey {
            case lane, reason, count, domains, repeats, unattributed
            case byDomain = "by_domain"
        }
        public init(lane: String, reason: String, count: Int, domains: Int, repeats: Int, unattributed: Int,
                    byDomain: String = "") {
            self.lane = lane
            self.reason = reason
            self.count = count
            self.domains = domains
            self.repeats = repeats
            self.unattributed = unattributed
            self.byDomain = byDomain
        }
    }
    public var sample: Sample
    public var listening = false
    public var problems = [Problem]()
    // Older daemons only send the problem rows.
    public var dnsIssues: [DNSIssue]?
    private enum CodingKeys: String, CodingKey {
        case sample, listening, problems
        case dnsIssues = "dns_issues"
    }
    public init(_ sample: Sample) { self.sample = sample }
}

public struct Diagnostics: Codable, Sendable {
    public var monitor: EngineMonitor?
    public var appVersion: String
    public var daemonVersion: String
    public var status: RouterStatus
    public var physicalInterface: String?

    public init(
        appVersion: String = VPNRouterVersion.current,
        daemonVersion: String = VPNRouterVersion.current,
        status: RouterStatus,
        physicalInterface: String? = nil
    ) {
        self.appVersion = appVersion
        self.daemonVersion = daemonVersion
        self.status = status
        self.physicalInterface = physicalInterface
    }
}

/// The native log combines daemon messages and the current dial snapshot.
/// A dial warning cannot by itself prove a DNS outage, even after many retries.
public enum LogSeverity: Sendable, Equatable {
    case information, success, warning, error

    public var title: String {
        switch self {
        case .information: "Событие"
        case .success: "Успех"
        case .warning: "Внимание"
        case .error: "Ошибка"
        }
    }

    public static func classify(_ line: String) -> Self {
        if line.contains(" · Подключения Mihomo · ") {
            if line.contains(" · DNS · NXDOMAIN · ") || line.contains(" · DNS · NODATA · ") {
                return .information
            }
            return .warning
        }
        if line.hasSuffix("[router] Mihomo · сбой DNS, направление закрыто")
            || line.hasSuffix("[router] OpenVPN · направление закрыто")
            || line.localizedCaseInsensitiveContains("ошибк") || line.contains("ERROR")
            || line.contains(" AUTH_FAILED") || line.contains(" не работает: ") {
            return .error
        }
        if line.hasSuffix("[router] Mihomo · DNS направления восстановлен")
            || line.hasSuffix("[router] OpenVPN · направление открыто")
            || line.contains("[router] Маршрутизация включена: ")
            || line.contains(",CONNECTED,SUCCESS") {
            return .success
        }
        if line.hasSuffix("[router] OpenVPN · ожидание обязательного DNS под защитой PF")
            || line.contains(" WARNING:") || line.contains(": повтор через ") {
            return .warning
        }
        return .information
    }
}

/// The log lines after the app's cursor, and the cursor to ask with next.
public struct LogChunk: Codable, Sendable {
    public var lines: [String]
    public var next: Int
    // A snapshot, not an addition to the cursor-based log.
    public var dialReport: [String]?

    public init(lines: [String], next: Int) {
        self.lines = lines
        self.next = next
    }
}

public enum IPCOperation: String, Codable, Sendable {
    case getStatus, replaceProfile, updateCredentials, updateRules, setEnabled, getDiagnostics, getLog, lookupNames, updateXray
    case getProfile, getTraffic
    /// Payload: the id of the saved VPN to forget.
    case deleteConnection
    /// Payload: a `RemotePreference`.
    case preferRemote
    /// Payload: the path of a downloaded Commutator.pkg.
    case installUpdate
    /// Payload: the app bundle's path, removed along with everything else.
    case uninstall
}

/// Asks for a stored profile's text, to edit it in the app. The authorization
/// is needed only where the daemon takes requests from unsigned clients.
public struct ProfileRequest: Codable, Sendable {
    public var connection: UUID
    public var authorization: Data?

    public init(connection: UUID, authorization: Data? = nil) {
        self.connection = connection
        self.authorization = authorization
    }
}

public struct IPCRequest: Codable, Sendable {
    public var operation: IPCOperation
    public var payload: Data?

    public init(_ operation: IPCOperation, payload: Data? = nil) {
        self.operation = operation
        self.payload = payload
    }

    /// Plain diagnostics and older clients never opt in to reading the engine's connections.
    public var requestsMonitor: Bool {
        guard operation == .getDiagnostics, let payload else { return false }
        return (try? IPCCodec.decoder.decode(Bool.self, from: payload)) == true
    }
}

public struct IPCResponse: Codable, Sendable {
    public var payload: Data?
    public var error: RouterErrorInfo?

    public init(payload: Data? = nil, error: RouterErrorInfo? = nil) {
        self.payload = payload
        self.error = error
    }
}

@objc public protocol VPNRouterDaemonXPC {
    func request(_ data: Data, withReply reply: @escaping (Data) -> Void)
}

public enum IPCCodec {
    public static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }()

    public static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()
}
