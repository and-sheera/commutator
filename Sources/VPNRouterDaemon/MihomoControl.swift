#if MIHOMO_UNIFIED
import Darwin
import Foundation
import VPNRouterCore

// No TCP listener. The Unix API has no token check, so its parent must
// be private to the system daemon. Never put profile data on a command line.
struct MihomoWorkRules: Equatable, Sendable {
    let domains: Set<String>
    let networks: Set<CIDR>

    static let empty = MihomoWorkRules()

    private init() {
        domains = []
        networks = []
    }

    init(_ lane: MihomoLane) throws {
        let invalid = RouterErrorInfo(.routingFailure, "Некорректные правила OpenVPN")
        guard lane.kind == "openvpn_adapter", lane.domains.count + lane.networks.count <= 1000 else { throw invalid }
        domains = try Set(lane.domains.map { value -> String in
            guard let name = RuleSet.normalizeDomain(value) else { throw invalid }
            return name
        })
        networks = try Set(lane.networks.map { value -> CIDR in
            guard let net = CIDR(value), net.address.family == .v4 else { throw invalid }
            return net
        })
    }

    func matches(_ host: String) -> Bool {
        let name = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return domains.contains { name == $0 || name.hasSuffix("." + $0) }
    }
}

struct MihomoControl: Sendable {
    let runner: CommandRunner
    let socket: String
    private static let failure = RouterErrorInfo(.routingFailure, "Mihomo не подтвердил состояние направления")

    static func create(runner: CommandRunner) throws -> Self {
        let root = "/var/db/com.vpnrouter/mihomo"
        let files = FileManager.default
        try files.createDirectory(atPath: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let attrs = try files.attributesOfItem(atPath: root)
        guard attrs[.type] as? FileAttributeType == .typeDirectory,
              attrs[.ownerAccountID] as? Int == 0 else { throw failure }
        try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root)
        return Self(runner: runner, socket: root + "/" + UUID().uuidString + ".sock")
    }

    func configuration(_ plan: MihomoPlan) throws -> Data {
        // Rust deliberately orders the resolver policy. Re-encoding a Dictionary
        // would move the Work provider behind lower-priority domain suffixes.
        guard plan.config.first == "{", plan.config.contains(#""external-controller":"""#),
              !plan.config.contains(#""external-controller-unix":"#),
              plan.config.contains(#""log-level":"silent""#) else { throw Self.failure }
        // Mihomo parses this JSON as YAML and rejects the JSON escape \/ in Unix paths.
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        let controller = try encoder.encode(["external-controller-unix": socket])
        var data = Data(controller.dropLast())
        data.append(44)
        data.append(contentsOf: plan.config.dropFirst().replacingOccurrences(
            of: #""log-level":"silent""#, with: #""log-level":"warning""#).utf8)
        return data
    }

    private func provider(_ name: String) -> URL {
        URL(fileURLWithPath: socket).deletingLastPathComponent().appendingPathComponent(name + ".txt")
    }

    func clearWorkRules() {
        for name in ["work-domains", "work-routes"] { try? FileManager.default.removeItem(at: provider(name)) }
    }

    func writeWorkRules(_ rules: MihomoWorkRules) throws {
        func write(_ name: String, _ values: [String]) throws {
            let text = (["# Commutator"] + values.sorted()).joined(separator: "\n") + "\n"
            try Data(text.utf8).write(to: provider(name), options: .atomic)
        }
        try write("work-domains", rules.domains.map { "+." + $0 })
        try write("work-routes", rules.networks.map(\.description))
    }

    private struct Providers: Decodable {
        struct Item: Decodable { let ruleCount: Int }
        let providers: [String: Item]
    }

    func verifyWorkRules(_ rules: MihomoWorkRules) throws {
        let loaded = try JSONDecoder().decode(Providers.self, from: request("providers/rules")).providers
        guard loaded["work-domains"]?.ruleCount == rules.domains.count,
              loaded["work-routes"]?.ruleCount == rules.networks.count else { throw Self.failure }
    }

    func replaceWorkRules(_ old: MihomoWorkRules, with next: MihomoWorkRules) throws {
        guard old != next else { return }
        try writeWorkRules(next)
        for name in ["work-domains", "work-routes"] {
            _ = try request("providers/rules/" + name, method: "PUT")
        }
        try verifyWorkRules(next)
        if old.domains != next.domains { _ = try request("cache/dns/flush", method: "POST") }
        // The coordinator holds PF closed during the switch. Retire only
        // connections whose assignment changed, including cached FakeIP names.
        let until = Date().addingTimeInterval(4)
        for flow in try flows().connections ?? [] {
            guard let meta = flow.metadata else { throw Self.failure }
            if meta.type == "Inner" { continue }
            let moved = [meta.destinationIP, meta.remoteDestination].compactMap { $0 }.contains { raw in
                guard let ip = IPAddress(raw) else { return false }
                return old.networks.contains { $0.contains(ip) } != next.networks.contains { $0.contains(ip) }
            }
            if moved || old.matches(meta.host ?? "") != next.matches(meta.host ?? "") {
                guard Date() < until else { throw Self.failure }
                _ = try request("connections/" + flow.id.uuidString.lowercased(), method: "DELETE")
            }
        }
    }

    private func request(_ path: String, method: String = "GET", target: String? = nil) throws -> Data {
        var args = ["-q", "--silent", "--fail", "--max-time", "2", "--noproxy", "*",
                    "--unix-socket", socket, "-X", method, "http://localhost/" + path]
        if let target {
            args += ["-H", "Content-Type: application/json", "--data", "{\"name\":\"\(target)\"}"]
        }
        let result = try runner.run("/usr/bin/curl", args)
        guard result.status == 0 else { throw Self.failure }
        return Data(result.stdout.utf8)
    }

    private struct Selection: Decodable { let now: String }
    struct Flows: Decodable {
        struct Flow: Decodable {
            struct Metadata: Decodable {
                let type: String?
                let host: String?
                let destinationIP: String?
                let remoteDestination: String?
                let network: String?
                let sourceIP: String?
                let sourcePort: Port?
                let destinationPort: Port?

                // Controller releases encode ports as numbers or decimal strings.
                struct Port: Decodable {
                    let value: UInt16?
                    init(from decoder: Decoder) throws {
                        let data = try decoder.singleValueContainer()
                        if let number = try? data.decode(UInt16.self) { value = number }
                        else { value = UInt16((try? data.decode(String.self)) ?? "") }
                    }
                }
            }
            let metadata: Metadata?
            let rule: String?
            let id: UUID
            let chains: [String]
            let download: Int64
            let upload: Int64
        }
        let connections: [Flow]?
    }

    func select(_ lane: String, open: Bool) throws {
        guard lane.range(of: "^lane-[0-9]{1,3}$", options: .regularExpression) != nil else { throw Self.failure }
        let path = "proxies/guard-" + lane
        let target = open ? lane : "REJECT"
        _ = try request(path, method: "PUT", target: target)
        try verify(lane, open: open)
    }

    func verify(_ lane: String, open: Bool) throws {
        let response = try request("proxies/guard-" + lane)
        let actual = try JSONDecoder().decode(Selection.self, from: response)
        guard actual.now == (open ? lane : "REJECT") else { throw Self.failure }
    }

    func closeAllFlows() throws {
        _ = try request("connections", method: "DELETE")
    }

    func flows() throws -> Flows {
        try JSONDecoder().decode(Flows.self, from: request("connections"))
    }

    func closeFlows(_ lanes: Set<String>) throws {
        let snapshot = try flows()
        let names = lanes.union(lanes.map { "guard-" + $0 })
        let limit = Date().addingTimeInterval(4)
        for flow in snapshot.connections ?? [] where !names.isDisjoint(with: flow.chains) {
            guard Date() < limit else { throw Self.failure }
            _ = try request("connections/" + flow.id.uuidString.lowercased(), method: "DELETE")
        }
    }
}

struct MihomoHistory {
    private var entries: [(Date, String)] = []
    private var previous: (UInt64, UInt64)?

    mutating func add(_ text: String, at now: Date = Date()) {
        entries.removeAll { now.timeIntervalSince($0.0) > 90 }
        if entries.count >= 128 { entries.removeFirst() }
        entries.append((now, text))
    }

    mutating func sample(_ incoming: UInt64, _ outgoing: UInt64, route: String, at now: Date = Date()) {
        var change = "начало"
        if let previous, incoming >= previous.0, outgoing >= previous.1,
           let last = entries.last, now.timeIntervalSince(last.0) < 10 {
            change = "\(incoming - previous.0)/\(outgoing - previous.1)"
        }
        previous = (incoming, outgoing)
        add(change + " " + route, at: now)
    }

    func describe(at now: Date = Date()) -> String {
        let values = entries.compactMap { stamp, text -> String? in
            let age = now.timeIntervalSince(stamp)
            return (0...90).contains(age) ? "-\(Int(age))с \(text)" : nil
        }
        return values.isEmpty ? "нет записей" : values.joined(separator: " | ")
    }
}

/// Time spent waiting for a manually restarted OpenVPN while the network is awake.
struct MihomoOpening {
    private var remaining: TimeInterval = 30
    private var since: TimeInterval?

    init(now: TimeInterval, paused: Bool) { since = paused ? nil : now }

    mutating func pause(at now: TimeInterval) {
        if let since { remaining -= max(0, now - since) }
        since = nil
    }

    mutating func resume(at now: TimeInterval) {
        if since == nil { since = now }
    }

    func pending(at now: TimeInterval) -> Bool {
        remaining > max(0, now - (since ?? now))
    }
}

/// Fast failures end a single attempt. Once the second TXT has started, either
/// answer can succeed until the common deadline. A stale round cannot settle a new one.
struct MihomoDNSRound {
    let token = UUID()
    private var inFlight = 1
    private var sentSecond = false

    mutating func startSecond() -> Bool {
        guard !sentSecond, inFlight == 1 else { return false }
        sentSecond = true
        inFlight += 1
        return true
    }

    mutating func receive(success: Bool, expired: Bool) -> Bool? {
        guard inFlight > 0 else { return nil }
        if expired || success {
            inFlight = 0
            return !expired
        }
        inFlight -= 1
        return inFlight == 0 ? false : nil
    }
}

// Match the exact ordered plan, including pushed networks and unavailable
// directions. Do not retain profile source, credentials or tracker history.
struct MihomoTrafficPolicy: Sendable {
    private struct Row: Sendable {
        let label: String
        let exit: String?
        var domains: Set<String>
        var networks: Set<CIDR>
    }
    private var rows = [Row]()
    private var labels = [String: String]()

    init() {}

    init(lanes: [MihomoLane], exits: [String?], names: [String]) {
        guard lanes.count == exits.count, lanes.count == names.count else { return }
        for (i, lane) in lanes.enumerated() {
            let exit = exits[i]
            let name = names[i]
            rows.append(Row(label: name, exit: exit,
                            domains: Set(lane.domains.map { $0.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) }),
                            networks: Set(lane.networks.compactMap { CIDR($0) })))
            guard let exit, exit != "REJECT" else { continue }
            if let previous = labels[exit], previous != name { labels[exit] = "Общий выход" }
            else { labels[exit] = name }
        }
    }

    mutating func updateWork(_ work: MihomoWorkRules) {
        guard !rows.isEmpty else { return }
        rows[0].domains = work.domains
        rows[0].networks = work.networks
    }

    func sample(_ snapshot: MihomoControl.Flows) -> [EngineFlow] {
        var result = [EngineFlow]()
        for flow in snapshot.connections ?? [] {
            guard let meta = flow.metadata, meta.type?.lowercased() == "tun",
                  let network = meta.network?.lowercased(), ["tcp", "udp"].contains(network),
                  let port = meta.destinationPort?.value, port > 0 else { continue }
            let host = meta.host.flatMap(RuleSet.normalizeDomain) ?? ""
            // remoteDestination can be the proxy itself. It is not evidence
            // of a match against a destination CIDR.
            let destination = meta.destinationIP ?? ""
            let target = IPAddress(destination).flatMap { ip -> IPAddress? in
                guard ip.family == .v4, !EngineFlow.isFake(destination),
                      let first = ip.bytes.first, first > 0, first < 224, first != 127 else { return nil }
                return ip
            }
            let expected = rows.first { row in
                row.domains.contains { host == $0 || host.hasSuffix("." + $0) } ||
                    target.map { ip in row.networks.contains { $0.contains(ip) } } == true
            } ?? rows.last
            let keys = Set(flow.chains.map { $0.hasPrefix("guard-") ? String($0.dropFirst(6)) : $0 }
                .filter { labels[$0] != nil })
            let actual = keys.count == 1 ? keys.first : nil
            let via = actual.flatMap { labels[$0] } ?? "Выход не подтверждён"
            var planned = expected?.label ?? ""
            if target == nil { planned = host.isEmpty ? "" : planned + " (только домен)" }
            let mismatch = target != nil && actual != nil && via != "Общий выход" &&
                !planned.isEmpty && expected?.exit != actual
            let rule: String
            switch flow.rule {
            case "DomainSuffix": rule = "Домен"
            case "IPCIDR": rule = "Сеть"
            case "Match": rule = "Остальной трафик"
            default: rule = "Правило движка"
            }
            var source = ""
            if let ip = meta.sourceIP, let local = meta.sourcePort?.value, local > 0 {
                source = "\(ip):\(local)"
            }
            result.append(EngineFlow(id: flow.id, network: network, source: source,
                                     address: target?.description ?? "", port: String(port), name: host,
                                     via: via, planned: planned, rule: rule, mismatch: mismatch))
            if result.count == 1000 { break }
        }
        return result
    }
}

struct MihomoSession {
    let control: MihomoControl
    let device: String
    let address: String
    let endpoints: [String]
    let dns: [String]
    let direct: Bool
    let vpnDNS: [String: [String]]
    let gates: [String: String]
    let checks: [String]
    var initialPush: [String: PushedOptions]
    var workRules: MihomoWorkRules? = nil
    // Keep the accepted PUSH while the two live rule providers are empty.
    var workBypassed = false
    var appliedWorkRules: MihomoWorkRules? { workBypassed ? .empty : workRules }
    var requiredWorkRules: MihomoWorkRules? {
        guard let workRules else { return nil }
        return unavailable.contains("lane-0") ? .empty : workRules
    }
    let laneNames: [String: String]
    let order: [String]
    let tunnelByLane: [String: String]
    let probe: String
    var engineEndpoints = Set<String>()
    var monitor = MihomoCounters()
    var trafficPolicy = MihomoTrafficPolicy()
    var transport = [String: MihomoHistory]()
    var retryDNS = [String: Date]()
    var scheduledDNS = [String: MihomoDNSRound]()
    var closed = Set<String>()
    var paused = false
    var needsNewPlan = false
    var lastTick = Date()
    var lastControl = Date()
    var disabled = Set<String>()
    var opening = [String: MihomoOpening]()
    var unavailable: Set<String> { Set(closed.compactMap { gates[$0] }).union(retryDNS.keys).union(disabled) }

    /// Only the summary gets a grace period. A closed direction stays blocked.
    func recoveringAfterWake(_ status: RouterStatus, elapsed: TimeInterval?, restarting: Set<UUID>) -> Bool {
        guard let elapsed, elapsed >= 0, elapsed < 30, status.protection == .degraded,
              !paused, !needsNewPlan, opening.isEmpty, retryDNS.isEmpty, !restarting.isEmpty else { return false }
        return status.tunnels.allSatisfy { id, tunnel in
            tunnel.phase == .connected || (tunnel.phase == .reconnecting && restarting.contains(id))
        }
    }

    enum PushAction { case wait, unchanged, updateWork, replace }

    func pushAction(_ id: String, device: String?, received: PushedOptions, connected: Bool) -> PushAction {
        guard connected, let device, let old = initialPush[id] else { return .wait }
        let gate = gates[device]
        let wasBound = gates.values.contains { tunnelByLane[$0] == id }
        if needsNewPlan || (wasBound && gate.flatMap({ tunnelByLane[$0] }) != id) ||
            old.dns != received.dns { return .replace }
        if Self.samePolicy(old, received) { return .unchanged }
        return gate == "lane-0" && workRules != nil ? .updateWork : .replace
    }

    // Match by tunnel, since reconnecting can change both utun and selector.
    func missingRequiredDNS(_ id: String, received: PushedOptions, fallback: [String]) -> Bool {
        gates.values.contains { tunnelByLane[$0] == id } &&
            !(received.dns + fallback).contains { IPAddress($0)?.family == .v4 }
    }

    var retryByTunnel: [String: Date] {
        var due = [String: Date]()
        for (lane, date) in retryDNS {
            if let id = tunnelByLane[lane] { due[id] = date }
        }
        return due
    }

    func acceptsDNS(_ lane: String) -> Bool {
        !paused && checks.contains(lane) && !disabled.contains(lane) &&
            !closed.contains(where: { gates[$0] == lane })
    }

    func pendingDNS(_ lane: String, token: UUID) -> Bool {
        scheduledDNS[lane]?.token == token && acceptsDNS(lane)
    }

    mutating func disable(_ lane: String) {
        disabled.insert(lane)
        scheduledDNS[lane] = nil
        retryDNS[lane] = nil
        for (device, target) in gates where target == lane { closed.insert(device) }
    }

    var allowedDNS: [String: [String]] {
        vpnDNS.filter { entry in
            guard let lane = gates[entry.key] else { return false }
            return !closed.contains(entry.key) && !disabled.contains(lane)
        }
    }

    struct DialWarning: Sendable {
        let lane: String
        let reason: String
        let check: Bool
        let tcp: Bool
        let fingerprint: Int?
    }

    // Neither the target nor the raw error may leave the pipe. Use the same
    // name across ports and protocols, only within this engine instance.
    private static func fingerprint(_ route: Substring, instance: UUID?) -> Int? {
        guard let arrow = route.range(of: " --> ", options: .backwards) else { return nil }
        let target = route[arrow.upperBound...]
        guard let colon = target.lastIndex(of: ":") else { return nil }
        let port = target[target.index(after: colon)...]
        guard !port.isEmpty, port.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        var host = target[..<colon]
        if host.last == "." { host.removeLast() }
        guard (1...253).contains(host.utf8.count), host.contains(where: \.isLetter),
              host.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == ".") })
        else { return nil }
        for label in host.split(separator: ".", omittingEmptySubsequences: false) {
            guard (1...63).contains(label.count), label.first != "-", label.last != "-" else { return nil }
        }
        var ipv4 = in_addr()
        guard inet_aton(String(host), &ipv4) == 0 else { return nil }
        var hasher = Hasher()
        hasher.combine(instance)
        hasher.combine(host.lowercased())
        return hasher.finalize()
    }

    static func warning(_ text: String, instance: UUID? = nil) -> DialWarning? {
        guard let range = text.range(of: #"\[(TCP|UDP)\] dial (guard-)?lane-[0-9]{1,3} "#, options: .regularExpression),
              let lane = text[range].range(of: #"lane-[0-9]+"#, options: .regularExpression),
              let error = text.range(of: " error: ", range: range.upperBound..<text.endIndex) else { return nil }
        let message = text[error.upperBound...].lowercased()
            .trimmingCharacters(in: CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\"")))
        let probeContext = message.contains("resolve failed") || message.contains("all dns requests failed") || message.hasPrefix("lookup ")
        let dns = probeContext || message.contains(": lookup ")
        let dnsContext = dns || message.contains("server failure: ")
        // A lookup target named "nxdomain" is not a DNS response code.
        let code = dnsContext ? (message.components(separatedBy: ": ").last ?? "") : message
        let timeout = message == "timeout" || message.hasPrefix("timeout ") || message.hasSuffix(" timeout") ||
            message.contains("deadline exceeded") || message.contains("timed out")
        let reason: String
        // New diagnostic categories must not start additional connectivity checks.
        var check = code == "servfail" && message.contains("server failure: servfail")
        if code == "servfail" { reason = "DNS · ошибка сервера (SERVFAIL)" }
        else if dnsContext && code == "refused" { reason = "DNS · запрос отклонён (REFUSED)" }
        else if code == "nxdomain" { reason = "DNS · NXDOMAIN" }
        else if code == "nodata" { reason = "DNS · NODATA" }
        else if code == "no such host" { reason = "DNS · имя не найдено" }
        else if message.contains("couldn't find ip") { reason = "DNS · нет IP-адреса" }
        else if message.contains("permission denied") || message.contains("operation not permitted") {
            reason = dns ? "DNS · доступ запрещён" : "Доступ запрещён"
        } else if timeout {
            reason = dns ? "DNS · тайм-аут" : "Нет ответа"
            check = probeContext
        } else if message.contains("connection refused") || message == "refused" {
            reason = dns ? "DNS · соединение отклонено" : "Соединение отклонено"
        } else { reason = dns ? "DNS · причина не уточнена" : "Не удалось подключиться" }
        let target = reason.hasPrefix("DNS · ") ? fingerprint(text[range.upperBound..<error.lowerBound], instance: instance) : nil
        return DialWarning(lane: String(text[lane]), reason: reason, check: check,
                           tcp: text[range].hasPrefix("[TCP]"), fingerprint: target)
    }

    static func dnsChange(_ old: [String], _ new: [String]) -> String {
        let result = old == new ? "адреса не изменились" : Set(old) == Set(new) ? "изменился только порядок" : "адреса изменились"
        return "OpenVPN · DNS от сервера · \(result) · количество=\(old.count)→\(new.count)"
    }

    static func samePolicy(_ a: PushedOptions, _ b: PushedOptions) -> Bool {
        Set(a.domains) == Set(b.domains) && Set(a.routes) == Set(b.routes) && a.dns == b.dns
    }
}

struct MihomoCounters {
    private let generation = UUID().uuidString
    private var previous = [UUID: MihomoControl.Flows.Flow]()
    private var last: Date?
    private var seen = [String: Int]()
    private var problems = [String: EngineMonitor.Problem]()
    private var dnsGroups = [DNSGroup]()

    private struct DNSGroup {
        struct Domain {
            let number: Int
            var attempts = 1
        }

        let lane: String
        let reason: String
        let first: Date
        var last: Date
        var tcp = 0, udp = 0, repeats = 0
        var domains = [Int: Domain]()
        var frequent = [Domain]()
        var unattributed: Int { tcp + udp - domains.count - repeats }
        var byDomain: String {
            frequent.map { "\($0.number):\($0.attempts)" }.joined(separator: ",")
        }

        mutating func record(_ warning: MihomoSession.DialWarning, at now: Date) {
            last = now
            if warning.tcp { tcp += 1 } else { udp += 1 }
            guard let token = warning.fingerprint else { return }
            guard var domain = domains[token] else {
                if domains.count < 1024 { domains[token] = Domain(number: domains.count + 1) }
                return
            }
            repeats += 1
            domain.attempts += 1
            domains[token] = domain
            // Only this domain can move up. Avoid sorting all names on every
            // monitor poll. Ordinals are local to this lane and reason.
            frequent.removeAll { $0.number == domain.number }
            let index = frequent.firstIndex {
                $0.attempts < domain.attempts || ($0.attempts == domain.attempts && $0.number > domain.number)
            } ?? frequent.count
            guard index < 8 else { return }
            frequent.insert(domain, at: index)
            if frequent.count > 8 { frequent.removeLast() }
        }
    }

    mutating func failed(name: String, warning: MihomoSession.DialWarning, now: Date = Date()) {
        let key = name + "|" + warning.reason
        problems[key] = .init(lane: name, reason: warning.reason,
            time: now.formatted(date: .omitted, time: .standard), count: (problems[key]?.count ?? 0) + 1)
        guard warning.reason.hasPrefix("DNS · ") else { return }
        let index = dnsGroups.firstIndex { $0.lane == warning.lane && $0.reason == warning.reason }
        var group = index.map { dnsGroups.remove(at: $0) }
            ?? DNSGroup(lane: warning.lane, reason: warning.reason, first: now, last: now)
        group.record(warning, at: now)
        dnsGroups.insert(group, at: 0)
        if dnsGroups.count > 24 { dnsGroups.removeLast() }
    }

    func dialReport(session: Int) -> [String] {
        guard !dnsGroups.isEmpty else { return [] }
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.timeZone = .gmt
        clock.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS' UTC'"
        return dnsGroups.map { group in
            let prefix = "\(clock.string(from: group.last)) Сеанс \(session) · Подключения Mihomo · \(group.lane) · \(group.reason)"
            let totals = " · предупреждений TCP=\(group.tcp) UDP=\(group.udp) · первое=\(clock.string(from: group.first))"
            let counts = " · доменов=\(group.domains.count) · повторов=\(group.repeats) · неучтено=\(group.unattributed)"
            let byDomain = group.byDomain
            return prefix + totals + counts + (byDomain.isEmpty ? "" : " · по-доменам=\(byDomain)")
        }
    }

    mutating func sample(_ snapshot: MihomoControl.Flows, names: [String: String], order: [String],
                         now: Date = Date()) -> EngineMonitor {
        var result = EngineMonitor.Sample(generation: generation, stamp: Int64(now.timeIntervalSince1970 * 1000))
        let elapsed = last.map { now.timeIntervalSince($0) } ?? 0
        result.valid = elapsed > 0 && elapsed < 10
        var rows = [String: EngineMonitor.Row]()
        var next = [UUID: MihomoControl.Flows.Flow]()
        for flow in snapshot.connections ?? [] {
            result.active += 1
            guard let name = flow.chains.compactMap({ names[$0] }).first else { result.unknown += 1; continue }
            let old = previous[flow.id]
            if old == nil { seen[name, default: 0] += 1 }
            next[flow.id] = flow
            var row = rows[name] ?? .init(name)
            row.active += 1
            if result.valid {
                let down = max(0, Double(flow.download) - Double(old?.download ?? 0)) / elapsed
                let up = max(0, Double(flow.upload) - Double(old?.upload ?? 0)) / elapsed
                row.down += down
                row.up += up
                result.down += down
                result.up += up
            }
            rows[name] = row
        }
        for name in order {
            var row = rows[name] ?? .init(name)
            row.seen = seen[name] ?? 0
            row.failed = problems.values.filter { $0.lane == name }.reduce(0) { $0 + $1.count }
            result.lanes.append(row)
        }
        previous = next
        last = now
        var monitor = EngineMonitor(result)
        monitor.listening = !problems.isEmpty
        monitor.problems = problems.values.sorted { $0.time > $1.time }
        monitor.dnsIssues = dnsGroups.compactMap { group in
            guard let name = names[group.lane] else { return nil }
            return EngineMonitor.DNSIssue(lane: name, reason: group.reason, count: group.tcp + group.udp,
                                          domains: group.domains.count, repeats: group.repeats, unattributed: group.unattributed,
                                          byDomain: group.byDomain)
        }
        return monitor
    }
}
#endif
