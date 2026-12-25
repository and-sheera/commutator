#if MIHOMO_UNIFIED
import Foundation
import VPNRouterCore

// No TCP listener. The Unix API has no token check, so its parent must
// be private to the system daemon. Never put profile data on a command line.
struct MihomoWorkRules: Equatable, Sendable {
    let domains: Set<String>
    let networks: Set<CIDR>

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
        let controller = try JSONEncoder().encode(["external-controller-unix": socket])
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
            }
            let metadata: Metadata?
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
    let laneNames: [String: String]
    let order: [String]
    let tunnelByLane: [String: String]
    let probe: String
    var monitor = MihomoCounters()
    var transport = [String: MihomoHistory]()
    var retryDNS = [String: Date]()
    var scheduledDNS = [String: UUID]()
    var closed = Set<String>()
    var paused = false
    var lastTick = Date()
    var lastControl = Date()
    var unavailable: Set<String> { Set(closed.compactMap { gates[$0] }).union(retryDNS.keys) }

    var allowedDNS: [String: [String]] {
        vpnDNS.filter { !closed.contains($0.key) }
    }

    // Only fixed classifications and generated lane identifiers leave the pipe.
    static func warning(_ text: String) -> (String, String, Bool)? {
        guard let range = text.range(of: #"\[(TCP|UDP)\] dial (guard-)?lane-[0-9]{1,3} "#, options: .regularExpression),
              let lane = text[range].range(of: #"lane-[0-9]+"#, options: .regularExpression),
              let error = text.range(of: " error: ", range: range.upperBound..<text.endIndex) else { return nil }
        let message = text[error.upperBound...].lowercased()
        let timeout = message.contains("timeout") || message.contains("deadline exceeded") || message.contains("timed out")
        let dns = message.contains("dns resolve failed") || message.contains("all dns requests failed") || message.hasPrefix("lookup ")
        let reason: String
        if message.contains("servfail") { reason = "DNS · ошибка сервера (SERVFAIL)" }
        else if message.contains("couldn't find ip") { reason = "DNS · нет IP-адреса" }
        else if timeout { reason = dns ? "DNS · тайм-аут" : "Нет ответа" }
        else { reason = dns ? "Сбой DNS" : "Не удалось подключиться" }
        return (String(text[lane]), reason, dns && timeout)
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

    mutating func failed(name: String, reason: String) {
        let key = name + "|" + reason
        problems[key] = .init(lane: name, reason: reason,
            time: Date().formatted(date: .omitted, time: .standard), count: (problems[key]?.count ?? 0) + 1)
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
        return monitor
    }
}
#endif
