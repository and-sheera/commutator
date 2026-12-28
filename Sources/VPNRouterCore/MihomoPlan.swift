#if MIHOMO_UNIFIED
import Foundation

public struct MihomoLane: Encodable, Sendable {
    public var domains: [String]
    public var networks: [String]
    public var dns: [String]
    public var kind = "direct"
    public var source = ""
    public var adapter = ""
    public var pin: String?

    public init(domains: [String], networks: [String], dns: [String]) {
        self.domains = domains
        self.networks = networks
        self.dns = dns
    }
}

public struct MihomoCycle: Decodable, Sendable {
    public let next: Int
    public let wrapped: Bool
    public let marker: Bool

    private struct Step: Encodable {
        let capacity: Int
        let next: Int
        let wrapped: Bool
        let role: String
        let answer: Int?
    }

    public static func step(capacity: Int, next: Int, wrapped: Bool, role: String, answer: Int?) throws -> Self {
        let step = Step(capacity: capacity, next: next, wrapped: wrapped, role: role, answer: answer)
        return try CoreCall.run("mihomo_cycle", step, as: Self.self)
    }

    public static func markerQuery() throws -> Data {
        struct Query: Encodable { let name: String; let id: UInt16 }
        let query = Query(name: UUID().uuidString.lowercased() + ".slot.commutator.test", id: UInt16.random(in: .min ... .max))
        let encoded = try CoreCall.run("dns_query", query, as: String.self)
        guard let data = Data(base64Encoded: encoded) else { throw RouterErrorInfo(.dnsFailure, "Ошибка запроса FakeIP") }
        return data
    }
}

public struct MihomoPlan: Decodable, Sendable {
    public let config: String
    public let servers: [String]
    public let checks: [String]
    public let direct: Bool
    public let local: Bool
    public let exits: [String?]
    public let pool: String

    private struct Input: Encodable {
        let lanes: [MihomoLane]
        let physical: String
        let device: String
        let generation: Int
        let block: Int
        let legacy_order: Bool
        let stable_pool = true
        let port: UInt16
        let independent = true
        let live_routes: Bool
        let idle: Bool
        let probe: String
    }

    // Take the exit chosen by Rust. Shared profiles may be coalesced.
    public func gates(for lanes: [MihomoLane]) throws -> [String: String] {
        let invalid = RouterErrorInfo(.routingFailure, "Не подтверждены направления Mihomo")
        guard lanes.count == exits.count else { throw invalid }
        var result = [String: String]()
        for (lane, exit) in zip(lanes, exits) where lane.kind == "openvpn_adapter" {
            guard let exit, checks.contains(exit), result[lane.adapter].map({ $0 == exit }) ?? true else { throw invalid }
            result[lane.adapter] = exit
        }
        return result
    }

    public static func blocked(domains: [String] = [], networks: [String] = []) -> MihomoLane {
        var lane = MihomoLane(domains: domains, networks: networks, dns: [])
        lane.kind = "blocked"
        return lane
    }

    public static func compile(_ lanes: [MihomoLane], physical: String, device: String,
                               generation: Int, block: Int = 0, legacyOrder: Bool = false, port: UInt16 = 53,
                               probe: String, liveRoutes: Bool = false, idle: Bool = false) throws -> Self {
        try CoreCall.run("mihomo_plan", Input(lanes: lanes, physical: physical, device: device,
                                               generation: generation, block: block, legacy_order: legacyOrder, port: port,
                                               live_routes: liveRoutes, idle: idle, probe: probe), as: Self.self)
    }
}
extension RouterSettings {
    public var blocksPersonal: Bool {
        defaultDirection == LegacyIDs.personal && directions.contains {
            $0.id == LegacyIDs.personal && !$0.enabled && $0.connection != nil
        }
    }

    public func dedicatedWork(openVPN: Set<UUID>) -> Direction? {
        guard let work = directions.first, work.id == LegacyIDs.work, work.id != defaultDirection,
              let id = work.connection, openVPN.contains(id),
              !activeDirections.contains(where: { $0.id != work.id && $0.connection == id }) else { return nil }
        return work
    }

    /// Compare complete assignments, not just UUIDs. A profile/rule change needs a new plan.
    public func switches(from previous: Self, openVPN: Set<UUID>) -> [Direction]? {
        guard directions.count == previous.directions.count, defaultDirection == previous.defaultDirection else { return nil }
        var changes = [Direction]()
        for (row, old) in zip(directions, previous.directions) {
            var comparable = row
            comparable.enabled = old.enabled
            guard comparable == old else { return nil }
            if row.enabled == old.enabled { continue }
            if row.id == LegacyIDs.work {
                guard dedicatedWork(openVPN: openVPN) != nil, previous.dedicatedWork(openVPN: openVPN) != nil else { return nil }
            } else {
                guard row.id == LegacyIDs.personal, defaultDirection == row.id,
                      let profile = row.connection, !openVPN.contains(profile),
                      !directions.contains(where: { $0.id != row.id && $0.connection == profile }) else { return nil }
            }
            changes.append(row)
        }
        return changes
    }

    public func fixedOrder() -> Self {
        let ids = [LegacyIDs.work, LegacyIDs.direct, LegacyIDs.personal]
        guard directions.count == ids.count, Set(directions.map(\.id)) == Set(ids) else { return self }
        var copy = self
        copy.directions = ids.compactMap { id in directions.first { $0.id == id } }
        return copy
    }
}

extension RouterStatus {
    private var quietWakeTransition: Bool {
        checkingAfterWake == true || recoveringAfterSleep == true
    }

    /// An opening is not an outage. A removed outage is not a recovery.
    public func shouldNotify(after old: Self) -> Bool {
        guard protection != .starting, !quietWakeTransition else { return false }
        // PF may withdraw the entire session while individual tunnels
        // still report connected. This event is independent of lane loss.
        if mihomoResult == "blocked" {
            return old.mihomoResult != "blocked" || old.quietWakeTransition
        }
        if old.mihomoResult == "blocked", !old.quietWakeTransition {
            return true
        }
        let failed = Set(tunnels.filter { $0.value.phase != .connected && $0.value.opening != true && $0.value.confirmingAfterWake != true }.keys)
        let previous = Set(old.tunnels.filter { $0.value.phase != .connected && $0.value.opening != true && $0.value.confirmingAfterWake != true }.keys)
        if protection == .degraded {
            return !failed.isEmpty && (old.quietWakeTransition || !failed.isSubset(of: previous) ||
                old.protection != .degraded)
        }
        if protection == .protected && old.protection == .degraded {
            return !old.quietWakeTransition && previous.contains { tunnels[$0]?.phase == .connected }
        }
        return protection != old.protection
    }
}
#endif
