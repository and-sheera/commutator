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
        let port = 53
        let independent = true
        let live_routes: Bool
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

    public static func compile(_ lanes: [MihomoLane], physical: String, device: String,
                               generation: Int, probe: String, liveRoutes: Bool = false) throws -> Self {
        try CoreCall.run("mihomo_plan", Input(lanes: lanes, physical: physical, device: device,
                                               generation: generation, live_routes: liveRoutes, probe: probe), as: Self.self)
    }
}
extension RouterSettings {
    public func fixedOrder() -> Self {
        let ids = [LegacyIDs.work, LegacyIDs.direct, LegacyIDs.personal]
        guard directions.count == ids.count, Set(directions.map(\.id)) == Set(ids) else { return self }
        var copy = self
        copy.directions = ids.compactMap { id in directions.first { $0.id == id } }
        return copy
    }
}
#endif
