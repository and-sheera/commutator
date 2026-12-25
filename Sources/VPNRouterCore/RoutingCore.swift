import Foundation
import RoutingCoreABI

/// The Rust handle is populated during initialization and read concurrently by the DNS proxy and daemon.
final class RoutingCore: @unchecked Sendable {
    private let policy: OpaquePointer

    init(directionCount: Int, domains: [(suffix: String, rank: Int)], networks: [(cidr: CIDR, rank: Int)]) {
        policy = commutator_policy_new(Int32(directionCount), -1)!
        for (domain, rank) in domains {
            Array(domain.utf8).withUnsafeBufferPointer {
                commutator_policy_add_domain(policy, Int32(rank), $0.baseAddress, UInt32($0.count))
            }
        }
        for (network, rank) in networks {
            let (family, high, low) = Self.addressParts(network.address)
            commutator_policy_add_network(policy, Int32(rank), family, high, low, UInt32(network.prefixLength))
        }
    }

    deinit { commutator_policy_free(policy) }

    func domainRank(_ domain: String) -> Int? {
        let rank = Array(domain.utf8).withUnsafeBufferPointer {
            commutator_policy_match_domain(policy, $0.baseAddress, UInt32($0.count))
        }
        return rank < 0 ? nil : Int(rank)
    }

    func addressRank(_ address: IPAddress) -> Int? {
        let (family, high, low) = Self.addressParts(address)
        let rank = commutator_policy_match_address(policy, family, high, low, -1)
        return rank < 0 ? nil : Int(rank)
    }

    static func select(matched: Int? = nil, fallback: Int?) -> Int? {
        let rank = commutator_select_direction(Int32(matched ?? -1), Int32(fallback ?? -1))
        return rank < 0 ? nil : Int(rank)
    }

    fileprivate static func addressParts(_ address: IPAddress) -> (UInt32, UInt64, UInt64) {
        func number(_ bytes: ArraySlice<UInt8>) -> UInt64 {
            bytes.reduce(0) { ($0 << 8) | UInt64($1) }
        }
        if address.family == .v4 { return (4, 0, number(address.bytes[...])) }
        return (6, number(address.bytes.prefix(8)), number(address.bytes.suffix(8)))
    }
}

/// A single route calculation records which networks the earlier lanes already cover.
public final class RoutingNetworkClaims {
    private let claims = commutator_network_claims_new()!

    public init() {}

    deinit { commutator_network_claims_free(claims) }

    @discardableResult
    public func claim(_ network: CIDR) -> Bool {
        let (family, high, low) = RoutingCore.addressParts(network.address)
        return commutator_network_claim(claims, family, high, low, UInt32(network.prefixLength)) != 0
    }
}

public enum RoutingPathState {
    case direct, tunnelUp, tunnelDown, unavailable

    public enum Traffic: Equatable { case blocked, direct, tunnel }

    public func traffic(blockWhenDown: Bool) -> Traffic {
        let path: Int32
        switch self {
        case .direct: path = COMMUTATOR_PATH_DIRECT
        case .tunnelUp: path = COMMUTATOR_PATH_TUNNEL_UP
        case .tunnelDown: path = COMMUTATOR_PATH_TUNNEL_DOWN
        case .unavailable: path = COMMUTATOR_PATH_UNAVAILABLE
        }
        switch commutator_policy_traffic(UInt32(path), blockWhenDown ? 1 : 0) {
        case UInt32(COMMUTATOR_TRAFFIC_DIRECT): return .direct
        case UInt32(COMMUTATOR_TRAFFIC_TUNNEL): return .tunnel
        default: return .blocked
        }
    }
}

/// One core operation, as Windows calls it: JSON in, `{"ok": …}` or
/// `{"error": "text for the user"}` out.
enum CoreCall {
    struct Text: Encodable { let text: String }

    private struct Reply<Value: Decodable>: Decodable {
        let ok: Value?
        let error: String?
    }

    static func run<Input: Encodable, Value: Decodable>(
        _ operation: String, _ input: Input, as type: Value.Type
    ) throws -> Value {
        let failure = RouterErrorInfo(.invalidConfiguration, "Ядро Коммутатора не смогло выполнить действие.")
        let request = String(decoding: try JSONEncoder().encode(input), as: UTF8.self)
        guard let reply = commutator_call(operation, request) else { throw failure }
        defer { commutator_string_free(reply) }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let decoded = try? decoder.decode(Reply<Value>.self, from: Data(String(cString: reply).utf8))
        if let error = decoded?.error { throw RouterErrorInfo(.invalidConfiguration, error) }
        guard let value = decoded?.ok else { throw failure }
        return value
    }
}

/// Keep the ABI private and share only the engine's immutable routing inputs.
public struct EngineLane: Encodable {
    let domains: [String]
    let networks: [String]
    let interface: String?
    let direct: Bool
    let dns: Bool
    let ipv6 = false

    public init(domains: [String], networks: [String], interface: String?, direct: Bool, dns: Bool) {
        self.domains = domains
        self.networks = networks
        self.interface = interface
        self.direct = direct
        self.dns = dns
    }

    public struct Rule: Decodable {
        public let domains: [String]
        public let networks4: [String]
        public let exit4: String?
        public let exit6: String?
        public let resolver: String?
    }

    public static func localDomains() throws -> [String] {
        try CoreCall.run("local_domains", [String](), as: [String].self)
    }

    public static func compile(_ lanes: [EngineLane]) throws -> [Rule] {
        let rules = try CoreCall.run("engine_plan", lanes, as: [Rule].self)
        guard rules.count == lanes.count, !rules.isEmpty else {
            throw RouterErrorInfo(.routingFailure, "Не удалось получить план маршрутизации")
        }
        for (lane, rule) in zip(lanes, rules) {
            let expected = lane.dns ? lane.interface : nil
            guard rule.exit4 == expected, rule.resolver == expected, rule.exit6 == nil else {
                throw RouterErrorInfo(.routingFailure, "Не подтверждён интерфейс DNS")
            }
        }
        return rules
    }
}
