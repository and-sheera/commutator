#if SINGBOX_NATIVE
import Foundation
import VPNRouterCore

/// Only immutable inputs belong here. DNS answers must never restart the engine.
struct NativePlan: Equatable, Sendable {
    struct Lane: Equatable, Sendable {
        var domains: [String]
        var networks: [String]
        var interface: String?
        var direct: Bool
        var resolver: String?
    }

    // Xray's point-to-point interfaces already use 198.18.x.y/30.
    static let reserved = "198.19.0.0/16"
    static let backend: UInt16 = 10553
    let physical: String
    let endpoints: [String]
    let lanes: [Lane]
    let fallback: Lane

    func validate(_ addresses: [String]) throws {
        let pool = CIDR(Self.reserved)!
        for value in addresses {
            let conflict: Bool
            if let net = CIDR(value) {
                conflict = pool.contains(net.address) || net.contains(pool.address)
            } else if let address = IPAddress(value) {
                conflict = pool.contains(address)
            } else {
                conflict = true
            }
            if conflict {
                throw RouterErrorInfo(.routingFailure, "Пересечение сети с диапазоном FakeIP или некорректный адрес")
            }
        }
    }

    func configuration(tun: String, subnet: String, probe: String) throws -> Data {
        typealias Object = [String: Any]
        let front: Object = ["type": "direct", "tag": "system-dns", "listen": "127.0.0.1",
                             "listen_port": 53, "override_address": "127.0.0.1", "override_port": 53]
        let device: Object = ["type": "tun", "tag": "aliases", "interface_name": tun,
                              "address": [subnet + ".0/32"], "auto_route": false,
                              "dns_mode": "disabled", "stack": "gvisor", "mtu": 1500]
        var servers: [Object] = [
            ["type": "udp", "tag": "physical", "server": "127.0.0.1", "server_port": Self.backend],
            ["type": "fakeip", "tag": "synthetic", "inet4_range": subnet + ".0/20"]
        ]
        var dns: [Object] = [
            ["inbound": "system-dns", "domain": [probe], "query_type": ["A"], "action": "predefined",
             "rcode": "NOERROR", "answer": [probe + ". 0 IN A 192.0.2.17"]]
        ]
        if !endpoints.isEmpty {
            dns.append(["domain": endpoints, "action": "route", "server": "physical"])
        }
        // Keep HTTPS address hints and native IPv6 from bypassing the IPv4 pilot.
        dns.append(["inbound": "system-dns", "query_type": ["AAAA", "HTTPS", "SVCB"],
                    "action": "predefined", "rcode": "NOERROR"])
        var rules: [Object] = [
            ["inbound": "system-dns", "action": "hijack-dns"],
            ["inbound": "aliases", "port": 53, "action": "reject"],
            ["inbound": "aliases", "domain_regex": [".+"], "action": "resolve", "strategy": "ipv4_only"],
            ["inbound": "aliases", "ip_cidr": [Self.reserved], "action": "reject"]
        ]
        var exits: [Object] = [["type": "direct", "tag": "network", "bind_interface": physical]]
        // Never let a built-in suffix steal an explicit corporate domain.
        let local = Lane(domains: try EngineLane.localDomains(), networks: [], interface: nil,
                         direct: true, resolver: nil)
        let inputs = lanes + [local, fallback]
        let plan = try EngineLane.compile(inputs.map {
            EngineLane(domains: $0.domains, networks: $0.networks,
                       interface: $0.direct ? physical : $0.interface,
                       direct: $0.direct, dns: $0.direct || $0.resolver != nil)
        })
        for (index, lane) in plan.enumerated() {
            let last = index == inputs.count - 1
            var target: String?
            var resolver: String?
            if lane.exit4 != nil && inputs[index].direct {
                target = "network"
                resolver = "physical"
            } else if let interface = lane.resolver, let server = inputs[index].resolver {
                let tag = "vpn-\(index)"
                exits.append(["type": "direct", "tag": tag, "bind_interface": interface])
                servers.append(["type": "udp", "tag": tag, "server": server, "bind_interface": interface])
                target = tag
                resolver = tag
            }
            if last || !lane.domains.isEmpty {
                var match: Object = [:]
                if !last { match["domain_suffix"] = lane.domains }
                if let resolver {
                    if inputs[index].direct {
                        // Each client answer needs a fresh check against the PF generation.
                        match["disable_cache"] = true
                    } else {
                        var fake = match
                        fake["inbound"] = "system-dns"
                        fake["query_type"] = ["A"]
                        fake["action"] = "route"
                        fake["server"] = "synthetic"
                        fake["rewrite_ttl"] = 1
                        dns.append(fake)
                    }
                    match["action"] = "route"
                    match["server"] = resolver
                } else {
                    match["action"] = "predefined"
                    match["rcode"] = "SERVFAIL"
                }
                dns.append(match)
            }
            var route: Object = ["inbound": "aliases"]
            if last { route["domain_regex"] = [".+"] }
            else {
                if !lane.domains.isEmpty { route["domain_suffix"] = lane.domains }
                if !lane.networks4.isEmpty { route["ip_cidr"] = lane.networks4 }
                if lane.domains.isEmpty && lane.networks4.isEmpty { continue }
            }
            if let target {
                route["action"] = "route"
                route["outbound"] = target
                route["udp_connect"] = true
            } else { route["action"] = "reject" }
            rules.append(route)
        }
        rules.append(["action": "reject"])
        let config: Object = [
            "log": ["disabled": true], "inbounds": [front, device], "outbounds": exits,
            "dns": ["servers": servers, "rules": dns, "final": "physical", "timeout": "4s"],
            "route": ["default_domain_resolver": "physical", "rules": rules]
        ]
        return try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys])
    }
}
#endif
