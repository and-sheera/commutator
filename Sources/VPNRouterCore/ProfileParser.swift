import Foundation

/// One `remote` line of a profile: a server openvpn may connect to.
public struct OpenVPNRemote: Codable, Hashable, Sendable {
    public var host: String
    public var port: String?
    public var proto: String?

    public init(host: String, port: String? = nil, proto: String? = nil) {
        self.host = host
        self.port = port
        self.proto = proto
    }
}

public struct OpenVPNProfile: Sendable {
    public let sanitizedConfiguration: String
    /// Always empty: the shared core refuses scripts and plugins outright
    /// (local/rust-desktop-shell №04). The admin approval flow that read this
    /// goes in the Mac acceptance run, where it can be built.
    public let dangerousDirectives: [String]
    public let staticRoutes: [String]
    public let staticDNS: [String]
    public let remoteHosts: [String]
    public let requiresCredentials: Bool
    /// In the profile's order, which is the order openvpn tries them in.
    public let remotes: [OpenVPNRemote]
    let options: [String]
    let trailer: [String]
    let remoteRandom: Bool

    /// The configuration with `remote` tried first; openvpn falls back to the
    /// rest in their order, as it would have anyway.
    public func configuration(preferring remote: OpenVPNRemote?) -> String {
        guard let remote, let chosen = remotes.firstIndex(of: remote) else { return sanitizedConfiguration }
        var ordered = remotes
        ordered.insert(ordered.remove(at: chosen), at: 0)
        // A picked server is no pick under remote-random, which reshuffles them all.
        return Self.render(options: options, remotes: ordered, remoteRandom: false, trailer: trailer)
    }

    #if MIHOMO_UNIFIED
    // Re-render the allow-listed profile instead of editing the original text
    // or asking the system resolver again after the DNS takeover.
    public func pinnedConfiguration(_ pins: [String: String], preferring preferred: OpenVPNRemote?) throws -> String {
        var ordered = remotes
        if let preferred, let index = ordered.firstIndex(of: preferred) {
            ordered.insert(ordered.remove(at: index), at: 0)
        }
        let pinned = try ordered.map { remote -> OpenVPNRemote in
            guard let ip = pins[remote.host], IPAddress(ip)?.family == .v4 else {
                throw RouterErrorInfo(.dnsFailure, "Не подтверждён IPv4 сервера OpenVPN")
            }
            return OpenVPNRemote(host: ip, port: remote.port, proto: remote.proto)
        }
        return Self.render(options: options, remotes: pinned, remoteRandom: preferred == nil && remoteRandom, trailer: trailer)
    }
    #endif

    static func render(options: [String], remotes: [OpenVPNRemote], remoteRandom: Bool, trailer: [String]) -> String {
        let servers = remotes.map { (["remote", $0.host] + [$0.port, $0.proto].compactMap { $0 }).joined(separator: " ") }
        return (["client", "dev tun"] + options + servers + (remoteRandom ? ["remote-random"] : []) + trailer)
            .joined(separator: "\n") + "\n"
    }
}

/// The shared core checks the profile against one list of allowed options, as
/// on Windows: what only steers routing, DNS or logging is dropped, and anything
/// that runs code, reads a file or is unknown refuses the import. This side
/// renders what openvpn takes.
public enum OpenVPNProfileParser {
    private struct Parsed: Decodable {
        struct Remote: Decodable { let host: String; let port: String?; let proto: String? }
        struct Block: Decodable { let tag: String; let lines: [String] }
        let options: [[String]]
        let blocks: [Block]
        let remotes: [Remote]
        let remoteRandom: Bool
        let routes: [String]
        let staticDns: [String]?
        let needsLogin: Bool
    }

    private struct Pushed: Decodable {
        let routes: [String]
        let dns: [String]
        let domains: [String]
        let continuation: Bool
    }

    #if MIHOMO_UNIFIED
    public static func appendPush(_ line: String, to pending: inout PushedOptions) throws -> Bool {
        let part = try CoreCall.run("openvpn_push", CoreCall.Text(text: line), as: Pushed.self)
        for route in part.routes where !pending.routes.contains(route) { pending.routes.append(route) }
        for domain in part.domains where !pending.domains.contains(domain) { pending.domains.append(domain) }
        for server in part.dns where !pending.dns.contains(server) { pending.dns.append(server) }
        guard pending.routes.count <= 500, pending.domains.count <= 500, pending.dns.count <= 500 else {
            throw RouterErrorInfo(.invalidConfiguration, "Слишком много правил сервера OpenVPN")
        }
        return !part.continuation
    }
    #endif

    /// `allowUnsafe` no longer changes anything; it stays until the Mac run
    /// removes the approval flow that passes it.
    public static func parse(_ text: String, allowUnsafe: Bool = false) throws -> OpenVPNProfile {
        let parsed = try CoreCall.run("parse_openvpn", CoreCall.Text(text: text), as: Parsed.self)
        let options = parsed.options.map { option in
            ([option[0]] + option.dropFirst().map { "\"\($0)\"" }).joined(separator: " ")
        }
        // The password, for the login or the private key, comes through the management link.
        var trailer: [String] = []
        if parsed.needsLogin { trailer.append("auth-user-pass") }
        for block in parsed.blocks {
            trailer.append("<\(block.tag)>")
            trailer.append(contentsOf: block.lines)
            trailer.append("</\(block.tag)>")
        }
        trailer.append(contentsOf: ["route-noexec", "pull-filter ignore redirect-gateway", "auth-retry interact"])
        let remotes = parsed.remotes.map { OpenVPNRemote(host: $0.host, port: $0.port, proto: $0.proto) }
        return OpenVPNProfile(
            sanitizedConfiguration: OpenVPNProfile.render(
                options: options, remotes: remotes, remoteRandom: parsed.remoteRandom, trailer: trailer
            ),
            dangerousDirectives: [],
            staticRoutes: parsed.routes,
            staticDNS: parsed.staticDns ?? [],
            remoteHosts: remotes.map(\.host),
            requiresCredentials: parsed.needsLogin,
            remotes: remotes,
            options: options,
            trailer: trailer,
            remoteRandom: parsed.remoteRandom
        )
    }

    public static func pushedOptions(from line: String) -> (routes: [String], dns: [String], domains: [String]) {
        guard let pushed = try? CoreCall.run("openvpn_push", CoreCall.Text(text: line), as: Pushed.self) else {
            return ([], [], [])
        }
        return (pushed.routes, pushed.dns, pushed.domains)
    }
}

public struct AmneziaWGProfile: Sendable {
    public let setConf: String
    public let addresses: [String]
    public let dnsServers: [String]
    public let endpoint: String
    /// The endpoint without its port: what a resolver, a route and a pass rule take.
    public let endpointHost: String
    public let supportsIPv6: Bool
    public let mtu: Int?
    /// WireGuard when the profile uses only native keys; AmneziaWG when at
    /// least one protocol extension is present.
    public let protocolTitle: String
}

/// The shared core checks the profile and unpacks Amnezia's link, as on Windows:
/// only the keys it lists reach awg setconf. This side renders what awg setconf
/// takes; addresses, DNS and MTU stay the daemon's to apply.
public enum AmneziaWGProfileParser {
    private struct Parsed: Decodable {
        let `protocol`: String
        let interface: [[String]]
        let peer: [[String]]
        let addresses: [String]
        let dns: [String]
        let allowedIps: [String]
        let host: String
        let endpoint: String
        let keepalive: Int
        let mtu: Int?
        let ipv6: Bool
    }

    public static func parse(_ text: String) throws -> AmneziaWGProfile {
        let parsed = try CoreCall.run("parse_wireguard", CoreCall.Text(text: text), as: Parsed.self)
        let interface = parsed.interface.map { "\($0[0]) = \($0[1])" }
        let peer = parsed.peer.map { "\($0[0]) = \($0[1])" } + [
            "AllowedIPs = " + parsed.allowedIps.joined(separator: ", "),
            "Endpoint = " + parsed.endpoint,
            "PersistentKeepalive = \(parsed.keepalive)",
        ]
        return .init(
            setConf: (["[Interface]"] + interface + ["", "[Peer]"] + peer).joined(separator: "\n") + "\n",
            addresses: parsed.addresses,
            dnsServers: parsed.dns,
            endpoint: parsed.endpoint,
            endpointHost: parsed.host,
            supportsIPv6: parsed.ipv6,
            mtu: parsed.mtu,
            protocolTitle: parsed.protocol
        )
    }

    /// Amnezia's «Поделиться VPN» link, unpacked to the `.conf` text it carries.
    public static func nativeConfig(fromVpnLink text: String) throws -> String {
        try CoreCall.run("unpack_vpn_link", CoreCall.Text(text: text), as: String.self)
    }
}
