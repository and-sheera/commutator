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
    public let dangerousDirectives: [String]
    public let staticRoutes: [String]
    public let remoteHosts: [String]
    public let requiresCredentials: Bool
    /// In the profile's order, which is the order openvpn tries them in.
    public let remotes: [OpenVPNRemote]
    /// Where each remote's line sits in the sanitized configuration.
    let remoteLines: [Int]

    /// The configuration with `remote` tried first; openvpn falls back to the
    /// rest in their order, as it would have anyway.
    public func configuration(preferring remote: OpenVPNRemote?) -> String {
        guard let remote, let chosen = remotes.firstIndex(of: remote) else { return sanitizedConfiguration }
        var lines = sanitizedConfiguration.components(separatedBy: "\n")
        let line = lines.remove(at: remoteLines[chosen])
        lines.insert(line, at: remoteLines[0])
        // A picked server is no pick under remote-random, which reshuffles them all.
        lines.removeAll { line in
            let directive = OpenVPNProfileParser.tokenize(line.trimmingCharacters(in: .whitespaces)).first?.lowercased()
            return directive == "remote-random" || directive == "--remote-random"
        }
        return lines.joined(separator: "\n")
    }
}

public enum OpenVPNProfileParser {
    // "engine", and any provider but OpenSSL's own, load native code as root even
    // without script-security, which is all that gates the script hooks.
    private static let dangerous = Set([
        "up", "down", "route-up", "route-pre-down", "ipchange", "plugin", "engine",
        "tls-verify", "auth-user-pass-verify", "client-connect", "client-disconnect", "learn-address",
    ])
    private static let linuxDNSHelpers = Set(["update-resolv-conf", "update-resolv-conf.sh", "update-systemd-resolved"])
    private static let builtinProviders = Set(["default", "legacy", "base", "fips", "null"])
    private static let controlled = Set([
        "management", "management-client", "management-hold", "management-query-passwords",
        "management-up-down", "daemon", "writepid", "route-noexec", "redirect-gateway",
        "redirect-private", "log", "log-append", "status", "script-security", "tmp-dir",
        "replay-persist", "cd", "chroot", "user", "group", "nice", "syslog",
    ])
    private static let externalFiles = Set([
        "ca", "cert", "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify",
        "secret", "askpass", "http-proxy-user-pass", "auth-gen-token-secret", "extra-certs",
    ])

    public static func parse(_ text: String, allowUnsafe: Bool = false) throws -> OpenVPNProfile {
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw RouterErrorInfo(.invalidConfiguration, "OpenVPN-конфигурация пуста")
        }

        let lines = text.components(separatedBy: .newlines)
        var output: [String] = []
        var dangerousLines: [String] = []
        var routes: [String] = []
        var remoteHosts: [String] = []
        var remotes: [OpenVPNRemote] = []
        var remoteLines: [Int] = []
        var currentInline: String?
        var hasTun = false
        var hasTap = false
        var requiresCredentials = false

        for original in lines {
            let trimmed = original.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("<"), trimmed.hasSuffix(">"), !trimmed.hasPrefix("</") {
                let tag = String(trimmed.dropFirst().dropLast()).lowercased()
                // Its directives would skip every check below, and its remote would
                // never reach the firewall's pass list, so it could not connect anyway.
                guard tag != "connection" else {
                    throw RouterErrorInfo(.invalidConfiguration, "Блоки <connection> не поддерживаются: перенесите remote в основной профиль")
                }
                currentInline = tag
                output.append(original)
                continue
            }
            if trimmed.hasPrefix("</") {
                currentInline = nil
                output.append(original)
                continue
            }
            if currentInline != nil {
                output.append(original)
                continue
            }
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix(";") {
                output.append(original)
                continue
            }

            let tokens = tokenize(trimmed)
            guard let rawDirective = tokens.first?.lowercased() else { continue }
            let directive = rawDirective.hasPrefix("--") ? String(rawDirective.dropFirst(2)) : rawDirective
            if directive == "config" {
                throw RouterErrorInfo(.invalidConfiguration, "Вложенные OpenVPN config-файлы не поддерживаются")
            }
            if directive == "dev" || directive == "dev-type" {
                let value = tokens.dropFirst().first?.lowercased() ?? ""
                hasTap = hasTap || value.hasPrefix("tap")
                hasTun = hasTun || value.hasPrefix("tun")
            }
            if directive == "auth-user-pass" {
                requiresCredentials = true
                if tokens.count > 1 {
                    throw RouterErrorInfo(.invalidConfiguration, "Файл auth-user-pass не поддерживается; введите логин и пароль в приложении")
                }
            }
            // Only the inline form: a path here is a file that root openvpn would read.
            if externalFiles.contains(directive), tokens.count > 1, tokens[1].lowercased() != "[inline]" {
                throw RouterErrorInfo(.invalidConfiguration, "Профиль должен содержать <\(directive)> внутри .ovpn")
            }
            if directive == "route", tokens.count >= 2 {
                let mask = tokens.count >= 3 ? tokens[2] : "255.255.255.255"
                guard let route = normalizedIPv4Route(tokens[1], mask: mask) else {
                    throw RouterErrorInfo(.invalidConfiguration, "Некорректный OpenVPN route: \(trimmed)")
                }
                if !route.coversDefault { routes.append(route.description) }
                continue
            }
            if directive == "route-ipv6", tokens.count >= 2 {
                guard let route = CIDR(tokens[1]), route.address.family == .v6 else {
                    throw RouterErrorInfo(.invalidConfiguration, "Некорректный OpenVPN route-ipv6: \(trimmed)")
                }
                if !route.coversDefault { routes.append(route.description) }
                continue
            }
            if directive == "remote", tokens.count >= 2 {
                remoteHosts.append(tokens[1])
                remotes.append(.init(host: tokens[1], port: tokens.count > 2 ? tokens[2] : nil, proto: tokens.count > 3 ? tokens[3] : nil))
                // Appended below as it is: nothing filters a remote line out.
                remoteLines.append(output.count)
            }
            // Linux DNS helpers that providers ship profiles with: absent on macOS,
            // where openvpn refuses to start over them, and the daemon sets DNS itself.
            if directive == "up" || directive == "down", tokens.count > 1,
               linuxDNSHelpers.contains(tokens[1].components(separatedBy: "/").last ?? "") { continue }
            let loadsCode = dangerous.contains(directive)
                || (directive == "providers" && !tokens.dropFirst().allSatisfy { builtinProviders.contains($0.lowercased()) })
            if loadsCode {
                dangerousLines.append(trimmed)
                if !allowUnsafe { continue }
            }
            if controlled.contains(directive) || directive.hasPrefix("management-") { continue }
            output.append(original)
        }

        guard !hasTap else { throw RouterErrorInfo(.invalidConfiguration, "TAP/bridge не поддерживается; требуется TUN-профиль") }
        guard hasTun else { throw RouterErrorInfo(.invalidConfiguration, "В профиле отсутствует dev tun") }

        output.append(contentsOf: [
            "route-noexec",
            "pull-filter ignore redirect-gateway",
            "auth-retry interact",
        ])
        if allowUnsafe, !dangerousLines.isEmpty { output.append("script-security 2") }
        return OpenVPNProfile(
            sanitizedConfiguration: output.joined(separator: "\n") + "\n",
            dangerousDirectives: dangerousLines,
            staticRoutes: routes,
            remoteHosts: remoteHosts,
            requiresCredentials: requiresCredentials,
            remotes: remotes,
            remoteLines: remoteLines
        )
    }

    public static func pushedOptions(from line: String) -> (routes: [String], dns: [String], domains: [String]) {
        guard let range = line.range(of: "PUSH_REPLY,") else { return ([], [], []) }
        let values = line[range.upperBound...].split(separator: ",").map(String.init)
        var routes: [String] = []
        var dns: [String] = []
        var domains: [String] = []
        for value in values {
            let tokens = tokenize(value)
            guard !tokens.isEmpty else { continue }
            switch tokens[0].lowercased() {
            case "route" where tokens.count >= 2:
                let mask = tokens.count >= 3 ? tokens[2] : "255.255.255.255"
                if let route = normalizedIPv4Route(tokens[1], mask: mask), !route.coversDefault { routes.append(route.description) }
            case "route-ipv6" where tokens.count >= 2:
                if let route = CIDR(tokens[1]), route.address.family == .v6, !route.coversDefault { routes.append(route.description) }
            case "dhcp-option" where tokens.count >= 3 && tokens[1].uppercased() == "DNS":
                if let address = IPAddress(tokens[2]) { dns.append(address.description) }
            case "dhcp-option" where tokens.count >= 3 && ["DOMAIN", "DOMAIN-SEARCH"].contains(tokens[1].uppercased()):
                domains.append(tokens[2])
            default: break
            }
        }
        return (routes, dns, domains)
    }

    fileprivate static func tokenize(_ line: String) -> [String] {
        var result: [String] = []
        var token = ""
        var quote: Character?
        for character in line {
            if let activeQuote = quote {
                if character == activeQuote { quote = nil } else { token.append(character) }
            } else if character == "\"" || character == "'" {
                quote = character
            } else if character == " " || character == "\t" {
                if !token.isEmpty { result.append(token); token = "" }
            } else {
                token.append(character)
            }
        }
        if !token.isEmpty { result.append(token) }
        return result
    }

    private static func prefixLength(fromIPv4Mask mask: String) -> Int? {
        guard let address = IPAddress(mask), address.family == .v4 else { return nil }
        let bits = address.bytes.flatMap { byte in (0..<8).reversed().map { (byte >> $0) & 1 } }
        guard !bits.enumerated().contains(where: { index, value in value == 1 && bits.prefix(index).contains(0) }) else { return nil }
        return bits.reduce(0) { $0 + Int($1) }
    }

    private static func normalizedIPv4Route(_ value: String, mask: String) -> CIDR? {
        guard let address = IPAddress(value), address.family == .v4,
              let prefix = prefixLength(fromIPv4Mask: mask)
        else { return nil }
        return CIDR(address: address, prefixLength: prefix)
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
