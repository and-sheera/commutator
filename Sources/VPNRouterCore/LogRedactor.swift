import Foundation

/// Makes a log line safe to hand to whoever helps with a problem.
///
/// The log has to name what it talks about: a handshake that never completes is
/// only explainable if the same server stays recognisable across the route, the
/// firewall and the engine's own lines. So identities are not dropped but given
/// stable aliases — one address is always the same «адрес#2».
///
/// Names are replaced only where they were registered (the work servers, the
/// personal VPN endpoint, the subscription host). Guessing at hostnames by shape
/// would rename our own identifiers — "com.vpnrouter", "openvpn.conf" — and make
/// the log unreadable for the sake of nothing.
///
/// What never reaches here, and must not start to: the names the user's own
/// machine resolves. Writing those would turn the log into a browsing history.
public final class LogRedactor: @unchecked Sendable {
    private struct Request: Encodable {
        let hosts: [String]
        let aliases: [String: String]
        let lines: [String]
    }

    private struct Done: Decodable {
        let lines: [String]
        let aliases: [String: String]
    }

    private let lock = NSLock()
    /// Value → alias, kept between lines: the core numbers them, the same as on Windows.
    private var aliases: [String: String] = [:]
    private var hosts: [String] = []

    public init() {}

    /// A name the daemon itself works with. Registered before it can show up in a
    /// line — a profile is loaded long before its server is contacted.
    public func register(host: String) {
        let value = host.lowercased().trimmingCharacters(in: .whitespaces)
        guard value.contains("."), IPAddress(value) == nil else { return }
        lock.withLock {
            if !hosts.contains(value) { hosts.append(value) }
        }
    }

    /// The shared core hides mail, certificate fields, registered names, public addresses
    /// and keys. A line it cannot read is not written out as it was.
    public func redact(_ line: String) -> String {
        lock.lock()
        defer { lock.unlock() }
        let request = Request(hosts: hosts, aliases: aliases, lines: [line])
        guard let done = try? CoreCall.run("redact_log", request, as: Done.self), let redacted = done.lines.first else {
            return "<строка скрыта>"
        }
        aliases = done.aliases
        return redacted
    }
}
