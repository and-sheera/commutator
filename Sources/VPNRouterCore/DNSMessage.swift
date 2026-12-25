import Foundation

public struct DNSQuestion: Equatable, Sendable {
    /// Lowercase, a label's own dots and odd bytes written as `\DDD`.
    public let name: String
    public let type: UInt16
}

public struct DNSAddressRecord: Equatable, Sendable {
    public let name: String
    public let address: String
    public let ttl: UInt32
}

public struct DNSCNAMERecord: Equatable, Sendable {
    public let name: String
    public let canonicalName: String
    public let ttl: UInt32
}

/// The shared core reads and writes DNS messages for both services: a label's dots cannot fake
/// a suffix, compression only points back, a reply must answer the query that was sent, and
/// addresses come only from the answer section.
public struct DNSMessage: Sendable {
    public let questions: [DNSQuestion]
    public let addresses: [DNSAddressRecord]
    public let cnames: [DNSCNAMERecord]

    private struct Message: Encodable {
        let message: String
        var query: String?
        var limit: UInt32?
    }

    private struct Read: Decodable {
        struct Record: Decodable { let name: String; let address: String; let ttl: UInt32 }
        struct Alias: Decodable { let name: String; let canonicalName: String; let ttl: UInt32 }
        let name: String
        let type: UInt16
        let addresses: [Record]
        let cnames: [Alias]
    }

    private struct Asked: Decodable {
        let name: String
        let type: UInt16
    }

    private struct Upstream: Encodable {
        let traffic: String
        let own_dns: Bool
    }

    /// A reply. With `query`, only one that answers it: the same id and question.
    public static func parse(_ data: Data, answering query: Data? = nil) throws -> DNSMessage {
        let request = Message(message: data.base64EncodedString(), query: query?.base64EncodedString())
        let read = try dns { try CoreCall.run("dns_reply", request, as: Read.self) }
        return DNSMessage(
            questions: [.init(name: read.name, type: read.type)],
            addresses: read.addresses.map { .init(name: $0.name, address: $0.address, ttl: $0.ttl) },
            cnames: read.cnames.map { .init(name: $0.name, canonicalName: $0.canonicalName, ttl: $0.ttl) }
        )
    }

    /// The one question of a standard query.
    public static func question(of query: Data) throws -> DNSQuestion {
        let asked = try dns { try CoreCall.run("dns_question", Message(message: query.base64EncodedString()), as: Asked.self) }
        return .init(name: asked.name, type: asked.type)
    }

    #if SINGBOX_NATIVE
    public static func directAnswer(for query: Data, reply: Data? = nil) throws -> Data {
        let request = Message(message: (reply ?? query).base64EncodedString(),
                              query: reply == nil ? nil : query.base64EncodedString())
        let encoded = try CoreCall.run("dns_direct", request, as: String.self)
        guard let data = Data(base64Encoded: encoded) else {
            throw RouterErrorInfo(.dnsFailure, "Некорректный прямой ответ DNS")
        }
        return data
    }
    #endif

    /// SERVFAIL for a query we cannot forward, so the client fails fast instead
    /// of hanging until its own timeout. Empty for what is not a query.
    public static func serverFailure(for query: Data) -> Data {
        let encoded = try? CoreCall.run("dns_failure", Message(message: query.base64EncodedString()), as: String.self)
        return encoded.flatMap { Data(base64Encoded: $0) } ?? Data()
    }

    /// The same answer with no record kept longer than `limit` seconds. The
    /// daemon forgets which route an address belongs to a minute after the
    /// answer; a cache holding the address longer would send new connections
    /// past that route. Anything it cannot walk comes back unchanged.
    public static func cappingTTL(_ data: Data, to limit: UInt32) -> Data {
        let request = Message(message: data.base64EncodedString(), limit: limit)
        let encoded = try? CoreCall.run("dns_cap_ttl", request, as: String.self)
        return encoded.flatMap { Data(base64Encoded: $0) } ?? data
    }

    /// Which resolver answers a name, by where its traffic goes ("direct", "tunnel" or
    /// "blocked"): "network", "tunnel" or "none", the rule both services share.
    public static func upstream(traffic: String, ownDNS: Bool) -> String {
        (try? CoreCall.run("dns_upstream", Upstream(traffic: traffic, own_dns: ownDNS), as: String.self)) ?? "none"
    }

    private static func dns<T>(_ body: () throws -> T) throws -> T {
        do { return try body() }
        catch let error as RouterErrorInfo { throw RouterErrorInfo(.dnsFailure, error.message) }
    }
}
