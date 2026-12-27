import Foundation
import Network
import VPNRouterCore

/// Upstream selection has to be readable from the proxy's own queue: the
/// coordinator actor can be sitting inside a synchronous name lookup that only
/// finishes once we answer it, so asking the actor here would deadlock.
final class UpstreamTable: @unchecked Sendable {
    struct Plan: Sendable {
        var ruleSet: RuleSet
        /// The network's own resolvers, for the VPN servers' names.
        var network: [String]
        /// Each route's resolvers, by route id.
        var lanes: [UUID: [String]]
        /// For whatever no route claims.
        var rest: [String]
    }

    private let lock = NSLock()
    private var plan: Plan?

    func update(_ newPlan: Plan) {
        lock.lock(); defer { lock.unlock() }
        plan = newPlan
    }

    /// Whether an answer for this name can still change the routing tables.
    /// Checked on the proxy's own queue so that ordinary browsing, which the
    /// default route already covers, never waits behind the coordinator.
    func tracksAddresses(for domain: String) -> Bool {
        lock.lock()
        let plan = self.plan
        lock.unlock()
        guard let plan else { return false }
        #if SINGBOX_NATIVE
        // A direct fallback can become a tunnel while the request is in flight.
        return true
        #else
        return plan.ruleSet.classify(domain: domain) != nil
        #endif
    }

    /// An empty list means "refuse": either we are not running yet, or the route
    /// has no reachable resolver. Never silently falls back to another route's
    /// server. More than one entry is a failover list, tried in order.
    func servers(for domain: String) -> [String] {
        lock.lock()
        let plan = self.plan
        lock.unlock()
        guard let plan else { return [] }
        switch plan.ruleSet.classify(domain: domain) {
        case .endpoint?: return plan.network
        case .direction(let id)?: return plan.lanes[id] ?? []
        case nil:
            #if SINGBOX_NATIVE
            if plan.ruleSet.isLocalDefault(domain) { return plan.network }
            #endif
            return plan.rest
        }
    }
}

final class DNSProxy: @unchecked Sendable {
    // Must be 53: `networksetup -setdnsservers` takes an address and no port, so
    // the system resolver can only ever reach us here. The /etc/resolver files
    // carry whatever this says, so both paths stay on one number.
    static let port: NWEndpoint.Port = 53
    #if SINGBOX_NATIVE
    static let listenerPort = NWEndpoint.Port(rawValue: NativePlan.backend)!
    #else
    static let listenerPort = port
    #endif
    #if MIHOMO_UNIFIED
    private static let upstreamPort = NWEndpoint.Port(rawValue: MihomoPoolReservation.backend)!
    private var pool: MihomoPoolReservation?

    convenience init(pool: MihomoPoolReservation) {
        self.init(upstreams: UpstreamTable(), didReceiveResponse: { _, _ in true })
        self.pool = pool
    }
    #else
    private static let upstreamPort: NWEndpoint.Port = 53
    #endif
    // Two servers per class at two seconds each keeps the worst case under the
    // five seconds a client typically waits before giving up on us.
    private static let perServerTimeout: TimeInterval = 2
    /// Answers for names a route claims are cached no longer than the daemon
    /// keeps their route without an open connection.
    static let trackedTTL: UInt32 = 60

    private let queue = DispatchQueue(label: "com.vpnrouter.dns")
    private let upstreams: UpstreamTable
    private let didReceiveResponse: @Sendable (Data, String) async -> Bool
    private var udpListener: NWListener?
    private var tcpListener: NWListener?

    init(
        upstreams: UpstreamTable,
        didReceiveResponse: @escaping @Sendable (Data, String) async -> Bool
    ) {
        self.upstreams = upstreams
        self.didReceiveResponse = didReceiveResponse
    }

    // Binding the wildcard address would expose the resolver to the whole LAN;
    // the PF anchor only filters outbound traffic and would not cover it.
    private static func loopback(_ parameters: NWParameters) -> NWParameters {
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: listenerPort)
        return parameters
    }

    /// Waits for the bind to actually succeed: an occupied port fails the listener
    /// asynchronously, and reporting that as success would leave the system
    /// resolver pointing at a socket nobody is holding.
    func start() async throws {
        let udp = try NWListener(using: Self.loopback(.udp))
        let tcp = try NWListener(using: Self.loopback(.tcp))
        udp.newConnectionHandler = { [weak self] in self?.acceptUDP($0) }
        tcp.newConnectionHandler = { [weak self] in self?.acceptTCP($0) }
        udpListener = udp
        tcpListener = tcp
        do {
            try await ready(udp)
            try await ready(tcp)
        } catch {
            stop()
            throw error
        }
    }

    private func ready(_ listener: NWListener) async throws {
        try await withCheckedThrowingContinuation { continuation in
            let once = OneShot(continuation)
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready: once.finish(nil)
                case .failed(let error): once.finish(error)
                case .cancelled: once.finish(CancellationError())
                default: break
                }
            }
            listener.start(queue: queue)
        }
    }

    func stop() {
        udpListener?.cancel()
        tcpListener?.cancel()
        udpListener = nil
        tcpListener = nil
    }

    private func acceptUDP(_ client: NWConnection) {
        client.stateUpdateHandler = { [weak self, weak client] state in
            if case .ready = state, let client { self?.receiveUDP(from: client) }
        }
        client.start(queue: queue)
        // A query from a fresh source port is a flow of its own, and nothing ever
        // closes a UDP flow, so they piled up for the daemon's whole life. Every
        // answer is due within the two servers' timeouts; a flow this old is done.
        queue.asyncAfter(deadline: .now() + 30) { client.cancel() }
    }

    private func receiveUDP(from client: NWConnection) {
        client.receiveMessage { [weak self, weak client] data, _, _, error in
            guard let self, let client else { return }
            if let data { self.forwardUDP(data, to: client) }
            // A cancelled flow fails every receive at once: looping on it would spin.
            if error == nil { self.receiveUDP(from: client) }
        }
    }

    #if SINGBOX_NATIVE
    private func localhost(_ name: String, query: Data) -> Data? {
        guard name == "localhost" || name.hasSuffix(".localhost") else { return nil }
        return (try? DNSMessage.directAnswer(for: query)) ?? DNSMessage.serverFailure(for: query)
    }
    #endif

    private func checkedAnswer(_ response: Data, query: Data, name: String, server: String) async -> Data {
        #if SINGBOX_NATIVE
        guard upstreams.servers(for: name).contains(server),
              let question = try? DNSMessage.question(of: query) else { return DNSMessage.serverFailure(for: query) }
        let answer: Data
        if question.type == 1 || question.type == 28 {
            guard let real = try? DNSMessage.directAnswer(for: query, reply: response) else {
                return DNSMessage.serverFailure(for: query)
            }
            answer = real
        } else {
            answer = response
        }
        guard await didReceiveResponse(answer, name), upstreams.servers(for: name).contains(server)
        else { return DNSMessage.serverFailure(for: query) }
        return answer
        #else
        _ = await didReceiveResponse(response, name)
        return DNSMessage.cappingTTL(response, to: Self.trackedTTL)
        #endif
    }

    #if MIHOMO_UNIFIED
    // TCP and UDP clients share one allocator. Keep non-A traffic off this
    // queue; in particular a slow TXT resolver cannot hold up an allocation.
    private struct Allocation: Sendable {
        let query: Data
        let name: String
        let permit: UUID
        let expiry: DispatchTime
        let complete: @Sendable (Data) -> Void
    }
    private var allocations: [Allocation] = []

    private func enqueue(_ query: Data, name: String, complete: @escaping @Sendable (Data) -> Void) -> Bool {
        guard let question = try? DNSMessage.question(of: query), question.type == 1 else { return false }
        guard let permit = pool?.permit(name), allocations.count < 256, !name.hasSuffix(".commutator.test"),
              !name.contains("\\"), name != "key-offset-fake-ip", name != "key-cycle-fake-ip" else {
            complete(DNSMessage.serverFailure(for: query))
            return true
        }
        allocations.append(Allocation(query: query, name: name, permit: permit, expiry: .now() + Self.perServerTimeout, complete: complete))
        if allocations.count == 1 { nextAllocation() }
        return true
    }

    private func nextAllocation() {
        guard let item = allocations.first else { return }
        guard DispatchTime.now() < item.expiry, pool?.permit(item.name) == item.permit,
              let (role, marker) = pool?.begin(item.name) else {
            finishAllocation(nil)
            return
        }
        allocate(item, role: role, marker: marker, remaining: 7)
    }

    private func finishAllocation(_ data: Data?) {
        let item = allocations.removeFirst()
        item.complete(data ?? DNSMessage.serverFailure(for: item.query))
        if !allocations.isEmpty { queue.async { [weak self] in self?.nextAllocation() } }
    }

    private func allocate(_ item: Allocation, role: String, marker: Bool, remaining: Int) {
        let request = marker ? (try? MihomoCycle.markerQuery()) : item.query
        guard remaining > 0, let request, pool?.active == true else {
            pool?.invalidate()
            finishAllocation(nil)
            return
        }
        let upstream = NWConnection(host: "127.0.0.1", port: Self.upstreamPort, using: .tcp)
        let once = Once()
        let finish: @Sendable (Data?) -> Void = { [weak self] data in
            guard once.claim() else { return }
            upstream.stateUpdateHandler = nil
            upstream.cancel()
            guard let self else { return }
            guard let data, let reply = try? DNSMessage.parse(data, answering: request),
                  reply.addresses.count == 1, let record = reply.addresses.first,
                  record.name == reply.questions.first?.name, reply.cnames.isEmpty,
                  let skip = self.pool?.accept(record.address, name: item.name, selected: role, marker: marker) else {
                self.pool?.invalidate()
                self.finishAllocation(nil)
                return
            }
            guard self.pool?.permit(item.name) == item.permit else {
                if marker { self.pool?.cancelUnsent() }
                self.finishAllocation(nil)
                return
            }
            if marker { self.allocate(item, role: role, marker: skip, remaining: remaining - 1) }
            else { self.finishAllocation(data) }
        }
        upstream.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                guard let self else { finish(nil); return }
                guard self.pool?.permit(item.name) == item.permit else {
                    guard once.claim() else { return }
                    upstream.stateUpdateHandler = nil
                    upstream.cancel()
                    self.pool?.cancelUnsent()
                    self.finishAllocation(nil)
                    return
                }
                upstream.send(content: Self.framed(request), completion: .contentProcessed { error in
                    guard error == nil else { finish(nil); return }
                    self.receiveExactly(2, from: upstream) { header in
                        guard let header, header.count == 2 else { finish(nil); return }
                        let count = Int(header[header.startIndex]) << 8 | Int(header[header.index(after: header.startIndex)])
                        guard count > 0 else { finish(nil); return }
                        self.receiveExactly(count, from: upstream, completion: finish)
                    }
                })
            case .failed, .cancelled: finish(nil)
            default: break
            }
        }
        upstream.start(queue: queue)
        // Queue time is bounded separately. Once a lookup has reached the
        // engine, let it finish so an older queued client cannot lose sync.
        queue.asyncAfter(deadline: .now() + Self.perServerTimeout) { finish(nil) }
    }
    #endif

    private func destinations(_ query: Data, name: String) -> [String] {
        #if MIHOMO_UNIFIED
        guard let question = try? DNSMessage.question(of: query), question.type != 1,
              !name.hasSuffix(".commutator.test"), pool?.active == true else { return [] }
        return ["127.0.0.1"]
        #else
        return upstreams.servers(for: name)
        #endif
    }

    private func validReply(_ parsed: DNSMessage) -> Bool {
        #if MIHOMO_UNIFIED
        return parsed.questions.first?.type != 1 && pool?.active == true
        #else
        return true
        #endif
    }

    private func forwardUDP(_ query: Data, to client: NWConnection) {
        guard let name = try? DNSMessage.question(of: query).name else {
            failUDP(query, to: client)
            return
        }
        #if SINGBOX_NATIVE
        if let local = localhost(name, query: query) {
            client.send(content: local, completion: .contentProcessed { _ in })
            return
        }
        #endif
        #if MIHOMO_UNIFIED
        if enqueue(query, name: name, complete: { reply in
            client.send(content: reply, completion: .contentProcessed { _ in })
        }) { return }
        #endif
        startUDPForward(query, name: name, servers: destinations(query, name: name)[...], client: client)
    }

    /// Tries the class's resolvers in order and answers SERVFAIL once they are
    /// exhausted, so a dead first server costs one timeout instead of the class.
    private func startUDPForward(_ query: Data, name: String, servers: ArraySlice<String>, client: NWConnection) {
        guard let server = servers.first else { failUDP(query, to: client); return }
        #if MIHOMO_UNIFIED
        guard let permit = pool?.permit(name) else { failUDP(query, to: client); return }
        #endif
        #if SINGBOX_NATIVE
        guard upstreams.servers(for: name).contains(server) else { failUDP(query, to: client); return }
        #endif
        let connection = NWConnection(host: NWEndpoint.Host(server), port: Self.upstreamPort, using: .udp)
        let once = Once()
        let next: @Sendable () -> Void = { [weak self, weak client] in
            guard once.claim() else { return }
            connection.cancel()
            guard let self, let client else { return }
            self.startUDPForward(query, name: name, servers: servers.dropFirst(), client: client)
        }
        connection.stateUpdateHandler = { [weak self, weak client] state in
            guard let self, let client else { return }
            switch state {
            case .ready:
                #if MIHOMO_UNIFIED
                guard self.pool?.permit(name) == permit else { next(); return }
                #endif
                connection.send(content: query, completion: .contentProcessed { error in
                    guard error == nil else { next(); return }
                    connection.receiveMessage { response, _, _, _ in
                        // Only a reply to this very query: another may be forged.
                        guard let response, let parsed = try? DNSMessage.parse(response, answering: query), once.claim()
                        else { next(); return }
                        #if MIHOMO_UNIFIED
                        guard self.pool?.permit(name) == permit else {
                            self.failUDP(query, to: client)
                            connection.cancel()
                            return
                        }
                        #endif
                        guard self.validReply(parsed) else {
                            self.failUDP(query, to: client)
                            connection.cancel()
                            return
                        }
                        let deliver = {
                            client.send(content: response, completion: .contentProcessed { _ in })
                            connection.cancel()
                        }
                        guard self.upstreams.tracksAddresses(for: name) else {
                            // Only the traffic view's names need this one, so the
                            // answer goes out without waiting on the actor.
                            Task { _ = await self.didReceiveResponse(response, name) }
                            return deliver()
                        }
                        // The route and the PF pass must exist before the client
                        // learns the address, so this answer waits on the actor.
                        // It is kept no longer than the route is: see bindingLifetime.
                        Task {
                            let answer = await self.checkedAnswer(response, query: query, name: name, server: server)
                            client.send(content: answer, completion: .contentProcessed { _ in })
                            connection.cancel()
                        }
                    }
                })
            case .failed, .cancelled: next()
            default: break
            }
        }
        connection.start(queue: queue)
        // Also the teardown: the state handler holds `next`, which holds the
        // connection, so the cycle has to be broken whichever way this ended.
        queue.asyncAfter(deadline: .now() + Self.perServerTimeout) {
            next()
            connection.stateUpdateHandler = nil
        }
    }

    private func acceptTCP(_ client: NWConnection) {
        client.stateUpdateHandler = { [weak self, weak client] state in
            if case .ready = state, let client { self?.receiveTCPQuery(from: client) }
        }
        client.start(queue: queue)
    }

    private func receiveTCPQuery(from client: NWConnection) {
        receiveExactly(2, from: client) { [weak self, weak client] header in
            guard let self, let client, let header, header.count == 2 else { client?.cancel(); return }
            let length = Int(header[header.startIndex]) << 8 | Int(header[header.index(after: header.startIndex)])
            guard length > 0, length <= 65_535 else { client.cancel(); return }
            self.receiveExactly(length, from: client) { [weak self, weak client] query in
                guard let self, let client, let query else { client?.cancel(); return }
                self.forwardTCP(query, to: client)
            }
        }
    }

    private func forwardTCP(_ query: Data, to client: NWConnection) {
        guard let name = try? DNSMessage.question(of: query).name else {
            failTCP(query, to: client)
            return
        }
        #if SINGBOX_NATIVE
        if let local = localhost(name, query: query) {
            client.send(content: Self.framed(local), completion: .contentProcessed { _ in client.cancel() })
            return
        }
        #endif
        #if MIHOMO_UNIFIED
        if enqueue(query, name: name, complete: { reply in
            client.send(content: Self.framed(reply), completion: .contentProcessed { _ in client.cancel() })
        }) { return }
        #endif
        startTCPForward(query, name: name, servers: destinations(query, name: name)[...], client: client)
    }

    private func startTCPForward(_ query: Data, name: String, servers: ArraySlice<String>, client: NWConnection) {
        guard let server = servers.first else { failTCP(query, to: client); return }
        #if MIHOMO_UNIFIED
        guard let permit = pool?.permit(name) else { failTCP(query, to: client); return }
        #endif
        #if SINGBOX_NATIVE
        guard upstreams.servers(for: name).contains(server) else { failTCP(query, to: client); return }
        #endif
        let upstream = NWConnection(host: NWEndpoint.Host(server), port: Self.upstreamPort, using: .tcp)
        let once = Once()
        let next: @Sendable () -> Void = { [weak self, weak client] in
            guard once.claim() else { return }
            upstream.cancel()
            guard let self, let client else { return }
            self.startTCPForward(query, name: name, servers: servers.dropFirst(), client: client)
        }
        upstream.stateUpdateHandler = { [weak self, weak client] state in
            guard let self, let client else { return }
            guard case .ready = state else {
                if case .failed = state { next() }
                if case .cancelled = state { next() }
                return
            }
            #if MIHOMO_UNIFIED
            guard self.pool?.permit(name) == permit else { next(); return }
            #endif
            upstream.send(content: Self.framed(query), completion: .contentProcessed { error in
                guard error == nil else { next(); return }
                self.receiveExactly(2, from: upstream) { header in
                    guard let header, header.count == 2 else { next(); return }
                    let size = Int(header[header.startIndex]) << 8 | Int(header[header.index(after: header.startIndex)])
                    guard size > 0 else { next(); return }
                    self.receiveExactly(size, from: upstream) { response in
                        guard let response, let parsed = try? DNSMessage.parse(response, answering: query), once.claim()
                        else { next(); return }
                        #if MIHOMO_UNIFIED
                        guard self.pool?.permit(name) == permit else {
                            self.failTCP(query, to: client)
                            upstream.cancel()
                            return
                        }
                        #endif
                        guard self.validReply(parsed) else {
                            self.failTCP(query, to: client)
                            upstream.cancel()
                            return
                        }
                        let deliver = {
                            client.send(content: Self.framed(response), completion: .contentProcessed { _ in
                                upstream.cancel()
                                client.cancel()
                            })
                        }
                        guard self.upstreams.tracksAddresses(for: name) else {
                            // Only the traffic view's names need this one, so the
                            // answer goes out without waiting on the actor.
                            Task { _ = await self.didReceiveResponse(response, name) }
                            return deliver()
                        }
                        Task {
                            let answer = await self.checkedAnswer(response, query: query, name: name, server: server)
                            client.send(content: Self.framed(answer), completion: .contentProcessed { _ in
                                upstream.cancel()
                                client.cancel()
                            })
                        }
                    }
                }
            })
        }
        upstream.start(queue: queue)
        queue.asyncAfter(deadline: .now() + Self.perServerTimeout) {
            next()
            upstream.stateUpdateHandler = nil
        }
    }

    // A query we cannot forward is answered, not dropped: silence costs the
    // client its own multi-second timeout on a name we already know will fail.
    private func failUDP(_ query: Data, to client: NWConnection) {
        let failure = DNSMessage.serverFailure(for: query)
        guard !failure.isEmpty else { return }
        client.send(content: failure, completion: .contentProcessed { _ in })
    }

    private func failTCP(_ query: Data, to client: NWConnection) {
        let failure = DNSMessage.serverFailure(for: query)
        guard !failure.isEmpty else { client.cancel(); return }
        client.send(content: Self.framed(failure), completion: .contentProcessed { _ in client.cancel() })
    }

    private static func framed(_ message: Data) -> Data {
        var frame = Data([UInt8(message.count >> 8), UInt8(message.count & 0xff)])
        frame.append(message)
        return frame
    }

    private func receiveExactly(_ count: Int, from connection: NWConnection, completion: @escaping @Sendable (Data?) -> Void) {
        ExactReceiver(count: count, connection: connection, completion: completion).start()
    }
}

/// Guards a one-time transition — deliver the answer or move to the next server,
/// never both — against a timeout racing the upstream's own callbacks.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if claimed { return false }
        claimed = true
        return true
    }
}

/// A listener reports its state more than once — ready now, failed later — and a
/// continuation may only be resumed once.
private final class OneShot: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?

    init(_ continuation: CheckedContinuation<Void, Error>) { self.continuation = continuation }

    func finish(_ error: Error?) {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        guard let pending else { return }
        if let error { pending.resume(throwing: error) } else { pending.resume() }
    }
}

private final class ExactReceiver: @unchecked Sendable {
    private let count: Int
    private let connection: NWConnection
    private let completion: @Sendable (Data?) -> Void
    private var data = Data()

    init(count: Int, connection: NWConnection, completion: @escaping @Sendable (Data?) -> Void) {
        self.count = count
        self.connection = connection
        self.completion = completion
    }

    func start() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: count - data.count) { [self] chunk, _, complete, error in
            if let chunk { data.append(chunk) }
            if data.count == count { completion(data) }
            else if complete || error != nil { completion(nil) }
            else { start() }
        }
    }
}
