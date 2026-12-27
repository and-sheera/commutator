#if SINGBOX_NATIVE || MIHOMO_UNIFIED
import Darwin
import CryptoKit
import Foundation
import VPNRouterCore

extension CommandRunner {
    // Keep the configuration off the filesystem namespace, even if writing or exec fails.
    static func privateInput(_ data: Data, at url: URL) throws -> FileHandle {
        let failure = RouterErrorInfo(.routingFailure, "Не удалось подготовить закрытую конфигурацию движка")
        let fd = Darwin.open(url.path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw failure }
        let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        do {
            guard Darwin.unlink(url.path) == 0 else { throw failure }
            try input.write(contentsOf: data)
            try input.seek(toOffset: 0)
            return input
        } catch {
            try? input.close()
            throw failure
        }
    }

    func launchNative(_ configuration: Data, warning: (@Sendable (String) -> Void)? = nil,
                      onExit: @escaping @Sendable () -> Void) throws -> Process {
        let process = Process()
        let executable = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
        let contents = executable.deletingLastPathComponent().deletingLastPathComponent()
        #if MIHOMO_UNIFIED
        process.executableURL = contents.lastPathComponent == "Contents"
            ? contents.appendingPathComponent("Resources/VPNTools/mihomo")
            : URL(fileURLWithPath: "/Library/PrivilegedHelperTools/com.vpnrouter/VPNTools/mihomo")
        process.arguments = ["-d", "/var/db/com.vpnrouter/mihomo", "-f", "-"]
        process.environment = ["HOME": "/var/db/com.vpnrouter"]
        #else
        process.executableURL = contents.lastPathComponent == "Contents"
            ? contents.appendingPathComponent("Resources/VPNTools/sing-box")
            : URL(fileURLWithPath: "/Library/PrivilegedHelperTools/com.vpnrouter/VPNTools/sing-box")
        process.arguments = ["run", "-c", "stdin"]
        #endif
        // A pipe can fill with 500 rules. Unlink the private file before exec.
        let url = URL(fileURLWithPath: "/var/db/com.vpnrouter/native-\(UUID().uuidString)")
        let input = try Self.privateInput(configuration, at: url)
        defer { try? input.close() }
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        if let warning {
            let pipe = Pipe()
            let reader = LineAccumulator(onLine: warning)
            let input = pipe.fileHandleForReading
            input.readabilityHandler = { handle in reader.append(handle.availableData) }
            process.standardOutput = pipe
            process.standardError = pipe
            process.terminationHandler = { _ in input.readabilityHandler = nil; onExit() }
        } else {
            process.terminationHandler = { _ in onExit() }
        }
        try process.run()
        return process
    }
}

/// A client can keep a DNS result longer than its TTL, including across
/// daemon restarts. Persist only the boot identity and the next free subnet.
struct NativePoolCursor: Codable {
    let boot: UUID
    let next: Int

    static func reserve(boot: UUID, file: URL, limit: Int = 16) throws -> Int {
        let start: Int
        do {
            let previous = try JSONDecoder().decode(Self.self, from: Data(contentsOf: file))
            start = previous.boot == boot ? previous.next : 0
        } catch CocoaError.fileReadNoSuchFile {
            start = 0
        }
        guard (0...limit).contains(start) else {
            throw RouterErrorInfo(.routingFailure, "Повреждён счётчик диапазонов FakeIP")
        }
        guard start < limit else {
            throw RouterErrorInfo(.routingFailure, "Исчерпаны диапазоны FakeIP. Для нового запуска перезагрузите Mac.")
        }
        try JSONEncoder().encode(Self(boot: boot, next: start + 1)).write(to: file, options: .atomic)
        return start
    }
}

#if MIHOMO_UNIFIED
// Only the DNS queue advances the cursor. The coordinator can revoke the
// session concurrently and must never commit a cache with an uncertain write.
final class MihomoPoolReservation: @unchecked Sendable {
    static let backend: UInt16 = 1053
    private struct Cursor: Codable {
        let boot: UUID
        let next: Int
        let blocks: Int?
        let legacy: Bool?
        let cycle: Int?
        let digest: Data?
    }

    private let lock = NSLock()
    let start: Int
    let legacy: Bool
    private let boot: UUID
    private let file: URL
    private let cache: URL
    private var lanes: [(Set<String>, String)] = []
    private var exits: [String?] = []
    private var permits: [String: UUID] = [:]
    private var next = 0
    private var wrapped = false
    private var stopped = false
    private var needsProof = false
    private var invalidPool = false
    private var inFlight = false
    private var capacity: Int {
        let alignment = min(start.trailingZeroBitCount, legacy ? 3 : 6)
        return (2048 << alignment) - 5
    }
    private static let invalid = RouterErrorInfo(.routingFailure, "Повреждён счётчик диапазонов FakeIP")

    private static func digest(_ url: URL) throws -> Data {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        guard attributes[.type] as? FileAttributeType == .typeRegular,
              let size = attributes[.size] as? Int, (4096...268435456).contains(size) else { throw invalid }
        return Data(SHA256.hash(data: try Data(contentsOf: url, options: .mappedIfSafe)))
    }

    init(boot: UUID, file: URL, cache: URL) throws {
        self.boot = boot
        self.file = file
        self.cache = cache
        var first = 0
        var old = false
        var saved: Data?
        do {
            let state = try JSONDecoder().decode(Cursor.self, from: Data(contentsOf: file))
            if state.boot == boot {
                guard (0...8).contains(state.next) else { throw Self.invalid }
                if let cycle = state.cycle {
                    guard (0..<64).contains(cycle), state.next == 8,
                          let order = state.legacy, state.blocks == nil else { throw Self.invalid }
                    first = cycle
                    old = order
                    saved = state.digest
                } else if let blocks = state.blocks {
                    guard (1...64).contains(blocks), state.next == 8,
                          let order = state.legacy else { throw Self.invalid }
                    first = blocks % 64
                    old = first != 0 && order
                } else {
                    first = (state.next * 8) % 64
                    old = first != 0
                }
            }
        } catch CocoaError.fileReadNoSuchFile {
            // First installation.
        } catch is DecodingError { throw Self.invalid }
        legacy = old
        start = first
        if let saved, (try? Self.digest(cache)) == saved {
            needsProof = true
        } else if FileManager.default.fileExists(atPath: cache.path) {
            try FileManager.default.removeItem(at: cache)
        }
        try persist(nil)
    }

    private func persist(_ digest: Data?) throws {
        let cursor = Cursor(boot: boot, next: 8, blocks: nil, legacy: legacy, cycle: start, digest: digest)
        try JSONEncoder().encode(cursor).write(to: file, options: .atomic)
    }

    var restoring: Bool {
        lock.lock(); defer { lock.unlock() }
        return needsProof
    }

    var needsReplacement: Bool {
        lock.lock(); defer { lock.unlock() }
        return invalidPool
    }

    private func offset(_ address: String) -> Int? {
        guard let ip = IPAddress(address), ip.family == .v4, ip.bytes[0] == 198 else { return nil }
        let second = legacy ? 19 - start / 32 : 18 + start / 32
        let base = (start % 32) * 2048
        let value = (Int(ip.bytes[1]) - second) * 65536 + Int(ip.bytes[2]) * 256 + Int(ip.bytes[3]) - base
        return value >= 4 && value - 3 <= capacity ? value : nil
    }

    func verifyResume(_ address: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !stopped, needsProof, let offset = offset(address) else { return false }
        guard let step = try? MihomoCycle.step(capacity: capacity, next: -1, wrapped: true,
                                              role: "work", answer: offset - 4) else { return false }
        next = step.next
        wrapped = step.wrapped
        needsProof = false
        return true
    }

    func configure(_ rules: [(Set<String>, String)], exits: [String?]) {
        lock.lock(); defer { lock.unlock() }
        lanes = rules
        self.exits = exits
        permits.removeAll()
    }

    // Only the confirmed session can grant access. A rapid close/open must
    // never make a response from the previous permission valid again.
    func publishDNS(unavailable: Set<String>, paused: Bool) {
        lock.lock(); defer { lock.unlock() }
        guard !paused, !stopped, lanes.count == exits.count else {
            permits.removeAll()
            return
        }
        for case let exit? in exits where exit != "REJECT" {
            if unavailable.contains(exit) { permits[exit] = nil }
            else if permits[exit] == nil { permits[exit] = UUID() }
        }
    }

    func permit(_ name: String) -> UUID? {
        lock.lock(); defer { lock.unlock() }
        guard !stopped, !invalidPool, !needsProof, let index = lane(name),
              lanes[index].1 != "blocked", exits.indices.contains(index),
              let exit = exits[index] else { return nil }
        return permits[exit]
    }

    func updateWork(_ domains: Set<String>) {
        lock.lock(); defer { lock.unlock() }
        if !lanes.isEmpty { lanes[0].0 = domains }
    }

    private func lane(_ name: String) -> Int? {
        for (index, row) in lanes.dropLast().enumerated() {
            let domains = row.0
            var suffix = name[...]
            while !suffix.isEmpty {
                if domains.contains(String(suffix)) { return index }
                guard let dot = suffix.firstIndex(of: ".") else { break }
                suffix = suffix[suffix.index(after: dot)...]
            }
        }
        return lanes.indices.last
    }

    private func role(_ name: String) -> String? {
        lane(name).map { lanes[$0].1 }
    }

    var active: Bool {
        lock.lock(); defer { lock.unlock() }
        return !stopped && !invalidPool && !needsProof
    }

    func begin(_ name: String) -> (String, Bool)? {
        lock.lock(); defer { lock.unlock() }
        guard !stopped, !needsProof, !invalidPool, !inFlight,
              let selected = role(name), selected != "blocked",
              let step = try? MihomoCycle.step(capacity: capacity, next: next, wrapped: wrapped,
                                               role: selected, answer: nil) else { return nil }
        inFlight = true
        return (selected, step.marker)
    }

    func accept(_ address: String, name: String, selected: String, marker: Bool) -> Bool? {
        lock.lock(); defer { lock.unlock() }
        guard !stopped, !invalidPool, inFlight else { return nil }
        guard role(name) == selected, let offset = offset(address),
              let step = try? MihomoCycle.step(capacity: capacity, next: next, wrapped: wrapped,
                                               role: selected, answer: offset - 4) else {
            invalidPool = true
            return nil
        }
        next = step.next
        wrapped = step.wrapped
        inFlight = marker
        return step.marker
    }

    // A withdrawn request may have advanced the cursor with a marker.
    // Preserve that advance but do not allocate another address for it.
    func cancelUnsent() {
        lock.lock(); defer { lock.unlock() }
        inFlight = false
    }

    func invalidate() {
        lock.lock(); defer { lock.unlock() }
        invalidPool = true
    }

    func stop() {
        lock.lock(); defer { lock.unlock() }
        stopped = true
    }

    func saveAfterCleanExit() throws {
        lock.lock(); defer { lock.unlock() }
        guard stopped, !needsProof, !invalidPool, !inFlight else { return }
        try persist(Self.digest(cache))
    }
}
#endif

#endif

#if SINGBOX_NATIVE
/// Access is serialized by RouterCoordinator. Never let a superseded child
/// change the state of its replacement.
final class NativeEngine {
    private var child: Process?
    private var active: NativePlan?
    private(set) var token: UUID?
    private(set) var interface: String?
    var ready: Bool { child?.isRunning == true && interface != nil }

    func stop() {
        token = nil
        interface = nil
        active = nil
        guard let child else { return }
        if child.isRunning {
            child.terminate()
            for _ in 0..<50 where child.isRunning { usleep(20_000) }
            if child.isRunning { _ = kill(child.processIdentifier, SIGKILL) }
        }
        child.waitUntilExit()
        self.child = nil
    }

    var missingResolver: Bool {
        active?.lanes.contains { $0.interface != nil && $0.resolver == nil } ?? false
    }

    func matches(_ plan: NativePlan) -> Bool { ready && active == plan }

    func update(_ plan: NativePlan, runner: CommandRunner,
                onExit: @escaping @Sendable (UUID) -> Void) throws {
        stop()
        let failure = RouterErrorInfo(.routingFailure, "sing-box не подтвердил готовность TUN и DNS")
        let current = try runner.checked("/sbin/ifconfig", ["-l"]).stdout.split(whereSeparator: \.isWhitespace)
        guard let name = (80...99).map({ "utun\($0)" }).first(where: { !current.contains(Substring($0)) })
        else { throw failure }
        let bootID = try runner.checked("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"])
        guard let boot = UUID(uuidString: bootID.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        else { throw failure }
        let slot = try NativePoolCursor.reserve(boot: boot,
            file: URL(fileURLWithPath: "/var/db/com.vpnrouter/native-pool.json"))
        let subnet = "198.19.\(slot * 16)"
        let id = UUID()
        let probe = "\(id.uuidString.lowercased()).commutator.test"
        let config = try plan.configuration(tun: name, subnet: subnet, probe: probe)
        token = id
        do {
            let opened = try runner.launchNative(config) { onExit(id) }
            child = opened
            for _ in 0..<40 {
                guard opened.isRunning else { break }
                let device = try runner.run("/sbin/ifconfig", [name])
                if device.status == 0 && device.stdout.contains("inet \(subnet).0 ") {
                    let answer = try runner.run("/usr/bin/dig", ["@127.0.0.1", "+short", "+tries=1", "+time=1", probe, "A"])
                    guard answer.status == 0,
                          answer.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "192.0.2.17",
                          opened.isRunning else { break }
                    interface = name
                    active = plan
                    return
                }
                usleep(50_000)
            }
            throw failure
        } catch {
            stop()
            throw failure
        }
    }
}
#endif
