#if SINGBOX_NATIVE || MIHOMO_UNIFIED
import Darwin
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
// RouterCoordinator serializes reserve/cancel. A daemon crash leaves the slot consumed.
struct MihomoPoolReservation {
    let slot: Int
    private let boot: UUID
    private let file: URL
    private var returnable: Bool

    init(boot: UUID, file: URL, replacing: Bool) throws {
        self.boot = boot
        self.file = file
        returnable = !replacing
        do {
            slot = try NativePoolCursor.reserve(boot: boot, file: file, limit: 8)
        } catch is DecodingError {
            throw RouterErrorInfo(.routingFailure, "Повреждён счётчик диапазонов FakeIP")
        }
    }

    mutating func publish() { returnable = false }

    mutating func cancel() throws {
        guard returnable else { return }
        returnable = false
        let current = try JSONDecoder().decode(NativePoolCursor.self, from: Data(contentsOf: file))
        guard current.boot == boot, current.next == slot + 1 else { return }
        try JSONEncoder().encode(NativePoolCursor(boot: boot, next: slot)).write(to: file, options: .atomic)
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
