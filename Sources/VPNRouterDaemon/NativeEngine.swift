#if SINGBOX_NATIVE
import Darwin
import Foundation
import VPNRouterCore

extension CommandRunner {
    func launchNative(_ configuration: Data, onExit: @escaping @Sendable () -> Void) throws -> Process {
        let process = Process()
        let executable = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
        let contents = executable.deletingLastPathComponent().deletingLastPathComponent()
        process.executableURL = contents.lastPathComponent == "Contents"
            ? contents.appendingPathComponent("Resources/VPNTools/sing-box")
            : URL(fileURLWithPath: "/Library/PrivilegedHelperTools/com.vpnrouter/VPNTools/sing-box")
        process.arguments = ["run", "-c", "stdin"]
        // A pipe can fill with 500 rules. Unlink the private file before exec.
        let url = URL(fileURLWithPath: "/var/db/com.vpnrouter/native-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: url) }
        try configuration.write(to: url, options: .withoutOverwriting)
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        try FileManager.default.removeItem(at: url)
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { _ in onExit() }
        try process.run()
        return process
    }
}

/// Access is serialized by RouterCoordinator. Never let a superseded child
/// change the state of its replacement.
final class NativeEngine {
    private var child: Process?
    private var active: NativePlan?
    private(set) var token: UUID?
    private(set) var interface: String?
    private var slot = Int.random(in: 0..<16)
    private var used: [Int: ContinuousClock.Instant] = [:]
    var ready: Bool { child?.isRunning == true && interface != nil }

    func stop() {
        token = nil
        interface = nil
        active = nil
        guard let child else { return }
        used[slot] = ContinuousClock().now.advanced(by: .seconds(120))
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
        // Quarantine recently used subnets across restarts of this daemon session.
        let now = ContinuousClock().now
        used = used.filter { $0.value > now }
        slot = (slot + 1) % 16
        guard used[slot] == nil else { throw failure }
        used[slot] = now.advanced(by: .seconds(120))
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
