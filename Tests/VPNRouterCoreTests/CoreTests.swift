import Compression
import Darwin
import Foundation
import Testing
@testable import VPNRouterCore
@testable import VPNRouterDaemon

private let work = UUID(), direct = UUID(), ai = UUID()

#if MIHOMO_UNIFIED
@Test func macClientDNSWithdrawsOnlyTheChangedExit() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }
    let pool = try MihomoPoolReservation(boot: UUID(), file: dir.appendingPathComponent("pool.json"),
                                         cache: dir.appendingPathComponent("cache.db"))
    pool.configure([(["corp.test"], "work"), (["public.test"], "direct"), ([], "personal")],
                   exits: ["lane-0", "lane-1", "lane-2"])
    #expect(pool.permit("corp.test") == nil)
    pool.publishDNS(unavailable: [], paused: false)
    let work = try #require(pool.permit("x.corp.test"))
    let personal = try #require(pool.permit("other.test"))
    let direct = try #require(pool.permit("public.test"))
    let (role, skip) = try #require(pool.begin("x.corp.test"))
    #expect(!skip)
    pool.publishDNS(unavailable: ["lane-0"], paused: false)
    #expect(pool.permit("x.corp.test") == nil)
    #expect(pool.permit("public.test") == direct)
    #expect(pool.permit("other.test") == personal)
    pool.publishDNS(unavailable: ["lane-2"], paused: false)
    // An in-flight lookup must advance the cursor even though the reply
    // must not reach the client after the fast off/on cycle.
    #expect(pool.accept("198.18.0.4", name: "x.corp.test", selected: role, marker: false) != nil)
    #expect(pool.permit("x.corp.test") != work)
    #expect(pool.permit("other.test") == nil)
    #expect(!pool.needsReplacement)
    pool.publishDNS(unavailable: [], paused: false)
    #expect(pool.permit("other.test") != personal)
    let (_, marker) = try #require(pool.begin("public.test"))
    #expect(marker)
    pool.publishDNS(unavailable: [], paused: true)
    #expect(pool.permit("public.test") == nil)
    #expect(pool.accept("198.18.0.5", name: "public.test", selected: "direct", marker: true) == false)
    pool.cancelUnsent()
    pool.publishDNS(unavailable: [], paused: false)
    #expect(pool.permit("public.test") != direct)
    #expect(pool.begin("public.test")?.1 == false)
    pool.stop()
    #expect(pool.permit("public.test") == nil)
}

@Test func macDesktopShowsPendingPowerAndGlobalDenial() {
    var off = RouterStatus()
    off.mihomoResult = "off"
    #expect(off.desktopState(pending: true).phase == "starting")
    #expect(off.desktopState(pending: true).result == "waiting")
    var ready = RouterStatus(protection: .protected, tunnels: [work: .init(phase: .connected)], desiredEnabled: true)
    ready.mihomoResult = "active"
    #expect(ready.desktopState(pending: false).phase == "stopping")
    #expect(ready.desktopState(pending: false).result == "stopping")
    #expect(ready.desktopState(pending: nil).result == "active")
    var denied = ready
    denied.protection = .degraded
    denied.mihomoResult = "blocked"
    #expect(denied.desktopState(pending: false).result == "blocked")
    #expect(denied.shouldNotify(after: ready))
    #expect(!denied.shouldNotify(after: denied))
    #expect(ready.shouldNotify(after: denied))
    var checking = denied
    checking.checkingAfterWake = true
    #expect(checking.desktopState(pending: nil).result == "blocked")
    #expect(!checking.shouldNotify(after: ready))
    #expect(!ready.shouldNotify(after: checking))
    #expect(denied.shouldNotify(after: checking))
    denied.recoveringAfterSleep = true
    #expect(!denied.shouldNotify(after: ready))
    #expect(!ready.shouldNotify(after: denied))
}

@Test func macLoginSettingRequiresSystemConfirmation() {
    var settings = RouterSettings()
    let failure = settings.confirmLoginItem(requested: true, registered: false, needsApproval: false, failure: "отказ")
    #expect(failure?.contains("отказ") == true && !settings.launchAtLogin)
    let pending = settings.confirmLoginItem(requested: true, registered: false, needsApproval: true)
    #expect(pending != nil && !settings.launchAtLogin)
    let success = settings.confirmLoginItem(requested: true, registered: true, needsApproval: false)
    #expect(success == nil && settings.launchAtLogin)
    let removal = settings.confirmLoginItem(requested: false, registered: true, needsApproval: false)
    #expect(removal != nil && settings.launchAtLogin)
}

@Test func macTrafficComparesKnownTunDestinationsAndLiveWorkRules() throws {
    var work = MihomoLane(domains: ["corp.test"], networks: ["10.0.0.0/8"], dns: [])
    work.kind = "openvpn_adapter"
    let direct = MihomoLane(domains: ["public.test"], networks: [], dns: [])
    let rest = MihomoLane(domains: [], networks: [], dns: [])
    let exits: [String?] = ["lane-0", "lane-1", "lane-2"]
    let labels = ["Работа", "Напрямую", "Личный"]
    var policy = MihomoTrafficPolicy(lanes: [work, direct, rest], exits: exits, names: labels)
    func snapshot(_ destination: String, _ chain: [String], kind: String = "Tun") throws -> MihomoControl.Flows {
        let metadata: [String: Any] = ["network": "tcp", "type": kind, "host": "public.test",
                                      "destinationIP": destination, "remoteDestination": "10.0.0.2",
                                      "sourceIP": "192.0.2.1", "sourcePort": "4000", "destinationPort": 443]
        let flow: [String: Any] = ["id": UUID().uuidString, "metadata": metadata, "chains": chain,
                                   "upload": 0, "download": 0, "rule": "DomainSuffix"]
        let data = try JSONSerialization.data(withJSONObject: ["connections": [flow]])
        return try JSONDecoder().decode(MihomoControl.Flows.self, from: data)
    }
    let observed = try snapshot("10.2.3.4", ["lane-1", "guard-lane-1"])
    let row = try #require(policy.sample(observed).first)
    #expect(row.mismatch && row.planned == "Работа" && row.via == "Напрямую")
    #expect(row.source == "192.0.2.1:4000" && row.port == "443")
    let fake = try snapshot("198.18.0.4", ["lane-2"])
    #expect(policy.sample(fake).first?.mismatch == false)
    let ambiguous = try snapshot("10.2.3.4", ["lane-1", "lane-2"])
    #expect(policy.sample(ambiguous).first?.mismatch == false)
    let inner = try snapshot("10.2.3.4", ["lane-2"], kind: "Inner")
    #expect(policy.sample(inner).isEmpty)
    work.networks = []
    policy.updateWork(try MihomoWorkRules(work))
    #expect(policy.sample(observed).first?.mismatch == false)
    let shared = MihomoTrafficPolicy(lanes: [work, direct, rest], exits: ["lane-0", "lane-1", "lane-0"], names: labels)
    let both = try snapshot("10.2.3.4", ["lane-0"])
    #expect(shared.sample(both).first?.mismatch == false)
}

@Test func macMihomoRestoresOnlyCleanCache() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }
    let file = dir.appendingPathComponent("pool.json")
    let cache = dir.appendingPathComponent("cache.db")
    let boot = UUID()
    func openPool() throws -> MihomoPoolReservation {
        try MihomoPoolReservation(boot: boot, file: file, cache: cache)
    }
    let rules: [(Set<String>, String)] = [(["work.test"], "work"), (["public.test"], "direct"), ([], "personal")]
    for i in 0..<80 {
        let pool = try openPool()
        pool.configure(rules, exits: ["lane-0", "DIRECT", "lane-2"])
        #expect(pool.start == 0)
        if i > 0 {
            #expect(!pool.verifyResume("198.18.0.3"))
            #expect(pool.verifyResume("198.19.255.254"))
        }
        let (role, skip) = try #require(pool.begin("first.work.test"))
        #expect(role == "work" && !skip)
        #expect(pool.accept("198.18.0.4", name: "first.work.test", selected: role, marker: false) != nil)
        pool.stop()
        #expect(pool.begin("stale.work.test") == nil)
        try Data(repeating: 1, count: 4096).write(to: cache)
        try pool.saveAfterCleanExit()
    }
    try Data(repeating: 2, count: 4096).write(to: cache)
    let replaced = try openPool()
    #expect(replaced.start == 0 && !replaced.restoring)
    replaced.configure(rules, exits: ["lane-0", "DIRECT", "lane-2"])
    let (direct, skip) = try #require(replaced.begin("public.test"))
    #expect(direct == "direct" && skip)
    #expect(replaced.accept("198.18.0.4", name: "public.test", selected: direct, marker: true) == true)
    #expect(replaced.accept("198.18.0.5", name: "public.test", selected: direct, marker: true) == false)
    #expect(replaced.accept("198.18.0.6", name: "public.test", selected: direct, marker: false) != nil)
    #expect(replaced.begin("other.work.test")?.1 == false)
    #expect(replaced.accept("198.18.0.6", name: "other.work.test", selected: "work", marker: false) == nil)
    #expect(replaced.needsReplacement)
    replaced.stop()
    try replaced.saveAfterCleanExit()
    let fresh = try openPool()
    #expect(!fresh.restoring && fresh.start == 0)
    fresh.configure(rules, exits: ["lane-0", "DIRECT", "lane-2"])
    #expect(fresh.begin("app.public.test")?.0 == "direct")
    fresh.updateWork(["public.test"])
    #expect(fresh.accept("198.18.0.4", name: "app.public.test", selected: "direct", marker: true) == nil)
    // Previous releases persisted only the boot ID and the next subnet.
    struct LegacyCursor: Encodable {
        let boot: UUID
        let next: Int
    }
    try JSONEncoder().encode(LegacyCursor(boot: boot, next: 7)).write(to: file)
    let migrated = try openPool()
    #expect(migrated.legacy && migrated.start == 56)
    try JSONEncoder().encode(LegacyCursor(boot: boot, next: 8)).write(to: file)
    let full = try openPool()
    #expect(full.start == 0 && !full.legacy && !full.restoring)
    for next in [-1, 9] {
        try JSONEncoder().encode(LegacyCursor(boot: boot, next: next)).write(to: file)
        #expect(throws: RouterErrorInfo.self) { try openPool() }
    }
    try Data([0]).write(to: file)
    #expect(throws: RouterErrorInfo.self) { try openPool() }
}

@Test func macMihomoConfigIsPrivateBeforeWriting() throws {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: file) }
    let handle = try CommandRunner.privateInput(Data("fixture".utf8), at: file)
    defer { try? handle.close() }
    #expect(!FileManager.default.fileExists(atPath: file.path))
    var info = stat()
    #expect(fstat(handle.fileDescriptor, &info) == 0)
    #expect(info.st_mode & 0o777 == 0o600)
    #expect(try handle.readToEnd() == Data("fixture".utf8))
    try Data([1]).write(to: file)
    #expect(throws: RouterErrorInfo.self) { try CommandRunner.privateInput(Data(), at: file) }
    #expect(try Data(contentsOf: file) == Data([1]))
}

@Test func mihomoRejectsOversizedMultipartPushWithoutCountingDuplicates() throws {
    var push = PushedOptions()
    let domains = (0..<500).map { "dhcp-option DOMAIN d\($0).test" }.joined(separator: ",")
    let first = try OpenVPNProfileParser.appendPush("PUSH_REPLY,\(domains),push-continuation 2", to: &push)
    #expect(!first)
    _ = try OpenVPNProfileParser.appendPush("PUSH_REPLY,dhcp-option DOMAIN d0.test,push-continuation 2", to: &push)
    #expect(push.domains.count == 500)
    #expect(throws: RouterErrorInfo.self) {
        _ = try OpenVPNProfileParser.appendPush("PUSH_REPLY,dhcp-option DOMAIN extra.test,push-continuation 1", to: &push)
    }
}

@Test func mihomoAcceptsOnlyCompletedOpenVPNPushOnUtun() throws {
    let profile = try OpenVPNProfileParser.parse("client\ndev tun\nremote gateway.test 1194 udp\n")
    let config = try profile.pinnedConfiguration(["gateway.test": "192.0.2.2"], preferring: nil)
    #expect(config.contains("remote 192.0.2.2 1194 udp"))
    var push = PushedOptions()
    let first = try OpenVPNProfileParser.appendPush("PUSH_REPLY,dhcp-option DNS 10.77.0.1,push-continuation 2", to: &push)
    #expect(!first)
    let last = try OpenVPNProfileParser.appendPush("PUSH_REPLY,dhcp-option DOMAIN work.test,route 10.77.0.0 255.255.0.0,push-continuation 1", to: &push)
    #expect(last)
    var lane = MihomoLane(domains: push.domains, networks: push.routes, dns: push.dns)
    lane.kind = "openvpn_adapter"
    lane.adapter = "utun4"
    let plan = try MihomoPlan.compile([lane, lane], physical: "en0", device: "utun80", generation: 0, probe: "fixture.commutator.test")
    #expect(!plan.direct && plan.servers.isEmpty && plan.checks == ["lane-0"])
    let gates = try plan.gates(for: [lane, lane])
    #expect(gates == ["utun4": "lane-0"])
    #expect(plan.config.contains("utun4") && plan.config.contains("10.77.0.1:53#guard-lane-0"))
    #expect(plan.config.contains("DOMAIN-SUFFIX,work.test,guard-lane-0") && plan.config.contains("IP-CIDR,10.77.0.0/16,guard-lane-0"))
}

@Test func macIndependentSwitchesKeepTheirPolicy() {
    let source = RouterSettings(directions: [
        Direction(id: LegacyIDs.work, name: "Работа", path: .vpn(work)),
        Direction(id: LegacyIDs.direct, name: "Напрямую", path: .direct),
        Direction(id: LegacyIDs.personal, name: "Личный", path: .vpn(ai))
    ], defaultDirection: LegacyIDs.personal)
    for workOn in [true, false] {
        for personalOn in [true, false] {
            var next = source
            next.directions[0].enabled = workOn
            next.directions[2].enabled = personalOn
            let count = (workOn ? 0 : 1) + (personalOn ? 0 : 1)
            #expect(next.switches(from: source, openVPN: [work])?.count == count)
            #expect(source.switches(from: next, openVPN: [work])?.count == count)
            #expect(next.blocksPersonal == !personalOn)
            #expect(next.dedicatedWork(openVPN: [work])?.enabled == workOn)
            next.directions[1].enabled = false
            #expect(next.switches(from: source, openVPN: [work]) == nil)
        }
    }
    var shared = source
    shared.directions[2].path = .vpn(work)
    #expect(shared.dedicatedWork(openVPN: [work]) == nil)
    var changed = source
    changed.directions[0].rules.append(.init(kind: .domain, value: "corp.test"))
    #expect(changed.switches(from: source, openVPN: [work]) == nil)
    changed.directions[2].path = .unset
    changed.directions[2].enabled = false
    #expect(!changed.blocksPersonal)
}

@Test func macSwitchesExcludeSleepAndIgnoreStaleDNS() {
    var timer = MihomoOpening(now: 1, paused: false)
    timer.pause(at: 11)
    timer.pause(at: 50)
    #expect(timer.pending(at: 3600))
    timer.resume(at: 3601)
    #expect(timer.pending(at: 3620))
    #expect(!timer.pending(at: 3621))
    let api = MihomoControl(runner: .init { _, _ in
        throw RouterErrorInfo(.routingFailure, "Unexpected controller call")
    }, socket: "/fixture.sock")
    var session = MihomoSession(control: api, device: "utun80", address: "198.19.0.1",
                                endpoints: [], dns: [], direct: true, vpnDNS: ["utun4": ["10.77.0.1"]],
                                gates: ["utun4": "lane-0"], checks: ["lane-0", "lane-3"],
                                initialPush: [:], laneNames: [:], order: [], tunnelByLane: ["lane-3": "personal"],
                                probe: "fixture.commutator.test")
    let round = MihomoDNSRound()
    let stale = round.token
    session.scheduledDNS["lane-0"] = round
    #expect(session.pendingDNS("lane-0", token: stale))
    session.disable("lane-0")
    #expect(session.allowedDNS.isEmpty)
    #expect(!session.pendingDNS("lane-0", token: stale))
    #expect(session.acceptsDNS("lane-3"))
    session.retryDNS["lane-3"] = Date()
    #expect(session.retryByTunnel["personal"] != nil)
    session.disable("lane-3")
    #expect(session.retryByTunnel.isEmpty)
    #expect(session.retryDNS.isEmpty)
    #expect(session.unavailable == Set(["lane-0", "lane-3"]))
    session.disabled.remove("lane-0")
    #expect(!session.acceptsDNS("lane-0"))
    session.closed.remove("utun4")
    #expect(session.unavailable == Set(["lane-3"]))
    #expect(!session.pendingDNS("lane-0", token: stale))
    #expect(session.allowedDNS["utun4"] == ["10.77.0.1"])
}

@Test func macOverlappingDNSProbesShareOneDeadline() {
    var round = MihomoDNSRound()
    let started = round.startSecond()
    let failedFirst = round.receive(success: false, expired: false)
    let extra = round.startSecond()
    let good = round.receive(success: true, expired: false)
    let timeout = round.receive(success: false, expired: true)
    #expect(started && !extra)
    #expect(failedFirst == nil && good == true && timeout == nil)

    var fast = MihomoDNSRound()
    let failure = fast.receive(success: false, expired: false)
    let retry = fast.startSecond()
    #expect(failure == false && !retry)
    for expired in [true, false] {
        var both = MihomoDNSRound()
        _ = both.startSecond()
        let first = both.receive(success: false, expired: false)
        let second = both.receive(success: expired, expired: expired)
        let late = both.receive(success: true, expired: false)
        #expect(first == nil && second == false && late == nil)
    }
}

@Test func macOpenVPNRestartRequiresEstablishedConnection() {
    let ping = "SIGUSR1[soft,ping-restart] received, process restarting"
    let reset = "SIGUSR1[soft,connection-reset] received, process restarting"
    let done = "Initialization Sequence Completed"
    var process = OpenVPNRestart()
    let first = process.consume(ping)
    #expect(first == .reconnecting && !process.reconnecting)
    let connected = process.consume(done)
    #expect(connected == .connected && !process.reconnecting)
    for signal in [ping, reset, "SIGHUP[hard,] received, process restarting"] {
        let event = process.consume(signal)
        #expect(event == .reconnecting && process.reconnecting)
        _ = process.consume(reset)
        _ = process.consume("PUSH: Received control message: 'PUSH_REPLY,route 10.1.0.0 255.255.0.0'")
        #expect(process.reconnecting)
        _ = process.consume(done)
        #expect(!process.reconnecting)
    }
    _ = process.consume(ping)
    _ = process.consume("SIGTERM[hard,] received, process exiting")
    #expect(!process.reconnecting)
    var replacement = OpenVPNRestart()
    _ = replacement.consume(reset)
    #expect(!replacement.reconnecting)
}

@Test func macWakeRecoveryRequiresOpenVPNRestart() {
    let api = MihomoControl(runner: .init { _, _ in
        throw RouterErrorInfo(.routingFailure, "Unexpected controller call")
    }, socket: "/fixture.sock")
    var live = MihomoSession(control: api, device: "utun80", address: "198.19.0.1",
                             endpoints: [], dns: [], direct: true, vpnDNS: ["utun4": ["10.77.0.1"]],
                             gates: ["utun4": "lane-0"], checks: ["lane-0"], initialPush: [:],
                             laneNames: [:], order: [], tunnelByLane: ["lane-0": "work"], probe: "fixture.commutator.test")
    let ready = TunnelStatus(phase: .connected, interfaceName: "utun4")
    let before = RouterStatus(protection: .protected, tunnels: [work: ready, ai: ready], desiredEnabled: true)
    var status = before
    for elapsed in [0.0, 7.0, 0.0, 29.9] {
        #expect(!live.recoveringAfterWake(status, elapsed: elapsed, restarting: []))
    }
    status.protection = .degraded
    status.tunnels[work] = .init(phase: .reconnecting)
    // A missing route alone can close this lane before OpenVPN decides to retry.
    #expect(!live.recoveringAfterWake(status, elapsed: 1, restarting: []))
    #expect(!live.recoveringAfterWake(status, elapsed: nil, restarting: [work]))
    #expect(!live.recoveringAfterWake(status, elapsed: -1, restarting: [work]))
    status.recoveringAfterSleep = live.recoveringAfterWake(status, elapsed: 7, restarting: [work])
    #expect(status.recoveringAfterSleep == true && status.tunnels[work]?.confirmingAfterWake == nil)
    #expect(!status.shouldNotify(after: before))
    #expect(!before.shouldNotify(after: status))
    #expect(live.recoveringAfterWake(status, elapsed: 29.9, restarting: [work]))
    #expect(!live.recoveringAfterWake(status, elapsed: 30, restarting: [work]))
    live.paused = true
    #expect(!live.recoveringAfterWake(status, elapsed: 8, restarting: [work]))
    live.paused = false
    live.needsNewPlan = true
    #expect(!live.recoveringAfterWake(status, elapsed: 8, restarting: [work]))
    live.needsNewPlan = false
    live.opening["work"] = MihomoOpening(now: 0, paused: false)
    #expect(!live.recoveringAfterWake(status, elapsed: 8, restarting: [work]))
    live.opening.removeAll()
    live.retryDNS["lane-0"] = Date()
    #expect(!live.recoveringAfterWake(status, elapsed: 8, restarting: [work]))
    live.retryDNS.removeAll()
    status.tunnels[ai] = .init(phase: .reconnecting)
    #expect(!live.recoveringAfterWake(status, elapsed: 9, restarting: [work]))
    #expect(live.recoveringAfterWake(status, elapsed: 9, restarting: [work, ai]))
    status.tunnels[ai] = .init(phase: .error)
    #expect(!live.recoveringAfterWake(status, elapsed: 9, restarting: [work]))
}

@Test func macPolicyWaitsForConnectedAndKeepsRequiredDNS() throws {
    let control = MihomoControl(runner: .init { _, _ in
        throw RouterErrorInfo(.routingFailure, "Unexpected controller call")
    }, socket: "/fixture.sock")
    let push = PushedOptions(dns: ["10.77.0.1"], domains: ["corp.test"])
    func make(_ enabled: Bool) -> MihomoSession {
        MihomoSession(control: control, device: "utun80", address: "198.19.0.1", endpoints: [], dns: [], direct: true,
                      vpnDNS: enabled ? ["utun4": push.dns] : [:], gates: enabled ? ["utun4": "lane-0"] : [:],
                      checks: enabled ? ["lane-0"] : [], initialPush: ["work": enabled ? push : PushedOptions()],
                      laneNames: [:], order: [], tunnelByLane: enabled ? ["lane-0": "work"] : [:], probe: "fixture.commutator.test")
    }
    var live = make(true)
    var lane = MihomoLane(domains: push.domains, networks: ["203.0.113.42/32"], dns: push.dns)
    lane.kind = "openvpn_adapter"
    live.workRules = try MihomoWorkRules(lane)
    let active = live.workRules
    #expect(live.requiredWorkRules == active)
    live.disable("lane-0")
    #expect(live.requiredWorkRules == MihomoWorkRules.empty)
    live.workBypassed = true
    live.disabled.remove("lane-0")
    #expect(live.requiredWorkRules == MihomoWorkRules.empty)
    live.closed.remove("utun4")
    #expect(live.appliedWorkRules == MihomoWorkRules.empty)
    #expect(live.requiredWorkRules == active)
    live.workBypassed = false
    let changed = PushedOptions(dns: ["10.77.0.2"])
    #expect(live.pushAction("work", device: "utun4", received: changed, connected: false) == .wait)
    #expect(live.pushAction("work", device: "utun4", received: changed, connected: true) == .replace)
    #expect(live.pushAction("work", device: "utun5", received: push, connected: true) == .replace)
    #expect(live.pushAction("work", device: "utun4", received: push, connected: true) == .unchanged)
    let rules = PushedOptions(dns: push.dns, domains: ["other.test"])
    #expect(live.pushAction("work", device: "utun4", received: rules, connected: true) == .updateWork)
    let empty = PushedOptions(domains: ["other.test"])
    let due = Date().addingTimeInterval(5)
    live.retryDNS["lane-0"] = due
    #expect(live.requiredWorkRules == MihomoWorkRules.empty)
    #expect(live.workRules == active)
    #expect(live.missingRequiredDNS("work", received: empty, fallback: []))
    #expect(!live.missingRequiredDNS("work", received: empty, fallback: push.dns))
    #expect(!live.missingRequiredDNS("work", received: changed, fallback: []))
    #expect(live.retryByTunnel["work"] == due)
    let cold = make(false)
    #expect(!cold.missingRequiredDNS("work", received: empty, fallback: []))
    #expect(cold.pushAction("work", device: "utun4", received: empty, connected: true) == .replace)
}

@Test func macOnlyRestoresOwnedPinsAfterWithdrawal() throws {
    let network = directPolicy([]).snapshot
    let ip = "203.0.113.1"
    let ok = "destination: \(ip)\ngateway: 192.168.1.1\ninterface: en0\n"
    for foreign in [true, false] {
        let recorder = Recorder()
        let runner = recordingRunner(recorder) { count, args in
            if args.contains("get") {
                let route = foreign ? "destination: \(ip)\ninterface: utun3\n" : "destination: default\ninterface: en0\n"
                return .init(status: 0, stdout: count == 6 && !foreign ? ok : route, stderr: "")
            }
            if count == 5 && foreign { return .init(status: 1, stdout: "", stderr: "File exists") }
            return nil
        }
        let controller = RouteController(runner: runner)
        #expect(!controller.mihomoEndpoint(ip, network: network, repair: true))
        try controller.bindMihomo([], endpoints: [ip], network: network)
        #expect(!controller.mihomoEndpoint(ip, network: network, repair: false))
        #expect(controller.mihomoEndpoint(ip, network: network, repair: true) == !foreign)
        #expect(recorder.commands.map { $0[2] } == ["get", "add", "get", "get", "add", "get"])
    }
}

@Test func macOpeningAndManualRemovalAreNotOutages() {
    let ready = TunnelStatus(phase: .connected, interfaceName: "utun80")
    var opening = TunnelStatus(phase: .connecting)
    opening.opening = true
    let before = RouterStatus(protection: .protected, tunnels: [ai: ready], desiredEnabled: true)
    var next = RouterStatus(protection: .degraded, tunnels: [work: opening, ai: ready], desiredEnabled: true)
    #expect(!next.shouldNotify(after: before))
    var failed = next
    failed.tunnels[work] = .init(phase: .error)
    #expect(failed.shouldNotify(after: next))
    #expect(!before.shouldNotify(after: failed))
    var recovered = before
    recovered.tunnels[work] = ready
    #expect(recovered.shouldNotify(after: failed))
    #expect(!recovered.shouldNotify(after: next))
    var verifying = next
    verifying.tunnels[work] = .init(phase: .reconnecting)
    verifying.tunnels[work]?.confirmingAfterWake = true
    #expect(!verifying.shouldNotify(after: before))
    #expect(!recovered.shouldNotify(after: verifying))
    #expect(failed.shouldNotify(after: verifying))
    next.tunnels[ai] = .init(phase: .error)
    #expect(next.shouldNotify(after: before))
    next.recoveringAfterSleep = true
    #expect(!next.shouldNotify(after: before))
}

@Test func macFixedRoutesKeepTheirAssignments() {
    let source = RouterSettings()
    let expected = [LegacyIDs.work, LegacyIDs.direct, LegacyIDs.personal]
    for first in source.directions {
        for second in source.directions where second.id != first.id {
            var draft = source
            draft.directions = [first, second] + source.directions.filter { $0.id != first.id && $0.id != second.id }
            let fixed = draft.fixedOrder()
            #expect(fixed.directions.map(\.id) == expected)
            #expect(fixed.directions[1].path == .direct)
            #expect(fixed.defaultDirection == LegacyIDs.personal)
            #expect(fixed == fixed.fixedOrder())
        }
    }
}

@Test func macGatesRejectWrongAcknowledgementAndCloseOnlyOwnFlows() throws {
    let control = MihomoControl(runner: .init { program, args in
        #expect(program == "/usr/bin/curl")
        #expect(args.contains("--unix-socket") && args.contains("/fixture.sock"))
        var output = ""
        if args.contains("http://localhost/connections") {
            output = #"{"connections":[{"id":"00000000-0000-4000-8000-000000000001","chains":["guard-lane-0"],"download":50,"upload":0},{"id":"00000000-0000-4000-8000-000000000002","chains":["lane-3"],"download":25,"upload":0}]}"#
        } else if args.contains("DELETE") {
            #expect(args.contains("http://localhost/connections/00000000-0000-4000-8000-000000000001"))
        } else if args.contains("GET") {
            output = #"{"now":"REJECT"}"#
        }
        return .init(status: 0, stdout: output, stderr: "")
    }, socket: "/fixture.sock")
    try control.select("lane-0", open: false)
    #expect(throws: RouterErrorInfo.self) { try control.select("lane-0", open: true) }
    #expect(throws: RouterErrorInfo.self) { try control.select("DIRECT", open: true) }
    try control.closeFlows(["lane-0"])
    let flows = try control.flows()
    var counters = MihomoCounters()
    let sample = counters.sample(flows, names: ["guard-lane-0":"Работа", "lane-3":"Личный"], order: ["Работа", "Личный"])
    #expect(sample.sample.lanes.map(\.active) == [1, 1])
    #expect(sample.sample.unknown == 0)
}

@Test func macPacketRulesKeepTheOtherExitsWhenWorkCloses() throws {
    let both = try PFController.mihomoRules(physical: "en0", dns: [], tun: "utun80", direct: true,
                                            vpnDNS: ["utun4": ["10.77.0.1"]])
    #expect(both.hasPrefix("block drop out quick on lo0 inet proto { tcp udp } from any to 127.0.0.1 port 1053 user != root\npass quick on lo0 all"))
    #expect(both.contains("on utun4 inet"))
    let partial = try PFController.mihomoRules(physical: "en0", dns: [], tun: "utun80", direct: true)
    #expect(!partial.contains("utun4"))
    #expect(partial.contains("on utun80 inet") && partial.contains("on en0 inet proto { tcp udp } all user root no state"))
    #expect(partial.contains("block drop out quick proto { tcp udp } from any to any port 53"))
    let sleep = try PFController.mihomoRules(physical: "en0", dns: [], endpoints: ["192.0.2.1"])
    #expect(!sleep.contains("utun") && !sleep.contains("all user root"))
    #expect(sleep.hasSuffix("block drop out quick all\n"))
    #expect(throws: RouterErrorInfo.self) {
        try PFController.mihomoRules(physical: "en0", dns: [], tun: "utun4", vpnDNS: ["utun4": ["10.77.0.1"]])
    }
}

@Test func macReconnectAndDNSWarnings() {
    let old = PushedOptions(routes: ["10.1.0.0/16"], dns: ["10.1.0.1"], domains: ["a.test", "b.test"])
    var new = old
    new.domains.reverse()
    new.receivedAt = Date()
    #expect(MihomoSession.samePolicy(old, new))
    new.dns = []
    #expect(!MihomoSession.samePolicy(old, new))
    let dns = MihomoSession.warning("[TCP] dial guard-lane-0 test --> example.test:443 error: dns resolve failed: i/o timeout")
    #expect(dns?.lane == "lane-0" && dns?.check == true)
    let timeout = MihomoSession.warning("[UDP] dial lane-3 test --> example.test:443 error: i/o timeout")
    #expect(timeout?.check == false)
    let dial = "[TCP] dial guard-lane-0 test --> example.test:443 error: "
    #expect(MihomoSession.warning(dial + "dns resolve failed: server failure: SERVFAIL")?.check == true)
    #expect(MihomoSession.warning(dial + "lookup test: i/o timeout\"")?.check == true)
    #expect(MihomoSession.warning("no lane") == nil)
    for (message, reason) in [
        ("lookup servfail.test: no such host", "DNS · имя не найдено"),
        ("lookup timeout.test: couldn't find ip", "DNS · нет IP-адреса"),
        ("dns resolve failed: server failure: NXDOMAIN", "DNS · NXDOMAIN"),
        ("lookup nodata.test: couldn't find ip", "DNS · нет IP-адреса"),
        ("dial tcp: lookup test: NXDOMAIN", "DNS · NXDOMAIN"),
        ("dial tcp: lookup test: i/o timeout", "DNS · тайм-аут"),
        ("dial tcp: lookup test: permission denied", "DNS · доступ запрещён"),
        ("dns resolve failed: NODATA", "DNS · NODATA"),
        ("dns resolve failed: server failure: REFUSED", "DNS · запрос отклонён (REFUSED)"),
        ("dns resolve failed: SERVFAIL", "DNS · ошибка сервера (SERVFAIL)"),
        ("dns resolve failed: server failure: servfail.test", "DNS · причина не уточнена"),
        ("lookup nxdomain", "DNS · причина не уточнена"),
        ("lookup nxdomain.test: connection refused", "DNS · соединение отклонено"),
        ("connect: connection refused", "Соединение отклонено")
    ] {
        let warning = MihomoSession.warning(dial + message)
        #expect(warning?.reason == reason)
        #expect(warning?.check == false)
    }
}

@Test func macDNSDialGroupsCountDomainsAndRepeats() throws {
    let instance = UUID()
    let names = ["lane-0": "Работа", "lane-3": "Личный"]
    let flows = MihomoControl.Flows(connections: [])
    var counters = MihomoCounters()
    func record(_ dial: String, _ seconds: TimeInterval, _ reason: String = "dns resolve failed: couldn't find ip") throws {
        let warning = try #require(MihomoSession.warning(dial + " error: " + reason, instance: instance))
        let name = try #require(names[warning.lane])
        counters.failed(name: name, warning: warning, now: Date(timeIntervalSince1970: seconds))
    }
    let first = "[TCP] dial guard-lane-0 test --> Private.Example.:443"
    try record(first, 0)
    try record("[UDP] dial lane-0 test --> private.example:123", 1)
    try record("[TCP] dial lane-0 test --> second.example:443", 2)
    try record("[TCP] dial lane-0 test --> 192.0.2.1:443", 3)
    try record("[TCP] dial lane-3 test --> private.example:443", 4)
    try record(first, 5, "dns resolve failed: NODATA")
    try record(first, 6, "connection refused")

    let sample = counters.sample(flows, names: names, order: ["Работа", "Личный"])
    #expect(sample.sample.lanes.map(\.failed) == [6, 1])
    #expect(sample.problems.count == 4)
    let data = try IPCCodec.encoder.encode(sample)
    let decoded = try IPCCodec.decoder.decode(EngineMonitor.self, from: data)
    let groups = try #require(decoded.dnsIssues)
    #expect(groups.map(\.count) == [1, 1, 4])
    #expect(groups.map(\.domains) == [1, 1, 2])
    #expect(groups.map(\.repeats) == [0, 0, 1])
    #expect(groups.map(\.unattributed) == [0, 0, 1])
    #expect(groups.compactMap(\.byDomain) == ["", "", "1:2"])
    #expect(groups.map(\.lane) == ["Работа", "Личный", "Работа"])
    #expect(groups.map(\.reason) == ["DNS · NODATA", "DNS · нет IP-адреса", "DNS · нет IP-адреса"])
    let json = String(decoding: data, as: UTF8.self)
    #expect(json.contains(#""dns_issues""#))
    #expect(json.contains(#""by_domain":"1:2""#))
    let report = counters.dialReport(session: 7)
    #expect(report.count == 3)
    let last = try #require(report.last)
    #expect(last.hasPrefix("1970-01-01 00:00:03.000 UTC Сеанс 7 · Подключения Mihomo · lane-0 · DNS · нет IP-адреса"))
    #expect(last.contains("предупреждений TCP=3 UDP=1 · первое=1970-01-01 00:00:00.000 UTC"))
    #expect(last.hasSuffix(" · доменов=2 · повторов=1 · неучтено=1 · по-доменам=1:2"))
    #expect(!report.dropLast().joined().contains("по-доменам="))
    for value in [".example", "192.0.2.1", "resolve failed", "fingerprint"] {
        #expect(!json.lowercased().contains(value))
        #expect(!report.joined().lowercased().contains(value))
    }
    #expect(!report.joined().contains("Работа"))
    var next = MihomoCounters()
    let clean = next.sample(flows, names: names, order: ["Работа", "Личный"])
    #expect(clean.sample.generation != sample.sample.generation)
    #expect(clean.dnsIssues?.isEmpty == true)
    #expect(next.dialReport(session: 8).isEmpty)
}

@Test func macDNSDialGroupsRankRepeatedNamesWithoutRenumbering() throws {
    var counters = MihomoCounters()
    func record(_ number: Int) throws {
        let line = "[TCP] dial lane-0 test --> site\(number).example:443 error: dns resolve failed: NXDOMAIN"
        counters.failed(name: "Работа", warning: try #require(MihomoSession.warning(line)))
    }
    for number in 1...10 { try record(number) }
    for number in (1...10).reversed() { try record(number) }
    let first = try #require(counters.dialReport(session: 1).first)
    #expect(first.hasSuffix(" · по-доменам=1:2,2:2,3:2,4:2,5:2,6:2,7:2,8:2"))
    try record(10)
    try record(9)
    try record(10)
    let sample = counters.sample(.init(connections: []), names: ["lane-0": "Работа"], order: ["Работа"])
    let group = try #require(sample.dnsIssues?.first)
    #expect(group.count == 23)
    #expect(group.domains == 10)
    #expect(group.repeats == 13)
    let breakdown = "10:4,9:3,1:2,2:2,3:2,4:2,5:2,6:2"
    #expect(group.byDomain == breakdown)
    let report = counters.dialReport(session: 1)
    #expect(report.count == 1)
    #expect(report.first?.hasSuffix(" · по-доменам=" + breakdown) == true)
    #expect(!report.joined().contains(".example"))
}

@Test func macDNSDialGroupsAreBounded() throws {
    var counters = MihomoCounters()
    func record(_ host: String) throws {
        let line = "[TCP] dial lane-0 test --> \(host):443 error: dns resolve failed: couldn't find ip"
        let warning = try #require(MihomoSession.warning(line))
        counters.failed(name: "Работа", warning: warning)
    }
    let invalid = ["", "[::1]", "127.0.0.1", "0x7f.0.0.1", ".test", "a..test", "a.test..",
                   "a_b.test", "-a.test", "a-.test", String(repeating: "a", count: 64) + ".test"]
    for host in invalid { try record(host) }
    let unknown = counters.sample(.init(connections: []), names: ["lane-0": "Работа"], order: ["Работа"])
    #expect(unknown.dnsIssues?.first?.unattributed == invalid.count)
    for i in 0...1024 { try record("site\(i).example") }
    try record("site0.example")
    let sample = counters.sample(.init(connections: []), names: ["lane-0": "Работа"], order: ["Работа"])
    let group = try #require(sample.dnsIssues?.first)
    #expect(group.count == 1026 + invalid.count)
    #expect(group.domains == 1024)
    #expect(group.repeats == 1)
    #expect(group.byDomain == "1:2")
    #expect(group.unattributed == 1 + invalid.count)
    for lane in 1...24 {
        let line = "[TCP] dial lane-\(lane) test --> site0.example:443 error: dns resolve failed: NODATA"
        let warning = try #require(MihomoSession.warning(line))
        counters.failed(name: "Выход \(lane)", warning: warning)
    }
    let report = counters.dialReport(session: 1)
    #expect(report.count == 24)
    #expect(!report.joined().contains("lane-0"))
    #expect(report.first?.contains("lane-24") == true)
}

@Test func macWorkProvidersKeepPriorityAndRequireAcknowledgement() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }
    var tap = MihomoLane(domains: ["work.test"], networks: ["10.77.0.0/16"], dns: ["10.77.0.1"])
    tap.kind = "openvpn_adapter"
    tap.adapter = "utun4"
    let old = try MihomoWorkRules(tap)
    tap.domains = ["new.test"]
    let next = try MihomoWorkRules(tap)
    #expect(next.matches("a.new.test"))
    #expect(!next.matches("anew.test"))
    let socket = dir.appendingPathComponent("api.sock").path
    let api = MihomoControl(runner: .init { _, args in
        #expect(args.contains("--unix-socket") && args.contains(socket))
        var output = ""
        if args.contains("http://localhost/providers/rules") {
            output = #"{"providers":{"work-domains":{"ruleCount":1},"work-routes":{"ruleCount":1}}}"#
        } else if args.contains("http://localhost/connections") {
            output = #"{"connections":[{"id":"00000000-0000-4000-8000-000000000001","chains":[],"download":0,"upload":0,"metadata":{"host":"work.test"}},{"id":"00000000-0000-4000-8000-000000000002","chains":[],"download":0,"upload":0,"metadata":{"host":"other.test"}}]}"#
        } else if args.contains("DELETE") {
            #expect(args.contains("http://localhost/connections/00000000-0000-4000-8000-000000000001"))
        } else if args.contains("http://localhost/cache/dns/flush") {
            #expect(args.contains("POST"))
        } else {
            #expect(args.contains("PUT"))
        }
        return .init(status: 0, stdout: output, stderr: "")
    }, socket: socket)
    let rest = MihomoLane(domains: [], networks: [], dns: ["192.0.2.53"])
    let plan = try MihomoPlan.compile([tap, rest], physical: "en0", device: "utun80",
                                      generation: 0, probe: "fixture.commutator.test", liveRoutes: true)
    let text = String(decoding: try api.configuration(plan), as: UTF8.self)
    #expect(text.contains(#""external-controller-unix":"\#(socket)""#))
    #expect(text.contains(#""rule-set:work-domains""#))
    try api.replaceWorkRules(old, with: next)
    let saved = try String(contentsOf: dir.appendingPathComponent("work-domains.txt"), encoding: .utf8)
    #expect(saved.contains("+.new.test"))
    tap.networks = []
    let mismatch = try MihomoWorkRules(tap)
    #expect(throws: RouterErrorInfo.self) { try api.verifyWorkRules(mismatch) }
}

@Test func macOpenVPNHistoryExpiresAndRedactsDNS() {
    var history = MihomoHistory()
    let start = Date()
    history.sample(100, 200, route: "first", at: start)
    history.sample(110, 220, route: "second", at: start.addingTimeInterval(5))
    let summary = history.describe(at: start.addingTimeInterval(91))
    #expect(!summary.contains("first"))
    #expect(summary.contains("10/20 second"))
    let dns = ["192.0.2.1", "192.0.2.2"]
    let reordered = MihomoSession.dnsChange(dns, Array(dns.reversed()))
    #expect(!reordered.contains("192.0.2"))
    #expect(reordered != MihomoSession.dnsChange(dns, dns))
    #expect(reordered != MihomoSession.dnsChange(dns, []))
}

@Test func macEngineAcceptsGeneratedPlan() throws {
    guard let binary = ProcessInfo.processInfo.environment["COMMUTATOR_CHECK_MIHOMO"] else { return }
    var tap = MihomoLane(domains: ["work.test"], networks: ["10.77.0.0/16"], dns: ["10.77.0.1"])
    tap.kind = "openvpn_adapter"
    tap.adapter = "utun4"
    let direct = MihomoLane(domains: [], networks: [], dns: ["192.0.2.53"])
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }
    let api = MihomoControl(runner: .live, socket: dir.appendingPathComponent("api.sock").path)
    let file = dir.appendingPathComponent("fixture.json")
    func validate(_ plan: MihomoPlan, _ scenario: String) throws {
        try api.configuration(plan).write(to: file)
        // Mihomo reports parse errors on stdout. Only these synthetic fixtures may log both streams.
        let result = try CommandRunner.live.run(binary, ["-t", "-d", dir.path, "-f", file.path])
        try #require(result.status == 0, "mihomo -t (\(scenario))\n\(result.stdout)\n\(result.stderr)")
    }

    var personal = MihomoLane(domains: [], networks: [], dns: [])
    personal.kind = "wireguard"
    personal.source = """
        [Interface]
        PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
        Address = 10.77.0.2/32
        DNS = 10.77.0.1
        Jc = 4
        Jmin = 25-35
        Jmax = 150-180
        S1 = 150-180
        S2 = 25-35
        H1 = 150-180
        H2 = 25-35
        H3 = 103
        H4 = 104
        [Peer]
        PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
        Endpoint = 192.0.2.42:51820
        AllowedIPs = 0.0.0.0/0
        PersistentKeepalive = 15
        PersistentKeepalive = 25
        """
    let imported = try AmneziaWGProfileParser.parse(personal.source)
    #expect(imported.setConf.contains("S1 = 150-180"))
    let keepalives = imported.setConf.split(separator: "\n").filter { $0.hasPrefix("PersistentKeepalive") }
    #expect(keepalives == ["PersistentKeepalive = 25"])
    let publicSites = MihomoLane(domains: ["public.test"], networks: [], dns: ["192.0.2.53"])
    let split = try MihomoPlan.compile([tap, publicSites, personal], physical: "en0", device: "utun80",
                                       generation: 0, probe: "fixture.commutator.test")
    #expect(split.config.contains("DOMAIN-SUFFIX,public.test,lane-1"))
    #expect(split.config.contains("MATCH,guard-lane-2"))
    try validate(split, "OpenVPN, direct, AmneziaWG")
    for live in [false, true] {
        let plan = try MihomoPlan.compile([tap, direct], physical: "en0", device: "utun80",
                                          generation: 0, probe: "fixture.commutator.test", liveRoutes: live)
        if live { try api.writeWorkRules(MihomoWorkRules(tap)) }
        try validate(plan, "OpenVPN, liveRoutes=\(live)")
    }
    var local = MihomoLane(domains: ["lan"], networks: [], dns: ["192.0.2.53"])
    local.kind = "local"
    for directOn in [false, true] {
        var lanes = [MihomoPlan.blocked(domains: ["work.test"], networks: ["10.77.0.0/16"])]
        if directOn { lanes.append(MihomoLane(domains: ["public.test"], networks: [], dns: ["192.0.2.53"])) }
        lanes += [local, MihomoPlan.blocked()]
        let plan = try MihomoPlan.compile(lanes, physical: "en0", device: "utun80",
                                          generation: 0, probe: "fixture.commutator.test", idle: true)
        #expect(plan.direct == directOn && plan.checks.isEmpty)
        #expect(plan.config.contains("DOMAIN-SUFFIX,work.test,REJECT"))
        #expect(plan.config.contains("MATCH,REJECT"))
        try validate(plan, "idle, direct=\(directOn)")
    }
}

@Test func unifiedMihomoKeepsMacPriority() throws {
    let first = MihomoLane(domains: ["work.test"], networks: ["10.0.0.0/8"], dns: ["192.0.2.1"])
    let second = MihomoLane(domains: ["dev.work.test"], networks: [], dns: ["192.0.2.2"])
    let rest = MihomoLane(domains: [], networks: [], dns: ["192.0.2.3"])
    let plan = try MihomoPlan.compile([first, second, rest], physical: "en0", device: "utun80",
                                      generation: 0, probe: "fixture.commutator.test")
    #expect(plan.pool == "198.18.0.1/15")
    #expect(plan.config.contains("DOMAIN-SUFFIX,work.test,lane-0"))
    #expect(!plan.config.contains("DOMAIN-SUFFIX,dev.work.test,lane-1"))
    #expect(plan.config.contains("MATCH,lane-2"))
}
#endif

private func domains(_ values: String...) -> [RoutingRule] { values.map { .init(kind: .domain, value: $0) } }
private func networks(_ values: String...) -> [RoutingRule] { values.map { .init(kind: .cidr, value: $0) } }

@Test func theHigherRouteWinsHoweverLongerTheLowerMatch() throws {
    let rules = try RuleSet(lists: [
        (work, domains("corp.ru")),
        (ai, domains("openai.com")),
        (direct, domains("ru", "пример.рф", "api.openai.com")),
    ])
    #expect(rules.classify(domain: "www.example.ru") == .direction(direct))
    #expect(rules.classify(domain: "api.corp.ru") == .direction(work))
    // Longer, but lower on the list: the higher route keeps it.
    #expect(rules.classify(domain: "api.openai.com") == .direction(ai))
    #expect(rules.classify(domain: "xn--e1afmkfd.xn--p1ai") == .direction(direct))
    #expect(rules.classify(domain: "example.com") == nil)
    #expect(RuleSet.normalizeDomain(".РФ.") == "xn--p1ai")
    // The core's reading, as on Windows: digits and dots alone are a mistyped address.
    #expect(RuleSet.normalizeDomain("1.2.3") == nil)
    #expect(throws: RouterErrorInfo.self) { try RuleSet(lists: [(work, domains("1.2.3"))]) }
}

@Test func disabledExceptionsLeaveTrafficWithTheNextDirection() throws {
    let rules = try RuleSet(lists: [
        (direct, [
            RoutingRule(kind: .domain, value: "private.work.test", enabled: false),
            RoutingRule(kind: .domain, value: "public.work.test"),
            RoutingRule(kind: .ip, value: "192.0.2.42", enabled: false),
            RoutingRule(kind: .cidr, value: "2001:db8:1::/48", enabled: false),
        ]),
        (work, domains("work.test") + networks("192.0.2.0/24", "2001:db8::/32")),
    ])
    #expect(rules.classify(domain: "private.work.test") == .direction(work))
    #expect(rules.classify(domain: "public.work.test") == .direction(direct))
    #expect(rules.classify(ip: "192.0.2.42") == work)
    #expect(rules.classify(ip: "2001:db8:1::42") == work)
}

@Test func checkedHostsKeepAddressesAndRestoreEquivalentDisabledRules() throws {
    let disabled = RoutingRule(kind: .cidr, value: "2001:0DB8::7/128", enabled: false)
    var direction = Direction(name: "Работа", path: .direct, rules: [disabled])
    let restored = try direction.addCheckedHost("2001:db8::7")
    #expect(restored == "2001:db8::7")
    #expect(direction.rules.first?.id == disabled.id)
    #expect(direction.rules.first?.enabled == true)
    _ = try direction.addCheckedHost("192.0.2.7")
    _ = try direction.addCheckedHost("2001:0DB8::8")
    _ = try direction.addCheckedHost("Check.Example.")
    _ = try direction.addCheckedHost("check.example")
    #expect(throws: RouterErrorInfo.self) { try direction.addCheckedHost("192.0.2.0/24") }
    #expect(direction.rules.map(\.kind) == [.cidr, .ip, .ip, .domain])
    #expect(direction.rules.map(\.value) == ["2001:0DB8::7/128", "192.0.2.7", "2001:db8::8", "check.example"])
}

@Test func pastedProfilePicksItsEngine() {
    #expect(ExitEngine(profile: " vpn://AAAA\n") == .amneziaWG)
    #expect(ExitEngine(profile: "[Interface]\nPrivateKey = x\n[Peer]\n") == .amneziaWG)
    #expect(ExitEngine(profile: "vless://id@host:443?security=reality#NL") == .xray)
    #expect(ExitEngine(profile: "https://sub.example/abc") == .xray)
}

@Test func openVPNTriesThePickedServerFirstAndTheRestInOrder() throws {
    let profile = try OpenVPNProfileParser.parse("client\ndev tun\nremote a.example 1194 udp\nremote-random\nremote b.example 443 tcp\nremote c.example\n<ca>\nx\n</ca>\n")
    #expect(profile.remotes == [
        .init(host: "a.example", port: "1194", proto: "udp"), .init(host: "b.example", port: "443", proto: "tcp"), .init(host: "c.example"),
    ])
    #expect(profile.configuration(preferring: nil) == profile.sanitizedConfiguration)
    #expect(profile.configuration(preferring: .init(host: "gone.example")) == profile.sanitizedConfiguration)
    let picked = profile.configuration(preferring: profile.remotes[2]).components(separatedBy: "\n").filter { $0.hasPrefix("remote") }
    #expect(picked == ["remote c.example", "remote a.example 1194 udp", "remote b.example 443 tcp"])
}

@Test func aPastedLinkStandsForItsSite() {
    #expect(RoutingDraft.site("https://cloudflare.com/cdn-cgi/trace") == "cloudflare.com")
    #expect(RoutingDraft.site("site.org") == "site.org")
    #expect(RoutingDraft.site("10.0.0.0/8") == "10.0.0.0/8")
}

@Test func routesSurviveTheClipboardAndRejectAnythingElse() throws {
    let vpn = UUID()
    let settings = RouterSettings(directions: [
        .init(id: work, name: "Работа", path: .vpn(vpn), rules: domains("corp.example.com") + networks("10.0.0.0/8")),
        .init(id: direct, name: "Напрямую", path: .direct, rules: domains(".ru", "example.com")),
    ], defaultDirection: nil)
    let draft = RoutingDraft(settings: settings)
    let expectedExport = "# Коммутатор: маршруты. Импорт — в разделе «Маршруты».\n"
        + "[Работа]\ncorp.example.com\n10.0.0.0/8\n[Напрямую]\n.ru\nexample.com\n"
    #expect(try draft.exported() == expectedExport)
    // Onto the same routes, by name: everything comes back as it was.
    #expect(try draft.importing(expectedExport) == draft)
    #expect(throws: RouterErrorInfo.self) { try draft.importing("просто текст из буфера") }
    // The import checks the lists at once and changes nothing if one has a line that is not a rule.
    #expect(throws: RouterErrorInfo.self) { try draft.importing(expectedExport + "[Новое]\nnot a site!\n") }
    // The export refuses a line the import would read as a comment or a new route.
    var commented = draft
    commented.texts[work] = "# заметка"
    #expect(throws: RouterErrorInfo.self) { try commented.exported() }

    // On a Mac without these routes they arrive off and with no VPN: run as
    // direct, work sites would leave through the network.
    let elsewhere = try RoutingDraft(settings: .init(directions: [], defaultDirection: nil)).importing(draft.exported())
    #expect(elsewhere.directions.map(\.name) == ["Работа", "Напрямую"])
    #expect(elsewhere.directions.allSatisfy { !$0.enabled && $0.path == .unset })
    #expect(elsewhere.texts[elsewhere.directions[0].id] == "corp.example.com\n10.0.0.0/8")

    // An export from before routes lands in the routes its lists became.
    let old = try draft.importing("[openvpn]\nnew.corp.example\n[direct]\n.ru\n.рф\n")
    #expect(old.directions.count == 2)
    #expect(old.texts[work] == "new.corp.example")
    #expect(old.texts[direct] == ".ru\n.рф")
    // Unless a route is named so: then the names are its own.
    var named = draft
    named.directions[1].name = "direct"
    #expect(try named.importing("[direct]\n.рф\n").texts[direct] == ".рф")

    var edited = draft
    edited.texts[work] = "https://site.org/path?q=1"
    #expect(try edited.applied(to: settings).directions[0].rules.map(\.value) == ["site.org"])
    edited.texts[work] = "not a site!"
    #expect(throws: RouterErrorInfo.self) { try edited.applied(to: settings) }

    // The rest's route shows no rules, so it applies none, whatever the text held.
    edited.defaultDirection = work
    #expect(try edited.applied(to: settings).directions[0].rules.isEmpty)

    // An export tells routes apart by name, so two with one name would merge.
    edited.defaultDirection = nil
    edited.directions[1].name = "работа "
    #expect(throws: RouterErrorInfo.self) { try edited.applied(to: settings) }
}

@Test func serversOfOneSubscriptionThatDifferOnlyByPortAreToldApart() {
    let servers: [XraySummary.Server] = [
        .init(name: "US", protocolName: "vless", host: "us.example", port: 443),
        .init(name: "US", protocolName: "vless", host: "us.example", port: 8443),
        .init(name: "US", protocolName: "trojan", host: "us.example", port: 8443),
    ]
    func pick(_ choice: ServerChoice) -> Int? {
        servers.firstIndex { choice.matches(name: $0.name, host: $0.host, port: $0.port, protocolName: $0.protocolName) }
    }
    #expect(servers.indices.allSatisfy { pick(.init(servers[$0])) == $0 })
    // A pick saved before ports were kept still finds its server.
    #expect(pick(.init(name: "US", host: "us.example")) == 0)
    #expect(pick(.init(name: "DE", host: "us.example")) == nil)
}

@Test func nettopRowsYieldOutboundFlowsAndTheirProcess() {
    #expect(ObservedFlow.parse("tcp4 192.168.1.204:64917<->17.57.146.140:5223,en0,Established,")
        == .init(proto: "tcp", address: "17.57.146.140", port: "5223", interface: "en0"))
    #expect(ObservedFlow.parse("udp6 fd00::2.5353<->2a00:1450::1.443,utun8,,")
        == .init(proto: "udp", address: "2a00:1450::1", port: "443", interface: "utun8"))
    #expect(ObservedFlow.parse("tcp4 *:5959<->*:*,,Listen,") == nil)
    #expect(ObservedFlow.parse("udp4 192.168.1.2:62904<->127.0.0.1:53,lo0,Loop,") == nil)
    #expect(ObservedFlow.parse("udp6 fe80::1%awdl0.53734<->fe80::cc18:92ff:fea5:72a4%awdl0.53735,awdl0,,") == nil)
    #expect(ObservedFlow.parse("tcp4 169.254.1.2:5000<->169.254.7.8:7000,en0,Established,") == nil)
    #expect(ObservedFlow.process("Google Chrome He.812,,,").map { "\($0.name).\($0.pid)" } == "Google Chrome He.812")
    #expect(ObservedFlow.process(",interface,state,") == nil)
    #expect(PingOutput.averageMilliseconds("round-trip min/avg/max/stddev = 0.081/0.133/0.168/0.037 ms") == 0.133)
    #expect(PingOutput.averageMilliseconds("3 packets transmitted, 0 packets received, 100.0% packet loss") == nil)
}

@Test func liveLogHandsOutOnlyNewLinesAndEverythingAfterADaemonRestart() {
    let path = NSTemporaryDirectory() + "vpnrouter-live-\(UUID().uuidString).log"
    defer { try? FileManager.default.removeItem(atPath: path) }
    let log = TunnelLog(path: path)
    log.write("router", "one")
    let first = log.lines(after: 0)
    log.write("router", "two")
    let second = log.lines(after: first.next)
    #expect(first.lines.count == 1 && first.lines[0].hasSuffix("[router] one"))
    #expect(second.lines.count == 1 && second.lines[0].hasSuffix("[router] two"))
    #expect(log.lines(after: second.next).lines.isEmpty)
    #expect(log.lines(after: 99).lines.count == 2)
}

@Test func networksGoToTheHigherRouteEvenWhenALowerOneIsNarrower() throws {
    let rules = try RuleSet(lists: [
        (work, networks("10.20.0.0/16", "172.16.0.0/12")),
        (direct, networks("10.0.0.0/8", "172.16.10.0/24", "2001:db8::/32")),
    ])
    #expect(rules.classify(ip: "10.1.2.3") == direct)
    #expect(rules.classify(ip: "10.20.2.3") == work)
    #expect(rules.classify(ip: "172.16.10.1") == work)
    #expect(rules.classify(ip: "2001:db8::1") == direct)
    #expect(rules.classify(ip: "8.8.8.8") == nil)
    #expect(CIDR("10.20.99.7/16")?.description == "10.20.0.0/16")
    #expect(CIDR("2001:db8:1::abcd/48")?.description == "2001:db8:1::/48")
}

@Test func openVPNRejectsTapAndExtractsRoutes() throws {
    #expect(throws: RouterErrorInfo.self) {
        try OpenVPNProfileParser.parse("client\ndev tap\nremote vpn.example\n<ca>\nx\n</ca>\n")
    }
    let profile = try OpenVPNProfileParser.parse("""
        client
        dev tun
        remote vpn.example 1194
        auth-user-pass
        route 10.20.0.0 255.255.0.0
        route 198.51.100.10 255.255.255.255 net_gateway
        redirect-gateway def1
        <ca>
        test
        </ca>
        """)
    #expect(profile.requiresCredentials)
    // net_gateway leaves through the ordinary network, not this tunnel.
    #expect(profile.staticRoutes == ["10.20.0.0/16"])
    #expect(profile.dangerousDirectives.isEmpty)
    #expect(!profile.sanitizedConfiguration.contains("redirect-gateway def1"))
    let tail = "route-noexec\npull-filter ignore redirect-gateway\nauth-retry interact\n"
    #expect(profile.sanitizedConfiguration.hasSuffix("auth-user-pass\n<ca>\ntest\n</ca>\n" + tail))
    let blocks = "<ca>\nfirst\nsecond\n</ca>\n<cert>\nthird\n</cert>\n"
    let withoutLogin = try OpenVPNProfileParser.parse("client\ndev tun\nremote vpn.example\n" + blocks)
    #expect(!withoutLogin.sanitizedConfiguration.contains("auth-user-pass"))
    #expect(withoutLogin.sanitizedConfiguration.hasSuffix(blocks + tail))
    // Scripts and plugins refuse the import now, approved or not.
    for line in ["up /trusted/script", "--up /trusted/script", "config /tmp/other.conf", "route not-an-ip 255.255.255.0"] {
        #expect(throws: RouterErrorInfo.self) {
            try OpenVPNProfileParser.parse("client\ndev tun\nremote vpn.example\n\(line)\n", allowUnsafe: true)
        }
    }
    let linux = try OpenVPNProfileParser.parse("client\ndev tun\nremote vpn.example\nscript-security 2\nup /etc/openvpn/update-resolv-conf\ndown /etc/openvpn/update-resolv-conf\n")
    #expect(!linux.sanitizedConfiguration.contains("update-resolv-conf"))
    #expect(!linux.sanitizedConfiguration.contains("script-security"))
}

@Test func pushedOpenVPNOptionsDiscardInvalidAddresses() {
    let pushed = OpenVPNProfileParser.pushedOptions(from: ">PUSH:Received control message: 'PUSH_REPLY,route 10.20.1.7 255.255.0.0,route injected 255.255.255.0,route-ipv6 2001:db8::1/48,dhcp-option DNS 10.0.0.53,dhcp-option DNS invalid'")
    #expect(pushed.routes == ["10.20.0.0/16", "2001:db8::/48"])
    #expect(pushed.dns == ["10.0.0.53"])
}

@Test func amneziaRejectsScriptsAndMultiplePeers() {
    #expect(throws: RouterErrorInfo.self) {
        try AmneziaWGProfileParser.parse("""
            [Interface]
            PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
            Address = 10.0.0.2/32
            PostUp = touch /tmp/owned
            [Peer]
            PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
            Endpoint = vpn.example:51820
            AllowedIPs = 0.0.0.0/0
            """)
    }
}

@Test func amneziaParserProducesSetConf() throws {
    let profile = try AmneziaWGProfileParser.parse("""
        [Interface]
        PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
        Address = 10.0.0.2/32, fd00::2/128
        DNS = 1.1.1.1
        Jc = 4

        [Peer]
        PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
        Endpoint = vpn.example:51820
        AllowedIPs = 0.0.0.0/0, ::/0
        """)
    #expect(profile.endpoint == "vpn.example:51820")
    #expect(profile.supportsIPv6)
    #expect(profile.protocolTitle == "AmneziaWG")
    #expect(profile.setConf.contains("PersistentKeepalive = 25"))
    #expect(!profile.setConf.contains("Address ="))

    let wireGuard = try AmneziaWGProfileParser.parse("""
        [Interface]
        PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
        Address = 10.0.0.2/32
        SaveConfig = true

        [Peer]
        PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
        Endpoint = vpn.example:51820
        AllowedIPs = 0.0.0.0/0
        """)
    #expect(wireGuard.protocolTitle == "WireGuard")
    // A wg-quick key: awg setconf would reject the whole profile over it.
    #expect(!wireGuard.setConf.contains("SaveConfig"))
}

/// Mirrors Qt's `qCompress`: 4-byte big-endian uncompressed size, then a zlib
/// stream with its Adler-32 trailer, which the core checks; base64url with no
/// padding.
private func makeVpnLink(_ json: [String: Any]) throws -> String {
    let data = try JSONSerialization.data(withJSONObject: json)
    let source = [UInt8](data)
    var compressed = [UInt8](repeating: 0, count: source.count + 64)
    let compressedCount = compressed.withUnsafeMutableBufferPointer { dst in
        source.withUnsafeBufferPointer { src in
            compression_encode_buffer(dst.baseAddress!, dst.count, src.baseAddress!, src.count, nil, COMPRESSION_ZLIB)
        }
    }
    var blob = Data()
    var size = UInt32(source.count).bigEndian
    withUnsafeBytes(of: &size) { blob.append(contentsOf: $0) }
    blob.append(contentsOf: [0x78, 0xDA])
    blob.append(contentsOf: compressed[0..<compressedCount])
    var a: UInt32 = 1, b: UInt32 = 0
    for byte in source { a = (a + UInt32(byte)) % 65521; b = (b + a) % 65521 }
    var checksum = ((b << 16) | a).bigEndian
    withUnsafeBytes(of: &checksum) { blob.append(contentsOf: $0) }
    let base64 = blob.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    return "vpn://" + base64
}

private let testAmneziaNativeConfig = """
    [Interface]
    Address = 10.8.1.2/32
    DNS = 1.1.1.1, 1.0.0.1
    PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
    Jc = 4

    [Peer]
    PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
    PresharedKey = cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrMTI=
    AllowedIPs = 0.0.0.0/0, ::/0
    Endpoint = vpn.example:51820
    PersistentKeepalive = 25
    """

/// testAmneziaNativeConfig in an "amnezia-awg2" container with mtu "1376",
/// packed by Python's zlib the way Qt packs it: the helper above shares the
/// decoder's framework, so only this catches a mismatch with the real format.
private let qtPackedAmneziaLink = "vpn://AAACNnicjVFhT8IwEP0rpJ9xbENUSPiAinMQyRQzcIyYbjugseuWtgyQ8N-9bUT9ZEzb5N57d5e7viOJM6EpEyAV6TUWxx-MkNBUwCejF3S3tkkT8W6N9JFwqvQ7Zq5YickxJDUIEYVk4QoNckVjWIahGCSJBKUa_YZlGjeGZditto38_WRackZ1mhiYeCwUPMkKqmEMB9Snjq8ipzuP2iMVDDc8cvaFb3cPkfPiBrO9iqykiNP9x9Or28faUYw1lxjgXXgAspzA20acxXW_2PF5nGoO81sezEcymPNdMPMP1PY739rsgb3Zz_1qFlAbKiE5Vz9O5H_eeZoB59kOEtcrtzerBc2W2Wz0ei0T5aFI8owJjWKRCwP2NM059DrWjV3KHnrClAahxwA55awAzLQ7IToRklRv69-22tdXNbXJlJ7QFGr-V8tazjOpS6nqfyKn0xIdTWBFt1zf_eV6IpRV8mevyOkLYwS2MA"

private func makeAmneziaShareLink(container: String = "amnezia-awg", protoKey: String = "awg", lastConfig: [String: Any]? = nil) throws -> String {
    let lastConfig = lastConfig ?? ["config": testAmneziaNativeConfig, "hostName": "vpn.example", "port": 51820]
    let lastConfigString = String(data: try JSONSerialization.data(withJSONObject: lastConfig), encoding: .utf8)!
    return try makeVpnLink([
        "containers": [["container": container, protoKey: ["last_config": lastConfigString]]],
        "defaultContainer": container,
        "dns1": "1.1.1.1",
    ])
}

@Test func amneziaVpnLinkUnpacksToTheEmbeddedNativeConfig() throws {
    // The MTU Amnezia keeps beside the text comes along into [Interface].
    let unpacked = try AmneziaWGProfileParser.nativeConfig(fromVpnLink: qtPackedAmneziaLink)
    #expect(unpacked == testAmneziaNativeConfig.replacingOccurrences(of: "[Interface]", with: "[Interface]\nMTU = 1376"))
    let profile = try AmneziaWGProfileParser.parse(unpacked)
    #expect(profile.endpoint == "vpn.example:51820")
    #expect(profile.dnsServers == ["1.1.1.1", "1.0.0.1"])
    #expect(profile.mtu == 1376)

    #expect(try AmneziaWGProfileParser.nativeConfig(fromVpnLink: makeAmneziaShareLink()) == testAmneziaNativeConfig)
    // A plain WireGuard container (no AmneziaWG obfuscation) is accepted too.
    let wgLink = try makeAmneziaShareLink(container: "amnezia-wireguard", protoKey: "wireguard")
    #expect(try AmneziaWGProfileParser.nativeConfig(fromVpnLink: wgLink) == testAmneziaNativeConfig)

    // Amnezia keeps the template's DNS placeholders and the servers at the top level.
    let templated = testAmneziaNativeConfig.replacingOccurrences(of: "DNS = 1.1.1.1, 1.0.0.1", with: "DNS = $PRIMARY_DNS, $SECONDARY_DNS")
    let templatedLink = try makeVpnLink([
        "containers": [["container": "amnezia-awg", "awg": ["last_config": String(data: try JSONSerialization.data(withJSONObject: ["config": templated]), encoding: .utf8)!]]],
        "dns1": "172.16.0.53",
    ])
    let filled = try AmneziaWGProfileParser.parse(AmneziaWGProfileParser.nativeConfig(fromVpnLink: templatedLink))
    #expect(filled.dnsServers == ["172.16.0.53", "1.0.0.1"])
}

@Test func amneziaVpnLinkRejectsWhatItCannotUnpack() throws {
    #expect(throws: RouterErrorInfo.self) { try AmneziaWGProfileParser.nativeConfig(fromVpnLink: "not-a-link") }
    // A 4 GB size in the header must fail before anything is allocated.
    #expect(throws: RouterErrorInfo.self) {
        try AmneziaWGProfileParser.nativeConfig(fromVpnLink: "vpn://" + Data([0xFF, 0xFF, 0xFF, 0xFF, 0x78, 0xDA, 0x03, 0x00]).base64EncodedString())
    }
    #expect(throws: RouterErrorInfo.self) { try AmneziaWGProfileParser.nativeConfig(fromVpnLink: "vpn://not-valid-base64!!!") }
    #expect(throws: RouterErrorInfo.self) { try AmneziaWGProfileParser.nativeConfig(fromVpnLink: "vpn://" + Data("garbage".utf8).base64EncodedString()) }
    #expect(throws: RouterErrorInfo.self) { try AmneziaWGProfileParser.nativeConfig(fromVpnLink: makeVpnLink(["hostName": "vpn.example"])) }
    #expect(throws: RouterErrorInfo.self) { try AmneziaWGProfileParser.nativeConfig(fromVpnLink: makeVpnLink(["containers": [["container": "amnezia-openvpn"]]])) }
    #expect(throws: RouterErrorInfo.self) { try AmneziaWGProfileParser.nativeConfig(fromVpnLink: makeAmneziaShareLink(lastConfig: ["hostName": "vpn.example"])) }
}

@Test func dnsParsesCompressedARecord() throws {
    let packet: [UInt8] = [
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x63, 0x6f, 0x72, 0x70, 0x02, 0x72, 0x75, 0x00, 0x00, 0x01, 0x00, 0x01,
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
        10, 20, 30, 40,
    ]
    let message = try DNSMessage.parse(Data(packet))
    #expect(message.questions == [.init(name: "corp.ru", type: 1)])
    #expect(message.addresses == [.init(name: "corp.ru", address: "10.20.30.40", ttl: 60)])
    #expect(message.cnames.isEmpty)
}

@Test func dnsFollowsCNAMEAndUsesShortestTTL() throws {
    let packet: [UInt8] = [
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
        0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01,
        0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x08,
        0x05, 0x61, 0x6c, 0x69, 0x61, 0x73, 0xc0, 0x10,
        0x05, 0x61, 0x6c, 0x69, 0x61, 0x73, 0xc0, 0x10,
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
        203, 0, 113, 8,
    ]
    let message = try DNSMessage.parse(Data(packet))
    #expect(message.cnames == [.init(name: "www.example.com", canonicalName: "alias.example.com", ttl: 30)])
    #expect(message.addresses == [.init(name: "alias.example.com", address: "203.0.113.8", ttl: 30)])
}

@Test func firewallIsFailClosedPerRoute() throws {
    let policy = try FirewallPolicyRenderer.render(.init(
        physicalInterface: "en0",
        control: ["1.1.1.1"],
        lan: ["192.168.1.0/24"],
        lanes: [
            .init(interface: "utun4", addresses: ["10.20.0.0/16"]),
            .init(direct: true, addresses: ["203.0.113.2"]),
            // Its VPN is down and it blocks meanwhile: no pass rule at all.
            .init(addresses: ["198.51.100.7"]),
        ],
        tunnels: ["utun4"]
    ))
    #expect(policy.contains("pass out quick on utun4 to { <lane0v4>, <lane0v6> }"))
    #expect(policy.contains("block drop out quick to { <lane0v4>, <lane0v6> }"))
    #expect(policy.contains("pass out quick on en0 to { <lane1v4>, <lane1v6> }"))
    #expect(!policy.contains("to { <lane2v4>, <lane2v6> } no state"))
    #expect(policy.contains("block drop out quick to { <lane2v4>, <lane2v6> }"))
    // Only after every route's own rules: a tunnel up passes what reaches it.
    #expect(policy.range(of: "pass out quick on utun4 all")!.lowerBound > policy.range(of: "block drop out quick to { <lane2v4>")!.lowerBound)
    #expect(!policy.contains("pass out quick on en0 all"))
    #expect(policy.hasSuffix("block drop out quick all\n"))
    // Xcode reaches an iPhone over link-local and ULA on interfaces of its own;
    // ULA passes only after the lanes, which may claim such networks.
    #expect(policy.contains("pass out quick to { 169.254.0.0/16, 224.0.0.0/4, fe80::/10, ff00::/8 } no state"))
    #expect(policy.range(of: "pass out quick to fc00::/7")!.lowerBound > policy.range(of: "block drop out quick to { <lane2v4>")!.lowerBound)
    let restDirect = try FirewallPolicyRenderer.render(.init(physicalInterface: "en0", lanes: [.init(interface: "utun4")], tunnels: ["utun4"], directByDefault: true))
    #expect(restDirect.hasSuffix("pass out quick on en0 all no state\nblock drop out quick all\n"))
}

@Test func macOSAcceptsGeneratedPFSyntax() throws {
    let policy = try FirewallPolicyRenderer.render(.init(
        physicalInterface: "en0",
        control: ["1.1.1.1"],
        lan: ["192.168.1.0/24", "fe80::/10"],
        lanes: [
            .init(interface: "utun4", addresses: ["10.20.0.0/16", "2001:db8::/32"]),
            .init(direct: true, addresses: ["203.0.113.2", "2001:db8:1::/48"]),
            .init(interface: "utun101", direct: false, addresses: []),
        ],
        tunnels: ["utun4", "utun5", "utun101"],
        directByDefault: true
    ))
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("commutator-\(UUID().uuidString).pf")
    try policy.write(to: url, atomically: true, encoding: .utf8)
    defer { try? FileManager.default.removeItem(at: url) }
    let process = Process()
    let error = Pipe()
    process.executableURL = URL(fileURLWithPath: "/sbin/pfctl")
    process.arguments = ["-nf", url.path]
    process.standardError = error
    try process.run()
    process.waitUntilExit()
    let message = String(decoding: error.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    #expect(process.terminationStatus == 0, "PF syntax error: \(message)")
}

@Test func dnsRejectsPointerLoop() {
    let packet: [UInt8] = [
        0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        0xc0, 0x0c, 0, 1, 0, 1,
    ]
    #expect(throws: RouterErrorInfo.self) { try DNSMessage.parse(Data(packet)) }
}

@Test func dnsRefusesDuplicateQuestionsWithoutCrashing() throws {
    let packet = Data([
        0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0,
        1, 97, 0, 0, 1, 0, 1,
        1, 97, 0, 0, 1, 0, 1,
    ])
    // A standard query has one question; the shared core refuses the rest.
    #expect(throws: RouterErrorInfo.self) { try DNSMessage.parse(packet) }
}

@Test func dnsReplyMustAnswerTheQueryAndItsLabelsKeepTheirDots() throws {
    let query = Data([
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x09, 0x65, 0x76, 0x69, 0x6c, 0x2e, 0x63, 0x6f, 0x72, 0x70, 0x02, 0x72, 0x75, 0x00, 0x00, 0x01, 0x00, 0x01,
    ])
    // One label "evil.corp" under ru is not a name under corp.ru.
    #expect(try DNSMessage.question(of: query).name == "evil\\046corp.ru")
    var reply = query
    reply[2] = 0x81
    reply[3] = 0x80
    #expect(try DNSMessage.parse(reply, answering: query).questions.first?.name == "evil\\046corp.ru")
    reply[1] = 0x35
    #expect(throws: RouterErrorInfo.self) { try DNSMessage.parse(reply, answering: query) }
    #expect(DNSMessage.upstream(traffic: "tunnel", ownDNS: false) == "network")
    #expect(DNSMessage.upstream(traffic: "blocked", ownDNS: true) == "none")
}

@Test func firewallRejectsUntrustedTableValues() {
    #expect(throws: RouterErrorInfo.self) {
        try FirewallPolicyRenderer.render(.init(
            physicalInterface: "en0",
            lanes: [.init(addresses: ["10.0.0.0/8 } pass out all"])]
        ))
    }
}

@Test func routeReconcileRollsBackAfterCommandFailure() throws {
    let recorder = Recorder()
    let runner = recordingRunner(recorder) { count, _ in
        count == 2 ? .init(status: 1, stdout: "", stderr: "injected failure") : nil
    }
    let controller = RouteController(runner: runner)
    #expect(throws: RouterErrorInfo.self) {
        try controller.reconcile(directPolicy(["203.0.113.1", "203.0.113.2"]))
    }
    #expect(recorder.joined.count == 3)
    #expect(recorder.joined.last?.contains(" delete ") == true)
}

@Test func protectionStateRequiresEveryTunnelHealthy() {
    let connecting = TunnelStatus(phase: .connecting)
    let open = TunnelStatus(phase: .connected, interfaceName: "utun4")
    let awg = TunnelStatus(phase: .connected, interfaceName: "utun5")
    #expect(ProtectionState.evaluate(desiredEnabled: false, tunnels: [open, awg]) == .off)
    #expect(ProtectionState.evaluate(desiredEnabled: true, tunnels: [connecting, connecting]) == .starting)
    #expect(ProtectionState.evaluate(desiredEnabled: true, tunnels: [open, connecting]) == .starting)
    #expect(ProtectionState.evaluate(desiredEnabled: true, tunnels: [open]) == .protected)
    #expect(ProtectionState.evaluate(desiredEnabled: true, tunnels: [.init(phase: .error)]) == .degraded)
    #expect(ProtectionState.evaluate(desiredEnabled: true, tunnels: [open, awg, awg]) == .protected)
    #expect(ProtectionState.evaluate(desiredEnabled: true, tunnels: [open, awg, .init(phase: .error)]) == .degraded)
    #expect(ProtectionState.evaluate(desiredEnabled: true, tunnels: [.init(phase: .connected), awg]) == .degraded)
    // Only routes without a VPN: nothing can be down.
    #expect(ProtectionState.evaluate(desiredEnabled: true, tunnels: []) == .protected)
}

@Test func routerErrorExposesItsMessage() {
    let error = RouterErrorInfo(.helperUnavailable, "Понятная причина")
    #expect(error.localizedDescription == "Понятная причина")
}

@Test func launchAtLoginIsOptInByDefault() {
    #expect(RouterSettings().launchAtLogin == false)
}

@Test func trafficRecordingIsOptInEvenForSettingsSavedBeforeIt() throws {
    #expect(RouterSettings().watchTraffic == false)
    #expect(try IPCCodec.decoder.decode(RouterSettings.self, from: Data("{}".utf8)).watchTraffic == false)
}

@Test func macMonitorRequiresExplicitDiagnosticsOptIn() throws {
    func requested(_ operation: IPCOperation, payload: Data? = nil) throws -> Bool {
        let message = try IPCCodec.encoder.encode(IPCRequest(operation, payload: payload))
        return try IPCCodec.decoder.decode(IPCRequest.self, from: message).requestsMonitor
    }

    let enabled = try IPCCodec.encoder.encode(true)
    let disabled = try IPCCodec.encoder.encode(false)
    #expect(try requested(.getDiagnostics, payload: enabled))
    #expect(try !requested(.getDiagnostics, payload: disabled))
    #expect(try !requested(.getDiagnostics))
    #expect(try !requested(.getDiagnostics, payload: Data("invalid".utf8)))
    #expect(try !requested(.getLog, payload: enabled))
    #expect(try !requested(.setEnabled, payload: enabled))
}

@Test func macDiagnosticsReadLegacyMessagesWithoutDNSGroups() throws {
    let monitor = EngineMonitor(.init(generation: "legacy", stamp: 1))
    let old = try IPCCodec.encoder.encode(monitor)
    #expect(try IPCCodec.decoder.decode(EngineMonitor.self, from: old).dnsIssues == nil)
    let totals = Data(#"{"lane":"Работа","reason":"DNS · тайм-аут","count":3,"domains":1,"repeats":2,"unattributed":0}"#.utf8)
    let issue = try IPCCodec.decoder.decode(EngineMonitor.DNSIssue.self, from: totals)
    #expect(issue.byDomain == nil)
    #expect(issue.repeats == 2)
    let log = try IPCCodec.decoder.decode(LogChunk.self, from: Data(#"{"lines":[],"next":3}"#.utf8))
    #expect(log.dialReport == nil)
    #expect(log.next == 3)
}

@Test func macLogSeveritySeparatesDialWarningsFromDNSOutages() {
    #expect(LogSeverity.information.title == "Событие")
    #expect(LogSeverity.success.title == "Успех")
    #expect(LogSeverity.warning.title == "Внимание")
    #expect(LogSeverity.error.title == "Ошибка")
    let prefix = "2026-12-27 12:34:56 Сеанс 1 · Подключения Mihomo · lane-0 · DNS · "
    let suffix = " · предупреждений TCP=10 UDP=1 · доменов=1 · повторов=10 · неучтено=0 · по-доменам=1:11"
    for code in ["NXDOMAIN", "NODATA"] {
        #expect(LogSeverity.classify(prefix + code + suffix) == .information)
    }
    for reason in ["ошибка сервера (SERVFAIL)", "тайм-аут", "нет IP-адреса", "имя не найдено"] {
        #expect(LogSeverity.classify(prefix + reason + suffix) == .warning)
    }
    let router = "2026-12-27 12:34:56 [router] "
    #expect(LogSeverity.classify(router + "Mihomo · сбой DNS, направление закрыто") == .error)
    #expect(LogSeverity.classify(router + "Mihomo · DNS направления восстановлен") == .success)
    #expect(LogSeverity.classify(router + "OpenVPN · ожидание обязательного DNS под защитой PF") == .warning)
    #expect(LogSeverity.classify(router + "Ошибка применения политики") == .error)
    #expect(LogSeverity.classify(router + "Изменены направления") == .information)
}

@Test func settingsFromBeforeRoutesBecomeWorkDirectAndPersonal() throws {
    let old = #"""
    {"rules":[{"id":"\#(UUID())","target":"corporate","kind":"domain","value":"corp.example","enabled":true},
              {"id":"\#(UUID())","target":"direct","kind":"domain","value":"bank.example","enabled":true}],
     "directRU":true,"directSU":false,"directRF":true,"useOpenVPN":false,"useAmneziaWG":true,
     "killSwitch":false,"exitEngine":"xray","corporateDNSFallbackToCurrent":false,"launchAtLogin":true}
    """#
    let settings = try IPCCodec.decoder.decode(RouterSettings.self, from: Data(old.utf8))
    #expect(settings.directions.map(\.name) == ["Работа", "Напрямую", "Личный"])
    let (work, direct, personal) = (settings.directions[0], settings.directions[1], settings.directions[2])
    #expect(work.path == .vpn(LegacyIDs.openVPN) && !work.enabled && work.blockWhenDown)
    #expect(work.rules.map(\.value) == ["corp.example"])
    #expect(direct.path == .direct && direct.rules.map(\.value) == [".ru", ".рф", "bank.example"])
    #expect(personal.path == .vpn(LegacyIDs.xray) && personal.enabled && !personal.blockWhenDown)
    #expect(settings.defaultDirection == LegacyIDs.personal)
    #expect(settings.launchAtLogin)
    // Written back in the new form only, and read back the same.
    let encoded = try IPCCodec.encoder.encode(settings)
    #expect(!String(decoding: encoded, as: UTF8.self).contains("killSwitch"))
    #expect(try IPCCodec.decoder.decode(RouterSettings.self, from: encoded) == settings)
}

@Test func disabledMacExceptionsSurviveSavingAndCanBeEnabledAgain() throws {
    let saved = #"""
    {"directions":[
      {"id":"\#(LegacyIDs.direct)","name":"Напрямую","path":{"direct":{}},"rules":[
        {"value":"public.work.test"},{"value":"private.work.test","enabled":false},
        {"value":"192.0.2.42","enabled":false},{"value":"2001:db8:1::/48","enabled":false},
        {"value":"bank.test","enabled":true}]},
      {"id":"\#(LegacyIDs.work)","name":"Работа","path":{"vpn":{"_0":"\#(LegacyIDs.openVPN)"}},
       "enabled":true,"blockWhenDown":false,"rules":[{"value":"work.test"},{"value":"192.0.2.0/24"},{"value":"2001:db8::/32"}]}
    ]}
    """#
    let settings = try IPCCodec.decoder.decode(RouterSettings.self, from: Data(saved.utf8))
    let encoded = try IPCCodec.encoder.encode(settings)
    var restored = try IPCCodec.decoder.decode(RouterSettings.self, from: encoded)
    #expect(restored == settings)
    for current in [settings, restored] {
        let exceptions = current.directions[0].rules
        #expect(exceptions.map(\.value) == ["public.work.test", "private.work.test", "192.0.2.42", "2001:db8:1::/48", "bank.test"])
        #expect(exceptions.map(\.enabled) == [true, false, false, false, true])
        #expect(exceptions.map(\.kind) == [.domain, .domain, .ip, .cidr, .domain])
        #expect(Set(exceptions.map(\.id)).count == 5)
        let policy = try RuleSet(lists: current.activeDirections.map { ($0.id, $0.rules) })
        #expect(policy.classify(domain: "private.work.test") == .direction(LegacyIDs.work))
        #expect(policy.classify(ip: "192.0.2.42") == LegacyIDs.work)
        #expect(policy.classify(ip: "2001:db8:1::42") == LegacyIDs.work)
        #expect(policy.classify(domain: "public.work.test") == .direction(LegacyIDs.direct))
        #expect(policy.classify(domain: "bank.test") == .direction(LegacyIDs.direct))
    }
    var draft = RoutingDraft(settings: restored)
    draft.texts[LegacyIDs.direct] = "new.test\n" + (draft.texts[LegacyIDs.direct] ?? "")
    let edited = try draft.applied(to: restored)
    #expect(edited.directions[0].rules.map(\.enabled) == [true, true, false, false, false, true])
    restored.directions[0].enableRule("private.work.test")
    #expect(restored.directions[0].rules.map(\.enabled) == [true, true, false, false, true])
    let enabled = try IPCCodec.decoder.decode(RouterSettings.self, from: IPCCodec.encoder.encode(restored))
    let policy = try RuleSet(lists: enabled.activeDirections.map { ($0.id, $0.rules) })
    #expect(policy.classify(domain: "private.work.test") == .direction(LegacyIDs.direct))
}

@Test func returningFromFallbackKeepsDisabledExceptionsAfterRestart() throws {
    let direct = LegacyIDs.direct
    let old = try IPCCodec.encoder.encode([LegacyIDs.personal: "personal.test"])
    var parked = try IPCCodec.decoder.decode(ParkedRules.self, from: old)
    let unchanged = try IPCCodec.decoder.decode([UUID: String].self, from: IPCCodec.encoder.encode(parked))
    #expect(unchanged == [LegacyIDs.personal: "personal.test"])
    var settings = withVPNs()
    settings.directions[0].rules = domains("work.test")
    settings.directions[2].rules = [
        .init(kind: .domain, value: "private.work.test", enabled: false),
        .init(kind: .domain, value: "public.work.test"),
        .init(kind: .domain, value: "public.work.test", enabled: false)
    ]
    settings.directions.swapAt(0, 2)
    var draft = RoutingDraft(settings: settings, parked: parked.texts)
    #expect(draft.texts[LegacyIDs.personal] == "personal.test")
    draft.defaultDirection = direct
    let applied = try draft.applied(to: settings, parked: parked)
    parked.update(from: draft, replacing: settings)
    #expect(applied.directions[0].rules.isEmpty)
    let restarted = try IPCCodec.decoder.decode(RouterSettings.self, from: IPCCodec.encoder.encode(applied))
    var saved = try IPCCodec.decoder.decode(ParkedRules.self, from: IPCCodec.encoder.encode(parked))
    var back = RoutingDraft(settings: restarted, parked: saved.texts)
    saved.update(from: back, replacing: restarted)
    back.defaultDirection = LegacyIDs.personal
    let restored = try back.applied(to: restarted, parked: saved)
    #expect(restored.directions[0].rules.map(\.enabled) == [false, true, false])
    let policy = try RuleSet(lists: restored.activeDirections.map { ($0.id, $0.rules) })
    #expect(policy.classify(domain: "private.work.test") == .direction(LegacyIDs.work))
    #expect(policy.classify(domain: "public.work.test") == .direction(direct))
}

@Test func preDirectionSettingsKeepDisabledRulesAfterAddingZones() throws {
    let saved = #"""
    {"directRU":true,"directSU":false,"directRF":true,"useOpenVPN":false,"rules":[
      {"target":"corporate","value":"corp.test","enabled":false},
      {"target":"direct","value":"private.test","enabled":false},
      {"target":"direct","value":"public.test"}]}
    """#
    let settings = try IPCCodec.decoder.decode(RouterSettings.self, from: Data(saved.utf8))
    let restored = try IPCCodec.decoder.decode(RouterSettings.self, from: IPCCodec.encoder.encode(settings))
    #expect(restored == settings)
    #expect(restored.directions.map(\.id) == [LegacyIDs.work, LegacyIDs.direct, LegacyIDs.personal])
    #expect(restored.directions.map(\.enabled) == [false, true, true])
    #expect(restored.directions[0].rules.map(\.enabled) == [false])
    #expect(restored.directions[1].rules.map(\.value) == [".ru", ".рф", "private.test", "public.test"])
    #expect(restored.directions[1].rules.map(\.enabled) == [true, true, false, true])
    let policy = try RuleSet(lists: restored.activeDirections.map { ($0.id, $0.rules) })
    #expect(policy.classify(domain: "private.test") == nil)
    #expect(restored.activeDefault?.id == LegacyIDs.personal)
    #expect(policy.classify(domain: "public.test") == .direction(LegacyIDs.direct))
}

@Test func stateFromBeforeRoutesKeepsEveryProfileUnderTheIdsItsRoutesUse() throws {
    let spare = UUID()
    let old = #"""
    {"openVPN":{"kind":"openVPN","configuration":"client","password":"secret"},
     "amneziaWG":{"kind":"amneziaWG","configuration":"[Interface]"},
     "xray":{"servers":[],"selected":0,"updateInterval":43200},
     "spares":[{"id":"\#(spare)","amneziaWG":{"kind":"amneziaWG","configuration":"[Interface] spare"}}],
     "settings":{"preferredOpenVPNRemote":{"host":"b.example"},"exitEngine":"amneziaWG"},"enabled":true}
    """#
    let state = try IPCCodec.decoder.decode(StoredState.self, from: Data(old.utf8))
    #expect(state.migrated && state.enabled)
    // An Xray entry with no servers was nothing to run: it does not become a VPN.
    #expect(state.connections.map(\.id) == [LegacyIDs.openVPN, LegacyIDs.amneziaWG, spare])
    #expect(state.connections[0].openVPN?.password == "secret")
    #expect(state.connections[0].preferredRemote == .init(host: "b.example"))
    #expect(state.settings.directions.last?.path == .vpn(LegacyIDs.amneziaWG))
    let saved = try IPCCodec.decoder.decode(StoredState.self, from: IPCCodec.encoder.encode(state))
    #expect(!saved.migrated && saved.connections.count == 3)
}

private func recordingRunner(_ recorder: Recorder, fail: @escaping @Sendable (Int, [String]) -> CommandResult?) -> CommandRunner {
    CommandRunner { executable, arguments in
        let count = recorder.append([executable] + arguments)
        return fail(count, arguments) ?? .init(status: 0, stdout: "", stderr: "")
    }
}

final class Recorder: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var commands: [[String]] = []
    func append(_ value: [String]) -> Int {
        lock.lock(); defer { lock.unlock() }
        commands.append(value)
        return commands.count
    }
    var joined: [String] { commands.map { $0.joined(separator: " ") } }
}

private func directPolicy(_ addresses: Set<String>) -> PolicyState {
    var policy = PolicyState(snapshot: .init(
        physicalInterface: "en0",
        ipv4Gateway: "192.168.1.1",
        ipv6Gateway: nil,
        dnsServers: [],
        lanNetworks: ["192.168.1.0/24"]
    ))
    policy.lanes = [.init(direct: true, addresses: addresses)]
    return policy
}

@Test func routeAddHandlesExistingRouteAccordingToEngine() throws {
    let recorder = Recorder()
    // Mihomo requires ownership. The original controller accepts an existing route.
    let runner = recordingRunner(recorder) { _, arguments in
        arguments.contains("add") ? .init(status: 1, stdout: "", stderr: "route: writing to routing socket: File exists") : nil
    }
    let controller = RouteController(runner: runner)
    #if MIHOMO_UNIFIED
    #expect(throws: RouterErrorInfo.self) {
        try controller.reconcile(directPolicy(["203.0.113.1", "203.0.113.2"]))
    }
    #expect(recorder.commands.count == 1)
    #else
    try controller.reconcile(directPolicy(["203.0.113.1", "203.0.113.2"]))
    #expect(recorder.commands.count == 2)
    #endif
}

@Test func routeRemovalOfAMissingRouteIsNotAFailure() throws {
    let recorder = Recorder()
    // The kernel drops a tunnel's routes with its interface, so by the time we
    // reconcile they are already gone — that is success, not a routing failure.
    let runner = recordingRunner(recorder) { _, arguments in
        arguments.contains("delete") ? .init(status: 1, stdout: "", stderr: "route: not in table") : nil
    }
    let controller = RouteController(runner: runner)
    try controller.reconcile(directPolicy(["203.0.113.1"]))
    try controller.reconcile(directPolicy([]))
    #expect(recorder.joined.filter { $0.contains(" delete ") }.count == 1)
}

@Test func identicalNetworkStateComparesEqual() {
    let snapshot = NetworkSnapshot(
        physicalInterface: "en0", ipv4Gateway: "192.168.1.1", ipv6Gateway: nil,
        dnsServers: ["192.168.1.1"], lanNetworks: ["192.168.1.0/24"]
    )
    var other = snapshot
    #expect(snapshot == other)
    other = .init(
        physicalInterface: "en1", ipv4Gateway: "192.168.1.1", ipv6Gateway: nil,
        dnsServers: ["192.168.1.1"], lanNetworks: ["192.168.1.0/24"]
    )
    #expect(snapshot != other)
    #expect(directPolicy(["203.0.113.1"]) == directPolicy(["203.0.113.1"]))
    #expect(directPolicy(["203.0.113.1"]) != directPolicy(["203.0.113.2"]))
}

@Test func dnsCanonicalisesIPv6Answers() throws {
    var packet: [UInt8] = [
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x63, 0x6f, 0x72, 0x70, 0x02, 0x72, 0x75, 0x00, 0x00, 0x1c, 0x00, 0x01,
        0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10,
    ]
    packet += [0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [0x01]
    let message = try DNSMessage.parse(Data(packet))
    #expect(message.addresses == [.init(name: "corp.ru", address: "2001:db8::1", ttl: 60)])
}

@Test func serverFailureAnswersTheOriginalQuestion() throws {
    let query = Data([
        0x12, 0x34, 0x01, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x63, 0x6f, 0x72, 0x70, 0x02, 0x72, 0x75, 0x00, 0x00, 0x01, 0x00, 0x01,
    ])
    let failure = DNSMessage.serverFailure(for: query)
    #expect(failure[0] == 0x12 && failure[1] == 0x34)   // same transaction id
    #expect(failure[2] & 0x80 == 0x80)                  // it is a response
    #expect(failure[2] & 0x01 == 0x01)                  // recursion-desired kept
    #expect(failure[3] & 0x0f == 0x02)                  // SERVFAIL
    let parsed = try DNSMessage.parse(failure)
    #expect(parsed.questions == [.init(name: "corp.ru", type: 1)])
    #expect(parsed.addresses.isEmpty)
    #expect(DNSMessage.serverFailure(for: Data([0x12, 0x34])).isEmpty)
}

@Test func upstreamTableAsksEachRoutesResolverAndRefusesWhenUnreachable() throws {
    let rules = try RuleSet(lists: [(direct, domains("ru")), (work, domains("corp.example"))], endpoints: ["vpn.corp.example"])
    let table = UpstreamTable()
    #expect(table.servers(for: "example.com").isEmpty) // nothing configured yet

    table.update(.init(
        ruleSet: rules,
        network: ["192.168.1.1", "192.168.1.2"],
        lanes: [work: ["10.0.0.53"], direct: ["192.168.1.1", "192.168.1.2"]],
        rest: ["10.8.0.1"]
    ))
    #expect(table.servers(for: "api.corp.example") == ["10.0.0.53"])
    // The whole list is handed over: the proxy falls over to the second server
    // instead of losing the route to one dead resolver.
    #expect(table.servers(for: "www.example.ru") == ["192.168.1.1", "192.168.1.2"])
    #expect(table.servers(for: "vpn.corp.example") == ["192.168.1.1", "192.168.1.2"])
    #expect(table.servers(for: "example.com") == ["10.8.0.1"])
    #expect(table.tracksAddresses(for: "www.example.ru"))
    #expect(!table.tracksAddresses(for: "example.com"))

    // The rest's VPN down: its resolver lives behind the tunnel, so we refuse
    // rather than quietly leak the name to the network's DNS.
    table.update(.init(ruleSet: rules, network: ["192.168.1.1"], lanes: [work: []], rest: []))
    #expect(table.servers(for: "example.com").isEmpty)
    #expect(table.servers(for: "api.corp.example").isEmpty)
}

@Test func aNarrowerNetworkInsideAHigherRoutesOneGoesTheHigherWay() {
    var policy = directPolicy([])
    policy.control = ["192.0.2.1"]
    policy.lanes = [
        .init(interface: "utun4", addresses: ["10.0.0.0/8"]),
        // Lower routes: its /16 and a site address inside 10/8 must not win in
        // the kernel by being longer, while PF drops them as the first route's.
        .init(interface: "utun101", addresses: ["10.20.0.0/16", "10.9.9.9", "198.51.100.1", "192.0.2.1"]),
        // Down and blocking: no route, PF drops it wherever it would go.
        .init(addresses: ["203.0.113.5"]),
        .init(direct: true, addresses: ["203.0.113.9"]),
    ]
    policy.defaultInterface = "utun5"
    let routes = RouteController.routes(for: policy)
    let tunnel = { (destination: String, interface: String) in routes.contains(.init(family: .v4, destination: destination, gateway: nil, interface: interface)) }
    #expect(tunnel("10.0.0.0/8", "utun4"))
    #expect(!routes.contains { $0.destination == "10.20.0.0/16" || $0.destination == "10.9.9.9/32" })
    #expect(tunnel("198.51.100.1/32", "utun101"))
    #expect(routes.filter { $0.destination == "192.0.2.1/32" }.map(\.gateway) == ["192.168.1.1"])
    #expect(!routes.contains { $0.destination == "203.0.113.5/32" })
    #expect(routes.contains(.init(family: .v4, destination: "203.0.113.9/32", gateway: "192.168.1.1", interface: nil)))
    #expect(tunnel("0.0.0.0/1", "utun5") && tunnel("128.0.0.0/1", "utun5"))
}

@Test func trackedAnswersAreCachedForAMinuteAtMost() throws {
    // example.com A 203.0.113.8, TTL 3600, then an OPT record whose TTL field
    // holds flags and must not be touched.
    let packet: [UInt8] = [
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01,
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 203, 0, 113, 8,
        0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
    ]
    let capped = DNSMessage.cappingTTL(Data(packet), to: 60)
    #expect(try DNSMessage.parse(capped).addresses == [.init(name: "example.com", address: "203.0.113.8", ttl: 60)])
    #expect(Array(capped.suffix(11)) == Array(packet.suffix(11)))
    // Shorter already: left alone. Not a DNS message: returned as it came.
    #expect(DNSMessage.cappingTTL(capped, to: 3600) == capped)
    #expect(DNSMessage.cappingTTL(Data([1, 2, 3]), to: 60) == Data([1, 2, 3]))
}

@Test func openConnectionsAreReadFromNetstat() {
    let output = """
    Active Internet connections (including servers)
    Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
    tcp4       0      0  192.168.1.5.52341      104.18.32.47.443       ESTABLISHED
    tcp6       0      0  2a02:6b8::1.52342      2a00:1450:4010:c0e::64.443 ESTABLISHED
    tcp4       0      0  *.53                   *.*                    LISTEN
    udp4       0      0  192.168.1.5.5353       224.0.0.251.5353
    """
    #expect(OpenConnections.remoteAddresses(output) == ["104.18.32.47", "2a00:1450:4010:c0e::64", "224.0.0.251"])
}

@Test func twoXrayTunnelsGetAddressesOfTheirOwn() {
    #expect(XrayProfileParser.gateway(slot: 0) == "198.18.0.1/30")
    #expect(XrayProfileParser.gateway(slot: 1) == "198.18.0.5/30")
    #expect(XrayProfileParser.gateway(slot: 64) == "198.18.1.1/30")
}

@Test func amneziaKeepsMTUAndRejectsAnImpossibleOne() throws {
    let profile = try AmneziaWGProfileParser.parse("""
        [Interface]
        PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
        Address = 10.8.1.8/32
        MTU = 1280

        [Peer]
        PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
        Endpoint = vpn.example:51820
        AllowedIPs = 0.0.0.0/0
        """)
    #expect(profile.mtu == 1280)
    // MTU is applied with ifconfig, so a nonsense value must fail the import and
    // not the tunnel startup.
    #expect(throws: RouterErrorInfo.self) {
        try AmneziaWGProfileParser.parse("""
            [Interface]
            PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
            Address = 10.8.1.8/32
            MTU = 68

            [Peer]
            PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
            Endpoint = vpn.example:51820
            AllowedIPs = 0.0.0.0/0
            """)
    }
}

@Test func networkServiceNameIsFoundForABSDInterface() {
    let listing = """
        An asterisk (*) denotes that a network service is disabled.
        (1) Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)

        (2) Thunderbolt Bridge
        (Hardware Port: Thunderbolt Bridge, Device: bridge0)

        """
    #expect(ResolverController.serviceName(forInterface: "en0", in: listing) == "Wi-Fi")
    #expect(ResolverController.serviceName(forInterface: "bridge0", in: listing) == "Thunderbolt Bridge")
    #expect(ResolverController.serviceName(forInterface: "en9", in: listing) == nil)
}

@Test func managementLinesSurviveCRLFAndArriveOneAtATime() {
    // Exactly what OpenVPN sends: CRLF, which Swift counts as one Character.
    var buffer = ">INFO:OpenVPN Management Interface Version 5\r\n>HOLD:Waiting for hold release:0\r\n>PASS"
    #expect(LineSplitter.take(from: &buffer) == [
        ">INFO:OpenVPN Management Interface Version 5",
        ">HOLD:Waiting for hold release:0",
    ])
    #expect(buffer == ">PASS")

    buffer += "WORD:Need 'Private Key' password\r\n"
    let rest = LineSplitter.take(from: &buffer)
    #expect(rest == [">PASSWORD:Need 'Private Key' password"])
    #expect(buffer.isEmpty)
    #expect(TunnelSupervisor.realm(in: rest[0]) == "Private Key")
    #expect(TunnelSupervisor.realm(in: ">PASSWORD:Need 'Auth' username/password") == "Auth")
}

@Test func storedPasswordSurvivesAReimportButNotAReplacement() {
    let stored = ProfilePayload(kind: .openVPN, configuration: "old", username: "u", password: "12345678")
    let reimport = ProfilePayload(kind: .openVPN, configuration: "new")
    #expect(RouterCoordinator.carryingCredentials(reimport, from: stored).password == "12345678")
    let replaced = ProfilePayload(kind: .openVPN, configuration: "old", password: "changed")
    #expect(RouterCoordinator.carryingCredentials(replaced, from: stored).password == "changed")
    // AmneziaWG has no password; the OpenVPN one must not leak into it.
    let awg = ProfilePayload(kind: .amneziaWG, configuration: "awg")
    #expect(RouterCoordinator.carryingCredentials(awg, from: stored).password == nil)
}

@Test func tunnelLogRedactsCredentialsAndKeepsTheNewerHalf() throws {
    let path = NSTemporaryDirectory() + "commutator-test-\(UUID().uuidString).log"
    defer { try? FileManager.default.removeItem(atPath: path) }
    let log = TunnelLog(path: path, limit: 4_000)
    log.write("mgmt", ">PASSWORD:Need 'Auth' username/password")
    log.write("mgmt", "password \"Auth\" \"s3cret\"")
    let head = try String(contentsOfFile: path, encoding: .utf8)
    #expect(head.contains(">PASSWORD:Need"))
    #expect(!head.contains("s3cret"))

    for index in 0..<400 { log.write("openvpn", "строка \(index) " + String(repeating: "x", count: 40)) }
    let trimmed = try String(contentsOfFile: path, encoding: .utf8)
    #expect(trimmed.count < 4_000)
    #expect(trimmed.contains("строка 399"))
    #expect(!trimmed.contains("строка 0 "))
}

@Test func networksetupFailureIsNoticedEvenWithAZeroStatus() {
    let ok = CommandResult(status: 0, stdout: "", stderr: "")
    let printedError = CommandResult(status: 0, stdout: "** Error: The parameters were not valid.\n", stderr: "")
    let nonZero = CommandResult(status: 1, stdout: "", stderr: "")
    #expect(ResolverController.failed(ok) == false)
    #expect(ResolverController.failed(printedError))
    #expect(ResolverController.failed(nonZero))
}

@Test func dnsBackupKeepsAScopedServerAndDropsThePlaceholderLine() {
    let listing = "There aren't any DNS Servers set on Wi-Fi.\n"
    #expect(ResolverController.parseServers(listing).isEmpty)
    #expect(ResolverController.parseServers("1.1.1.1\nfe80::1%en0\n") == ["1.1.1.1", "fe80::1%en0"])
}

@Test func amneziaAcceptsBlankObfuscationKnobs() throws {
    // Реальный профиль Amnezia: I2..I5 пустые, а у I1 значение с пробелами.
    let profile = try AmneziaWGProfileParser.parse("""
        [Interface]
        Address = 10.8.1.8/32
        DNS = 77.88.8.8, 8.8.8.8
        PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
        Jc = 4
        Jmin = 10
        Jmax = 50
        S1 = 122
        S2 = 85
        S3 = 46
        S4 = 8
        H1 = 1396604382-1645267900
        H2 = 1787931040-2102523397
        H3 = 2141322481-2145378919
        H4 = 2147100386-2147331421
        I1 = <r 2><b 0x858000010001000000000669636c6f7564>
        I2 =
        I3 =
        I4 =
        I5 =

        [Peer]
        PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
        Endpoint = vpn.example:51820
        AllowedIPs = 0.0.0.0/0
        """)
    #expect(profile.dnsServers == ["77.88.8.8", "8.8.8.8"])
    #expect(profile.setConf.contains("I1 = <r 2><b 0x858000010001000000000669636c6f7564>"))
    #expect(profile.setConf.contains("S4 = 8"))
    // Пустая настройка ничего не задаёт, а "I2 =" awg setconf не принимает.
    #expect(!profile.setConf.contains("I2"))
    #expect(!profile.setConf.contains("I5"))
    // Padding у base64-ключа должен уцелеть.
    #expect(profile.setConf.contains("PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI="))
}

@Test func amneziaRejectsALineWithoutASeparator() {
    #expect(throws: RouterErrorInfo.self) {
        try AmneziaWGProfileParser.parse("""
            [Interface]
            PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
            Address = 10.0.0.2/32
            ThisLineHasNoEquals
            [Peer]
            PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
            Endpoint = vpn.example:51820
            AllowedIPs = 0.0.0.0/0
            """)
    }
}

@Test func amneziaNamesWhatIsMissingFromAShortPeer() {
    // Профиль разбирается, но peer без AllowedIPs/Endpoint отвергается по существу,
    // а не жалобой на синтаксис пустых I2..I5.
    let short = """
        [Interface]
        Address = 10.8.1.8/32
        PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
        I2 =

        [Peer]
        PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
        """
    #expect {
        try AmneziaWGProfileParser.parse(short)
    } throws: { error in
        (error as? RouterErrorInfo)?.message == "Профилю VPN нужны IPv4 Address, PrivateKey и один Peer с PublicKey, Endpoint и AllowedIPs = 0.0.0.0/0."
    }
}

@Test func ourOwnResolverChangesDoNotLookLikeANetworkChange() {
    let captured = NetworkSnapshot(
        physicalInterface: "en0", ipv4Gateway: "192.168.1.1", ipv6Gateway: nil,
        dnsServers: ["10.0.0.53"], lanNetworks: ["192.168.1.0/24"]
    )
    // scutil --dns also lists /etc/resolver entries and the system resolver we
    // repoint at the proxy, so a re-capture after startup sees 127.0.0.1 appear.
    let afterOurOwnSetup = NetworkSnapshot(
        physicalInterface: "en0", ipv4Gateway: "192.168.1.1", ipv6Gateway: nil,
        dnsServers: ["127.0.0.1", "10.0.0.53"], lanNetworks: ["192.168.1.0/24"]
    )
    #expect(captured != afterOurOwnSetup)
    #expect(captured.routingIdentity == afterOurOwnSetup.routingIdentity, "иначе daemon перезапускает себя по кругу")

    let movedToAnotherWiFi = NetworkSnapshot(
        physicalInterface: "en0", ipv4Gateway: "10.0.0.1", ipv6Gateway: nil,
        dnsServers: ["10.0.0.53"], lanNetworks: ["10.0.0.0/24"]
    )
    #expect(captured.routingIdentity != movedToAnotherWiFi.routingIdentity)

    let switchedInterface = NetworkSnapshot(
        physicalInterface: "en1", ipv4Gateway: "192.168.1.1", ipv6Gateway: nil,
        dnsServers: ["10.0.0.53"], lanNetworks: ["192.168.1.0/24"]
    )
    #expect(captured.routingIdentity != switchedInterface.routingIdentity)
}

@Test func amneziaCollectsAllowedIPsAcrossLines() throws {
    let profile = try AmneziaWGProfileParser.parse("""
        [Interface]
        PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
        Address = 10.8.1.8/32

        [Peer]
        PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
        Endpoint = vpn.example:51820
        AllowedIPs = 0.0.0.0/0
        AllowedIPs = ::/0
        """)
    #expect(profile.supportsIPv6)
}

@Test func openVPNKeepsFilesInlineAndRefusesNativeCode() throws {
    // A path after the inline block used to pass, because the block had been seen.
    #expect(throws: RouterErrorInfo.self) {
        try OpenVPNProfileParser.parse("client\ndev tun\n<ca>\nx\n</ca>\nca /etc/other.pem\n")
    }
    #expect(throws: RouterErrorInfo.self) {
        try OpenVPNProfileParser.parse("client\ndev tun\n<connection>\nremote vpn.example 1194\n</connection>\n")
    }
    let profile = try OpenVPNProfileParser.parse("client\ndev tun\nremote vpn.example\nproviders legacy default\n")
    #expect(profile.sanitizedConfiguration.contains("providers \"legacy\" \"default\"\n"))
    for line in ["engine dynamic", "providers /tmp/module"] {
        #expect(throws: RouterErrorInfo.self) {
            try OpenVPNProfileParser.parse("client\ndev tun\nremote vpn.example\n\(line)\n")
        }
    }
}

@Test func routesCoveringTheDefaultAreRefused() {
    #expect(throws: RouterErrorInfo.self) { try RuleSet(lists: [(direct, networks("0.0.0.0/0"))]) }
    #expect(throws: RouterErrorInfo.self) { try RuleSet(lists: [(work, networks("::/1"))]) }
    let pushed = OpenVPNProfileParser.pushedOptions(from: "PUSH_REPLY,route 0.0.0.0 128.0.0.0,route 128.0.0.0 128.0.0.0,route 10.0.0.0 255.0.0.0")
    #expect(pushed.routes == ["10.0.0.0/8"])
}

@Test func amneziaPassesProtocol3KeysThroughToSetConf() throws {
    // AmneziaWG 3.x adds interface knobs; the core lists them, awg setconf checks their values.
    let profile = try AmneziaWGProfileParser.parse("""
        [Interface]
        PrivateKey = SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI=
        Address = 10.8.1.8/32
        H1 = 1396604382-1645267900
        HeaderProtectionKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
        ContentPaddingAddition = 0-32
        RandomTrailers = on
        DisableCookies = off

        [Peer]
        PublicKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=
        Endpoint = vpn.example:51820
        AllowedIPs = 0.0.0.0/0
        AdvancedSecurity = on
        """)
    for line in [
        "HeaderProtectionKey = cGVlcmtleXBlZXJrZXlwZWVya2V5cGVlcmtleWFiY2Q=", "ContentPaddingAddition = 0-32",
        "RandomTrailers = on", "DisableCookies = off", "AdvancedSecurity = on",
    ] {
        #expect(profile.setConf.contains(line))
    }
}

private let testUUID = "0b5c7f1e-6a3d-4c2b-9e8f-1a2b3c4d5e6f"
/// Xray checks a REALITY key is a real x25519 key in base64url.
private let testRealityKey = "SGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkMTI"
private let testPin = "BA:88:45:17:A1:F6:ED:28:0E:8A:3D:4C:1E:2B:8A:60:3C:6D:71:9E:5F:2A:7B:44:90:C3:11:5D:26:8E:F0:12"

private func outbounds(_ server: XrayServer) throws -> [[String: Any]] {
    try JSONSerialization.jsonObject(with: Data(server.outbounds.utf8)) as? [[String: Any]] ?? []
}

private func dig(_ value: Any?, _ path: String...) -> Any? {
    path.reduce(value) { ($0 as? [String: Any])?[$1] }
}

@Test func xrayLinksBecomeOutbounds() throws {
    let reality = try XrayProfileParser.server(fromLink: "vless://\(testUUID)@vpn.example:443?type=tcp&security=reality&pbk=PUBLICKEY&sid=ab12&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#%D0%A1%D0%B5%D1%80%D0%B2%D0%B5%D1%80")
    #expect(reality.name == "Сервер" && reality.host == "vpn.example" && reality.port == 443 && reality.protocolName == "vless")
    let proxy = try outbounds(reality)[0]
    #expect(proxy["tag"] as? String == "proxy")
    #expect(dig(proxy, "settings", "flow") as? String == "xtls-rprx-vision")
    #expect(dig(proxy, "streamSettings", "network") as? String == "raw")
    #expect(dig(proxy, "streamSettings", "realitySettings", "publicKey") as? String == "PUBLICKEY")

    let xhttp = try XrayProfileParser.server(fromLink: "vless://\(testUUID)@203.0.113.5:443?type=xhttp&security=tls&sni=cdn.example&path=%2Fup&mode=packet-up&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A4%7D%2C%22sockopt%22%3A%7B%22interface%22%3A%22en9%22%7D%7D")
    let x = try outbounds(xhttp)[0]
    #expect(dig(x, "streamSettings", "xhttpSettings", "path") as? String == "/up")
    #expect(dig(x, "streamSettings", "xhttpSettings", "extra", "xmux", "maxConcurrency") as? Int == 4)
    // extra may tune the framing, but not bind root's sockets.
    #expect(dig(x, "streamSettings", "xhttpSettings", "extra", "sockopt") == nil)
    // A download server that names no server, only root's sockets, refuses the link.
    #expect(throws: RouterErrorInfo.self) {
        try XrayProfileParser.server(fromLink: "vless://\(testUUID)@203.0.113.5:443?type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%22sockopt%22%3A%7B%22interface%22%3A%22en9%22%7D%7D%7D")
    }

    let trojan = try outbounds(XrayProfileParser.server(fromLink: "trojan://p%40ss@tr.example:443?type=ws&path=%2Fws&host=tr.example#T"))[0]
    #expect(dig(trojan, "settings", "password") as? String == "p@ss")
    #expect(dig(trojan, "streamSettings", "security") as? String == "tls")

    let ss = try outbounds(XrayProfileParser.server(fromLink: "ss://" + Data("aes-256-gcm:secret".utf8).base64EncodedString() + "@ss.example:8388#SS"))[0]
    #expect(dig(ss, "settings", "method") as? String == "aes-256-gcm")

    let vmessJSON = #"{"v":"2","ps":"VM","add":"vm.example","port":"443","id":"0b5c7f1e-6a3d-4c2b-9e8f-1a2b3c4d5e6f","net":"grpc","path":"svc","type":"multi","tls":"tls","sni":"vm.example"}"#
    let vmess = try XrayProfileParser.server(fromLink: "vmess://" + Data(vmessJSON.utf8).base64EncodedString())
    #expect(vmess.name == "VM")
    #expect(dig(try outbounds(vmess)[0], "streamSettings", "grpcSettings", "serviceName") as? String == "svc")
    #expect(dig(try outbounds(vmess)[0], "streamSettings", "grpcSettings", "multiMode") as? Bool == true)
}

@Test func hysteria2LinkCarriesObfuscationPortHoppingAndItsPin() throws {
    let server = try XrayProfileParser.server(fromLink: "hysteria2://secret@hy.example:443/?sni=hy.example&obfs=salamander&obfs-password=pw&mport=20000-30000&insecure=1&pinSHA256=\(testPin)#HY")
    let proxy = try outbounds(server)[0]
    #expect(server.protocolName == "hysteria" && server.port == 443)
    #expect(dig(proxy, "settings", "version") as? Int == 2)
    #expect(dig(proxy, "streamSettings", "hysteriaSettings", "auth") as? String == "secret")
    let masks = dig(proxy, "streamSettings", "finalmask", "udp") as? [[String: Any]] ?? []
    #expect(masks.map { $0["type"] as? String } == ["salamander", "udphop"])
    #expect(dig(masks.last, "settings", "remotePorts") as? String == "20000-30000")
    // Xray no longer skips the certificate check; the pin takes its place.
    #expect(dig(proxy, "streamSettings", "tlsSettings", "pinnedPeerCertSha256") as? String == testPin)
    #expect(dig(proxy, "streamSettings", "tlsSettings", "allowInsecure") == nil)
}

@Test func xrayRejectsWhatItCannotRun() {
    for link in [
        "tuic://u:p@h.example:443",
        "vless://not-a-uuid@h.example:443",
        "vless://\(testUUID)@h.example:99999",
        "vless://\(testUUID)@h.example:443?type=kcp",
        "ss://" + Data("rc4-md5:x".utf8).base64EncodedString() + "@h.example:1",
        "hy2://pw@h.example:443/?insecure=1",
    ] {
        #expect(throws: RouterErrorInfo.self) { try XrayProfileParser.server(fromLink: link) }
    }
}

@Test func subscriptionsAreLinksBase64OrJSONAndKeepOnlyTheProxy() throws {
    let links = "vless://\(testUUID)@a.example:443?security=tls#A\ntuic://skipped@b.example:1\nhy2://pw@c.example:443#C\n"
    let plain = try XrayProfileParser.subscription(body: Data(links.utf8).base64EncodedString(), headers: [
        "profile-title": "base64:" + Data("Мой VPN".utf8).base64EncodedString(),
        "subscription-userinfo": "upload=100; download=900; total=10000; expire=1893456000",
        "profile-update-interval": "6",
    ])
    #expect(plain.servers.map(\.name) == ["A", "C"])
    #expect(plain.skipped == ["Протокол tuic не поддерживается: нужна ссылка VLESS, VMess, Trojan, Shadowsocks или Hysteria2."])
    #expect(plain.title == "Мой VPN" && plain.usedBytes == 1000 && plain.totalBytes == 10000)
    #expect(plain.updateInterval == 21_600)

    let json = """
    [{"remarks": "JSON", "inbounds": [{"protocol": "socks", "port": 1080}], "api": {"tag": "api"},
      "outbounds": [
        {"tag": "proxy", "protocol": "vless",
         "settings": {"vnext": [{"address": "j.example", "port": 443, "users": [{"id": "\(testUUID)", "encryption": "none"}]}]},
         "streamSettings": {"network": "raw", "security": "tls",
                            "tlsSettings": {"serverName": "j.example", "allowInsecure": false, "masterKeyLog": "/tmp/keys", "certificates": [{"certificateFile": "/etc/x"}]},
                            "sockopt": {"dialerProxy": "frag", "interface": "en9"}}},
        {"tag": "frag", "protocol": "freedom", "settings": {"fragment": {"packets": "tlshello", "length": "100-200"}}},
        {"tag": "direct", "protocol": "freedom"}
      ]},
     {"remarks": "Insecure", "outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": "i.example", "port": 443, "password": "x"}]},
                                            "streamSettings": {"security": "tls", "tlsSettings": {"allowInsecure": true}}}]}]
    """
    let fromJSON = try XrayProfileParser.subscription(body: json, headers: [:])
    #expect(fromJSON.servers.map(\.name) == ["JSON"])
    #expect(fromJSON.skipped.count == 1)
    let server = fromJSON.servers[0]
    #expect(server.host == "j.example" && server.port == 443)
    let hops = try outbounds(server)
    #expect(hops.map { $0["tag"] as? String } == ["proxy", "fragment"])
    #expect(dig(hops[0], "streamSettings", "sockopt", "dialerProxy") as? String == "fragment")
    #expect(dig(hops[0], "streamSettings", "sockopt", "interface") == nil)
    #expect(dig(hops[0], "streamSettings", "tlsSettings", "masterKeyLog") == nil)
    #expect(dig(hops[0], "streamSettings", "tlsSettings", "certificates") == nil)
    #expect(dig(hops[0], "streamSettings", "tlsSettings", "allowInsecure") == nil)
    #expect(!server.outbounds.contains("inbounds") && !server.outbounds.contains("\"api\""))
}

@Test func vpnServerNameStaysDirectUnderItsPushedCorporateDomain() throws {
    let rules = try RuleSet(lists: [(work, domains("corp.example"))], endpoints: ["vpn.corp.example"])
    #expect(rules.classify(domain: "VPN.corp.example.") == .endpoint)
    #expect(rules.classify(domain: "mail.corp.example") == .direction(work))
    #expect(rules.classify(domain: "a.vpn.corp.example") == .direction(work))
    #expect(rules.domainSuffixes.contains("vpn.corp.example"))
}

@Test func aRefreshKeepsTheServersRoutesPicked() throws {
    let first = try XrayProfileParser.server(fromLink: "trojan://pw@first.example:443#First")
    let second = try XrayProfileParser.server(fromLink: "trojan://pw@second.example:443#Second")
    let rotated = try XrayProfileParser.server(fromLink: "trojan://new@second.example:443#Second")
    // Reordered and rotated: the same servers. Gone and picked: kept with its last config.
    let refreshed = try XrayProfileParser.refresh(previous: [first, second], current: [rotated], assigned: [0])
    #expect(refreshed.matches == [1])
    #expect(refreshed.retained == [0])
    let unpicked = try XrayProfileParser.refresh(previous: [first, second], current: [rotated], assigned: [])
    #expect(unpicked.retained.isEmpty)
}

@Test func subscriptionHeadersCarryTheProvidersWordsButOnlyWebLinks() throws {
    let fetched = try XrayProfileParser.subscription(body: "vless://\(testUUID)@a.example:443?security=tls#A", headers: [
        "announce": "base64:" + Data("Скидка 20% до конца месяца".utf8).base64EncodedString(),
        "support-url": " https://t.me/support ",
        "profile-web-page-url": "javascript:alert(1)",
    ])
    #expect(fetched.announce == "Скидка 20% до конца месяца")
    #expect(fetched.supportURL?.absoluteString == "https://t.me/support")
    #expect(fetched.webPageURL == nil)
    #expect(try XrayProfileParser.subscription(body: "vless://\(testUUID)@a.example:443#A", headers: ["announce": " "]).announce == nil)
}

@Test func subscriptionUserAgentIsOneHeaderLine() throws {
    let happ = "Happ/4.8.3/macos catalyst/2604271932679"
    #expect(try XrayProfileParser.userAgent(" \(happ) ") == happ)
    #expect(try XrayProfileParser.userAgent("") == nil)
    #expect(throws: RouterErrorInfo.self) { try XrayProfileParser.userAgent("Happ\r\nX-Evil: 1") }
}

@Test func xrayConfigurationHasOnlyOurDoorsAndXrayAcceptsIt() throws {
    let servers = try [
        "vless://\(testUUID)@a.example:443?type=tcp&security=reality&pbk=\(testRealityKey)&sid=ab12&sni=www.microsoft.com&flow=xtls-rprx-vision#R",
        "vless://\(testUUID)@a.example:443?type=xhttp&security=tls&sni=a.example&path=%2Fx#X",
        "trojan://pw@a.example:443?type=grpc&serviceName=svc#T",
        "ss://" + Data("2022-blake3-aes-128-gcm:MTIzNDU2Nzg5MDEyMzQ1Ng==".utf8).base64EncodedString() + "@a.example:8388#S",
        "hysteria2://pw@a.example:443/?sni=a.example&obfs=salamander&obfs-password=pw&mport=20000-30000#H",
    ].map(XrayProfileParser.server(fromLink:))
    let probe = XrayProbe(port: 23456, user: "u", password: "p")
    let text = try XrayProfileParser.configuration(for: servers[0], interface: "utun120", physicalInterface: "en0", probe: probe)
    let config = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] ?? [:]
    let inbounds = config["inbounds"] as? [[String: Any]] ?? []
    #expect(inbounds.map { $0["protocol"] as? String } == ["tun", "socks"])
    #expect(dig(inbounds[0], "settings", "name") as? String == "utun120")
    #expect(dig(inbounds[0], "settings", "autoOutboundsInterface") as? String == "en0")
    #expect(inbounds[1]["listen"] as? String == "127.0.0.1")
    #expect(dig(inbounds[1], "settings", "auth") as? String == "password")
    #expect(config["api"] == nil && config["routing"] == nil)

    // Xray's own parser has the last word, when the binary is there to ask.
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let xray = root.appendingPathComponent("Vendor/bin/arm64/xray").path
    guard FileManager.default.isExecutableFile(atPath: xray) else { return }
    for server in servers {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("xray-\(UUID().uuidString).json")
        try XrayProfileParser.configuration(for: server, interface: "utun120", physicalInterface: "en0", probe: probe)
            .write(to: url, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: url) }
        let result = try CommandRunner.live.run(xray, ["run", "-test", "-c", url.path])
        #expect(result.status == 0, "\(server.name): \(result.stdout) \(result.stderr)")
    }
}

@Test func logRedactorHidesIdentitiesAndKeepsWhatExplainsAFailure() {
    let redactor = LogRedactor()
    redactor.register(host: "vpn.example.org")
    let line = redactor.redact(
        "route 198.51.100.7 255.255.255.0 → vpn.example.org via utun5/en0, CN=Acme CA, emailAddress=admin@acme.example, ifconfig 192.168.250.30"
    )
    #expect(!line.contains("198.51.100.7"))
    #expect(!line.contains("vpn.example.org"))
    #expect(!line.contains("admin@acme.example"))
    #expect(!line.contains("Acme CA"))
    // Without these a log says nothing about where a handshake went.
    #expect(line.contains("utun5") && line.contains("en0"))
    #expect(line.contains("255.255.255.0"), "маска сети — не адрес сервера")
    #expect(line.contains("192.168.250.30"), "частные адреса остаются: они никого не выдают")
    // The same address keeps the same alias, so a route and a handshake still tie together.
    #expect(line.contains("адрес#1") && redactor.redact("handshake to 198.51.100.7").contains("адрес#1"))
    #expect(redactor.redact("запуск /var/run/com.vpnrouter/openvpn.conf").contains("com.vpnrouter/openvpn.conf"))
}

@Test func commandOutputPastThePipeBufferDoesNotHang() throws {
    let result = try CommandRunner.live.run("/bin/dd", ["if=/dev/zero", "bs=1024", "count=200"])
    #expect(result.status == 0)
    #expect(result.stdout.utf8.count == 204_800)
}

@Test func releaseIsOfferedOnlyWhenNewerAndPackaged() {
    #expect(VPNRouterVersion.isNewer("v1.0.10", than: "1.0.9"))
    #expect(!VPNRouterVersion.isNewer("v1.0.6", than: "1.0.6"))
    #expect(!VPNRouterVersion.isNewer("1.0.5", than: "1.0.6"))
    // The core's comparison, as on Windows: a preview tag is never offered, a missing part is zero.
    #expect(!VPNRouterVersion.isNewer("v1.0.7-beta", than: "1.0.6"))
    #expect(!VPNRouterVersion.isNewer("2.2.0.0", than: "v2.2.0"))
    func latest(_ tag: String, asset: String = "Commutator.pkg") -> Data {
        Data("""
        {"tag_name": "\(tag)", "body": "Что нового", "assets": [
          {"name": "\(asset)", "browser_download_url": "https://github.com/and-sheera/commutator/releases/download/\(tag)/\(asset)"}]}
        """.utf8)
    }
    let release = AppRelease.parse(latest("v1.0.7"), installed: "1.0.6")
    #expect(release?.version == "1.0.7")
    #expect(release?.notes == "Что нового")
    #expect(release?.packageURL.lastPathComponent == "Commutator.pkg")
    #expect(AppRelease.parse(latest("v1.0.6"), installed: "1.0.6") == nil)
    #expect(AppRelease.parse(latest("v1.0.7", asset: "Other.zip"), installed: "1.0.6") == nil)
    #expect(AppRelease.parse(Data("{}".utf8), installed: "1.0.6") == nil)
}

@Test func confirmedUpdateRequiresTheSamePackageAfterCopying() throws {
    let bytes = Data("abc".utf8)
    let original = ConfirmedUpdate(path: "/tmp/Commutator.pkg", contents: bytes)
    let encoded = try IPCCodec.encoder.encode(original)
    let received = try IPCCodec.decoder.decode(ConfirmedUpdate.self, from: encoded)
    #expect(received.path == original.path)
    #expect(received.matches(bytes))
    #expect(!received.matches(Data("xyz".utf8)))
}

@Test func aFreshInstallHasWorkPersonalAndDirectAndNothingBlocksTurningOn() {
    let fresh = RouterSettings()
    #expect(fresh.directions.map(\.id) == [LegacyIDs.work, LegacyIDs.personal, LegacyIDs.direct])
    #expect(fresh.directions.map(\.name) == ["Работа", "Личный", "Напрямую"])
    #expect(fresh.defaultDirection == LegacyIDs.personal)
    // Both wait, off, for a VPN: a route that is on yet cannot run would block «Включить».
    #expect(fresh.directions[0].path == .unset && !fresh.directions[0].enabled)
    #expect(fresh.directions[1].path == .unset && !fresh.directions[1].enabled)
    #expect(fresh.activeDirections.map(\.id) == [LegacyIDs.direct])
    #expect(fresh.directions[2].rules.map(\.value) == [".ru", ".su", ".рф"])
}

private func withVPNs() -> RouterSettings {
    var settings = RouterSettings()
    for index in [0, 1] {
        settings.directions[index].path = .vpn(UUID())
        settings.directions[index].enabled = true
    }
    return settings
}

@Test func aWorkSiteWinsOverTheDirectListWhereverTheRestGoes() throws {
    let settings = withVPNs()
    for rest in [LegacyIDs.personal, LegacyIDs.direct] {
        var draft = RoutingDraft(settings: settings)
        draft.defaultDirection = rest
        draft.texts[LegacyIDs.work] = "company.ru"
        draft.texts[LegacyIDs.direct] = ".ru"
        draft.texts[LegacyIDs.personal] = ".ru"
        let applied = try draft.applied(to: settings)
        let rules = try RuleSet(lists: applied.activeDirections.map { ($0.id, $0.rules) })
        #expect(rules.classify(domain: "company.ru") == .direction(LegacyIDs.work))
    }
}

@Test func theRestsListIsNotAppliedAndNotCounted() throws {
    let settings = withVPNs()
    var draft = RoutingDraft(settings: settings)
    // 500 rules in all, the rest's list aside: it is not applied, so it does not count.
    draft.texts[LegacyIDs.work] = (1...500).map { "w\($0).example" }.joined(separator: "\n")
    draft.texts[LegacyIDs.personal] = "hidden.example"
    draft.texts[LegacyIDs.direct] = ""
    #expect(throws: Never.self) { _ = try draft.applied(to: settings) }
    #expect(try draft.applied(to: settings).directions[1].rules.isEmpty)
    draft.texts[LegacyIDs.direct] = ".ru"
    #expect(throws: RouterErrorInfo.self) { _ = try draft.applied(to: settings) }
}

@Test func aRouteThatIsOffGivesItsSitesToTheRest() throws {
    var settings = withVPNs()
    settings.directions[0].enabled = false
    settings.directions[0].rules = domains("corp.example")
    let rules = try RuleSet(lists: settings.activeDirections.map { ($0.id, $0.rules) })
    #expect(rules.classify(domain: "corp.example") == nil)
    #expect(settings.activeDefault?.id == LegacyIDs.personal)
}

@Test func theDraftTakesTheKeptListOfTheRestsRouteAndOnlyThat() {
    let settings = withVPNs()
    let personal = LegacyIDs.personal
    let draft = RoutingDraft(settings: settings, parked: [personal: "youtube.com", LegacyIDs.direct: "stale.example"])
    // «Личный» takes the rest, so its kept list is the one not applied.
    #expect(draft.texts[personal] == "youtube.com")
    #expect(draft.texts[LegacyIDs.direct] == RoutingDraft(settings: settings).texts[LegacyIDs.direct])
    // Nothing kept: that list is empty, and a draft with nothing kept equals a plain one.
    #expect(RoutingDraft(settings: settings, parked: [:]).texts[personal] == "")
    #expect(RoutingDraft(settings: settings, parked: [:]) == RoutingDraft(settings: settings))
}

@Test func settingsFromBeforeRoutesKeepTheirZonesAndSwitches() throws {
    let old = Data(#"{"useOpenVPN": false, "directRU": true, "directSU": false, "directRF": false, "killSwitch": false, "rules": []}"#.utf8)
    let migrated = try JSONDecoder().decode(RouterSettings.self, from: old)
    #expect(migrated.directions.map(\.id) == [LegacyIDs.work, LegacyIDs.direct, LegacyIDs.personal])
    #expect(!migrated.directions[0].enabled)
    #expect(migrated.directions[1].rules.map(\.value) == [".ru"])
    #expect(migrated.defaultDirection == LegacyIDs.personal)
    #expect(!migrated.directions[2].blockWhenDown)
}

@Test func settingsFrom107CarryOverWithTheVPNsThatWereThereOneOrTwo() throws {
    let old = try JSONDecoder().decode(RouterSettings.self, from: Data(#"{"useOpenVPN": true, "useAmneziaWG": true, "rules": []}"#.utf8))

    // Only the personal profile was saved: work waits, off, and does not block «Включить».
    let personalOnly = old.droppingMissing(live: [LegacyIDs.amneziaWG])
    #expect(personalOnly.directions[0].path == .unset && !personalOnly.directions[0].enabled)
    #expect(personalOnly.directions[2].path == .vpn(LegacyIDs.amneziaWG) && personalOnly.directions[2].enabled)

    // Only the work profile: the rest has no VPN to go through, so it goes straight out.
    let workOnly = old.droppingMissing(live: [LegacyIDs.openVPN])
    #expect(workOnly.directions[0].enabled && !workOnly.directions[2].enabled)
    #expect(workOnly.activeDefault == nil)

    // Both: nothing changes.
    #expect(old.droppingMissing(live: [LegacyIDs.openVPN, LegacyIDs.amneziaWG]) == old)
}
