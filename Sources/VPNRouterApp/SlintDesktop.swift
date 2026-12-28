#if SLINT_DESKTOP
import AppKit
import Darwin
import SlintDesktopABI
import VPNRouterCore

@main
@MainActor
enum SlintDesktop {
    fileprivate static var bridge: DesktopBridge?

    static func main() {
        #if MIHOMO_UNIFIED
        let useSlint = true
        #else
        let useSlint = ProcessInfo.processInfo.environment["VPNROUTER_SLINT"] == "1"
        #endif
        if XPCClient.isDemo || !useSlint {
            VPNRouterApp.main()
            return
        }
        bridge = DesktopBridge()
        // Slint receives a fixed RGB value. Resolve it again both when the user
        // changes the accent and when the same dynamic color changes appearance.
        let colors = NotificationCenter.default.addObserver(
            forName: NSColor.systemColorsDidChangeNotification, object: nil, queue: .main
        ) { _ in
            Task { @MainActor in sendAccent() }
        }
        let appearance = NSApplication.shared.observe(\.effectiveAppearance) { _, _ in
            Task { @MainActor in sendAccent() }
        }
        defer {
            NotificationCenter.default.removeObserver(colors)
            appearance.invalidate()
            DockProtection.reset()
        }
        sendAccent()
        if !commutator_desktop_run(desktopRequest, renderMenuBar) {
            let alert = NSAlert()
            alert.messageText = "Не удалось открыть окно Коммутатора"
            alert.runModal()
        }
    }

    private static func sendAccent() {
        NSApplication.shared.effectiveAppearance.performAsCurrentDrawingAppearance {
            guard let color = NSColor.controlAccentColor.usingColorSpace(.sRGB) else { return }
            func byte(_ value: CGFloat) -> UInt32 {
                UInt32((min(1, max(0, value)) * 255).rounded())
            }
            let rgb = byte(color.redComponent) << 16 | byte(color.greenComponent) << 8 | byte(color.blueComponent)
            commutator_desktop_accent(rgb)
        }
    }
}

private final class DesktopResponse: @unchecked Sendable {
    let ready = DispatchSemaphore(value: 0)
    var data = Data()
}

private func desktopRequest(_ source: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>? {
    let input = Data(String(cString: source).utf8)
    let response = DesktopResponse()
    // Rust calls from its service worker. AppKit and AppModel stay on the main actor.
    Task { @MainActor in
        if let bridge = SlintDesktop.bridge {
            response.data = await bridge.reply(to: input)
        }
        response.ready.signal()
    }
    response.ready.wait()
    return strdup(String(decoding: response.data, as: UTF8.self))
}

@MainActor
private final class DesktopBridge {
    private let model = AppModel()
    private var viewingTraffic = false
    private var pendingUpdate: (token: String, release: AppRelease, package: ConfirmedUpdate)?

    init() {
        model.presentUnsafeImport = { [weak model] in
            guard let model, let pending = model.pendingUnsafe else { return }
            let alert = NSAlert()
            alert.messageText = "Доверенный системный профиль?"
            alert.informativeText = "Эти строки смогут запускать код с правами root:\n\n" + pending.directives.joined(separator: "\n")
            alert.addButton(withTitle: "Отмена")
            alert.addButton(withTitle: "Разрешить").hasDestructiveAction = true
            if alert.runModal() == .alertSecondButtonReturn { model.confirmUnsafeImport() }
            else { model.cancelUnsafeImport() }
        }
    }

    func reply(to data: Data) async -> Data {
        let response: Reply
        do {
            let request = try JSONDecoder().decode(Request.self, from: data)
            response = try await handle(request)
        } catch {
            response = Reply(error: error.localizedDescription)
        }
        return (try? JSONEncoder().encode(response)) ?? Data()
    }

    private func handle(_ request: Request) async throws -> Reply {
        switch request.op {
        // «Скопировать host» from «Трафик».
        case "copy_text":
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(request.text ?? "", forType: .string)
            return Reply()
        case "clear_traffic":
            model.traffic.clear()
            return stateReply()
        case "preview_log":
            return Reply(report: model.diagnosticsReport(request.lines ?? [], summary: request.text))
        case "copy_log":
            let report = request.lines.map { model.diagnosticsReport($0, summary: request.text) } ?? request.text ?? ""
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(report, forType: .string)
            return Reply()
        case "manage":
            switch request.task {
            case "component": model.fixSystemComponent()
            case "uninstall" where request.confirmed == true: model.uninstallConfirmed()
            default: throw invalid("Действие недоступно.")
            }
            return stateReply(error: model.errorMessage)
        // The shell's questions, as AppDelegate and AppModel ask them: quitting, deleting a
        // direction, edits left behind. The answer is the button's place; the last one cancels.
        case "ask":
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = request.title ?? ""
            alert.informativeText = request.text ?? ""
            for (index, title) in (request.buttons ?? []).enumerated() {
                let button = alert.addButton(withTitle: title)
                if index == 0, request.destructive == true { button.hasDestructiveAction = true }
            }
            var reply = Reply()
            reply.choice = alert.runModal().rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
            return reply
        case "alert":
            let alert = NSAlert()
            alert.messageText = request.title ?? ""
            alert.informativeText = request.text ?? ""
            alert.runModal()
            return Reply()
        case "set_auto_checks":
            model.automaticChecks = request.enabled == true
            return stateReply()
        case "set_tray":
            UserDefaults.standard.set(request.enabled == true, forKey: "showsMenuBarExtra")
            return stateReply()
        case "update_check":
            await model.checkForUpdate()
            return stateReply()
        case "update_download":
            model.downloadUpdate()
            return stateReply(error: model.errorMessage)
        case "update_install":
            return await installUpdate(request)
        case "release_notes":
            guard let release = model.update?.release else {
                throw invalid("Сначала проверьте наличие обновления.")
            }
            return Reply(release_notes: ReleaseNotes(version: release.version, text: release.notes))
        case "poll", "snapshot":
            // Share the first XPC poll with the native menu. Before it completes,
            // desktopServiceReady is false even on a healthy launch.
            await model.waitForInitialLoad()
            // Recording is independent of whether the window needs the individual rows.
            viewingTraffic = request.view_traffic == true
            var reply = stateReply()
            let journal = request.view_log == true
            let monitor = request.view_monitor == true && reply.state?.engine_monitor == true
            if model.desktopServiceReady && (journal || monitor) {
                reply.state?.monitor = await model.refreshDiagnostics(summary: journal, monitor: monitor)
                if journal { reply.log = await log() }
            }
            return reply
        default:
            guard model.desktopServiceReady else { return stateReply() }
        }

        model.errorMessage = nil
        var error: String?
        var imported: UUID?
        switch request.op {
        case "set_routing":
            model.setRouting(request.enabled == true)
        case "set_direction":
            guard let id = request.id.flatMap({ UUID(uuidString: $0) }) else {
                throw invalid("Направление больше недоступно.")
            }
            model.setDirection(id, enabled: request.enabled == true)
        case "save_routes":
            try await model.applyDesktopRoutes(try draft(for: request))
        case "add_site_rule":
            guard let id = request.id, let direction = UUID(uuidString: id) else {
                throw invalid("Направление больше недоступно.")
            }
            let host = try await model.applyDesktopSiteRule(request.text ?? "", to: direction)
            var reply = stateReply()
            reply.site_rule = SiteRule(id: id, host: host)
            return reply
        case "copy_routes":
            let text = try draft(for: request).exported()
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
            return Reply()
        case "paste_routes":
            let draft = try draft(for: request)
            guard let text = NSPasteboard.general.string(forType: .string) else {
                throw invalid("В буфере обмена нет маршрутов Коммутатора.")
            }
            let imported = try draft.importing(text)
            return Reply(draft: Draft(routes: imported.directions.map { direction in
                route(direction, in: imported)
            }, fallback: imported.defaultDirection?.uuidString ?? ""))
        // The window picks the direction and asks for the login itself, as AppModel.adopt and
        // CredentialsStep do, so the VPN is only stored here.
        case "import_file":
            if let url = model.chooseProfileFile(nil) {
                error = await model.addProfile(at: url, adoptAutomatically: false)
                if error == nil { imported = model.lastAdded }
            }
        case "import_path":
            error = await model.addProfile(at: URL(fileURLWithPath: request.text ?? ""), adoptAutomatically: false)
            if error == nil { imported = model.lastAdded }
        case "import_link":
            let source = (request.source ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            error = await model.addLink(source, adoptAutomatically: false)
            if error == nil { imported = model.lastAdded }
        // «Заменить профиль…» of the shared window: the same check and storage as ProfileEditor's
        // «Сохранить и применить», from typed text or a file.
        case "replace_profile", "replace_file", "replace_path":
            let item = try connection(request.id)
            guard item.kind != .xray else { throw invalid("Xray меняется только новой ссылкой: добавьте её как новый VPN.") }
            let kind: VPNKind = item.kind == .openVPN ? .openVPN : .amneziaWG
            let source: String
            switch request.op {
            case "replace_profile":
                source = request.text ?? ""
            case "replace_file":
                guard let url = model.chooseProfileFile(kind) else { return stateReply() }
                source = try String(contentsOf: url, encoding: .utf8)
            default:
                let url = URL(fileURLWithPath: request.text ?? "")
                guard AppModel.kind(of: url) != nil else { throw invalid("Подходят файлы .ovpn и .conf") }
                source = try String(contentsOf: url, encoding: .utf8)
            }
            guard !source.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw invalid("Вставьте текст профиля или выберите файл.")
            }
            if let failure = await model.saveProfile(source, as: kind, connection: item.id) {
                return stateReply(error: failure)
            }
            await model.waitForDesktopAction()
            var reply = stateReply()
            reply.replaced = true
            return reply
        case "delete_profile":
            // Asked and taken out of its directions by the window already.
            error = await model.deleteDesktopConnection(try connection(request.id).id)
        case "save_credentials":
            let id = try connection(request.id).id
            if let username = request.username { model.usernames[id] = username }
            model.passwords[id] = request.password ?? ""
            error = await model.storeCredentials(id)
        case "prefer_remote":
            let item = try connection(request.id)
            guard let remotes = item.remotes, let index = request.index, remotes.indices.contains(index) else {
                throw invalid("Сервер профиля больше недоступен.")
            }
            model.preferRemote(remotes[index], for: item.id)
        case "ping":
            ping(request)
            return stateReply()
        case "open_url":
            guard let url = URL(string: request.text ?? ""), url.scheme?.lowercased() == "https" else {
                throw invalid("Открываются только адреса https://.")
            }
            NSWorkspace.shared.open(url)
            return Reply()
        case "refresh_subscription":
            let id = try connection(request.id).id
            model.updateXray(.init(connection: id, refresh: true))
        case "set_login":
            error = model.setLoginItem(request.enabled == true)
        case "set_traffic":
            model.settings.watchTraffic = request.enabled == true
            model.updateGeneralSettings()
        case "set_subscription_agent":
            let agent = (request.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            model.settings.subscriptionUserAgent = agent.isEmpty ? nil : agent
            model.updateGeneralSettings()
        case "check_connection":
            model.runChecks()
        case "check_site":
            try await model.checkRouteAndWait(request.text ?? "")
        default:
            throw invalid("Действие недоступно в этой версии Коммутатора.")
        }
        await model.waitForDesktopAction()
        let id = request.id.flatMap { UUID(uuidString: $0) }
        var reply = stateReply(error: error ?? model.errorMessage ?? id.flatMap { model.connectionErrors[$0] })
        if let imported, let item = model.connection(imported) {
            reply.imported = Imported(id: imported.uuidString, kind: kind(item.kind))
        }
        return reply
    }

    private func invalid(_ text: String) -> RouterErrorInfo { .init(.invalidConfiguration, text) }

    // TunnelLog writes local wall time. Keep its original lines intact and only convert
    // each distinct second once while it is in the rolling buffer.
    private var utcStamps: [String: String] = [:]
    private var datedRevision: UInt64?
    private lazy var localClock = logClock(.current)
    private lazy var utcClock = logClock(.gmt)

    private func logClock(_ zone: TimeZone) -> DateFormatter {
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.timeZone = zone
        clock.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return clock
    }

    private func log() async -> LogData {
        await model.refreshLog()
        let zone = TimeZone.current
        if localClock.timeZone != zone {
            localClock.timeZone = zone
            utcStamps.removeAll()
            datedRevision = nil
        }
        if datedRevision != model.logRevision {
            let stamps = Set(model.logLines.map { String($0.prefix(19)) })
            utcStamps = utcStamps.filter { stamps.contains($0.key) }
            for stamp in stamps where utcStamps[stamp] == nil {
                if let date = localClock.date(from: stamp) { utcStamps[stamp] = utcClock.string(from: date) }
            }
            datedRevision = model.logRevision
        }
        let rows = model.dialReport.isEmpty ? model.logLines : model.logLines + model.dialReport
        return LogData(summary: model.diagnostics, system: model.diagnosticsSystem, lines: rows, utc: utcStamps)
    }

    private func connection(_ value: String?) throws -> ConnectionSummary {
        guard let id = value.flatMap({ UUID(uuidString: $0) }), let item = model.connection(id) else {
            throw invalid("Профиль VPN больше недоступен.")
        }
        return item
    }

    private func stateReply(error: String? = nil) -> Reply {
        guard model.desktopServiceReady else {
            return Reply(state: snapshot(), error: error ?? model.systemComponentMessage ?? "Системный компонент Коммутатора недоступен.",
                         unavailable: true)
        }
        return Reply(state: snapshot(), error: error)
    }

    private func snapshot() -> Snapshot {
        let status = model.status
        let profiles = model.connections.map { item in
            let defaultTarget = item.xray.flatMap { xray -> String? in
                guard xray.servers.count > 1, xray.servers.indices.contains(xray.selected) else { return nil }
                return vpnID(item.id, server: .init(xray.servers[xray.selected]))
            }
            // What the OpenVPN server sent, kept from its last connection, as ServerSentSection shows it.
            let pushed = item.pushed.map { pushed in
                ServerRules(networks: pushed.routes, domains: pushed.domains, dns: pushed.dns,
                            received_at: pushed.receivedAt.map { Int($0.timeIntervalSince1970) })
            }
            var choice = Choice(id: item.id.uuidString, name: item.title,
                   detail: item.protocolTitle ?? item.kind.title, editable: true,
                   subscription: item.xray?.fromSubscription == true,
                   default_target: defaultTarget ?? "",
                   server_rules: item.kind == .openVPN ? pushed : nil,
                   profile_networks: item.kind == .openVPN ? item.profileRoutes ?? [] : [])
            choice.kind = kind(item.kind)
            if item.kind == .openVPN {
                let remotes = item.remotes ?? []
                choice.remotes = remotes.map(\.title)
                choice.remote = item.preferredRemote.flatMap { remotes.firstIndex(of: $0) } ?? 0
                // Only a profile with auth-user-pass gets the login rows; see 19-vpn-parity.
                choice.needs_login = item.needsLogin
                choice.username = item.username ?? ""
                choice.has_username = item.username != nil
                choice.has_password = item.hasPassword
            }
            choice.ping = pingTarget(item)
            if let xray = item.xray {
                choice.servers = xray.servers.map { Server(name: $0.name, protocol: $0.protocolTitle, ping: pingTarget($0)) }
                choice.announce = xray.announce ?? ""
                choice.expires_at = xray.expiresAt.map { Int($0.timeIntervalSince1970) }
                choice.used = xray.usedBytes
                choice.total = xray.totalBytes
                choice.support_url = xray.supportURL?.absoluteString ?? ""
                choice.web_url = xray.webPageURL?.absoluteString ?? ""
                choice.updated_at = xray.updatedAt.map { Int($0.timeIntervalSince1970) }
            }
            choice.busy = model.busyConnection == item.id
            choice.error = model.connectionErrors[item.id] ?? ""
            return choice
        }
        var choices = profiles
        for item in model.connections {
            guard let xray = item.xray, xray.servers.count > 1 else { continue }
            for server in xray.servers {
                let id = vpnID(item.id, server: .init(server))
                var choice = Choice(id: id, name: "\(server.name) · \(server.protocolTitle)", parent: item.id.uuidString)
                choice.ping = pingTarget(server)
                // The shell marks it «Недоступен», as for a Windows subscription.
                choice.unavailable = server.unavailable == true
                choices.append(choice)
            }
        }
        let routes = model.routing.directions.map { direction in
            var applied = direction
            if let enabled = status.appliedDirections { applied.enabled = enabled.contains(direction.id) }
            let row = route(applied, in: model.routing)
            if let item = model.connection(direction.connection), !choices.contains(where: { $0.id == row.vpn }) {
                choices.append(Choice(id: row.vpn, name: direction.server?.name ?? item.title, parent: item.id.uuidString))
            }
            return row
        }
        let display = status.desktopState(pending: model.pendingEnabled)
        let protection = display.result.map {
            EngineProtection(result: $0, recovering_after_sleep: status.recoveringAfterSleep == true)
        }
        return Snapshot(engine_monitor: protection != nil, monitor: nil,
                        protection: protection, independent_switches: status.fallbackBlocked != nil,
                        fallback_blocked: status.fallbackBlocked == true, phase: display.phase, message: status.lastError?.message ?? "",
                        running: model.displayedEnabled, can_toggle: model.pendingEnabled == nil,
                        now: Int(Date().timeIntervalSince1970), utc_offset: TimeZone.current.secondsFromGMT(),
                        routes: routes, fallback: model.routing.defaultDirection?.uuidString ?? "", profiles: profiles, choices: choices,
                        pings: model.pings.mapValues { state -> Int? in
                            if case .milliseconds(let value) = state { return Int(value.rounded()) }
                            return nil
                        },
                        pinging: Array(model.pinging),
                        ping_batch: model.pingingServers.map {
                            PingBatch(id: $0.uuidString, done: model.pingedServerCount, total: model.pingableServerCount)
                        },
                        launch_at_login: model.settings.launchAtLogin,
                        tray_visible: UserDefaults.standard.object(forKey: "showsMenuBarExtra") as? Bool ?? true,
                        subscription_agent: model.settings.subscriptionUserAgent ?? "",
                        auto_checks: model.automaticChecks,
                        checked_at: model.checking ? "" : model.report.map { report in
                            let date = report.checkedAt
                            let time = date.formatted(date: .omitted, time: .shortened)
                            if Calendar.current.isDateInToday(date) { return time }
                            if Calendar.current.isDateInYesterday(date) { return "вчера в " + time }
                            return date.formatted(date: .numeric, time: .shortened)
                        } ?? "",
                        foreign_check: echo(model.report?.cloudflare),
                        domestic_check: echo(model.report?.domestic.result, fallback: model.report?.domestic.fallback ?? false),
                        site: model.routeCheck.map { check in
                            SiteCheck(host: check.host, address: check.address, connected: check.connected,
                                      via: model.via(check.interface), milliseconds: check.milliseconds,
                                      shared: check.sharedWith != nil, shared_with: check.sharedWith ?? "")
                        },
                        site_rule_host: model.routeCheck.flatMap { RuleSet.checkedHost($0.host) } ?? "",
                        watching_traffic: model.settings.watchTraffic,
                        traffic: viewingTraffic && model.settings.watchTraffic ? model.traffic.entries.map(TrafficRow.init) : [],
                        version: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? VPNRouterVersion.current,
                        default_user_agent: XrayProfileParser.defaultUserAgent,
                        update: updateStatus(),
                        component_message: model.systemComponentMessage ?? "",
                        component_fix: model.componentFix == .install ? "install" : model.componentFix == .approve ? "settings" : "")
    }

    /// UpdateControl's state for the shared window. «Что нового» is always offered, as on the Mac.
    private func updateStatus() -> UpdateStatus {
        let message = model.updateCheckResult ?? ""
        guard let update = model.update else { return UpdateStatus(message: message) }
        let phase = switch update {
        case .available: "available"
        case .downloading: "downloading"
        case .ready: "ready"
        case .installing: "installing"
        }
        return UpdateStatus(message: message, phase: phase, version: update.release.version, notes: true)
    }

    private func echo(_ result: EchoResult?, fallback: Bool = false) -> ConnectionCheck {
        if model.checking { return ConnectionCheck(status: "Проверка…") }
        guard model.report != nil else { return ConnectionCheck(status: "Ожидает проверки") }
        guard let result else { return ConnectionCheck(status: "Нет ответа", fallback: fallback) }
        let status = result.loopback ? "Локальный адрес" : (result.ip == nil ? "Адрес не получен" : "Проверено")
        return ConnectionCheck(status: status, fallback: fallback, address: result.ip ?? "",
                               location: [result.country, result.city].compactMap { $0 }.joined(separator: ", "),
                               provider: result.org ?? "", route: model.via(result.interface),
                               duration: "\(result.milliseconds) мс")
    }

    private func route(_ direction: Direction, in draft: RoutingDraft) -> Route {
        var tunnel = model.status.tunnels[direction.id].map { status in
            let blocked = direction.enabled && direction.path != .direct &&
                model.status.protection == .degraded && status.phase != .connected &&
                status.opening != true && status.confirmingAfterWake != true
            let otherRules = direction.id == LegacyIDs.work && model.status.workBypassed == true
            return Tunnel(phase: status.phase.rawValue, message: status.message,
                          since: Int(status.changedAt.timeIntervalSince1970), outcome: blocked ? (otherRules ? "other_rules" : "blocked") : nil,
                          opening: status.opening == true,
                          traffic: status.confirmingAfterWake == true ? "Восстановление соединения" : nil)
        }
        // Direct has no VPN tunnel. Only report it as ready after the daemon admitted this plan.
        if direction.enabled, direction.path == .direct,
           let result = model.status.mihomoResult, result == "active" || result == "partial" {
            tunnel = Tunnel(phase: "connected", message: nil, since: 0, outcome: nil)
        }
        let quota = model.connection(direction.connection)?.xray.map { xray in
            Quota(expires_at: xray.expiresAt.map { Int($0.timeIntervalSince1970) }, used: xray.usedBytes, total: xray.totalBytes)
        }
        let vpn: String
        switch direction.path {
        case .direct: vpn = "direct"
        case .unset: vpn = ""
        case .vpn(let id): vpn = vpnID(id, server: direction.server)
        }
        return Route(id: direction.id.uuidString, name: direction.name, vpn: vpn, enabled: direction.enabled,
                     block: direction.blockWhenDown, rules: draft.texts[direction.id] ?? "",
                     tunnel: tunnel, quota: quota)
    }

    private func vpnID(_ id: UUID, server: ServerChoice?) -> String {
        guard let server, let data = try? JSONEncoder.sorted.encode(server) else { return id.uuidString }
        return id.uuidString + "/" + data.base64EncodedString()
    }

    private func draft(for request: Request) throws -> RoutingDraft {
        guard let rows = request.routes else { throw invalid("Маршруты не получены.") }
        var draft = RoutingDraft(settings: model.settings)
        draft.directions = []
        draft.texts = [:]
        for row in rows {
            guard let id = UUID(uuidString: row.id) else { throw invalid("Не удалось определить направление.") }
            let path: Direction.Path
            var server: ServerChoice?
            switch row.vpn {
            case "direct": path = .direct
            case "": path = .unset
            default:
                let parts = row.vpn.split(separator: "/", maxSplits: 1)
                guard let vpn = parts.first.flatMap({ UUID(uuidString: String($0)) }), model.connection(vpn) != nil else {
                    throw invalid("Профиль VPN больше недоступен.")
                }
                path = .vpn(vpn)
                if parts.count == 2, let data = Data(base64Encoded: String(parts[1])) {
                    server = try JSONDecoder().decode(ServerChoice.self, from: data)
                }
            }
            draft.directions.append(.init(id: id, name: row.name, path: path, server: server,
                                          enabled: row.enabled, blockWhenDown: row.block))
            draft.texts[id] = row.rules
        }
        draft.defaultDirection = request.fallback.flatMap { UUID(uuidString: $0) }
        return draft
    }

    private func kind(_ kind: ConnectionSummary.Kind) -> String {
        switch kind {
        case .openVPN: "openvpn"
        case .amneziaWG: "amneziawg"
        case .xray: "xray"
        }
    }

    /// «Проверить» of a ping row, or «Проверить ping» of a VPN's servers, as ConnectionSection
    /// and the route editor do it.
    private func ping(_ request: Request) {
        if let batch = request.batch, let id = UUID(uuidString: batch) {
            model.pingServers(id)
            return
        }
        for target in request.targets ?? [] {
            if target.port > 0 {
                let servers = model.connections.flatMap { $0.xray?.servers ?? [] }
                if let server = servers.first(where: { $0.endpoint == target.key }) { model.pingServer(server) }
            } else {
                let owner = model.connections.first { pingTarget($0)?.key == target.key }
                model.pingHost(target.host, through: owner.flatMap { model.connectedInterface(of: $0.id) })
            }
        }
    }

    /// Where a VPN's own «Ping» row pings: the OpenVPN server tried first, or the AmneziaWG one.
    private func pingTarget(_ item: ConnectionSummary) -> PingTarget? {
        switch item.kind {
        case .openVPN:
            return (item.preferredRemote ?? item.remotes?.first).map { PingTarget(key: $0.host, host: $0.host) }
        case .amneziaWG:
            return PingTarget(key: item.title, host: item.title)
        case .xray:
            guard let xray = item.xray, xray.servers.count == 1 else { return nil }
            return pingTarget(xray.servers[0])
        }
    }

    private func pingTarget(_ server: XraySummary.Server) -> PingTarget? {
        guard let endpoint = server.endpoint, let host = server.host, let port = server.port else { return nil }
        return PingTarget(key: endpoint, host: host, port: port, udp: server.protocolName == "hysteria")
    }

    private func installUpdate(_ request: Request) async -> Reply {
        let pending = pendingUpdate
        pendingUpdate = nil
        guard case .ready(let release) = model.update, release.version == request.version,
              let package = try? await model.downloadedUpdate(), model.update == .ready(release) else {
            return stateReply(error: "Обновление изменилось. Повторите установку.")
        }
        guard model.desktopServiceReady, model.pendingEnabled == nil else {
            return stateReply(error: "Дождитесь проверки состояния VPN и повторите установку.")
        }
        if let token = request.confirmation {
            guard pending?.token == token, pending?.release == release, pending?.package == package else {
                return stateReply(error: "Обновление изменилось. Повторите установку.")
            }
        } else if model.status.desiredEnabled {
            let token = UUID().uuidString
            pendingUpdate = (token, release, package)
            var reply = stateReply()
            reply.confirm_update = token
            return reply
        }
        model.errorMessage = nil
        model.installConfirmedUpdate(release, package: package)
        return stateReply(error: model.errorMessage)
    }
}

private extension JSONEncoder {
    static var sorted: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return encoder
    }
}

private struct Request: Decodable {
    var op: String
    var version: String?
    var confirmation: String?
    var confirmed: Bool?
    var enabled: Bool?
    var fallback: String?
    var routes: [Route]?
    var id: String?
    var source: String?
    var text: String?
    var username: String?
    var password: String?
    var key_password: String?
    var index: Int?
    var targets: [PingTarget]?
    var batch: String?
    var task: String?
    var direction: String?
    var view_log: Bool?
    var view_monitor: Bool?
    var view_traffic: Bool?
    var lines: [String]?
    var title: String?
    var buttons: [String]?
    var destructive: Bool?
}

/// A TrafficEntry as data: the shared window words it as TrafficView does.
private struct TrafficRow: Encodable {
    var id: String
    var time: String
    var stamp: Double
    var app: String
    var process: String
    var path: String
    var system: Bool
    var component: Bool
    var own_check: Bool
    var address: String
    var port: String
    var proto: String
    var name: String
    var name_source: String
    var fake, planned, rule: String
    var mismatch: Bool
    var via: String
    var early: String

    init(_ entry: TrafficEntry) {
        id = entry.id.uuidString
        time = entry.time.formatted(.dateTime.hour().minute().second())
        stamp = entry.time.timeIntervalSince1970
        app = entry.owner.app
        process = entry.owner.process
        path = entry.owner.path ?? ""
        system = entry.owner.isSystem
        component = entry.owner.process == "VPNRouterDaemon"
        own_check = entry.owner.pid == ProcessInfo.processInfo.processIdentifier
        address = entry.flow.address
        port = entry.flow.port
        proto = entry.flow.proto
        name = entry.name ?? ""
        name_source = entry.nameSource == .reverse ? "reverse" : entry.nameSource == .dns ? "dns" : ""
        if entry.engine != nil { name_source = "mihomo" }
        fake = entry.fake
        planned = entry.engine?.planned ?? ""
        rule = entry.engine?.rule ?? ""
        mismatch = entry.engine?.mismatch ?? false
        via = entry.via
        early = entry.early == .beforeTunnel ? "before_tunnel" : entry.early == .beforeRecording ? "before_recording" : ""
    }
}

private struct LogData: Encodable {
    var summary: String
    var system: String
    var lines: [String]
    var utc: [String: String]
}

private struct Reply: Encodable {
    var report: String?
    var release_notes: ReleaseNotes?
    var confirm_update: String?
    var state: Snapshot?
    var error: String?
    var log: LogData?
    var draft: Draft?
    var imported: Imported?
    var replaced = false
    var site_rule: SiteRule?
    var unavailable = false
    var choice: Int?
}

private struct ReleaseNotes: Encodable {
    var version: String
    var text: String
}

private struct EngineProtection: Encodable {
    let mode = "mihomo_independent"
    let result: String
    let recovering_after_sleep: Bool
}

private struct Snapshot: Encodable {
    var engine_monitor: Bool
    var monitor: EngineMonitor?
    var protection: EngineProtection? = nil
    var independent_switches: Bool
    var fallback_blocked: Bool
    let fixed_routes = true
    /// ProtectionState's raw value; the shell words it as the SwiftUI window does.
    var phase: String
    var message: String
    var running: Bool
    var can_toggle: Bool
    var now: Int
    var utc_offset: Int
    var routes: [Route]
    var fallback: String
    var profiles: [Choice]
    var choices: [Choice]
    var pings: [String: Int?]
    var pinging: [String]
    var ping_batch: PingBatch?
    var login_supported = true
    var launch_at_login: Bool
    var tray_visible: Bool
    var subscription_agent_supported = true
    var subscription_agent: String
    var checks_supported = true
    var auto_checks: Bool
    var checked_at: String
    var foreign_check: ConnectionCheck
    var domestic_check: ConnectionCheck
    var site: SiteCheck?
    var site_rule_host: String
    var traffic_supported = true
    var watching_traffic: Bool
    var traffic: [TrafficRow]
    var version: String
    var default_user_agent: String
    var update: UpdateStatus
    var uninstall_supported = true
    var component_message: String
    var component_fix: String
}

private struct UpdateStatus: Encodable {
    var message: String
    var phase = ""
    var version = ""
    var notes = false
}

/// RouteCheck as the shared window words it.
private struct SiteCheck: Encodable {
    var host: String
    var address: String
    var connected: Bool
    var via: String
    var milliseconds: Int?
    var shared: Bool
    var shared_with: String
}

private struct ConnectionCheck: Encodable {
    var status: String
    var fallback = false
    var address = ""
    var location = ""
    var provider = ""
    var route = ""
    var duration = ""
}

private struct Draft: Encodable {
    var routes: [Route]
    var fallback: String
}

private struct Imported: Encodable {
    var id: String
    var kind: String
}

private struct PingTarget: Codable {
    var key: String
    var host: String
    var port = 0
    var udp = false
}

private struct PingBatch: Encodable {
    var id: String
    var done: Int
    var total: Int
}

private struct Server: Encodable {
    var name: String
    var `protocol`: String
    var ping: PingTarget?
}

private struct SiteRule: Encodable {
    var id: String
    var host: String
}

private struct Route: Codable {
    var id: String
    var name: String
    var vpn: String
    var enabled: Bool
    var block: Bool
    var rules: String
    // State for the overview, never sent back in a draft.
    var tunnel: Tunnel?
    var quota: Quota?
}

private struct Tunnel: Codable {
    var phase: String
    var message: String?
    var since: Int
    var outcome: String?
    var opening = false
    var traffic: String? = nil
}

private struct Quota: Codable {
    var expires_at: Int?
    var used: Int64?
    var total: Int64?
}

private struct Choice: Encodable {
    var id: String
    var name: String
    var detail = ""
    var editable = false
    var subscription = false
    var parent = ""
    var default_target = ""
    var unavailable = false
    var server_rules: ServerRules?
    var profile_networks: [String] = []
    // The «VPN» page: what ConnectionSection shows of a saved VPN.
    var kind = ""
    var remotes: [String] = []
    var remote = 0
    var needs_login = false
    var username = ""
    var has_username = false
    var has_password = false
    var ping: PingTarget?
    var servers: [Server] = []
    var announce = ""
    var expires_at: Int?
    var used: Int64?
    var total: Int64?
    var support_url = ""
    var web_url = ""
    var updated_at: Int?
    var busy = false
    var error = ""
}

private struct ServerRules: Encodable {
    var networks: [String]
    var domains: [String]
    var dns: [String]
    var received_at: Int?
}
#endif
