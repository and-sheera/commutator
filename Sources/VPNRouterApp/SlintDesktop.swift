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
        // SwiftUI stays the default until the Slint window passes the macOS acceptance.
        if XPCClient.isDemo || ProcessInfo.processInfo.environment["VPNROUTER_SLINT"] != "1" {
            VPNRouterApp.main()
            return
        }
        bridge = DesktopBridge()
        if !commutator_desktop_run(desktopRequest) {
            let alert = NSAlert()
            alert.messageText = "Не удалось открыть окно Коммутатора"
            alert.runModal()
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
        case "copy":
            model.copyDiagnostics((request.text ?? "").components(separatedBy: .newlines), includeSummary: false)
            return Reply()
        case "manage":
            await manage(request.task)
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
        case "set_tray":
            UserDefaults.standard.set(request.enabled == true, forKey: "showsMenuBarExtra")
            return stateReply()
        case "poll", "snapshot":
            var reply = stateReply()
            if request.view_log == true, model.desktopServiceReady {
                reply.diagnostics = await diagnostics(request)
            }
            return reply
        default:
            guard model.desktopServiceReady else { return stateReply() }
        }

        model.errorMessage = nil
        var error: String?
        var imported: UUID?
        let target = request.direction.flatMap { UUID(uuidString: $0) }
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
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(try draft(for: request).exported, forType: .string)
            return Reply()
        case "paste_routes":
            let draft = try draft(for: request)
            guard let text = NSPasteboard.general.string(forType: .string), let imported = draft.importing(text) else {
                throw invalid("В буфере обмена нет маршрутов Коммутатора.")
            }
            return Reply(draft: Draft(routes: imported.directions.map { direction in
                route(direction, in: imported)
            }, fallback: imported.defaultDirection?.uuidString ?? ""))
        case "import_file":
            if let url = model.chooseProfileFile(nil) {
                error = await model.addProfile(at: url, adoptAutomatically: target == nil)
                if error == nil, let id = model.lastAdded {
                    imported = id
                    if model.needsCredentials(id) { error = await editCredentials(id) }
                }
            }
        case "import_link":
            let source = (request.source ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if request.subscription == true, URLComponents(string: source)?.scheme?.lowercased() != "https" {
                throw invalid("Укажите HTTPS-адрес подписки Xray.")
            }
            error = await model.addLink(source, adoptAutomatically: target == nil)
            if error == nil { imported = model.lastAdded }
        case "delete_profile":
            model.deleteConnection(try connection(request.id))
        case "credentials":
            error = await editCredentials(try connection(request.id).id)
        case "refresh_subscription":
            let id = try connection(request.id).id
            model.updateXray(.init(connection: id, refresh: true))
        case "set_login":
            model.settings.launchAtLogin = request.enabled == true
            model.updateGeneralSettings()
        case "set_traffic":
            model.settings.watchTraffic = request.enabled == true
            model.updateGeneralSettings()
        case "set_subscription_agent":
            let agent = (request.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            model.settings.subscriptionUserAgent = agent.isEmpty ? nil : agent
            model.updateGeneralSettings()
        case "diagnostics":
            return Reply(diagnostics: await diagnostics(request))
        case "check_connection":
            model.runChecks()
        case "check_site":
            model.checkRoute(request.text ?? "")
        default:
            throw invalid("Действие недоступно в этой версии Коммутатора.")
        }
        await model.waitForDesktopAction()
        let id = request.id.flatMap { UUID(uuidString: $0) }
        var reply = stateReply(error: error ?? model.errorMessage ?? id.flatMap { model.connectionErrors[$0] })
        if target != nil, let direction = request.direction, let imported {
            reply.assignment = Assignment(direction: direction, vpn: imported.uuidString)
        }
        return reply
    }

    private func invalid(_ text: String) -> RouterErrorInfo { .init(.invalidConfiguration, text) }

    private func diagnostics(_ request: Request) async -> String {
        await model.refreshDiagnostics()
        await model.refreshLog()
        let query = request.query ?? ""
        let count = max(20, min(request.log_count ?? 20, 200))
        let lines = model.logLines.lazy.filter { query.isEmpty || $0.localizedCaseInsensitiveContains(query) }.suffix(count)
        return ([model.diagnostics] + Array(lines)).joined(separator: "\n")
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
            return Choice(id: item.id.uuidString, name: item.title,
                   detail: item.kind.title, editable: true,
                   subscription: item.xray?.fromSubscription == true, credentials: item.needsLogin,
                   default_target: defaultTarget ?? "",
                   server_rules: item.kind == .openVPN ? pushed : nil,
                   profile_networks: item.kind == .openVPN ? item.profileRoutes ?? [] : [])
        }
        var choices = profiles
        for item in model.connections {
            guard let xray = item.xray, xray.servers.count > 1 else { continue }
            for server in xray.servers {
                let id = vpnID(item.id, server: .init(server))
                choices.append(Choice(id: id, name: "\(server.name) · \(server.protocolTitle)", parent: item.id.uuidString))
            }
        }
        let routes = model.routing.directions.map { direction in
            let row = route(direction, in: model.routing)
            if let item = model.connection(direction.connection), !choices.contains(where: { $0.id == row.vpn }) {
                choices.append(Choice(id: row.vpn, name: direction.server?.name ?? item.title, parent: item.id.uuidString))
            }
            return row
        }
        return Snapshot(phase: status.protection.rawValue, message: status.lastError?.message ?? "",
                        running: model.displayedEnabled, can_toggle: model.pendingEnabled == nil,
                        now: Int(Date().timeIntervalSince1970), utc_offset: TimeZone.current.secondsFromGMT(),
                        routes: routes, fallback: model.routing.defaultDirection?.uuidString ?? "", profiles: profiles, choices: choices,
                        launch_at_login: model.settings.launchAtLogin,
                        tray_visible: UserDefaults.standard.object(forKey: "showsMenuBarExtra") as? Bool ?? true,
                        subscription_agent: model.settings.subscriptionUserAgent ?? "",
                        checked_at: model.checking ? "" : model.report?.checkedAt.formatted(date: .omitted, time: .shortened) ?? "",
                        foreign_check: echo(model.report?.cloudflare), domestic_check: echo(model.report?.yandex),
                        site: model.routeCheck.map { check in
                            SiteCheck(host: check.host, address: check.address, connected: check.connected,
                                      via: model.via(check.interface), milliseconds: check.milliseconds,
                                      shared: check.sharedWith != nil, shared_with: check.sharedWith ?? "")
                        },
                        site_rule_host: model.routeCheck.flatMap { check in
                            IPAddress(check.host) == nil ? RuleSet.normalizeDomain(check.host) : nil
                        } ?? "",
                        watching_traffic: model.settings.watchTraffic,
                        traffic: model.traffic.entries.prefix(200).map { entry in
                            let time = entry.time.formatted(date: .omitted, time: .standard)
                            return "\(time) · \(entry.owner.app) · \(entry.name ?? entry.flow.address) · \(entry.via)"
                        }.joined(separator: "\n"))
    }

    private func echo(_ result: EchoResult?) -> ConnectionCheck {
        if model.checking { return ConnectionCheck(status: "Проверка…") }
        guard model.report != nil else { return ConnectionCheck(status: "Ожидает проверки") }
        guard let result else { return ConnectionCheck(status: "Нет ответа") }
        return ConnectionCheck(status: "Проверено", address: result.ip ?? "",
                               location: [result.country, result.city].compactMap { $0 }.joined(separator: ", "),
                               provider: result.org ?? "", route: model.via(result.interface),
                               duration: "\(result.milliseconds) мс")
    }

    private func route(_ direction: Direction, in draft: RoutingDraft) -> Route {
        let tunnel = model.status.tunnels[direction.id].map { status in
            Tunnel(phase: status.phase.rawValue, message: status.message, since: Int(status.changedAt.timeIntervalSince1970))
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

    private func editCredentials(_ id: UUID) async -> String? {
        let alert = NSAlert()
        alert.messageText = "Данные входа OpenVPN"
        let username = NSTextField(string: model.connection(id)?.username ?? "")
        username.placeholderString = "Логин"
        let password = NSSecureTextField(string: "")
        password.placeholderString = "Пароль"
        let stack = NSStackView(views: [username, password])
        stack.orientation = .vertical
        stack.alignment = .leading
        for field in [username, password] { field.widthAnchor.constraint(greaterThanOrEqualToConstant: 240).isActive = true }
        alert.accessoryView = stack
        alert.addButton(withTitle: "Сохранить")
        alert.addButton(withTitle: "Отмена")
        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        model.usernames[id] = username.stringValue
        model.passwords[id] = password.stringValue
        defer { model.usernames[id] = nil; model.passwords[id] = nil }
        return await model.storeCredentials(id)
    }

    private func manage(_ task: String?) async {
        switch task {
        case "component": model.fixSystemComponent()
        case "uninstall": model.uninstall()
        case "update":
            if model.update == nil { await model.checkForUpdate() }
            let alert = NSAlert()
            alert.messageText = "Обновление Коммутатора"
            switch model.update {
            case .available(let release):
                alert.informativeText = "Доступна версия \(release.version)"
                alert.addButton(withTitle: "Скачать")
                alert.addButton(withTitle: "Позже")
                if alert.runModal() == .alertFirstButtonReturn { model.downloadUpdate() }
            case .ready(let release):
                alert.informativeText = "Версия \(release.version) скачана"
                alert.addButton(withTitle: "Установить")
                alert.addButton(withTitle: "Позже")
                if alert.runModal() == .alertFirstButtonReturn { model.installUpdate() }
            case .downloading: alert.informativeText = "Обновление скачивается."; alert.runModal()
            case .installing: alert.informativeText = "Обновление устанавливается."; alert.runModal()
            case nil: alert.informativeText = model.updateCheckResult ?? "Проверка обновлений…"; alert.runModal()
            }
        default: break
        }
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
    var enabled: Bool?
    var fallback: String?
    var routes: [Route]?
    var id: String?
    var source: String?
    var subscription: Bool?
    var text: String?
    var task: String?
    var direction: String?
    var view_log: Bool?
    var log_count: Int?
    var query: String?
    var title: String?
    var buttons: [String]?
    var destructive: Bool?
}

private struct Reply: Encodable {
    var state: Snapshot?
    var error: String?
    var diagnostics: String?
    var draft: Draft?
    var assignment: Assignment?
    var site_rule: SiteRule?
    var unavailable = false
    var choice: Int?
}

private struct Snapshot: Encodable {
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
    var can_edit_profiles = true
    var login_supported = true
    var launch_at_login: Bool
    var management_supported = true
    var tray_visible: Bool
    var subscription_agent_supported = true
    var subscription_agent: String
    var checks_supported = true
    var checked_at: String
    var foreign_check: ConnectionCheck
    var domestic_check: ConnectionCheck
    var site: SiteCheck?
    var site_rule_host: String
    var traffic_supported = true
    var watching_traffic: Bool
    var traffic: String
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

private struct Assignment: Encodable {
    var direction: String
    var vpn: String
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
    var credentials = false
    var parent = ""
    var default_target = ""
    var server_rules: ServerRules?
    var profile_networks: [String] = []
}

private struct ServerRules: Encodable {
    var networks: [String]
    var domains: [String]
    var dns: [String]
    var received_at: Int?
}
#endif
