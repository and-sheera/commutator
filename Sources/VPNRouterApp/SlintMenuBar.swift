#if SLINT_DESKTOP
import AppKit
import SlintDesktopABI
import SwiftUI
import VPNRouterCore

// Unlike desktopRequest, this callback comes from the Slint UI timer on the main thread.
func renderMenuBar(_ source: UnsafePointer<CChar>) {
    let data = Data(String(cString: source).utf8)
    MainActor.assumeIsolated {
        SlintMenuBar.shared.render(data)
    }
}

private struct PanelSnapshot: Decodable {
    struct Direction: Decodable, Identifiable {
        let id, name, detail, warning, effect: String
        let enabled, usable, direct, fallback, failed: Bool
    }

    let visible, startup, online, running, canToggle, canEdit, addVPN, modal, checks, checking: Bool
    let state, status, headline, summary, error, update, checkTitle, checkedAt, foreign, domestic: String
    let draftNotice: String
    let dark: Bool
    let linkColor: UInt32
    let directions: [Direction]

    var protection: ProtectionState {
        if startup { return .starting }
        guard online else { return .error }
        return state == "transition" ? .starting : ProtectionState(rawValue: state) ?? .error
    }
}

private struct PanelAction: Encodable {
    let op: String
    var page: Int?
    var id: String?
    var enabled: Bool?
}

@MainActor
private final class SlintMenuBar: NSObject, ObservableObject {
    static let shared = SlintMenuBar()
    @Published private(set) var snapshot: PanelSnapshot?
    private var item: NSStatusItem?
    private let popover = NSPopover()

    func render(_ data: Data) {
        let decoded = try? JSONDecoder().decode(PanelSnapshot.self, from: data)
        // Hiding the menu item must not leave the Dock showing an old connection.
        DockProtection.update(decoded?.protection ?? .error, status: decoded?.status)
        guard let next = decoded, next.visible,
              !next.startup || (UserDefaults.standard.object(forKey: "showsMenuBarExtra") as? Bool ?? true) else {
            // Never leave an old green status visible after a malformed snapshot.
            popover.performClose(nil)
            if let item { NSStatusBar.system.removeStatusItem(item) }
            item = nil
            snapshot = nil
            return
        }
        let changed = next.protection != snapshot?.protection
        snapshot = next
        if item == nil {
            item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            item?.button?.target = self
            item?.button?.action = #selector(togglePanel)
        }
        guard let button = item?.button else { return }
        button.toolTip = "Коммутатор · \(next.status)"
        button.setAccessibilityLabel("Коммутатор, \(next.status)")
        guard changed || button.image == nil else { return }
        button.image = next.protection.shieldTemplate()
    }

    @objc private func togglePanel() {
        guard let button = item?.button else { return }
        if popover.isShown {
            popover.performClose(nil)
            return
        }
        if popover.contentViewController == nil {
            popover.behavior = .transient
            popover.contentViewController = NSHostingController(rootView: QuickPanel(menu: self))
        }
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
    }

    func send(_ action: PanelAction) {
        guard let data = try? JSONEncoder().encode(action) else { return }
        if ["open", "exit", "add"].contains(action.op) {
            popover.performClose(nil)
            NSApp.activate()
        }
        String(decoding: data, as: UTF8.self).withCString { commutator_tray_action($0) }
    }
}

@MainActor
private struct QuickPanel: View {
    @ObservedObject var menu: SlintMenuBar
    @Environment(\.colorScheme) private var colorScheme
    private var palette: PanelPalette { PanelPalette(scheme: colorScheme) }
    private func link(_ state: PanelSnapshot) -> Color {
        palette.linkColor(rgb: state.linkColor, forDarkScheme: state.dark)
    }

    var body: some View {
        if let state = menu.snapshot {
            VStack(spacing: 0) {
                MenuStatusBanner(protection: state.protection,
                                 headline: state.headline, summary: state.summary, startup: state.startup) {
                    if state.online && !state.startup && (!state.addVPN || state.running) {
                        Toggle("VPN", isOn: Binding(get: { state.running }, set: {
                            menu.send(.init(op: "power", enabled: $0))
                        }))
                        .labelsHidden()
                        .disabled(!state.canToggle)
                    }
                }
                Divider()
                if state.startup {
                    MenuLoadingRows()
                } else {
                    ViewThatFits(in: .vertical) {
                        contents(state).fixedSize(horizontal: false, vertical: true)
                        ScrollView { contents(state) }
                    }
                    .frame(maxHeight: 390)
                }
                Divider()
                HStack {
                    Button("Открыть Коммутатор…") { menu.send(.init(op: "open", page: -1)) }
                    Spacer()
                    Button("Настройки…") { menu.send(.init(op: "open", page: 3)) }
                        .buttonStyle(.link).tint(link(state)).foregroundStyle(link(state))
                    Menu {
                        Button("Маршруты", systemImage: "arrow.triangle.branch") { menu.send(.init(op: "open", page: 1)) }
                        Button("Диагностика", systemImage: "waveform.path.ecg.rectangle") { menu.send(.init(op: "open", page: 4)) }
                        Divider()
                        Button("Выйти", systemImage: "power") { menu.send(.init(op: "exit")) }
                    } label: { Label("Ещё", systemImage: "ellipsis.circle") }
                    .menuStyle(.borderlessButton).labelsHidden().fixedSize().tint(link(state))
                }
                .padding()
                .background(palette.card)
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            .frame(width: 340)
            .background(palette.canvas)
            .tint(palette.accent)
        }
    }

    private func contents(_ state: PanelSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            if !state.draftNotice.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text(state.draftNotice).foregroundStyle(palette.muted)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("К изменениям") { menu.send(.init(op: "open", page: 1)) }
                        .buttonStyle(.link).tint(link(state)).foregroundStyle(link(state))
                        .disabled(state.modal)
                }
            }
            if !state.error.isEmpty {
                Label(state.error, systemImage: "xmark.octagon.fill").foregroundStyle(palette.error)
                Button("Скрыть") { menu.send(.init(op: "dismiss")) }
            } else if !state.update.isEmpty {
                Button(state.update) { menu.send(.init(op: "open", page: 3)) }.disabled(state.modal)
            }
            ForEach(state.directions) { row in
                direction(row, state)
                if row.id != state.directions.last?.id { Divider() }
            }
            if state.addVPN {
                Button("Добавить VPN…") { menu.send(.init(op: "add")) }
            }
            if state.online && state.checks {
                checks(state)
            }
        }
        .textSelection(.enabled)
        .padding()
        .background(palette.card)
    }

    private func direction(_ row: PanelSnapshot.Direction, _ state: PanelSnapshot) -> some View {
        let tint = row.direct ? palette.direct : row.fallback ? palette.personal : palette.work
        return HStack {
            Image(systemName: row.direct ? "globe" : row.fallback ? "person" : "briefcase")
                .font(.system(size: 15, weight: .medium))
                .foregroundStyle(tint)
                .frame(width: 30, height: 30)
                .overlay {
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(tint.opacity(colorScheme == .dark ? 0.24 : 0.16), lineWidth: 1)
                }
                .accessibilityHidden(true)
            VStack(alignment: .leading) {
                Text(row.name).fontWeight(.medium).foregroundStyle(palette.title)
                Text(state.online ? row.detail : "Состояние неизвестно")
                    .font(.caption).foregroundStyle(state.online && row.failed ? palette.warning : palette.muted)
                if state.online && !row.warning.isEmpty {
                    Text(row.warning).font(.caption).foregroundStyle(palette.warning)
                }
            }
            Spacer()
            if state.online {
                Toggle(row.name, isOn: Binding(get: { row.enabled }, set: {
                    menu.send(.init(op: "direction", id: row.id, enabled: $0))
                }))
                .labelsHidden().disabled(!row.usable || !state.canEdit)
                .help(row.effect)
            }
        }
    }

    @ViewBuilder private func checks(_ state: PanelSnapshot) -> some View {
        Divider()
        HStack {
            Text("Проверка подключения").fontWeight(.medium).foregroundStyle(palette.title)
            Spacer()
            if state.checking {
                ProgressView().controlSize(.small)
            } else {
                Text(state.checkedAt).font(.caption).foregroundStyle(palette.muted)
            }
            Button(state.checkTitle, systemImage: "arrow.clockwise") {
                menu.send(.init(op: "check"))
            }
            .buttonStyle(.borderless).labelStyle(.iconOnly).tint(link(state))
            .disabled(state.checking || state.modal).help(state.checkTitle)
        }
        LabeledContent("Зарубежные сайты", value: state.foreign)
        LabeledContent("Российские сайты", value: state.domestic)
    }
}
#endif
