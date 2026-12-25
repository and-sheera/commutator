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
        let id, name, detail, warning: String
        let enabled, usable, direct, fallback, failed: Bool
    }

    let visible, online, running, canToggle, canEdit, addVPN, modal, checks, checking: Bool
    let state, status, summary, error, update, checkTitle, checkedAt, foreign, domestic: String
    let directions: [Direction]

    var protection: ProtectionState {
        state == "transition" ? .starting : ProtectionState(rawValue: state) ?? .error
    }

    var title: String {
        switch protection {
        case .protected: "VPN включён"
        case .off: "VPN выключен"
        default: status
        }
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
        guard let next = try? JSONDecoder().decode(PanelSnapshot.self, from: data), next.visible else {
            // Never leave an old green status visible after a malformed snapshot.
            popover.performClose(nil)
            if let item { NSStatusBar.system.removeStatusItem(item) }
            item = nil
            snapshot = nil
            return
        }
        let changed = next.state != snapshot?.state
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
        let symbol = NSImage(named: NSImage.Name(next.protection.menuBarSymbol))
            ?? NSImage(systemSymbolName: "network", accessibilityDescription: next.status)
        if let lever = next.protection.leverColor {
            let palette = NSImage.SymbolConfiguration(paletteColors: [NSColor(lever), .labelColor])
            button.image = symbol?.withSymbolConfiguration(palette) ?? symbol
        } else {
            button.image = symbol
        }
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

    var body: some View {
        if let state = menu.snapshot {
            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    Image(systemName: icon(state.protection))
                        .font(.largeTitle)
                        .foregroundStyle(state.protection.leverColor ?? .secondary)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading) {
                        Text(state.title).font(.headline)
                        Text(state.online ? "Коммутатор" : "Состояние защиты неизвестно")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if state.online {
                        Toggle("VPN", isOn: Binding(get: { state.running }, set: {
                            menu.send(.init(op: "power", enabled: $0))
                        }))
                        .labelsHidden()
                        .disabled(!state.canToggle)
                    }
                }
                .help(state.summary)
                .padding()
                Divider()
                ViewThatFits(in: .vertical) {
                    contents(state).fixedSize(horizontal: false, vertical: true)
                    ScrollView { contents(state) }
                }
                .frame(maxHeight: 390)
                Divider()
                HStack {
                    Button("Открыть Коммутатор…") { menu.send(.init(op: "open", page: -1)) }
                    Spacer()
                    Button("Настройки…") { menu.send(.init(op: "open", page: 3)) }.buttonStyle(.link)
                    Menu {
                        Button("Маршруты") { menu.send(.init(op: "open", page: 1)) }
                        Button("Диагностика") { menu.send(.init(op: "open", page: 4)) }
                        Divider()
                        Button("Выйти") { menu.send(.init(op: "exit")) }
                    } label: { Label("Ещё", systemImage: "ellipsis.circle") }
                    .menuStyle(.borderlessButton).labelsHidden().fixedSize()
                }
                .padding()
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            .frame(width: 340)
        }
    }

    private func contents(_ state: PanelSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            if !state.error.isEmpty {
                Label(state.error, systemImage: "xmark.octagon.fill").foregroundStyle(.red)
                Button("Скрыть") { menu.send(.init(op: "dismiss")) }
            } else if !state.update.isEmpty {
                Button(state.update) { menu.send(.init(op: "open", page: 3)) }.disabled(state.modal)
            }
            if state.protection == .degraded || state.protection == .error {
                Text(state.summary).font(.callout)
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
    }

    private func direction(_ row: PanelSnapshot.Direction, _ state: PanelSnapshot) -> some View {
        HStack {
            Image(systemName: row.direct ? "globe" : row.fallback ? "person" : "briefcase")
                .font(.title3)
                .foregroundStyle(row.direct ? Color.teal : row.fallback ? .purple : .blue)
                .accessibilityHidden(true)
            VStack(alignment: .leading) {
                Text(row.name).fontWeight(.medium)
                Text(state.online ? row.detail : "Состояние неизвестно")
                    .font(.caption).foregroundStyle(row.failed ? Color.orange : .secondary)
                if state.online && !row.warning.isEmpty {
                    Text(row.warning).font(.caption).foregroundStyle(.orange)
                }
            }
            Spacer()
            if state.online {
                Toggle(row.name, isOn: Binding(get: { row.enabled }, set: {
                    menu.send(.init(op: "direction", id: row.id, enabled: $0))
                }))
                .labelsHidden().disabled(!row.usable || !state.canEdit)
            }
        }
    }

    @ViewBuilder private func checks(_ state: PanelSnapshot) -> some View {
        Divider()
        HStack {
            Text("Как вас видят сайты").fontWeight(.medium)
            Spacer()
            if state.checking {
                ProgressView().controlSize(.small)
            } else {
                Text(state.checkedAt).font(.caption).foregroundStyle(.secondary)
            }
            Button(state.checkTitle, systemImage: "arrow.clockwise") {
                menu.send(.init(op: "check"))
            }
            .buttonStyle(.borderless).labelStyle(.iconOnly)
            .disabled(state.checking || state.modal).help(state.checkTitle)
        }
        LabeledContent("Зарубежные сайты", value: state.foreign)
        LabeledContent("Российские сайты", value: state.domestic)
    }

    private func icon(_ state: ProtectionState) -> String {
        switch state {
        case .protected: "checkmark.shield.fill"
        case .off: "power"
        case .starting: "ellipsis.circle"
        case .degraded: "exclamationmark.triangle.fill"
        case .error: "xmark.shield.fill"
        }
    }
}
#endif
