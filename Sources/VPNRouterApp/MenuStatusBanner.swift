import SwiftUI
import VPNRouterCore

private extension Color {
    init(panelRGB value: UInt32) {
        self.init(red: Double(value >> 16) / 255,
                  green: Double((value >> 8) & 0xff) / 255,
                  blue: Double(value & 0xff) / 255)
    }
}

// Keep the panel's light and dark swatches in sync with Ink in common.slint.
struct PanelPalette {
    let scheme: ColorScheme
    private var dark: Bool { scheme == .dark }
    var canvas: Color { Color(panelRGB: dark ? 0x101b20 : 0xf2f5f6) }
    var card: Color { Color(panelRGB: dark ? 0x18282e : 0xffffff) }
    var title: Color { Color(panelRGB: dark ? 0xedf8fb : 0x11262d) }
    var muted: Color { Color(panelRGB: dark ? 0xa8bec6 : 0x52666e) }
    var accent: Color { Color(panelRGB: dark ? 0x7ee3cd : 0x006e62) }
    var toggle: Color { Color(panelRGB: dark ? 0x169b8b : 0x078477) }
    var work: Color { Color(panelRGB: dark ? 0x71d9ce : 0x147877) }
    var direct: Color { Color(panelRGB: dark ? 0x97c5eb : 0x3b739f) }
    var personal: Color { Color(panelRGB: dark ? 0xc3a2ff : 0x7b5fac) }
    var warning: Color { Color(panelRGB: dark ? 0xffbd66 : 0xa75403) }
    var error: Color { Color(panelRGB: dark ? 0xff8c94 : 0xc13845) }
}

/// Shared by the native menu extra and the Slint window's AppKit popover.
struct MenuStatusBanner<Control: View>: View {
    let protection: ProtectionState
    let headline: String
    let summary: String
    let startup: Bool
    @ViewBuilder let control: Control

    // Same silhouette and five glyphs as the main window, including at small sizes.
    private var mark: (symbol: String, tint: Color) {
        switch protection {
        case .protected: ("checkmark", Color(panelRGB: 0x38d5b3))
        case .degraded: ("exclamationmark", Color(panelRGB: 0xeea313))
        case .starting: ("ellipsis", Color(panelRGB: 0x1479da))
        case .error: ("xmark", Color(panelRGB: 0xd63942))
        case .off: ("minus", Color(panelRGB: 0x748094))
        }
    }

    var body: some View {
        HStack(spacing: 10) {
            Group {
                if startup {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: "shield.fill")
                        .font(.system(size: 26))
                        .foregroundStyle(mark.tint)
                        .overlay {
                            Image(systemName: mark.symbol)
                                .font(.system(size: 13, weight: .heavy))
                                .foregroundStyle(protection == .protected || protection == .degraded
                                                 ? Color(panelRGB: 0x0c3b39) : Color.white)
                                .offset(y: -1)
                        }
                }
            }
            .frame(width: 38, height: 38)
            .background(.white.opacity(0.05), in: Circle())
            .overlay { Circle().strokeBorder(.white.opacity(0.14), lineWidth: 1) }
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(headline).font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Color(panelRGB: 0xf3fffd))
                Text(summary).font(.callout).foregroundStyle(Color(panelRGB: 0xbbd4db))
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            control.fixedSize()
        }
        .padding(.horizontal, 12)
        .padding(.top, 10)
        .padding(.bottom, 24)
        .frame(minHeight: 108)
        .background(alignment: .bottomTrailing) {
            Image("orbit")
                .resizable()
                .frame(width: 165, height: 35)
                .mask(LinearGradient(colors: [.clear, .black, .black], startPoint: .top, endPoint: .bottom))
                .opacity(protection == .off || protection == .error || protection == .degraded ? 0.38 : 1)
                .accessibilityHidden(true)
        }
        .background(LinearGradient(colors: [Color(panelRGB: 0x142731), Color(panelRGB: 0x12353f)],
                                   startPoint: .topLeading, endPoint: .bottomTrailing))
        // The banner stays dark even in light mode. Keep the system spinner and switch legible.
        .environment(\.colorScheme, .dark)
        .tint(Color(panelRGB: 0x169b8b))
    }
}

/// Never put remembered routes or interactive controls under a redaction.
struct MenuLoadingRows: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(["Работа", "Напрямую", "Личный"], id: \.self) { name in
                HStack {
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(.quaternary)
                        .frame(width: 24, height: 24)
                    VStack(alignment: .leading) {
                        Text(name).fontWeight(.medium)
                        Text("Состояние направления").font(.caption)
                    }
                    Spacer()
                    Text("VPN")
                }
                .redacted(reason: .placeholder)
                Divider()
            }
            Text("Проверка подключения").fontWeight(.medium)
            ForEach(["Зарубежные сайты", "Российские сайты"], id: \.self) { title in
                LabeledContent(title) { Text("Результат проверки").redacted(reason: .placeholder) }
            }
        }
        .padding()
        .accessibilityHidden(true)
        .allowsHitTesting(false)
    }
}
