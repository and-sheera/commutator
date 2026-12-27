import AppKit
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
    var canvas: Color { Color(panelRGB: dark ? 0x242426 : 0xfafafa) }
    var card: Color { Color(panelRGB: dark ? 0x2e2e31 : 0xffffff) }
    var title: Color { Color(panelRGB: dark ? 0xf2f4f6 : 0x1d1d1f) }
    var muted: Color { Color(panelRGB: dark ? 0xb3b9c3 : 0x626268) }
    var accent: Color { Color(nsColor: .controlAccentColor) }
    var work: Color { Color(panelRGB: dark ? 0x68d6c6 : 0x137874) }
    var direct: Color { Color(panelRGB: dark ? 0x86c1fc : 0x346ca2) }
    var personal: Color { Color(panelRGB: dark ? 0xc4a4fd : 0x7954ac) }
    var success: Color { Color(panelRGB: dark ? 0x63dbae : 0x0a7751) }
    var warning: Color { Color(panelRGB: dark ? 0xffbd6d : 0x995000) }
    var error: Color { Color(panelRGB: dark ? 0xff8c90 : 0xbf313c) }
}

/// Shared by the native menu extra and the Slint window's AppKit popover.
struct MenuStatusBanner<Control: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    private var palette: PanelPalette { PanelPalette(scheme: colorScheme) }
    let protection: ProtectionState
    let headline: String
    let summary: String
    let startup: Bool
    @ViewBuilder let control: Control

    // Same silhouette and five glyphs as the main window, including at small sizes.
    private var mark: (symbol: String, tint: Color) {
        switch protection {
        case .protected: ("checkmark", palette.success)
        case .degraded: ("exclamationmark", palette.warning)
        case .starting: ("ellipsis", palette.direct)
        case .error: ("xmark", palette.error)
        case .off: ("minus", palette.muted)
        }
    }

    var body: some View {
        let tone = startup ? palette.accent : mark.tint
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
                                .foregroundStyle(palette.card)
                                .offset(y: -1)
                        }
                }
            }
            .frame(width: 38, height: 38)
            .background(tone.opacity(colorScheme == .dark ? 0.16 : 0.085), in: Circle())
            .overlay { Circle().strokeBorder(tone.opacity(0.22), lineWidth: 1) }
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(headline).font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(palette.title)
                Text(summary).font(.callout).foregroundStyle(palette.muted)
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
            // The globe is opaque inside. Use luminance so its dots survive tinting.
            LinearGradient(colors: [.clear, palette.accent, palette.accent], startPoint: .top, endPoint: .bottom)
                .mask { Image("orbit").resizable().luminanceToAlpha() }
                .frame(width: 165, height: 35)
                .opacity(protection == .off || protection == .error ? 0.42 : 1)
                .accessibilityHidden(true)
        }
        .background(LinearGradient(
            colors: [palette.accent.opacity(0.04), palette.accent.opacity(colorScheme == .dark ? 0.12 : 0.10)],
            startPoint: .topLeading, endPoint: .bottomTrailing
        ))
        .background(palette.card)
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
