import AppKit
import SwiftUI
import VPNRouterCore

extension ProtectionState {
    func tint(in palette: PanelPalette) -> Color {
        switch self {
        case .protected: palette.success
        case .degraded: palette.warning
        case .starting: palette.direct
        case .error: palette.error
        case .off: palette.muted
        }
    }

    // The menu bar may be light over a dark window or vice versa. Punch the
    // glyph out of a template so AppKit can supply the right foreground.
    func shieldTemplate(size: CGFloat = 16) -> NSImage {
        let image = NSImage(size: NSSize(width: size, height: size), flipped: true) { rect in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            context.scaleBy(x: rect.width / 16, y: rect.height / 16)
            context.beginTransparencyLayer(auxiliaryInfo: nil)
            self.drawShield(context, fill: CGColor(gray: 0, alpha: 1), detail: nil)
            context.endTransparencyLayer()
            return true
        }
        image.isTemplate = true
        return image
    }

    // The five marks use the same 16-point grid as ProtectionMark in Slint.
    fileprivate func drawShield(_ context: CGContext, fill: CGColor, detail: CGColor?) {
        context.setLineJoin(.round)
        context.setLineCap(.round)
        context.move(to: CGPoint(x: 8, y: 0.7))
        context.addQuadCurve(to: CGPoint(x: 15.3, y: 2.6), control: CGPoint(x: 11, y: 2.2))
        context.addLine(to: CGPoint(x: 15.3, y: 7))
        context.addQuadCurve(to: CGPoint(x: 8, y: 15.4), control: CGPoint(x: 15.3, y: 12.6))
        context.addQuadCurve(to: CGPoint(x: 0.7, y: 7), control: CGPoint(x: 0.7, y: 12.6))
        context.addLine(to: CGPoint(x: 0.7, y: 2.6))
        context.addQuadCurve(to: CGPoint(x: 8, y: 0.7), control: CGPoint(x: 5, y: 2.2))
        context.closePath()
        context.setFillColor(fill)
        if let detail {
            // Separate the Dock mark from the original application artwork.
            context.setStrokeColor(detail)
            context.setLineWidth(1.2)
            context.drawPath(using: .fillStroke)
        } else {
            context.fillPath()
            context.setBlendMode(.clear)
        }
        context.setLineWidth(2.08)
        switch self {
        case .protected:
            context.move(to: CGPoint(x: 4.6, y: 7.5))
            context.addLine(to: CGPoint(x: 7.1, y: 10.1))
            context.addLine(to: CGPoint(x: 11.8, y: 5.1))
        case .off:
            context.move(to: CGPoint(x: 4.9, y: 7.7))
            context.addLine(to: CGPoint(x: 11.1, y: 7.7))
        case .degraded:
            context.move(to: CGPoint(x: 8, y: 4.7))
            context.addLine(to: CGPoint(x: 8, y: 8.4))
            context.move(to: CGPoint(x: 8, y: 11.1))
            context.addLine(to: CGPoint(x: 8, y: 11.15))
        case .error:
            context.move(to: CGPoint(x: 5.35, y: 5.1))
            context.addLine(to: CGPoint(x: 10.65, y: 10.4))
            context.move(to: CGPoint(x: 5.35, y: 10.4))
            context.addLine(to: CGPoint(x: 10.65, y: 5.1))
        case .starting:
            for x: CGFloat in [4.75, 8, 11.25] {
                context.move(to: CGPoint(x: x, y: 7.7))
                context.addLine(to: CGPoint(x: x + 0.02, y: 7.7))
            }
        }
        context.strokePath()
    }
}

// NSDockTile.badgeLabel can only display text. A tile view preserves the
// application's own icon and confines the shield to the running app in the Dock.
@MainActor
final class DockProtection: NSView {
    private var state: ProtectionState = .starting
    private var statusText: String?
    private var appearanceObservation: NSKeyValueObservation?

    static func update(_ state: ProtectionState, status: String? = nil) {
        let app = NSApplication.shared
        let tile = app.dockTile
        let text = status ?? state.russianTitle
        let view: DockProtection
        if let current = tile.contentView as? DockProtection {
            // Connecting and stopping share one glyph but need different VoiceOver labels.
            guard current.state != state || current.statusText != text else { return }
            view = current
        } else {
            guard tile.contentView == nil, app.applicationIconImage != nil else { return }
            view = DockProtection(frame: NSRect(origin: .zero, size: tile.size))
            view.autoresizingMask = [.width, .height]
            view.appearanceObservation = app.observe(\.effectiveAppearance) { _, _ in
                Task { @MainActor in NSApplication.shared.dockTile.display() }
            }
            tile.contentView = view
        }
        view.state = state
        view.statusText = text
        view.setAccessibilityLabel("Коммутатор, VPN: \(text)")
        tile.display()
    }

    static func reset() {
        let tile = NSApplication.shared.dockTile
        guard tile.contentView is DockProtection else { return }
        tile.contentView = nil
        tile.display()
    }

    override func draw(_ dirtyRect: NSRect) {
        let app = NSApplication.shared
        app.applicationIconImage?.draw(in: bounds)
        guard let context = NSGraphicsContext.current?.cgContext else { return }
        let dark = app.effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        let palette = PanelPalette(scheme: dark ? .dark : .light)
        let side = min(bounds.width, bounds.height) * 0.42
        context.saveGState()
        context.translateBy(x: bounds.maxX - side, y: bounds.maxY)
        context.scaleBy(x: side / 16, y: -side / 16)
        state.drawShield(context, fill: NSColor(state.tint(in: palette)).cgColor, detail: NSColor(palette.card).cgColor)
        context.restoreGState()
    }
}
