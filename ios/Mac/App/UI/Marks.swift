// The mark as the main control (Mac-toggle variant 1, also in the popover), the coloured menu bar
// icon in its four states (Mac-bar) and the Dock tile (Mac-bar, right). Geometry in the 96 x 48
// viewBox of the designs.

import AppKit
import SwiftUI

enum MaskState: Equatable {
    case off, searching, on, alternate
}

/// Mark switch: on = red capsule with two eye holes (cut out: the background shows through);
/// off = light capsule with a dark ring, a red pupil and a dashed empty socket.
struct MarkSwitch: View {
    var on: Bool
    /// In progress (turning on / off): the mark pulses.
    var busy = false
    /// Fill of the off capsule (contrasts with what is behind it).
    var offFill: Color = .card
    var width: CGFloat = 112
    var action: () -> Void

    @State private var pulse = false

    var body: some View {
        Button(action: action) {
            Canvas { ctx, size in
                let s = size.width / 96
                func r(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat) -> CGRect { CGRect(x: x * s, y: y * s, width: w * s, height: h * s) }
                if on {
                    var p = Path(roundedRect: r(0, 0, 96, 48), cornerRadius: 24 * s)
                    p.addEllipse(in: r(24 - 14, 24 - 14, 28, 28))
                    p.addEllipse(in: r(72 - 14, 24 - 14, 28, 28))
                    ctx.fill(p, with: .color(.accent), style: FillStyle(eoFill: true))
                } else {
                    let ring = Path(roundedRect: r(1.5, 1.5, 93, 45), cornerRadius: 22.5 * s)
                    ctx.fill(ring, with: .color(offFill))
                    ctx.stroke(ring, with: .color(.ink), lineWidth: 3 * s)
                    ctx.fill(Path(ellipseIn: r(24 - 13, 24 - 13, 26, 26)), with: .color(.accent))
                    ctx.stroke(Path(ellipseIn: r(72 - 12, 24 - 12, 24, 24)), with: .color(.ink),
                               style: StrokeStyle(lineWidth: 2.5 * s, dash: [5 * s, 5 * s]))
                }
            }
            .frame(width: width, height: width / 2)
            .opacity(busy ? (pulse ? 0.45 : 1) : 1)
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .focusEffectDisabled()
        .accessibilityLabel("Маска")
        .accessibilityValue(on ? "надета" : "снята")
        .accessibilityAddTraits(.isToggle)
        .onAppear { if busy { withAnimation(.easeInOut(duration: 0.6).repeatForever()) { pulse = true } } }
        .onChange(of: busy) { _, b in
            if b { withAnimation(.easeInOut(duration: 0.6).repeatForever()) { pulse = true } } else { withAnimation(.default) { pulse = false } }
        }
    }
}

enum MarkArt {
    /// Draws the mark into `rect` (96 x 48 viewBox) of the current CG context.
    /// `holes` = colour of the eye holes; nil cuts them out (transparent).
    static func draw(_ state: MaskState, in rect: CGRect, ink: NSColor, holes: NSColor? = nil, ctx: CGContext) {
        let s = rect.width / 96
        func r(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat) -> CGRect {
            CGRect(x: rect.minX + x * s, y: rect.minY + y * s, width: w * s, height: h * s)
        }
        let red = NSColor(srgbRed: 1, green: 0x4A / 255.0, blue: 0x1C / 255.0, alpha: 1).cgColor
        switch state {
        case .on, .alternate:
            let p = CGMutablePath()
            p.addRoundedRect(in: r(0, 0, 96, 48), cornerWidth: 24 * s, cornerHeight: 24 * s)
            p.addEllipse(in: r(24 - 13, 24 - 13, 26, 26))
            p.addEllipse(in: r(72 - 13, 24 - 13, 26, 26))
            ctx.addPath(p)
            ctx.setFillColor(red)
            ctx.fillPath(using: .evenOdd)
            if let holes {
                ctx.setFillColor(holes.cgColor)
                ctx.fillEllipse(in: r(24 - 13, 24 - 13, 26, 26))
                ctx.fillEllipse(in: r(72 - 13, 24 - 13, 26, 26))
            }
            if state == .alternate {
                ctx.setFillColor(red)
                ctx.fillEllipse(in: r(72 - 5.5, 24 - 5.5, 11, 11))
            }
        case .searching, .off:
            let c = state == .off ? ink.cgColor : red
            ctx.setStrokeColor(c)
            ctx.setFillColor(c)
            ctx.setLineWidth(6 * s)
            ctx.addPath(CGPath(roundedRect: r(3, 3, 90, 42), cornerWidth: 21 * s, cornerHeight: 21 * s, transform: nil))
            ctx.strokePath()
            ctx.fillEllipse(in: r(24 - 10, 24 - 10, 20, 20))
            ctx.setLineWidth(5 * s)
            ctx.setLineDash(phase: 0, lengths: [6 * s, 5 * s])
            ctx.strokeEllipse(in: r(72 - 10, 24 - 10, 20, 20))
            ctx.setLineDash(phase: 0, lengths: [])
        }
    }

    /// Menu bar icon, 34 x 17 pt. Off is a template image (the system tints it for the bar);
    /// the other states are coloured.
    static func menuBar(_ state: MaskState) -> NSImage {
        let size = NSSize(width: 30, height: 15)
        let img = NSImage(size: size, flipped: true) { rect in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            draw(state, in: rect.insetBy(dx: 0.5, dy: 0.25), ink: .black, ctx: ctx)
            return true
        }
        img.isTemplate = state == .off
        img.accessibilityDescription = state == .off ? "maski: снята" : state == .searching ? "maski: ищет путь" : "maski: надета"
        return img
    }

    /// Dock tile: dark rounded square (macOS icon grid: 824 of 1024, radius 185), the mark in red
    /// (on) or a white ring (off).
    static func dock(on: Bool, size: CGFloat = 512) -> NSImage {
        NSImage(size: NSSize(width: size, height: size), flipped: true) { rect in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            let k = rect.width / 1024
            let tile = CGRect(x: 100 * k, y: 100 * k, width: 824 * k, height: 824 * k)
            ctx.saveGState()
            ctx.setShadow(offset: CGSize(width: 0, height: 10 * k), blur: 28 * k, color: NSColor(white: 0, alpha: 0.35).cgColor)
            ctx.addPath(CGPath(roundedRect: tile, cornerWidth: 185 * k, cornerHeight: 185 * k, transform: nil))
            ctx.setFillColor(NSColor(srgbRed: 0x0E / 255.0, green: 0x0E / 255.0, blue: 0x0E / 255.0, alpha: 1).cgColor)
            ctx.fillPath()
            ctx.restoreGState()
            let w = tile.width * 66 / 96
            let m = CGRect(x: tile.midX - w / 2, y: tile.midY - w / 4, width: w, height: w / 2)
            if on {
                draw(.on, in: m, ink: .white, ctx: ctx)
            } else {
                // Mac-bar Dock "off": ring 4, pupil r 12, dashed socket r 11 stroke 3, all white.
                let s = m.width / 96
                func r(_ x: CGFloat, _ y: CGFloat, _ ww: CGFloat, _ hh: CGFloat) -> CGRect {
                    CGRect(x: m.minX + x * s, y: m.minY + y * s, width: ww * s, height: hh * s)
                }
                ctx.setStrokeColor(NSColor.white.cgColor)
                ctx.setFillColor(NSColor.white.cgColor)
                ctx.setLineWidth(4 * s)
                ctx.addPath(CGPath(roundedRect: r(2, 2, 92, 44), cornerWidth: 22 * s, cornerHeight: 22 * s, transform: nil))
                ctx.strokePath()
                ctx.fillEllipse(in: r(12, 12, 24, 24))
                ctx.setLineWidth(3 * s)
                ctx.setLineDash(phase: 0, lengths: [5 * s, 5 * s])
                ctx.strokeEllipse(in: r(61, 13, 22, 22))
            }
            return true
        }
    }
}
