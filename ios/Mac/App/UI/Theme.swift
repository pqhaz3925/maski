// macOS colours and building blocks of the Mac-* designs: grey page #F2F2F7, white cards radius
// 14-16, 13 pt rows, 11 pt upper-case section titles, one accent #FF4A1C, link text #B8300A. Same
// token names as ../../App/UI/Theme.swift (iOS), so Mark.swift is shared as is.

import AppKit
import SwiftUI

extension Color {
    init(hex: UInt32, alpha: Double = 1) {
        self.init(.sRGB, red: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255, opacity: alpha)
    }

    static func dyn(_ light: UInt32, _ dark: UInt32) -> Color {
        Color(NSColor(name: nil) { a in
            let h = a.bestMatch(from: [.darkAqua, .vibrantDark]) != nil ? dark : light
            return NSColor(srgbRed: CGFloat(h >> 16 & 255) / 255, green: CGFloat(h >> 8 & 255) / 255, blue: CGFloat(h & 255) / 255, alpha: 1)
        })
    }

    static let accent = Color(hex: 0xFF4A1C)
    static let link = dyn(0xB8300A, 0xFF7A52)
    static let page = dyn(0xF2F2F7, 0x1E1E20)
    static let card = dyn(0xFFFFFF, 0x2C2C2E)
    static let ink = dyn(0x1C1C1E, 0xFFFFFF)
    static let ink2 = dyn(0x6C6C70, 0x98989F)
    static let hair = dyn(0xC6C6C8, 0x3A3A3C)
    static let grid = dyn(0xE5E5EA, 0x3A3A3C)
    static let chevron = dyn(0xAEAEB2, 0x5A5A5F)
    static let chip = dyn(0xF2F2F7, 0x3A3A3C)
    static let greyLine = dyn(0xAEAEB2, 0x636366)
    static let rule = dyn(0x8E8E93, 0x8E8E93)
}

/// White card with 14 pt side padding.
struct MCard<Content: View>: View {
    var radius: CGFloat = 14
    var pad: CGFloat = 14
    @ViewBuilder var content: Content
    var body: some View {
        VStack(spacing: 0) { content }
            .padding(.horizontal, pad)
            .background(Color.card, in: RoundedRectangle(cornerRadius: radius, style: .continuous))
    }
}

/// One device pixel (0.5 pt on Retina, 1 pt on a 1x display, where a 0.5 pt line can vanish).
struct Hairline: View {
    @Environment(\.displayScale) private var scale
    var body: some View { Rectangle().fill(Color.hair).frame(height: 1 / max(scale, 1)) }
}

/// 11 pt upper-case grey section title (with an optional trailing view).
struct MSection<Trailing: View>: View {
    var text: String
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack(alignment: .center) {
            Text(text.uppercased()).font(.system(size: 11)).foregroundStyle(Color.ink2)
            Spacer(minLength: 0)
            trailing
        }
        .padding(.horizontal, 14)
        .padding(.top, 16)
        .padding(.bottom, 6)
    }
}

extension MSection where Trailing == EmptyView {
    init(_ text: String) { self.text = text; self.trailing = EmptyView() }
}

/// 22 pt bold pane title.
struct PaneTitle: View {
    var text: String
    var body: some View {
        Text(text).font(.system(size: 22, weight: .bold)).tracking(-0.22).foregroundStyle(Color.ink)
            .padding(.horizontal, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// Row with a title and a system switch tinted with the accent (42 pt).
struct SwitchRow: View {
    var title: String
    @Binding var isOn: Bool
    var height: CGFloat = 42
    var body: some View {
        HStack(spacing: 12) {
            Text(title).font(.system(size: 13)).foregroundStyle(Color.ink)
            Spacer(minLength: 0)
            Toggle("", isOn: $isOn).labelsHidden().toggleStyle(.switch).controlSize(.small).tint(.accent)
                .accessibilityLabel(title)
        }
        .frame(height: height)
    }
}

/// Title + grey value (+ chevron), 42 pt.
struct ValueRow: View {
    var title: String
    var value: String
    var height: CGFloat = 42
    var body: some View {
        HStack(spacing: 12) {
            Text(title).foregroundStyle(Color.ink)
            Spacer(minLength: 0)
            Text(value).foregroundStyle(Color.ink2).lineLimit(1).textSelection(.enabled)
        }
        .font(.system(size: 13))
        .frame(height: height)
    }
}

struct ChevronMini: View {
    var body: some View {
        Path { p in p.move(to: CGPoint(x: 1, y: 1)); p.addLine(to: CGPoint(x: 6, y: 5.5)); p.addLine(to: CGPoint(x: 1, y: 10)) }
            .stroke(Color.chevron, style: StrokeStyle(lineWidth: 1.6, lineCap: .round, lineJoin: .round))
            .frame(width: 7, height: 11)
    }
}

/// Text button in the card style (white, hairline ring) or filled dark.
struct PillButton: View {
    var title: String
    var filled = false
    var action: () -> Void
    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 13, weight: filled ? .semibold : .regular))
                .foregroundStyle(filled ? Color.dyn(0xFFFFFF, 0x1C1C1E) : Color.ink)
                .padding(.horizontal, 12)
                .frame(height: 28)
                .background(filled ? Color.ink : Color.card, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous).stroke(filled ? Color.clear : Color.hair, lineWidth: 0.5))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Russian numbers (same rules as the iOS app)

enum RU {
    static func plural(_ n: Int, _ one: String, _ few: String, _ many: String) -> String {
        let m10 = n % 10, m100 = n % 100
        if m10 == 1 && m100 != 11 { return one }
        if (2...4).contains(m10) && !(12...14).contains(m100) { return few }
        return many
    }

    static func decimal(_ x: Double, digits: Int = 1) -> String {
        let f = NumberFormatter()
        f.locale = Locale(identifier: "ru_RU")
        f.minimumFractionDigits = 0
        f.maximumFractionDigits = digits
        return f.string(from: NSNumber(value: x)) ?? "\(x)"
    }

    static func bytes(_ b: UInt64) -> String {
        let mb = Double(b) / 1_000_000
        if mb >= 1000 { return decimal(mb / 1000) + " ГБ" }
        if mb >= 10 { return "\(Int(mb.rounded())) МБ" }
        if mb >= 1 { return decimal(mb) + " МБ" }
        return "\(Int((Double(b) / 1000).rounded())) КБ"
    }

    static func duration(_ ms: UInt64) -> String {
        let s = Int(ms / 1000)
        if s < 60 { return "\(s) с" }
        let m = s / 60
        if m < 60 { return "\(m) мин" }
        return m % 60 == 0 ? "\(m / 60) ч" : "\(m / 60) ч \(m % 60) мин"
    }

    static func seconds(_ ms: Double) -> String {
        let s = ms / 1000
        if s < 10 { return decimal(s) + " с" }
        if s < 120 { return "\(Int(s.rounded())) с" }
        return "\(Int(s / 60)) мин"
    }

    static func age(_ ms: UInt64) -> String {
        let m = Int(ms / 60_000)
        if m < 60 { return "\(max(m, 1)) мин" }
        let h = m / 60
        if h < 24 { return "\(h) ч" }
        let d = h / 24
        return "\(d) " + plural(d, "день", "дня", "дней")
    }

    static func counts(_ s: Session?) -> String {
        let c = s?.changes ?? 0, d = s?.drops ?? 0
        return "\(c) " + plural(c, "смена", "смены", "смен") + " сети · \(d) " + plural(d, "обрыв", "обрыва", "обрывов")
    }
}
