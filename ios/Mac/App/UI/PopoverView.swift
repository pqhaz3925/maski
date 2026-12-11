// The menu bar popover (Mac-B-on / Mac-B-off): state word, the mark switch, the session's mini
// chart and counters, quick rows (Профиль, Российские сайты напрямую, Запасной канал), Открыть
// maski, Журнал и логи, Выйти.

import Combine
import SwiftUI

struct PopoverView: View {
    @EnvironmentObject var ctl: Controller
    var open: (Pane) -> Void
    var quit: () -> Void
    @State private var now = Date()
    private let clock = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        let st = ctl.maskState
        let on = st != .off
        let s = on ? (ctl.live ?? ctl.lastSession.flatMap { $0.end == nil ? $0 : nil }) : ctl.lastSession
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(ctl.stateWord).font(.system(size: 32, weight: .heavy)).tracking(-0.96)
                        .foregroundStyle(st == .on || st == .alternate ? Color.ink : Color.ink2).lineLimit(1)
                    Text(ctl.popSubtitle(now: now)).font(.system(size: 12)).foregroundStyle(Color.ink2).lineLimit(1)
                }
                Spacer(minLength: 8)
                MarkSwitch(on: on, busy: st == .searching || ctl.status == .disconnecting, offFill: .card, width: 84) { ctl.toggle() }
            }
            .padding(.horizontal, 4).padding(.top, 2)

            MacLatencyChart(session: s, live: on, showCurrent: ctl.rttMs != nil, now: now, plotTop: 2, plotH: 58, full: false, lineWidth: 2.25)
                .padding(EdgeInsets(top: 12, leading: 12, bottom: 8, trailing: 12))
                .background(Color.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .padding(.top, 14)
            Text((s.map { RU.bytes($0.bytes) } ?? "0 МБ") + " за сеанс · " + RU.counts(s))
                .font(.system(size: 11)).foregroundStyle(Color.ink2).padding(.horizontal, 4).padding(.top, 8)

            Hairline().padding(.horizontal, 4).padding(.top, 10)
            VStack(spacing: 0) {
                MenuRow(title: "Профиль", value: ctl.profileName, chevron: true) { open(.profile) }
                if ctl.showRU {
                    HStack(spacing: 8) {
                        Text("Российские сайты напрямую").font(.system(size: 13)).foregroundStyle(Color.ink)
                        Spacer(minLength: 0)
                        Toggle("", isOn: $ctl.routeRU).labelsHidden().toggleStyle(.switch).controlSize(.mini).tint(.accent)
                            .accessibilityLabel("Российские сайты напрямую")
                    }
                    .padding(.horizontal, 6).frame(height: 30)
                }
                MenuRow(title: "Запасной канал", value: ctl.fallbackSummary, chevron: true) { open(.routes) }
            }
            .padding(.top, 4)
            Hairline().padding(.horizontal, 4).padding(.top, 4)
            VStack(spacing: 0) {
                MenuRow(title: "Открыть maski", value: "⌘O") { open(.overview) }
                MenuRow(title: "Журнал и логи") { open(.journal) }
                MenuRow(title: "Выйти", value: "⌘Q", action: quit)
            }
            .padding(.top, 4)
        }
        .padding(EdgeInsets(top: 14, leading: 14, bottom: 8, trailing: 14))
        .frame(width: 320)
        // No own background: the system popover material (Liquid Glass) shows through.
        .onReceive(clock) { now = $0 }
    }
}

/// A menu-like row: hover highlight, title, grey value, optional chevron (30 pt).
struct MenuRow: View {
    var title: String
    var value: String? = nil
    var chevron = false
    var action: () -> Void
    @State private var hover = false
    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Text(title).foregroundStyle(Color.ink)
                Spacer(minLength: 0)
                if let value { Text(value).foregroundStyle(Color.ink2).lineLimit(1) }
                if chevron { ChevronMini() }
            }
            .font(.system(size: 13))
            .padding(.horizontal, 6)
            .frame(height: 30)
            .background(hover ? Color.ink.opacity(0.07) : Color.clear, in: RoundedRectangle(cornerRadius: 6))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hover = $0 }
    }
}
