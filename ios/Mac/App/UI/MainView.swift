// The main window (Mac-main-*, Mac-settings, Mac-log): system sidebar (Обзор, Профиль, Маршруты,
// Автоматика, Журнал) with the mark and the name on top, the pane on the grey page.

import Combine
import SwiftUI

struct MainView: View {
    @EnvironmentObject var ctl: Controller

    var body: some View {
        NavigationSplitView {
            List(selection: Binding(get: { ctl.pane }, set: { if let p = $0 { ctl.pane = p } })) {
                ForEach(Pane.allCases) { p in
                    Text(p.title).font(.system(size: 13)).tag(p)
                }
            }
            .safeAreaInset(edge: .top, spacing: 0) {
                HStack(spacing: 8) {
                    MarkView(on: ctl.isUp).frame(width: 32, height: 16).scaleEffect(0.8)
                    Text("maski").font(.system(size: 13, weight: .semibold))
                    Spacer()
                }
                .padding(.horizontal, 18)
                .padding(.bottom, 8)
            }
            .frame(minWidth: 200)
            .navigationSplitViewColumnWidth(200)
            .toolbar(removing: .sidebarToggle)
        } detail: {
            Group {
                switch ctl.pane {
                case .overview: OverviewPane()
                case .profile: ProfilePane()
                case .routes: RoutesPane()
                case .auto: AutoPane()
                case .journal: JournalPane()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(Color.page)
            .toolbar(removing: .title)
        }
        .frame(minWidth: 720, minHeight: 500)
        .sheet(item: $ctl.pendingImport) { p in ImportConfirm(profile: p) }
    }
}

/// «Обзор» (Mac-main-on / -off, control = Mac-toggle variant 1).
struct OverviewPane: View {
    @EnvironmentObject var ctl: Controller
    @State private var now = Date()
    private let clock = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        let st = ctl.maskState
        let on = st != .off
        let s = on ? (ctl.live ?? ctl.lastSession.flatMap { $0.end == nil ? $0 : nil }) : ctl.lastSession
        let current = ctl.rttMs
        let past = on && current == nil && ctl.isUp && ctl.silentMs <= 1500 ? ctl.live?.pts.last : nil
        let value = current ?? past.map { Double($0.r) }
        let title = past.map { "Последний замер · \(RU.duration($0.age(at: now))) назад" } ?? "Задержка"
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 24) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(ctl.stateWord)
                        .font(.system(size: 52, weight: .heavy)).tracking(-1.8)
                        .foregroundStyle(st == .on || st == .alternate ? Color.ink : Color.ink2)
                        .lineLimit(1)
                        .contentTransition(.opacity)
                    Text(ctl.subtitle(now: now)).font(.system(size: 13)).foregroundStyle(Color.ink2).lineLimit(1)
                }
                Spacer(minLength: 0)
                MarkSwitch(on: on, busy: st == .searching || ctl.status == .disconnecting, offFill: .card, width: 112) { ctl.toggle() }
                    .keyboardShortcut(.return, modifiers: .command)
            }
            .padding(.horizontal, 4)

            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(on ? title : "Прошлый сеанс").font(.system(size: 11)).foregroundStyle(Color.ink2)
                    Text(on ? (ctl.silentMs > 1500 ? "нет ответа \(ctl.silentMs / 1000) с" : value.map { "\(Int($0.rounded())) мс" } ?? "—")
                            : (s.map { RU.duration($0.durationMs) } ?? "—"))
                        .font(.system(size: 26, weight: .semibold)).tracking(-0.26).monospacedDigit()
                        .foregroundStyle(on && past == nil ? Color.ink : Color.ink2)
                }
                MacLatencyChart(session: s, live: on, showCurrent: current != nil, now: now).padding(.top, 6)
                Spacer(minLength: 0)
                Hairline()
                HStack(spacing: 12) {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(s.map { RU.bytes($0.bytes) } ?? "0 МБ").font(.system(size: 17, weight: .semibold)).monospacedDigit()
                            .foregroundStyle(on ? Color.ink : Color.ink2)
                        Text("за сеанс").font(.system(size: 11)).foregroundStyle(Color.ink2)
                    }
                    Spacer(minLength: 0)
                    Text(RU.counts(s)).font(.system(size: 11)).foregroundStyle(Color.ink2)
                }
                .frame(height: 44)
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .frame(maxHeight: .infinity)
            .background(Color.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .padding(.top, 20)
        }
        .padding(EdgeInsets(top: 24, leading: 24, bottom: 20, trailing: 24))
        .onReceive(clock) { now = $0 }
    }
}
