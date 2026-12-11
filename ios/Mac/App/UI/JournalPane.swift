// «Журнал» (Mac-log): events by day (events.jsonl); for the selected event the tunnel log around
// it (tunnel.log + tunnel.log.1 in the App Group: one write per line, so they survive a crash or a
// kill of the extension or the app), the log's size and age, «Писать подробно», «Показать в
// Finder», «Скопировать лог» (journal + whole log as text).

import AppKit
import Combine
import SwiftUI

/// Where the journal and the log come from (snapshot runs swap in fixtures).
enum JournalSource {
    /// Event selected when the pane opens (snapshots); nil = the latest change.
    static var initial: UInt64?
    static var events: () -> [JEvent] = { Journal.read() }
    static var logFiles: () -> [URL] = {
        let u = Shared.url(Shared.log)
        return [u.appendingPathExtension("1"), u].filter { FileManager.default.fileExists(atPath: $0.path) }
    }
}

struct LogLine: Identifiable, Equatable {
    var id: Int
    var t: UInt64
    var text: String
}

enum LogReader {
    /// Lines of the log files: "<ms since 1970> <text>".
    static func lines(_ files: [URL]) -> [(UInt64, Substring)] {
        var out: [(UInt64, Substring)] = []
        for u in files {
            guard let s = try? String(contentsOf: u, encoding: .utf8) else { continue }
            for l in s.split(separator: "\n") {
                guard let sp = l.firstIndex(of: " "), let t = UInt64(l[..<sp]) else { continue }
                out.append((t, l[l.index(after: sp)...]))
            }
        }
        return out
    }

    /// The log from 15 s before `t` to 45 s after (at most 400 lines).
    static func around(_ t: UInt64, files: [URL]) -> [LogLine] {
        let all = lines(files)
        var sel = all.filter { $0.0 + 15_000 >= t && $0.0 <= t + 45_000 }
        if sel.isEmpty, let k = all.lastIndex(where: { $0.0 <= t }) { sel = Array(all[max(0, k - 30)...min(all.count - 1, k + 30)]) }
        return sel.prefix(400).enumerated().map { LogLine(id: $0.offset, t: $0.element.0, text: String($0.element.1)) }
    }

    static func summary(_ files: [URL]) -> String {
        var size: UInt64 = 0
        var first: UInt64?
        for u in files {
            size += (try? FileManager.default.attributesOfItem(atPath: u.path)[.size] as? UInt64) ?? 0
            if first == nil, let h = try? FileHandle(forReadingFrom: u), let d = try? h.read(upToCount: 32) {
                first = String(decoding: d, as: UTF8.self).split(separator: " ").first.flatMap { UInt64($0) }
                try? h.close()
            }
        }
        if size == 0 { return "пусто" }
        return RU.bytes(size) + " · " + RU.age(first.map { nowMs() > $0 ? nowMs() - $0 : 0 } ?? 0)
    }

    static func eventText(_ e: JEvent) -> (String, String) {
        switch e.k {
        case .on: return ("Надета", e.v.map { "\(Int($0.rounded())) мс" } ?? "")
        case .off: return ("Снята", e.a ?? "")
        case .net:
            // «≥»: a provisional row of an outage still going on (written after a minute; the
            // final row replaces it, Journal.collapse).
            let pause = e.v.map { (e.p == true ? "≥ " : "") + RU.seconds($0) } ?? "без паузы"
            return ("\(e.a ?? "?") → \(e.b ?? "?")", e.r.map { "\(pause) · \($0)" } ?? pause)
        case .rec: return ("Переподключение", e.v.map { RU.seconds($0) } ?? "")
        case .drop: return ("Обрыв", e.v.map { (e.p == true ? "≥ " : "") + RU.seconds($0) } ?? "")
        case .restart: return ("Перезапуск системой", e.a == "log" ? "лог цел" : "лога нет")
        case .fail: return ("Не надета", e.a ?? "")
        }
    }

    /// Journal + both log files as one text (copy / export).
    static func export(events: [JEvent], files: [URL]) -> String {
        let full = DateFormatter(); full.dateFormat = "yyyy-MM-dd HH:mm:ss"
        var s = "maski \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") ?? "") macOS \(ProcessInfo.processInfo.operatingSystemVersionString)\n\n# journal\n"
        for e in events {
            let (a, b) = eventText(e)
            s += "\(full.string(from: Date(timeIntervalSince1970: Double(e.t) / 1000)))  \(a)  \(b)\n"
        }
        s += "\n# tunnel log (ms since 1970, message)\n"
        for u in files { if let d = try? String(contentsOf: u, encoding: .utf8) { s += d } }
        return s
    }
}

struct JournalPane: View {
    @EnvironmentObject var ctl: Controller
    @State private var events: [JEvent] = []
    @State private var selected: UInt64?
    @State private var log: [LogLine] = []
    @State private var summary = ""
    @State private var copied = false
    private let tick = Timer.publish(every: 3, on: .main, in: .common).autoconnect()

    private static let hm: DateFormatter = { let f = DateFormatter(); f.locale = Locale(identifier: "ru_RU"); f.dateFormat = "HH:mm"; return f }()
    private static let hms: DateFormatter = { let f = DateFormatter(); f.dateFormat = "HH:mm:ss.S"; return f }()
    private static let day: DateFormatter = { let f = DateFormatter(); f.locale = Locale(identifier: "ru_RU"); f.dateFormat = "d MMMM"; return f }()

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            PaneTitle(text: "Журнал")
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(days(), id: \.0) { title, evs in
                        MSection(title)
                        VStack(spacing: 0) {
                            ForEach(Array(evs.enumerated()), id: \.offset) { i, e in
                                if i > 0 { Hairline() }
                                row(e)
                            }
                        }
                        .background(Color.card, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }
                    if events.isEmpty {
                        Text("Пусто").font(.system(size: 13)).foregroundStyle(Color.ink2).padding(14)
                    }
                }
            }
            .frame(height: listHeight)
            .scrollIndicators(.automatic)

            HStack(alignment: .firstTextBaseline) {
                Text(selected.map { "Лог туннеля вокруг " + Self.hm.string(from: Date(timeIntervalSince1970: Double($0) / 1000)) } ?? "Лог туннеля")
                    .textCase(.uppercase)
                Spacer()
                Text(summary)
            }
            .font(.system(size: 11)).foregroundStyle(Color.ink2)
            .padding(.horizontal, 14).padding(.top, 16).padding(.bottom, 6)

            ScrollView([.vertical, .horizontal]) {
                LazyVStack(alignment: .leading, spacing: 3) {
                    ForEach(log) { l in
                        let hot = Self.hot(l.text)
                        (Text(Self.hms.string(from: Date(timeIntervalSince1970: Double(l.t) / 1000))).foregroundColor(hot ? .link : .ink2)
                         + Text("  " + l.text))
                            .font(.system(size: 11, weight: hot ? .semibold : .regular, design: .monospaced))
                            .foregroundStyle(hot ? Color.link : Color.ink)
                            .lineLimit(1)
                            .fixedSize()
                    }
                }
                .textSelection(.enabled)
                .padding(.horizontal, 14).padding(.vertical, 10)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: .infinity)
            .background(Color.card, in: RoundedRectangle(cornerRadius: 12, style: .continuous))

            HStack(spacing: 10) {
                Toggle("", isOn: $ctl.verbose).labelsHidden().toggleStyle(.switch).controlSize(.small).tint(.accent)
                    .accessibilityLabel("Писать подробно")
                Text("Писать подробно").font(.system(size: 13))
                Spacer()
                PillButton(title: "Показать в Finder") {
                    let files = JournalSource.logFiles()
                    NSWorkspace.shared.activateFileViewerSelecting(files.isEmpty ? [Shared.dir] : [files.last!])
                }
                PillButton(title: copied ? "Скопировано" : "Скопировать лог", filled: true) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(LogReader.export(events: Journal.read(limit: 5000), files: JournalSource.logFiles()), forType: .string)
                    copied = true
                    Task { try? await Task.sleep(nanoseconds: 1_500_000_000); copied = false }
                }
            }
            .padding(.top, 12)
        }
        .padding(EdgeInsets(top: 22, leading: 24, bottom: 18, trailing: 24))
        .onAppear(perform: reload)
        .onReceive(tick) { _ in reload() }
        .onChange(of: selected) { loadLog() }
    }

    /// The events list takes what it needs, at most ~5 rows.
    private var listHeight: CGFloat {
        let d = days()
        let h = d.reduce(CGFloat(0)) { $0 + 40 + CGFloat($1.1.count) * 35 }
        return min(max(h, 40), 205)
    }

    static func hot(_ s: String) -> Bool {
        // "start: " only as the line's start (the provider's start failures): inside a line it also
        // matched the library's ROUTE_ADVERTISEMENT ("Range { start: 10.90.0.0 ...").
        s.hasPrefix("start: ") || ["FALLBACK", "RETURN", "EVENT failed", "EVENT path", "NETCHANGE"].contains { s.contains($0) }
    }

    private func row(_ e: JEvent) -> some View {
        let (what, detail) = LogReader.eventText(e)
        let sel = selected == e.t
        return HStack(spacing: 12) {
            Text(Self.hm.string(from: Date(timeIntervalSince1970: Double(e.t) / 1000))).foregroundStyle(Color.ink2).monospacedDigit()
                .frame(width: 44, alignment: .leading)
            Text(what).foregroundStyle(Color.ink).frame(width: 150, alignment: .leading).lineLimit(1)
            Text(detail).foregroundStyle(Color.ink2).lineLimit(1)
            Spacer(minLength: 0)
        }
        .font(.system(size: 13))
        .padding(.horizontal, 14)
        .frame(height: 34)
        .background(sel ? Color.accent.opacity(0.10) : Color.clear)
        .contentShape(Rectangle())
        .onTapGesture { selected = e.t }
        .accessibilityAddTraits(sel ? [.isSelected, .isButton] : .isButton)
    }

    private func days() -> [(String, [JEvent])] {
        let cal = Calendar.current
        var out: [(String, [JEvent])] = []
        for e in events.reversed() {
            let d = Date(timeIntervalSince1970: Double(e.t) / 1000)
            let title = cal.isDateInToday(d) ? "Сегодня" : cal.isDateInYesterday(d) ? "Вчера" : Self.day.string(from: d)
            if out.last?.0 == title { out[out.count - 1].1.append(e) } else { out.append((title, [e])) }
        }
        return out
    }

    private func reload() {
        let e = JournalSource.events()
        if e != events { events = e }
        if selected == nil, let i = JournalSource.initial { selected = i }
        if selected == nil || !events.contains(where: { $0.t == selected }) {
            // Default: the latest event that is not a plain on/off, else the latest.
            selected = (events.last { $0.k != .on && $0.k != .off } ?? events.last)?.t
        }
        summary = LogReader.summary(JournalSource.logFiles())
        if let s = selected, nowMs() < s + 60_000 { loadLog() }
        if log.isEmpty { loadLog() }
    }

    private func loadLog() {
        let files = JournalSource.logFiles()
        let t = selected ?? nowMs()
        Task.detached {
            let l = LogReader.around(t, files: files)
            await MainActor.run { log = l }
        }
    }
}
