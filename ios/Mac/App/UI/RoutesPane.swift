// «Маршруты» (Mac-settings): two switches, «Мимо маски» (programs and networks in one list, each
// with its own switch, «Добавить»), «Каналы по порядку» (drag to reorder: the first usable one
// carries the tunnel, the next ones are the fallbacks).

import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct RoutesPane: View {
    @EnvironmentObject var ctl: Controller
    @State private var addingNet = false
    @State private var netText = ""
    @State private var netBad = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                PaneTitle(text: "Маршруты")
                MCard {
                    if ctl.showRU {
                        SwitchRow(title: "Российские сайты напрямую", isOn: $ctl.routeRU)
                        Hairline()
                    }
                    SwitchRow(title: "Локальная сеть напрямую", isOn: $ctl.routeLocal)
                }
                .padding(.top, 12)

                MSection(text: "Мимо маски") {
                    Menu {
                        Button("Программу…", action: addApp)
                        Button("Сеть или адрес…") { addingNet = true }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "plus").font(.system(size: 9, weight: .bold))
                            Text("Добавить").font(.system(size: 12, weight: .semibold))
                        }
                        .foregroundStyle(Color.link)
                        .padding(.leading, 7).padding(.trailing, 9)
                        .frame(height: 22)
                        .background(Color.card, in: Capsule())
                        .overlay(Capsule().stroke(Color.hair, lineWidth: 0.5))
                    }
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .accessibilityLabel("Добавить программу или адрес")
                    .popover(isPresented: $addingNet, arrowEdge: .bottom) { netPopover }
                }
                MCard {
                    if ctl.bypass.isEmpty {
                        Text("Пусто").font(.system(size: 13)).foregroundStyle(Color.ink2).frame(maxWidth: .infinity, minHeight: 42, alignment: .leading)
                    }
                    ForEach(Array(ctl.bypass.enumerated()), id: \.element.id) { i, e in
                        if i > 0 { Hairline() }
                        BypassRow(entry: e, isOn: Binding(get: { e.on }, set: { v in
                            if let k = ctl.bypass.firstIndex(where: { $0.id == e.id }) { ctl.bypass[k].on = v }
                        }))
                        .contextMenu {
                            Button("Убрать") { ctl.bypass.removeAll { $0.id == e.id } }
                        }
                    }
                }
                if !ctl.proxyNote.isEmpty {
                    Text(ctl.proxyNote).font(.system(size: 11)).foregroundStyle(Color.link).padding(.horizontal, 14).padding(.top, 6)
                }

                MSection("Каналы по порядку")
                ChannelList()
            }
            .padding(EdgeInsets(top: 20, leading: 24, bottom: 16, trailing: 24))
        }
    }

    private var netPopover: some View {
        HStack(spacing: 8) {
            TextField("192.168.88.0/24", text: $netText)
                .textFieldStyle(.roundedBorder)
                .foregroundStyle(netBad ? Color.red : Color.primary)
                .frame(width: 200)
                .onSubmit(addNet)
                .onChange(of: netText) { netBad = false }
            Button("Добавить", action: addNet).keyboardShortcut(.defaultAction)
        }
        .padding(12)
    }

    private func addNet() {
        guard let c = CIDR.parse(netText) else { netBad = true; return }
        if !ctl.bypass.contains(where: { $0.kind == .net && $0.value == c.text }) {
            ctl.bypass.append(BypassEntry(kind: .net, value: c.text, name: c.text))
        }
        netText = ""
        addingNet = false
    }

    private func addApp() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowsMultipleSelection = true
        panel.prompt = "Добавить"
        guard panel.runModal() == .OK else { return }
        for u in panel.urls {
            guard let e = Self.appEntry(u), !ctl.bypass.contains(where: { $0.kind == .app && $0.value == e.value }) else { continue }
            ctl.bypass.append(e)
        }
    }

    static func appEntry(_ u: URL) -> BypassEntry? {
        guard let b = Bundle(url: u), let id = b.bundleIdentifier else { return nil }
        let name = FileManager.default.displayName(atPath: u.path).replacingOccurrences(of: ".app", with: "")
        return BypassEntry(kind: .app, value: id, path: u.path, name: name)
    }
}

struct BypassRow: View {
    var entry: BypassEntry
    @Binding var isOn: Bool
    var body: some View {
        HStack(spacing: 12) {
            icon.frame(width: 30, height: 30)
            VStack(alignment: .leading, spacing: 0) {
                Text(entry.name).font(.system(size: 13)).foregroundStyle(Color.ink).monospacedDigit().lineLimit(1)
                Text(entry.kind == .app ? "программа" : "сеть").font(.system(size: 11)).foregroundStyle(Color.ink2)
            }
            Spacer(minLength: 0)
            Toggle("", isOn: $isOn).labelsHidden().toggleStyle(.switch).controlSize(.small).tint(.accent)
                .accessibilityLabel("\(entry.name) мимо маски")
        }
        .frame(height: 48)
    }

    @ViewBuilder private var icon: some View {
        if entry.kind == .app, FileManager.default.fileExists(atPath: entry.path) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: entry.path)).resizable().interpolation(.high)
        } else if entry.kind == .app {
            Text(String(entry.name.prefix(1))).font(.system(size: 15, weight: .bold)).foregroundStyle(.white)
                .frame(width: 30, height: 30).background(Color.ink, in: RoundedRectangle(cornerRadius: 8))
        } else {
            Image(systemName: "network").font(.system(size: 15)).foregroundStyle(Color.ink)
                .frame(width: 30, height: 30).background(Color.chip, in: RoundedRectangle(cornerRadius: 8))
        }
    }
}

/// «Каналы по порядку»: drag a row to reorder.
struct ChannelList: View {
    @EnvironmentObject var ctl: Controller
    @State private var dragging: String?

    var body: some View {
        let list = ctl.channels
        MCard {
            if list.isEmpty {
                Text("Нет интерфейсов").font(.system(size: 13)).foregroundStyle(Color.ink2).frame(maxWidth: .infinity, minHeight: 40, alignment: .leading)
            }
            ForEach(Array(list.enumerated()), id: \.element.id) { i, c in
                if i > 0 { Hairline() }
                let (word, strong) = ctl.channelStatus(c)
                HStack(spacing: 12) {
                    Grip(dark: dragging == c.id)
                    Text(c.label).font(.system(size: 13, weight: dragging == c.id ? .semibold : .regular)).foregroundStyle(Color.ink)
                    Spacer(minLength: 0)
                    Text(word).font(.system(size: 13, weight: strong ? .semibold : .regular))
                        .foregroundStyle(strong ? Color.link : Color.ink2)
                }
                .frame(height: 40)
                .contentShape(Rectangle())
                .help(c.service)
                .accessibilityElement(children: .combine)
                .accessibilityHint("Перетащите, чтобы поменять порядок")
                .onDrag {
                    dragging = c.id
                    return NSItemProvider(object: c.id as NSString)
                }
                .onDrop(of: [.text], delegate: ChannelDrop(target: c.id, ctl: ctl, dragging: $dragging))
            }
        }
    }
}

private struct Grip: View {
    var dark: Bool
    var body: some View {
        Canvas { ctx, _ in
            for (x, y) in [(2.0, 3.0), (8, 3), (2, 8), (8, 8), (2, 13), (8, 13)] {
                ctx.fill(Path(ellipseIn: CGRect(x: x - 1.5, y: y - 1.5, width: 3, height: 3)), with: .color(dark ? .ink : .chevron))
            }
        }
        .frame(width: 10, height: 16)
    }
}

/// Live reorder while dragging over the rows (the dragged row moves to the hovered one's slot).
private struct ChannelDrop: DropDelegate {
    var target: String
    var ctl: Controller
    @Binding var dragging: String?

    func dropEntered(info: DropInfo) {
        Task { @MainActor in
            guard let d = dragging, d != target else { return }
            let ids = ctl.channels.map(\.id)
            guard let from = ids.firstIndex(of: d), let to = ids.firstIndex(of: target) else { return }
            withAnimation(.easeInOut(duration: 0.15)) {
                ctl.moveChannels(from: IndexSet(integer: from), to: to > from ? to + 1 : to)
            }
        }
    }

    func dropUpdated(info: DropInfo) -> DropProposal? { DropProposal(operation: .move) }

    func performDrop(info: DropInfo) -> Bool {
        Task { @MainActor in dragging = nil }
        return true
    }
}
