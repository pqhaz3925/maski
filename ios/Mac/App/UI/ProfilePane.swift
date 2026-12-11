// «Профиль»: the profiles (one is in use), the current one's server / user / SNI / «Повторная
// отправка» (arq), add by link
// (paste or a maski://add?... link opened from anywhere), copy the link, delete.

import AppKit
import SwiftUI

struct ProfilePane: View {
    @EnvironmentObject var ctl: Controller
    @State private var linkText = ""
    @State private var bad = false
    @State private var confirmDelete = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                PaneTitle(text: "Профиль")
                MCard {
                    ForEach(Array(ctl.profiles.enumerated()), id: \.element.id) { i, p in
                        if i > 0 { Hairline() }
                        Button { ctl.select(p.id) } label: {
                            HStack(spacing: 10) {
                                Image(systemName: "checkmark").font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(Color.accent).opacity(p.id == ctl.current?.id ? 1 : 0)
                                Text(p.name).font(.system(size: 13)).foregroundStyle(Color.ink)
                                Spacer(minLength: 0)
                                Text("MASQUE").font(.system(size: 13)).foregroundStyle(Color.ink2)
                            }
                            .frame(height: 42)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                    if ctl.profiles.isEmpty {
                        Text("Нет профиля").font(.system(size: 13)).foregroundStyle(Color.ink2).frame(maxWidth: .infinity, minHeight: 42, alignment: .leading)
                    }
                }
                .padding(.top, 12)

                if let p = ctl.current {
                    MSection(p.name)
                    MCard {
                        ValueRow(title: "Сервер", value: p.server)
                        Hairline()
                        ValueRow(title: "Пользователь", value: p.user)
                        Hairline()
                        ValueRow(title: "SNI", value: p.sni.isEmpty ? "—" : p.sni)
                        Hairline()
                        SwitchRow(title: "Повторная отправка", isOn: Binding(get: { p.arqOn }, set: { ctl.setArq(p.id, $0) }))
                    }
                    Text("Потерянные пакеты отправляются внутри туннеля ещё раз. Работает, только если сервер это умеет; иначе туннель работает как раньше.")
                        .font(.system(size: 11)).foregroundStyle(Color.ink2).padding(.top, 6)
                    HStack(spacing: 10) {
                        PillButton(title: "Скопировать ссылку") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(p.link, forType: .string)
                        }
                        if ctl.profiles.count > 1 {
                            PillButton(title: "Удалить") { confirmDelete = true }
                        }
                        Spacer()
                    }
                    .padding(.top, 10)
                    .confirmationDialog("Удалить «\(p.name)»?", isPresented: $confirmDelete) {
                        Button("Удалить", role: .destructive) { ctl.remove(p.id) }
                    }
                }

                MSection("Добавить")
                MCard {
                    HStack(spacing: 10) {
                        TextField("maski://add?…", text: $linkText)
                            .textFieldStyle(.plain)
                            .font(.system(size: 13))
                            .foregroundStyle(bad ? Color.red : Color.ink)
                            .onSubmit(take)
                            .onChange(of: linkText) { bad = false }
                        PillButton(title: "Вставить") {
                            linkText = NSPasteboard.general.string(forType: .string) ?? ""
                            take()
                        }
                    }
                    .frame(height: 42)
                }
            }
            .padding(EdgeInsets(top: 20, leading: 24, bottom: 16, trailing: 24))
        }
    }

    private func take() {
        if !ctl.handleLink(linkText) { bad = !linkText.isEmpty } else { linkText = "" }
    }
}

/// Confirmation of a profile from a link.
struct ImportConfirm: View {
    @EnvironmentObject var ctl: Controller
    @Environment(\.dismiss) private var dismiss
    var profile: Profile

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            MarkView(on: true)
            Text(profile.name).font(.system(size: 22, weight: .bold)).foregroundStyle(Color.ink).padding(.top, 12)
            MCard {
                ValueRow(title: "Сервер", value: profile.server)
                Hairline()
                ValueRow(title: "Пользователь", value: profile.user)
                if !profile.sni.isEmpty {
                    Hairline()
                    ValueRow(title: "SNI", value: profile.sni)
                }
                if profile.arqOn {
                    Hairline()
                    ValueRow(title: "Повторная отправка", value: "включена")
                }
            }
            .padding(.top, 14)
            HStack {
                Spacer()
                Button("Отмена") { ctl.pendingImport = nil; dismiss() }.keyboardShortcut(.cancelAction)
                Button("Добавить") { ctl.add(profile); ctl.pendingImport = nil; dismiss() }
                    .keyboardShortcut(.defaultAction)
                    .tint(.accent)
            }
            .padding(.top, 16)
        }
        .padding(20)
        .frame(width: 380)
        .background(Color.page)
    }
}
