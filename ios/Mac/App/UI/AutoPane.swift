// «Автоматика»: keep on (On Demand), reconnect after a failure, fallback channels, open at login
// (off by default).

import SwiftUI

struct AutoPane: View {
    @EnvironmentObject var ctl: Controller

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            PaneTitle(text: "Автоматика")
            MCard {
                SwitchRow(title: "Держать надетой", isOn: $ctl.keepOn)
                Hairline()
                SwitchRow(title: "Переподключать после сбоя", isOn: $ctl.reconnect)
                Hairline()
                SwitchRow(title: "Запасной канал при сбое", isOn: $ctl.fallback)
            }
            .padding(.top, 12)
            MCard {
                SwitchRow(title: "Открывать при входе", isOn: Binding(get: { ctl.launchAtLogin }, set: { ctl.setLaunchAtLogin($0) }))
            }
            .padding(.top, 16)
            if ctl.testSplit {
                Text("Тестовый режим: в маску идёт только её подсеть").font(.system(size: 11)).foregroundStyle(Color.link)
                    .padding(.horizontal, 14).padding(.top, 10)
            }
            Spacer()
        }
        .padding(EdgeInsets(top: 20, leading: 24, bottom: 16, trailing: 24))
    }
}
