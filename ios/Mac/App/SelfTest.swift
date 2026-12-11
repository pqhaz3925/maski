// `maski --selftest`: logic checks without the Network Extension (channel choice, drag reorder,
// «Мимо маски» model, provider configuration, settings persistence, profile links, the log
// reader). Settings go to a throw-away suite. Prints one line per check, exits 1 on a failure.
// `maski --logwriter FILE`: writes tunnel-log lines through RotatingFile as fast as it can (the
// crash test kills it with SIGKILL and checks that no line is torn, see ../README.md).

import AppKit
import Foundation

@MainActor
enum SelfTest {
    static func run() {
        var fails = 0
        func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
            print((ok ? "ok   " : "FAIL ") + name + (ok ? "" : "  " + detail()))
            if !ok { fails += 1 }
        }
        // Channel choice.
        check("pick: user order wins over the OS order",
              ChannelPick.ordered(order: ["en0", "en5"], usable: ["en5", "en0"]) == ["en0", "en5"])
        check("pick: unusable ones skipped, unknown ones last",
              ChannelPick.ordered(order: ["en8", "en5", "en0"], usable: ["en0", "en7", "en5"]) == ["en5", "en0", "en7"])
        check("pick: empty order = OS order", ChannelPick.ordered(order: [], usable: ["en5", "en0"]) == ["en5", "en0"])

        let ctl = Controller.shared
        ctl.present = [Channel(id: "en5", service: "LAN", label: "Ethernet", disabled: false),
                       Channel(id: "en0", service: "Wi-Fi", label: "Wi-Fi", disabled: false),
                       Channel(id: "en8", service: "ZTE Mobile Boardband", label: "USB-модем", disabled: true)]
        ctl.usable = ["en5", "en0"]
        check("channels: unordered = system order", ctl.channels.map(\.id) == ["en5", "en0", "en8"])
        // Drag USB modem to the top, then Wi-Fi above Ethernet.
        ctl.moveChannels(from: IndexSet(integer: 2), to: 0)
        check("drag: modem to the top", ctl.channels.map(\.id) == ["en8", "en5", "en0"], "\(ctl.channels.map(\.id))")
        ctl.moveChannels(from: IndexSet(integer: 2), to: 1)
        check("drag: Wi-Fi above Ethernet", ctl.channels.map(\.id) == ["en8", "en0", "en5"], "\(ctl.channels.map(\.id))")
        check("drag: order persisted", Controller.defs.stringArray(forKey: MacPref.channels) == ["en8", "en0", "en5"])
        check("status: disabled modem", ctl.channelStatus(ctl.present[2]).0 == "выключен в системе")
        check("status: Wi-Fi first usable", ctl.channelStatus(ctl.present[1]).0 == "первый")
        check("status: Ethernet fallback", ctl.channelStatus(ctl.present[0]).0 == "запасной")
        check("summary: «Запасной канал»", ctl.fallbackSummary == "Ethernet", ctl.fallbackSummary)
        // A modem unplugged keeps its slot; plugged again it comes back there.
        let saved = ctl.present
        ctl.present = saved.filter { $0.id != "en8" }
        check("unplugged: hidden, order kept", ctl.channels.map(\.id) == ["en0", "en5"] && ctl.channelIds == ["en0", "en5", "en8"], "\(ctl.channelIds)")
        ctl.moveChannels(from: IndexSet(integer: 1), to: 0)
        ctl.present = saved
        check("replugged: back in its slot", ctl.channels.map(\.id) == ["en8", "en5", "en0"], "\(ctl.channels.map(\.id))")
        check("labels: en8 USB-модем", ctl.labels["en8"] == "USB-модем")
        check("label rules", Channels.label(service: "ZTE Mobile Boardband", type: "Ethernet") == "USB-модем"
              && Channels.label(service: "iPhone USB", type: "Ethernet") == "iPhone"
              && Channels.label(service: "USB 10/100/1000 LAN", type: "Ethernet") == "Ethernet")

        // «Мимо маски».
        ctl.bypass = [BypassEntry(kind: .app, value: "com.transmissionbt.transmission", path: "/Applications/Transmission.app", name: "Transmission"),
                      BypassEntry(kind: .app, value: "com.valvesoftware.steam", path: "/Applications/Steam.app", name: "Steam", on: false),
                      BypassEntry(kind: .net, value: "192.168.88.0/24", name: "192.168.88.0/24"),
                      BypassEntry(kind: .net, value: "10.1.2.3", name: "10.1.2.3", on: false)]
        check("bypass: nets = enabled networks", BypassEntry.nets(ctl.bypass) == ["192.168.88.0/24"])
        check("bypass: apps = enabled programs", BypassEntry.apps(ctl.bypass) == [["id": "com.transmissionbt.transmission", "path": "/Applications/Transmission.app"]])
        check("bypass: persisted", BypassEntry.load(Controller.defs) == ctl.bypass)

        // Provider configuration.
        ctl.routeLocal = true
        let p = Profile(id: "p", name: "T", host: "203.0.113.7", port: 8450, user: "u", pass: "x", pin: String(repeating: "a", count: 64))
        let pc = ctl.providerConfig(p)
        check("config: route", (pc["route"] as? String) == (ctl.testSplit ? "split" : "full"))
        check("config: channels in order", (pc["channels"] as? [String]) == ctl.channelIds)
        check("config: bypass nets", (pc["bypass"] as? [String]) == ["192.168.88.0/24"])
        check("config: local", (pc["ex_local"] as? Bool) == true)
        check("config: no secrets", pc["pass"] == nil && pc["pin"] == nil)
        check("settings persisted", Controller.defs.bool(forKey: Pref.routeLocal))

        // Links.
        let link = p.link
        check("link round trip", Profile.from(link: link).map { $0.server == p.server && $0.user == p.user && $0.pin == p.pin } == true)
        check("link: arq off by default", Profile.from(link: link)?.arqOn == false && !link.contains("arq="))
        var pa = p
        pa.arqOn = true
        check("link: arq round trip", Profile.from(link: pa.link)?.arqOn == true)
        let old = #"{"id":"o","name":"O","host":"h","port":1,"user":"u","pass":"x","pin":"p","sni":"","created":1}"#
        check("profile saved before arq decodes, arq off", (try? JSONDecoder().decode(Profile.self, from: Data(old.utf8)))?.arqOn == false)
        check("bad link rejected", Profile.from(link: "maski://add?name=x&server=1.2.3.4:1&user=u&pass=p&pin=12") == nil)

        // Log reader.
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("maski-selftest.log")
        try? "1000 a\n20000 b\n80000 c\nbroken\n".write(to: tmp, atomically: true, encoding: .utf8)
        check("log: window around an event", LogReader.around(20_000, files: [tmp]).map(\.text) == ["b"] && LogReader.around(70_000, files: [tmp]).map(\.text) == ["c"])
        try? FileManager.default.removeItem(at: tmp)

        print(fails == 0 ? "selftest: all passed" : "selftest: \(fails) failed")
        fflush(stdout)
        exit(fails == 0 ? 0 : 1)
    }

    /// Crash test helper: endless log lines (each one write) until killed.
    static func logWriter(_ path: String) -> Never {
        let f = RotatingFile(URL(fileURLWithPath: path), cap: 256 << 10)
        var i = 0
        let pad = String(repeating: "x", count: 120)
        while true {
            f.write("\(nowMs()) line \(i) \(pad) end\n")
            i += 1
        }
    }
}
