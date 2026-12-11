// Test drivers (macOS): `maski://test/<cmd>?k=v`, honoured only when the app runs in test mode
// (`--test-split`: the tunnel carries nothing but its own /24, On Demand and fallback off), so a
// link can never bring a full tunnel up. Each command appends a JSON line to mac-test.jsonl in the
// App Group directory (Library/maski). Used by ../test-mac.sh.
//
//   import?file=PATH      add the profile whose maski://add link is in PATH (no confirmation), use it
//   connect[?cfg=race_ms:5000,first_attempts:3]  the tunnel (cfg: library options for this start,
//                         integers or strings, e.g. recover:migrate); disconnect
//   status                status, interface, usable channels, RTT, session counters, profiles, the
//                         profile waiting on the import sheet (pending_import)
//   confirm               the import sheet's «Добавить» (after a maski://add link)
//   proxy?apps=ID,ID&only=IP:PORT,...   «Мимо маски» programs for the test (proxy claims only flows
//                         to `only`); proxy?apps= removes them
//   delete?name=NAME      delete a (test) profile
//   remove                remove maski's VPN and proxy configurations from the system
//   session               the extension's live view: pin, interface now, alternates, usable,
//                         silence, utun, the last settings call (apply_ms, excluded, ok)
//   alts?list=en0,...     interfaces allowed as alternates in test mode (empty = fallback off,
//                         the default); saved for the next start and sent to a running tunnel
//   blackhole?iface=en5&mode=1|2|0   TEST HOOK in the library: drop (1) / fail (2) all traffic of
//                         that interface's sockets, present and future; 0 = off
//   routes?ex=N           settings call with N excluded routes (test stand-in for «Российские
//                         сайты напрямую», on the tunnel's own unused addresses); ex=0 back
//   prefs?ru=1&local=1&order=en5,en0&fallback=1&keepon=0&reconnect=1&apps=clear&verbose=1&sample=250
//                         the settings
//                         of the panes (any subset; apps=clear drops every «Мимо маски» program);
//                         reports them all. Used to prepare the owner's first full-tunnel run.
//   show?pane=overview|profile|routes|auto|journal   the main window at that pane
//   windows               window numbers of the main window, the popover and the menu bar item
//                         (for screencapture -l)

import AppKit
import Foundation
@preconcurrency import NetworkExtension

@MainActor
enum Driver {
    static func handle(_ url: URL, ctl: Controller) {
        guard url.host == "test" else { return }
        let cmd = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var q: [String: String] = [:]
        for i in URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [] { q[i.name] = i.value ?? "" }
        guard ctl.testSplit else {
            out(["cmd": cmd, "error": "test commands need --test-split"])
            return
        }
        Task { @MainActor in
            var r: [String: Any] = ["cmd": cmd]
            switch cmd {
            case "import":
                if let f = q["file"], let s = try? String(contentsOfFile: f, encoding: .utf8), let p = Profile.from(link: s) {
                    ctl.add(p)
                    let id = ctl.profiles.first { $0.host == p.host && $0.port == p.port && $0.user == p.user }?.id ?? p.id
                    ctl.select(id)
                    r["profile"] = ctl.current?.name ?? "?"
                } else {
                    r["error"] = "no link"
                }
            case "popover":
                (NSApp.delegate as? AppDelegate)?.showPopover()
            case "click":
                // The menu bar item's click handler (opt=1: as with ⌥ held).
                let d = NSApp.delegate as? AppDelegate
                d?.statusClick(option: q["opt"] == "1")
                try? await Task.sleep(nanoseconds: 500_000_000)
                r["popover_shown"] = d?.popoverShown ?? false
            case "confirm":
                // The import sheet's «Добавить» (a maski://add link opened from outside lands there).
                if let p = ctl.pendingImport {
                    ctl.add(p)
                    ctl.pendingImport = nil
                    r["added"] = p.name
                } else {
                    r["error"] = "no pending import"
                }
                r["profiles"] = ctl.profiles.map(\.name)
            case "delete":
                // A test profile by name (the test server goes away after the run).
                for p in ctl.profiles where p.name == q["name"] { ctl.remove(p.id) }
                r["profiles"] = ctl.profiles.map(\.name)
            case "connect":
                var cfg: [String: Any] = [:]
                for kv in (q["cfg"] ?? "").split(separator: ",") {
                    let p = kv.split(separator: ":", maxSplits: 1).map(String.init)
                    guard p.count == 2 else { continue }
                    cfg[p[0]] = Int(p[1]).map { $0 as Any } ?? p[1]
                }
                ctl.testCfg = cfg
                if !cfg.isEmpty { r["cfg"] = cfg }
                await ctl.turnOn()
                r["error"] = ctl.errorText
            case "disconnect":
                await ctl.turnOff()
            case "status":
                await ctl.refresh()
                r["status"] = ctl.status.name
                r["iface"] = ctl.tunIface
                r["usable"] = ctl.usable
                r["rtt_ms"] = ctl.rttMs ?? 0
                r["net"] = ctl.netLabel
                r["changes"] = ctl.live?.changes ?? 0
                r["bytes"] = ctl.live?.bytes ?? 0
                r["proxy"] = ctl.proxyNote
                if let d = NSApp.delegate as? AppDelegate {
                    r["status_item"] = NSStringFromRect(d.statusFrame)
                    r["status_window"] = d.statusWindowNumber
                }
                r["state"] = "\(ctl.maskState)"
                r["pending_import"] = ctl.pendingImport?.name ?? ""
                r["profiles"] = ctl.profiles.map(\.name)
                r["profile"] = ctl.current?.name ?? ""
                r["arq"] = ctl.current?.arqOn ?? false
            case "proxy":
                let apps = (q["apps"] ?? "").split(separator: ",").map(String.init)
                Controller.defs.set((q["only"] ?? "").split(separator: ",").map(String.init), forKey: "mac_test_proxy_only")
                ctl.bypass.removeAll { $0.kind == .app }
                ctl.bypass += apps.map { BypassEntry(kind: .app, value: $0, name: $0) }
                await ctl.syncProxy()
                r["apps"] = apps
                r["error"] = ctl.proxyNote
            case "session":
                r["ext"] = await ctl.send(["cmd": "session"]).map { m in m.filter { $0.key != "session" } } ?? "none"
            case "alts":
                let list = (q["list"] ?? "").split(separator: ",").map(String.init)
                Controller.defs.set(list, forKey: MacPref.testAlts)
                ctl.pushChannels()
                try? await Task.sleep(nanoseconds: 500_000_000)
                r["alts"] = list
            case "blackhole":
                var m: [String: Any] = ["cmd": "blackhole", "mode": Int(q["mode"] ?? "1") ?? 1]
                if let i = q["iface"], !i.isEmpty { m["iface"] = i }
                r["ok"] = await ctl.send(m) != nil
            case "routes":
                var o = ctl.routeOptions()
                o["test_ex"] = Int(q["ex"] ?? "0") ?? 0
                // Extra /32s into maski in split mode (a test of the way out through the server).
                o["test_inc"] = (q["inc"] ?? "").split(separator: ",").map(String.init).filter { !$0.isEmpty }
                r["apply"] = await ctl.send(["cmd": "apply", "routes": o]) ?? "none"
            case "prefs":
                if let v = q["ru"] { ctl.routeRU = v == "1" }
                if let v = q["local"] { ctl.routeLocal = v == "1" }
                if let v = q["fallback"] { ctl.fallback = v == "1" }
                if let v = q["keepon"] { ctl.keepOn = v == "1" }
                if let v = q["reconnect"] { ctl.reconnect = v == "1" }
                if let v = q["order"] {
                    let want = v.split(separator: ",").map(String.init)
                    ctl.channelOrder = want + ctl.channelOrder.filter { !want.contains($0) } + ctl.channels.map(\.id).filter { !want.contains($0) && !ctl.channelOrder.contains($0) }
                }
                if let v = q["verbose"] { ctl.verbose = v == "1" }
                // Test mode: the extension's sampler interval (samples.jsonl with verbose) from the next start.
                if let v = q["sample"].flatMap(Int.init) { Controller.defs.set(v, forKey: MacPref.testSampleMs) }
                if q["apps"] == "clear" {
                    ctl.bypass.removeAll { $0.kind == .app }
                    await ctl.syncProxy()
                }
                r["ru"] = ctl.routeRU
                r["show_ru"] = ctl.showRU
                r["local"] = ctl.routeLocal
                r["fallback"] = ctl.fallback
                r["keepon"] = ctl.keepOn
                r["reconnect"] = ctl.reconnect
                r["verbose"] = ctl.verbose
                r["order"] = ctl.channelIds
                r["channels"] = ctl.channels.map { "\($0.id)=\($0.label)" }
                r["bypass"] = ctl.bypass.map { "\($0.kind):\($0.value):\($0.on)" }
                r["profile"] = ctl.current?.name ?? ""
            case "show":
                (NSApp.delegate as? AppDelegate)?.showWindow(Pane(rawValue: q["pane"] ?? "") ?? .overview)
            case "windows":
                if let d = NSApp.delegate as? AppDelegate {
                    r["main"] = d.mainWindowNumber
                    r["popover"] = d.popoverWindowNumber
                    r["status_window"] = d.statusWindowNumber
                    r["status_item"] = NSStringFromRect(d.statusFrame)
                }
            case "remove":
                await ctl.turnOff()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                for m in (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? [] { try? await m.removeFromPreferences() }
                for m in (try? await NETransparentProxyManager.loadAllFromPreferences()) ?? [] {
                    m.connection.stopVPNTunnel()
                    try? await m.removeFromPreferences()
                }
                r["removed"] = true
            default:
                r["error"] = "unknown"
            }
            r["t"] = nowMs()
            out(r)
        }
    }

    static func out(_ obj: [String: Any]) {
        guard let d = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]) else { return }
        RotatingFile(Shared.url("mac-test.jsonl"), cap: 1 << 20).write(String(decoding: d, as: UTF8.self) + "\n")
    }
}
