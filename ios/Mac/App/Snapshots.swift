// `maski --snap DIR`: every screen and state rendered to PNG with fixture data (no Network
// Extension calls, settings in a throw-away suite), from real windows placed off screen, so the
// AppKit-backed controls (switches, sidebar) render as they do on screen. Then quit.

import AppKit
import SwiftUI

/// A window that may sit outside every screen.
final class OffscreenWindow: NSWindow {
    override func constrainFrameRect(_ frameRect: NSRect, to screen: NSScreen?) -> NSRect { frameRect }
}

@MainActor
enum Snapshots {
    static func run(dir: String, ctl: Controller) {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        Task { @MainActor in
            await fixtures(ctl, dir: dir)
            var made: [String] = []
            // The real popover from a temporary menu bar item (system material, arrow).
            let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            item.button?.image = MarkArt.menuBar(.on)
            func pop(_ name: String, dark: Bool = false) async {
                let p = NSPopover()
                p.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
                let host = NSHostingController(rootView: PopoverView(open: { _ in }, quit: {}).environmentObject(ctl))
                host.sizingOptions = .preferredContentSize
                p.contentViewController = host
                if let b = item.button { p.show(relativeTo: b.bounds, of: b, preferredEdge: .minY) }
                try? await Task.sleep(nanoseconds: 1_200_000_000)
                if let w = host.view.window {
                    let path = (dir as NSString).appendingPathComponent(name + ".png")
                    let pr = Process()
                    pr.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
                    pr.arguments = ["-x", "-o", "-l", String(w.windowNumber), path]
                    try? pr.run()
                    pr.waitUntilExit()
                    if pr.terminationStatus == 0 { made.append(path) }
                }
                p.performClose(nil)
                try? await Task.sleep(nanoseconds: 300_000_000)
            }
            func shot(_ name: String, _ view: some View, size: NSSize, dark: Bool = false, chrome: Bool = true) async {
                if let p = await Snapshots.shot(dir: dir, ctl: ctl, name, view, size: size, dark: dark, chrome: chrome) { made.append(p) }
            }
            let main = NSSize(width: 800, height: 560)

            setOn(ctl, true)
            ctl.pane = .overview
            await shot("main-on", MainView(), size: main)
            await shot("main-on-dark", MainView(), size: main, dark: true)
            await pop("popover-on")
            await pop("popover-on-dark", dark: true)
            ctl.onAlt = true
            ctl.tunIface = ctl.channels.dropFirst().first?.id ?? ""
            ctl.pane = .routes
            await shot("routes-on-alternate", MainView(), size: main)
            ctl.onAlt = false
            ctl.tunIface = ctl.channels.first?.id ?? ""
            ctl.pane = .routes
            await shot("routes", MainView(), size: main)
            await shot("routes-dark", MainView(), size: main, dark: true)
            ctl.pane = .journal
            await shot("journal", MainView(), size: main)
            await shot("journal-dark", MainView(), size: main, dark: true)
            ctl.pane = .profile
            await shot("profile", MainView(), size: main)
            ctl.pane = .auto
            await shot("auto", MainView(), size: main)
            await shot("import-confirm", ImportConfirm(profile: Profile(name: "Друг", host: "203.0.113.7", port: 8445, user: "friend",
                                                                        pass: "x", pin: String(repeating: "a", count: 64))),
                       size: NSSize(width: 380, height: 300), chrome: false)

            setOn(ctl, false)
            ctl.pane = .overview
            await shot("main-off", MainView(), size: main)
            await pop("popover-off")
            ctl.intent = true
            await pop("popover-searching")
            ctl.intent = nil

            NSStatusBar.system.removeStatusItem(item)
            made.append(icons(dir))
            print("snapshots:\n" + made.joined(separator: "\n"))
            fflush(stdout)
            NSApp.terminate(nil)
        }
    }

    @MainActor
    static func shot(dir: String, ctl: Controller, _ name: String, _ view: some View, size: NSSize, dark: Bool, chrome: Bool) async -> String? {
        let w = OffscreenWindow(contentRect: NSRect(origin: NSPoint(x: -6000, y: -6000), size: size),
                                styleMask: chrome ? [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView] : [.borderless],
                                backing: .buffered, defer: false)
        w.titlebarAppearsTransparent = true
        w.titleVisibility = .hidden
        w.toolbarStyle = .unified
        w.isReleasedWhenClosed = false
        w.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        w.contentViewController = NSHostingController(rootView: view.environmentObject(ctl))
        w.setContentSize(size)
        if ProcessInfo.processInfo.arguments.contains("--offscreen") == false {
            // On screen but behind every other window: the window server draws it for real.
            let vf = NSScreen.main?.visibleFrame ?? .zero
            w.setFrameOrigin(NSPoint(x: vf.minX + 40, y: vf.minY + 40))
            w.orderBack(nil)
        } else {
            w.setFrameOrigin(NSPoint(x: -6000, y: -6000))
            w.orderFrontRegardless()
        }
        try? await Task.sleep(nanoseconds: 1_200_000_000)
        defer { w.orderOut(nil) }
        let path = (dir as NSString).appendingPathComponent(name + ".png")
        // The window server's own picture of the window (vibrancy, sidebar, glass as on screen);
        // the window sits off screen, so nothing else on the display is captured.
        if ProcessInfo.processInfo.arguments.contains("--offscreen") == false {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
            p.arguments = ["-x", "-o", "-l", String(w.windowNumber), path]
            try? p.run()
            p.waitUntilExit()
            if p.terminationStatus == 0, FileManager.default.fileExists(atPath: path) { return path }
        }
        let v = chrome ? (w.contentView?.superview ?? w.contentView!) : w.contentView!
        guard let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds) else { return nil }
        v.cacheDisplay(in: v.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        return path
    }

    static func setOn(_ ctl: Controller, _ on: Bool) {
        let now = Date()
        ctl.status = on ? .connected : .disconnected
        ctl.connectedDate = on ? now.addingTimeInterval(-34 * 60) : nil
        ctl.latency = on ? LPoint(t: nowMs(), r: 38) : nil
        ctl.netLabel = on ? (ctl.channels.first?.label ?? "Ethernet") : ""
        ctl.tunIface = on ? (ctl.channels.first?.id ?? "") : ""
        ctl.live = on ? session(now) : nil
        var past = session(now.addingTimeInterval(-3600))
        past.end = past.last
        ctl.lastSession = on ? nil : past
    }

    /// A 34-minute session like the design: Ethernet ~38 ms, 15 min in Wi-Fi ~64 ms for 11 min, Ethernet again.
    static func session(_ now: Date) -> Session {
        let end = UInt64(now.timeIntervalSince1970 * 1000)
        let start = end - 34 * 60_000
        var s = Session(id: "fixture", start: start, last: end, profile: "Мой сервер")
        let a = start + 15 * 60_000, b = start + 26 * 60_000
        var t = start
        var k = 0
        while t <= end {
            let wifi = t >= a && t < b
            let base: Float = wifi ? 64 : 38
            // Smooth-ish noise: two incommensurate waves plus a hash.
            let x = Float(k)
            let noise = sin(x * 0.37) * 1.4 + sin(x * 0.11 + 1) * 1.1 + Float((k * 7919) % 7) * 0.35 - 1
            s.add(LPoint(t: t, r: base + noise * (wifi ? 3.2 : 1.2)))
            t += 4000
            k += 1
        }
        s.nets = [NetMark(t: start, n: "Ethernet"), NetMark(t: a, n: "Wi-Fi"), NetMark(t: b, n: "Ethernet")]
        s.changes = 2
        s.bytes = 1_200_000_000
        return s
    }

    static func fixtures(_ ctl: Controller, dir: String) async {
        await ctl.load()
        ctl.profiles = [Profile(id: "p1", name: "Мой сервер", host: "192.0.2.10", port: 8445, user: "me", pass: "x", pin: String(repeating: "0", count: 64)),
                        Profile(id: "p2", name: "Тест", host: "203.0.113.7", port: 8450, user: "demo", pass: "x", pin: String(repeating: "1", count: 64))]
        ctl.currentID = "p1"
        ctl.routeRU = true
        ctl.routeLocal = true
        // Real programs from /Applications for the icons, plus networks.
        let apps = ((try? FileManager.default.contentsOfDirectory(atPath: "/Applications")) ?? []).filter { $0.hasSuffix(".app") }.sorted()
        var entries: [BypassEntry] = []
        for a in apps.prefix(2) {
            if let e = RoutesPane.appEntry(URL(fileURLWithPath: "/Applications/" + a)) { entries.append(e) }
        }
        if entries.count > 1 { entries[1].on = false }
        entries.append(BypassEntry(kind: .net, value: "192.168.88.0/24", name: "192.168.88.0/24"))
        ctl.bypass = entries
        if ctl.present.isEmpty {
            ctl.present = [Channel(id: "en5", service: "USB 10/100/1000 LAN", label: "Ethernet", disabled: false),
                           Channel(id: "en0", service: "Wi-Fi", label: "Wi-Fi", disabled: false),
                           Channel(id: "en8", service: "ZTE Mobile Boardband", label: "USB-модем", disabled: true)]
        }
        // What is really usable here (en5 / en0 on the owner's Mac), else the first two.
        try? await Task.sleep(nanoseconds: 300_000_000)
        if ctl.usable.isEmpty { ctl.usable = ctl.present.filter { !$0.disabled }.prefix(2).map(\.id) }

        // Journal fixture: events and a log file in the snapshot directory.
        let now = nowMs()
        let t0 = now - 34 * 60_000, ta = t0 + 15 * 60_000, tb = t0 + 26 * 60_000
        let events = [JEvent(t: t0, k: .on, v: 38), JEvent(t: ta, k: .net, a: "Ethernet", b: "Wi-Fi", v: 1612, r: "нет ответа по Ethernet"),
                      JEvent(t: tb, k: .net, a: "Wi-Fi", b: "Ethernet", r: "Ethernet снова отвечает")]
        JournalSource.events = { events }
        JournalSource.initial = ta
        let logURL = URL(fileURLWithPath: dir).appendingPathComponent("fixture-tunnel.log")
        let lines: [(UInt64, String)] = [
            (ta - 1700, "PATH #12 status=satisfied usable=[\"en5\", \"en0\"] pin=en5 (was en5)"),
            (ta - 200, "MIGRATE #1 (path silent 1503 ms, action 1)"),
            (ta, "FALLBACK #1 en5 -> en0 (silent 1612 ms, level 0)"),
            (ta, "MIGRATE #2 (fallback to en0)"),
            (ta + 2000, "PROBE #1 en5: failed after 1.5 s (timeout), next in 4000 ms"),
            (ta + 6000, "PROBE #2 en5: failed after 1.5 s (timeout), next in 8000 ms"),
            (ta + 14000, "PROBE #3 en5: failed after 1.5 s (timeout), next in 8000 ms"),
            (tb, "PROBE #9 en5: ok in 171 ms, rtt 38 ms"),
            (tb, "RETURN #1 en0 -> en5 (probe)"),
        ]
        try? lines.map { "\($0.0) \($0.1)\n" }.joined().write(to: logURL, atomically: true, encoding: .utf8)
        JournalSource.logFiles = { [logURL] }
    }

    /// Menu bar states on a light and a dark bar, and the Dock tile on / off.
    static func icons(_ dir: String) -> String {
        let size = NSSize(width: 520, height: 300)
        let img = NSImage(size: size, flipped: true) { _ in
            let states: [(String, MaskState)] = [("Надета", .on), ("Запасной канал", .alternate), ("Ищет путь", .searching), ("Снята", .off)]
            for (row, (name, st)) in states.enumerated() {
                let y = CGFloat(20 + row * 56)
                (name as NSString).draw(at: NSPoint(x: 16, y: y + 12), withAttributes: [.font: NSFont.systemFont(ofSize: 13, weight: .semibold)])
                for (col, dark) in [false, true].enumerated() {
                    let bg = NSRect(x: 150 + CGFloat(col) * 110, y: y, width: 100, height: 44)
                    (dark ? NSColor(white: 0.17, alpha: 1) : NSColor(white: 0.91, alpha: 1)).setFill()
                    NSBezierPath(roundedRect: bg, xRadius: 10, yRadius: 10).fill()
                    let icon = MarkArt.menuBar(st)
                    let r = NSRect(x: bg.maxX - 16 - 30, y: bg.midY - 7.5, width: 30, height: 15)
                    if icon.isTemplate {
                        // What the menu bar does with a template image: tinted for the bar.
                        let tinted = NSImage(size: icon.size, flipped: false) { rr in
                            icon.draw(in: rr)
                            (dark ? NSColor.white : NSColor.black).set()
                            rr.fill(using: .sourceAtop)
                            return true
                        }
                        tinted.draw(in: r)
                    } else {
                        icon.draw(in: r)
                    }
                }
            }
            MarkArt.dock(on: true, size: 120).draw(in: NSRect(x: 380, y: 20, width: 120, height: 120))
            MarkArt.dock(on: false, size: 120).draw(in: NSRect(x: 380, y: 160, width: 120, height: 120))
            return true
        }
        let path = (dir as NSString).appendingPathComponent("icons.png")
        if let tiff = img.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff) {
            rep.size = size
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        }
        return path
    }
}
