// AppKit lifecycle: the main window (SwiftUI in an NSHostingController), the menu bar item with
// its popover (⌥-click toggles the mask without opening it), the Dock icon that follows the state,
// the main menu, maski:// links. Launch arguments: --snap DIR (render every screen to PNG with
// fixture data and quit), --selftest (logic checks, then quit), --test-split (test mode).

import AppKit
import Combine
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    let ctl = Controller.shared
    private var window: NSWindow?
    private var status: NSStatusItem?
    private let popover = NSPopover()
    private var subs: Set<AnyCancellable> = []
    private var lastState: MaskState?
    private var lastDockOn: Bool?
    private var tick: Timer?

    func applicationDidFinishLaunching(_ note: Notification) {
        let args = ProcessInfo.processInfo.arguments
        if let i = args.firstIndex(of: "--snap"), i + 1 < args.count {
            ctl.offline = true
            Snapshots.run(dir: args[i + 1], ctl: ctl)
            return
        }
        if let i = args.firstIndex(of: "--logwriter"), i + 1 < args.count { SelfTest.logWriter(args[i + 1]) }
        if args.contains("--selftest") {
            ctl.offline = true
            SelfTest.run()
            return
        }
        buildMenu()
        setupStatusItem()
        showWindow(.overview)
        ctl.$status.combineLatest(ctl.$onAlt, ctl.$silentMs, ctl.$intent)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.updateIcons() }
            .store(in: &subs)
        Task {
            await ctl.load()
            updateIcons()
        }
        tick = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.ctl.syncStatus()
                if self.window?.isVisible == true || self.popover.isShown || self.ctl.isUp { await self.ctl.refresh() }
                self.ctl.refreshChannels()
                self.updateIcons()
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { showWindow(nil) }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func application(_ application: NSApplication, open urls: [URL]) {
        for u in urls {
            if u.host == "test" { Driver.handle(u, ctl: ctl); continue }
            // maski://off: switch the tunnel off as the switch does (counts as the user's «off», so
            // «Переподключать после сбоя» does not bring it back). Only ever turns maski off; used
            // by the first-run guard (../mac-guard.sh). Works in normal and test mode.
            if u.host == "off" {
                Task { await ctl.turnOff() }
                Driver.out(["cmd": "off", "t": nowMs(), "was": ctl.status.name])
                continue
            }
            if ctl.handleLink(u.absoluteString) { showWindow(.profile) }
        }
    }

    // MARK: - window

    func showWindow(_ pane: Pane?) {
        if let pane { ctl.pane = pane }
        if window == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 560),
                             styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                             backing: .buffered, defer: false)
            w.contentViewController = NSHostingController(rootView: MainView().environmentObject(ctl))
            w.title = "maski"
            w.titleVisibility = .hidden
            w.titlebarAppearsTransparent = true
            w.toolbarStyle = .unified
            w.isReleasedWhenClosed = false
            w.setContentSize(NSSize(width: 800, height: 560))
            w.center()
            w.setFrameAutosaveName("maski.main")
            window = w
        }
        popover.performClose(nil)
        NSApp.activate()
        window?.makeKeyAndOrderFront(nil)
    }

    // MARK: - menu bar

    /// Screen frame of the menu bar item (test driver "status").
    var statusFrame: NSRect { status?.button?.window?.frame ?? .zero }
    var popoverShown: Bool { popover.isShown }
    var statusWindowNumber: Int { status?.button?.window?.windowNumber ?? 0 }
    var mainWindowNumber: Int { window?.isVisible == true ? window!.windowNumber : 0 }
    var popoverWindowNumber: Int { popover.isShown ? popover.contentViewController?.view.window?.windowNumber ?? 0 : 0 }

    private func setupStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.image = MarkArt.menuBar(.off)
        item.button?.target = self
        item.button?.action = #selector(statusClicked(_:))
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        item.button?.setAccessibilityLabel("maski")
        status = item
        popover.behavior = .transient
        popover.delegate = self
        let host = NSHostingController(rootView: PopoverView(open: { [weak self] p in self?.showWindow(p) },
                                                             quit: { NSApp.terminate(nil) }).environmentObject(ctl))
        host.sizingOptions = .preferredContentSize
        popover.contentViewController = host
    }

    func showPopover() {
        guard let b = status?.button, !popover.isShown else { return }
        Task { await ctl.refresh() }
        popover.show(relativeTo: b.bounds, of: b, preferredEdge: .minY)
    }

    @objc private func statusClicked(_ sender: NSStatusBarButton) {
        statusClick(option: NSEvent.modifierFlags.contains(.option))
    }

    /// ⌥-click toggles without opening the popover; a plain click opens / closes it.
    func statusClick(option: Bool) {
        if option {
            ctl.toggle()
            return
        }
        if popover.isShown {
            popover.performClose(nil)
        } else if let b = status?.button {
            Task { await ctl.refresh() }
            popover.show(relativeTo: b.bounds, of: b, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
        }
    }

    private func updateIcons() {
        let st = ctl.maskState
        if st != lastState {
            lastState = st
            status?.button?.image = MarkArt.menuBar(st)
        }
        let on = st != .off
        if on != lastDockOn {
            lastDockOn = on
            NSApp.applicationIconImage = MarkArt.dock(on: on)
        }
    }

    // MARK: - main menu

    private func buildMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem()
        let app = NSMenu()
        app.addItem(withTitle: "О maski", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(withTitle: "Скрыть maski", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(.separator())
        app.addItem(withTitle: "Выйти из maski", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = app
        main.addItem(appItem)

        let fileItem = NSMenuItem()
        let file = NSMenu(title: "Файл")
        let open = NSMenuItem(title: "Открыть maski", action: #selector(openMain), keyEquivalent: "o")
        open.target = self
        file.addItem(open)
        let toggle = NSMenuItem(title: "Надеть / снять", action: #selector(toggleMask), keyEquivalent: "\r")
        toggle.target = self
        file.addItem(toggle)
        file.addItem(.separator())
        file.addItem(withTitle: "Закрыть", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        fileItem.submenu = file
        main.addItem(fileItem)

        let editItem = NSMenuItem()
        let edit = NSMenu(title: "Правка")
        edit.addItem(withTitle: "Отменить", action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(.separator())
        edit.addItem(withTitle: "Вырезать", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Скопировать", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Вставить", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Выбрать все", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit
        main.addItem(editItem)

        let winItem = NSMenuItem()
        let win = NSMenu(title: "Окно")
        win.addItem(withTitle: "Свернуть", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winItem.submenu = win
        main.addItem(winItem)
        NSApp.windowsMenu = win
        NSApp.mainMenu = main
    }

    @objc private func openMain() { showWindow(nil) }
    @objc private func toggleMask() { ctl.toggle() }
}
