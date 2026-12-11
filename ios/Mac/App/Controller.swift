// The Mac app's state: the maski NETunnelProviderManager (configuration, On Demand, connect /
// disconnect), the bypass proxy's NETransparentProxyManager, profiles, settings, channels, the live
// session from the extension; the same files in the App Group as on iOS.

import AppKit
@preconcurrency import NetworkExtension
import ServiceManagement

let tunnelBundle = "org.example.maski.tunnel"
let proxyBundle = "org.example.maski.proxy"

enum Pane: String, CaseIterable, Identifiable {
    case overview, profile, routes, auto, journal
    var id: String { rawValue }
    var title: String {
        switch self {
        case .overview: return "Обзор"
        case .profile: return "Профиль"
        case .routes: return "Маршруты"
        case .auto: return "Автоматика"
        case .journal: return "Журнал"
        }
    }
}

@MainActor
final class Controller: ObservableObject {
    static let shared = Controller()

    /// Settings store: the App Group defaults (read by the extension too); snapshot and self-test
    /// runs use a throw-away suite so they never touch the real settings.
    nonisolated static let defs: UserDefaults = {
        let a = ProcessInfo.processInfo.arguments
        if a.contains("--snap") || a.contains("--selftest") {
            let d = UserDefaults(suiteName: "org.example.maski.selftest")!
            d.removePersistentDomain(forName: "org.example.maski.selftest")
            return d
        }
        return Shared.defaults
    }()

    // Tunnel.
    @Published var status: NEVPNStatus = .invalid
    @Published var connectedDate: Date?
    @Published var intent: Bool?
    @Published var errorText: String?

    // Live data.
    @Published var live: Session?
    @Published var lastSession: Session?
    @Published var latency: LPoint?
    var rttMs: Double? {
        guard let latency, latency.isFresh(at: nowMs()) else { return nil }
        return Double(latency.r)
    }
    private var refreshID: UInt64 = 0
    @Published var netLabel = ""
    /// The interface the tunnel is on now, whether that is an alternate, and the silence.
    @Published var tunIface = ""
    @Published var onAlt = false
    @Published var silentMs: UInt64 = 0

    // Profiles and settings.
    @Published var profiles: [Profile] = []
    @Published var currentID: String = Controller.defs.string(forKey: Pref.profile) ?? ""
    @Published var routeRU = Controller.defs.bool(forKey: Pref.routeRU) { didSet { prefChanged(Pref.routeRU, routeRU, routes: true) } }
    @Published var routeLocal = Controller.defs.bool(forKey: Pref.routeLocal) { didSet { prefChanged(Pref.routeLocal, routeLocal, routes: true) } }
    @Published var showRU = Controller.defs.object(forKey: Pref.showRU) as? Bool ?? true
    @Published var bypass: [BypassEntry] = BypassEntry.load(Controller.defs) {
        didSet {
            guard bypass != oldValue else { return }
            BypassEntry.save(bypass, Controller.defs)
            if BypassEntry.nets(bypass) != BypassEntry.nets(oldValue) { prefChanged(Pref.bypass, BypassEntry.nets(bypass), routes: true) }
            if BypassEntry.apps(bypass) != BypassEntry.apps(oldValue) { Task { await syncProxy() } }
        }
    }
    @Published var keepOn = Controller.defs.bool(forKey: Pref.keepOn) { didSet { prefChanged(Pref.keepOn, keepOn, routes: false) } }
    @Published var reconnect = Controller.defs.object(forKey: MacPref.reconnect) as? Bool ?? true {
        didSet { Controller.defs.set(reconnect, forKey: MacPref.reconnect) }
    }
    @Published var fallback = Controller.defs.object(forKey: Pref.cellFallback) as? Bool ?? true {
        didSet {
            Controller.defs.set(fallback, forKey: Pref.cellFallback)
            pushChannels()
        }
    }
    @Published var verbose = Controller.defs.bool(forKey: Pref.verbose) {
        didSet {
            Controller.defs.set(verbose, forKey: Pref.verbose)
            Task { _ = await send(["cmd": "verbose", "on": verbose]) }
        }
    }
    @Published var launchAtLogin = false

    // Channels.
    @Published var channelOrder: [String] = Controller.defs.stringArray(forKey: MacPref.channels) ?? [] {
        didSet {
            guard channelOrder != oldValue else { return }
            Controller.defs.set(channelOrder, forKey: MacPref.channels)
            pushChannels()
        }
    }
    @Published var present: [Channel] = []
    /// Usable interfaces: the extension's view while up, the app's own otherwise.
    @Published var usable: [String] = []

    // Window.
    @Published var pane: Pane = .overview
    @Published var pendingImport: Profile?
    @Published var proxyNote = ""

    /// Test mode (see ../README.md): only the tunnel's /24 goes into maski.
    let testSplit: Bool
    /// Snapshot / self-test runs: no Network Extension calls at all.
    var offline = false

    private(set) var manager: NETunnelProviderManager?
    private var proxy: NETransparentProxyManager?
    private var observers: [Any] = []
    private var loading = false
    private var watcher: UsableWatcher?
    private var userOff = false
    private var retry = 0
    private var wasUp = false
    /// When the tunnel last entered "connecting" (the library no longer gives up on a first
    /// connect since a8a3379: the start can stay "connecting" for minutes on a dead path).
    @Published var connectingSince: Date?
    /// Test mode only: library options for the next start (`maski://test/connect?cfg=k:v,...`).
    var testCfg: [String: Any] = [:]

    init() {
        let args = ProcessInfo.processInfo.arguments
        testSplit = args.contains("--test-split") || Controller.defs.bool(forKey: MacPref.testSplit)
    }

    var current: Profile? { profiles.first { $0.id == currentID } ?? profiles.first }
    var isUp: Bool { status == .connected || status == .reasserting }

    /// The channels as listed (user order, present ones).
    var channels: [Channel] { Channels.merge(order: channelOrder, present: present) }
    /// The order the extension gets: the listed channels, then remembered absent ones.
    var channelIds: [String] { channels.map(\.id) + channelOrder.filter { id in !present.contains { $0.id == id } } }
    var labels: [String: String] { Dictionary(present.map { ($0.id, $0.label) }, uniquingKeysWith: { a, _ in a }) }

    // MARK: - load

    func load() async {
        profiles = ProfileStore.all()
        if !profiles.contains(where: { $0.id == currentID }), let f = profiles.first { select(f.id) }
        refreshChannels()
        watcher = UsableWatcher()
        watcher?.onChange = { [weak self] u in
            guard let self, !self.isUp else { return }
            self.usable = u
        }
        launchAtLogin = SMAppService.mainApp.status == .enabled
        guard !offline else { return }
        let all = ((try? await NETunnelProviderManager.loadAllFromPreferences()) ?? [])
            .filter { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelBundle }
        manager = all.first { $0.isEnabled } ?? all.first
        for m in all where m !== manager { try? await m.removeFromPreferences() }
        proxy = (try? await NETransparentProxyManager.loadAllFromPreferences())?.first
        watch()
        status = manager?.connection.status ?? .invalid
        connectedDate = manager?.connection.connectedDate
        if let m = manager, m.isOnDemandEnabled { try? await saveConfig(onDemand: keepOn) }
        await refresh()
    }

    func refreshChannels() {
        let p = Channels.list()
        if p != present { present = p }
    }

    /// Status notifications of any connection: the manager's `connection` is a new object after a
    /// later save + load on macOS, so an observer bound to the first one went deaf (seen 2026-11-12:
    /// the second connect of a session left the app at «disconnected» with the tunnel up). Every
    /// notification (the proxy's too) re-reads the tunnel manager's current connection.
    private func watch() {
        guard observers.isEmpty else { return }
        observers.append(NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.syncStatus() }
        })
    }

    /// Take the tunnel manager's status if it differs from ours (notifications, the 2 s tick).
    func syncStatus() {
        guard let c = manager?.connection else { return }
        if c.status != status || c.connectedDate != connectedDate { statusChanged(c.status, c.connectedDate) }
    }

    private func statusChanged(_ s: NEVPNStatus, _ date: Date?) {
        if s == .connecting && status != .connecting { connectingSince = Date() }
        if s != .connecting { connectingSince = nil }
        status = s
        connectedDate = date
        if s == .connected || s == .disconnected || s == .invalid { intent = nil }
        if s == .connected { wasUp = true; retry = 0; userOff = false }
        if s == .connected || s == .disconnected { Task { await syncProxyConnection() } }
        // «Переподключать после сбоя»: an unexpected stop brings it back (2, 4, 8 ... 60 s).
        if s == .disconnected && wasUp && !userOff && reconnect && !testSplit && !(manager?.isOnDemandEnabled ?? false) {
            let wait = min(60, 2 << min(retry, 5))
            retry += 1
            Task {
                try? await Task.sleep(nanoseconds: UInt64(wait) * 1_000_000_000)
                if self.status == .disconnected && !self.userOff { try? self.manager?.connection.startVPNTunnel() }
            }
        }
        Task { await refresh() }
    }

    // MARK: - live data

    func refresh() async {
        refreshID &+= 1
        let request = refreshID
        if status == .connected || status == .reasserting || status == .connecting {
            let reply = status == .connecting ? nil : await send(["cmd": "session"])
            guard request == refreshID else { return }
            if let r = reply, let s = r["session"] as? String,
               let sess = try? JSONDecoder().decode(Session.self, from: Data(s.utf8)) {
                live = sess
                latency = sess.pts.last.flatMap { p in
                    (r["rtt_at"] as? NSNumber)?.uint64Value == p.t ? p : nil
                }
                netLabel = r["net"] as? String ?? ""
                tunIface = r["iface"] as? String ?? ""
                onAlt = r["on_alt"] as? Bool ?? false
                silentMs = (r["silent_ms"] as? NSNumber)?.uint64Value ?? 0
                if let u = r["usable"] as? [String] { usable = u }
                return
            }
            latency = nil
            silentMs = 0
            live = Session.load(Shared.session)
        } else {
            live = nil
            latency = nil
            tunIface = ""
            onAlt = false
            silentMs = 0
        }
        lastSession = Session.load(Shared.session) ?? Session.load(Shared.prevSession)
    }

    /// The menu bar / Dock state.
    var maskState: MaskState {
        if let i = intent, i, !isUp { return .searching }
        switch status {
        case .connected:
            if silentMs > 1500 { return .searching }
            return onAlt ? .alternate : .on
        case .connecting, .reasserting: return .searching
        case .disconnecting: return intent == false ? .off : .on
        default: return .off
        }
    }

    var stateWord: String {
        switch maskState {
        case .on, .alternate: return "Надета"
        // Up but silent (an outage: NE still says connected, not reasserting) is a search for a
        // path, not «Надеваю» (seen 2026-11-12 with the test server stopped for 40 s).
        case .searching: return isUp ? "Ищет путь" : "Надеваю"
        case .off: return status == .disconnecting ? "Снимаю" : "Снята"
        }
    }

    // MARK: - configuration

    private func onDemandRules() -> [NEOnDemandRule] {
        let c = NEOnDemandRuleConnect()
        c.interfaceTypeMatch = .any
        return [c]
    }

    /// Test mode: the interfaces allowed as alternates (`maski://test/alts?list=en0`); empty = the
    /// fallback stays off, as test mode had it before (nothing may move onto the USB modem).
    var testAlts: [String] { testSplit ? (Controller.defs.stringArray(forKey: MacPref.testAlts) ?? []) : [] }
    /// The fallback switch the extension gets.
    var fallbackForExt: Bool { testSplit ? fallback && !testAlts.isEmpty : fallback }

    func routeOptions() -> [String: Any] {
        ["ex_local": routeLocal, "ex_ru": routeRU && showRU, "bypass": BypassEntry.nets(bypass)]
    }

    /// providerConfiguration for the tunnel (also what the self-test checks).
    func providerConfig(_ p: Profile) -> [String: Any] {
        var pc: [String: Any] = ["profile": p.id, "profile_name": p.name, "route": testSplit ? "split" : "full",
                                 "verbose": verbose, "channels": channelIds,
                                 "labels": labels, "fallback": fallbackForExt]
        if testSplit { pc["alts_only"] = testAlts }
        if testSplit && !testCfg.isEmpty { pc["cfg"] = testCfg }
        if testSplit, let ms = Controller.defs.object(forKey: MacPref.testSampleMs) as? Int, ms > 0 { pc["sample_ms"] = ms }
        for (k, v) in routeOptions() { pc[k] = v }
        return pc
    }

    private func saveConfig(onDemand: Bool) async throws {
        guard let p = current else { throw NSError(domain: "maski", code: 1, userInfo: [NSLocalizedDescriptionKey: "нет профиля"]) }
        let m = manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = tunnelBundle
        proto.serverAddress = p.name
        proto.providerConfiguration = providerConfig(p)
        m.protocolConfiguration = proto
        m.localizedDescription = "maski"
        m.isEnabled = true
        m.onDemandRules = onDemandRules()
        // Never in test mode: On Demand would hold the Mac's traffic for maski.
        m.isOnDemandEnabled = onDemand && !testSplit
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
        if manager !== m { manager = m; watch() }
        status = m.connection.status
    }

    /// `--dry-toggle` (UI checks): the switch only records that it was used.
    private let dryToggle = ProcessInfo.processInfo.arguments.contains("--dry-toggle")

    func toggle() {
        if dryToggle { Driver.out(["cmd": "toggle", "t": nowMs(), "was": status.name]); return }
        Task { if isUp || status == .connecting || intent == true { await turnOff() } else { await turnOn() } }
    }

    func turnOn() async {
        guard !offline else { return }
        intent = true
        errorText = nil
        userOff = false
        do {
            try await saveConfig(onDemand: keepOn)
            try manager?.connection.startVPNTunnel()
        } catch {
            intent = nil
            errorText = error.localizedDescription
        }
    }

    func turnOff() async {
        guard !offline else { return }
        intent = false
        userOff = true
        if let m = manager, m.isOnDemandEnabled {
            m.isOnDemandEnabled = false
            try? await m.saveToPreferences()
        }
        manager?.connection.stopVPNTunnel()
    }

    private func prefChanged(_ key: String, _ value: Any, routes: Bool) {
        Controller.defs.set(value, forKey: key)
        let up = status == .connected || status == .reasserting || status == .connecting
        guard !loading, !offline, let m = manager, up || m.isOnDemandEnabled else { return }
        Task {
            try? await saveConfig(onDemand: keepOn)
            if routes, up { _ = await send(["cmd": "apply", "routes": routeOptions()]) }
        }
    }

    /// The order / labels / fallback switch: saved for the next start and sent to a running tunnel.
    func pushChannels() {
        guard !offline else { return }
        let up = status == .connected || status == .reasserting
        Task {
            if up {
                var m: [String: Any] = ["cmd": "channels", "order": channelIds, "labels": labels, "fallback": fallbackForExt]
                if testSplit { m["alts_only"] = testAlts }
                _ = await send(m)
                try? await saveConfig(onDemand: keepOn)
            }
            await syncProxy()
        }
    }

    func moveChannels(from: IndexSet, to: Int) {
        var v = channels.map(\.id)
        v.move(fromOffsets: from, toOffset: to)
        channelOrder = Channels.reorder(stored: channelOrder, visible: v)
    }

    func setLaunchAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            errorText = error.localizedDescription
        }
        launchAtLogin = SMAppService.mainApp.status == .enabled
        Controller.defs.set(launchAtLogin, forKey: MacPref.launchAtLogin)
    }

    // MARK: - «Мимо маски» for programs (NETransparentProxyManager, ../Proxy)

    private var proxyChain: Task<Void, Never>?

    /// Write / remove the proxy configuration to match the enabled programs. Calls run one after
    /// another: two overlapping first saves each made a new manager, and the second one failed
    /// with "permission denied" while macOS's Allow dialog for the first was up.
    func syncProxy() async {
        let prev = proxyChain
        let t = Task { @MainActor in
            await prev?.value
            await self.syncProxyNow()
        }
        proxyChain = t
        await t.value
    }

    private func syncProxyNow() async {
        guard !offline else { return }
        let apps = BypassEntry.apps(bypass)
        if apps.isEmpty {
            if let p = proxy {
                p.connection.stopVPNTunnel()
                try? await p.removeFromPreferences()
                proxy = nil
            }
            proxyNote = ""
            return
        }
        let m = proxy ?? NETransparentProxyManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = proxyBundle
        proto.serverAddress = "maski"
        var pc: [String: Any] = ["apps": apps, "channels": channelIds]
        // Test mode: claim only flows to the test server's public endpoints.
        if testSplit, let only = Controller.defs.stringArray(forKey: "mac_test_proxy_only") { pc["only"] = only }
        proto.providerConfiguration = pc
        m.protocolConfiguration = proto
        m.localizedDescription = "maski — мимо маски"
        m.isEnabled = true
        do {
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
            proxy = m
            proxyNote = ""
            // Running proxies do not reread their configuration: restart it if it runs.
            if m.connection.status == .connected { m.connection.stopVPNTunnel(); try? await Task.sleep(nanoseconds: 500_000_000) }
            await syncProxyConnection()
        } catch {
            proxyNote = error.localizedDescription
        }
    }

    /// The proxy runs while maski is on (or always in test mode, where the tunnel carries nothing).
    func syncProxyConnection() async {
        guard !offline, let p = proxy else { return }
        let want = isUp || testSplit
        let st = p.connection.status
        if want && (st == .disconnected || st == .invalid) {
            do { try p.connection.startVPNTunnel() } catch { proxyNote = error.localizedDescription }
        } else if !want && (st == .connected || st == .connecting) {
            p.connection.stopVPNTunnel()
        }
    }

    // MARK: - profiles

    func select(_ id: String) {
        let was = current?.id
        currentID = id
        Controller.defs.set(id, forKey: Pref.profile)
        if was != id, isUp {
            Task {
                await turnOff()
                for _ in 0..<50 where status != .disconnected { try? await Task.sleep(nanoseconds: 100_000_000) }
                await turnOn()
            }
        }
    }

    func add(_ p: Profile) {
        var p = p
        if let old = profiles.first(where: { $0.host == p.host && $0.port == p.port && $0.user == p.user }) {
            p.id = old.id
            p.created = old.created
        }
        if !offline { ProfileStore.save(p); profiles = ProfileStore.all() } else { profiles.append(p) }
        if profiles.count == 1 || current == nil { select(p.id) }
    }

    /// «Повторная отправка» of a profile; a running tunnel on it reconnects to apply it.
    func setArq(_ id: String, _ on: Bool) {
        guard var p = profiles.first(where: { $0.id == id }), p.arqOn != on else { return }
        p.arqOn = on
        if !offline { ProfileStore.save(p); profiles = ProfileStore.all() } else if let i = profiles.firstIndex(where: { $0.id == id }) { profiles[i] = p }
        if id == current?.id, isUp {
            Task {
                await turnOff()
                for _ in 0..<50 where status != .disconnected { try? await Task.sleep(nanoseconds: 100_000_000) }
                await turnOn()
            }
        }
    }

    func remove(_ id: String) {
        ProfileStore.delete(id)
        profiles = ProfileStore.all()
        if currentID == id, let f = profiles.first { select(f.id) }
    }

    /// maski://add?... (opened from anywhere or pasted).
    @discardableResult
    func handleLink(_ s: String) -> Bool {
        guard let p = Profile.from(link: s) else { return false }
        pendingImport = p
        pane = .profile
        return true
    }

    func send(_ msg: [String: Any]) async -> [String: Any]? {
        guard !offline, let s = manager?.connection as? NETunnelProviderSession, status == .connected || status == .connecting || status == .reasserting,
              let data = try? JSONSerialization.data(withJSONObject: msg) else { return nil }
        return await withCheckedContinuation { cont in
            do {
                try s.sendProviderMessage(data) { resp in
                    cont.resume(returning: resp.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] })
                }
            } catch {
                cont.resume(returning: nil)
            }
        }
    }

    // MARK: - text for the panes

    var profileName: String { current?.name ?? "—" }

    /// Overview subtitle: «34 мин · Мой сервер» / «Мой сервер».
    func subtitle(now: Date) -> String {
        if isUp {
            let start = live?.startDate ?? connectedDate ?? now
            return RU.duration(UInt64(max(0, now.timeIntervalSince(start)) * 1000)) + " · " + profileName
        }
        return errorText.map { "\($0) · \(profileName)" } ?? profileName
    }

    /// Popover subtitle: «34 мин · 38 мс · Ethernet» / «прошлый сеанс 34 мин».
    func popSubtitle(now: Date) -> String {
        if isUp {
            let start = live?.startDate ?? connectedDate ?? now
            var parts = [RU.duration(UInt64(max(0, now.timeIntervalSince(start)) * 1000))]
            if silentMs > 1500 {
                parts.append("нет ответа \(silentMs / 1000) с")
            } else if let r = rttMs {
                parts.append("\(Int(r.rounded())) мс")
            }
            if !netLabel.isEmpty && netLabel != "-" { parts.append(netLabel) }
            return parts.joined(separator: " · ")
        }
        if let e = errorText { return e }
        // A first connect that keeps trying (no give-up): say how long, so a dead path is visible.
        if status == .connecting, let t = connectingSince, now.timeIntervalSince(t) >= 5 {
            return "ищу сервер " + RU.duration(UInt64(now.timeIntervalSince(t) * 1000))
        }
        return lastSession.map { "прошлый сеанс " + RU.duration($0.durationMs) } ?? profileName
    }

    /// «Запасной канал»: the usable channels after the first, short labels («Wi-Fi, модем»).
    var fallbackSummary: String {
        guard fallbackForExt else { return "выключен" }
        var ordered = ChannelPick.ordered(order: channels.map(\.id), usable: usable)
        if testSplit { ordered = Array(ordered.prefix(1)) + ordered.dropFirst().filter { testAlts.contains($0) } }
        let lab = labels
        let alts = ordered.dropFirst().map { (lab[$0] ?? $0).replacingOccurrences(of: "USB-модем", with: "модем") }
        return alts.isEmpty ? "нет" : alts.joined(separator: ", ")
    }

    /// Status word of a channel row.
    func channelStatus(_ c: Channel) -> (String, Bool) {
        if c.disabled { return ("выключен в системе", false) }
        guard usable.contains(c.id) else { return ("нет связи", false) }
        let ordered = ChannelPick.ordered(order: channels.map(\.id), usable: usable)
        if isUp {
            if c.id == tunIface { return ("сейчас", true) }
            if c.id == ordered.first { return ("нет ответа", false) }
            return (isAlt(c.id) ? "запасной" : "—", false)
        }
        if c.id == ordered.first { return ("первый", true) }
        return (isAlt(c.id) ? "запасной" : "—", false)
    }

    /// Whether a (non-first) channel serves as an alternate: the switch, and in test mode the list.
    private func isAlt(_ id: String) -> Bool {
        fallbackForExt && (!testSplit || testAlts.contains(id))
    }
}

extension NEVPNStatus {
    var name: String {
        switch self {
        case .invalid: return "invalid"
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .reasserting: return "reasserting"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown"
        }
    }
}
