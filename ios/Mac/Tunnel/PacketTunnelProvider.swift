// macOS NEPacketTunnelProvider around libmaski (include/maski.h): an app extension, so it runs
// sandboxed in the user's context and shares the App Group container and the Keychain access group
// with the app exactly as on iOS (../../Tunnel/PacketTunnelProvider.swift is the iOS twin; the
// journal, session record and log files are the same, Tracker.swift and Metrics.swift are shared).
//
// What differs from iOS is the choice of the outer interface. iOS follows the OS path; here the
// user orders the channels (Маршруты › «Каналы по порядку», e.g. Ethernet → Wi-Fi → USB modem) and
// the provider pins the outer sockets to the first channel in that order that the OS reports as
// usable, whatever the system's service order says; the next usable ones go to the library as
// alternates (maski_set_alternates, in order) for the fallback when the pinned one goes dead. The
// order, the labels and the fallback switch arrive in providerConfiguration and live through the
// "channels" message.
//
// route = full (default route + exclusions, as on iOS) or split (only the tunnel's own /24: the
// test mode used on the owner's working Mac, see ../README.md).

import Foundation
import Network
import NetworkExtension
import os

private let osLog = Logger(subsystem: "org.example.maski.tunnel", category: "tunnel")

/// tunnel.log in the App Group container (2 MB + one rotated file); every line is one write.
final class LogStore {
    let file = RotatingFile(Shared.url(Shared.log), cap: 2 << 20)
    var verbose = false
    func add(_ s: String) {
        file.write("\(nowMs()) \(s)\n")
        osLog.notice("\(s, privacy: .public)")
    }
}

let logStore = LogStore()
let journalFile = RotatingFile(Shared.url(Shared.journal), cap: Journal.cap)
private var sampleFile: RotatingFile?
func tlog(_ s: String) { logStore.add(s) }
func vlog(_ s: @autoclosure () -> String) { if logStore.verbose { logStore.add(s()) } }

func journal(_ e: JEvent) {
    if let d = try? JSONEncoder().encode(e) { journalFile.write(String(decoding: d, as: UTF8.self) + "\n") }
    tlog("JOURNAL \(e.k.rawValue) a=\(e.a ?? "-") b=\(e.b ?? "-") v=\(e.v.map { String(Int($0)) } ?? "-")\(e.p == true ? " provisional" : "")")
}

private let rustLog: MaskiLogFn = { _, line in
    if let line { logStore.add(String(cString: line)) }
}

private let packetsCb: MaskiPacketsFn = { ctx, pkts, lens, count in
    guard let ctx, let pkts, let lens else { return }
    let me = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    autoreleasepool {
        var out: [Data] = []
        var protos: [NSNumber] = []
        for i in 0..<count {
            guard let p = pkts[i] else { continue }
            out.append(Data(bytes: p, count: lens[i]))
            protos.append(NSNumber(value: (p[0] >> 4) == 6 ? AF_INET6 : AF_INET))
        }
        me.packetFlow.writePackets(out, withProtocols: protos)
    }
}

private let eventsCb: MaskiEventFn = { ctx, kind, json in
    guard let ctx else { return }
    let me = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    me.onEvent(kind, json.map { String(cString: $0) } ?? "{}")
}

class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: "maski.provider")
    private var handle: OpaquePointer?
    /// Held while the tunnel is up: user-initiated, latency-critical work (no App Nap style
    /// throttling of the extension). Part of the configuration measured on 2026-11-13.
    private var activity: NSObjectProtocol?
    private var pending: ((Error?) -> Void)?
    private var stopping = false
    private var settings: [String: Any] = [:]

    private var tunMode = "none"
    private var utunName = ""
    private var route = "full"
    private var routeOpts: [String: Any] = [:]
    private var address = "10.90.0.2"
    private var serverIP = ""
    /// The profile's «Повторная отправка» (library `arq`).
    private var arq = false
    private let monitor = NWPathMonitor()
    private var lastPath: Network.NWPath?

    // Channels.
    private var order: [String] = []
    private var labels: [String: String] = [:]
    private var fallbackOn = true
    /// Test mode only: the interfaces that may serve as alternates (nil = any usable one).
    private var altsOnly: [String]?
    /// Usable physical interfaces of the last path, OS order.
    private var usable: [String] = []
    private var types: [String: NWInterface.InterfaceType] = [:]
    /// Preferred (pinned) interface and the one the library is on now (differs on an alternate).
    private var curIface: String?
    private var tunIface: String?
    private var lastAlts: String?
    private var pathEvents = 0

    private var startMs: UInt64 = 0
    private var connected = false
    private var connectInfo: [String: Any] = [:]
    private var lastApply: [String: Any] = [:]
    private var tracker: Tracker?
    private var timer: DispatchSourceTimer?
    private var sampleMs = 2000

    // MARK: - lifecycle

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        startMs = nowMs()
        if activity == nil {
            activity = ProcessInfo.processInfo.beginActivity(options: [.userInitiated, .latencyCritical], reason: "maski tunnel data path")
        }
        let pc = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        settings = pc
        logStore.verbose = Shared.defaults.bool(forKey: Pref.verbose) || (pc["verbose"] as? Bool ?? false)
        if logStore.verbose && sampleFile == nil { sampleFile = RotatingFile(Shared.url("samples.jsonl"), cap: 4 << 20) }
        tlog("startTunnel (macOS) pid=\(getpid()) uid=\(getuid()) on_demand=\(options?["is-on-demand"] != nil) verbose=\(logStore.verbose) dir=\(Shared.dir.path)")

        var server = "", pin = "", user = "", pass = "", sni = "", name = "?"
        arq = false
        if let id = pc["profile"] as? String, let p = ProfileStore.get(id) {
            server = p.server; pin = p.pin; user = p.user; pass = p.pass; sni = p.sni; name = p.name
            arq = p.arqOn
        }
        if let o = pc["server_override"] as? String, !o.isEmpty { server = o; tlog("server override \(o)") }
        tracker = Tracker(profile: name, logIntact: { logStore.file.url })
        tracker?.nameLabel = { [weak self] n in self?.label(n) }
        guard !server.isEmpty else {
            tlog("start: no profile (keychain item \(pc["profile"] as? String ?? "-") missing)")
            journal(JEvent(t: nowMs(), k: .fail, a: "нет профиля"))
            completionHandler(NEVPNError(.configurationInvalid))
            return
        }
        route = pc["route"] as? String ?? "full"
        routeOpts = ["ex_local": pc["ex_local"] ?? false, "ex_ru": pc["ex_ru"] ?? false, "bypass": pc["bypass"] ?? []]
        order = pc["channels"] as? [String] ?? []
        labels = pc["labels"] as? [String: String] ?? [:]
        fallbackOn = pc["fallback"] as? Bool ?? true
        altsOnly = pc["alts_only"] as? [String]
        sampleMs = pc["sample_ms"] as? Int ?? 2000
        let wantMode = pc["tun"] as? String ?? "auto"
        maski_set_log(rustLog, Int32(pc["log_level"] as? Int ?? (logStore.verbose ? 4 : 3)))

        queue.async {
            self.pending = completionHandler
            self.stopping = false
            self.connected = false
            self.startSampler()
            let first = DispatchSemaphore(value: 0)
            var gotFirst = false
            self.monitor.pathUpdateHandler = { [weak self] path in
                guard let self else { return }
                self.lastPath = path
                self.noteUsable(path)
                if !gotFirst {
                    gotFirst = true
                    self.curIface = self.pick().first
                    self.tunIface = self.curIface
                    self.tracker?.firstPath(path, iface: self.curIface)
                    tlog("path initial status=\(path.status) usable=\(self.usable) order=\(self.order) pin=\(self.curIface ?? "-") net=\(self.tracker?.netLabel ?? "-")")
                    first.signal()
                    return
                }
                self.pathChanged(path)
            }
            self.monitor.start(queue: self.queue)
            DispatchQueue.global().async {
                _ = first.wait(timeout: .now() + 2)
                let resolved = Self.resolve(server)
                self.queue.async {
                    guard let resolved else {
                        tlog("start: cannot resolve \(server)")
                        journal(JEvent(t: nowMs(), k: .fail, a: "адрес сервера"))
                        self.finishStart(NEVPNError(.configurationInvalid))
                        return
                    }
                    self.serverIP = resolved.0
                    self.launch(server: resolved.1, pin: pin, user: user, pass: pass, sni: sni, wantMode: wantMode)
                }
            }
        }
    }

    static func resolve(_ server: String) -> (String, String)? {
        guard let (host, port) = Profile.parseServer(server) else { return nil }
        if isIPLiteral(host) { return (host, server) }
        var hints = addrinfo(ai_flags: 0, ai_family: AF_INET, ai_socktype: SOCK_DGRAM, ai_protocol: 0, ai_addrlen: 0,
                             ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &res) == 0, let r = res, let sa = r.pointee.ai_addr else { return nil }
        defer { freeaddrinfo(res) }
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { p in
            var a = p.pointee.sin_addr
            _ = inet_ntop(AF_INET, &a, &buf, socklen_t(buf.count))
        }
        let ip = String(cString: buf)
        return (ip, "\(ip):\(port)")
    }

    private func launch(server: String, pin: String, user: String, pass: String, sni: String, wantMode: String) {
        var fd: Int32 = -1
        if wantMode != "callback" {
            var name = [CChar](repeating: 0, count: 32)
            fd = maski_find_utun_fd(&name, Int32(name.count))
            utunName = String(cString: name)
            tlog("utun fd scan: fd=\(fd) ifname=\(utunName)")
        }
        tunMode = fd >= 0 ? "fd" : "callback"
        var cfg: [String: Any] = (settings["cfg"] as? [String: Any]) ?? [:]
        cfg["server"] = server
        cfg["pin"] = pin
        cfg["user"] = user
        cfg["pass"] = pass
        if !sni.isEmpty { cfg["sni"] = sni }
        if let i = curIface { cfg["interface"] = i }
        // The test driver's `cfg=k:v` gives numbers; the library wants a bool here.
        if let v = cfg["tun_reader"] as? Int { cfg["tun_reader"] = v != 0 }
        // The helper: the client runs in a separate process on the performance cores
        // (`maski client --pkt-sock <this path>`), the extension only moves packets.
        // (`maski helper --sock ...`), the extension only moves packets. Off unless the test driver asks
        // (`helper:1`): then on loopback TCP 47611 (the launchd agent; `helper:2` = the unix socket
        // in the group container, for a helper run from a terminal); nobody listening = the client
        // runs here. `helper:0` = never.
        let wantHelper = (cfg["helper"] as? Int).map { $0 != 0 } ?? false
        if wantHelper { cfg["helper_sock"] = (cfg["helper"] as? Int) == 2 ? Shared.url("helper.sock").path : "tcp:127.0.0.1:47611" }
        cfg["helper"] = nil
        if arq {
            // In-tunnel loss recovery (docs/throughput.md). Only takes effect when the server runs
            // with it too; otherwise the library connects as before (the header is not answered).
            // The utun MTU is 4 bytes lower (the arq number must fit one datagram with a full-size
            // packet), here and in the network settings (`tunMtu`). The Mac extension has the
            // memory for the CLI's buffers (500 Mbit/s x ~250 ms): 16 MB datagram send / receive
            // queues and reorder buffer, 8 MB socket buffers. The data path: the utun is read on a
            // thread of its own (`tun_reader`, packets go to the runtime through a queue), the
            // runtime is one thread (`threads` 0: the connection is never locked from two threads)
            // and UDP goes out in batches (`gso`, sendmsg_x). macOS keeps the extension's threads
            // on the efficiency cores, where one thread doing all three stopped at 344-444 Mbit/s
            // up with 1-1.5 % of the packets dropped at the utun (kctl enqueue failures); with
            // the split those drops are 0 and the upload median over a noisy day was ~410 against
            // ~370, the download level (2026-11-13, pl9, 8 streams; rounds in docs/throughput.md).
            // What did not help: 2 or 4 runtime threads, an 8 MB utun buffer (`tun_rcvbuf`),
            // connected sockets, sending threads, QoS / task role / real-time policy.
            // `cfg` from the test driver wins.
            for (k, v) in ["arq": true, "arq_buf_kb": 16384, "dgram_sndbuf": 16 << 20, "dgram_rcvbuf": 16 << 20,
                           "sockbuf": 8 << 20, "tun_mtu": tunMtu, "threads": 0, "tun_reader": true,
                           "gso": 1] as [String: Any] where cfg[k] == nil {
                cfg[k] = v
            }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: cfg), let json = String(data: data, encoding: .utf8) else {
            finishStart(NEVPNError(.configurationInvalid)); return
        }
        // Library defaults since e304731 / a8a3379: race_ms 5000 (fresh connections race the old
        // one after 5 s of silence: a restarted server is found in ~1 s, not at the 30 s idle
        // timeout) and first_attempts 0 (the first connect never gives up; the tunnel stays
        // "connecting", the app shows «Надеваю»). `cfg` in the provider configuration overrides.
        tlog("maski_start mode=\(tunMode) iface=\(curIface ?? "unpinned") route=\(route) race_ms=\(cfg["race_ms"] ?? "default") first_attempts=\(cfg["first_attempts"] ?? "default") arq=\(arq ? "requested" : "off") tun_mtu=\(tunMtu)")
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        handle = json.withCString { maski_start($0, fd, tunMode == "callback" ? packetsCb : nil, eventsCb, ctx) }
        if handle == nil { finishStart(NEVPNError(.configurationInvalid)) }
    }

    func onEvent(_ kind: Int32, _ json: String) {
        let obj = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any] ?? [:]
        queue.async {
            switch kind {
            case MASKI_EVENT_CONNECTED:
                tlog("EVENT connected \(json) after \(nowMs() - self.startMs) ms")
                self.connectInfo = obj
                self.address = obj["address"] as? String ?? "10.90.0.2"
                self.connected = true
                self.tracker?.connected(handshakeMs: (obj["connect_ms"] as? NSNumber)?.doubleValue)
                self.lastAlts = nil
                self.pushAlternates()
                let staged = self.route == "full" && (self.routeOpts["ex_ru"] as? Bool ?? false)
                self.applySettings(withRU: !staged) { r in
                    guard staged, r["ok"] as? Bool ?? false else { return }
                    self.applySettings(withRU: true) { r2 in
                        tlog("RU exclusions applied after the start: \(Int(r2["apply_ms"] as? Double ?? 0)) ms ok=\(r2["ok"] ?? "?")")
                    }
                }
            case MASKI_EVENT_PATH:
                let to = obj["to"] as? String ?? "?"
                let why = obj["why"] as? String ?? "?"
                let silent = (obj["silent_ms"] as? NSNumber)?.uint64Value ?? 0
                self.tunIface = to
                let label = self.label(to)
                tlog("EVENT path \(json) -> \(label)")
                self.tracker?.libSwitch(to: to, label: label, why: why, silentMs: silent, stats: self.currentStats())
            case MASKI_EVENT_ADDRESS:
                // The server gave another tunnel address on a reconnect; it refuses packets from the old
                // one, so the interface must carry the new address (flows on the old one are lost).
                tlog("EVENT address \(json) (was \(self.address))")
                self.address = obj["address"] as? String ?? self.address
                self.applySettings { r in tlog("settings for the new address: ok=\(r["ok"] ?? "?") \(Int(r["apply_ms"] as? Double ?? 0)) ms") }
            case MASKI_EVENT_FAILED:
                tlog("EVENT failed \(json)")
                journal(JEvent(t: nowMs(), k: .fail, a: String((obj["error"] as? String ?? "ошибка").prefix(60))))
                self.finishStart(NEVPNError(.connectionFailed))
            case MASKI_EVENT_STOPPED:
                tlog("EVENT stopped")
                if !self.stopping {
                    self.finishStart(NEVPNError(.connectionFailed))
                    self.cancelTunnelWithError(NEVPNError(.connectionFailed))
                }
            default:
                tlog("EVENT \(kind) \(json)")
            }
        }
    }

    // MARK: - network settings (as on iOS)

    private static var ruCache: [NEIPv4Route]?

    private static func ruRoutes() -> [NEIPv4Route] {
        if let c = ruCache { return c }
        var out: [NEIPv4Route] = []
        if let u = Bundle.main.url(forResource: "ru4", withExtension: "txt"), let s = try? String(contentsOf: u, encoding: .utf8) {
            out.reserveCapacity(20_500)
            for line in s.split(separator: "\n") {
                guard let c = CIDR.parse(String(line)), !c.v6 else { continue }
                out.append(NEIPv4Route(destinationAddress: c.addr, subnetMask: CIDR.mask4(c.prefix)))
            }
        }
        ruCache = out
        return out
    }

    private func buildSettings(withRU: Bool) -> (NEPacketTunnelNetworkSettings, Int) {
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: serverIP.isEmpty ? "127.0.0.1" : serverIP)
        let v4 = NEIPv4Settings(addresses: [address], subnetMasks: ["255.255.255.0"])
        let parts = address.split(separator: ".")
        let subnet = parts.count == 4 ? "\(parts[0]).\(parts[1]).\(parts[2]).0" : "10.90.0.0"
        let tunnelNet = NEIPv4Route(destinationAddress: subnet, subnetMask: "255.255.255.0")
        var excluded = 0
        if route == "full" {
            v4.includedRoutes = [NEIPv4Route.default(), tunnelNet]
            let v6 = NEIPv6Settings(addresses: ["fd90::2"], networkPrefixLengths: [64])
            v6.includedRoutes = [NEIPv6Route.default()]
            var ex4: [NEIPv4Route] = [], ex6: [NEIPv6Route] = []
            if routeOpts["ex_local"] as? Bool ?? false {
                for (a, m) in [("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16), ("169.254.0.0", 16), ("224.0.0.0", 4), ("255.255.255.255", 32)] {
                    ex4.append(NEIPv4Route(destinationAddress: a, subnetMask: CIDR.mask4(m)))
                }
                for (a, p) in [("fe80::", 10), ("fc00::", 7), ("ff00::", 8)] {
                    ex6.append(NEIPv6Route(destinationAddress: a, networkPrefixLength: NSNumber(value: p)))
                }
            }
            for raw in routeOpts["bypass"] as? [String] ?? [] {
                guard let c = CIDR.parse(raw) else { continue }
                if c.v6 {
                    ex6.append(NEIPv6Route(destinationAddress: c.addr, networkPrefixLength: NSNumber(value: c.prefix)))
                } else {
                    ex4.append(NEIPv4Route(destinationAddress: c.addr, subnetMask: CIDR.mask4(c.prefix)))
                }
            }
            if withRU && routeOpts["ex_ru"] as? Bool ?? false { ex4 += Self.ruRoutes() }
            v4.excludedRoutes = ex4
            v6.excludedRoutes = ex6
            excluded = ex4.count + ex6.count
            s.ipv6Settings = v6
            // A server that names its resolver (event "dns") is believed; else the old guess.
            let named = (connectInfo["dns"] as? String).flatMap { isIPLiteral($0) && !$0.contains(":") ? $0 : nil }
            let gw = named ?? (parts.count == 4 ? "\(parts[0]).\(parts[1]).\(parts[2]).1" : "10.90.0.1")
            let servers = (settings["dns"] as? [String]).flatMap { $0.isEmpty ? nil : $0 } ?? [gw]
            let dns = NEDNSSettings(servers: servers)
            dns.matchDomains = [""]
            s.dnsSettings = dns
        } else {
            // Test mode: nothing but the tunnel's own /24, no DNS, no default route.
            v4.includedRoutes = [tunnelNet]
            // Test of the settings call with as many excluded routes as «Российские сайты напрямую»
            // (ru4.txt, ~10k): `test_ex` /32 routes excluded from <subnet>.128/17's upper half,
            // which is included only for this (addresses nobody uses: the real RU list would move
            // the Mac's RU traffic, it is never applied in split mode).
            let n = min(routeOpts["test_ex"] as? Int ?? 0, 32768)
            if n > 0, parts.count == 4 {
                v4.includedRoutes = [tunnelNet, NEIPv4Route(destinationAddress: "\(parts[0]).\(parts[1]).128.0", subnetMask: "255.255.128.0")]
                v4.excludedRoutes = (0..<n).map { i in
                    NEIPv4Route(destinationAddress: "\(parts[0]).\(parts[1]).\(128 + i / 256).\(i % 256)", subnetMask: "255.255.255.255")
                }
                excluded = n
            }
            // Test only: single addresses routed into maski as well (`maski://test/routes?inc=`),
            // to check the way out through the server without taking the default route.
            for ip in routeOpts["test_inc"] as? [String] ?? [] where isIPLiteral(ip) && !ip.contains(":") {
                v4.includedRoutes = (v4.includedRoutes ?? []) + [NEIPv4Route(destinationAddress: ip, subnetMask: "255.255.255.255")]
            }
        }
        s.ipv4Settings = v4
        s.mtu = NSNumber(value: tunMtu)
        return (s, excluded)
    }

    /// utun MTU: 1360 as on iOS, 4 bytes less with arq (1356), unless the configuration names one.
    private var tunMtu: Int { settings["tun_mtu"] as? Int ?? (arq ? 1356 : 1360) }

    private var applying = false
    private var applyQueue: [(Bool, ([String: Any]) -> Void)] = []

    private func applySettings(withRU: Bool = true, _ done: @escaping ([String: Any]) -> Void) {
        if applying { applyQueue.append((withRU, done)); return }
        applying = true
        let t0 = DispatchTime.now().uptimeNanoseconds
        let (s, excluded) = buildSettings(withRU: withRU)
        setTunnelNetworkSettings(s) { err in
            self.queue.async {
                var r: [String: Any] = ["excluded": excluded, "apply_ms": Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e6,
                                        "ok": err == nil, "opts": self.routeOpts, "t": nowMs()]
                if let err { r["error"] = "\(err)" }
                self.lastApply = r
                tlog("settings \(err == nil ? "applied" : "FAILED \(err!)") addr=\(self.address) route=\(self.route) mode=\(self.tunMode) utun=\(self.utunName) excluded=\(excluded) apply=\(Int(r["apply_ms"] as! Double)) ms")
                if let err {
                    self.finishStart(err)
                } else {
                    if self.tunMode == "callback" && self.pending != nil { self.readLoop() }
                    self.finishStart(nil)
                }
                done(r)
                self.applying = false
                if !self.applyQueue.isEmpty {
                    let (w, d) = self.applyQueue.removeFirst()
                    self.applySettings(withRU: w, d)
                }
            }
        }
    }

    private func finishStart(_ err: Error?) {
        if let p = pending { pending = nil; p(err) }
    }

    private func readLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, let h = self.handle, !self.stopping else { return }
            for p in packets {
                p.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                    var ptr: UnsafePointer<UInt8>? = base
                    var len = raw.count
                    _ = withUnsafePointer(to: &ptr) { pp in withUnsafePointer(to: &len) { lp in maski_send_packets(h, pp, lp, 1) } }
                }
            }
            self.readLoop()
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        tlog("stopTunnel reason=\(reason.rawValue)")
        queue.async {
            self.stopping = true
            self.monitor.cancel()
            self.timer?.cancel()
            self.tracker?.stopped(reason: reason)
            let h = self.handle
            self.handle = nil
            DispatchQueue.global().async {
                if let h { maski_stop(h) }
                completionHandler()
            }
        }
    }

    // Always logged, as on iOS since 3d8c7d5 (rare, and the evidence for silences that are the
    // Mac asleep rather than the path dead: docs/slow-link.md).
    private var sleeps = 0, wakes = 0

    override func sleep(completionHandler: @escaping () -> Void) {
        queue.async { self.sleeps += 1; tlog("sleep #\(self.sleeps)"); completionHandler() }
    }

    override func wake() {
        queue.async { self.wakes += 1; tlog("wake #\(self.wakes)") }
    }

    // MARK: - channels

    private static let physicalTypes: [NWInterface.InterfaceType] = [.wiredEthernet, .wifi, .cellular]

    private func noteUsable(_ path: Network.NWPath) {
        let phys = path.status == .satisfied || path.status == .requiresConnection
            ? path.availableInterfaces.filter { Self.physicalTypes.contains($0.type) } : []
        // One entry per interface: availableInterfaces listed en5 twice on macOS 27 (seen in a
        // live status: ["en5","en5","en0"]).
        var seen = Set<String>()
        usable = phys.map(\.name).filter { seen.insert($0).inserted }
        for i in phys { types[i.name] = i.type }
    }

    /// Usable interfaces in the user's order: [preferred, alternates...].
    private func pick() -> [String] { ChannelPick.ordered(order: order, usable: usable) }

    func label(_ name: String) -> String {
        if let l = labels[name] { return l }
        switch types[name] {
        case .wifi: return "Wi-Fi"
        case .cellular: return "Модем"
        case .wiredEthernet: return "Ethernet"
        default: return name
        }
    }

    private func pushAlternates() {
        var alts = fallbackOn ? Array(pick().dropFirst()) : []
        if let only = altsOnly { alts = alts.filter { only.contains($0) } }
        let csv = alts.joined(separator: ",")
        guard let h = handle, connected, csv != lastAlts else { return }
        lastAlts = csv
        tlog("ALTERNATES [\(csv)] fallback=\(fallbackOn)")
        csv.withCString { maski_set_alternates(h, $0) }
    }

    private func pathChanged(_ path: Network.NWPath) {
        pathEvents += 1
        let pref = pick().first
        tlog("PATH #\(pathEvents) status=\(path.status) usable=\(usable) pin=\(pref ?? "-") (was \(curIface ?? "-"))")
        repin(pref, path: path)
    }

    /// Move the pin to `pref` (a path change or a new channel order).
    private func repin(_ pref: String?, path: Network.NWPath?) {
        defer { pushAlternates() }
        if let path { tracker?.path(path, iface: pref, stats: currentStats()) }
        guard let pref, pref != curIface else {
            if pref == nil { curIface = nil }
            return
        }
        curIface = pref
        tunIface = pref
        guard let h = handle else { return }
        tlog("NETCHANGE -> \(pref) (\(label(pref)))")
        pref.withCString { maski_network_changed(h, $0) }
    }

    func currentStats() -> MaskiStats? {
        var st = MaskiStats()
        guard let h = handle, maski_stats(h, &st) else { return nil }
        return st
    }

    // MARK: - sampler + app messages

    private func startSampler() {
        timer?.cancel()
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: .milliseconds(sampleMs), leeway: .milliseconds(sampleMs / 10))
        t.setEventHandler { [weak self] in self?.sample() }
        t.resume()
        timer = t
        tracker?.statsFn = { [weak self] in self?.currentStats() }
        tracker?.queue = queue
    }

    private func sample() {
        var st = MaskiStats()
        var observation = MaskiRttSample()
        let has = handle.map { maski_stats_with_rtt($0, &st, &observation) } ?? false
        if let f = sampleFile, logStore.verbose {
            let s = Sample(seq: 0, tMs: nowMs(), m: ProcMetrics.read(), s: st, hasStats: has)
            if let d = try? JSONSerialization.data(withJSONObject: s.json(), options: [.sortedKeys]) { f.write(String(decoding: d, as: UTF8.self) + "\n") }
        }
        if has && connected { tracker?.tick(st, observation: observation, now: nowMs()) }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let req = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any] ?? [:]
        queue.async {
            var resp: [String: Any] = [:]
            switch req["cmd"] as? String ?? "session" {
            case "session":
                let st = self.currentStats()
                if let t = self.tracker, let d = try? JSONEncoder().encode(t.session) { resp["session"] = String(decoding: d, as: UTF8.self) }
                if let p = self.tracker?.currentLatency(st) {
                    resp["rtt_ms"] = p.r
                    resp["rtt_at"] = p.t
                }
                resp["net"] = self.tracker?.netLabel ?? "-"
                resp["iface"] = self.tunIface ?? ""
                resp["pin"] = self.curIface ?? ""
                resp["alts"] = self.lastAlts ?? ""
                resp["on_alt"] = st?.on_alternate ?? false
                resp["usable"] = self.usable
                resp["silent_ms"] = st?.silent_ms ?? 0
                resp["mode"] = self.tunMode
                resp["utun"] = self.utunName
                resp["route"] = self.route
                resp["apply"] = self.lastApply
            case "channels":
                // New order / labels / fallback switch from the app: re-pick at once.
                if let o = req["order"] as? [String] { self.order = o }
                if let l = req["labels"] as? [String: String] { self.labels = l }
                if let f = req["fallback"] as? Bool { self.fallbackOn = f }
                if req.keys.contains("alts_only") { self.altsOnly = req["alts_only"] as? [String] }
                tlog("channels order=\(self.order) fallback=\(self.fallbackOn)")
                self.repin(self.pick().first, path: self.lastPath)
                resp = ["ok": true, "pin": self.curIface ?? "", "alts": self.lastAlts ?? ""]
            case "verbose":
                logStore.verbose = req["on"] as? Bool ?? false
                if logStore.verbose && sampleFile == nil { sampleFile = RotatingFile(Shared.url("samples.jsonl"), cap: 4 << 20) }
                tlog("verbose=\(logStore.verbose) (library level applies from the next start)")
                resp = ["ok": true]
            case "apply":
                if let o = req["routes"] as? [String: Any] { self.routeOpts = o }
                guard self.connected else { resp = ["ok": false, "error": "not connected"]; break }
                self.applySettings { r in completionHandler?(try? JSONSerialization.data(withJSONObject: r)) }
                return
            case "blackhole":
                // TEST HOOK: black-hole an interface's sockets inside the library (fallback runs).
                if let h = self.handle {
                    let mode = Int32(req["mode"] as? Int ?? 1)
                    if let i = req["iface"] as? String { i.withCString { maski_test_blackhole(h, $0, mode) } } else { maski_test_blackhole(h, nil, mode) }
                    tlog("TEST blackhole \(req["iface"] as? String ?? "current") mode=\(mode)")
                }
                resp = ["ok": true]
            default:
                resp = ["error": "unknown"]
            }
            completionHandler?(try? JSONSerialization.data(withJSONObject: resp))
        }
    }
}
