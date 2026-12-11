// «Мимо маски» for programs (macOS): an NETransparentProxyProvider app extension.
//
// A packet tunnel only sees IP packets, with no process behind them. The transparent proxy is
// offered every new outbound TCP/UDP flow at the socket layer, before routing, with the source
// app's signing identifier and audit token. Flows of a listed program are claimed and relayed over
// sockets bound to a physical interface (the first usable one in the user's channel order), so
// they never enter maski's (or any other VPN's) utun. Everything else is declined (`false`) and
// goes on untouched; declining costs one callback per new flow, nothing per byte.
//
// Matching: the flow's signing identifier equals a rule's id or is a dotted child of it
// (`com.valvesoftware.steam` covers `com.valvesoftware.steam.helper`), or the source process's
// executable lies inside the rule's .app bundle (helpers with unrelated signing ids).
//
// TCP rides NWConnection on the chosen interface (never `.other` = utun). UDP rides unconnected
// POSIX sockets, IP_BOUND_IF-pinned, one per family per flow (replies from any peer, as the app's
// own socket would see them). Name resolution is not touched: a bypassed program still resolves
// through the system resolver (the tunnel's DNS while maski is on); only its flows go direct.
//
// Configuration (providerConfiguration of the NETransparentProxyManager the app writes):
//   apps: [{id, path}], channels: [BSD names in the user's order],
//   only: ["IP:port", ...] (test mode: claim nothing but flows to these endpoints).
// Adapted from personalvpn's ios/Tunnel/BypassProxyProvider.swift (same owner).

import Darwin
import Foundation
import Network
import NetworkExtension
import os

private let osLog = Logger(subsystem: "org.example.maski.proxy", category: "bypass")
/// bypass.log in the macOS-style group container (`<team>.org.example.maski`/Library/maski): this
/// extension's profile does not authorise the iOS-style group (see project.yml).
private let logDir: URL = {
    guard let id = Bundle.main.object(forInfoDictionaryKey: "MaskiMacGroup") as? String,
          let g = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id) else { return Shared.dir }
    let u = g.appendingPathComponent("Library/maski", isDirectory: true)
    try? FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
    return u
}()
private let logFile = RotatingFile(logDir.appendingPathComponent("bypass.log"), cap: 512 << 10)
private func plog(_ s: String) {
    logFile.write("\(nowMs()) \(s)\n")
    osLog.notice("\(s, privacy: .public)")
}

struct BypassRule {
    let id: String
    let path: String
    static func decode(_ raw: Any?) -> [BypassRule] {
        (raw as? [[String: String]] ?? []).compactMap { d in
            guard let id = d["id"], !id.isEmpty else { return nil }
            return BypassRule(id: id, path: d["path"] ?? "")
        }
    }
}

final class BypassProxyProvider: NETransparentProxyProvider {
    private let queue = DispatchQueue(label: "maski.bypass")
    private let pathMonitor = NWPathMonitor()
    private var rules: [BypassRule] = []
    private var order: [String] = []
    /// The interface relays use (nil = unknown: TCP lets the system pick a non-utun one, UDP waits).
    private var iface: NWInterface?
    private var claimed = 0
    private var declined = 0

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        let conf = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        rules = BypassRule.decode(conf["apps"])
        order = conf["channels"] as? [String] ?? []
        let only = conf["only"] as? [String] ?? []
        plog("startProxy pid=\(getpid()) apps=\(rules.map(\.id)) only=\(only)")

        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let phys = path.availableInterfaces.filter { [.wiredEthernet, .wifi, .cellular].contains($0.type) }
            let pick = self.order.compactMap { n in phys.first { $0.name == n } }.first ?? phys.first
            if pick?.name != self.iface?.name { plog("interface \(pick?.name ?? "-") (usable \(phys.map(\.name)))") }
            self.iface = pick
        }
        pathMonitor.start(queue: queue)

        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        if only.isEmpty {
            settings.includedNetworkRules = [
                NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0,
                              protocol: .any, direction: .outbound),
            ]
        } else {
            settings.includedNetworkRules = only.compactMap { s -> NENetworkRule? in
                guard let (h, p) = Profile.parseServer(s) else { return nil }
                // An IP literal is a network rule with an explicit prefix: `destinationHost:` with
                // an address fails setTunnelNetworkSettings on macOS 27 ("prefix
                // 9223372036854775807 ... must be <= 32").
                if IPv4Address(h) != nil || IPv6Address(h) != nil, let port = Network.NWEndpoint.Port(rawValue: UInt16(p)) {
                    let ep = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(h), port: port)
                    return NENetworkRule(remoteNetworkEndpoint: ep, remotePrefix: IPv4Address(h) != nil ? 32 : 128,
                                         localNetworkEndpoint: nil, localPrefix: 0, protocol: .any, direction: .outbound)
                }
                return NENetworkRule(destinationHost: NWHostEndpoint(hostname: h, port: String(p)), protocol: .any)
            }
        }
        setTunnelNetworkSettings(settings) { err in
            plog("proxy settings \(err.map { "FAILED \($0)" } ?? "applied")")
            completionHandler(err)
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        plog("stopProxy reason=\(reason.rawValue) claimed=\(claimed) declined=\(declined)")
        pathMonitor.cancel()
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let meta = flow.metaData
        guard !rules.isEmpty, let rule = match(meta) else {
            queue.async { self.declined += 1 }
            return false
        }
        let ifc = queue.sync { iface }
        if let tcp = flow as? NEAppProxyTCPFlow {
            queue.async { self.claimed += 1 }
            plog("claim tcp \(meta.sourceAppSigningIdentifier) (\(rule.id)) -> \(tcp.remoteFlowEndpoint) via \(ifc?.name ?? "any")")
            TCPRelay(flow: tcp, queue: queue, iface: ifc).start()
            return true
        }
        if let udp = flow as? NEAppProxyUDPFlow, let ifc {
            queue.async { self.claimed += 1 }
            plog("claim udp \(meta.sourceAppSigningIdentifier) (\(rule.id)) via \(ifc.name)")
            queue.async { UDPRelay(flow: udp, queue: self.queue, interface: UInt32(ifc.index)).start() }
            return true
        }
        return false
    }

    private func match(_ meta: NEFlowMetaData) -> BypassRule? {
        let id = meta.sourceAppSigningIdentifier
        if let r = rules.first(where: { id == $0.id || id.hasPrefix($0.id + ".") }) { return r }
        guard let exe = Self.executablePath(meta.sourceAppAuditToken) else { return nil }
        return rules.first { !$0.path.isEmpty && exe.hasPrefix($0.path + "/") }
    }

    private static func executablePath(_ token: Data?) -> String? {
        guard let token, token.count == MemoryLayout<audit_token_t>.size else { return nil }
        let pid = token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self).val.5 }
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(Int32(bitPattern: pid), &buf, UInt32(buf.count)) > 0 else { return nil }
        return String(cString: buf)
    }
}

// MARK: - TCP

/// App flow <-> NWConnection on the physical interface; the app's flow opens only once the remote
/// side is connected (a refusal reaches the app's connect()); half-close both ways.
private final class TCPRelay {
    private let flow: NEAppProxyTCPFlow
    private let conn: NWConnection
    private let queue: DispatchQueue
    private var upDone = false, downDone = false, closed = false

    init(flow: NEAppProxyTCPFlow, queue: DispatchQueue, iface: NWInterface?) {
        self.flow = flow
        self.queue = queue
        let params = NWParameters.tcp
        params.prohibitedInterfaceTypes = [.other]
        if let iface { params.requiredInterface = iface }
        conn = NWConnection(to: flow.remoteFlowEndpoint, using: params)
    }

    func start() {
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                self.flow.open(withLocalFlowEndpoint: nil) { err in
                    self.queue.async {
                        if let err { self.close(err); return }
                        self.pumpUp()
                        self.pumpDown()
                    }
                }
            case .waiting(let err), .failed(let err):
                self.close(err)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func pumpUp() {
        flow.readData { data, err in
            self.queue.async {
                guard !self.closed else { return }
                if let err { self.close(err); return }
                guard let data, !data.isEmpty else {
                    self.conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
                    self.upDone = true
                    self.finishIfDone()
                    return
                }
                self.conn.send(content: data, completion: .contentProcessed { err in
                    if let err { self.close(err) } else { self.pumpUp() }
                })
            }
        }
    }

    private func pumpDown() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { data, _, isComplete, err in
            guard !self.closed else { return }
            let finish = {
                if isComplete {
                    self.flow.closeWriteWithError(nil)
                    self.downDone = true
                    self.finishIfDone()
                } else if let err {
                    self.close(err)
                } else {
                    self.pumpDown()
                }
            }
            guard let data, !data.isEmpty else { finish(); return }
            self.flow.write(data) { werr in
                self.queue.async { if let werr { self.close(werr) } else { finish() } }
            }
        }
    }

    private func finishIfDone() { if upDone && downDone { close(nil) } }

    private func close(_ err: Error?) {
        guard !closed else { return }
        closed = true
        conn.stateUpdateHandler = nil
        conn.cancel()
        flow.closeReadWithError(err)
        flow.closeWriteWithError(err)
    }
}

// MARK: - UDP

private final class UDPRelay {
    private let flow: NEAppProxyUDPFlow
    private let queue: DispatchQueue
    private let interface: UInt32
    private var sockets: [Int32: (fd: Int32, source: DispatchSourceRead)] = [:]
    private var closed = false
    private var buf = [UInt8](repeating: 0, count: 1 << 16)

    init(flow: NEAppProxyUDPFlow, queue: DispatchQueue, interface: UInt32) {
        self.flow = flow
        self.queue = queue
        self.interface = interface
    }

    func start() {
        flow.open(withLocalFlowEndpoint: nil) { err in
            self.queue.async { if err != nil { self.close() } else { self.readFromApp() } }
        }
    }

    private func readFromApp() {
        flow.readDatagrams { pairs, err in
            self.queue.async {
                guard !self.closed else { return }
                guard err == nil, let pairs, !pairs.isEmpty else { self.close(); return }
                for (data, endpoint) in pairs { self.send(data, to: endpoint) }
                self.readFromApp()
            }
        }
    }

    private func send(_ data: Data, to endpoint: Network.NWEndpoint) {
        guard case .hostPort(let host, let port) = endpoint else { return }
        switch host {
        case .ipv4(let a):
            sendV4(data, a, port)
        case .ipv6(let a):
            if let v4 = a.asIPv4 { sendV4(data, v4, port); return }
            guard let fd = socket(family: AF_INET6) else { return }
            var sa = sockaddr_in6()
            sa.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sa.sin6_family = sa_family_t(AF_INET6)
            sa.sin6_port = port.rawValue.bigEndian
            sa.sin6_scope_id = UInt32(a.interface?.index ?? 0)
            a.rawValue.withUnsafeBytes { raw in withUnsafeMutableBytes(of: &sa.sin6_addr) { $0.copyMemory(from: raw) } }
            sendto(fd, data, &sa)
        default:
            return
        }
    }

    private func sendV4(_ data: Data, _ a: IPv4Address, _ port: Network.NWEndpoint.Port) {
        guard let fd = socket(family: AF_INET) else { return }
        var sa = sockaddr_in()
        sa.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sa.sin_family = sa_family_t(AF_INET)
        sa.sin_port = port.rawValue.bigEndian
        a.rawValue.withUnsafeBytes { raw in withUnsafeMutableBytes(of: &sa.sin_addr) { $0.copyMemory(from: raw) } }
        sendto(fd, data, &sa)
    }

    private func sendto<S>(_ fd: Int32, _ data: Data, _ sa: inout S) {
        _ = data.withUnsafeBytes { bytes in
            withUnsafePointer(to: &sa) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.sendto(fd, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<S>.size))
                }
            }
        }
    }

    private func socket(family: Int32) -> Int32? {
        if let s = sockets[family] { return s.fd }
        let fd = Darwin.socket(family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        var size: Int32 = 4 << 20
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        var idx = interface
        let (level, opt) = family == AF_INET ? (IPPROTO_IP, IP_BOUND_IF) : (IPPROTO_IPV6, IPV6_BOUND_IF)
        guard setsockopt(fd, level, opt, &idx, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            Darwin.close(fd) // never unpinned: it would ride the tunnel
            return nil
        }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in self?.drain(fd) }
        source.setCancelHandler { Darwin.close(fd) }
        source.resume()
        sockets[family] = (fd, source)
        return fd
    }

    private func drain(_ fd: Int32) {
        var out: [(Data, Network.NWEndpoint)] = []
        while true {
            var from = sockaddr_storage()
            var fromLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let n = buf.withUnsafeMutableBytes { b in
                withUnsafeMutablePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, b.baseAddress, b.count, 0, $0, &fromLen) }
                }
            }
            guard n >= 0 else { break }
            guard let ep = Self.endpoint(from) else { continue }
            out.append((Data(buf[0..<n]), ep))
        }
        guard !out.isEmpty, !closed else { return }
        flow.writeDatagrams(out) { err in if err != nil { self.queue.async { self.close() } } }
    }

    private static func endpoint(_ ss: sockaddr_storage) -> Network.NWEndpoint? {
        var ss = ss
        switch Int32(ss.ss_family) {
        case AF_INET:
            let sin = withUnsafeBytes(of: &ss) { $0.loadUnaligned(as: sockaddr_in.self) }
            guard let a = IPv4Address(withUnsafeBytes(of: sin.sin_addr) { Data($0) }),
                  let p = Network.NWEndpoint.Port(rawValue: UInt16(bigEndian: sin.sin_port)) else { return nil }
            return .hostPort(host: .ipv4(a), port: p)
        case AF_INET6:
            let sin6 = withUnsafeBytes(of: &ss) { $0.loadUnaligned(as: sockaddr_in6.self) }
            guard let a = IPv6Address(withUnsafeBytes(of: sin6.sin6_addr) { Data($0) }),
                  let p = Network.NWEndpoint.Port(rawValue: UInt16(bigEndian: sin6.sin6_port)) else { return nil }
            return .hostPort(host: .ipv6(a), port: p)
        default:
            return nil
        }
    }

    private func close() {
        guard !closed else { return }
        closed = true
        for s in sockets.values { s.source.cancel() }
        sockets.removeAll()
        flow.closeReadWithError(nil)
        flow.closeWriteWithError(nil)
    }
}
