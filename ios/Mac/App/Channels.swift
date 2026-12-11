// «Каналы по порядку»: the Mac's physical network services (Ethernet, Wi-Fi, USB modems, iPhone),
// read-only from SystemConfiguration. Nothing here changes a service, the service order, routes or
// DNS: the order only tells the tunnel extension which interface to pin its outer sockets to and
// which ones to fall back to (see ../Tunnel/PacketTunnelProvider.swift).

import Foundation
import Network
import SystemConfiguration

struct Channel: Identifiable, Equatable {
    /// BSD name (en5); the identity the order and the extension use.
    var id: String
    /// Service name in System Settings («USB 10/100/1000 LAN», «ZTE Mobile Boardband»).
    var service: String
    /// Short label for lists and the journal: Ethernet, Wi-Fi, USB-модем, iPhone.
    var label: String
    /// The service is switched off in System Settings.
    var disabled: Bool
}

enum Channels {
    /// Every physical service with a BSD interface, in the system's service order.
    static func list() -> [Channel] {
        guard let prefs = SCPreferencesCreate(nil, "maski" as CFString, nil),
              let services = SCNetworkServiceCopyAll(prefs) as? [SCNetworkService] else { return [] }
        var order: [String] = []
        if let set = SCNetworkSetCopyCurrent(prefs), let o = SCNetworkSetGetServiceOrder(set) as? [String] { order = o }
        var out: [(Int, Channel)] = []
        for s in services {
            guard let ifc = SCNetworkServiceGetInterface(s), let bsd = SCNetworkInterfaceGetBSDName(ifc) as String?,
                  let type = SCNetworkInterfaceGetInterfaceType(ifc) as String? else { continue }
            // Physical only: no bridges (Thunderbolt Bridge), no VPN / utun, no FireWire.
            guard bsd.hasPrefix("en"), type == (kSCNetworkInterfaceTypeEthernet as String) || type == (kSCNetworkInterfaceTypeIEEE80211 as String)
                    || type == (kSCNetworkInterfaceTypeWWAN as String) else { continue }
            let name = SCNetworkServiceGetName(s) as String? ?? bsd
            let sid = SCNetworkServiceGetServiceID(s) as String? ?? ""
            let ch = Channel(id: bsd, service: name, label: label(service: name, type: type), disabled: !SCNetworkServiceGetEnabled(s))
            out.append((order.firstIndex(of: sid) ?? Int.max, ch))
        }
        var seen = Set<String>()
        var res = out.sorted { $0.0 < $1.0 }.map(\.1).filter { seen.insert($0.id).inserted }
        // Two services with the same short label: number them («Ethernet», «Ethernet 2»).
        var count: [String: Int] = [:]
        for i in res.indices {
            count[res[i].label, default: 0] += 1
            if count[res[i].label]! > 1 { res[i].label += " \(count[res[i].label]!)" }
        }
        return res
    }

    static func label(service: String, type: String) -> String {
        if type == (kSCNetworkInterfaceTypeIEEE80211 as String) { return "Wi-Fi" }
        let n = service.lowercased()
        if n.contains("iphone") { return "iPhone" }
        if type == (kSCNetworkInterfaceTypeWWAN as String) { return "USB-модем" }
        for k in ["mobile", "modem", "broadband", "boardband", "lte", "zte", "huawei", "android", "rndis", "модем"] where n.contains(k) {
            return "USB-модем"
        }
        return "Ethernet"
    }

    /// Stored order merged with what exists now: known ones first in the user's order, new ones
    /// appended in the system order. Interfaces that disappeared stay in the stored order (a modem
    /// unplugged keeps its place) but are not listed.
    static func merge(order: [String], present: [Channel]) -> [Channel] {
        let byId = Dictionary(uniqueKeysWithValues: present.map { ($0.id, $0) })
        return order.compactMap { byId[$0] } + present.filter { !order.contains($0.id) }
    }

    /// Apply a reorder of the visible list to the stored order: the visible ones take the slots
    /// visible ones held, in their new order; absent ones (an unplugged modem) keep their slots.
    static func reorder(stored: [String], visible: [String]) -> [String] {
        var out = stored + visible.filter { !stored.contains($0) }
        var next = visible.makeIterator()
        for i in out.indices where visible.contains(out[i]) { out[i] = next.next()! }
        return out
    }
}

/// Usable physical interfaces as the OS sees them (for the list while maski is off).
final class UsableWatcher {
    private let mon = NWPathMonitor()
    var onChange: (([String]) -> Void)?
    init() {
        mon.pathUpdateHandler = { [weak self] p in
            let names = p.availableInterfaces.filter { [.wiredEthernet, .wifi, .cellular].contains($0.type) }.map(\.name)
            DispatchQueue.main.async { self?.onChange?(names) }
        }
        mon.start(queue: DispatchQueue(label: "maski.usable"))
    }
}
