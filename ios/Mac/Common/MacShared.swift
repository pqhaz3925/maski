// Shared by the Mac app and both Mac extensions: the channel choice and the «Мимо маски» entries.

import Foundation

/// The channel choice (pure, so the app's self-test runs it): `order` = the user's order (BSD
/// names), `usable` = the OS's usable physical interfaces in its own order. Interfaces the user
/// never ordered go last, in the OS order. Result: [pinned, alternates...].
enum ChannelPick {
    static func ordered(order: [String], usable: [String]) -> [String] {
        order.filter { usable.contains($0) } + usable.filter { !order.contains($0) }
    }
}

/// One row of «Мимо маски»: a program (its bundle id and .app path) or a network (address / CIDR),
/// each with its own switch.
struct BypassEntry: Codable, Identifiable, Equatable {
    enum Kind: String, Codable { case app, net }
    var id: String = UUID().uuidString
    var kind: Kind
    /// Bundle id (app) or the normalised CIDR text (net).
    var value: String
    /// .app bundle path (app only).
    var path: String = ""
    /// Display name (the app's name; the CIDR for a network).
    var name: String
    var on: Bool = true

    static let key = "mac_bypass"

    static func load(_ d: UserDefaults) -> [BypassEntry] {
        guard let data = d.data(forKey: key) else { return [] }
        return (try? JSONDecoder().decode([BypassEntry].self, from: data)) ?? []
    }

    static func save(_ list: [BypassEntry], _ d: UserDefaults) {
        if let data = try? JSONEncoder().encode(list) { d.set(data, forKey: key) }
    }

    /// Enabled networks: the tunnel's excluded routes.
    static func nets(_ list: [BypassEntry]) -> [String] { list.filter { $0.kind == .net && $0.on }.map(\.value) }

    /// Enabled programs: the bypass proxy's rules.
    static func apps(_ list: [BypassEntry]) -> [[String: String]] {
        list.filter { $0.kind == .app && $0.on }.map { ["id": $0.value, "path": $0.path] }
    }
}

/// Mac-only settings keys (the shared ones are in Shared/Shared.swift, `Pref`).
enum MacPref {
    static let channels = "mac_channels"
    static let reconnect = "mac_reconnect"
    static let launchAtLogin = "mac_login"
    /// Test mode on the owner's working Mac: only the tunnel's /24 goes into maski (route split).
    static let testSplit = "mac_test_split"
    /// Test mode: interfaces allowed as alternates (none by default).
    static let testAlts = "mac_test_alts"
    /// Test mode: the extension's sampler interval in ms (samples.jsonl when verbose).
    static let testSampleMs = "mac_test_sample_ms"
}
