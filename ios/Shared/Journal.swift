// Journal events (written by the extension, read by the app) and the per-session record that Home
// draws (latency points, network changes, counters). Both live in the App Group container.

import Foundation

/// One journal line in events.jsonl.
struct JEvent: Codable, Equatable {
    enum Kind: String, Codable {
        case on        // connected; v = handshake ms
        case off       // stopped; a = reason
        case net       // network type change; a = from, b = to, v = pause ms (nil = none), r = why the tunnel moved by itself
        case rec       // reconnect / path recovery; v = pause ms
        case drop      // outage without a reconnect; v = ms
        case restart   // the previous extension instance ended without a clean stop; a = "log" if its log is there
        case fail      // could not connect; a = error
    }
    var t: UInt64
    var k: Kind
    var a: String?
    var b: String?
    var v: Double?
    /// Reason of a change the tunnel made itself (fallback to cellular / return), e.g. «нет ответа по Wi-Fi».
    var r: String?
    /// Provisional: written while the outage is still going on (after a minute, so a killed
    /// extension still leaves a row); the row written when it ends replaces it (`Journal.read`).
    var p: Bool?
}

enum Journal {
    /// 256 KB + one rotated file: thousands of events.
    static let cap: UInt64 = 256 << 10

    static func read(limit: Int = 500) -> [JEvent] {
        let base = Shared.url(Shared.journal)
        var out: [JEvent] = []
        for u in [base.appendingPathExtension("1"), base] {
            guard let s = try? String(contentsOf: u, encoding: .utf8) else { continue }
            for line in s.split(separator: "\n") {
                if let e = try? JSONDecoder().decode(JEvent.self, from: Data(line.utf8)) { out.append(e) }
            }
        }
        return Array(collapse(out).suffix(limit))
    }

    /// One row per outage. A row of an outage (drop / rec / net) replaces, in place, an earlier
    /// provisional row of the same outage (same start within 2 s), and repeated drop rows of one
    /// outage, which builds before this one wrote every 2 s once it passed a minute (phone log
    /// 2026-11-12: 280 rows «Обрыв 60 с … 10 мин», all stamped 16:42:18).
    static func collapse(_ ev: [JEvent]) -> [JEvent] {
        let outage: Set<JEvent.Kind> = [.drop, .rec, .net]
        var out: [JEvent] = []
        for e in ev {
            if outage.contains(e.k), let i = out.indices.last, outage.contains(out[i].k),
               (out[i].p == true || (out[i].k == .drop && e.k == .drop)),
               (e.t > out[i].t ? e.t - out[i].t : out[i].t - e.t) < 2000 {
                out[i] = e
                continue
            }
            out.append(e)
        }
        return out
    }
}

/// Latency point: wall-clock ms and RTT ms.
struct LPoint: Codable, Equatable {
    var t: UInt64
    var r: Float
    // nil in sessions written before gaps were recorded explicitly.
    var gap: Bool?
    static let freshMs: UInt64 = 5_000

    func age(at now: Date) -> UInt64 {
        let ms = UInt64(max(0, now.timeIntervalSince1970 * 1000))
        return ms > t ? ms - t : 0
    }

    func isFresh(at now: UInt64) -> Bool {
        now >= t && now - t < Self.freshMs
    }

    func startsSegment(after previous: UInt64) -> Bool {
        gap ?? (t > previous && t - previous > 10_000)
    }
}

/// A poll is not a measurement. Repeated RTT values are legitimate when the
/// underlying ACK timestamps differ. Never infer freshness from the value.
struct LatencyRecorder {
    private var stamp: UInt64 = 0
    private var generation: UInt64 = 0
    private var migrations: UInt64 = 0

    mutating func record(in session: inout Session, now: UInt64, generation: UInt64,
                         migrations: UInt64, stamp: UInt64, ageMs: UInt64, valueUs: UInt64) {
        guard stamp != 0, valueUs > 0, ageMs < LPoint.freshMs, now >= ageMs else { return }
        guard self.generation != generation || stamp > self.stamp else { return }
        let t = max(session.start, now - ageMs)
        var gap = self.generation != generation || self.migrations != migrations
        if let prev = session.pts.last {
            guard t > prev.t else { return }
            gap = gap || !prev.isFresh(at: t)
        }
        session.add(LPoint(t: t, r: Float(valueUs) / 1000, gap: gap))
        self.generation = generation
        self.migrations = migrations
        self.stamp = stamp
    }

    func current(in session: Session, now: UInt64, generation: UInt64, migrations: UInt64) -> LPoint? {
        guard self.generation == generation, self.migrations == migrations,
              let p = session.pts.last, p.isFresh(at: now) else { return nil }
        return p
    }
}

/// Network segment start: when, and the type label ("Wi-Fi", "LTE", "5G", ...).
struct NetMark: Codable, Equatable {
    var t: UInt64
    var n: String
}

struct Session: Codable, Equatable {
    var id: String
    var start: UInt64
    var last: UInt64
    var end: UInt64?
    /// Set when the next start found this session without a clean stop.
    var unclean: Bool?
    var profile: String
    var pts: [LPoint] = []
    var nets: [NetMark] = []
    var changes: Int = 0
    var drops: Int = 0
    var bytes: UInt64 = 0
    var connectMs: Double?

    static let maxPoints = 1200

    var startDate: Date { Date(timeIntervalSince1970: Double(start) / 1000) }
    var endOrLast: UInt64 { end ?? last }
    var durationMs: UInt64 { endOrLast > start ? endOrLast - start : 0 }

    /// Append a point; past `maxPoints` average neighbouring pairs (keeps the whole session's shape).
    mutating func add(_ p: LPoint) {
        pts.append(p)
        if pts.count > Self.maxPoints {
            var out: [LPoint] = []
            out.reserveCapacity(pts.count / 2 + 1)
            var i = 0
            while i + 1 < pts.count {
                let a = pts[i], b = pts[i + 1]
                // Do not average across an outage or join segments after decimation.
                let split = b.startsSegment(after: a.t)
                out.append(LPoint(t: b.t, r: split ? b.r : (a.r + b.r) / 2,
                                  gap: split ? true : a.gap))
                i += 2
            }
            if i < pts.count { out.append(pts[i]) }
            pts = out
        }
    }

    static func load(_ name: String) -> Session? {
        guard let d = try? Data(contentsOf: Shared.url(name)) else { return nil }
        return try? JSONDecoder().decode(Session.self, from: d)
    }

    func save(_ name: String) {
        if let d = try? JSONEncoder().encode(self) { try? d.write(to: Shared.url(name), options: .atomic) }
    }
}
