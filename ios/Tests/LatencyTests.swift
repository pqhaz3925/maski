// swiftc ios/Shared/{Shared,Journal}.swift ios/Tests/LatencyTests.swift -o /tmp/latency && /tmp/latency
import Foundation

@main
struct LatencyTests {
    static func main() throws {
        var session = Session(id: "test", start: 1000, last: 1000, profile: "lab")
        var recorder = LatencyRecorder()
        func poll(_ now: UInt64, _ stamp: UInt64, _ age: UInt64, gen: UInt64 = 1, moves: UInt64 = 0) {
            recorder.record(in: &session, now: now, generation: gen, migrations: moves,
                            stamp: stamp, ageMs: age, valueUs: 98667)
        }
        func current(_ now: UInt64, gen: UInt64 = 1, moves: UInt64 = 0) -> LPoint? {
            recorder.current(in: session, now: now, generation: gen, migrations: moves)
        }
        poll(1000, 0, 0)
        precondition(session.pts.isEmpty)
        // The same ACK shown 47 times on the phone. Wall-clock polling jitter
        // must not turn it into a new point. The sample predates the first poll.
        for n in 0..<47 {
            poll(1500 + UInt64(n * 1000), 42, 250 + UInt64(n * 1000))
        }
        precondition(session.pts.count == 1 && session.pts[0].t == 1250)
        precondition(current(6249)?.r == 98.667 && current(6250) == nil)
        precondition(current(48250) == nil)
        precondition(session.pts[0].age(at: Date(timeIntervalSince1970: 48.25)) == 47000)
        poll(48250, 43, 5000)
        precondition(session.pts.count == 1)
        // Same value from a new ACK is a valid new observation after the gap.
        poll(48500, 44, 75)
        precondition(session.pts.count == 2 && session.pts[1].gap == true)
        poll(49500, 45, 80)
        precondition(session.pts.count == 3 && session.pts[2].gap == false)
        precondition(current(49500, moves: 1) == nil && current(49500, gen: 2) == nil)
        poll(50500, 46, 60, moves: 1)
        precondition(session.pts.last?.gap == true)
        poll(51500, 1, 200, gen: 2)
        precondition(session.pts.last?.gap == true && current(51500, gen: 2) != nil)
        // Older files decode without gap metadata.
        let old = try JSONDecoder().decode(LPoint.self, from: Data(#"{"t":12345,"r":99}"#.utf8))
        precondition(old.startsSegment(after: 1000) && !old.startsSegment(after: 5000))
        var history = Session(id: "long", start: 0, last: 0, profile: "lab")
        history.add(LPoint(t: 1000, r: 99, gap: true))
        history.add(LPoint(t: 48000, r: 65, gap: true))
        for i in 2...Session.maxPoints {
            history.add(LPoint(t: 48000 + UInt64(i * 1000), r: 67, gap: false))
        }
        precondition(history.pts.count <= Session.maxPoints)
        precondition(history.pts.first?.r == 65 && history.pts.first?.gap == true)
        precondition(history.pts.last?.r == 67)
        print("Latency checks passed")
    }
}
