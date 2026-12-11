// Session latency for the Mac window (Mac-main-*: 280 pt, grid, network capsules) and the popover
// (Mac-B-*: 78 pt, no grid). Same model as the iOS chart (../../App/UI/LatencyChart.swift): line
// with a soft fill while live, grey for a past session, dashed rules at network changes, the line
// split where samples are missing, a round scale including short spikes.

import Charts
import SwiftUI

struct MacLatencyChart: View {
    var session: Session?
    var live: Bool
    var showCurrent: Bool
    var now: Date = Date()
    /// Window: 24 / 226, grid and capsules. Popover: 2 / 58, neither.
    var plotTop: CGFloat = 24
    var plotH: CGFloat = 226
    var full = true
    var lineWidth: CGFloat = 2.5

    private struct P: Identifiable { var id: Int; var t: Date; var r: Double; var seg: Int; var isolated: Bool }

    private static let hm: DateFormatter = {
        let f = DateFormatter(); f.locale = Locale(identifier: "ru_RU"); f.dateFormat = "HH:mm"; return f
    }()

    var height: CGFloat { plotTop + plotH + 18 }

    var body: some View {
        GeometryReader { g in
            let w = g.size.width
            let pw = full ? max(w - 40, 10) : max(w - 6, 10)
            let m = layout(pw)
            let yOf = { (v: Double) -> CGFloat in plotTop + plotH * (1 - CGFloat(min(v, m.top) / m.top)) }
            let xOf = { (d: Date) -> CGFloat in
                let span = m.t1.timeIntervalSince(m.t0)
                return span > 0 ? min(max(pw * CGFloat(d.timeIntervalSince(m.t0) / span), 0), pw) : 0
            }
            ZStack(alignment: .topLeading) {
                if full {
                    ForEach(m.grid, id: \.self) { v in
                        Rectangle().fill(Color.grid).frame(width: w, height: 1).offset(y: yOf(v))
                        Text("\(Int(v))").font(.system(size: 11)).foregroundStyle(Color.ink2)
                            .frame(width: w, alignment: .trailing).offset(y: yOf(v) - 17)
                    }
                }
                Rectangle().fill(Color.hair).frame(width: w, height: 1).offset(y: plotTop + plotH)

                if !m.pts.isEmpty {
                    Chart {
                        ForEach(m.pts) { p in
                            if p.isolated {
                                PointMark(x: .value("t", p.t), y: .value("ms", p.r))
                                    .symbolSize(12).foregroundStyle(live ? Color.accent : Color.greyLine)
                            }
                            if live {
                                AreaMark(x: .value("t", p.t), yStart: .value("0", 0), yEnd: .value("ms", min(p.r, m.top)), series: .value("s", p.seg))
                                    .foregroundStyle(Color.accent.opacity(0.10))
                            }
                            LineMark(x: .value("t", p.t), y: .value("ms", min(p.r, m.top)), series: .value("s", p.seg))
                                .foregroundStyle(live ? Color.accent : Color.greyLine)
                                .lineStyle(StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round))
                        }
                    }
                    .chartXScale(domain: m.t0...m.t1)
                    .chartYScale(domain: 0...m.top)
                    .chartXAxis(.hidden)
                    .chartYAxis(.hidden)
                    .chartLegend(.hidden)
                    .frame(width: pw, height: plotH)
                    .clipped()
                    .offset(y: plotTop)
                }

                ForEach(Array(m.changes.enumerated()), id: \.offset) { _, c in
                    let cx = xOf(Date(timeIntervalSince1970: Double(c.t) / 1000))
                    Path { p in p.move(to: CGPoint(x: cx, y: full ? plotTop : 2)); p.addLine(to: CGPoint(x: cx, y: plotTop + plotH)) }
                        .stroke(live ? Color.rule : Color.hair, style: StrokeStyle(lineWidth: 1, dash: [2, 3]))
                }
                if live {
                    if full {
                        ForEach(Array(m.chips.enumerated()), id: \.offset) { _, c in
                            Text(c.n).font(.system(size: 11, weight: .semibold)).foregroundStyle(Color.ink)
                                .padding(.horizontal, 8).frame(height: 18)
                                .background(Color.chip, in: Capsule())
                                .fixedSize()
                                .offset(x: c.x, y: 2)
                        }
                    }
                    if showCurrent, let last = m.pts.last {
                        let d: CGFloat = full ? 11 : 10
                        Circle().fill(Color.card).frame(width: d, height: d)
                            .overlay(Circle().fill(Color.accent).frame(width: d - 3, height: d - 3))
                            .offset(x: xOf(last.t) - d / 2, y: yOf(last.r) - d / 2)
                    }
                }
                ForEach(Array(m.ticks.enumerated()), id: \.offset) { _, tk in
                    Text(Self.hm.string(from: tk.t)).font(.system(size: 11)).foregroundStyle(Color.ink2).monospacedDigit()
                        .fixedSize()
                        .frame(width: 60, alignment: tk.align == 0 ? .leading : tk.align == 2 ? .trailing : .center)
                        .offset(x: tk.align == 0 ? 0 : tk.align == 2 ? w - 60 : xOf(tk.t) - 30, y: plotTop + plotH + 4)
                }
            }
            .frame(width: w, height: height, alignment: .topLeading)
        }
        .frame(height: height)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(live ? "Задержка за сеанс" : "Задержка прошлого сеанса")
    }

    private struct Model {
        var pts: [P] = []
        var t0 = Date(), t1 = Date()
        var top: Double = 120
        var grid: [Double] = [50, 100]
        var changes: [NetMark] = []
        var chips: [(n: String, x: CGFloat)] = []
        var ticks: [(t: Date, align: Int)] = []
    }

    private func layout(_ w: CGFloat) -> Model {
        var m = Model()
        guard let s = session else { return m }
        m.t0 = Date(timeIntervalSince1970: Double(s.start) / 1000)
        let newest = s.pts.last.map { Date(timeIntervalSince1970: Double($0.t) / 1000) } ?? m.t0
        m.t1 = live ? max(now, newest, m.t0.addingTimeInterval(60)) : Date(timeIntervalSince1970: Double(max(s.endOrLast, s.start + 60_000)) / 1000)
        var seg = 0, prev: UInt64 = 0
        for (i, p) in s.pts.enumerated() {
            let split = i == 0 || p.startsSegment(after: prev)
            if split { seg += 1 }
            let isolated = split && (i + 1 == s.pts.count || s.pts[i + 1].startsSegment(after: p.t))
            prev = p.t
            m.pts.append(P(id: i, t: Date(timeIntervalSince1970: Double(p.t) / 1000), r: Double(p.r), seg: seg, isolated: isolated))
        }
        let peak = m.pts.lazy.map(\.r).max() ?? 0
        let step = max(50, (peak / 100).rounded(.up) * 50)
        m.grid = [step, step * 2]
        m.top = step * 2 * (full ? 1.256 : 1.5)
        m.changes = Array(s.nets.dropFirst())
        let span = m.t1.timeIntervalSince(m.t0)
        let x = { (t: UInt64) -> CGFloat in span > 0 ? w * CGFloat((Double(t) / 1000 - m.t0.timeIntervalSince1970) / span) : 0 }
        var lastX: CGFloat = -100
        for (i, n) in s.nets.enumerated() {
            let cx = i == 0 ? 0 : min(x(n.t), w - 60)
            if cx - lastX < 64 && i > 0 { continue }
            m.chips.append((n.n, cx))
            lastX = cx
        }
        m.ticks = [(m.t0, 0)]
        if live {
            var lx: CGFloat = 0
            let maxTicks = full ? 6 : 1
            for c in m.changes where m.ticks.count <= maxTicks {
                let cx = x(c.t)
                let same = Self.hm.string(from: Date(timeIntervalSince1970: Double(c.t) / 1000)) == Self.hm.string(from: m.t1)
                if cx - lx >= 50 && w - cx >= 50 && !same { m.ticks.append((Date(timeIntervalSince1970: Double(c.t) / 1000), 1)); lx = cx }
            }
        }
        m.ticks.append((m.t1, 2))
        return m
    }
}
