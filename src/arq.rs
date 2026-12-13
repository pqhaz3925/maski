//! In-tunnel loss recovery ("arq"), negotiated per connection and off by default.
//!
//! The sender numbers every IP packet per flow bucket (hash of the inner 5-tuple) and quinn
//! sends again the datagrams whose QUIC packet it declared lost (vendored quinn-proto,
//! `TransportConfig::datagram_retransmit`). The receiver puts each bucket back in order: packets
//! after a hole wait until the hole is filled or a hold time (~1.5 RTT) runs out, so the inner
//! TCP sees neither the loss nor the reordering the retransmission causes. Buckets keep one
//! flow's hole from delaying the others.
//!
//! Retransmit budget (`--arq-retx-share`, default 5 %): resent bytes are at most that share of
//! the numbered bytes sent over ~4 RTTs; a loss over budget is not repaired, the hole times out
//! and the inner TCP sees it, as without arq. Without it a policer's drops were all repaired,
//! the inner TCP never slowed down and the wire loss went from 1.7 % to 19 % (upload test).
//! While most holes time out (over half, EWMA per hole) the receiver halves its hold time.
//!
//! Wire: an HTTP datagram with context id [`CTX`] instead of 0; its payload is
//! `bucket (1 byte) | sequence (24 bits, big endian) | IP packet`. Agreed with the request header
//! [`HEADER`]`: 1` (client) answered by the same header in the 200 response (server); without
//! both, datagrams stay context 0, byte for byte as before. Datagrams with context 0 are always
//! accepted (the server's held-packet flush, a packet too large to number).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;

/// Context id of a numbered IP packet (even: allocated by the client, used both ways).
pub const CTX: u64 = 2;
/// Bytes after the context id: bucket + 24-bit sequence.
pub const HDR: usize = 4;
pub const BUCKETS: usize = 256;
/// Request / response header that turns it on.
pub const HEADER: &str = "maski-arq";
const SEQ_MASK: u32 = 0x00ff_ffff;
const HALF: u32 = 0x0080_0000;
/// A packet this far ahead of the expected one is not waited for: the bucket starts over there.
const MAX_AHEAD: u32 = 2048;
/// Sequence numbers behind the expected one remembered per bucket, one bit each (delivered or
/// not): the duplicate check. A second copy (a retransmission after a spuriously declared loss)
/// comes about an RTT after the first, at most the retransmit age limit (`max_age`, 500 ms):
/// 16384 packets is 500 ms of a 370 Mbit/s flow of full-size packets (128 remembered packets, as
/// before, were 14 ms at 100 Mbit/s). 2 KiB per bucket in use.
const WIN: u32 = 16384;

/// Default retransmit budget (share of the numbered bytes sent).
pub const DEFAULT_RETX_SHARE: f32 = 0.05;
/// Share of recent holes given up by the hold timer above which the hold time is halved: the
/// budget is used up, most holes will not be filled, waiting for them only adds delay.
const GIVEUP_SHRINK: f32 = 0.5;

#[derive(Clone, Debug)]
pub struct ArqCfg {
    /// Retransmissions per datagram (quinn).
    pub tries: u8,
    /// A lost datagram is sent again only while younger than min(max_age, rtt_factor x SRTT).
    pub max_age: Duration,
    pub rtt_factor: f32,
    /// Payload bytes quinn's retransmit queue may hold.
    pub retx_queue: usize,
    /// Hold time = clamp(hold_mult x RTT + hold_add, hold_min, hold_max); `hold_fixed` overrides.
    pub hold_mult: f32,
    pub hold_add: Duration,
    pub hold_min: Duration,
    pub hold_max: Duration,
    pub hold_fixed: Option<Duration>,
    /// Bytes of packets the reorder buffer may hold (all buckets); above it a bucket is released
    /// as it is.
    pub buf_bytes: usize,
    /// Retransmit budget: resent bytes at most this share of the numbered bytes sent (window of
    /// ~4 RTTs, quinn `DatagramRetransmit::max_share`); 0 = no limit. Under a policer the
    /// retransmissions otherwise hide its drops from the inner TCP, which then pushes harder
    /// (upload test: wire loss 19 % instead of 1.7 %, 332 instead of 394 Mbit/s).
    pub retx_share: f32,
}

impl Default for ArqCfg {
    fn default() -> Self {
        Self { tries: 2, max_age: Duration::from_millis(500), rtt_factor: 4.0, retx_queue: 512 * 1024, hold_mult: 2.0,
            hold_add: Duration::from_millis(25), hold_min: Duration::from_millis(20), hold_max: Duration::from_millis(400),
            hold_fixed: None, buf_bytes: 4 * 1024 * 1024, retx_share: DEFAULT_RETX_SHARE }
    }
}

impl ArqCfg {
    pub fn hold(&self, rtt: Duration) -> Duration {
        self.hold_fixed.unwrap_or_else(|| (rtt.mul_f32(self.hold_mult) + self.hold_add).clamp(self.hold_min, self.hold_max))
    }

    /// quinn-proto's retransmit settings: only numbered datagrams are sent again.
    pub fn quinn(&self) -> quinn_proto::DatagramRetransmit {
        quinn_proto::DatagramRetransmit { max_tries: self.tries, max_age: self.max_age, rtt_factor: self.rtt_factor,
            max_queue: self.retx_queue, max_share: self.retx_share,
            select: std::sync::Arc::new(|d: &[u8]| crate::proto::parse_datagram(d).is_some_and(|(_, c, _)| c == CTX)) }
    }
}

/// Lab only: `MASKI_ARQ_ONE_BUCKET=1` puts every packet in bucket 0 (what the buckets buy).
fn one_bucket() -> bool {
    static ONE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONE.get_or_init(|| std::env::var("MASKI_ARQ_ONE_BUCKET").is_ok_and(|v| v == "1"))
}

/// Bucket of an IP packet: hash of protocol, addresses and (TCP/UDP, unfragmented) ports.
pub fn bucket(p: &[u8]) -> u8 {
    if one_bucket() {
        return 0;
    }
    let mut h: u32 = 0x811c_9dc5;
    let mut eat = |b: &[u8]| for &x in b { h = (h ^ x as u32).wrapping_mul(0x0100_0193); };
    match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => {
            let proto = p[9];
            eat(&[proto]);
            eat(&p[12..20]);
            let ihl = (p[0] & 0x0f) as usize * 4;
            let frag = u16::from_be_bytes([p[6], p[7]]) & 0x3fff;
            if (proto == 6 || proto == 17) && frag == 0 && p.len() >= ihl + 4 {
                eat(&p[ihl..ihl + 4]);
            }
        }
        Some(6) if p.len() >= 40 => {
            let nh = p[6];
            eat(&[nh]);
            eat(&p[8..40]);
            if (nh == 6 || nh == 17) && p.len() >= 44 {
                eat(&p[40..44]);
            }
        }
        _ => {}
    }
    (h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) as u8
}

/// Sender side: one counter per bucket. A new connection gets a new `Tx`.
pub struct Tx {
    seq: Vec<AtomicU32>,
}

impl Default for Tx {
    fn default() -> Self {
        Self { seq: (0..BUCKETS).map(|_| AtomicU32::new(0)).collect() }
    }
}

impl Tx {
    /// Write bucket + next sequence of `bucket` into `out` (4 bytes).
    pub fn stamp(&self, bucket: u8, out: &mut [u8]) {
        let s = self.seq[bucket as usize].fetch_add(1, Ordering::Relaxed) & SEQ_MASK;
        out[0] = bucket;
        out[1..4].copy_from_slice(&s.to_be_bytes()[1..]);
    }
}

pub fn parse(p: &[u8]) -> Option<(u8, u32)> {
    (p.len() >= HDR).then(|| (p[0], u32::from_be_bytes([0, p[1], p[2], p[3]])))
}

/// Counters for the STATS line, and a flush request from other tasks (a move of the client).
#[derive(Default, Debug)]
pub struct Shared {
    pub on: AtomicBool,
    /// Holes filled (by a retransmission or a late packet) while later packets waited.
    pub recovered: AtomicU64,
    /// Packets that arrived after their hole had been given up, delivered late.
    pub late: AtomicU64,
    /// Missing packets given up (hold time out, overflow, flush, a jump ahead).
    pub gaps: AtomicU64,
    pub dups: AtomicU64,
    pub overflows: AtomicU64,
    pub held_max: AtomicU64,
    /// Current hold time (ms).
    pub hold_ms: AtomicU64,
    /// Packets sent unnumbered (context 0) because the 4 bytes would not fit the path's
    /// datagram size.
    pub unnumbered: AtomicU64,
    pub flush: AtomicBool,
    pub wake: tokio::sync::Notify,
}

impl Shared {
    /// Whether a numbered datagram of `len` bytes (header included) fits; counts the misses.
    pub fn fits(&self, conn: &quinn::Connection, len: usize) -> bool {
        let ok = conn.max_datagram_size().is_some_and(|m| len <= m);
        if !ok {
            self.unnumbered.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    pub fn request_flush(&self) {
        if self.on.load(Ordering::Relaxed) {
            self.flush.store(true, Ordering::Release);
            self.wake.notify_one();
        }
    }

    /// `retx` = quinn's retransmitted datagrams (`ConnectionStats::datagram_retx`) and skipped.
    pub fn line(&self, c: &quinn::Connection) -> String {
        if !self.on.load(Ordering::Relaxed) {
            return "arq=off".into();
        }
        let s = c.stats();
        format!("arq retx={} retx_skip={} retx_budget={} recovered={} late={} gaps={} dups={} overflows={} held_max={} hold_ms={} unnumbered={}", s.datagram_retx,
            s.datagram_retx_skipped, s.datagram_retx_budget, self.recovered.load(Ordering::Relaxed), self.late.load(Ordering::Relaxed),
            self.gaps.load(Ordering::Relaxed), self.dups.load(Ordering::Relaxed), self.overflows.load(Ordering::Relaxed),
            self.held_max.load(Ordering::Relaxed), self.hold_ms.load(Ordering::Relaxed),
            self.unnumbered.load(Ordering::Relaxed))
    }
}

#[derive(Default)]
struct Bucket {
    init: bool,
    /// After a silence: the next packet ahead of `next` is taken as the new start (what is
    /// missing before it is not coming), one behind is checked against the delivered ones.
    resync: bool,
    next: u32,
    /// Slot i = sequence next + i; slot 0 is always empty (the hole) while anything is held.
    q: VecDeque<Option<(Bytes, Instant)>>,
    /// When the oldest packet still held arrived.
    since: Option<Instant>,
    /// Bit seq % WIN: seq was delivered, for the WIN sequence numbers behind `next` (each
    /// written when `next` passes it, cleared when its hole is given up or jumped over).
    ring: Option<Box<[u64; WIN as usize / 64]>>,
}

impl Bucket {
    fn mark(&mut self, s: u32) {
        let r = self.ring.get_or_insert_with(|| Box::new([0; WIN as usize / 64]));
        let i = (s % WIN) as usize;
        r[i / 64] |= 1 << (i % 64);
    }

    /// Not delivered: sequence numbers `from`, `from` + 1, ... (`n` of them).
    fn forget(&mut self, from: u32, n: u32) {
        let Some(r) = self.ring.as_mut() else { return };
        if n >= WIN {
            r.fill(0);
            return;
        }
        for s in from..from + n {
            let i = (s % WIN) as usize;
            r[i / 64] &= !(1 << (i % 64));
        }
    }

    /// `s` (behind `next`) was delivered; unknown (false) beyond the window.
    fn seen(&self, s: u32) -> bool {
        let k = self.next.wrapping_sub(s) & SEQ_MASK;
        let i = (s % WIN) as usize;
        k <= WIN && self.ring.as_ref().is_some_and(|r| r[i / 64] & (1 << (i % 64)) != 0)
    }

    /// Release the packets in order from slot 0 while present; returns bytes released.
    fn drain(&mut self, out: &mut Vec<Bytes>) -> usize {
        let mut n = 0;
        while let Some(Some(_)) = self.q.front() {
            let (p, _) = self.q.pop_front().unwrap().unwrap();
            let s = self.next;
            self.mark(s);
            self.next = (self.next + 1) & SEQ_MASK;
            n += p.len();
            out.push(p);
        }
        self.since = self.q.iter().flatten().map(|x| x.1).min();
        n
    }

    /// Give up the holes at the front (one run of them); returns (gaps, bytes released).
    fn skip(&mut self, out: &mut Vec<Bytes>) -> (u64, usize) {
        let mut g = 0;
        while let Some(None) = self.q.front() {
            self.q.pop_front();
            self.forget(self.next, 1);
            self.next = (self.next + 1) & SEQ_MASK;
            g += 1;
        }
        (g, self.drain(out))
    }

    fn release_all(&mut self, out: &mut Vec<Bytes>) -> (u64, usize) {
        let (mut g, mut n) = (0, 0);
        while !self.q.is_empty() {
            let (a, b) = self.skip(out);
            g += a;
            n += b;
        }
        self.since = None;
        (g, n)
    }
}

/// Receiver side: per-bucket reorder buffer. Owned by the connection's reader task.
pub struct Rx {
    cfg: ArqCfg,
    b: Vec<Bucket>,
    held: usize,
    hold: Duration,
    /// From the RTT (`ArqCfg::hold`).
    base: Duration,
    /// How long holes took to fill lately (a decaying maximum), raised when a packet arrives
    /// after its hole was given up. The hold time is at least 1.25 x this (up to `hold_max`).
    fill: Duration,
    fill_at: Option<Instant>,
    last_rx: Option<Instant>,
    /// Share of recent holes given up by the hold timer (vs filled), per hole, EWMA 1/64.
    giveup: f32,
}

impl Rx {
    pub fn new(cfg: ArqCfg) -> Self {
        let hold = cfg.hold(Duration::from_millis(100));
        Self { cfg, b: (0..BUCKETS).map(|_| Bucket::default()).collect(), held: 0, hold, base: hold, fill: Duration::ZERO, fill_at: None,
            last_rx: None, giveup: 0.0 }
    }

    pub fn set_rtt(&mut self, rtt: Duration) {
        self.base = self.cfg.hold(rtt);
        self.update_hold();
    }

    fn update_hold(&mut self) {
        self.hold = if self.cfg.hold_fixed.is_some() {
            self.base
        } else {
            let h = self.base.max(self.fill.mul_f32(1.25).min(self.cfg.hold_max));
            // Most holes time out (the sender's retransmit budget is used up, or the loss is
            // longer than a retransmission can cover): wait half as long for them.
            if self.giveup > GIVEUP_SHRINK { (h / 2).max(self.cfg.hold_min) } else { h }
        };
    }

    /// One hole's outcome: given up by the timer (`true`) or filled.
    fn hole_outcome(&mut self, given_up: bool, n: u64) {
        let was = self.giveup > GIVEUP_SHRINK;
        for _ in 0..n.min(64) {
            self.giveup += ((given_up as u8 as f32) - self.giveup) / 64.0;
        }
        if was != (self.giveup > GIVEUP_SHRINK) {
            self.update_hold();
        }
    }

    fn fill_sample(&mut self, now: Instant, d: Duration) {
        // Decaying maximum: the old estimate loses 1/10 of itself per second since the last sample.
        let dt = self.fill_at.map_or(Duration::ZERO, |t| now.saturating_duration_since(t)).as_secs_f32();
        self.fill_at = Some(now);
        self.fill = (self.fill.mul_f32((1.0 - dt / 10.0).max(0.0))).max(d).min(self.cfg.hold_max);
        self.update_hold();
    }

    pub fn hold(&self) -> Duration {
        self.hold
    }

    /// One numbered packet (`d` = the whole datagram, `off` = where the 4-byte header starts).
    pub fn push(&mut self, sh: &Shared, now: Instant, d: &Bytes, off: usize, out: &mut Vec<Bytes>) {
        let Some((bk, seq)) = parse(&d[off..]) else { return };
        let pkt = d.slice(off + HDR..);
        // Back after a silence longer than the hold time: what is missing from before it is not
        // coming (too old for a retransmission), so release everything and start each bucket
        // over at its next packet.
        if self.last_rx.is_some_and(|t| now.saturating_duration_since(t) > self.hold.max(Duration::from_millis(200))) {
            self.flush(sh, out);
            for b in &mut self.b {
                b.resync = b.init;
            }
        }
        self.last_rx = Some(now);
        let b = &mut self.b[bk as usize];
        if !b.init {
            b.init = true;
            b.next = seq;
        }
        let mut d = seq.wrapping_sub(b.next) & SEQ_MASK;
        // A late packet or duplicate from before the silence says nothing about the
        // new starting point. Only an in-order or forward sequence consumes resync.
        if b.resync && d < HALF {
            b.resync = false;
            if d > 0 {
                sh.gaps.fetch_add(d as u64, Ordering::Relaxed);
                b.forget(b.next, d);
                b.next = seq;
                d = 0;
            }
        }
        if d == 0 {
            let len = pkt.len();
            let mut waited = None;
            if b.q.is_empty() {
                b.q.push_back(Some((pkt, now)));
            } else {
                waited = b.since.map(|t| now.saturating_duration_since(t));
                b.q[0] = Some((pkt, now));
                sh.recovered.fetch_add(1, Ordering::Relaxed);
            }
            // `drain` also releases the new packet, which `held` never counted.
            let n = b.drain(out);
            self.held -= n - len;
            if let Some(w) = waited {
                self.hole_outcome(false, 1);
                self.fill_sample(now, w);
            }
        } else if d < HALF {
            if d >= MAX_AHEAD {
                // A jump (counted as one gap): release what waits and start over there.
                let (g, n) = b.release_all(out);
                self.held -= n;
                sh.gaps.fetch_add(g + 1, Ordering::Relaxed);
                b.forget(b.next, seq.wrapping_sub(b.next) & SEQ_MASK);
                b.next = (seq + 1) & SEQ_MASK;
                b.mark(seq);
                out.push(pkt);
                return;
            }
            let i = d as usize;
            if b.q.len() <= i {
                b.q.resize(i + 1, None);
            }
            if b.q[i].is_some() {
                sh.dups.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let len = pkt.len();
            b.q[i] = Some((pkt, now));
            b.since.get_or_insert(now);
            self.held += len;
            sh.held_max.fetch_max(self.held as u64, Ordering::Relaxed);
            if self.held > self.cfg.buf_bytes {
                sh.overflows.fetch_add(1, Ordering::Relaxed);
                let (g, n) = self.b[bk as usize].release_all(out);
                self.held -= n;
                sh.gaps.fetch_add(g, Ordering::Relaxed);
            }
        } else if b.seen(seq) {
            sh.dups.fetch_add(1, Ordering::Relaxed);
        } else {
            // Behind: its hole was given up already (or it is older than the duplicate memory).
            // The hold time was too short for it: wait longer next time. Beyond the window its bit
            // would stand for a newer sequence number.
            if b.next.wrapping_sub(seq) & SEQ_MASK <= WIN {
                b.mark(seq);
            }
            sh.late.fetch_add(1, Ordering::Relaxed);
            out.push(pkt);
            // While holes are mostly given up (hold halved on purpose), a late one does not
            // lengthen the wait.
            if self.giveup <= GIVEUP_SHRINK {
                let h = self.hold.mul_f32(1.25);
                self.fill_sample(now, h);
            }
        }
    }

    /// Earliest time a held packet's wait runs out.
    pub fn deadline(&self) -> Option<Instant> {
        if self.held == 0 {
            return None;
        }
        self.b.iter().filter_map(|b| b.since).min().map(|t| t + self.hold)
    }

    /// Give up the holes whose wait has run out.
    pub fn expire(&mut self, sh: &Shared, now: Instant, out: &mut Vec<Bytes>) {
        let hold = self.hold;
        sh.hold_ms.store(hold.as_millis() as u64, Ordering::Relaxed);
        let mut given = 0;
        for b in &mut self.b {
            while b.since.is_some_and(|t| t + hold <= now) {
                let (g, n) = b.skip(out);
                self.held -= n;
                given += g;
                sh.gaps.fetch_add(g, Ordering::Relaxed);
            }
        }
        if given > 0 {
            self.hole_outcome(true, given);
        }
    }

    /// Release everything held, in order per bucket (the path changed).
    pub fn flush(&mut self, sh: &Shared, out: &mut Vec<Bytes>) {
        for b in &mut self.b {
            if !b.q.is_empty() {
                let (g, _) = b.release_all(out);
                sh.gaps.fetch_add(g, Ordering::Relaxed);
            }
        }
        self.held = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dg(bk: u8, seq: u32, tag: u8) -> Bytes {
        let mut v = vec![0xffu8; 2];
        v.push(bk);
        v.extend_from_slice(&seq.to_be_bytes()[1..]);
        v.push(tag);
        Bytes::from(v)
    }

    fn tags(out: &[Bytes]) -> Vec<u8> {
        out.iter().map(|b| b[0]).collect()
    }

    #[test]
    fn reorders_and_expires() {
        let sh = Shared::default();
        let mut cfg = ArqCfg::default();
        cfg.hold_fixed = Some(Duration::from_millis(50));
        let mut rx = Rx::new(cfg);
        let t0 = Instant::now();
        let mut out = vec![];
        rx.push(&sh, t0, &dg(1, 10, 10), 2, &mut out);
        rx.push(&sh, t0, &dg(1, 12, 12), 2, &mut out);
        rx.push(&sh, t0, &dg(1, 13, 13), 2, &mut out);
        // another bucket is not held up
        rx.push(&sh, t0, &dg(2, 5, 50), 2, &mut out);
        assert_eq!(tags(&out), vec![10, 50]);
        assert_eq!(rx.deadline(), Some(t0 + Duration::from_millis(50)));
        rx.push(&sh, t0, &dg(1, 11, 11), 2, &mut out);
        assert_eq!(tags(&out), vec![10, 50, 11, 12, 13]);
        assert_eq!(sh.recovered.load(Ordering::Relaxed), 1);
        assert_eq!(rx.deadline(), None);
        // duplicate of a delivered one
        rx.push(&sh, t0, &dg(1, 12, 12), 2, &mut out);
        assert_eq!(sh.dups.load(Ordering::Relaxed), 1);
        // a hole that times out
        out.clear();
        rx.push(&sh, t0, &dg(1, 16, 16), 2, &mut out);
        rx.push(&sh, t0, &dg(1, 15, 15), 2, &mut out);
        assert!(out.is_empty());
        rx.expire(&sh, t0 + Duration::from_millis(49), &mut out);
        assert!(out.is_empty());
        rx.expire(&sh, t0 + Duration::from_millis(50), &mut out);
        assert_eq!(tags(&out), vec![15, 16]);
        assert_eq!(sh.gaps.load(Ordering::Relaxed), 1);
        // the given-up one arrives late: delivered once
        rx.push(&sh, t0 + Duration::from_millis(60), &dg(1, 14, 14), 2, &mut out);
        rx.push(&sh, t0 + Duration::from_millis(60), &dg(1, 14, 14), 2, &mut out);
        assert_eq!(tags(&out), vec![15, 16, 14]);
        assert_eq!(sh.late.load(Ordering::Relaxed), 1);
        assert_eq!(rx.held, 0);
    }

    #[test]
    fn wraps_jumps_and_silence() {
        let sh = Shared::default();
        let mut rx = Rx::new(ArqCfg::default());
        let t0 = Instant::now();
        let mut out = vec![];
        rx.push(&sh, t0, &dg(3, SEQ_MASK, 1), 2, &mut out);
        rx.push(&sh, t0, &dg(3, 0, 2), 2, &mut out);
        assert_eq!(tags(&out), vec![1, 2]);
        // far ahead: start over there
        rx.push(&sh, t0, &dg(3, 100_000, 3), 2, &mut out);
        assert_eq!(tags(&out), vec![1, 2, 3]);
        // hole, then a long silence: the next arrival releases the held one
        rx.push(&sh, t0, &dg(3, 100_002, 5), 2, &mut out);
        assert_eq!(tags(&out), vec![1, 2, 3]);
        rx.push(&sh, t0 + Duration::from_secs(3), &dg(3, 100_010, 9), 2, &mut out);
        assert_eq!(tags(&out), vec![1, 2, 3, 5, 9]);
        assert_eq!(rx.deadline(), None);
    }

    #[test]
    fn old_packets_do_not_consume_resync_after_silence() {
        let sh = Shared::default();
        let mut rx = Rx::new(ArqCfg::default());
        rx.set_rtt(Duration::from_millis(80));
        let t0 = Instant::now();
        let mut out = vec![];
        // Three buckets at the wrap boundary; all expect sequence 0 next.
        for bk in [0, 1, 2] {
            rx.push(&sh, t0, &dg(bk, SEQ_MASK, bk), 2, &mut out);
        }
        let t1 = t0 + Duration::from_millis(250);
        // Old path: a duplicate and a previously unseen late packet.
        rx.push(&sh, t1, &dg(0, SEQ_MASK, 3), 2, &mut out);
        rx.push(&sh, t1, &dg(1, SEQ_MASK - 1, 4), 2, &mut out);
        assert_eq!(tags(&out), vec![0, 1, 2, 4]);
        assert_eq!(sh.dups.load(Ordering::Relaxed), 1);
        assert_eq!(sh.late.load(Ordering::Relaxed), 1);

        // First fresh packet: skip the lost 0 in buckets 0 and 1; in-order in bucket 2.
        rx.push(&sh, t1, &dg(0, 1, 5), 2, &mut out);
        rx.push(&sh, t1, &dg(1, 1, 6), 2, &mut out);
        rx.push(&sh, t1, &dg(2, 0, 7), 2, &mut out);
        assert_eq!(tags(&out), vec![0, 1, 2, 4, 5, 6, 7]);
        assert_eq!(sh.gaps.load(Ordering::Relaxed), 2);
        assert_eq!(rx.deadline(), None);

        // Ordinary reordering must resume in all buckets, including the in-order case.
        for (bk, next) in [(0, 2), (1, 2), (2, 1)] {
            rx.push(&sh, t1, &dg(bk, next + 1, 9), 2, &mut out);
            assert_eq!(rx.deadline(), Some(t1 + rx.hold()));
            rx.push(&sh, t1, &dg(bk, next, 8), 2, &mut out);
        }
        assert_eq!(tags(&out), vec![0, 1, 2, 4, 5, 6, 7, 8, 9, 8, 9, 8, 9]);
        assert_eq!(sh.recovered.load(Ordering::Relaxed), 3);
        assert_eq!(rx.deadline(), None);
    }

    #[test]
    fn hold_adapts() {
        let sh = Shared::default();
        let mut rx = Rx::new(ArqCfg::default());
        rx.set_rtt(Duration::from_millis(80));
        let h0 = rx.hold();
        assert!((184..=185).contains(&h0.as_millis()));
        let t0 = Instant::now();
        let mut out = vec![];
        rx.push(&sh, t0, &dg(0, 0, 0), 2, &mut out);
        rx.push(&sh, t0, &dg(0, 2, 2), 2, &mut out);
        rx.expire(&sh, t0 + h0, &mut out);
        // the given-up one arrives late: the hold time grows, within hold_max
        rx.push(&sh, t0 + h0, &dg(0, 1, 1), 2, &mut out);
        assert!(rx.hold() > h0 && rx.hold() <= Duration::from_millis(400));
        // a hole filled after 190 ms keeps it at least 1.25 x the larger of that and the
        // decayed earlier estimate (231 ms after the late packet)
        rx.push(&sh, t0 + h0, &dg(0, 4, 4), 2, &mut out);
        rx.push(&sh, t0 + h0 + Duration::from_millis(190), &dg(0, 3, 3), 2, &mut out);
        assert!((280..=290).contains(&rx.hold().as_millis()), "{:?}", rx.hold());
        assert_eq!(tags(&out), vec![0, 2, 1, 3, 4]);
    }

    #[test]
    fn hold_halves_while_holes_time_out() {
        let sh = Shared::default();
        let mut rx = Rx::new(ArqCfg::default());
        rx.set_rtt(Duration::from_millis(80));
        let h0 = rx.hold();
        let mut t = Instant::now();
        let mut out = vec![];
        let mut s = 0;
        for _ in 0..80 {
            rx.push(&sh, t, &dg(0, s, 0), 2, &mut out);
            rx.push(&sh, t, &dg(0, s + 2, 0), 2, &mut out);
            t += rx.hold();
            rx.expire(&sh, t, &mut out);
            s += 3;
        }
        assert_eq!(rx.hold(), h0 / 2);
        // holes filled again: back to the full hold time
        for _ in 0..80 {
            rx.push(&sh, t, &dg(0, s, 0), 2, &mut out);
            rx.push(&sh, t, &dg(0, s + 2, 0), 2, &mut out);
            rx.push(&sh, t, &dg(0, s + 1, 0), 2, &mut out);
            s += 3;
        }
        assert_eq!(rx.hold(), h0);
    }

    #[test]
    fn overflow_releases() {
        let sh = Shared::default();
        let mut cfg = ArqCfg::default();
        cfg.buf_bytes = 3;
        let mut rx = Rx::new(cfg);
        let t0 = Instant::now();
        let mut out = vec![];
        rx.push(&sh, t0, &dg(0, 0, 0), 2, &mut out);
        for s in 2..6 {
            rx.push(&sh, t0, &dg(0, s, s as u8), 2, &mut out);
        }
        assert_eq!(tags(&out), vec![0, 2, 3, 4, 5]);
        assert_eq!(sh.overflows.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn dup_beyond_old_ring() {
        // A second copy (retransmission after a spuriously declared loss) arrives ~1 RTT after
        // the first: hundreds of packets later in a fast flow. It must not be delivered again.
        let sh = Shared::default();
        let mut cfg = ArqCfg::default();
        cfg.hold_fixed = Some(Duration::from_millis(50));
        let mut rx = Rx::new(cfg);
        let t0 = Instant::now();
        let mut out = vec![];
        for s in 0..1000 {
            rx.push(&sh, t0, &dg(4, s, 1), 2, &mut out);
        }
        rx.push(&sh, t0, &dg(4, 0, 2), 2, &mut out);
        rx.push(&sh, t0, &dg(4, 500, 2), 2, &mut out);
        assert_eq!(out.len(), 1000);
        assert_eq!((sh.dups.load(Ordering::Relaxed), sh.late.load(Ordering::Relaxed)), (2, 0));
        // a hole given up, its packet arriving 300 packets later: delivered once, late
        for s in 1001..1300 {
            rx.push(&sh, t0, &dg(4, s, 1), 2, &mut out);
        }
        rx.expire(&sh, t0 + Duration::from_millis(50), &mut out);
        assert_eq!(out.len(), 1299);
        rx.push(&sh, t0, &dg(4, 1000, 3), 2, &mut out);
        rx.push(&sh, t0, &dg(4, 1000, 3), 2, &mut out);
        assert_eq!(out.len(), 1300);
        assert_eq!((sh.dups.load(Ordering::Relaxed), sh.late.load(Ordering::Relaxed)), (3, 1));
        // a jump forgets what it jumped over: one behind the new start is late, not a duplicate
        rx.push(&sh, t0, &dg(4, 1300 + WIN - 5, 4), 2, &mut out);
        rx.push(&sh, t0, &dg(4, 1300 + WIN - 7, 5), 2, &mut out);
        assert_eq!(tags(&out[1300..]), vec![4, 5]);
        assert_eq!((sh.dups.load(Ordering::Relaxed), sh.late.load(Ordering::Relaxed)), (3, 2));
    }

    #[test]
    fn stamp_parse() {
        let tx = Tx::default();
        let mut h = [0u8; 4];
        tx.stamp(7, &mut h);
        tx.stamp(7, &mut h);
        assert_eq!(parse(&h), Some((7, 1)));
        let p = [0x45u8, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 80, 1, 2];
        assert_eq!(bucket(&p), bucket(&p));
    }
}
