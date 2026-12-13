//! CONNECT-IP client engine: QUIC on an interface-pinned UDP socket, extended CONNECT for an IP
//! tunnel, HTTP datagrams both ways. Packet I/O is pluggable: a TUN device (CLI, or the utun fd an
//! Apple Network Extension hands over) or a callback (the extension's `packetFlow`).
//!
//! Path recovery (when nothing has arrived for `dead_ms`):
//! - `migrate`: QUIC connection migration to a fresh UDP socket (short-header packets only).
//! - `reconnect`: a fresh socket, a fresh QUIC connection (a real Initial) and a new CONNECT-IP
//!   request carrying an ADDRESS_REQUEST for the address we already have; the TUN device and
//!   every inner flow stay as they are, the server re-points that address at the new connection.
//! - `hybrid`: migrate first, reconnect if still silent after another `dead_ms`.
//!
//! `start` returns a [`Handle`] once the first connection is up; everything after that (recovery,
//! network changes, stats, stop) goes through the handle.
//!
//! Fallback to another interface (`Handle::set_alternates`): when the pinned (preferred) interface
//! is dead and another usable one is known, the connection migrates to a socket on that one; it
//! returns once a probe handshake on the preferred interface succeeds (see `Client::detector`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use base64::Engine;
use bytes::{Buf, Bytes, BytesMut};
use h3::ext::Protocol;
use http::{Method, Request, StatusCode};

use crate::net::{self, KillableSocket, QuicTuning};
use crate::{arq, proto};

pub struct ClientOpts {
    pub server: SocketAddr,
    pub sni: String,
    /// Pin every outer socket to this interface; `Handle::network_changed` can replace it.
    pub interface: Option<String>,
    pub pin: String,
    pub user: String,
    pub pass: String,
    pub path: String,
    pub tuning: QuicTuning,
    /// Path-silence threshold for automatic recovery (0 = off).
    pub dead_ms: u64,
    pub stats_secs: u64,
    /// Block on the datagram send buffer instead of dropping the oldest datagram (TUN mode only).
    pub send_wait: bool,
    pub recover: String,
    pub attempt_ms: u64,
    pub remigrate_ms: u64,
    /// Give up on the first connection after this many attempts (each on a fresh socket); 0 = never
    /// (a slow or absent network is not a reason to stop: see `establish`).
    pub first_attempts: u32,
    /// When a migration socket sends the short throw-away datagram first (`net::PrimerMode`).
    pub primer: net::PrimerMode,
    /// Interfaces to fall back to when the pinned one is dead (`Handle::set_alternates`).
    pub alternates: Vec<String>,
    /// `migrate` mode: after this long with nothing received and moves done, also race fresh
    /// connections while the old one keeps its chance (`Client::race`; 0 = off).
    pub race_ms: u64,
}

/// Where packets from the server go.
#[derive(Clone)]
pub enum PacketOut {
    Tun(Arc<tun::AsyncDevice>),
    /// Called with a batch of IP packets (one call per burst that was ready at once).
    Callback(Arc<dyn Fn(&[&[u8]]) + Send + Sync>),
    /// As `Callback`, for a writer that counts what became of each packet itself, in
    /// `Handle::out_counters` (e.g. a thread doing the write syscalls later): handing a batch
    /// over counts nothing.
    Writer(Arc<dyn Fn(&[&[u8]]) + Send + Sync>),
}

/// Packets from the server leaving the client (STATS line: `wr`, `wrerr`, `errno`, `short`,
/// `wrdrop`): written in full, failed writes (last errno), short writes, and dropped before any
/// write was tried (a `PacketOut::Writer` whose queue was full).
#[derive(Default)]
pub struct OutCounters {
    pub ok: AtomicU64,
    pub err: AtomicU64,
    pub errno: AtomicU64,
    pub short: AtomicU64,
    pub drops: AtomicU64,
}

/// Bytes of headroom `Handle::send_buf` expects in front of the IP packet (datagram header).
pub const HEADROOM: usize = 8;
const BATCH: usize = 64;

/// One live QUIC connection carrying the CONNECT-IP session.
struct Active {
    ep: quinn::Endpoint,
    sock: Mutex<Arc<KillableSocket>>,
    conn: quinn::Connection,
    hdr: Vec<u8>,
    gen: u64,
    gate: net::TxGate,
    /// First accepted datagram after the last receive (ms; <= last_rx = none waiting).
    /// A delayed send on a replaced connection must not arm its successor's fast check.
    tx_wait: AtomicU64,
    /// arq agreed with the server: numbering of what we send, its header (quarter stream id +
    /// `arq::CTX`), and the receive side's counters / flush request.
    arq: Option<arq::Tx>,
    arq_hdr: Vec<u8>,
    arq_sh: Arc<arq::Shared>,
    /// Datagrams this connection's reader took from quinn (compared with quinn's received
    /// DATAGRAM frames: the difference is what quinn's receive queue still holds or dropped).
    rd: Arc<AtomicU64>,
    /// The tunnel address the server gave this connection; a later ADDRESS_ASSIGN changes it
    /// (see `open_session`). Held while it is applied, so applies happen in order.
    addr: Arc<Mutex<Ipv4Addr>>,
}

#[derive(Default)]
struct Counters {
    tx_pkts: AtomicU64,
    tx_bytes: AtomicU64,
    rx_pkts: AtomicU64,
    rx_bytes: AtomicU64,
    migrations: AtomicU64,
    reconnects: AtomicU64,
    too_large: AtomicU64,
    /// Handshake attempts that failed on the certificate pin (`tls::PIN_MISMATCH`).
    pin_mismatch: AtomicU64,
    dropped: AtomicU64,
    /// Refused by the send-queue gate (`net::TxGate`).
    queue_drops: AtomicU64,
    /// Moves to an alternate interface, returns to the preferred one, probes of the preferred one
    /// while on an alternate, and the failed ones among those probes.
    fallbacks: AtomicU64,
    returns: AtomicU64,
    probes: AtomicU64,
    probe_fails: AtomicU64,
    /// Reconnect races started while the old connection was kept (`Client::race`), and those
    /// abandoned because it came back.
    races: AtomicU64,
    race_aborts: AtomicU64,
    /// Packet accounting (docs/upload-loss.md). Up: IP packets offered to `send` (from the TUN or
    /// the FFI), refused because there was no connection, refused by quinn for another reason
    /// than size (connection lost, datagrams unsupported/disabled). Down: `OutCounters`.
    pkt_in: AtomicU64,
    no_conn: AtomicU64,
    send_err: AtomicU64,
    out: Arc<OutCounters>,
}

/// First wait before probing the preferred interface after a fallback; doubles after every failed
/// probe up to `PROBE_CAP_MS`, and the first wait doubles with every level (a return that died
/// again soon) up to `PROBE_MAX_MS`. Failed probes cost nothing on the alternate; it is the
/// levels that stop a bouncing Wi-Fi from pulling the connection back every few seconds.
const PROBE_FIRST_MS: u64 = 2000;
/// Was 15 s: a Wi-Fi that answered again waited up to that long for the next probe (measured on
/// the phone: returns 6-15 s after the black hole ended). A failed probe of a dead interface
/// costs one handshake attempt there, nothing on the alternate.
const PROBE_CAP_MS: u64 = 8000;
/// An OS path update (`set_alternates`) while on an alternate probes the preferred interface at
/// once, at most this often.
const PROBE_EARLY_MIN_MS: u64 = 2000;
const PROBE_MAX_MS: u64 = 60_000;
/// A probe is a QUIC handshake on a fresh socket on the preferred interface; it fails after this,
/// and when its RTT is above max(2 x the alternate's RTT + 150 ms, `PROBE_SLOW_MS`).
const PROBE_TIMEOUT_MS: u64 = 1500;
const PROBE_SLOW_MS: u64 = 400;
/// Silence within this long of a return to the preferred interface means it did not really work:
/// back to the alternate at once, one level up.
const RETURN_VERIFY_MS: u64 = 10_000;
/// The level drops back to 0 once the preferred interface has held this long after a return.
const LEVEL_RESET_MS: u64 = 60_000;

/// Fallback state (all times ms since the client's epoch).
#[derive(Default)]
struct Fb {
    /// On an alternate interface since; `None` = on the preferred one.
    since: Option<u64>,
    /// Bumped on every fallback / return / external change; a probe of an older episode is void.
    episode: u64,
    next_probe: u64,
    probe_gap: u64,
    probe_cap: u64,
    probing: bool,
    level: u32,
    returned_at: Option<u64>,
    /// When the last probe started.
    last_probe_at: u64,
}

struct Client {
    o: ClientOpts,
    cc: quinn::ClientConfig,
    /// Client configurations per `establish` level (their initial RTT differs, see `LEVELS`).
    ccs: Vec<quinn::ClientConfig>,
    /// A network change from the OS: a running `establish` starts over at level 0, now.
    kick: tokio::sync::Notify,
    /// Latest provider wake or late detector timer (ms). Silence across sleep is ambiguous.
    resume_at: AtomicU64,
    auth: String,
    epoch: Instant,
    last_rx: Arc<AtomicU64>,
    last_action: AtomicU64,
    bind: SocketAddr,
    interface: Mutex<Option<String>>,
    cur: Mutex<Option<Arc<Active>>>,
    out: Mutex<Option<PacketOut>>,
    addr: Mutex<Option<Ipv4Addr>>,
    recovering: AtomicBool,
    /// The running reconnect is a race next to a still-open connection: the detector keeps
    /// moving that one meanwhile.
    racing: AtomicBool,
    gen: AtomicU64,
    c: Counters,
    stopped: AtomicBool,
    /// Detector state reset request (network change): the next tick starts from scratch.
    reset: AtomicBool,
    /// Attempts and wall time the first connection took (`Handle::first_connect`).
    first: Mutex<(u32, u64)>,
    sock: Arc<net::SockStats>,
    /// The interface the OS reports as the path (`network_changed`); `interface` differs from it
    /// only while on an alternate.
    preferred: Mutex<Option<String>>,
    /// Other usable interfaces (from the OS; empty = no fallback).
    alternates: Mutex<Vec<String>>,
    fb: Mutex<Fb>,
    /// Test black holes per interface (mode, see `KillableSocket::hole`) and the sockets they
    /// apply to.
    holes: Mutex<Vec<(String, u8)>>,
    socks: Mutex<Vec<(String, Weak<KillableSocket>)>>,
    /// When the detector is due to wake next (ms), so `send` only wakes it when that is too late.
    wake_at: AtomicU64,
    /// Interface switches made by the client itself, as JSON (`Handle::set_event_sink`).
    on_event: Mutex<Option<Arc<dyn Fn(String) + Send + Sync>>>,
    /// The tunnel address changed (`Handle::set_addr_sink`).
    on_addr: Mutex<Option<Arc<dyn Fn(Ipv4Addr) + Send + Sync>>>,
    /// The server's resolver (`proto::DNS_HEADER`); None from a server that does not say.
    dns: Mutex<Option<Ipv4Addr>>,
    /// TEST: hold the ADDRESS_REQUEST back this many ms after the request headers (a request
    /// capsule lost and resent past the server's 300 ms wait).
    #[cfg(test)]
    test_req_delay: AtomicU64,
}

fn sock_str(s: &Arc<KillableSocket>) -> String {
    use quinn::AsyncUdpSocket;
    s.local_addr().map(|a| a.to_string()).unwrap_or_default()
}

/// Poll a future exactly once; `None` if it is not ready.
fn poll_once<F: std::future::Future>(f: F) -> Option<F::Output> {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => Some(v),
        std::task::Poll::Pending => None,
    }
}

impl Client {
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn new_socket(&self, primer: bool) -> Result<Arc<KillableSocket>> {
        let iface = self.interface.lock().unwrap().clone();
        self.socket_on(iface.as_deref(), primer, self.last_rx.clone(), self.o.tuning.sockbuf)
    }

    /// A socket pinned to `iface`, receive times into `rx`; a test black hole of `iface` applies
    /// to it (the primer, too, is then not sent). `primer`: a migration socket, which gets the
    /// primer as `ClientOpts::primer` says.
    fn socket_on(&self, iface: Option<&str>, primer: bool, rx: Arc<AtomicU64>, sockbuf: usize) -> Result<Arc<KillableSocket>> {
        // A server on this machine (a local relay / helper): the socket must not be pinned to a
        // physical interface, or loopback is unreachable.
        let iface = if self.o.server.ip().is_loopback() { None } else { iface };
        let hole = iface.and_then(|i| self.holes.lock().unwrap().iter().find(|h| h.0 == i).map(|h| h.1)).unwrap_or(0);
        let s = net::udp_socket(self.bind, iface, sockbuf)?;
        let mode = if primer && hole == 0 { self.o.primer } else { net::PrimerMode::Never };
        if mode == net::PrimerMode::Always {
            net::send_primer(&s, self.o.server);
        }
        let k = KillableSocket::new(s, rx, self.epoch, self.sock.clone())?;
        if mode == net::PrimerMode::Auto {
            k.guard_first_datagram();
        }
        if let Some(i) = iface {
            k.hole.store(hole, Ordering::Relaxed);
            let mut v = self.socks.lock().unwrap();
            v.retain(|x| x.1.strong_count() > 0);
            v.push((i.to_string(), Arc::downgrade(&k)));
        }
        Ok(k)
    }

    /// The tunnel address is `ip` from now on: the owner of the interface re-addresses it. Without
    /// that the OS keeps sending from the old address, which the server refuses as a foreign
    /// source, so even new flows fail.
    fn set_addr(&self, ip: Ipv4Addr, why: &str) {
        let old = self.addr.lock().unwrap().replace(ip);
        if old == Some(ip) {
            return;
        }
        tracing::warn!("tunnel address {old:?} -> {ip} ({why}): flows on the old address are lost");
        let f = self.on_addr.lock().unwrap().clone();
        if let Some(f) = f {
            f(ip);
        }
    }

    fn emit(&self, json: String) {
        let f = self.on_event.lock().unwrap().clone();
        if let Some(f) = f {
            f(json);
        }
    }

    fn reset_rate(&self) {
        if let Some(a) = self.active() {
            let Some(r) = a.gate.rate() else { return };
            r.reset.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Publish at the callback, before waking the detector. An ACK might be
    /// processed on a different thread before the detector next gets to run.
    fn resumed(&self) {
        let at = Instant::now();
        let ms = at.duration_since(self.epoch).as_millis() as u64;
        self.resume_at.fetch_max(ms, Ordering::Relaxed);
        if let Some(a) = self.active() {
            if let Some(r) = a.gate.rate() {
                r.resumed(at);
            }
        }
    }

    /// An alternate interface to fall back to now: only while on the preferred interface.
    fn alternate(&self) -> Option<String> {
        if self.fb.lock().unwrap().since.is_some() {
            return None;
        }
        let pref = self.preferred.lock().unwrap().clone()?;
        if self.interface.lock().unwrap().as_deref() != Some(pref.as_str()) {
            return None;
        }
        self.alternates.lock().unwrap().iter().find(|a| **a != pref).cloned()
    }

    /// Move to `alt` (the preferred interface is dead). `why`: silent | unreachable | failed_return.
    fn fallback(self: &Arc<Self>, alt: String, why: &str, silent: u64) {
        let now = self.now_ms();
        let from = self.interface.lock().unwrap().clone().unwrap_or_default();
        let (level, gap) = {
            let mut fb = self.fb.lock().unwrap();
            // A preferred interface that died again within LEVEL_RESET_MS of a return is bouncing
            // (the edge of Wi-Fi coverage: phone log 2026-11-11 15:08-15:12, four returns that each
            // held 10-100 s and cost a 1.3-2 s gap): one level up, so the next probe waits longer.
            let soon = fb.returned_at.is_some_and(|t| now.saturating_sub(t) <= LEVEL_RESET_MS);
            if fb.returned_at.is_some() && !soon {
                fb.level = 0;
            }
            if why == "failed_return" || soon {
                fb.level += 1;
            }
            fb.since = Some(now);
            fb.episode += 1;
            fb.probing = false;
            fb.probe_gap = (PROBE_FIRST_MS << fb.level.min(5)).min(PROBE_MAX_MS);
            fb.probe_cap = fb.probe_gap.max(PROBE_CAP_MS);
            fb.next_probe = now + fb.probe_gap;
            (fb.level, fb.probe_gap)
        };
        *self.interface.lock().unwrap() = Some(alt.clone());
        self.reset_rate();
        let n = self.c.fallbacks.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::info!("FALLBACK #{n} {from} -> {alt} ({why}, silent {silent} ms, level {level}, first probe in {gap} ms)");
        let r = if self.o.recover == "reconnect" {
            self.spawn_reconnect(format!("fallback to {alt}"));
            Ok(())
        } else {
            self.migrate(&format!("fallback to {alt}"))
        };
        if let Err(e) = r {
            tracing::warn!("fallback migrate failed: {e:#}");
        }
        self.emit(format!("{{\"from\":\"{from}\",\"to\":\"{alt}\",\"why\":\"{why}\",\"silent_ms\":{silent}}}"));
    }

    /// Back to the preferred interface (a probe there succeeded, or the alternate went away).
    fn return_to_preferred(self: &Arc<Self>, why: &str) {
        let Some(pref) = self.preferred.lock().unwrap().clone() else { return };
        let now = self.now_ms();
        let from = self.interface.lock().unwrap().clone().unwrap_or_default();
        let since = {
            let mut fb = self.fb.lock().unwrap();
            let s = fb.since.take();
            fb.episode += 1;
            fb.probing = false;
            fb.returned_at = Some(now);
            s
        };
        *self.interface.lock().unwrap() = Some(pref.clone());
        self.reset_rate();
        self.reset.store(true, Ordering::Release);
        let n = self.c.returns.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::info!("RETURN #{n} {from} -> {pref} ({why}) after {} ms on {from}", since.map_or(0, |s| now.saturating_sub(s)));
        if let Err(e) = self.migrate(&format!("return to {pref}")) {
            tracing::warn!("return migrate failed: {e:#}");
        }
        let silent = now.saturating_sub(self.last_rx.load(Ordering::Relaxed));
        self.emit(format!("{{\"from\":\"{from}\",\"to\":\"{pref}\",\"why\":\"{why}\",\"silent_ms\":{silent}}}"));
    }

    /// While on an alternate: start a probe of the preferred interface when it is due.
    fn fb_tick(self: &Arc<Self>, now: u64) -> Option<u64> {
        let pref = self.preferred.lock().unwrap().clone()?;
        let mut fb = self.fb.lock().unwrap();
        fb.since?;
        if fb.probing {
            return None;
        }
        if now < fb.next_probe {
            return Some(fb.next_probe);
        }
        fb.probing = true;
        fb.last_probe_at = now;
        let ep = fb.episode;
        drop(fb);
        let me = self.clone();
        tokio::spawn(async move { me.probe(pref, ep).await });
        None
    }

    /// A QUIC handshake on a fresh socket on `iface` (own receive clock, so it does not look like
    /// traffic of the tunnel). Success = the interface reaches the server both ways.
    async fn probe(self: Arc<Self>, iface: String, episode: u64) {
        let t0 = Instant::now();
        let n = self.c.probes.fetch_add(1, Ordering::Relaxed) + 1;
        let r: Result<Duration> = async {
            let sock = self.socket_on(Some(&iface), false, Arc::new(AtomicU64::new(0)), 256 * 1024)?;
            let ep = quinn::Endpoint::new_with_abstract_socket(net::endpoint_config(), None, sock, Arc::new(quinn::TokioRuntime))?;
            let conn = tokio::time::timeout(Duration::from_millis(PROBE_TIMEOUT_MS), ep.connect_with(self.cc.clone(), self.o.server, &self.o.sni)?)
                .await
                .map_err(|_| anyhow::anyhow!("timeout"))??;
            let rtt = conn.rtt();
            conn.close(0u32.into(), b"probe");
            // Let the CONNECTION_CLOSE go out, so the server does not keep it until its idle timeout.
            let _ = tokio::time::timeout(Duration::from_millis(100), ep.wait_idle()).await;
            // A handshake that completes is not enough: a much slower path than the alternate is
            // not worth returning to (measured through the modem: a 3G path with a 1.2 s handshake
            // RTT was accepted and died within a second).
            let alt = self.active().map_or(Duration::ZERO, |a| a.conn.rtt());
            let limit = (alt * 2 + Duration::from_millis(150)).max(Duration::from_millis(PROBE_SLOW_MS));
            if rtt > limit {
                bail!("too slow: rtt {rtt:?} > {limit:?} (alternate {alt:?})");
            }
            Ok(rtt)
        }
        .await;
        let now = self.now_ms();
        {
            let mut fb = self.fb.lock().unwrap();
            if fb.episode != episode || fb.since.is_none() {
                return;
            }
            fb.probing = false;
            if let Err(e) = &r {
                self.c.probe_fails.fetch_add(1, Ordering::Relaxed);
                fb.probe_gap = (fb.probe_gap * 2).min(fb.probe_cap);
                fb.next_probe = now + fb.probe_gap;
                tracing::info!("PROBE #{n} {iface}: failed after {:?} ({e:#}), next in {} ms", t0.elapsed(), fb.probe_gap);
                return;
            }
        }
        tracing::info!("PROBE #{n} {iface}: ok in {:?}, rtt {:?}", t0.elapsed(), r.as_ref().ok());
        self.return_to_preferred("probe");
    }

    fn active(&self) -> Option<Arc<Active>> {
        self.cur.lock().unwrap().clone()
    }

    /// Endpoint on `sock` + QUIC handshake with `cc` (one attempt of `establish`).
    async fn handshake(self: Arc<Self>, sock: Arc<KillableSocket>, cc: quinn::ClientConfig) -> Result<Hs> {
        let t0 = Instant::now();
        // The first datagram here is the Initial, kept under the DPI line by the DCID choice.
        let ep = quinn::Endpoint::new_with_abstract_socket(crate::net::endpoint_config(), None, sock.clone(),
            Arc::new(quinn::TokioRuntime))?;
        let conn = ep.connect_with(cc, self.o.server, &self.o.sni)?.await.context("QUIC handshake")?;
        Ok(Hs { ep, sock, conn, t0, t_quic: t0.elapsed() })
    }

    /// Sends failed with "unreachable" within the last 1.5 s: the OS has no path at all.
    fn unreachable_now(&self) -> bool {
        let t = self.sock.unreach_at.load(Ordering::Relaxed);
        t > 0 && self.now_ms().saturating_sub(t) < 1500
    }

    /// (spacing, life, at most in flight, client config) of `establish` level `l`.
    fn level_params(&self, l: usize, every0: Duration, life0: Duration) -> (Duration, Duration, usize, quinn::ClientConfig) {
        if l == 0 {
            return (every0, life0, LEVELS[0].2, self.ccs[0].clone());
        }
        let life = Duration::from_millis(LEVELS[l].1).max(life0);
        let cap = LEVELS[l].2;
        ((life / cap as u32).max(every0), life, cap, self.ccs[l].clone())
    }

    /// Connect: QUIC handshakes on fresh sockets, a new one every `attempt_ms`, each allowed to run
    /// `ATTEMPT_LIFE` x `attempt_ms` (at least 4 s); the first handshake that completes, and only that one, goes on
    /// to the CONNECT-IP request (`open_session`, its own time limit). The server re-assigns a user's
    /// address to the newest request and closes the older connection ("address taken over"), so two
    /// requests must never be in flight at once: while one is, handshakes that complete wait; if it
    /// fails, the next completed handshake (or the next to complete) gets its turn. What is left
    /// when one succeeds is dropped, and quinn closes those connections. `max_attempts`: give up
    /// after starting this many handshakes and seeing them all fail (None = never).
    ///
    /// Why both: with one attempt at a time a fixed 1 s allowance never got through a handshake
    /// plus request that needs more (RTT 500-700 ms in the lab; a weak cellular link on the phone,
    /// log 2026-11-11 14:58), and a growing allowance (`b16ba69`) left the attempt in flight when an
    /// outage ended waiting for quinn's Initial retransmission instead of starting fresh (~0.8 s
    /// slower in the lab at 60 ms RTT).
    ///
    /// Levels (`LEVELS`). The fast start above is level 0. While no handshake completes it goes up
    /// a level after 8, 30 and 90 s of trying: each attempt is allowed longer (8, 16, 32 s), fewer
    /// run at once and they start further apart, and their first Initial retransmission comes
    /// later (a larger initial RTT; a fresh attempt is the retransmission). Why: on a slow cellular
    /// link with a deep uplink buffer the level-0 race alone sends ~56 kbit/s of Initials (one
    /// new handshake a second, four in flight, each retransmitting at 1 and 3 s). A 32 kbit/s
    /// uplink then never drains: in the lab its buffer stayed at 9-10 s of delay for as long as the
    /// race ran, every handshake needed more than 4 s and none ever completed (phone log
    /// 2026-11-12 16:26: 98 attempts in 97 s, the server saw their packets 10-15 s late). An
    /// attempt that has heard anything from the server is allowed `HEARD_LIFE` whatever its level.
    /// `rtt_hint` (the RTT of the connection being replaced) starts it at level 1 or 2 on a path
    /// that was already that slow. Time with sends failing as "unreachable" does not count (the OS
    /// has no path: nothing is sent, nothing is learnt), and a network change from the OS
    /// (`kick`) starts over at level 0 at once.
    async fn establish(self: &Arc<Self>, want: Option<Ipv4Addr>, max_attempts: Option<u32>, what: &str,
        guard: Option<&Guard>, rtt_hint: Duration) -> Result<(Arc<Active>, Ipv4Addr, u32)> {
        let t0 = Instant::now();
        let mut check = tokio::time::interval(Duration::from_millis(100));
        let every0 = Duration::from_millis(self.o.attempt_ms.max(100));
        let life0 = (every0 * ATTEMPT_LIFE).max(Duration::from_millis(ATTEMPT_LIFE_MIN_MS));
        let mut set: tokio::task::JoinSet<(u32, Result<Hs>)> = tokio::task::JoinSet::new();
        let mut started: u32 = 0;
        let mut next_start = tokio::time::Instant::now();
        let mut ready: std::collections::VecDeque<(u32, Hs)> = Default::default();
        let mut floor = if rtt_hint >= Duration::from_millis(2000) { 2 } else if rtt_hint >= Duration::from_millis(700) { 1 } else { 0 };
        let mut clock = Duration::ZERO;
        let mut last_tick = Instant::now();
        let mut level = usize::MAX;
        let mut pin_warned = false;
        loop {
            if self.stopped.load(Ordering::Relaxed) {
                bail!("stopped");
            }
            if guard.is_some_and(|g| g.revived()) {
                return Err(self.race_lost(what, &mut ready, &mut set));
            }
            let now = Instant::now();
            if !self.unreachable_now() {
                clock += now - last_tick;
            }
            last_tick = now;
            let lv = floor.max(LEVELS.iter().rposition(|l| clock >= Duration::from_millis(l.0)).unwrap_or(0));
            if lv != level {
                let (every, life, cap, _) = self.level_params(lv, every0, life0);
                if level != usize::MAX || lv > 0 {
                    tracing::info!("{what}: level {lv}: a new attempt every {every:?}, each allowed {life:?}, at most {cap} at once \
                        ({:?} without a completed handshake{})", clock, if lv == floor && lv > 0 { format!(", rtt hint {rtt_hint:?}") } else { String::new() });
                }
                level = lv;
            }
            let (every, life, cap, cc) = self.level_params(level, every0, life0);
            // One request at a time: the oldest completed handshake first.
            if let Some((n, hs)) = ready.pop_front() {
                let rtt = hs.conn.rtt();
                // A race next to an open connection: a fresh handshake got through, so the path
                // works now; give the old connection one more move and a round trip or two to
                // answer before its address is taken over (the server re-points the address to
                // the newest request and closes the older connection).
                if let Some(g) = guard.filter(|g| g.old.conn.close_reason().is_none()) {
                    if let Err(e) = self.migrate("race: a fresh handshake got through, last chance for the old connection") {
                        tracing::warn!("migrate failed: {e:#}");
                    }
                    let wait = (rtt * 2 + Duration::from_millis(100)).clamp(Duration::from_millis(300), Duration::from_millis(3000));
                    let until = tokio::time::Instant::now() + wait;
                    while tokio::time::Instant::now() < until && !g.revived() && g.old.conn.close_reason().is_none() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    if g.revived() {
                        ready.push_front((n, hs));
                        return Err(self.race_lost(what, &mut ready, &mut set));
                    }
                }
                // The request needs about one RTT more than the handshake; on a slow link that
                // RTT is seconds (the old cap of 3 s cut requests short at 1 s RTT and above).
                let limit = request_limit(rtt, every0);
                let t_quic = hs.t_quic;
                let conn = hs.conn.clone();
                let mut sess = std::pin::pin!(tokio::time::timeout(limit, self.open_session(hs, want)));
                // Keep starting and collecting handshakes while the request runs.
                let r = loop {
                    let can_start = max_attempts.is_none_or(|m| started < m) && set.len() < cap;
                    tokio::select! {
                        r = &mut sess => break r,
                        _ = check.tick() => {}
                        _ = tokio::time::sleep_until(next_start), if can_start => {
                            started += 1;
                            next_start = tokio::time::Instant::now() + every;
                            self.start_attempt(&mut set, started, life, cc.clone());
                        }
                        Some(j) = set.join_next() => match j {
                            Ok((k, Ok(h))) => ready.push_back((k, h)),
                            Ok((k, Err(e))) => self.attempt_failed(what, k, &e, t0, &mut pin_warned),
                            Err(_) => {}
                        },
                    }
                };
                match r {
                    Ok(Ok((act, ip))) => {
                        tracing::info!("{what}: attempt {n} of {started} won (quic {t_quic:?}, rtt {rtt:?}, level {level}), {} more completed, {} in flight",
                            ready.len(), set.len());
                        // Dropping `ready` and `set` closes the rest (no request was sent on them).
                        for (_, h) in ready.drain(..) {
                            h.conn.close(0u32.into(), b"lost the race");
                        }
                        set.abort_all();
                        return Ok((act, ip, started));
                    }
                    Ok(Err(e)) => {
                        tracing::info!("{what} attempt {n}: request failed after {:?}: {e:#}", t0.elapsed());
                        // Refused by the server (wrong password, unknown user, ...): retrying cannot help.
                        if e.downcast_ref::<Refused>().is_some_and(|r| r.0.is_client_error()) {
                            for (_, h) in ready.drain(..) {
                                h.conn.close(0u32.into(), b"refused");
                            }
                            set.abort_all();
                            conn.close(0u32.into(), b"refused");
                            return Err(e);
                        }
                    }
                    Err(_) => tracing::info!("{what} attempt {n}: request timed out ({limit:?})"),
                }
                conn.close(0u32.into(), b"request failed");
                continue;
            }
            let can_start = max_attempts.is_none_or(|m| started < m);
            if !can_start && set.is_empty() {
                bail!("no connection after {started} attempts");
            }
            tokio::select! {
                _ = tokio::time::sleep_until(next_start), if can_start && set.len() < cap => {
                    started += 1;
                    next_start = tokio::time::Instant::now() + every;
                    self.start_attempt(&mut set, started, life, cc.clone());
                }
                Some(j) = set.join_next() => match j {
                    Ok((k, Ok(h))) => ready.push_back((k, h)),
                    Ok((k, Err(e))) => self.attempt_failed(what, k, &e, t0, &mut pin_warned),
                    Err(_) => {}
                },
                _ = check.tick() => {}
                _ = self.kick.notified() => {
                    // A different network: what the old one taught us does not apply.
                    if clock > Duration::ZERO || floor > 0 {
                        tracing::info!("{what}: network changed, back to level 0 after {clock:?}");
                    }
                    clock = Duration::ZERO;
                    floor = 0;
                    next_start = tokio::time::Instant::now();
                }
            }
        }
    }

    /// The old connection answered during a race: drop the fresh handshakes (no request was sent
    /// on them, so the server's address assignment is untouched).
    fn race_lost(&self, what: &str, ready: &mut std::collections::VecDeque<(u32, Hs)>,
        set: &mut tokio::task::JoinSet<(u32, Result<Hs>)>) -> anyhow::Error {
        for (_, h) in ready.drain(..) {
            h.conn.close(0u32.into(), b"old connection came back");
        }
        set.abort_all();
        self.c.race_aborts.fetch_add(1, Ordering::Relaxed);
        tracing::info!("{what}: the old connection answered again, race abandoned");
        anyhow::anyhow!("old connection came back")
    }

    /// A handshake attempt failed. A certificate that does not match the pin is retried like any
    /// other failure, at the pace of the levels (one attempt every 16 s after 90 s, see `LEVELS`),
    /// without end unless `max_attempts` is set: what answers may be a captive portal or a
    /// middlebox for a while, and the tunnel has to come back by itself once the real server is
    /// reachable again (the owner's call, 2026-11-29). Mismatches are counted; the first one of an
    /// `establish` is a warning, so a changed server certificate is not lost among the retries.
    fn attempt_failed(&self, what: &str, k: u32, e: &anyhow::Error, t0: Instant, pin_warned: &mut bool) {
        if matches!(e.downcast_ref::<quinn::ConnectionError>(),
            Some(quinn::ConnectionError::TransportError(err)) if err.reason.contains(crate::tls::PIN_MISMATCH)) {
            let count = self.c.pin_mismatch.fetch_add(1, Ordering::Relaxed) + 1;
            if !*pin_warned {
                *pin_warned = true;
                tracing::warn!(pin_mismatch = count, "{what} attempt {k}: the server certificate does not match the pin ({e:#})");
            } else {
                tracing::info!(pin_mismatch = count, "{what} attempt {k} failed after {:?}: {e:#}", t0.elapsed());
            }
            return;
        }
        tracing::info!("{what} attempt {k} failed after {:?}: {e:#}", t0.elapsed());
    }

    /// One handshake of `establish`, allowed `life`, or `HEARD_LIFE` once anything has arrived
    /// from the server on its socket (the handshake is under way, the path is only slow).
    fn start_attempt(self: &Arc<Self>, set: &mut tokio::task::JoinSet<(u32, Result<Hs>)>, n: u32, life: Duration,
        cc: quinn::ClientConfig) {
        let me = self.clone();
        set.spawn(async move {
            let t0 = tokio::time::Instant::now();
            let sock = match me.new_socket(false) {
                Ok(s) => s,
                Err(e) => return (n, Err(e)),
            };
            let hs = me.clone().handshake(sock.clone(), cc);
            let mut hs = std::pin::pin!(hs);
            let mut until = t0 + life;
            loop {
                tokio::select! {
                    r = &mut hs => return (n, r),
                    _ = tokio::time::sleep_until(until) => {
                        let heard = sock.own_rx.load(Ordering::Relaxed) > 0;
                        if heard && until < t0 + HEARD_LIFE {
                            until = t0 + HEARD_LIFE;
                            tracing::info!("attempt {n}: the server answered but the handshake is not done after {life:?}, allowing {HEARD_LIFE:?}");
                            continue;
                        }
                        return (n, Err(anyhow::anyhow!("handshake timed out ({:?}{})", until - t0, if heard { ", server heard" } else { "" })));
                    }
                }
            }
        });
    }

    /// CONNECT-IP on a connection whose handshake is done. `want` = the address to ask for.
    async fn open_session(self: &Arc<Self>, hs: Hs, want: Option<Ipv4Addr>) -> Result<(Arc<Active>, Ipv4Addr)> {
        let Hs { ep, sock, conn, t0, t_quic } = hs;
        let (mut driver, mut send_req) = h3::client::builder()
            .enable_extended_connect(true)
            .enable_datagram(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await?;
        tokio::spawn(async move {
            let e = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            tracing::debug!("h3 connection closed: {e}");
        });
        let uri = http::Uri::builder().scheme("https").authority(self.o.sni.as_str()).path_and_query(self.o.path.as_str()).build()?;
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .header("capsule-protocol", "?1")
            .header("authorization", &self.auth);
        if self.o.tuning.arq.is_some() {
            req = req.header(arq::HEADER, "1");
        }
        let req = req.extension(Protocol::CONNECT_IP).body(())?;
        let mut stream = send_req.send_request(req).await?;
        #[cfg(test)]
        {
            let ms = self.test_req_delay.load(Ordering::Relaxed);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
        }
        let ask = proto::Assigned { request_id: REQ_ID, ip: IpAddr::V4(want.unwrap_or(Ipv4Addr::UNSPECIFIED)), prefix: 32 };
        stream.send_data(Bytes::from(proto::address_request(&[ask]))).await?;
        let resp = stream.recv_response().await?;
        if resp.status() != StatusCode::OK {
            return Err(Refused(resp.status()).into());
        }
        if let Some(d) = server_dns(resp.headers()) {
            *self.dns.lock().unwrap() = Some(d);
        }
        let sid = stream.id().into_inner();
        let mut arq_hdr = proto::datagram_header(sid);
        arq_hdr.pop();
        proto::put_varint(&mut arq_hdr, arq::CTX);
        // The server answers the header only when it runs with arq too; the header + numbering
        // must fit the headroom in front of the packet.
        let arq_cfg = self.o.tuning.arq.clone().filter(|_| resp.headers().get(arq::HEADER).is_some_and(|v| v == "1")
            && arq_hdr.len() + arq::HDR <= HEADROOM);
        let arq_sh = Arc::new(arq::Shared::default());
        arq_sh.on.store(arq_cfg.is_some(), Ordering::Relaxed);
        let mut cr = proto::CapsuleReader::default();
        let mut got: Vec<(u64, Ipv4Addr)> = Vec::new();
        // An assign that is not the answer to our request (the server had not seen it within its
        // 300 ms wait) waits this long for that answer: a lost request capsule is resent one PTO
        // later, ~3 x RTT on a fresh connection (RFC 9002: rttvar = RTT/2 after the first
        // sample). An older server never answers late; then the unsolicited address it is.
        // (Within `establish`'s limit of 4 x RTT + 500 ms, of which the response took ~1 RTT.)
        let mut until: Option<tokio::time::Instant> = None;
        let addr = loop {
            if let Some(a) = pick_assign(&got, want, until.is_some_and(|u| tokio::time::Instant::now() >= u)) {
                break a;
            }
            let d = match until {
                Some(u) => match tokio::time::timeout_at(u, stream.recv_data()).await { Ok(r) => r?, Err(_) => continue },
                None => stream.recv_data().await?,
            };
            let Some(mut d) = d else { bail!("stream ended before ADDRESS_ASSIGN") };
            cr.push(&d.copy_to_bytes(d.remaining()));
            while let Some((t, p)) = cr.next() {
                log_capsule(t, &p);
                if t == proto::CAP_ADDRESS_ASSIGN {
                    for a in proto::parse_assign(&p).unwrap_or_default() {
                        if let IpAddr::V4(ip) = a.ip {
                            got.push((a.request_id, ip));
                        }
                    }
                }
            }
            if !got.is_empty() && until.is_none() {
                until = Some(tokio::time::Instant::now() + conn.rtt() * 3 + Duration::from_millis(100));
            }
        };
        let aaddr = Arc::new(Mutex::new(addr));
        let gen = self.gen.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::info!("CONNECTED gen={gen} via {} local {} quic {:?} total {:?} rtt {:?} maxdg {:?} addr {addr} arq={} adaptive_ack={}",
            conn.remote_address(), sock_str(&sock), t_quic, t0.elapsed(), conn.rtt(), conn.max_datagram_size(),
            arq_cfg.is_some(), cfg!(feature = "adaptive-ack"));
        // Keep the h3 request handle and stream alive for the life of the connection. An
        // ADDRESS_ASSIGN here is the server's late answer to our request (it moved the session
        // after we stopped waiting): this connection's address from now on.
        {
            let (c2, me, aaddr) = (conn.clone(), self.clone(), aaddr.clone());
            tokio::spawn(async move {
                let _keep = send_req;
                loop {
                    tokio::select! {
                        r = stream.recv_data() => match r {
                            Ok(Some(mut d)) => {
                                cr.push(&d.copy_to_bytes(d.remaining()));
                                while let Some((t, p)) = cr.next() {
                                    log_capsule(t, &p);
                                    let ip = (t == proto::CAP_ADDRESS_ASSIGN).then(|| proto::parse_assign(&p).unwrap_or_default()).unwrap_or_default()
                                        .iter().find_map(|a| match a.ip { IpAddr::V4(ip) => Some(ip), _ => None });
                                    if let Some(ip) = ip {
                                        // Under the lock: `reconnect` installs the connection under it too.
                                        let mut g = aaddr.lock().unwrap();
                                        *g = ip;
                                        if me.active().is_some_and(|a| a.gen == gen) {
                                            me.set_addr(ip, "late ADDRESS_ASSIGN");
                                        }
                                    }
                                }
                            }
                            _ => break,
                        },
                        _ = c2.closed() => return,
                    }
                }
                // A FIN or reset ends CONNECT-IP even when QUIC keepalives still work
                // (RFC 9484 §4.1). This client owns one tunnel per connection: retire
                // only this generation and let the normal detector handle reconnects.
                if c2.close_reason().is_none() {
                    tracing::info!("CONNECT-IP stream ended gen={gen}");
                    c2.close(0u32.into(), b"CONNECT-IP stream ended");
                }
            });
        }
        // Server -> packet output for this connection, in batches of what is ready at once.
        let rd = Arc::new(AtomicU64::new(0));
        {
            let (conn, me) = (conn.clone(), self.clone());
            let q = sid / 4;
            // The reverse direction's load for the rate controller's min RTT expiry.
            let rs = net::rate_shared(&conn);
            let rd = rd.clone();
            let sh = arq_sh.clone();
            let mut rx = arq_cfg.clone().map(arq::Rx::new);
            tokio::spawn(async move {
                let mut batch: Vec<Bytes> = Vec::with_capacity(BATCH);
                let mut pkts: Vec<Bytes> = Vec::with_capacity(BATCH);
                loop {
                    let dl = rx.as_ref().and_then(|r| r.deadline());
                    tokio::select! {
                        r = conn.read_datagram() => {
                            let Ok(d) = r else { break };
                            batch.push(d);
                        }
                        _ = tokio::time::sleep_until(dl.map_or_else(tokio::time::Instant::now, tokio::time::Instant::from_std)), if dl.is_some() => {}
                        _ = sh.wake.notified() => {}
                    }
                    while !batch.is_empty() && batch.len() < BATCH {
                        match poll_once(conn.read_datagram()) {
                            Some(Ok(d)) => batch.push(d),
                            _ => break,
                        }
                    }
                    rd.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    if let Some(r) = &rs {
                        r.rx_bytes.fetch_add(batch.iter().map(|d| d.len() as u64).sum(), Ordering::Relaxed);
                    }
                    let now = Instant::now();
                    if let Some(rx) = &mut rx {
                        rx.set_rtt(conn.rtt());
                        if sh.flush.swap(false, Ordering::AcqRel) {
                            rx.flush(&sh, &mut pkts);
                        }
                    }
                    for d in batch.drain(..) {
                        match proto::parse_datagram(&d) {
                            Some((dq, 0, off)) if dq == q => pkts.push(d.slice(off..)),
                            Some((dq, arq::CTX, off)) if dq == q && rx.is_some() => rx.as_mut().unwrap().push(&sh, now, &d, off, &mut pkts),
                            _ => tracing::debug!("foreign datagram"),
                        }
                    }
                    if let Some(rx) = &mut rx {
                        rx.expire(&sh, now, &mut pkts);
                    }
                    if !pkts.is_empty() {
                        me.deliver(&pkts).await;
                        pkts.clear();
                    }
                }
            });
        }
        let gate = net::TxGate::new(self.o.tuning.dgram_sndbuf, self.o.tuning.queue_ms).with_rate(net::rate_shared(&conn));
        let act = Arc::new(Active { ep, sock: Mutex::new(sock), conn, hdr: proto::datagram_header(sid), gen, gate, rd,
            tx_wait: AtomicU64::new(0), arq: arq_cfg.map(|_| arq::Tx::default()), arq_hdr, arq_sh, addr: aaddr });
        Ok((act, addr))
    }

    async fn deliver(&self, batch: &[Bytes]) {
        let out = self.out.lock().unwrap().clone();
        let pkts: Vec<&[u8]> = batch.iter().map(|b| &b[..]).collect();
        self.c.rx_pkts.fetch_add(pkts.len() as u64, Ordering::Relaxed);
        self.c.rx_bytes.fetch_add(pkts.iter().map(|p| p.len() as u64).sum(), Ordering::Relaxed);
        match out {
            Some(PacketOut::Tun(tun)) => {
                for p in pkts {
                    match tun.send(p).await {
                        Ok(n) if n >= p.len() => { self.c.out.ok.fetch_add(1, Ordering::Relaxed); }
                        Ok(_) => { self.c.out.short.fetch_add(1, Ordering::Relaxed); }
                        Err(e) => {
                            self.c.out.err.fetch_add(1, Ordering::Relaxed);
                            self.c.out.errno.store(e.raw_os_error().unwrap_or(-1) as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
            Some(PacketOut::Callback(f)) => {
                self.c.out.ok.fetch_add(pkts.len() as u64, Ordering::Relaxed);
                f(&pkts)
            }
            Some(PacketOut::Writer(f)) => f(&pkts),
            None => {
                self.c.dropped.fetch_add(pkts.len() as u64, Ordering::Relaxed);
            }
        }
    }

    fn migrate(&self, why: &str) -> Result<()> {
        let t0 = Instant::now();
        let a = self.active().context("not connected")?;
        let new = self.new_socket(true)?;
        let old = std::mem::replace(&mut *a.sock.lock().unwrap(), new.clone());
        // Late answers to the sockets this one replaces still count (net::PREV_KEEP).
        new.listen_also(&old);
        // quinn queues a PING on rebind, but it is congestion-controlled: after an outage the
        // stale in-flight bytes block it until a backed-off PTO (see net::MOVE_ALLOW_PKTS).
        if let Some(r) = a.gate.rate() {
            r.moved();
        }
        a.ep.rebind_abstract(new.clone())?;
        // What is still queued waited for a dead path, not behind a standing queue.
        a.gate.restart();
        // Whatever the reorder buffer waits for was lost on the old path: release it now.
        a.arq_sh.request_flush();
        // The old socket stays readable (quinn keeps polling it until the new one receives):
        // the server may still be answering on it, e.g. flushing held packets to the address it
        // learned just before this migration.
        self.last_action.store(self.now_ms(), Ordering::Relaxed);
        let n = self.c.migrations.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::info!("MIGRATE #{n} ({why}) gen={} {} -> {} in {:?}", a.gen, sock_str(&old), sock_str(&new), t0.elapsed());
        Ok(())
    }

    /// Start a reconnect unless one is already running.
    fn spawn_reconnect(self: &Arc<Self>, why: String) {
        if self.recovering.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = self.clone();
        let hint = self.active().map_or(Duration::ZERO, |a| a.conn.rtt());
        tokio::spawn(async move { me.reconnect(why, None, hint).await });
    }

    /// A reconnect race next to the current connection, which stays in use (and keeps being
    /// moved by the detector) until a new session is up; abandoned if it answers again first.
    ///
    /// Why: when the server restarts it has no state for the connection. Without the server's old
    /// keys (`tls::load_or_create_endpoint_keys`: an older server binary, a lost key file) it
    /// drops our packets without a word, which looks exactly like a dead radio path, so `migrate`
    /// re-hopped until the 30 s idle timeout (measured: traffic back 25.3 s after a 5 s restart).
    /// A plain outage must still end in a migration that keeps the server's session, held
    /// packets and all: so the request on a fresh connection is only sent while the old one has
    /// heard nothing since the race began, and only after one more move of it has gone
    /// unanswered (see `establish`).
    fn race(self: &Arc<Self>, why: String) {
        let Some(old) = self.active() else { return };
        if self.recovering.swap(true, Ordering::AcqRel) {
            return;
        }
        self.racing.store(true, Ordering::Release);
        let n = self.c.races.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::info!("RACE #{n} start ({why})");
        let hint = old.conn.rtt();
        let g = Guard::new(old);
        let me = self.clone();
        tokio::spawn(async move { me.reconnect(why, Some(g), hint).await });
    }

    /// Replace the connection (`establish`: racing handshakes, one request at a time).
    async fn reconnect(self: &Arc<Self>, why: String, guard: Option<Guard>, rtt_hint: Duration) {
        let t0 = Instant::now();
        let want = *self.addr.lock().unwrap();
        tracing::info!("RECONNECT start ({why})");
        match self.establish(want, None, "RECONNECT", guard.as_ref(), rtt_hint).await {
            Ok((act, _, attempts)) => {
                // The server may give another address (the one asked for is someone else's now, or
                // an older server missed the request): apply it before the session is used. Under
                // the connection's address lock, so a late ADDRESS_ASSIGN is applied after this.
                let g = act.addr.lock().unwrap();
                self.set_addr(*g, "reconnect");
                let old = std::mem::replace(&mut *self.cur.lock().unwrap(), Some(act.clone()));
                drop(g);
                if let Some(old) = old {
                    old.sock.lock().unwrap().dead.store(true, Ordering::Relaxed);
                    old.conn.close(0u32.into(), b"replaced");
                }
                let n = self.c.reconnects.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::info!("RECONNECT #{n} done gen={} after {attempts} attempt(s) in {:?}", act.gen, t0.elapsed());
            }
            Err(e) => tracing::info!("RECONNECT ended: {e:#}"),
        }
        self.last_action.store(self.now_ms(), Ordering::Relaxed);
        self.racing.store(false, Ordering::Release);
        self.recovering.store(false, Ordering::Release);
    }

    /// Only a datagram accepted by Quinn can start the fast "sent, nothing back" check.
    /// In particular, waiting for queue space is not time spent waiting for a reply.
    fn note_send(&self, a: &Active) {
        let previous = a.tx_wait.load(Ordering::Relaxed);
        let rx = self.last_rx.load(Ordering::Relaxed);
        if previous > rx {
            return;
        }
        let now = self.now_ms();
        // Keep the first deadline if another sender has already armed it.
        if now <= rx || a.tx_wait.compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed).is_err() {
            return;
        }
        if now + FAST_MIN_MS < self.wake_at.load(Ordering::Relaxed) {
            self.sock.wake.notify_one();
        }
    }

    fn send(&self, mut b: BytesMut, n: usize) {
        self.c.pkt_in.fetch_add(1, Ordering::Relaxed);
        let Some(a) = self.active() else {
            self.c.dropped.fetch_add(1, Ordering::Relaxed);
            self.c.no_conn.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // A packet that fits only without the 4-byte numbering goes unnumbered (context 0), as
        // without arq: never dropped for arq's sake.
        let arq_tx = a.arq.as_ref().filter(|_| a.arq_sh.fits(&a.conn, a.arq_hdr.len() + arq::HDR + n));
        let (hl, bk) = match arq_tx {
            Some(_) => {
                let hl = a.arq_hdr.len() + arq::HDR;
                b[HEADROOM - hl..HEADROOM - arq::HDR].copy_from_slice(&a.arq_hdr);
                (hl, arq::bucket(&b[HEADROOM..HEADROOM + n]))
            }
            None => {
                let hl = a.hdr.len();
                b[HEADROOM - hl..HEADROOM].copy_from_slice(&a.hdr);
                (hl, 0)
            }
        };
        b.truncate(HEADROOM + n);
        let _ = b.split_to(HEADROOM - hl);
        // arq: numbered only once the gate let it through (a refused packet leaves no hole).
        let make = move || {
            if let Some(tx) = arq_tx {
                tx.stamp(bk, &mut b[hl - arq::HDR..hl]);
            }
            b.freeze()
        };
        match a.gate.send_with(&a.conn, hl + n, make) {
            net::GateResult::Sent => {
                self.note_send(&a);
                self.c.tx_pkts.fetch_add(1, Ordering::Relaxed);
                self.c.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
            net::GateResult::Dropped => { self.c.queue_drops.fetch_add(1, Ordering::Relaxed); }
            net::GateResult::Err(quinn::SendDatagramError::TooLarge) => { self.c.too_large.fetch_add(1, Ordering::Relaxed); }
            net::GateResult::Err(e) => {
                self.c.dropped.fetch_add(1, Ordering::Relaxed);
                self.c.send_err.fetch_add(1, Ordering::Relaxed);
                tracing::debug!("send_datagram: {e}");
            }
        }
    }

    /// The path-silence detector: migrate / reconnect when nothing has arrived for dead_ms, and
    /// fall back to another interface when the pinned one is dead.
    ///
    /// While the path is healthy it sleeps until the silence deadline (at most 1 s, at least
    /// 20 ms) instead of polling every 20 ms (it still polls during a recovery): a 20 ms tick is 50
    /// wakeups a second on an idle phone (measured on iOS: ~72 interrupt wakeups/s with the screen
    /// locked). Waking early is harmless: the deadline only moves later as datagrams arrive. A
    /// socket reporting an unreachable interface, and the first datagram sent after a receive when
    /// the detector sleeps past the fast check, wake it early (`SockStats::wake`).
    ///
    /// Dead path, in this order:
    /// 1. Sends fail with an "unreachable" errno on the current socket (the interface lost its
    ///    address or route; seen as EADDRNOTAVAIL, then ENETUNREACH, when walking out of Wi-Fi
    ///    range) and an alternate is known: fall back at once; a new socket on the same interface
    ///    fails the same way.
    /// 2. Silence: nothing received for `dead_ms`, or (fast check, traffic flowing, and the socket
    ///    in use for at least `FAST_SETTLE_MS`) datagrams sent and nothing received for
    ///    `fast` = clamp(3 x srtt + 300 ms, 700 ms, dead_ms). First a
    ///    re-hop to a fresh socket on the same interface (that is what revives a flow the mobile
    ///    operator's NAT/DPI killed, and a socket stuck after the phone slept); if that brings
    ///    nothing within clamp(2 x srtt + 200 ms, 400 ms, 1 s), fall back. Within
    ///    `RETURN_VERIFY_MS` of a return the re-hop is skipped (the alternate worked just now).
    /// 3. On the alternate, the usual re-hops (each also probes the preferred interface at once:
    ///    the alternate itself is silent then); the preferred interface is probed with a QUIC
    ///    handshake on a fresh socket 2 s after the fallback, then at doubling gaps up to 15 s.
    ///    Each return that went silent within 10 s raises the level, which doubles the first
    ///    wait (and the cap) up to 60 s; the level drops to 0 after 60 s on the preferred
    ///    interface. The first probe that succeeds moves the connection back. A network change
    ///    from the OS ends it all.
    async fn detector(self: Arc<Self>) {
        const MIN_SLEEP: u64 = 20;
        const MAX_SLEEP: u64 = 1000;
        let mut next = MIN_SLEEP;
        // Consecutive recovery actions without anything received in between; the spacing
        // between them backs off dead_ms, 2*dead_ms, ... up to max(dead_ms, 1 s) so a long
        // radio outage does not churn a socket every dead_ms.
        let mut k: u32 = 0;
        // Restart the alternate-interface wait at most once per first move.
        // Repeated wake callbacks must not keep a failed socket alive forever.
        let mut fallback_resume = None;
        // After an outage the path that comes back first is often killed again by the
        // operator's NAT within a second; hop once more to a socket born after the radio
        // returned, `remigrate_ms` after traffic resumes (0 = off).
        let mut remigrate_at: Option<u64> = None;
        // No post-outage re-hop after a fallback: the alternate's radio was not out.
        let mut skip_rehop = false;
        let mut lates: u64 = 0;
        // One-way silence: the peer keeps sending (keepalives reach us, so `last_rx` stays fresh)
        // but nothing of ours is acknowledged. Mac 2026-11-26 01:45: only the path towards the test server
        // died, the server's PINGs kept arriving, and the connection sat dead for 55 s with no
        // action until the server's idle timeout. `ack_seen`: the controller's last ACK time as
        // last seen. By default compare frame counters across detector ticks. With
        // adaptive-ack the send and ACK can both be observed on the same tick.
        let mut elic_at_ack = 0;
        let mut ack_conn: u64 = 0;
        let mut ack_seen: u64 = 0;
        let mut unacked_since: Option<u64> = None;
        let mut last_resume = 0;
        while !self.stopped.load(Ordering::Relaxed) {
            let planned = self.now_ms() + next;
            self.wake_at.store(planned, Ordering::Relaxed);
            let by_timer = tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(next)) => true,
                _ = self.sock.wake.notified() => false,
            };
            next = MIN_SLEEP;
            // Woken well after the planned time: this thread did not run (the phone slept, its
            // timers were deferred). Nothing was sent meanwhile either (keepalives are timers
            // too), so the silence so far proves nothing about the path: measure it again from
            // now. Phone log 2026-11-12: 7 of the 44 fallbacks to LTE at home came on such a
            // wake ("path silent 2073-4175 ms" against a 1.5 s threshold), and the server saw
            // the phone itself fall silent at the same moments.
            let late = self.now_ms().saturating_sub(planned);
            if by_timer && late >= LATE_MS {
                self.resumed();
                lates += 1;
                if lates <= 3 || lates.is_power_of_two() {
                    tracing::info!("detector woke {late} ms late (#{lates}; device asleep?): silence counted from now");
                }
            }
            if self.reset.swap(false, Ordering::AcqRel) {
                k = 0;
                remigrate_at = None;
                skip_rehop = false;
            }
            // A race (`Client::race`) keeps the old connection: keep moving it meanwhile.
            if self.recovering.load(Ordering::Acquire) && !self.racing.load(Ordering::Acquire) {
                continue;
            }
            // A connection that is already closed (idle timeout after a long outage or a device
            // sleep, or closed by the server) cannot be migrated: replace it in every mode.
            let Some(a) = self.active() else { continue };
            if let Some(r) = a.conn.close_reason() {
                self.spawn_reconnect(format!("connection closed: {r}"));
                continue;
            }
            let now = self.now_ms();
            // Nothing received for the idle timeout: the server has dropped the connection, but
            // quinn here has not noticed yet (the device slept, its timers with it). Moves and
            // fallbacks on it are wasted: phone 2026-11-26, after sleeps of 53 and 79 s, 2 s on
            // Wi-Fi and back ("no answer on LTE") before quinn reported the close.
            let idle = self.o.tuning.idle_timeout_ms;
            let rx_age = now.saturating_sub(self.last_rx.load(Ordering::Relaxed));
            if idle > 0 && rx_age >= idle {
                self.spawn_reconnect(format!("nothing received for {rx_age} ms, past the idle timeout (device asleep?)"));
                continue;
            }
            let resume_at = self.resume_at.load(Ordering::Relaxed);
            if resume_at != last_resume {
                last_resume = resume_at;
                unacked_since = None;
                ack_conn = 0;
                if k == 1 {
                    fallback_resume.get_or_insert(resume_at);
                }
                // A re-hop scheduled for the first moments after recovery
                // no longer applies once the provider slept through it.
                if remigrate_at.is_some_and(|at| at <= resume_at) {
                    remigrate_at = None;
                }
            }
            let mut ack_progress = false;
            let srtt;
            let path_rtt;
            if let Some(r) = a.gate.rate() {
                let stats = a.conn.stats();
                let sent = stats.last_ack_eliciting_sent;
                srtt = stats.path.rtt.as_millis() as u64;
                path_rtt = if cfg!(feature = "adaptive-ack") {
                    (stats.conservative_rtt.as_millis() as u64).min(srtt + srtt / 2)
                } else {
                    srtt
                };
                let acked = r.last_ack_us.load(Ordering::Relaxed);
                ack_progress = a.gen != ack_conn || acked != ack_seen;
                if ack_progress {
                    ack_conn = a.gen;
                    ack_seen = acked;
                    unacked_since = None;
                }
                if cfg!(feature = "adaptive-ack") {
                    if unacked_since.is_none() {
                        unacked_since = sent.filter(|&t| net::mono_us(t) > acked)
                            .map(|t| t.saturating_duration_since(self.epoch).as_millis() as u64)
                            .filter(|&t| t > resume_at);
                    }
                } else {
                    let elic = stats.frame_tx.ping + stats.frame_tx.datagram + stats.frame_tx.stream;
                    if ack_progress {
                        elic_at_ack = elic;
                    } else if elic > elic_at_ack && unacked_since.is_none() {
                        unacked_since = Some(now);
                    }
                }
            } else {
                srtt = a.conn.rtt().as_millis() as u64;
                path_rtt = srtt;
            }
            let ack_silent = unacked_since.map_or(0, |t| now.saturating_sub(t));
            let last_rx_real = self.last_rx.load(Ordering::Relaxed);
            let last_rx = last_rx_real.max(resume_at);
            let last_act = self.last_action.load(Ordering::Relaxed);
            if last_rx_real > last_act && (ack_progress || unacked_since.is_none()) {
                if k > 0 && !skip_rehop && self.o.remigrate_ms > 0 && self.o.recover != "reconnect" {
                    remigrate_at = Some(now + self.o.remigrate_ms);
                }
                k = 0;
                skip_rehop = false;
            }
            if let Some(at) = remigrate_at {
                if now >= at {
                    remigrate_at = None;
                    if let Err(e) = self.migrate("post-outage re-hop") { tracing::warn!("migrate failed: {e:#}"); }
                    self.last_rx.store(now, Ordering::Relaxed);
                    continue;
                }
            }
            let probe_due = self.fb_tick(now);
            let rx_silent = now.saturating_sub(last_rx);
            // A path whose RTT is seconds is not silent for 1.5 s: scale the threshold with it.
            let dead = dead_after(self.o.dead_ms, path_rtt);
            // Our packets go unacknowledged for longer than the receive threshold (plus slack for the
            // peer's ACK delay): count it as silence even while the peer's packets keep arriving.
            let ack_dead = ack_dead_after(dead, path_rtt);
            let one_way = ack_silent > ack_dead && ack_silent > rx_silent;
            let silent = if one_way { ack_silent.max(dead + 1) } else { rx_silent };
            let fast = (3 * srtt + 300).clamp(FAST_MIN_MS, dead.max(FAST_MIN_MS));
            let tx_wait = a.tx_wait.load(Ordering::Relaxed);
            // A wake restarts the fast deadline for outstanding data. Only a real receive
            // clears the pending send, so a path lost during sleep still gets a fast check.
            let waiting_since = (tx_wait > last_rx_real).then_some(tx_wait.max(resume_at));
            let waiting = waiting_since.map_or(0, |t| now.saturating_sub(t));
            let unreach = a.sock.lock().unwrap().unreach_at.load(Ordering::Relaxed) > last_rx;
            let alt = self.alternate();
            // 1. The interface cannot reach anything: straight to the alternate.
            if unreach {
                if let Some(alt) = alt {
                    self.fallback(alt, "unreachable", silent);
                    k = k.max(1) + 1;
                    skip_rehop = true;
                    continue;
                }
            }
            let gap = rehop_gap(dead, k);
            let since_act = now.saturating_sub(last_act);
            // Moves have not helped for race_ms: maybe the server lost the connection (restart).
            if k >= 1 && self.o.race_ms > 0 && self.o.recover == "migrate" && silent >= self.o.race_ms
                && !self.recovering.load(Ordering::Acquire) {
                self.race(format!("path silent {silent} ms after {k} action(s)"));
            }
            // 2. The first action: silence past dead_ms, or past `fast` while sending.
            if k == 0 {
                // The fast check only on a settled socket: right after a move the RTT estimate is the
                // old path's and a new cellular flow can take a second to pass its first packets
                // (measured through the modem: a 700 ms fast check then re-hopped every 1.5 s).
                let settled = since_act >= FAST_SETTLE_MS;
                let is_dead = (silent > dead && since_act > gap) || (settled && waiting >= fast);
                if !is_dead {
                    let mut due = (last_rx + dead + 1).max(last_act + gap + 1);
                    if let Some(t) = waiting_since {
                        due = due.min((t + fast).max(last_act + FAST_SETTLE_MS));
                    }
                    if let Some(p) = probe_due {
                        due = due.min(p);
                    }
                    if let Some(t) = unacked_since {
                        due = due.min(t + ack_dead + 1);
                    }
                    if remigrate_at.is_none() {
                        next = due.saturating_sub(now).clamp(MIN_SLEEP, MAX_SLEEP);
                    }
                    continue;
                }
                let returned = self.fb.lock().unwrap().returned_at.is_some_and(|t| now.saturating_sub(t) < RETURN_VERIFY_MS);
                if let (true, Some(alt)) = (returned, alt.clone()) {
                    self.fallback(alt, "failed_return", silent);
                    k = 2;
                    skip_rehop = true;
                    continue;
                }
                let why = if one_way { format!("nothing acked for {ack_silent} ms (receiving, path {path_rtt}, srtt {srtt}, deadline {ack_dead}), action 1") }
                    else if silent > dead { format!("path silent {silent} ms, action 1") }
                    else { format!("sent {waiting} ms ago, nothing back (fast {fast} ms), action 1") };
                self.act(&why);
                k = 1;
                fallback_resume = None;
                continue;
            }
            // Still silent after a same-interface re-hop: fall back if there is somewhere to go.
            if k == 1 {
                if let Some(alt) = alt {
                    let wait = (2 * srtt + 200).clamp(400, 1000);
                    // Idle (no packet of the user's waiting, only keepalives): wait for
                    // `IDLE_FALLBACK_MS` of silence. Phone log 2026-11-12, at home on Wi-Fi: ~30 of 40
                    // fallbacks to LTE were silences of 1.9-2.3 s in both directions (the server
                    // heard nothing from the phone either), with the detector on time, some
                    // periodic (every 75 s at 02:27-02:34), each followed by a probe of Wi-Fi that
                    // worked 2 s later: the phone's own Wi-Fi pausing (power save, background
                    // scans), not a dead network. A fallback there costs an LTE wake-up and two
                    // switches and gains nothing. With traffic waiting it stays as it was.
                    let active = tx_wait > last_rx_real;
                    let observed = now.saturating_sub(last_act.max(fallback_resume.unwrap_or(0)));
                    if observed >= wait && (active || silent >= IDLE_FALLBACK_MS) {
                        self.fallback(alt, "silent", silent);
                        k = 2;
                        skip_rehop = true;
                    }
                    continue;
                }
            }
            if silent <= dead || since_act <= gap {
                continue;
            }
            // Silent on the alternate as well: try the preferred interface now rather than at
            // the next backoff step (a probe of a dead interface costs nothing).
            {
                let mut fb = self.fb.lock().unwrap();
                if fb.since.is_some() && !fb.probing && fb.next_probe > now {
                    fb.next_probe = now;
                }
            }
            self.act(&format!("path silent {silent} ms, action {}", k + 1));
            k += 1;
        }
    }

    /// One recovery action on the current interface, by `recover` mode (hybrid: migrate first).
    fn act(self: &Arc<Self>, why: &str) {
        let mode = self.o.recover.as_str();
        let first = !why.contains("action ") || why.ends_with("action 1");
        if mode == "migrate" || (mode == "hybrid" && first) {
            if let Err(e) = self.migrate(why) { tracing::warn!("migrate failed: {e:#}"); }
        } else {
            self.spawn_reconnect(why.to_string());
        }
    }
}

/// Lower bound of the one-way check (our packets unacknowledged while the peer's arrive), ms.
const ACK_DEAD_MIN_MS: u64 = 2000;
/// Lower bound of the fast dead-path check (datagrams sent, nothing received), ms.
const FAST_MIN_MS: u64 = 700;
/// Silence before a fallback to another interface when nothing of the user's is waiting, ms.
const IDLE_FALLBACK_MS: u64 = 3500;
/// The detector woke this much later than it meant to: the thread did not run meanwhile.
pub const LATE_MS: u64 = 400;
/// Upper bound of the RTT-scaled silence threshold and of the re-hop spacing, ms.
const DEAD_MAX_MS: u64 = 8000;

/// Silence threshold on a path with smoothed RTT `srtt` (ms): `dead_ms`, or 2 x srtt + 300 ms when
/// that is longer (keepalive answers of a 2 s RTT path arrive 2 s after the keepalive; a jump of
/// the RTT by a second leaves a second without anything), at most `DEAD_MAX_MS`.
fn dead_after(dead_ms: u64, srtt: u64) -> u64 {
    (2 * srtt + 300).clamp(dead_ms, DEAD_MAX_MS.max(dead_ms))
}

/// Allow extra time for ACKs only on slow paths. The cap bounds the additional
/// one-way allowance, never shortens the normal receive deadline.
fn ack_dead_after(dead: u64, path_rtt: u64) -> u64 {
    let floor = if cfg!(feature = "adaptive-ack") {
        (5 * path_rtt).clamp(ACK_DEAD_MIN_MS, 4000)
    } else {
        ACK_DEAD_MIN_MS
    };
    dead.max(floor)
}

/// Spacing of the recovery actions after the `k`-th without an answer: `dead` for the first three
/// (an operator's NAT that killed the flow, a radio re-attach: a new socket soon is what helps),
/// then doubling up to `DEAD_MAX_MS`. Was `dead_ms` for good: a move every 1.5 s through a
/// 97 s silence on the phone (66 moves), whose own packets kept the slow uplink's buffer full.
fn rehop_gap(dead: u64, k: u32) -> u64 {
    (dead << k.saturating_sub(2).min(6)).min(DEAD_MAX_MS.max(dead))
}
/// The fast check applies only this long after the last recovery action / move.
const FAST_SETTLE_MS: u64 = 5000;

/// Counters and path state of a running client.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub connected: bool,
    pub gen: u64,
    pub tx_pkts: u64,
    pub tx_bytes: u64,
    pub rx_pkts: u64,
    pub rx_bytes: u64,
    pub migrations: u64,
    pub reconnects: u64,
    /// Handshakes rejected by the local certificate-pin verifier.
    pub pin_mismatch: u64,
    pub too_large: u64,
    pub dropped: u64,
    pub rtt_us: u64,
    /// Last accepted QUIC RTT observation, independent of the smoothed path estimate.
    pub last_rtt_sample: Option<(Instant, Duration)>,
    pub path_mtu: u16,
    pub lost_pkts: u64,
    pub udp_tx_bytes: u64,
    pub udp_rx_bytes: u64,
    /// Milliseconds since anything arrived from the server.
    pub silent_ms: u64,
    /// QUIC packets sent on the current connection (denominator for `lost_pkts`).
    pub sent_pkts: u64,
    /// Outer UDP sends that failed with ENOBUFS (interface queue full; the packet is gone).
    pub sock_nobufs: u64,
    /// Other failed outer UDP sends (also gone).
    pub sock_errors: u64,
    /// Outer UDP sends that found the socket not writable (quinn keeps the packet and waits).
    pub sock_blocked: u64,
    /// Packets refused because the send queue was older than its target (`net::TxGate`).
    pub queue_drops: u64,
    /// Rate controller: delivery-rate estimate (bit/s) and window (bytes); 0 with other controllers.
    pub bw_bps: u64,
    pub cwnd: u64,
    /// Fallbacks to an alternate interface, returns to the preferred one, probes (failed ones).
    pub fallbacks: u64,
    pub returns: u64,
    pub probes: u64,
    pub probe_fails: u64,
    /// Currently on an alternate interface.
    pub on_alternate: bool,
    /// Packet accounting (docs/upload-loss.md): IP packets offered for sending; datagrams that
    /// found quinn's send queue full; accepted datagrams quinn dropped from its queue unsent
    /// (current connection).
    pub pkts_in: u64,
    pub queue_full: u64,
    pub queue_silent: u64,
}

/// Control surface of a running client. Cheap to clone; all methods are thread-safe. Methods that
/// spawn work (`network_changed`, `reconnect`) must be called from inside the client's runtime or
/// through `Handle::spawn_on`.
#[derive(Clone)]
pub struct Handle {
    c: Arc<Client>,
    rt: tokio::runtime::Handle,
}

impl Handle {
    /// The inner (tunnel) address the server assigned.
    pub fn addr(&self) -> Ipv4Addr {
        self.c.addr.lock().unwrap().expect("connected")
    }

    /// The server's resolver, when the server named it (`proto::DNS_HEADER`).
    pub fn dns(&self) -> Option<Ipv4Addr> {
        *self.c.dns.lock().unwrap()
    }

    /// Largest IP packet that currently fits in one datagram.
    pub fn max_packet(&self) -> Option<usize> {
        let a = self.c.active()?;
        let hl = if a.arq.is_some() { a.arq_hdr.len() + arq::HDR } else { a.hdr.len() };
        Some(a.conn.max_datagram_size()?.saturating_sub(hl))
    }

    /// How many attempts (each on a fresh socket) the first connection needed, and its time in ms.
    pub fn first_connect(&self) -> (u32, u64) {
        *self.c.first.lock().unwrap()
    }

    /// The down counters, for a `PacketOut::Writer` to count its writes in.
    pub fn out_counters(&self) -> Arc<OutCounters> {
        self.c.c.out.clone()
    }

    pub fn set_output(&self, out: Option<PacketOut>) {
        *self.c.out.lock().unwrap() = out;
    }

    /// Send one IP packet to the server (copies it once into a datagram buffer).
    pub fn send_packet(&self, pkt: &[u8]) {
        let mut b = BytesMut::with_capacity(HEADROOM + pkt.len());
        b.resize(HEADROOM, 0);
        b.extend_from_slice(pkt);
        self.c.send(b, pkt.len());
    }

    /// Send an IP packet of `n` bytes that sits at `b[HEADROOM..HEADROOM + n]` (no copy).
    pub fn send_buf(&self, b: BytesMut, n: usize) {
        self.c.send(b, n);
    }

    /// The client was stopped (`maski_stop`).
    pub fn is_stopped(&self) -> bool {
        self.c.stopped.load(Ordering::Relaxed)
    }

    /// Wait for room in the datagram send buffer, then send (TUN mode, `--send-wait`). With arq
    /// the packet is numbered as in `send` (it was always context 0 here, so `--send-wait` quietly
    /// turned the upload's loss recovery off); nothing here drops it after the number is taken.
    pub async fn send_buf_wait(&self, mut b: BytesMut, n: usize) {
        let Some(a) = self.c.active() else { return };
        let arq_tx = a.arq.as_ref().filter(|_| a.arq_sh.fits(&a.conn, a.arq_hdr.len() + arq::HDR + n));
        let hl = match arq_tx {
            Some(tx) => {
                let hl = a.arq_hdr.len() + arq::HDR;
                b[HEADROOM - hl..HEADROOM - arq::HDR].copy_from_slice(&a.arq_hdr);
                let bk = arq::bucket(&b[HEADROOM..HEADROOM + n]);
                tx.stamp(bk, &mut b[HEADROOM - arq::HDR..HEADROOM]);
                hl
            }
            None => {
                let hl = a.hdr.len();
                b[HEADROOM - hl..HEADROOM].copy_from_slice(&a.hdr);
                hl
            }
        };
        b.truncate(HEADROOM + n);
        let _ = b.split_to(HEADROOM - hl);
        if a.conn.send_datagram_wait(b.freeze()).await.is_ok() {
            self.c.note_send(&a);
            self.c.c.tx_pkts.fetch_add(1, Ordering::Relaxed);
            self.c.c.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    }

    pub fn send_wait(&self) -> bool {
        self.c.o.send_wait
    }

    /// The OS woke the tunnel provider. Give the existing path a fresh observation window.
    pub fn provider_woke(&self) {
        self.c.resumed();
        self.c.sock.wake.notify_one();
    }

    /// Move the connection to a fresh socket now (optionally pinned to a new interface) and
    /// restart the path detector, as after any other recovery action. `interface`: `Some("")`
    /// unpins, `None` keeps the current pin.
    pub fn network_changed(&self, interface: Option<&str>) {
        // The OS's choice wins over a fallback of ours. If it moved to where we already are
        // (e.g. cellular after we fell back to it), stay on the working socket.
        let ended = {
            let mut fb = self.c.fb.lock().unwrap();
            let on_alt = fb.since.take().is_some();
            if on_alt {
                fb.episode += 1;
                fb.probing = false;
            }
            on_alt
        };
        if let Some(i) = interface {
            let new = if i.is_empty() { None } else { Some(i.to_string()) };
            *self.c.preferred.lock().unwrap() = new.clone();
            if ended && new.is_some() && *self.c.interface.lock().unwrap() == new {
                tracing::info!("network changed to {i}: already there (fallback), staying on the current socket");
                self.c.reset.store(true, Ordering::Release);
                return;
            }
            *self.c.interface.lock().unwrap() = new;
        } else if ended {
            let p = self.c.preferred.lock().unwrap().clone();
            *self.c.interface.lock().unwrap() = p;
        }
        self.c.reset.store(true, Ordering::Release);
        // A reconnect in progress, or the first connect (no connection yet), starts over at once
        // on the new network (`establish`): each attempt binds `interface` as it starts.
        let connected = self.c.active().is_some();
        if self.c.recovering.load(Ordering::Acquire) || !connected {
            self.c.kick.notify_one();
        }
        if !connected {
            return;
        }
        // A different network: the old min RTT and rate say nothing about the new path.
        self.c.reset_rate();
        let c = self.c.clone();
        let _g = self.rt.enter();
        if let Err(e) = c.migrate("network changed") {
            tracing::warn!("migrate failed: {e:#}");
        }
    }

    /// Other usable interfaces (the OS's view; empty = no fallback). While on an alternate that is
    /// no longer listed, go back to the preferred interface.
    pub fn set_alternates(&self, list: &[String]) {
        let list: Vec<String> = list.iter().filter(|s| !s.is_empty()).cloned().collect();
        tracing::info!("alternates {list:?}");
        *self.c.alternates.lock().unwrap() = list.clone();
        let gone = {
            let mut fb = self.c.fb.lock().unwrap();
            let gone = fb.since.is_some() && !self.c.interface.lock().unwrap().as_ref().is_some_and(|i| list.contains(i));
            // The OS saw some path change while we are on an alternate: the preferred interface may
            // work again, probe it now rather than at the next step of the schedule.
            let now = self.c.now_ms();
            if !gone && fb.since.is_some() && !fb.probing && fb.next_probe > now
                && now.saturating_sub(fb.last_probe_at) >= PROBE_EARLY_MIN_MS {
                fb.next_probe = now;
                self.c.sock.wake.notify_one();
                tracing::info!("path update while on an alternate: probing the preferred interface now");
            }
            gone
        };
        if gone {
            let _g = self.rt.enter();
            self.c.return_to_preferred("alt_gone");
        }
    }

    /// Interface switches the client makes itself (fallback / return) as one JSON object each:
    /// {"from","to","why","silent_ms"}; `why` = unreachable | silent | failed_return | probe | alt_gone.
    pub fn set_event_sink(&self, f: Option<Arc<dyn Fn(String) + Send + Sync>>) {
        *self.c.on_event.lock().unwrap() = f;
    }

    /// The tunnel address changed (the server assigned another one on a reconnect): the owner of
    /// the interface gives it the new address. Called on the client's runtime; must not block long.
    pub fn set_addr_sink(&self, f: Option<Arc<dyn Fn(Ipv4Addr) + Send + Sync>>) {
        *self.c.on_addr.lock().unwrap() = f;
    }

    /// Interfaces the outer sockets made so far were pinned to (unit tests).
    #[cfg(all(test, feature = "ffi", target_os = "macos"))]
    pub(crate) fn sock_ifaces(&self) -> Vec<String> {
        self.c.socks.lock().unwrap().iter().map(|s| s.0.clone()).collect()
    }

    /// TEST HOOK: black-hole `interface` (None = the current pin) for every socket on it, present
    /// and future (probes included), to simulate "Wi-Fi associated but dead". mode 0 off, 1 drop
    /// everything silently, 2 sends fail as unreachable.
    pub fn test_blackhole(&self, interface: Option<&str>, mode: u8) {
        let Some(i) = interface.map(str::to_string).or_else(|| self.c.interface.lock().unwrap().clone()) else { return };
        {
            let mut h = self.c.holes.lock().unwrap();
            h.retain(|x| x.0 != i);
            if mode != 0 {
                h.push((i.clone(), mode));
            }
        }
        let mut n = 0;
        for (si, w) in self.c.socks.lock().unwrap().iter() {
            if *si == i {
                if let Some(k) = w.upgrade() {
                    k.hole.store(mode, Ordering::Relaxed);
                    n += 1;
                }
            }
        }
        tracing::info!("TEST blackhole {i} mode {mode} ({n} live sockets)");
    }

    pub fn migrate(&self, why: &str) {
        let _g = self.rt.enter();
        if let Err(e) = self.c.migrate(why) {
            tracing::warn!("migrate failed: {e:#}");
        }
    }

    /// Black-hole the current socket (simulated path death, for tests).
    pub fn kill_current(&self) {
        if let Some(a) = self.c.active() {
            let s = a.sock.lock().unwrap().clone();
            s.dead.store(true, Ordering::Relaxed);
            tracing::info!("KILL path on socket {} (all its traffic is now dropped)", sock_str(&s));
        }
    }

    pub fn reconnect(&self, why: &str) {
        let _g = self.rt.enter();
        self.c.spawn_reconnect(why.to_string());
    }

    /// Let the next server keepalive elicit a fresh sample if the path is idle.
    pub fn request_rtt(&self) {
        if let Some(a) = self.c.active() {
            if let Some(r) = a.gate.rate() {
                r.rtt_probe_us.store(net::mono_us(Instant::now()), Ordering::Relaxed);
            }
        }
    }

    pub fn stats(&self) -> Stats {
        let c = &self.c.c;
        let mut s = Stats {
            tx_pkts: c.tx_pkts.load(Ordering::Relaxed),
            tx_bytes: c.tx_bytes.load(Ordering::Relaxed),
            rx_pkts: c.rx_pkts.load(Ordering::Relaxed),
            rx_bytes: c.rx_bytes.load(Ordering::Relaxed),
            migrations: c.migrations.load(Ordering::Relaxed),
            reconnects: c.reconnects.load(Ordering::Relaxed),
            pin_mismatch: c.pin_mismatch.load(Ordering::Relaxed),
            too_large: c.too_large.load(Ordering::Relaxed),
            dropped: c.dropped.load(Ordering::Relaxed),
            silent_ms: self.c.now_ms().saturating_sub(self.c.last_rx.load(Ordering::Relaxed)),
            ..Default::default()
        };
        if let Some(a) = self.c.active() {
            let q = a.conn.stats();
            s.connected = a.conn.close_reason().is_none();
            s.gen = a.gen;
            s.rtt_us = q.path.rtt.as_micros() as u64;
            let resume = self.c.resume_at.load(Ordering::Relaxed);
            s.last_rtt_sample = q.last_rtt_sample.filter(|(at, _)| {
                resume == 0 || at.saturating_duration_since(self.c.epoch).as_millis() > resume as u128
            });
            s.path_mtu = q.path.current_mtu;
            s.lost_pkts = q.path.lost_packets;
            s.udp_tx_bytes = q.udp_tx.bytes;
            s.udp_rx_bytes = q.udp_rx.bytes;
            s.sent_pkts = q.path.sent_packets;
            s.cwnd = q.path.cwnd;
            if let Some(r) = a.gate.rate() {
                s.bw_bps = r.bw.load(Ordering::Relaxed) * 8;
            }
            s.queue_full = a.gate.overflows.load(Ordering::Relaxed);
            s.queue_silent = a.gate.queue_state(&a.conn).3;
        }
        s.queue_drops = c.queue_drops.load(Ordering::Relaxed);
        s.pkts_in = c.pkt_in.load(Ordering::Relaxed);
        s.sock_nobufs = self.c.sock.nobufs.load(Ordering::Relaxed);
        s.sock_errors = self.c.sock.other_err.load(Ordering::Relaxed);
        s.sock_blocked = self.c.sock.blocked.load(Ordering::Relaxed);
        s.fallbacks = c.fallbacks.load(Ordering::Relaxed);
        s.returns = c.returns.load(Ordering::Relaxed);
        s.probes = c.probes.load(Ordering::Relaxed);
        s.probe_fails = c.probe_fails.load(Ordering::Relaxed);
        s.on_alternate = self.c.fb.lock().unwrap().since.is_some();
        s
    }

    pub fn stats_line(&self) -> String {
        let mismatches = self.c.c.pin_mismatch.load(Ordering::Relaxed);
        match self.c.active() {
            Some(a) => format!("STATS gen={} {} accepted={} queue_drops={} migrations={} reconnects={} races={} race_aborts={} too_large_drops={} pin_mismatch={mismatches} {} | {}", a.gen,
                net::stats_line(&a.conn), self.c.c.tx_pkts.load(Ordering::Relaxed), self.c.c.queue_drops.load(Ordering::Relaxed),
                self.c.c.migrations.load(Ordering::Relaxed), self.c.c.reconnects.load(Ordering::Relaxed),
                self.c.c.races.load(Ordering::Relaxed), self.c.c.race_aborts.load(Ordering::Relaxed),
                self.c.c.too_large.load(Ordering::Relaxed), self.c.sock.line(), self.path_line(&a)) + " | " + &a.arq_sh.line(&a.conn),
            None => format!("STATS not connected pin_mismatch={mismatches}"),
        }
    }

    /// Per-stage packet accounting (docs/upload-loss.md). Up: `in` packets offered → `ok`
    /// accepted by quinn / `gate` refused by the queue gate / `big` too large / `noconn` /
    /// `err`; of the accepted: `qtx` written into QUIC packets (DATAGRAM frames), `qlen` still
    /// queued, `qsilent` dropped by quinn's queue without a word. Down: `qrx` DATAGRAM frames quinn
    /// received → `rd` read by us (`rxgap` = qrx − rd: still queued in quinn or dropped by its
    /// receive buffer) → `wr` written to the TUN / `wrerr` (`errno`) / `short` / `wrdrop` dropped
    /// before the write (`OutCounters`).
    fn path_line(&self, a: &Active) -> String {
        let c = &self.c.c;
        let (_, qlen, _, silent) = a.gate.queue_state(&a.conn);
        let qs = a.conn.stats();
        let rd = a.rd.load(Ordering::Relaxed);
        format!("up in={} ok={} gate={} big={} noconn={} err={} qtx={} qlen={} qsilent={} qfull={} | down qrx={} rd={} rxgap={} wr={} wrerr={} errno={} short={} wrdrop={}",
            c.pkt_in.load(Ordering::Relaxed), c.tx_pkts.load(Ordering::Relaxed), a.gate.drops.load(Ordering::Relaxed), c.too_large.load(Ordering::Relaxed),
            c.no_conn.load(Ordering::Relaxed), c.send_err.load(Ordering::Relaxed), qs.frame_tx.datagram, qlen, silent,
            a.gate.overflows.load(Ordering::Relaxed), qs.frame_rx.datagram, rd, qs.frame_rx.datagram.saturating_sub(rd), c.out.ok.load(Ordering::Relaxed),
            c.out.err.load(Ordering::Relaxed), c.out.errno.load(Ordering::Relaxed), c.out.short.load(Ordering::Relaxed), c.out.drops.load(Ordering::Relaxed))
    }

    /// Close the connection and stop the background tasks (they exit within one detector tick).
    pub fn stop(&self) {
        self.c.stopped.store(true, Ordering::Relaxed);
        *self.c.out.lock().unwrap() = None;
        if let Some(a) = self.c.cur.lock().unwrap().take() {
            a.conn.close(0u32.into(), b"stop");
        }
    }
}

pub fn client_config(t: &QuicTuning, pin: &str) -> Result<quinn::ClientConfig> {
    let provider = crate::tls::provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(crate::tls::verifier(pin, provider)?)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut cc = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
    cc.transport_config(Arc::new(net::transport(t)?));
    if let Some(f) = net::dcid_provider(t.dcid) {
        cc.initial_dst_cid_provider(f);
    }
    Ok(cc)
}

/// Connect (retrying on fresh sockets) and start the background tasks. Must run inside a tokio
/// runtime; the tasks live on that runtime.
pub async fn start(o: ClientOpts) -> Result<Handle> {
    start_with(o, |_| {}).await
}

/// `start`, handing `early` the handle before the first connection attempt: only
/// `Handle::network_changed` is meaningful on it until `start_with` returns. The first connect
/// retries without end by default (`first_attempts` 0), so a network change during it must reach
/// the attempts, or they keep binding the interface the OS has left.
pub async fn start_with(o: ClientOpts, early: impl FnOnce(&Handle)) -> Result<Handle> {
    let cc = client_config(&o.tuning, &o.pin)?;
    let mut ccs = vec![cc.clone()];
    for l in &LEVELS[1..] {
        let mut t = o.tuning.clone();
        t.initial_rtt_ms = t.initial_rtt_ms.max(l.3);
        ccs.push(client_config(&t, &o.pin)?);
    }
    let auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", o.user, o.pass)));
    let bind: SocketAddr = if o.server.is_ipv4() { "0.0.0.0:0".parse()? } else { "[::]:0".parse()? };
    if !matches!(o.recover.as_str(), "migrate" | "reconnect" | "hybrid") {
        bail!("recover must be migrate|reconnect|hybrid");
    }
    let me = Arc::new(Client {
        cc, ccs, kick: tokio::sync::Notify::new(), resume_at: AtomicU64::new(0), auth, epoch: Instant::now(), last_rx: Arc::new(AtomicU64::new(0)), last_action: AtomicU64::new(0), bind,
        interface: Mutex::new(o.interface.clone()), cur: Mutex::new(None), out: Mutex::new(None), addr: Mutex::new(None),
        recovering: AtomicBool::new(false), racing: AtomicBool::new(false), gen: AtomicU64::new(0), c: Counters::default(), stopped: AtomicBool::new(false),
        reset: AtomicBool::new(false), first: Mutex::new((0, 0)), sock: Default::default(),
        preferred: Mutex::new(o.interface.clone()), alternates: Mutex::new(o.alternates.clone()), fb: Default::default(),
        holes: Default::default(), socks: Default::default(), wake_at: AtomicU64::new(0),
        on_event: Mutex::new(None), on_addr: Mutex::new(None), dns: Mutex::new(None),
        #[cfg(test)]
        test_req_delay: AtomicU64::new(0),
        o,
    });
    let h = Handle { c: me.clone(), rt: tokio::runtime::Handle::current() };
    early(&h);
    let t0 = Instant::now();
    // The first connection, like every reconnect, retries on a fresh socket. (The mobile
    // operator's "3 packets, then nothing" kill of fresh flows is avoided by the DCID choice, see
    // net::DcidMode; this retry is for ordinary loss.)
    let max = (me.o.first_attempts > 0).then_some(me.o.first_attempts);
    let (act, _, attempt) = me.establish(None, max, "CONNECT", None, Duration::ZERO).await?;
    {
        let g = act.addr.lock().unwrap();
        *me.addr.lock().unwrap() = Some(*g);
        *me.cur.lock().unwrap() = Some(act.clone());
    }
    *me.first.lock().unwrap() = (attempt, t0.elapsed().as_millis() as u64);
    if me.o.dead_ms > 0 {
        tokio::spawn(me.clone().detector());
    }
    if h.c.o.stats_secs > 0 {
        let h = h.clone();
        tokio::spawn(async move {
            while !h.c.stopped.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(h.c.o.stats_secs)).await;
                tracing::info!("{}", h.stats_line());
            }
        });
    }
    Ok(h)
}

#[cfg(test)]
impl Handle {
    /// TEST: hand `pkts` to the output as packets from the server would be.
    pub(crate) async fn test_deliver(&self, pkts: &[Bytes]) {
        self.c.deliver(pkts).await
    }
    /// TEST: the down counters of the STATS line: written, failed, short, dropped before the write.
    pub(crate) fn test_out(&self) -> [u64; 4] {
        let o = &self.c.c.out;
        [o.ok.load(Ordering::Relaxed), o.err.load(Ordering::Relaxed), o.short.load(Ordering::Relaxed), o.drops.load(Ordering::Relaxed)]
    }
}

/// TUN -> server loop (one packet per read; the buffer keeps HEADROOM in front for the header).
pub async fn pump_tun(h: Handle, tun: Arc<tun::AsyncDevice>) {
    let wait = h.send_wait();
    loop {
        let mut b = BytesMut::with_capacity(2048);
        b.resize(2048, 0);
        let n = match tun.recv(&mut b[HEADROOM..]).await {
            Ok(n) => n,
            Err(e) => {
                tracing::error!("tun read: {e}");
                return;
            }
        };
        if wait { h.send_buf_wait(b, n).await } else { h.send_buf(b, n) }
    }
}

/// Request id of our one ADDRESS_REQUEST; the server's own assign without one carries 0.
const REQ_ID: u64 = 1;

/// The address to take from the ADDRESS_ASSIGN entries seen so far ((request id, address)), or
/// None to keep waiting: the answer to our request wins; an unsolicited one only when it is the
/// address asked for, when none was asked for, or once the wait for the answer is `over`.
fn pick_assign(got: &[(u64, Ipv4Addr)], want: Option<Ipv4Addr>, over: bool) -> Option<Ipv4Addr> {
    if let Some(&(_, ip)) = got.iter().find(|(id, _)| *id == REQ_ID) {
        return Some(ip);
    }
    let &(_, first) = got.first()?;
    (over || want.is_none_or(|w| w == first)).then_some(first)
}

/// The resolver an accepted CONNECT-IP response names (`proto::DNS_HEADER`), if a valid IPv4 one.
fn server_dns(h: &http::HeaderMap) -> Option<Ipv4Addr> {
    h.get(proto::DNS_HEADER)?.to_str().ok()?.trim().parse().ok()
}

fn log_capsule(t: u64, p: &[u8]) {
    match t {
        proto::CAP_ADDRESS_ASSIGN => tracing::info!("ADDRESS_ASSIGN {:?}", proto::parse_assign(p)),
        proto::CAP_ROUTE_ADVERTISEMENT => tracing::info!("ROUTE_ADVERTISEMENT {:?}", proto::parse_routes(p)),
        _ => tracing::info!("capsule type {t:#x} len {}", p.len()),
    }
}

/// How long one handshake of `establish` may run: this many times `attempt_ms` (a new one starts
/// every `attempt_ms`), at least `ATTEMPT_LIFE_MIN_MS`.
const ATTEMPT_LIFE: u32 = 4;

/// Time limit of the CONNECT-IP request after a handshake: about 4 RTT + 0.5 s, at least one
/// attempt interval (`every0`) and 1 s, at most 30 s, or `every0` when that is longer (an
/// `attempt_ms` above 30 s made the old `clamp(every0, 30 s)` panic: min > max).
fn request_limit(rtt: Duration, every0: Duration) -> Duration {
    let hi = Duration::from_secs(30).max(every0);
    (rtt * 4 + Duration::from_millis(500)).clamp(every0, hi).max(Duration::from_secs(1))
}
const ATTEMPT_LIFE_MIN_MS: u64 = 4000;
/// `establish` levels: (from this long without a completed handshake ms, life ms, at most in
/// flight, initial RTT ms). Level 0 is `attempt_ms` / `ATTEMPT_LIFE` with the configured initial
/// RTT; its life, cap and initial RTT columns are not used. The initial RTT sets the first Initial
/// retransmission (3 x initial RTT): 3, 6, 12 s, so an attempt sends its Initial about three
/// times in its life and the fresh attempts do the rest. Offered load of the handshakes alone,
/// 1.4 KB per Initial: level 0 ~7 KB/s (4 in flight, each 5 datagrams in 4 s), level 1 ~1.6 KB/s,
/// level 2 ~0.5 KB/s, level 3 ~0.26 KB/s.
const LEVELS: [(u64, u64, usize, u64); 4] = [
    (0, 4_000, 4, 0),
    (8_000, 8_000, 3, 1_000),
    (30_000, 16_000, 2, 2_000),
    (90_000, 32_000, 2, 4_000),
];
/// An attempt that has received anything from the server may run this long.
const HEARD_LIFE: Duration = Duration::from_secs(32);

/// The server answered the CONNECT-IP request with this status.
#[derive(Debug)]
struct Refused(StatusCode);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A server since the `fingerprint` branch answers a refused request (wrong user or
        // password) like a static web server would answer any CONNECT (405) or unknown page (404);
        // older servers said 407.
        write!(f, "CONNECT-IP refused: {} (wrong user or password, or not a maski server)", self.0)
    }
}
impl std::error::Error for Refused {}

/// The connection a race runs next to, and its authenticated receive count when the race began.
struct Guard {
    old: Arc<Active>,
    base: u64,
    /// With our rate controller: its last ACK time when the race began.
    ack_base: Option<(Arc<net::RateShared>, u64)>,
}

impl Guard {
    fn new(old: Arc<Active>) -> Self {
        let ack_base = net::rate_shared(&old.conn).map(|r| { let b = r.last_ack_us.load(Ordering::Relaxed); (r, b) });
        Guard { base: auth_rx(&old.conn), ack_base, old }
    }

    /// The old connection works again since the race began: one of our packets was acknowledged
    /// (with our rate controller), or else it received something it could decrypt. Receiving
    /// alone is not enough when only the path towards the server is dead: its keepalives keep
    /// arriving (lab 2026-11-26: a race abandoned and restarted every 100 ms for 15 s).
    fn revived(&self) -> bool {
        if self.old.conn.close_reason().is_some() {
            return false;
        }
        match &self.ack_base {
            Some((r, b)) => r.last_ack_us.load(Ordering::Relaxed) > *b,
            None => auth_rx(&self.old.conn) > self.base,
        }
    }
}

/// Frames received on `c` (only packets that decrypted count; a stray datagram does not).
fn auth_rx(c: &quinn::Connection) -> u64 {
    let f = c.stats().frame_rx;
    f.acks + f.datagram + f.ping + f.stream + f.path_challenge + f.path_response + f.new_connection_id + f.max_data + f.max_stream_data
}

/// A completed QUIC handshake, before the CONNECT-IP request.
struct Hs {
    ep: quinn::Endpoint,
    sock: Arc<KillableSocket>,
    conn: quinn::Connection,
    t0: Instant,
    t_quic: Duration,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_way_deadline_preserves_mobile_floor_and_longer_receive_deadline() {
        assert_eq!(ack_dead_after(1500, 50), 2000);
        assert_eq!(ack_dead_after(1500, 300), 2000);
        let adaptive = cfg!(feature = "adaptive-ack");
        assert_eq!(ack_dead_after(1700, 700), if adaptive { 3500 } else { 2000 });
        assert_eq!(ack_dead_after(2300, 1000), if adaptive { 4000 } else { 2300 });
        assert_eq!(ack_dead_after(7000, 3300), 7000);
    }

    /// The real client against the real server handler over loopback (`server` is `cli`-only).
    #[cfg(feature = "cli")]
    mod loopback {
        use super::*;
        use crate::server::tests::{connect_ip_as, dial, serve_all, until, LoopServer};

        fn loopback_opts(server: SocketAddr) -> ClientOpts {
            let tuning = QuicTuning { cc: "rate".into(), initial_mtu: 1400, min_mtu: 1400, mtu_upper: 1432, dgram_sndbuf: 1 << 20,
                dgram_rcvbuf: 1 << 20, sockbuf: 1 << 20, keepalive_ms: 500, idle_timeout_ms: 30000, gso: false, ack_threshold: None,
                initial_rtt_ms: 333, dcid: net::DcidMode::Random8, queue_ms: 30, initial_pad: 0, lone_ping: true, keepalive_jitter: 0.2, arq: None };
            ClientOpts { server, sni: "localhost".into(), interface: None, pin: "any".into(), user: "u".into(), pass: "pw".into(),
                path: "/.well-known/masque/ip/*/*/".into(), tuning, dead_ms: 0, stats_secs: 0, send_wait: false, recover: "reconnect".into(),
                attempt_ms: 3000, remigrate_ms: 200, first_attempts: 3, primer: net::PrimerMode::Never, alternates: vec![], race_ms: 0 }
        }

        /// A 20-byte IPv4 header from `src` to the server.
        fn ipv4_from(src: Ipv4Addr) -> Vec<u8> {
            let mut p = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0];
            p.extend(src.octets());
            p.extend([10, 90, 0, 1]);
            p
        }

        /// Every address-sink call as (address, gen of the installed connection at the call).
        fn record_sink(h: &Handle) -> Arc<Mutex<Vec<(Ipv4Addr, u64)>>> {
            let fired: Arc<Mutex<Vec<(Ipv4Addr, u64)>>> = Default::default();
            let (f, c) = (fired.clone(), h.c.clone());
            h.set_addr_sink(Some(Arc::new(move |ip| {
                let gen = c.active().map_or(0, |a| a.gen);
                f.lock().unwrap().push((ip, gen));
            })));
            fired
        }

        /// Reconnect with the ADDRESS_REQUEST held back past the server's wait; returns once the
        /// new connection (gen 2) is installed.
        async fn late_reconnect(h: &Handle) {
            h.c.test_req_delay.store(400, Ordering::Relaxed);
            h.reconnect("test: late ADDRESS_REQUEST");
            until("the reconnect", || h.c.active().is_some_and(|a| a.gen == 2)).await;
        }

        async fn reaches_tun(srv: &mut LoopServer, h: &Handle, src: Ipv4Addr) {
            h.send_packet(&ipv4_from(src));
            let p = tokio::time::timeout(Duration::from_secs(2), srv.tun.recv()).await.expect("nothing reached the TUN").unwrap();
            assert_eq!(p[12..16], src.octets());
        }

        async fn settled_client(server: SocketAddr) -> Handle {
            let mut opts = loopback_opts(server);
            opts.dead_ms = 3000;
            opts.recover = "migrate".into();
            let h = start(opts).await.unwrap();
            tokio::time::sleep(Duration::from_millis(FAST_SETTLE_MS)).await;
            h
        }

        // One outstanding datagram on a dead socket, sent 500 ms before the wake.
        async fn pending_at_wake(report_wake: bool) -> (LoopServer, Handle, u64) {
            let srv = serve_all(0, &["u"]).await;
            let h = settled_client(srv.addr).await;
            h.kill_current();
            tokio::time::sleep(Duration::from_millis(10)).await;
            h.send_packet(&ipv4_from(h.addr()));
            tokio::time::sleep(Duration::from_millis(500)).await;
            let wake = h.c.now_ms();
            if report_wake {
                h.provider_woke();
            }
            (srv, h, wake)
        }

        #[tokio::test]
        async fn unreported_provider_wake_keeps_the_original_fast_deadline() {
            let (_srv, h, wake) = pending_at_wake(false).await;
            until("ordinary fast migration", || h.stats().migrations > 0).await;
            let delay = h.c.last_action.load(Ordering::Relaxed) - wake;
            eprintln!("Without a wake callback: migration at wake + {delay} ms");
            assert!(delay < FAST_MIN_MS, "first migration at wake + {delay} ms");
            h.stop();
        }

        // The relay belongs to the test's current-thread runtime. Dropping
        // the watch sender releases a held packet and ends the task.
        async fn reply_relay(server: SocketAddr) -> (SocketAddr, tokio::sync::watch::Sender<bool>, Arc<tokio::sync::Notify>) {
            let proxy = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = proxy.local_addr().unwrap();
            let (hold, mut held) = tokio::sync::watch::channel(false);
            let reply_held = Arc::new(tokio::sync::Notify::new());
            let observed = reply_held.clone();
            // Hold the peer's next reply in the relay, then forward it on the same UDP path.
            tokio::spawn(async move {
                let mut client = None;
                let mut buf = [0u8; 65536];
                loop {
                    let (n, from) = proxy.recv_from(&mut buf).await.unwrap();
                    let dest = if from == server {
                        if *held.borrow() { observed.notify_one(); }
                        if held.wait_for(|hold| !*hold).await.is_err() { break; }
                        client.unwrap()
                    } else {
                        client = Some(from);
                        server
                    };
                    proxy.send_to(&buf[..n], dest).await.unwrap();
                }
            });
            (addr, hold, reply_held)
        }

        #[tokio::test]
        async fn reconnects_on_connect_ip_fin() {
            replace_ended_tunnel(false).await;
        }

        #[tokio::test]
        async fn reconnects_on_connect_ip_reset() {
            replace_ended_tunnel(true).await;
        }

        async fn replace_ended_tunnel(reset: bool) {
            let ep = crate::server::tests::server_endpoint(Some(Duration::from_millis(100)));
            let mut opts = loopback_opts(ep.local_addr().unwrap());
            opts.dead_ms = 1500;
            opts.recover = "migrate".into();
            let ip = Ipv4Addr::new(10, 90, 0, 2);
            let accept = || async {
                let conn = ep.accept().await.unwrap().await.unwrap();
                let mut h3: h3::server::Connection<_, Bytes> = h3::server::builder()
                    .enable_extended_connect(true).enable_datagram(true)
                    .build(h3_quinn::Connection::new(conn.clone())).await.unwrap();
                let (_, mut stream) = h3.accept().await.unwrap().unwrap().resolve_request().await.unwrap();
                assert!(stream.recv_data().await.unwrap().is_some());
                let resp = http::Response::builder().status(StatusCode::OK).header("capsule-protocol", "?1");
                stream.send_response(resp.body(()).unwrap()).await.unwrap();
                let a = proto::Assigned { request_id: REQ_ID, ip: IpAddr::V4(ip), prefix: 32 };
                stream.send_data(Bytes::from(proto::address_assign(&[a]))).await.unwrap();
                (conn, h3, stream)
            };
            tokio::time::timeout(Duration::from_secs(5), async {
                let client = tokio::spawn(start(opts));
                let (_c1, _h3, mut first) = accept().await;
                let h = client.await.unwrap().unwrap();
                assert!(h.stats().connected);
                // End only the tunnel. Keep the QUIC connection open, including its keepalives.
                if reset {
                    first.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                } else {
                    first.finish().await.unwrap();
                }
                let (c2, _h3_next, _next) = accept().await;
                until("replacement tunnel", || h.stats().reconnects == 1).await;
                assert_eq!(h.addr(), ip);
                let pkt = ipv4_from(ip);
                h.send_packet(&pkt);
                let d = c2.read_datagram().await.unwrap();
                let (_, _, off) = proto::parse_datagram(&d).unwrap();
                assert_eq!(&d[off..], pkt);
                h.stop();
            }).await.expect("CONNECT-IP ended without a usable replacement");
        }

        #[tokio::test]
        async fn idle_chart_gets_one_real_sample_per_request() {
            let srv = crate::server::tests::serve_with_options(0, &["u"], None, Some(Duration::from_millis(100))).await;
            let mut opts = loopback_opts(srv.addr);
            opts.tuning.keepalive_ms = 0;
            opts.tuning.mtu_upper = 1400;
            let h = start(opts).await.unwrap();
            let a = h.c.active().unwrap();
            until("idle path", || h.stats().last_rtt_sample.is_some_and(|(t, _)| t.elapsed() > Duration::from_secs(1))).await;
            let before = a.conn.stats();
            assert!(before.frame_rx.ping > 0);
            h.request_rtt();
            until("ACK of chart PING", || h.stats().last_rtt_sample > before.last_rtt_sample).await;
            let measured = a.conn.stats();
            assert_eq!(measured.frame_tx.ping, before.frame_tx.ping + 1);
            h.request_rtt(); // already fresh, consume without sending or deferring
            tokio::time::sleep(Duration::from_millis(1300)).await;
            let idle = a.conn.stats();
            assert_eq!(idle.frame_tx.ping, measured.frame_tx.ping);
            assert_eq!(idle.last_rtt_sample, measured.last_rtt_sample);
            assert_eq!(h.stats().tx_pkts, 0);
            h.stop();
        }

        #[tokio::test]
        async fn stats_reads_do_not_refresh_the_latency_observation() {
            let srv = serve_all(0, &["u"]).await;
            let h = start(loopback_opts(srv.addr)).await.unwrap();
            until("first real RTT sample", || h.stats().last_rtt_sample.is_some()).await;
            h.kill_current();
            tokio::time::sleep(Duration::from_millis(25)).await;
            let first = h.stats().last_rtt_sample.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(h.stats().last_rtt_sample, Some(first));
            assert!(first.0.elapsed() >= Duration::from_millis(50));
            h.provider_woke();
            assert!(h.stats().last_rtt_sample.is_none());
            assert!(h.stats().rtt_us > 0, "transport RTT estimate must survive");
            h.stop();
        }

        #[tokio::test]
        async fn provider_wake_accepts_a_late_reply_on_the_original_socket() {
            let mut srv = serve_all(0, &["u"]).await;
            let (addr, hold, reply_held) = reply_relay(srv.addr).await;
            let h = settled_client(addr).await;
            let a = h.c.active().unwrap();
            let sock = a.sock.lock().unwrap().clone();
            let rate = a.gate.rate().unwrap();
            let before = a.conn.rtt();
            let resumes = rate.resumes.load(Ordering::Acquire);
            hold.send(true).unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            let packet = ipv4_from(h.addr());
            h.send_packet(&packet);
            tokio::time::sleep(Duration::from_millis(500)).await;
            h.provider_woke();
            assert!(rate.resumes.load(Ordering::Acquire) > resumes);
            assert!(h.stats().last_rtt_sample.is_none());
            let ack = rate.last_ack_us.load(Ordering::Relaxed);
            let wake = h.c.now_ms();
            tokio::time::sleep(Duration::from_millis(350)).await;
            assert_eq!(h.stats().migrations, 0, "fast check counted time before wake");
            tokio::time::timeout(Duration::from_millis(100), reply_held.notified()).await.expect("no reply held");
            hold.send(false).unwrap();
            let received = tokio::time::timeout(Duration::from_secs(2), srv.tun.recv()).await.unwrap();
            assert_eq!(received.as_ref(), Some(&packet));
            until("reply on original socket", || sock.own_rx.load(Ordering::Relaxed) > wake).await;
            until("acknowledged despite sleep", || rate.last_ack_us.load(Ordering::Relaxed) > ack).await;
            // A single 850 ms sample would add over 100 ms to Quinn's smoothed RTT.
            // A post-wake probe may also be in flight, so do not require exact equality.
            let after = a.conn.rtt();
            eprintln!("RTT across wake: {before:?} -> {after:?}");
            assert!(after < before + Duration::from_millis(90), "sleep entered path RTT: {after:?}");
            eprintln!("Delayed UDP reply on original socket at wake + {} ms", sock.own_rx.load(Ordering::Relaxed) - wake);
            h.send_packet(&packet);
            until("fresh RTT after wake", || h.stats().last_rtt_sample.is_some()).await;
            tokio::time::sleep(Duration::from_millis(FAST_MIN_MS)).await;
            assert_eq!((h.stats().migrations, h.stats().reconnects), (0, 0));
            h.stop();
        }

        #[tokio::test]
        async fn provider_wake_rearms_fast_recovery_for_an_outstanding_packet() {
            let (mut srv, h, wake) = pending_at_wake(true).await;
            until("migration off the dead socket", || h.stats().migrations > 0).await;
            let delay = h.c.last_action.load(Ordering::Relaxed) - wake;
            eprintln!("Lost socket: migration at wake + {delay} ms");
            assert!((FAST_MIN_MS..1500).contains(&delay), "first migration at wake + {delay} ms");
            // No ARQ in this test. Only a new packet should arrive on the replacement path.
            let mut next = ipv4_from(h.addr());
            next[5] = 77;
            h.send_packet(&next);
            let received = tokio::time::timeout(Duration::from_secs(2), srv.tun.recv()).await.unwrap();
            assert_eq!(received.as_ref(), Some(&next));
            assert_eq!(h.stats().reconnects, 0);
            h.stop();
        }

        #[tokio::test]
        async fn late_detector_timer_rearms_an_outstanding_send_without_provider_wake() {
            let srv = serve_all(0, &["u"]).await;
            let h = settled_client(srv.addr).await;
            h.kill_current();
            tokio::time::sleep(Duration::from_millis(10)).await;
            h.send_packet(&ipv4_from(h.addr()));
            tokio::time::sleep(Duration::from_millis(80)).await;
            // Freeze only this test's current-thread runtime beyond its timer deadline.
            std::thread::sleep(Duration::from_millis(FAST_MIN_MS + LATE_MS + 150));
            let awake = h.c.now_ms();
            until("migration after late timer", || h.stats().migrations > 0).await;
            let resumed = h.c.resume_at.load(Ordering::Relaxed);
            assert!(resumed >= awake);
            let delay = h.c.last_action.load(Ordering::Relaxed) - resumed;
            eprintln!("Late timer: migration after {delay} ms");
            assert!((FAST_MIN_MS..1500).contains(&delay));
            h.stop();
        }

        // Suspend while waiting for an answer on the replacement socket. Loopback
        // ignores the interface names, but exercises the actual fallback decision.
        async fn wake_during_first_move() -> (LoopServer, Handle, u64, tokio::sync::watch::Sender<bool>) {
            let srv = serve_all(0, &["u"]).await;
            let (addr, hold, _) = reply_relay(srv.addr).await;
            let mut o = loopback_opts(addr);
            o.interface = Some("primary".into());
            o.alternates = vec!["alternate".into()];
            o.dead_ms = 1500;
            o.recover = "migrate".into();
            o.remigrate_ms = 0;
            let h = start(o).await.unwrap();
            hold.send(true).unwrap();
            h.kill_current();
            tokio::time::sleep(Duration::from_millis(10)).await;
            h.send_packet(&ipv4_from(h.addr()));
            until("first move", || h.stats().migrations == 1).await;
            std::thread::sleep(Duration::from_millis(650));
            let wake = h.c.now_ms();
            h.provider_woke();
            (srv, h, wake, hold)
        }

        #[tokio::test]
        async fn provider_wake_gives_a_replacement_socket_time_to_reply() {
            let (mut srv, h, _, hold) = wake_during_first_move().await;
            tokio::time::sleep(Duration::from_millis(180)).await;
            let sock = h.c.active().unwrap().sock.lock().unwrap().clone();
            hold.send(false).unwrap();
            reaches_tun(&mut srv, &h, h.addr()).await;
            until("reply after wake", || sock.own_rx.load(Ordering::Relaxed) > 0).await;
            tokio::time::sleep(Duration::from_millis(450)).await;
            assert_eq!((h.stats().migrations, h.stats().fallbacks), (1, 0));
            h.stop();
        }

        #[tokio::test]
        async fn provider_wake_only_restarts_fallback_once_per_move() {
            let (_srv, h, wake, _hold) = wake_during_first_move().await;
            tokio::time::sleep(Duration::from_millis(250)).await;
            h.provider_woke();
            until("fallback on silent replacement", || h.stats().fallbacks > 0).await;
            let delay = h.c.fb.lock().unwrap().since.unwrap() - wake;
            eprintln!("Fallback after wake: {delay} ms");
            assert!((400..650).contains(&delay), "fallback after {delay} ms");
            h.stop();
        }

        /// Fix #1 end to end with the real client (`start`, `reconnect`) and the real server
        /// handler. The reconnect asks for its address X, but its request misses the server's 300 ms
        /// wait: the server sends the first free Y unasked, then answers the late request by moving
        /// the session to X (taking it over from connection 1). The client waits for that answer
        /// and stays on X: the address sink never fires (a sink call with Y would re-address the
        /// TUN to Y and back), and its packets from X pass.
        #[tokio::test]
        async fn reconnect_with_a_late_request_keeps_its_address() {
            let mut srv = serve_all(0, &["u"]).await;
            let h = start(loopback_opts(srv.addr)).await.unwrap();
            let x = h.addr();
            let fired = record_sink(&h);
            let old = h.c.active().unwrap();
            let r1 = srv.holder(x).expect("connection 1's session");
            reaches_tun(&mut srv, &h, x).await;

            late_reconnect(&h).await;
            assert_eq!(*fired.lock().unwrap(), vec![], "address sink fired");
            assert_eq!(h.addr(), x);
            assert_eq!(*h.c.active().unwrap().addr.lock().unwrap(), x);
            assert_eq!(srv.held(), vec![x], "the server holds another address too");
            assert!(srv.holder(x).is_some_and(|r| r != r1), "X still connection 1's");
            until("connection 1 closed", || old.conn.close_reason().is_some()).await;
            let bad = srv.bad_dgram();
            reaches_tun(&mut srv, &h, x).await;
            assert_eq!(srv.bad_dgram(), bad);
            h.stop();
        }

        /// The other outcome: the address asked for is someone else's now (the server lost the
        /// session, user v took X). The server's answer to the late request is the address it gave,
        /// Y; the client applies Y through the address sink before the new connection is installed
        /// (the sink sees gen 1 still current), and its packets from Y pass.
        #[tokio::test]
        async fn reconnect_applies_a_changed_address_before_the_session() {
            let mut srv = serve_all(0, &["u", "v"]).await;
            let h = start(loopback_opts(srv.addr)).await.unwrap();
            let x = h.addr();
            let fired = record_sink(&h);
            srv.close_holder(x, b"test: session lost");
            until("X released", || srv.held().is_empty()).await;
            let (_cv, mut srv_v, _ev) = dial(srv.addr).await;
            let (status, _sv, _, got) = connect_ip_as(&mut srv_v, "v", Some(x)).await;
            assert_eq!((status, got), (http::StatusCode::OK, Some(x)));

            late_reconnect(&h).await;
            let y = h.addr();
            assert_ne!(y, x);
            assert_eq!(*fired.lock().unwrap(), vec![(y, 1)], "address sink calls (address, installed gen)");
            assert_eq!(srv.held(), vec![x, y]);
            reaches_tun(&mut srv, &h, y).await;
            h.stop();
        }

        /// Neon audit #1: an attempt interval above 30 s (`--attempt-ms`, the FFI's `attempt_ms`)
        /// made the request time limit panic right after the first handshake
        /// (`clamp(every0, 30 s)` with min > max).
        #[tokio::test]
        async fn attempt_interval_above_30_s_connects() {
            let srv = serve_all(0, &["u"]).await;
            let mut o = loopback_opts(srv.addr);
            o.attempt_ms = 40_000;
            let h = tokio::time::timeout(Duration::from_secs(5), start(o)).await.expect("no connection in 5 s").unwrap();
            h.stop();
        }

        #[tokio::test]
        async fn rejected_datagrams_do_not_arm_fast_recovery() {
            let srv = serve_all(0, &["u"]).await;
            let h = start(loopback_opts(srv.addr)).await.unwrap();
            let a = h.c.active().unwrap();
            h.kill_current();
            tokio::time::sleep(Duration::from_millis(10)).await;
            let n = a.conn.max_datagram_size().unwrap() + 1;
            h.send_buf(BytesMut::zeroed(HEADROOM + n), n);
            assert_eq!(h.stats().too_large, 1);
            h.send_buf_wait(BytesMut::zeroed(HEADROOM + n), n).await;
            assert_eq!(h.stats().tx_pkts, 0);
            assert_eq!(a.tx_wait.load(Ordering::Relaxed), 0);
            h.stop();
        }

        #[tokio::test]
        async fn send_wait_arms_the_first_fast_deadline_on_a_lost_socket() {
            let srv = serve_all(0, &["u"]).await;
            let mut opts = loopback_opts(srv.addr);
            opts.send_wait = true;
            opts.dead_ms = 3000;
            opts.recover = "migrate".into();
            let h = start(opts).await.unwrap();
            tokio::time::sleep(Duration::from_millis(FAST_SETTLE_MS)).await;
            h.kill_current();
            tokio::time::sleep(Duration::from_millis(10)).await;
            let a = h.c.active().unwrap();
            let packet = ipv4_from(h.addr());
            let mut buf = BytesMut::zeroed(HEADROOM);
            buf.extend_from_slice(&packet);
            let start = h.c.now_ms();
            h.send_buf_wait(buf, packet.len()).await;
            let first = a.tx_wait.load(Ordering::Relaxed);
            assert!(first >= start && first > h.c.last_rx.load(Ordering::Relaxed));
            tokio::time::sleep(Duration::from_millis(50)).await;
            h.send_packet(&packet);
            assert_eq!(a.tx_wait.load(Ordering::Relaxed), first, "rearmed on a second send");
            until("fast migration", || h.stats().migrations > 0).await;
            let delay = h.c.last_action.load(Ordering::Relaxed) - first;
            eprintln!("send-wait: migration after {delay} ms");
            assert!((FAST_MIN_MS..1500).contains(&delay), "first migration after {delay} ms");
            h.stop();
        }

        #[tokio::test]
        async fn delayed_send_completion_only_arms_its_own_connection() {
            let srv = serve_all(0, &["u"]).await;
            let h = start(loopback_opts(srv.addr)).await.unwrap();
            let old = h.c.active().unwrap();
            h.reconnect("test: send completion after replacement");
            until("new generation", || h.stats().gen != old.gen).await;
            let new = h.c.active().unwrap();
            h.kill_current();
            tokio::time::sleep(Duration::from_millis(10)).await;
            h.c.note_send(&old);
            assert!(old.tx_wait.load(Ordering::Relaxed) > 0);
            assert_eq!(new.tx_wait.load(Ordering::Relaxed), 0);
            h.stop();
        }

        #[tokio::test]
        async fn send_wait_fills_a_gap_at_the_server() {
            let cfg = arq::ArqCfg { hold_fixed: Some(Duration::from_secs(1)), ..Default::default() };
            let mut srv = crate::server::tests::serve_all_with_arq(0, &["u"], Some(cfg.clone())).await;
            let mut opts = loopback_opts(srv.addr);
            opts.send_wait = true;
            opts.tuning.arq = Some(cfg);
            let h = start(opts).await.unwrap();
            let stats = srv.arq_stats(h.addr());
            assert!(stats.on.load(Ordering::Relaxed));

            let packets = [0, 1, 2].map(|id| {
                let mut p = ipv4_from(h.addr());
                p[5] = id; // IPv4 Identification changes, flow bucket stays the same.
                p
            });
            tokio::time::timeout(Duration::from_secs(5), async {
                h.send_packet(&packets[0]);
                assert_eq!(srv.tun.recv().await.unwrap(), packets[0]);

                // Deliver sequence 2 early. Wait until the real receiver has buffered it.
                let active = h.c.active().unwrap();
                let mut ahead = active.arq_hdr.clone();
                ahead.extend([arq::bucket(&packets[2]), 0, 0, 2]);
                ahead.extend_from_slice(&packets[2]);
                active.conn.send_datagram_wait(ahead.into()).await.unwrap();
                until("server to hold sequence 2", || stats.held_max.load(Ordering::Relaxed) > 0).await;

                // The regular sender took sequence 0. The waiting sender must fill sequence 1.
                let mut buf = BytesMut::zeroed(HEADROOM);
                buf.extend_from_slice(&packets[1]);
                h.send_buf_wait(buf, packets[1].len()).await;
                assert_eq!(srv.tun.recv().await.unwrap(), packets[1]);
                assert_eq!(srv.tun.recv().await.unwrap(), packets[2]);
                assert_eq!((stats.recovered.load(Ordering::Relaxed), stats.gaps.load(Ordering::Relaxed)), (1, 0));
            }).await.expect("server did not deliver all three packets");
            h.stop();
        }

        /// Neon audit #3: a server whose certificate does not match the pin is retried, without
        /// end while `first_attempts` is 0, and every mismatch is counted.
        #[tokio::test]
        async fn pin_mismatch_is_retried() {
            let srv = serve_all(0, &["u"]).await;
            let mut o = loopback_opts(srv.addr);
            o.pin = "00".repeat(32);
            o.first_attempts = 0;
            o.attempt_ms = 200;
            let seen: Arc<Mutex<Option<Handle>>> = Default::default();
            let s2 = seen.clone();
            let r = tokio::time::timeout(Duration::from_secs(2), start_with(o, move |h| *s2.lock().unwrap() = Some(h.clone()))).await;
            assert!(r.is_err(), "establish ended: {:?}", r.map(|r| r.map(|_| ())));
            let h = seen.lock().unwrap().take().unwrap();
            let n = h.stats().pin_mismatch;
            assert!(h.stats_line().contains(&format!("pin_mismatch={n}")));
            assert!(n >= 3, "pin mismatches counted: {n}");
            h.stop();
        }

        /// With `first_attempts` set the first connect still gives up after that many.
        #[tokio::test]
        async fn pin_mismatch_with_first_attempts_gives_up() {
            let srv = serve_all(0, &["u"]).await;
            let mut o = loopback_opts(srv.addr);
            o.pin = "00".repeat(32);
            o.attempt_ms = 200;
            let e = tokio::time::timeout(Duration::from_secs(10), start(o)).await.expect("still trying after 10 s").err().unwrap();
            assert!(format!("{e:#}").contains("no connection after 3 attempts"), "{e:#}");
        }
    }

    #[test]
    fn request_limit_never_panics() {
        let ms = Duration::from_millis;
        assert_eq!(request_limit(ms(20), ms(1000)), ms(1000));
        assert_eq!(request_limit(ms(300), ms(1000)), ms(1700));
        assert_eq!(request_limit(Duration::from_secs(10), ms(1000)), Duration::from_secs(30));
        assert_eq!(request_limit(ms(20), ms(100)), Duration::from_secs(1));
        assert_eq!(request_limit(ms(20), Duration::from_secs(40)), Duration::from_secs(40));
        assert_eq!(request_limit(Duration::from_secs(20), Duration::from_secs(40)), Duration::from_secs(40));
    }

    #[test]
    fn reconnect_takes_the_answer_to_its_address_request() {
        let (a, b): (Ipv4Addr, Ipv4Addr) = ("10.90.0.2".parse().unwrap(), "10.90.0.3".parse().unwrap());
        // The server had not seen our request for .2 within 300 ms and sent .3 unasked: wait for
        // its late answer instead of moving the tunnel to .3 and back.
        assert_eq!(pick_assign(&[(0, b)], Some(a), false), None);
        assert_eq!(pick_assign(&[(0, b), (REQ_ID, a)], Some(a), false), Some(a));
        // An older server never answers: the unasked address once the wait is over.
        assert_eq!(pick_assign(&[(0, b)], Some(a), true), Some(b));
        // The answer itself may be another address (ours is someone else's now): that one.
        assert_eq!(pick_assign(&[(REQ_ID, b)], Some(a), false), Some(b));
        assert_eq!(pick_assign(&[(0, a)], Some(a), false), Some(a));
        assert_eq!(pick_assign(&[(0, b)], None, false), Some(b));
        assert_eq!(pick_assign(&[], Some(a), true), None);
    }

    /// A server at 10.90.0.1/16 names itself; the client's address (10.90.5.7) says nothing
    /// about it (its /24's .1, 10.90.5.1, would be another client). Older servers say nothing.
    #[test]
    fn server_dns_from_response_header() {
        let mut h = http::HeaderMap::new();
        assert_eq!(server_dns(&h), None);
        h.insert(proto::DNS_HEADER, "10.90.0.1".parse().unwrap());
        assert_eq!(server_dns(&h), Some(Ipv4Addr::new(10, 90, 0, 1)));
        for bad in ["", "10.90.0", "fd90::1", "10.90.0.1/16"] {
            h.insert(proto::DNS_HEADER, bad.parse().unwrap());
            assert_eq!(server_dns(&h), None, "{bad}");
        }
    }

    /// What the server sends after the 200 now (ADDRESS_ASSIGN, then all of IPv4 advertised)
    /// still yields the assigned address; the advertisement is only logged.
    #[test]
    fn assign_with_full_route_advertisement() {
        let a = Ipv4Addr::new(10, 90, 5, 7);
        let mut b = proto::address_assign(&[proto::Assigned { request_id: REQ_ID, ip: IpAddr::V4(a), prefix: 32 }]);
        b.extend(proto::route_advertisement(&[proto::Range {
            start: IpAddr::V4(Ipv4Addr::UNSPECIFIED), end: IpAddr::V4(Ipv4Addr::BROADCAST), proto: 0 }]));
        let mut cr = proto::CapsuleReader::default();
        cr.push(&b);
        let mut got = Vec::new();
        while let Some((t, p)) = cr.next() {
            log_capsule(t, &p);
            if t == proto::CAP_ADDRESS_ASSIGN {
                for x in proto::parse_assign(&p).unwrap_or_default() {
                    if let IpAddr::V4(ip) = x.ip { got.push((x.request_id, ip)); }
                }
            }
        }
        assert_eq!(pick_assign(&got, Some(a), false), Some(a));
    }
}
