//! Outer UDP sockets (interface pinning, buffers), the killable socket wrapper used to simulate a
//! dead path, and the QUIC transport/congestion configuration shared by both ends.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use quinn::congestion::{BbrConfig, Controller, ControllerFactory, CubicConfig, NewRenoConfig};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

/// Default outer socket buffer (each direction; kernel memory, not process memory).
pub const SOCKBUF: usize = 8 * 1024 * 1024;

/// Pin a socket to one interface (macOS `IP_BOUND_IF`, Linux `SO_BINDTODEVICE`).
pub fn bind_interface(fd: i32, interface: &str) -> io::Result<()> {
    let name = std::ffi::CString::new(interface).map_err(|_| io::Error::other("NUL in name"))?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no interface {interface}")));
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let r = unsafe {
        libc::setsockopt(fd, libc::IPPROTO_IP, libc::IP_BOUND_IF, (&index as *const u32).cast(), 4)
    };
    #[cfg(target_os = "linux")]
    let r = unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t)
    };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// A non-blocking IPv4/IPv6 UDP socket with large buffers, optionally pinned to an interface.
pub fn udp_socket(bind: SocketAddr, interface: Option<&str>, sockbuf: usize) -> Result<std::net::UdpSocket> {
    use std::os::fd::AsRawFd;
    let s = socket2::Socket::new(socket2::Domain::for_address(bind), socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP))?;
    let _ = s.set_recv_buffer_size(sockbuf);
    let _ = s.set_send_buffer_size(sockbuf);
    // Linux caps SO_RCVBUF/SO_SNDBUF at net.core.rmem_max/wmem_max (212992 on a stock VPS: the
    // server's socket got ~416 KB instead of 8 MB and dropped bursts of upload). As root (the
    // server always is, for the TUN) the *FORCE variants ignore those limits.
    #[cfg(target_os = "linux")]
    unsafe {
        let v = sockbuf.min(i32::MAX as usize) as libc::c_int;
        let p = (&v as *const libc::c_int).cast();
        let n = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if s.recv_buffer_size().is_ok_and(|x| x < sockbuf) {
            let _ = libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, p, n);
        }
        if s.send_buffer_size().is_ok_and(|x| x < sockbuf) {
            let _ = libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, p, n);
        }
    }
    if let Some(i) = interface {
        bind_interface(s.as_raw_fd(), i)?;
    }
    s.bind(&bind.into())?;
    s.set_nonblocking(true)?;
    tracing::info!("udp socket {} rcvbuf={:?} sndbuf={:?} if={:?}", s.local_addr()?.as_socket().unwrap(),
        s.recv_buffer_size(), s.send_buffer_size(), interface);
    Ok(s.into())
}

/// Send-side events of the outer sockets that quinn would otherwise only log (once a minute) or
/// not report at all. Shared by every socket of one client / one server.
#[derive(Debug, Default)]
pub struct SockStats {
    /// sendmsg failed with ENOBUFS (an interface queue was full; the datagram is gone).
    pub nobufs: AtomicU64,
    /// Any other send error except EMSGSIZE (also lost).
    pub other_err: AtomicU64,
    /// The socket was not writable (EWOULDBLOCK): quinn keeps the packet and waits.
    pub blocked: AtomicU64,
    /// Woken when a socket reports that its interface cannot reach the server (the client's path
    /// detector waits on it, see `KillableSocket::unreach_at`).
    pub wake: tokio::sync::Notify,
    /// When (ms since the client's epoch, 0 = never) a send on any of the sockets last failed
    /// with an "unreachable" errno: the OS has no usable path at all.
    pub unreach_at: AtomicU64,
}

/// Send errors meaning "this interface cannot reach anything" (no address, no route, link down),
/// as opposed to a full queue (ENOBUFS) or a refused packet.
pub fn is_unreachable(errno: i32) -> bool {
    matches!(errno, libc::EADDRNOTAVAIL | libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENETDOWN)
}

impl SockStats {
    pub fn line(&self) -> String {
        format!("sock_nobufs={} sock_err={} sock_blocked={}", self.nobufs.load(Ordering::Relaxed),
            self.other_err.load(Ordering::Relaxed), self.blocked.load(Ordering::Relaxed))
    }
}

/// quinn's tokio UDP socket, except that send errors are counted (`SockStats`) before being
/// dropped the way quinn drops them.
#[derive(Debug)]
pub struct UdpSock {
    io: tokio::net::UdpSocket,
    state: quinn::udp::UdpSocketState,
    stats: Arc<SockStats>,
    last_log: AtomicU64,
}

impl UdpSock {
    pub fn new(sock: std::net::UdpSocket, stats: Arc<SockStats>) -> io::Result<Arc<Self>> {
        let state = quinn::udp::UdpSocketState::new((&sock).into())?;
        // `MASKI_NO_GRO=1` (test instances): no UDP GRO on this socket, so a packet capture on
        // the host sees every datagram on its own instead of coalesced runs (loss analysis).
        #[cfg(target_os = "linux")]
        if std::env::var_os("MASKI_NO_GRO").is_some() {
            use std::os::fd::AsRawFd;
            let off: libc::c_int = 0;
            // SOL_UDP = 17, UDP_GRO = 104
            unsafe { libc::setsockopt(sock.as_raw_fd(), 17, 104, &off as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
        }
        Ok(Arc::new(Self { io: tokio::net::UdpSocket::from_std(sock)?, state, stats, last_log: AtomicU64::new(0) }))
    }
}

impl UdpSock {
    /// Send and count. Returns what quinn sees (Ok for a dropped datagram, as quinn drops it) and
    /// the errno of a dropped datagram.
    fn send_counted(&self, t: &Transmit) -> (io::Result<()>, Option<i32>) {
        match self.io.try_io(tokio::io::Interest::WRITABLE, || self.state.try_send((&self.io).into(), t)) {
            Ok(()) => (Ok(()), None),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                (Err(e), None)
            }
            // Expected for MTU probes above the interface MTU (quinn ignores it the same way).
            Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => (Ok(()), None),
            Err(e) => {
                if e.raw_os_error() == Some(libc::ENOBUFS) {
                    self.stats.nobufs.fetch_add(1, Ordering::Relaxed);
                } else {
                    let n = self.stats.other_err.fetch_add(1, Ordering::Relaxed);
                    let now = crate::net::secs_now();
                    if self.last_log.swap(now, Ordering::Relaxed) != now || n == 0 {
                        tracing::warn!("udp send to {}: {e}", t.destination);
                    }
                }
                (Ok(()), e.raw_os_error())
            }
        }
    }
}

#[derive(Debug)]
struct SockPoller(Arc<UdpSock>);
impl UdpPoller for SockPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for UdpSock {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SockPoller(self))
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        self.send_counted(t).0
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        loop {
            std::task::ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(n) = self.io.try_io(tokio::io::Interest::READABLE, || self.state.recv((&self.io).into(), bufs, meta)) {
                return Poll::Ready(Ok(n));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }
}

fn secs_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Wraps quinn's socket so the client can (1) black-hole it — every send and receive is
/// dropped, which is how a dying path is simulated — and (2) timestamp the last datagram that
/// arrived on it, which the path-silence detector watches.
pub struct KillableSocket {
    inner: Arc<UdpSock>,
    pub dead: AtomicBool,
    /// Test black hole of the socket's interface (`client::Handle::test_blackhole`): 0 off, 1 every
    /// datagram silently dropped both ways (Wi-Fi associated but dead), 2 sends fail as if the
    /// interface had no route. Separate from `dead`, which only ever goes on.
    pub hole: std::sync::atomic::AtomicU8,
    /// When (ms since `epoch`, 0 = never) a send last failed with an "unreachable" errno
    /// (`is_unreachable`): the interface itself cannot reach the server.
    pub unreach_at: AtomicU64,
    last_rx: Arc<AtomicU64>,
    /// When (ms since `epoch`, 0 = never) a datagram last arrived on this socket itself.
    pub own_rx: AtomicU64,
    /// Sockets this one replaced (`listen_also`), still read: (replaced at, socket).
    prev: std::sync::Mutex<Vec<(Instant, Arc<KillableSocket>)>>,
    epoch: Instant,
    stats: Arc<SockStats>,
    /// `PrimerMode::Auto`: the first datagram this socket sends is checked, and the primer goes
    /// out before it only if its size is one the operators' filter can cut (`first_dgram_safe`).
    primer_guard: AtomicBool,
}

/// After a move the sockets it replaced are still read for this long, at most `PREV_MAX` of them.
///
/// quinn itself keeps reading only the one socket before the current one. On a path whose delay
/// is longer than two moves (a cellular uplink buffer holding packets for 10-15 s, phone log
/// 2026-11-12 16:26), the server always answered an address the client had already closed: it
/// learns a new address only when that socket's packets have crossed the uplink queue, and by
/// then the client had moved twice more. The answers were then lost for as long as the client
/// kept moving (97 s in that log). With the old sockets still open, a late answer arrives.
pub const PREV_KEEP: Duration = Duration::from_secs(60);
pub const PREV_MAX: usize = 12;

impl fmt::Debug for KillableSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KillableSocket({:?}, dead={})", AsyncUdpSocket::local_addr(&*self.inner), self.dead.load(Ordering::Relaxed))
    }
}

impl KillableSocket {
    pub fn new(sock: std::net::UdpSocket, last_rx: Arc<AtomicU64>, epoch: Instant, stats: Arc<SockStats>) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self { inner: UdpSock::new(sock, stats.clone())?, dead: AtomicBool::new(false), hole: Default::default(),
            unreach_at: AtomicU64::new(0), last_rx, own_rx: AtomicU64::new(0), prev: Default::default(), epoch, stats,
            primer_guard: AtomicBool::new(false) }))
    }

    /// `PrimerMode::Auto` for this socket (see `primer_guard`).
    pub fn guard_first_datagram(&self) {
        self.primer_guard.store(true, Ordering::Relaxed);
    }

    fn mark_unreachable(&self) {
        let t = (self.epoch.elapsed().as_millis() as u64).max(1);
        self.unreach_at.store(t, Ordering::Relaxed);
        self.stats.unreach_at.store(t, Ordering::Relaxed);
        self.stats.wake.notify_one();
    }

    /// This socket replaces `old` (a move): keep reading `old` and the sockets it still read, up to
    /// `PREV_KEEP` after each was replaced and `PREV_MAX` of them (newest first).
    pub fn listen_also(&self, old: &Arc<KillableSocket>) {
        let now = Instant::now();
        let mut v: Vec<(Instant, Arc<KillableSocket>)> = std::mem::take(&mut *old.prev.lock().unwrap());
        // The inherited list is already newest first. Reversing it at every move
        // would evict the socket from two moves ago when the list fills up.
        v.insert(0, (now, old.clone()));
        v.retain(|(t, s)| now.saturating_duration_since(*t) < PREV_KEEP && !s.dead.load(Ordering::Relaxed));
        v.truncate(PREV_MAX);
        *self.prev.lock().unwrap() = v;
    }

    /// Sockets still read besides this one.
    pub fn prev_count(&self) -> usize {
        self.prev.lock().unwrap().len()
    }

    /// One datagram from this socket itself (not the earlier ones).
    fn recv_own(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(_)) if self.holed() => continue,
                Poll::Ready(Ok(n)) => {
                    let t = self.epoch.elapsed().as_millis() as u64;
                    self.last_rx.store(t, Ordering::Relaxed);
                    self.own_rx.store(t.max(1), Ordering::Relaxed);
                    return Poll::Ready(Ok(n));
                }
                other => return other,
            }
        }
    }

    fn holed(&self) -> bool {
        self.dead.load(Ordering::Relaxed) || self.hole.load(Ordering::Relaxed) != 0
    }
}

impl AsyncUdpSocket for KillableSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self.dead.load(Ordering::Relaxed) {
            return Ok(());
        }
        match self.hole.load(Ordering::Relaxed) {
            0 => {}
            2 => {
                self.stats.other_err.fetch_add(1, Ordering::Relaxed);
                self.mark_unreachable();
                return Ok(());
            }
            _ => return Ok(()),
        }
        if self.primer_guard.swap(false, Ordering::Relaxed) {
            let first = transmit.segment_size.unwrap_or(transmit.contents.len());
            if !first_dgram_safe(first) {
                tracing::info!("primer before a {first}-byte first datagram on {:?}", self.inner.local_addr().ok());
                send_primer_with(|b| self.inner.io.try_send_to(b, transmit.destination).map(|_| ()));
            }
        }
        let (r, errno) = self.inner.send_counted(transmit);
        if errno.is_some_and(is_unreachable) {
            self.mark_unreachable();
        }
        r
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        match self.recv_own(cx, bufs, meta) {
            Poll::Pending => {}
            r => return r,
        }
        // The sockets this one replaced (`listen_also`): a late answer to one of them still counts.
        // Errors there are not this socket's errors; such a socket is simply not read any more.
        let mut prev = self.prev.lock().unwrap();
        let now = Instant::now();
        prev.retain(|(t, s)| now.saturating_duration_since(*t) < PREV_KEEP && !s.dead.load(Ordering::Relaxed));
        let mut bad = None;
        for (i, (_, s)) in prev.iter().enumerate() {
            match s.recv_own(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => return Poll::Ready(Ok(n)),
                Poll::Ready(Err(_)) => bad = Some(i),
                Poll::Pending => {}
            }
        }
        if let Some(i) = bad {
            prev.remove(i);
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// "No congestion control": a constant window. The inner TCP flows do their own congestion
/// control; this measures what the outer controller costs.
#[derive(Debug, Clone)]
struct Fixed(u64);

impl Controller for Fixed {
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
    fn on_mtu_update(&mut self, _: u16) {}
    fn window(&self) -> u64 {
        self.0
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn initial_window(&self) -> u64 {
        self.0
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

struct FixedFactory(u64);
impl ControllerFactory for FixedFactory {
    fn build(self: Arc<Self>, _: Instant, _: u16) -> Box<dyn Controller> {
        Box::new(Fixed(self.0))
    }
}

/// What the rate controller publishes for stats and for the client to reset it.
#[derive(Debug, Default)]
pub struct RateShared {
    /// Delivery-rate estimate, bytes/s.
    pub bw: AtomicU64,
    pub min_rtt_us: AtomicU64,
    pub window: AtomicU64,
    /// Bumped by the owner after a network change: the controller forgets min RTT and rate.
    pub reset: AtomicU64,
    /// Bumped by the client on every move to a new socket (see `Rate::window`).
    pub moved: AtomicU64,
    /// In-flight bytes + 1 when the window was first asked for after the latest move; 0 = not yet.
    pub move_base: AtomicU64,
    /// Since when (`mono_us`, 0 = not now) the datagram send queue has held a standing backlog
    /// (`TxGate`: at every arrival since then at least `BUSY_MIN_BYTES` / `BUSY_MIN_MS` worth of
    /// the estimate was still queued). While it holds, the sender is limited by our own pacing,
    /// not by the inner flows: `Rate` then takes delivery samples as not app-limited.
    pub q_busy_since_us: AtomicU64,
    /// When the gate last saw that backlog (`mono_us`). The gate only looks when a datagram
    /// arrives: when the inner flows stop sending, `q_busy_since_us` stays set while the queue
    /// drains, so a backlog counts only if it was seen within `BUSY_FRESH`.
    pub q_busy_last_us: AtomicU64,
    /// Bytes of datagrams received from the peer (fed by the owner): the reverse direction's
    /// load, which decides whether an RTT sample can carry the peer's standing queue (`Rate`).
    pub rx_bytes: AtomicU64,
    /// Min RTT re-measurements (drains) done, and how many of them raised the min RTT.
    pub drains: AtomicU64,
    pub raises: AtomicU64,
    /// Bumped by the client on a provider wake or a delayed detector timer.
    /// An ACK of a packet sent before `resumed_at`
    /// may have been read, or sent by the peer, only after that pause: its RTT is the pause, not
    /// the path, and it is not used as a sample.
    pub resumes: AtomicU64,
    pub resumed_at: std::sync::Mutex<Option<Instant>>,
    /// When (`mono_us`, 0 = never) an ACK last acknowledged one of our packets: the client's
    /// detector uses it to see a path that only works towards us (`Client::detector`).
    pub last_ack_us: AtomicU64,
    /// One-shot request from the visible latency chart, in mono_us. Zero when idle.
    pub(crate) rtt_probe_us: AtomicU64,
}

impl RateShared {
    /// A move to a new socket: until the next ACK the window is opened by `MOVE_ALLOW_PKTS`
    /// packets above what is in flight right now.
    pub fn moved(&self) {
        self.move_base.store(0, Ordering::Relaxed);
        self.moved.fetch_add(1, Ordering::Release);
    }

    /// The owner's thread was frozen until `at` (see `resumes`).
    pub fn resumed(&self, at: Instant) {
        // The provider callback can race the detector on a different thread.
        let mut last = self.resumed_at.lock().unwrap();
        if last.is_none_or(|t| at > t) {
            *last = Some(at);
            self.resumes.fetch_add(1, Ordering::Release);
        }
    }
}

/// Microseconds since a process-wide origin (+1, so 0 can mean "never").
pub fn mono_us(t: Instant) -> u64 {
    static T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let t0 = *T0.get_or_init(|| Instant::now() - Duration::from_secs(1));
    t.saturating_duration_since(t0).as_micros() as u64 + 1
}

/// A standing backlog in the datagram send queue (see `RateShared::q_busy_since_us`): at least
/// this many bytes and this much of the rate estimate. An app-limited sender's queue only holds
/// what arrived since quinn's last poll (well under a millisecond of the rate).
const BUSY_MIN_BYTES: u64 = 48 * 1024;
const BUSY_MIN_MS: u64 = 4;
const BUSY_FRESH_US: u64 = 10_000;

impl RateShared {
    /// The send queue holds a backlog now and has since `since` (see `q_busy_since_us`).
    fn busy_since(&self, now: Instant, since: Instant) -> bool {
        let b = self.q_busy_since_us.load(Ordering::Relaxed);
        b != 0 && b <= mono_us(since) && mono_us(now).saturating_sub(self.q_busy_last_us.load(Ordering::Relaxed)) <= BUSY_FRESH_US
    }
}

/// Outer congestion control that ignores loss: in-flight is capped at `gain` x delivery rate x
/// min RTT, which keeps the path's queue at about (gain - 1) x BDP whatever the path's buffer is.
///
/// Why: the inner TCP flows already react to loss (random loss on the home line must not slow the
/// outer connection: quinn's Cubic gave 30-48 Mbit/s there, quinn's BBR ~190 because it enters
/// packet-conservation recovery on every loss). But with no outer limit at all (a fixed window)
/// the whole window sits in the cellular operator's buffer (seconds of queue measured on a weak
/// LTE uplink) and overflows into quinn's drop-oldest datagram queue. With the window bounded, the
/// excess waits in quinn's datagram queue instead, where `TxGate` bounds it by time.
///
/// Rate: acked bytes over the last max(min RTT, 10 ms), max-filtered over clamp(10 x min RTT,
/// 0.5 s, 2 s); samples taken while app-limited only raise it, and the filter does not age while
/// app-limited. With `gain` 2 the window doubles every round trip until the path is full (no
/// separate startup). Min RTT: per-packet ack time minus send time, the minimum since it was last
/// confirmed (see below), the connection started or the last network change.
///
/// Min RTT expiry. The window is gain x rate x min RTT, so a min RTT that is too small for the path
/// (its RTT grew after the connect: a route change, LTE -> 3G behind a modem's NAT, a silent re-hop
/// to a slower path) shrinks the window below the path's BDP; the delivery rate then falls with it,
/// round after round, down to the 16-packet floor (lab: 20 -> 80 ms after connect gave 2 Mbit/s on
/// a 30 Mbit/s line). Under load every sample carries the standing queue (about one BDP), so a
/// plain sliding minimum would take that queue for path RTT and grow the window with every window
/// (on a deep-buffered weak uplink: unbounded queue). Instead (per ACK frame, `frame_end`):
/// - a frame whose smallest sample is within `near(min)` (25 % + 2 ms, at least 27 ms; a frame for
///   a single packet, which the peer acknowledged on its ACK timer, 15 ms more) confirms the min;
/// - min RTT raises come only from samples without a queue of ours: packets sent with no more
///   than `quiet_cap` (a quarter of the BDP by the average rate, at least 4 packets) in flight.
///   Dense frames of such packets (light traffic) that all stay above `near(min)` for 2 s set the
///   min to their smallest sample; sparse ones (idle keepalives) to their smallest less 10 ms;
/// - a drain makes such samples under load: the window drops to `quiet_cap` until in flight is
///   below it, and the dense frames of packets sent after that give the path's RTT. It runs after
///   `expire` (10 s) without a confirming sample, or early: when dense frames have stayed above
///   `gain x 1.25 x min + 10 ms` (more than our own standing queue explains) for 2 RTTs, or when
///   startup ended on a round that far above. Early drains that find nothing back off 1, 2, 4 s;
///   one costs about a round at a quarter of the rate;
/// - nothing raises the min RTT while the peer sends more than an eighth of what we deliver
///   (`RateShared::rx_bytes`): its standing queue sits on our ACK path and would be taken for
///   path RTT, and two ends taking each other's queue into their min RTT ratchet both queues up
///   (lab: upload and download at once, 70 -> 360 ms within 20 s before this rule);
/// - a raise restarts the startup gain (a new path), a sample below the min lowers it at once,
///   and a move to a new socket makes a confirmation due within 2 s.
#[derive(Debug, Clone)]
pub struct Rate {
    /// Debug timeline of losses (`on_congestion_event`).
    born: Instant,
    lost_log: (u64, u64),
    gain: f64,
    startup_gain: f64,
    mtu: u64,
    init: u64,
    window: u64,
    acked: u64,
    /// Bytes acked in the current ACK frame (between `on_end_acks` calls).
    batch: u64,
    hist: std::collections::VecDeque<(Instant, u64)>,
    maxf: std::collections::VecDeque<(Instant, u64)>,
    min_rtt: Option<Duration>,
    reset_seen: u64,
    /// Startup (window gain `STARTUP_GAIN`) until the delivery rate has not grown by 25 % for
    /// three window-limited rounds; again after every reset.
    startup: bool,
    full_bw: u64,
    full_cnt: u32,
    round_end: Option<Instant>,
    /// RTT of the newest acked packet.
    last_rtt: Duration,
    /// Smallest RTT sample of the current queue-check round (one min RTT long) and its end.
    round_min_rtt: Duration,
    round_samples: u32,
    /// Acked packets since the last plateau-check round ended.
    plat_samples: u32,
    qround_end: Option<Instant>,
    /// 1 (default): startup ends on a busy round whose every RTT sample shows a queue; plateau
    /// rounds count when busy. 0: as in `6863145` (one late sample ends startup), for A/B runs.
    mode: u8,
    /// Trace (`RUST_LOG=maski::rate_trace=debug`): ACK frames and window-limited ones since the
    /// last line, the largest RTT sample, when the last line was written.
    tr_acks: u32,
    tr_limited: u32,
    tr_max_rtt: Duration,
    tr_at: Option<Instant>,
    /// quinn's smoothed RTT at the last ACK (its pacer runs at 1.25 x window / smoothed RTT), the
    /// latest delivery-rate sample (B/s) and the acked bytes at the last trace line.
    tr_srtt: Duration,
    tr_sample: u64,
    tr_acked: u64,
    /// In flight per quinn at the last ACK frame, plus bytes sent since (for `window` after a move).
    infl: u64,
    sent_since: u64,
    /// The `shared.moved` count that an ACK has been seen for.
    moved_seen: u64,
    /// Min RTT expiry (zero = never, the behaviour before expiry existed).
    expire: Duration,
    /// When a sample last confirmed the min RTT (within `near(min)`), and the peer's received
    /// bytes at that moment.
    min_at: Option<Instant>,
    rx_at_min: u64,
    acked_at_min: u64,
    /// (time, acked) about every 100 ms over the last second (`avg_rate`), and that rate as of
    /// the last ACK frame.
    slow: std::collections::VecDeque<(Instant, u64)>,
    qrate: u64,
    /// The previous ACK frame (the expiry clock stops while none arrive).
    last_frame: Option<Instant>,
    /// Quiet samples (see `Rate`) since `min_at`: their minimum and count.
    quiet_min: Duration,
    quiet_n: u32,
    /// The same for sparse quiet samples (one packet per ACK frame: keepalives on an idle
    /// connection, acknowledged on the peer's ACK timer).
    sparse_min: Duration,
    sparse_n: u32,
    /// The largest of those sparse samples (the raise log shows the spread: a dozing phone's
    /// late ACKs scatter, a slower path does not).
    sparse_max: Duration,
    /// Send time and in-flight bytes (before it) of each packet in flight, oldest first.
    sent_q: std::collections::VecDeque<(Instant, u64)>,
    drain: Option<Drain>,
    /// The ACK frame being processed (`on_ack` calls up to `on_end_acks`): packets, smallest
    /// sample, all of them quiet; packets and smallest sample that count for a drain.
    fr_n: u32,
    fr_min: Duration,
    fr_quiet: bool,
    fr_dn: u32,
    fr_dmin: Duration,
    /// The last frame was dense (two packets or more).
    fr_dense: bool,
    /// Since when every dense frame's smallest sample was above `gain x 1.25 x min + 10 ms` (no
    /// queue of ours explains that: the min RTT is likely too small), and their packets.
    hi_since: Option<Instant>,
    hi_n: u32,
    /// Early drains (on `hi_since`) back off while they find nothing: gap and next allowed time.
    early_gap: Duration,
    next_early: Option<Instant>,
    /// `shared.resumes` seen, and the latest resume time (see `RateShared::resumes`).
    resumes_seen: u64,
    resumed_at: Option<Instant>,
    /// Packets sent before this were in flight through an outage (see `STALE_GAP`).
    stale_before: Option<Instant>,
    pub shared: Arc<RateShared>,
    /// Pacing gain over the delivery-rate estimate after startup (see `pacing_rate`); 0 = quinn's
    /// own pacer (1.25 x window per smoothed RTT, i.e. 2.5 x the estimate with gain 2).
    pace: f64,
    /// Pacing rate in effect (B/s, 0 = quinn's), the pacing round (one min RTT): its start, end,
    /// bytes sent and lost in it, acked bytes at its start, and the round count (probe cycle).
    pace_rate: u64,
    pr_start: Option<Instant>,
    pr_end: Option<Instant>,
    pr_sent: u64,
    pr_lost: u64,
    pr_acked0: u64,
    pr_n: u64,
    /// Delivery rate (B/s) of each pacing round over the last `PACE_HI_WINDOW`, and until when
    /// the pacer is capped by their maximum (see `update_pace`).
    rounds: std::collections::VecDeque<(Instant, u64)>,
    /// Lost and acked bytes of the last `PACE_AVG_ROUNDS` pacing rounds (`update_pace`).
    rloss: std::collections::VecDeque<(u64, u64)>,
    hi_until: Option<Instant>,
    /// The cap itself (B/s) while `hi_until` holds.
    hi: u64,
    /// Rounds that showed the estimate to be stale under loss (stats / trace).
    policed_n: u64,
    /// ACK frames whose delivery sample counted as pace-limited (trace).
    paced_n: u64,
    /// The latest pacing round that lost more than `PACE_HI_LOSS` (see `update_pace`), and when.
    lossy_round: u64,
    lossy_at: Option<Instant>,
    /// With `pace` 0 (quinn's own pacing): still cap the pacer when a policer shows (the policed
    /// cap of `update_pace`); false = exactly the behaviour before.
    cap: bool,
    /// Ceiling on the pacing rate (B/s, `MASKI_PACE_CAP_MBPS`), applied over whatever the policy
    /// chose. Set by `RateFactory`, not `Rate::new`, so tests do not depend on the environment.
    ceil: Option<u64>,
}

/// A min RTT re-measurement (see `Rate`).
#[derive(Debug, Clone)]
struct Drain {
    start: Instant,
    /// Window during the drain.
    cap: u64,
    /// When in-flight first fell to `cap`; only packets sent after it count.
    reached: Option<Instant>,
    best: Duration,
    n: u32,
    rx0: u64,
    acked0: u64,
}

/// Min RTT expiry when nothing confirms it (BBR uses the same 10 s).
const MIN_RTT_EXPIRE: Duration = Duration::from_secs(10);
/// Quiet samples above `near(min)` for this long (at least `4 x min`) and at least
/// `QUIET_MIN_SAMPLES` of them set the min RTT.
const QUIET_EXPIRE: Duration = Duration::from_secs(2);
const QUIET_MIN_SAMPLES: u32 = 4;
/// A move to a new socket may be a move to a different path: the min RTT must be confirmed
/// within this long after it, or a drain re-measures it.
const MOVE_RECHECK: Duration = Duration::from_secs(2);
/// The peer's ACK delay that a sample of a dense ACK frame may still carry (quinn's default
/// max_ack_delay; a frame for several packets is mostly sent before its timer).
const ACK_SLACK: Duration = Duration::from_millis(25);
/// A sparse sample (an ACK frame for one packet: a keepalive, acknowledged when the peer's ACK
/// timer fires) confirms the min RTT up to this much more: measured 29-36 ms of delay on idle
/// keepalives in the lab. Sparse samples never raise the min RTT.
const SPARSE_EXTRA: Duration = Duration::from_millis(15);
/// Taken off the smallest sparse sample when it re-measures the path (see `expiry`). Subtracting
/// the whole ACK_SLACK made it 15 ms short on a 20 -> 80 ms step (one sample had 10 ms of delay),
/// and the startup gain over 65 ms then grew the window only as fast as the inner slow start.
const SPARSE_DEDUCT: Duration = Duration::from_millis(10);
/// A packet acknowledged this long after it was sent, in the first ACK frame after at least this
/// long without one, waited through an outage: its sample, and those of every packet sent before
/// that frame, measure the outage, not the path. Phone 2026-11-26: after two 9 s LTE outages the
/// held packets' samples (all "quiet": little in flight) raised the min RTT 90 -> 7706 ms and
/// 83 -> 9846 ms, and the window with it (one ACK later a fresh sample lowered it again).
const STALE_GAP: Duration = Duration::from_secs(1);
/// Dense frames above the queue line for this long (at least 2 x the latest RTT) and this many
/// packets start a drain before `expire`.
const EARLY_AFTER: Duration = Duration::from_millis(150);
const EARLY_MIN_PKTS: u32 = 8;
const EARLY_GAP_MIN: Duration = Duration::from_secs(1);
/// Early drains that find the min RTT right back off 1, 2, 4 s. They do fire on a stable path
/// when the rate estimate runs high (ACK compression: our own queue then passes the line); a
/// longer gap would delay the reaction to a real step by as much.
const EARLY_GAP_MAX: Duration = Duration::from_secs(4);
/// The peer's data rate (bytes/s) below which the reverse path is taken to hold no queue of
/// the peer's: at most this, or an eighth of our own rate.
const RX_QUIET_FLOOR: u64 = 25_000;
/// A drain without a usable sample ends after this (at least 4 x the latest RTT).
const DRAIN_MAX: Duration = Duration::from_secs(2);

/// Samples up to this confirm `min`; above it they say the path got slower (25 % + 2 ms, but at
/// least `ACK_SLACK` + 2 ms above `min`).
fn near(min: Duration) -> Duration {
    (min * 5 / 4 + Duration::from_millis(2)).max(min + ACK_SLACK + Duration::from_millis(2))
}

/// Interval of the `maski::rate_trace` lines: `$MASKI_RATE_TRACE_MS`, default 100 ms.
fn trace_every() -> Duration {
    static MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    Duration::from_millis(*MS.get_or_init(|| std::env::var("MASKI_RATE_TRACE_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(100)))
}

const RATE_FLOOR_PKTS: u64 = 16;
const RATE_INIT_PKTS: u64 = 32;
/// Acked packets a queue-check round needs before its smallest RTT can end startup.
const RATE_ROUND_MIN_SAMPLES: u32 = 8;
/// Window gain while starting up. With the steady gain (2) the window only equals the next round
/// of an inner slow start (the rate measured over the last round x 2), so any ACK jitter queued
/// the inner flow in quinn's datagram queue and the gate dropped from it: the first 4 MB download
/// on a 40 Mbit/s / 120 ms lab path took 2.3 s instead of 1.6 s with the fixed window.
const STARTUP_GAIN: f64 = 2.5;
/// Default pacing gain after startup (`Rate::update_pace`); 0 = quinn's own pacer, as before
/// docs/throughput.md. The new pacing (`--cc rate:2:2.5:1:10:1.25`: 1.25 x the estimate and the
/// policed cap) wins behind the home line's policer, but in the lab one inner TCP under 2 %
/// random loss fell to 4-9 Mbit/s with it (old pacing + arq: ~50; the cap's loss signal is not
/// yet robust to random loss), so it stays opt-in.
const PACE_GAIN: f64 = 0.0;
/// Packets allowed above the in-flight bytes after a move, until the first ACK on the new path.
///
/// After an outage quinn's in-flight is full of packets that will never be acked and are not yet
/// declared lost (that needs an ACK of something newer). The PING quinn queues on every rebind is
/// congestion-controlled, so it waited for the next PTO, which had backed off during the outage:
/// lab trace 2026-11-12, in flight 25 178 > window 22 912, "blocked by congestion control" until
/// "PTO fired ... count=4" 0.58 s after the move; on an LTE modem 6.9 s to recover after a
/// 4 s radio outage. The first ACK on the new path makes quinn declare the stale packets lost.
const MOVE_ALLOW_PKTS: u64 = 4;
/// Pacing probe: one round in `PACE_CYCLE` paces at `PACE_PROBE` x the usual rate (see `update_pace`).
const PACE_CYCLE: u64 = 8;
const PACE_PROBE: f64 = 1.25;
/// A pacing round with at least this many packets lost can show a stale estimate (`update_pace`).
const POLICED_MIN_PKTS: u64 = 8;
/// Rounds whose largest delivery rate sets the cap when the estimate turns out stale.
const PACE_HI_WINDOW: Duration = Duration::from_secs(5);
/// While capped: a round losing more than this share sets the cap to its delivery rate, one that
/// sent at the cap with less raises the cap by `PACE_HI_GROW`.
const PACE_HI_LOSS: f64 = 0.04;
const PACE_HI_GROW: f64 = 1.02;
/// Rounds averaged for the policed delivery rate (`update_pace`).
const PACE_AVG_ROUNDS: usize = 8;
/// quinn-paced mode: the policed cap goes after this long without a lossy round.
const CAP_RELEASE: Duration = Duration::from_secs(10);
const PACE_HI_DROP: f64 = 0.9;

/// `MASKI_PACE_CAP_MBPS`: a ceiling on the pacing rate, over the selected policy (`pace`, the
/// policed cap, or quinn's 1.25 x window / smoothed RTT with neither): below it the policy paces as
/// before; above it the pacer runs at the cap. With the default `rate` quinn's pacer
/// ran at ~2.5x the estimate in 2 ms bursts and lost 10-13 % on the the test server path; 550 lost 0-0.2 % at
/// the same speed (2026-11-15). A ceiling, not a fixed rate, so a slow (cellular) client on the same
/// server is paced as before.
fn pace_cap() -> Option<u64> {
    static C: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *C.get_or_init(|| std::env::var("MASKI_PACE_CAP_MBPS").ok().and_then(|v| v.parse::<f64>().ok()).filter(|v| *v > 0.0).map(|v| (v * 1e6 / 8.0) as u64))
}

impl Rate {
    fn new(gain: f64, startup_gain: f64, mode: u8, expire: Duration, pace: f64, mtu: u16) -> Self {
        let mtu = mtu as u64;
        let init = RATE_INIT_PKTS * mtu;
        let s = Self { born: Instant::now(), lost_log: (0, 0), gain, startup_gain, mtu, init, window: init, acked: 0, batch: 0, hist: Default::default(), maxf: Default::default(),
            min_rtt: None, reset_seen: 0, startup: true, full_bw: 0, full_cnt: 0, round_end: None, last_rtt: Duration::ZERO,
            round_min_rtt: Duration::MAX, round_samples: 0, plat_samples: 0, qround_end: None, mode,
            tr_acks: 0, tr_limited: 0, tr_max_rtt: Duration::ZERO, tr_at: None, tr_srtt: Duration::ZERO, tr_sample: 0, tr_acked: 0, infl: 0, sent_since: 0, moved_seen: 0,
            expire, min_at: None, rx_at_min: 0, acked_at_min: 0, slow: Default::default(), qrate: 0, last_frame: None, quiet_min: Duration::MAX, quiet_n: 0, sparse_min: Duration::MAX, sparse_n: 0, sparse_max: Duration::ZERO, sent_q: Default::default(), drain: None,
            fr_n: 0, fr_min: Duration::MAX, fr_quiet: true, fr_dn: 0, fr_dmin: Duration::MAX, fr_dense: false, hi_since: None, hi_n: 0,
            early_gap: EARLY_GAP_MIN, next_early: None, resumes_seen: 0, resumed_at: None, stale_before: None,
            shared: Default::default(), pace, pace_rate: 0, pr_start: None, pr_end: None, pr_sent: 0, pr_lost: 0, pr_acked0: 0, pr_n: 0, rounds: Default::default(), rloss: Default::default(), hi_until: None, hi: 0, policed_n: 0, paced_n: 0, lossy_round: 0, lossy_at: None, cap: false, ceil: None };
        s.shared.window.store(init, Ordering::Relaxed);
        s
    }

    fn check_reset(&mut self) {
        let r = self.shared.reset.load(Ordering::Relaxed);
        if r != self.reset_seen {
            self.reset_seen = r;
            self.min_rtt = None;
            self.hi_until = None;
            self.rounds.clear();
            self.rloss.clear();
            self.hist.clear();
            self.maxf.clear();
            self.window = self.init;
            self.startup = true;
            self.full_bw = 0;
            self.full_cnt = 0;
            self.round_end = None;
            self.round_min_rtt = Duration::MAX;
            self.round_samples = 0;
            self.qround_end = None;
            self.min_at = None;
            self.quiet_min = Duration::MAX;
            self.quiet_n = 0;
            self.drain = None;
            self.hi_since = None;
            self.hi_n = 0;
            self.early_gap = EARLY_GAP_MIN;
            self.next_early = None;
        }
    }

    pub fn bw(&self) -> u64 {
        self.maxf.front().map_or(0, |x| x.1)
    }

    /// Acked bytes per second over the last second or so (not max-filtered: ACK compression
    /// inflates `bw`, measured 5x on an 8 Mbit/s downlink with the uplink loaded too). Falls back
    /// to `bw` before there is a span of 200 ms.
    fn avg_rate(&self, now: Instant) -> u64 {
        match self.slow.front() {
            // Not across a silence (an outage, a pause): that average says nothing about the path.
            Some(&(t, a)) if now.saturating_duration_since(t) >= Duration::from_millis(200)
                && now.saturating_duration_since(t) <= Duration::from_millis(1500) =>
                ((self.acked - a) as f64 / now.saturating_duration_since(t).as_secs_f64()) as u64,
            _ => self.bw(),
        }
    }

    /// In-flight bytes that cannot build a queue of ours worth mentioning: a quarter of the
    /// estimated BDP (by the smaller of the max-filtered and the average rate), at least 4 packets.
    fn quiet_cap(&self, min: Duration) -> u64 {
        ((self.bw().min(self.qrate) as f64 * min.as_secs_f64() / 4.0) as u64).max(4 * self.mtu)
    }

    /// The min RTT was confirmed (or re-measured) now.
    fn confirm(&mut self, now: Instant) {
        self.min_at = Some(now);
        self.acked_at_min = self.acked;
        self.rx_at_min = self.shared.rx_bytes.load(Ordering::Relaxed);
        self.quiet_min = Duration::MAX;
        self.quiet_n = 0;
        self.sparse_min = Duration::MAX;
        self.sparse_n = 0;
        self.sparse_max = Duration::ZERO;
    }

    /// Did the peer send little enough between `rx0` and now (`span`), compared with what we
    /// delivered (`acked0` on), that the reverse path holds no queue of its own? Its standing
    /// queue would be in every RTT sample. A one-way transfer's reverse traffic is the inner
    /// ACKs, a few % of it.
    fn rx_quiet(&self, rx0: u64, acked0: u64, span: Duration) -> bool {
        let secs = span.as_secs_f64().max(1e-3);
        let rx = self.shared.rx_bytes.load(Ordering::Relaxed).saturating_sub(rx0) as f64 / secs;
        let own = self.acked.saturating_sub(acked0) as f64 / secs;
        let q = rx <= (own / 8.0).max(RX_QUIET_FLOOR as f64);
        tracing::debug!(target: "maski::rate", "reverse {rx:.0} B/s, own {own:.0} B/s over {span:?}: quiet {q}");
        q
    }

    /// A re-measured path RTT `cand` (from quiet samples or a drain): raise the min RTT to it when
    /// it is clearly above, and the reverse path was quiet; confirm the old one otherwise.
    fn remeasured(&mut self, now: Instant, cand: Duration, quiet: bool, how: &str) {
        let Some(min) = self.min_rtt else { return };
        if cand > near(min) && quiet {
            self.min_rtt = Some(cand);
            self.shared.raises.fetch_add(1, Ordering::Relaxed);
            // A different path: ramp up as on a fresh connection (startup gain), not with the
            // steady gain behind the inner flows' slow start (that made the gate drop from it).
            self.startup = true;
            self.full_bw = 0;
            self.full_cnt = 0;
            self.round_end = None;
            self.qround_end = None;
            self.round_min_rtt = Duration::MAX;
            self.round_samples = 0;
            tracing::info!(target: "maski::rate", "min rtt {:.1} -> {:.1} ms ({how})", min.as_secs_f64() * 1e3, cand.as_secs_f64() * 1e3);
            self.early_gap = EARLY_GAP_MIN;
        } else {
            tracing::debug!(target: "maski::rate", "min rtt {:.1} ms kept ({how}: {:.1} ms, reverse quiet {quiet})",
                min.as_secs_f64() * 1e3, cand.as_secs_f64() * 1e3);
            self.early_gap = (self.early_gap * 2).min(EARLY_GAP_MAX);
        }
        self.next_early = Some(now + self.early_gap);
        self.hi_since = None;
        self.hi_n = 0;
        self.confirm(now);
    }

    /// End of an ACK frame: its smallest sample confirms the min RTT, or counts as quiet, as above
    /// the queue line, or for a drain. Only dense frames (two packets or more: sent on the peer's
    /// ACK threshold, not its timer) count for anything that can raise the min RTT.
    fn frame_end(&mut self, now: Instant) {
        let (n, smin, quiet, dn, dmin) = (self.fr_n, self.fr_min, self.fr_quiet, self.fr_dn, self.fr_dmin);
        self.fr_n = 0;
        self.fr_min = Duration::MAX;
        self.fr_quiet = true;
        self.fr_dn = 0;
        self.fr_dmin = Duration::MAX;
        let Some(min) = self.min_rtt else { return };
        if n == 0 || self.expire.is_zero() {
            return;
        }
        let dense = n >= 2;
        self.fr_dense = dense;
        if smin <= near(min) + if dense { Duration::ZERO } else { SPARSE_EXTRA } {
            self.confirm(now);
        } else if dense && quiet {
            self.quiet_min = self.quiet_min.min(smin);
            self.quiet_n += 1;
        } else if quiet {
            self.sparse_min = self.sparse_min.min(smin);
            self.sparse_max = self.sparse_max.max(smin);
            self.sparse_n += 1;
        }
        if dense {
            let hi = min.mul_f64(self.gain * 1.25) + Duration::from_millis(10);
            if smin > hi {
                self.hi_since.get_or_insert(now);
                self.hi_n += n;
            } else {
                self.hi_since = None;
                self.hi_n = 0;
            }
            if let Some(d) = &mut self.drain {
                if dn > 0 {
                    d.best = d.best.min(dmin);
                    d.n += dn;
                }
            }
        }
    }

    /// Min RTT expiry, once per ACK frame (see `Rate`).
    fn expiry(&mut self, now: Instant, in_flight: u64) {
        let Some(min) = self.min_rtt else { return };
        if self.expire.is_zero() {
            return;
        }
        if self.min_at.is_none() || (self.startup && self.fr_dense) {
            // Startup fills the path's queue on purpose: its samples under load say nothing about
            // the path. (Idle in startup, which a connection stays in until it first carries
            // load, the quiet rules below still apply.)
            self.confirm(now);
            self.hi_since = None;
            self.hi_n = 0;
            return;
        }
        if let Some(d) = &mut self.drain {
            if d.reached.is_none() && in_flight <= d.cap {
                d.reached = Some(now);
            }
            let to = DRAIN_MAX.max(self.last_rtt * 4);
            let done = match d.reached {
                Some(r) => d.n >= 1 && now >= r + d.best + (d.best / 4).max(Duration::from_millis(10)),
                None => false,
            };
            if done || now.saturating_duration_since(d.start) >= to {
                let d = self.drain.take().unwrap();
                if d.n == 0 {
                    tracing::debug!(target: "maski::rate", "drain: no sample in {:?}", now - d.start);
                    self.confirm(now);
                } else {
                    let quiet = self.rx_quiet(d.rx0, d.acked0, now - d.start);
                    self.remeasured(now, d.best, quiet, "drain");
                }
            }
            return;
        }
        let since = now.saturating_duration_since(self.min_at.unwrap());
        let early = self.hi_since.is_some_and(|t| now.saturating_duration_since(t) >= EARLY_AFTER.max(self.last_rtt * 2))
            && self.hi_n >= EARLY_MIN_PKTS && self.next_early.is_none_or(|t| now >= t);
        let quiet_due = since >= QUIET_EXPIRE.max(min * 4);
        if quiet_due && self.quiet_n >= QUIET_MIN_SAMPLES {
            let quiet = self.rx_quiet(self.rx_at_min, self.acked_at_min, since);
            let cand = self.quiet_min;
            self.remeasured(now, cand, quiet, "quiet samples");
        } else if quiet_due && self.sparse_n >= QUIET_MIN_SAMPLES {
            // Idle: every keepalive came back late. Their smallest sample less SPARSE_DEDUCT as the
            // path RTT: a keepalive's ACK waits 0-36 ms (0 when it rides on a packet of the
            // peer's), so this errs either way by tens of ms at most; a dense sample under load
            // lowers it, and a 25 % error does not shrink the window below the path's BDP.
            let quiet = self.rx_quiet(self.rx_at_min, self.acked_at_min, since);
            let cand = self.sparse_min.saturating_sub(SPARSE_DEDUCT);
            let how = format!("sparse samples: {}, largest {:.0} ms", self.sparse_n, self.sparse_max.as_secs_f64() * 1e3);
            self.remeasured(now, cand, quiet, &how);
        } else if self.startup {
        } else if since >= self.expire || early {
            // While the peer sends a lot no drain can raise the min RTT (see `rx_quiet`): skip it.
            // Upload and download at once on a weak link otherwise drained every few seconds on
            // both ends, cost ~20 % of the download and doubled the gate drops (lab).
            if !self.rx_quiet(self.rx_at_min, self.acked_at_min, since) {
                self.confirm(now);
                self.hi_since = None;
                self.hi_n = 0;
                self.next_early = Some(now + EARLY_GAP_MAX);
                return;
            }
            self.start_drain(now, min, in_flight, if early { "early" } else { "expiry" });
        }
    }

    /// Pacing (`pace` > 0), once per ACK frame. quinn's pacer sends at 1.25 x window / smoothed
    /// RTT = 2.5 x the estimate with window gain 2: every burst of the inner flows went out at
    /// up to 2.5x the path's rate, and a policer cut it (see docs). With `pace` the pacer runs at
    /// `pace` x the estimate after startup; one round (min RTT) in `PACE_CYCLE` at
    /// `PACE_PROBE` x that, so the estimate can still grow when the inner flows want more.
    /// When the estimate turns out stale under loss the pacer is capped by the delivery rate
    /// (see below); above the cap the inner flows' excess waits in quinn's datagram queue, where
    /// `TxGate` (or quinn's drop-oldest) signals them. Startup and drains keep quinn's pacing.
    fn update_pace(&mut self, now: Instant, bw: u64, min_rtt: Duration) {
        self.pace_policy(now, bw, min_rtt);
        // The ceiling clamps the policy's rate; with 0 (quinn's pacer) quinn's rate is what it
        // clamps. It used to return before the policy, so with `pace` or `cap` the env value
        // replaced the policy and below it handed pacing back to quinn. The clamped rate is stored:
        // the policy reads it back as what the pacer ran at (`eff`, `at_cap`), so while the ceiling
        // binds the policed cap (above it) keeps growing on clean rounds, as when it does not bind.
        if let Some(c) = self.ceil {
            if self.pace_rate > 0 {
                self.pace_rate = self.pace_rate.min(c);
            } else {
                let q = if self.tr_srtt.is_zero() { u64::MAX } else { (self.window as f64 * 1.25 / self.tr_srtt.as_secs_f64()) as u64 };
                self.pace_rate = if q > c { c } else { 0 };
            }
        }
    }

    /// The pacing policy of `update_pace`, before the `MASKI_PACE_CAP_MBPS` ceiling.
    fn pace_policy(&mut self, now: Instant, bw: u64, min_rtt: Duration) {
        if (self.pace <= 0.0 && !self.cap) || self.startup || self.drain.is_some() || bw == 0 {
            self.pace_rate = 0;
            self.pr_start = None;
            return;
        }
        // What the pacer runs at: ours, or quinn's own (1.25 x window / smoothed RTT).
        let eff = if self.pace_rate > 0 {
            self.pace_rate as f64
        } else if self.tr_srtt.is_zero() {
            f64::MAX
        } else {
            self.window as f64 * 1.25 / self.tr_srtt.as_secs_f64()
        };
        if self.pr_end.is_none_or(|t| now >= t) {
            if let Some(t0) = self.pr_start {
                let dt = now.saturating_duration_since(t0).as_secs_f64().max(1e-3);
                let (sent, acked, lost) = (self.pr_sent, self.acked - self.pr_acked0, self.pr_lost);
                let d = (acked as f64 / dt) as u64;
                self.rounds.push_back((now, d));
                while self.rounds.front().is_some_and(|x| now.saturating_duration_since(x.0) > PACE_HI_WINDOW) {
                    self.rounds.pop_front();
                }
                let dmax = self.rounds.iter().map(|x| x.1).max().unwrap_or(0);
                // A stale estimate: this round lost packets while every round for the last
                // PACE_HI_WINDOW delivered far less than the estimate (but not so little that the
                // connection is just lightly used). A policer behind the home line lets ~850 Mbit/s
                // through for a few seconds (its bucket), then ~500: the estimate stays at 850
                // (samples taken below the window only raise it), the pacer let the inner flows'
                // bursts out at that rate and the policer cut single packets of all of them.
                // Random loss on a busy link does not trigger this (its delivery keeps up with the
                // estimate); on a lightly used one the cap only applies above a quarter of it.
                // While capped: a round that lost more than PACE_HI_LOSS (random loss on a cellular
                // link is 1-3 % and does not trigger it) sets the cap to what it delivered; one
                // that sent at the cap with less loss raises the cap by PACE_HI_GROW.
                // The cap holds until it no longer binds (it grew to the estimate x pace): no
                // timeout, so it never lets the pacer jump back to a stale estimate. It moves by
                // rounds: one that lost more than PACE_HI_LOSS (random loss on a cellular link is
                // 1-3 % and does not count) sets it to what it delivered, at most PACE_HI_DROP
                // lower; one that sent at the cap with less loss and delivered nearly all of it
                // raises it by PACE_HI_GROW (a probe that only brought loss leaves it). Under arq
                // the inner flows do not see a probe's loss.
                // Policed: a round that lost more than PACE_HI_LOSS (random loss on a cellular
                // link is 1-3 % and does not count) while the pacer ran above what the last
                // PACE_AVG_ROUNDS rounds delivered on average. The max-filtered estimate runs
                // ~10 % above a policer's rate (ACK jitter: the max of many noisy samples), and
                // pacing at it lost 13-14 % on a 100 Mbit/s policer in the lab (arq resent all
                // of it). The cap = that average delivery, and it holds until it no longer binds
                // (it grew to the estimate x pace): no timeout, so it never lets the pacer jump
                // back to a stale estimate. A lossy round lowers it to the average again (at most
                // PACE_HI_DROP per round: a round in which the inner flows all backed off
                // delivers far less than the path takes); a clean round that sent at the cap and
                // delivered nearly all of it raises it by PACE_HI_GROW. A probe that brings only
                // loss so leaves it where it was; under arq the inner flows do not see that loss.
                // Loss share among the packets this round heard about (acked + lost: both are
                // feedback on what went out about a round trip ago). Against the bytes *sent* in
                // the round it grew as the rate fell, and with 2 % random loss the cap ratcheted
                // down to 15 Mbit/s on a 100 Mbit/s lab path.
                // ... and over the last PACE_AVG_ROUNDS rounds, not one: QUIC declares losses in
                // bunches, and one round of a lab path with 2 % random loss showed 5 % (10 of ~190
                // packets) and capped a single inner flow, which then ratcheted down to 4-7 Mbit/s
                // (arq with the old pacing: ~50). A policer's loss is sustained (or, when the
                // bucket runs out under a stale estimate, large enough to tip 8 rounds at once).
                let capped = self.hi_until.is_some();
                self.rloss.push_back((lost, acked));
                while self.rloss.len() > PACE_AVG_ROUNDS {
                    self.rloss.pop_front();
                }
                let (sl, sa) = self.rloss.iter().fold((0u64, 0u64), |a, x| (a.0 + x.0, a.1 + x.1));
                let frac = sl as f64 / (sl + sa).max(1) as f64;
                let lossy = lost > 0 && sl >= POLICED_MIN_PKTS * self.mtu && frac > PACE_HI_LOSS;
                let n = self.rounds.len().min(PACE_AVG_ROUNDS);
                let davg = if n == 0 { d } else { self.rounds.iter().rev().take(n).map(|x| x.1).sum::<u64>() / n as u64 };
                let at_cap = sent as f64 >= 0.8 * self.pace_rate as f64 * dt;
                if lossy {
                    self.lossy_round = self.pr_n;
                    self.lossy_at = Some(now);
                }
                let floor = RATE_FLOOR_PKTS * self.mtu * 10;
                // One loss burst = one cut: it stays in the PACE_AVG_ROUNDS sum for that many
                // rounds, and every one of them with a single lost packet cut the cap again (by up
                // to PACE_HI_DROP each), so the cap only ratcheted down (the test server, 2026-11-14).
                if lossy && capped {
                    self.hi = self.hi.min(davg.max((self.hi as f64 * PACE_HI_DROP) as u64)).max(floor);
                    self.policed_n += 1;
                    self.rloss.clear();
                } else if lossy && eff > 1.03 * davg as f64 && davg * 4 >= bw {
                    self.hi = davg.max(floor);
                    self.hi_until = Some(now);
                    self.policed_n += 1;
                    self.rloss.clear();
                    tracing::debug!(target: "maski::rate", "policed, round {}: sent {:.0} acked {d} B/s (avg {davg}), lost {lost} B, bw {bw}, max delivered {dmax} B/s",
                        self.pr_n, sent as f64 / dt);
                } else if capped && !lossy && at_cap && d as f64 >= 0.9 * self.pace_rate as f64 {
                    self.hi = (self.hi as f64 * PACE_HI_GROW) as u64;
                }
                // Paced samples pull the estimate to the cap, so hi >= bw x pace almost never
                // holds once capped: also release after CAP_RELEASE without a lossy round (the
                // estimate is no longer stale by then).
                if capped && self.pace > 0.0
                    && (self.hi as f64 >= bw as f64 * self.pace || self.lossy_at.is_none_or(|t| now.saturating_duration_since(t) > CAP_RELEASE))
                {
                    self.hi_until = None;
                }
                // With quinn's pacing (pace 0) the cap goes after CAP_RELEASE without a lossy
                // round: back to the old behaviour on a path that no longer polices. If the
                // policer is still there, its first lossy round caps again (arq hides that loss).
                if capped && self.pace <= 0.0 && self.lossy_at.is_none_or(|t| now.saturating_duration_since(t) > CAP_RELEASE) {
                    self.hi_until = None;
                }
            }
            self.pr_n += 1;
            self.pr_start = Some(now);
            self.pr_end = Some(now + min_rtt.max(Duration::from_millis(10)));
            self.pr_sent = 0;
            self.pr_lost = 0;
            self.pr_acked0 = self.acked;
        }
        // Probe: one round in PACE_CYCLE; and every round while our own queue holds a backlog
        // and no round of the last PACE_CYCLE lost more than PACE_HI_LOSS. Pacing at the
        // estimate, the estimate itself grows only by what a probe delivers: with one probe in 8
        // rounds an upload whose startup had ended at 36 Mbit/s on a 100 Mbit/s path was still
        // at 42 after 20 s (lab). While the inner flows want more and the path does not drop,
        // each round now probes (+25 %, like startup); a policer's first lossy probe stops that
        // for PACE_CYCLE rounds (about 1/8 of the rounds then lose ~20 %: arq resends that).
        let busy = self.shared.busy_since(now, now);
        let probe = self.pr_n % PACE_CYCLE == 0 || (busy && self.pr_n >= self.lossy_round + PACE_CYCLE);
        if self.pace <= 0.0 {
            // quinn's pacing unless capped; the cap itself is probed by PACE_HI_GROW.
            self.pace_rate = if self.hi_until.is_some() { self.hi.max(RATE_FLOOR_PKTS * self.mtu * 10) } else { 0 };
            return;
        }
        let g = if probe { self.pace * PACE_PROBE } else { self.pace };
        let mut rate = bw as f64 * g;
        if self.hi_until.is_some() {
            rate = rate.min(self.hi as f64);
        }
        self.pace_rate = (rate as u64).max(RATE_FLOOR_PKTS * self.mtu * 10);
    }

    fn start_drain(&mut self, now: Instant, min: Duration, in_flight: u64, why: &str) {
        tracing::debug!(target: "maski::rate", "drain ({why}): min {:.1} ms unconfirmed for {:?}", min.as_secs_f64() * 1e3,
            self.min_at.map(|t| now.saturating_duration_since(t)));
        self.shared.drains.fetch_add(1, Ordering::Relaxed);
        let cap = self.quiet_cap(min);
        self.drain = Some(Drain { start: now, cap, reached: (in_flight <= cap).then_some(now), best: Duration::MAX, n: 0,
            rx0: self.shared.rx_bytes.load(Ordering::Relaxed), acked0: self.acked });
    }
}

impl Controller for Rate {
    fn take_rtt_probe(&mut self, now: Instant) -> bool {
        let request = &self.shared.rtt_probe_us;
        if request.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let at = request.swap(0, Ordering::Relaxed);
        at != 0 && mono_us(now).saturating_sub(at) < 1_000_000
    }

    fn allow_rtt_sample(&mut self, sent: Instant) -> bool {
        let r = self.shared.resumes.load(Ordering::Acquire);
        if r != self.resumes_seen {
            self.resumes_seen = r;
            self.resumed_at = *self.shared.resumed_at.lock().unwrap();
        }
        self.resumed_at.is_none_or(|t| sent >= t)
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, _app_limited: bool, rtt: &quinn_proto::RttEstimator) {
        self.shared.last_ack_us.store(mono_us(now), Ordering::Relaxed);
        self.check_reset();
        self.tr_srtt = rtt.get();
        self.acked += bytes;
        self.batch += bytes;
        if !self.allow_rtt_sample(sent) {
            // Sent before our thread was frozen: its ACK was read late (see `RateShared::resumes`).
            while self.sent_q.front().is_some_and(|x| x.0 <= sent) {
                self.sent_q.pop_front();
            }
            return;
        }
        let s = now.saturating_duration_since(sent);
        if s > STALE_GAP && self.last_frame.is_some_and(|t| now.saturating_duration_since(t) > STALE_GAP)
            && self.stale_before.is_none_or(|t| t < now) {
            tracing::debug!(target: "maski::rate", "sample {:.0} ms after {:?} without ACKs: packets sent until now ignored",
                s.as_secs_f64() * 1e3, self.last_frame.map(|t| now.saturating_duration_since(t)));
            self.stale_before = Some(now);
        }
        if self.stale_before.is_some_and(|t| sent < t) {
            while self.sent_q.front().is_some_and(|x| x.0 <= sent) {
                self.sent_q.pop_front();
            }
            return;
        }
        self.last_rtt = s;
        self.round_min_rtt = self.round_min_rtt.min(s);
        self.round_samples += 1;
        self.plat_samples += 1;
        // In flight when this packet was sent (packets of one datagram share the send time).
        while self.sent_q.front().is_some_and(|x| x.0 < sent) {
            self.sent_q.pop_front();
        }
        let infl_at = self.sent_q.front().filter(|x| x.0 == sent).map(|x| x.1);
        if s.is_zero() {
            return;
        }
        let Some(m) = self.min_rtt else {
            self.min_rtt = Some(s);
            return;
        };
        // Per ACK frame (see `frame_end`).
        self.fr_n += 1;
        self.fr_min = self.fr_min.min(s);
        self.fr_quiet &= infl_at.is_some_and(|x| x <= self.quiet_cap(m));
        if self.drain.as_ref().is_some_and(|d| d.reached.is_some_and(|r| sent >= r)) {
            self.fr_dn += 1;
            self.fr_dmin = self.fr_dmin.min(s);
        }
        if s < m {
            self.min_rtt = Some(s);
        }
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, _pn: u64) {
        if self.sent_q.len() >= 1 << 16 {
            self.sent_q.pop_front();
        }
        self.sent_q.push_back((now, self.infl + self.sent_since));
        self.sent_since += bytes;
        self.pr_sent += bytes;
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, _quinn_app_limited: bool, _largest: Option<u64>) {
        self.check_reset();
        self.infl = in_flight;
        self.sent_since = 0;
        let m = self.shared.moved.load(Ordering::Acquire);
        if m != self.moved_seen {
            // An ACK after the move: quinn now declares the old path's packets lost by itself.
            self.moved_seen = m;
            self.shared.move_base.store(0, Ordering::Relaxed);
            // The new socket may take a different path: re-measure soon unless confirmed.
            if let Some(t) = self.min_at {
                if !self.expire.is_zero() {
                    self.min_at = Some(t.min(now.checked_sub(self.expire.saturating_sub(MOVE_RECHECK)).unwrap_or(t)));
                }
            }
        }
        // App-limited = the window was not full when this ACK arrived (in flight before it < window
        // minus two packets). quinn's own flag is useless here: it is false whenever its last poll
        // sent a packet, i.e. almost always while datagrams trickle in, so an idle pause or an inner
        // flow in recovery used to age the estimate down (measured: 27 -> 1.2 Mbit/s between two
        // downloads, window 814 -> 62 KB, the next download then ramped behind the inner slow start).
        let pre = in_flight + std::mem::take(&mut self.batch);
        // A drain limits the window on purpose: its ACKs only raise the rate, as app-limited ones.
        let app_limited = pre + 2 * self.mtu < self.window || self.drain.is_some();
        if self.slow.back().is_none_or(|x| now.saturating_duration_since(x.0) >= Duration::from_millis(100)) {
            self.slow.push_back((now, self.acked));
            while self.slow.len() > 2 && now.saturating_duration_since(self.slow[1].0) >= Duration::from_secs(1) {
                self.slow.pop_front();
            }
        }
        self.qrate = self.avg_rate(now);
        // Nothing came back for a while (an outage, the peer gone quiet): no sample could confirm
        // the min RTT meanwhile, so that time does not count towards its expiry. Without this a
        // 10 s outage made the server drain (window 4 packets) right when it flushed the held
        // packets: at 400 ms RTT one inner download then stalled 55 s instead of ~10 (lab).
        if let (Some(t), Some(m)) = (self.last_frame, self.min_at) {
            let gap = now.saturating_duration_since(t);
            if gap > Duration::from_secs(1) {
                self.min_at = Some(m + gap);
                self.hi_since = None;
                self.hi_n = 0;
            }
        }
        self.last_frame = Some(now);
        self.frame_end(now);
        self.expiry(now, in_flight);
        let Some(min_rtt) = self.min_rtt else { return };
        self.hist.push_back((now, self.acked));
        let span = min_rtt.max(Duration::from_millis(10));
        while self.hist.len() > 2 && now.saturating_duration_since(self.hist[1].0) >= span {
            self.hist.pop_front();
        }
        let (t0, a0) = self.hist[0];
        let dt = now.saturating_duration_since(t0);
        // Pace-limited: our pacer ran below what the inner flows offered for the whole sample
        // (the send queue held a backlog since before it started). Such a sample is what the path
        // delivers at our rate, so it may lower the estimate, as a window-limited one (BBR's
        // rule). Without it the estimate taken while a policer's bucket lasted (850 Mbit/s on the
        // home line) stayed for good after the policer fell to 500: samples below an unfilled
        // window only ever raised it.
        let paced = self.pace_rate > 0 && self.shared.busy_since(now, t0);
        let app_limited = app_limited && !paced;
        if paced {
            self.paced_n += 1;
        }
        if dt >= span / 2 && dt > Duration::ZERO {
            let sample = ((self.acked - a0) as f64 / dt.as_secs_f64()) as u64;
            self.tr_sample = sample;
            if !app_limited || sample > self.bw() {
                while self.maxf.back().is_some_and(|x| x.1 <= sample) {
                    self.maxf.pop_back();
                }
                self.maxf.push_back((now, sample));
            }
            if !app_limited {
                let age = (min_rtt * 10).clamp(Duration::from_millis(500), Duration::from_secs(2));
                while self.maxf.len() > 1 && now.saturating_duration_since(self.maxf[0].0) > age {
                    self.maxf.pop_front();
                }
            }
        }
        let bw = self.bw();
        // Pipe full: an ACK whose packet waited in a queue as long as the path's min RTT, window-
        // limited or not (an inner flow that fills a deep buffer by itself never fills our window;
        // without this the startup gain stayed for good: on a 3 Mbit/s uplink with a 300 KB buffer
        // the ping p95 under upload went from ~175 to ~210 ms),
        // or a window-limited round (one min RTT) that did not raise the rate by 25 %, three
        // times in a row.
        //
        // Mode 1 takes the smallest RTT sample of a round (one min RTT, at least
        // RATE_ROUND_MIN_SAMPLES acked packets) instead of the newest sample. On cellular one late
        // ACK (radio scheduling, ACKs released in bursts) is ordinary: on the phone's LTE it ended
        // startup at 8 Mbit/s, after which the window (2 x rate x min RTT while the real RTT was
        // 1.2-1.5 x the min) held the inner flow's ramp back (window-limited on most ACKs for the
        // first 1.5 s of a 20 MB download). A standing queue raises every sample of a round, so
        // a lower threshold (1.5 x min + 10 ms) still ends startup as early as mode 0 on a deep
        // 3 Mbit/s buffer (lab: same ping p95 and gate drops). An idle connection's few samples
        // (keepalives, the request, a delayed ACK) never make a round: they ended startup before
        // the first download in an earlier version.
        let queue_thr = min_rtt * 2 + Duration::from_millis(10);
        if self.mode == 0 {
            if self.startup && self.last_rtt > queue_thr {
                self.startup = false;
                tracing::debug!(target: "maski::rate", "startup done at {} B/s: rtt {:?} min {min_rtt:?}", self.bw(), self.last_rtt);
            }
        } else if self.qround_end.is_none_or(|t| now >= t) {
            let round_thr = min_rtt * 3 / 2 + Duration::from_millis(10);
            if self.startup && self.qround_end.is_some() && self.round_samples >= RATE_ROUND_MIN_SAMPLES && self.round_min_rtt > round_thr {
                self.startup = false;
                tracing::debug!(target: "maski::rate", "startup done at {} B/s: round min rtt {:?} min {min_rtt:?}", self.bw(), self.round_min_rtt);
                // A startup overshoot raises a round's RTT to 1.5-2 x min; far above the queue
                // line the path itself got slower (the step-up case, idle before): re-measure now.
                if !self.expire.is_zero() && self.round_min_rtt > min_rtt.mul_f64(self.gain * 1.25) + Duration::from_millis(10) {
                    self.start_drain(now, min_rtt, in_flight, "startup ended far above the min");
                }
            }
            self.round_min_rtt = Duration::MAX;
            self.round_samples = 0;
            self.qround_end = Some(now + min_rtt.max(Duration::from_millis(20)));
        }
        // Plateau rounds (one min RTT): mode 0 counts only window-limited ones; mode 1 also those
        // with at least RATE_ROUND_MIN_SAMPLES acked packets (an inner flow that has stopped
        // growing below the window is done starting up too).
        let due = self.round_end.is_none_or(|t| now >= t);
        let robust = self.mode == 1;
        let busy = !app_limited || (robust && self.plat_samples >= RATE_ROUND_MIN_SAMPLES);
        if self.startup && busy && due {
            if bw * 4 >= self.full_bw * 5 {
                self.full_bw = bw;
                self.full_cnt = 0;
            } else {
                self.full_cnt += 1;
                if self.full_cnt >= 3 {
                    self.startup = false;
                    tracing::debug!(target: "maski::rate", "startup done at {bw} B/s");
                }
            }
        }
        if due && (busy || robust) {
            self.round_end = Some(now + min_rtt);
            self.plat_samples = 0;
        }
        let old = self.shared.bw.load(Ordering::Relaxed);
        if bw * 10 < old * 7 || bw * 10 > old * 13 {
            tracing::debug!(target: "maski::rate", "bw {old} -> {bw} B/s app_limited={app_limited} in_flight={in_flight} win={} maxf={} hist={}",
                self.window, self.maxf.len(), self.hist.len());
        }
        if let Some(d) = &self.drain {
            self.window = d.cap;
        } else if bw > 0 {
            let gain = if self.startup { self.gain.max(self.startup_gain) } else { self.gain };
            let w = (gain * bw as f64 * min_rtt.as_secs_f64()) as u64;
            self.window = w.max(RATE_FLOOR_PKTS * self.mtu);
        }
        self.update_pace(now, bw, min_rtt);
        if tracing::enabled!(target: "maski::rate_trace", tracing::Level::DEBUG) {
            self.tr_acks += 1;
            self.tr_limited += u32::from(!app_limited);
            self.tr_max_rtt = self.tr_max_rtt.max(self.last_rtt);
            if self.tr_at.is_none_or(|t| now.saturating_duration_since(t) >= trace_every()) {
                // ack_kbps: bytes acked since the last line over its span (what actually got
                // through); sample: the newest delivery-rate sample; pace: quinn's pacer rate.
                let span = self.tr_at.map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
                let ack_kbps = if span.is_zero() { 0 } else { ((self.acked - self.tr_acked) as f64 * 8.0 / 1000.0 / span.as_secs_f64()) as u64 };
                let pace = if self.pace_rate > 0 { self.pace_rate * 8 / 1000 } else if self.tr_srtt.is_zero() { 0 } else { (self.window as f64 * 1.25 * 8.0 / 1000.0 / self.tr_srtt.as_secs_f64()) as u64 };
                tracing::debug!(target: "maski::rate_trace", "kbps={} win={} infl={} min_rtt={:.1} rtt={:.1} max_rtt={:.1} acks={} limited={} startup={} drain={} srtt={:.1} sample={} ack_kbps={} pace={} policed={} paced={}",
                    bw * 8 / 1000, self.window, in_flight, min_rtt.as_secs_f64() * 1e3, self.last_rtt.as_secs_f64() * 1e3,
                    self.tr_max_rtt.as_secs_f64() * 1e3, self.tr_acks, self.tr_limited, self.startup as u8, self.drain.is_some() as u8,
                    self.tr_srtt.as_secs_f64() * 1e3, self.tr_sample * 8 / 1000, ack_kbps, pace, self.policed_n, self.paced_n);
                self.tr_at = Some(now);
                self.tr_acked = self.acked;
                self.tr_acks = 0;
                self.tr_limited = 0;
                self.tr_max_rtt = Duration::ZERO;
            }
        }
        self.shared.bw.store(bw, Ordering::Relaxed);
        self.shared.min_rtt_us.store(min_rtt.as_micros() as u64, Ordering::Relaxed);
        self.shared.window.store(self.window, Ordering::Relaxed);
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, _: bool, lost: u64) {
        // Loss is ignored by this controller; only logged (debug) as a timeline, one line per 20 ms.
        let ms = now.saturating_duration_since(self.born).as_millis() as u64;
        self.lost_log.1 += lost;
        self.pr_lost += lost;
        if tracing::enabled!(tracing::Level::DEBUG) && ms >= self.lost_log.0 + 20 {
            self.lost_log.0 = ms;
            tracing::debug!("outer loss at {ms} ms (sent {} ms ago): {} B, total {} B, window {} infl {} bw {} bit/s minrtt {:?} startup {}",
                now.saturating_duration_since(sent).as_millis(), lost, self.lost_log.1, self.window, self.infl,
                self.shared.bw.load(Ordering::Relaxed) * 8, self.min_rtt, self.startup);
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu as u64;
        self.window = self.window.max(RATE_FLOOR_PKTS * self.mtu);
    }
    fn pacing_rate(&self) -> Option<u64> {
        (self.pace_rate > 0).then_some(self.pace_rate)
    }
    fn window(&self) -> u64 {
        if self.shared.moved.load(Ordering::Acquire) != self.moved_seen {
            let mut b = self.shared.move_base.load(Ordering::Relaxed);
            if b == 0 {
                b = self.infl + self.sent_since + 1;
                let _ = self.shared.move_base.compare_exchange(0, b, Ordering::Relaxed, Ordering::Relaxed);
            }
            return self.window.max(b - 1 + MOVE_ALLOW_PKTS * self.mtu);
        }
        self.window
    }
    /// A path to another IP (quinn-proto patch 9): this fresh controller takes over the
    /// connection's `RateShared`, which the server's datagram reader (`rx_bytes`) and send gate
    /// (`q_busy_*`) hold since the session started; with its own they fed the dead one, and this
    /// one saw no reverse traffic and no backlog for the rest of the session. Counters already
    /// seen count as seen; `bw` / `min_rtt_us` / `window` are this controller's, as on a new one.
    fn replaces(&mut self, prev: &dyn Controller) {
        let Ok(p) = prev.clone_box().into_any().downcast::<Rate>() else { return };
        let s = p.shared.clone();
        self.reset_seen = s.reset.load(Ordering::Relaxed);
        self.moved_seen = s.moved.load(Ordering::Acquire);
        // Reload the shared resume boundary on the first ACK after replacement.
        self.resumes_seen = 0;
        self.resumed_at = None;
        self.rx_at_min = s.rx_bytes.load(Ordering::Relaxed);
        s.bw.store(0, Ordering::Relaxed);
        s.min_rtt_us.store(0, Ordering::Relaxed);
        s.window.store(self.window, Ordering::Relaxed);
        self.shared = s;
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn initial_window(&self) -> u64 {
        self.init
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

struct RateFactory(f64, f64, u8, Duration, f64, bool);
impl ControllerFactory for RateFactory {
    fn build(self: Arc<Self>, _: Instant, mtu: u16) -> Box<dyn Controller> {
        let mut r = Rate::new(self.0, self.1, self.2, self.3, self.4, mtu);
        r.cap = self.5;
        r.ceil = pace_cap();
        Box::new(r)
    }
}

/// The rate controller's shared state of a connection, if it uses one.
pub fn rate_shared(c: &quinn::Connection) -> Option<Arc<RateShared>> {
    c.congestion_state().into_any().downcast::<Rate>().ok().map(|r| r.shared.clone())
}

/// Datagrams up to this size go ahead of the bulk backlog when arq is on (`transport`).
const SMALL_FIRST: usize = 256;

/// Bytes quinn charges per queued datagram on top of its payload (`size_of::<Datagram>()`).
const DGRAM_OVERHEAD: usize = 32;

/// Admission to quinn's datagram send queue by time (CoDel, RFC 8289, applied on arrival).
///
/// With the outer window bounded (`Rate`), whatever the inner flows send beyond the path's rate
/// waits in quinn's datagram queue. The gate knows the exact age of the oldest datagram still
/// queued (quinn reports the bytes still queued; the gate remembers when each accepted byte
/// entered, and the queue is FIFO). Datagrams over 200 bytes are refused CoDel-style: once the
/// age has stayed above `target` for `INTERVAL`, one is dropped, then more often (interval /
/// sqrt(count)) until the age falls below `target`. The inner TCP so sees an early, single loss
/// instead of a long queue, and a short burst (slow start) passes. Above `HARD_LIMIT` every big
/// datagram is refused, so a UDP flood cannot build more delay than that; it is well above
/// `target + INTERVAL` because a cellular radio pauses for a few hundred ms now and then, and a
/// queue that only waits out such a pause must not lose a whole burst. Datagrams of <= 200 bytes (pings,
/// TCP ACKs, DNS) are only refused when the queue is older than `SMALL_LIMIT`.
#[derive(Debug)]
pub struct TxGate {
    st: std::sync::Mutex<GateState>,
    cap: usize,
    target: Duration,
    pub drops: AtomicU64,
    /// Datagrams quinn accepted from this gate (`send_datagram` returned Ok), `queue_state`.
    pub accepted: AtomicU64,
    /// Datagrams that did not fit in quinn's send queue when they arrived: quinn then drops the
    /// oldest queued datagrams to make room (`Datagrams::send(.., drop = true)`), silently.
    pub overflows: AtomicU64,
    born: Instant,
    last_log: AtomicU64,
    /// The connection's rate controller (if `Rate`): told when the queue holds a backlog.
    rs: Option<Arc<RateShared>>,
    /// Datagrams refused early because the byte queue passed half of `cap` (`refuse_bytes`).
    pub early: AtomicU64,
}

#[derive(Debug, Default)]
struct GateState {
    /// xorshift state for the early (byte-based) refusals.
    rnd: u64,
    total: u64,
    ring: std::collections::VecDeque<(Instant, u64)>,
    first_above: Option<Instant>,
    dropping: bool,
    count: u32,
    drop_next: Option<Instant>,
}

const INTERVAL: Duration = Duration::from_millis(100);
const SMALL_LIMIT: Duration = Duration::from_millis(1000);
const HARD_LIMIT: Duration = Duration::from_millis(300);

pub enum GateResult {
    Sent,
    /// Refused by the gate.
    Dropped,
    Err(quinn::SendDatagramError),
}

impl TxGate {
    pub fn new(cap: usize, target_ms: u64) -> Self {
        Self { st: Default::default(), cap, target: Duration::from_millis(target_ms), drops: AtomicU64::new(0), accepted: AtomicU64::new(0),
            overflows: AtomicU64::new(0), born: Instant::now(), last_log: AtomicU64::new(0), rs: None, early: AtomicU64::new(0) }
    }

    /// Report the queue's backlog to this connection's rate controller (`RateShared::q_busy_since_us`).
    pub fn with_rate(mut self, rs: Option<Arc<RateShared>>) -> Self {
        self.rs = rs;
        self
    }

    /// Reuse the connection-lifetime handle. Fetching congestion_state on each
    /// detector tick would clone the controller, including its in-flight queue.
    pub(crate) fn rate(&self) -> Option<&RateShared> {
        self.rs.as_deref()
    }

    /// Byte-based early refusal (RED-like): when the backlog has passed half of the buffer and the
    /// oldest datagram is older than the target, refuse with a probability rising linearly to 1
    /// at 7/8 of it. Without it a fast sender whose inner flows outran the pacer filled quinn's
    /// buffer (4 MB = 64 ms at 500 Mbit/s) within CoDel's first interval, and quinn then dropped
    /// the oldest datagrams by the hundred: a loss at once for every inner flow (measured: qfull
    /// 1183-3735 per 15 s, the next round delivered half). Here single datagrams go, spread
    /// over the flows, before the buffer is full.
    fn refuse_bytes(&self, st: &mut GateState, used: u64, age: Duration, len: usize) -> bool {
        if len <= 200 || age < self.target {
            return false;
        }
        let cap = self.cap as u64;
        let lo = cap / 2;
        if used <= lo {
            return false;
        }
        let p = ((used - lo) as f64 / (cap * 3 / 8) as f64).min(1.0);
        st.rnd ^= st.rnd << 13;
        st.rnd ^= st.rnd >> 7;
        st.rnd ^= st.rnd << 17;
        if st.rnd == 0 {
            st.rnd = 0x9E37_79B9_7F4A_7C15;
        }
        ((st.rnd >> 11) as f64 / (1u64 << 53) as f64) < p
    }

    /// The path came back after an outage: whatever still waits in quinn's queue waited for the
    /// path, not behind a standing queue, so its age must not count. Without this every datagram
    /// over 200 bytes was refused for as long as those stale ones were still queued (their age was
    /// > 300 ms), including the server's flush of held packets on the client's return: measured
    /// on the phone, the inner sender's held retransmission of the first lost segment was refused,
    /// and the download stalled until the sender's next (backed-off) RTO, 5.6 s after the hole.
    pub fn restart(&self) {
        let mut st = self.st.lock().unwrap();
        // Every datagram still queued counts as having entered now (the ring keeps about one
        // entry per queued datagram).
        let now = Instant::now();
        for e in st.ring.iter_mut() {
            e.0 = now;
        }
        st.first_above = None;
        st.dropping = false;
    }

    pub fn send(&self, conn: &quinn::Connection, d: bytes::Bytes) -> GateResult {
        self.send_with(conn, d.len(), move || d)
    }

    /// `send` that builds the datagram only once the gate let it through and it fits (`arq`
    /// numbers it there, so a refused packet leaves no hole in the sequence).
    pub fn send_with(&self, conn: &quinn::Connection, len: usize, make: impl FnOnce() -> bytes::Bytes) -> GateResult {
        let now = Instant::now();
        let mut st = self.st.lock().unwrap();
        let used = self.prune(&mut st, conn);
        if let Some(rs) = &self.rs {
            let thr = BUSY_MIN_BYTES.max(rs.bw.load(Ordering::Relaxed) * BUSY_MIN_MS / 1000);
            let b = rs.q_busy_since_us.load(Ordering::Relaxed);
            if used < thr {
                if b != 0 {
                    rs.q_busy_since_us.store(0, Ordering::Relaxed);
                }
            } else {
                let t = mono_us(now);
                if b == 0 {
                    rs.q_busy_since_us.store(t, Ordering::Relaxed);
                }
                rs.q_busy_last_us.store(t, Ordering::Relaxed);
            }
        }
        // With the gate off (target 0) the ring is still kept, for `queue_state`.
        if !self.target.is_zero() {
            let age = if used == 0 { Duration::ZERO } else { st.ring.front().map_or(Duration::ZERO, |x| now - x.0) };
            if self.refuse(&mut st, now, age, len) {
                self.drops.fetch_add(1, Ordering::Relaxed);
                return GateResult::Dropped;
            }
            if self.refuse_bytes(&mut st, used, age, len) {
                self.drops.fetch_add(1, Ordering::Relaxed);
                self.early.fetch_add(1, Ordering::Relaxed);
                return GateResult::Dropped;
            }
        }
        if len > conn.datagram_send_buffer_space() {
            self.overflows.fetch_add(1, Ordering::Relaxed);
            let ms = self.born.elapsed().as_millis() as u64;
            if ms >= self.last_log.load(Ordering::Relaxed) + 50 {
                self.last_log.store(ms, Ordering::Relaxed);
                let age = st.ring.front().map_or(Duration::ZERO, |x| now - x.0);
                tracing::debug!("dgram queue full at {ms} ms: queued {used} B / {} dgrams, age {age:?}, overflows {}, {}",
                    st.ring.len(), self.overflows.load(Ordering::Relaxed),
                    rate_shared(conn).map_or(String::new(), |r| format!("window {} bw {} bit/s minrtt {} us",
                        r.window.load(Ordering::Relaxed), r.bw.load(Ordering::Relaxed) * 8, r.min_rtt_us.load(Ordering::Relaxed))));
            }
        }
        if conn.max_datagram_size().is_some_and(|m| len > m) {
            return GateResult::Err(quinn::SendDatagramError::TooLarge);
        }
        match conn.send_datagram(make()) {
            Ok(()) => {
                self.accepted.fetch_add(1, Ordering::Relaxed);
                st.total += (len + DGRAM_OVERHEAD) as u64;
                let total = st.total;
                st.ring.push_back((now, total));
                GateResult::Sent
            }
            Err(e) => GateResult::Err(e),
        }
    }

    /// Forget the ring entries of datagrams that have left quinn's queue; returns the bytes
    /// still queued (quinn's accounting, payload + `DGRAM_OVERHEAD` each).
    fn prune(&self, st: &mut GateState, conn: &quinn::Connection) -> u64 {
        let used = self.cap.saturating_sub(conn.datagram_send_buffer_space() + DGRAM_OVERHEAD) as u64;
        let head = st.total.saturating_sub(used);
        while st.ring.front().is_some_and(|x| x.1 <= head) {
            st.ring.pop_front();
        }
        used
    }

    /// (datagrams accepted, datagrams still in quinn's queue, bytes still queued, silent drops).
    /// The count still queued and the silent drops are quinn's own (`ConnectionStats::
    /// datagram_send_queued`, `datagram_send_dropped`): what its send queue discarded without
    /// telling anyone (`make_space_for` drops the oldest when a new one does not fit;
    /// `drop_oversized` after the path MTU shrank). They used to be inferred as accepted −
    /// DATAGRAM frames written − ring entries, which ARQ retransmissions (counted in
    /// `frame_tx.datagram`) cancelled out and small-first overtaking (the ring assumes FIFO) skewed.
    pub fn queue_state(&self, conn: &quinn::Connection) -> (u64, u64, u64, u64) {
        let mut st = self.st.lock().unwrap();
        let used = self.prune(&mut st, conn);
        let acc = self.accepted.load(Ordering::Relaxed);
        let s = conn.stats();
        (acc, s.datagram_send_queued, used, s.datagram_send_dropped)
    }

    fn refuse(&self, st: &mut GateState, now: Instant, age: Duration, len: usize) -> bool {
        if len <= 200 {
            return age > SMALL_LIMIT;
        }
        if age > HARD_LIMIT.max(self.target + INTERVAL) {
            return true;
        }
        // CoDel state machine.
        let ok_to_drop = if age < self.target {
            st.first_above = None;
            false
        } else {
            match st.first_above {
                None => { st.first_above = Some(now + INTERVAL); false }
                Some(t) => now >= t,
            }
        };
        let law = |t: Instant, count: u32| t + INTERVAL.div_f64((count.max(1) as f64).sqrt());
        if st.dropping {
            if !ok_to_drop {
                st.dropping = false;
                return false;
            }
            if st.drop_next.is_some_and(|t| now >= t) {
                st.count += 1;
                st.drop_next = Some(law(st.drop_next.unwrap(), st.count));
                return true;
            }
            false
        } else if ok_to_drop {
            st.dropping = true;
            // Resume near the previous drop rate if the last dropping state ended recently.
            st.count = match st.drop_next {
                Some(t) if st.count > 2 && now.saturating_duration_since(t) < INTERVAL * 16 => st.count - 2,
                _ => 1,
            };
            st.drop_next = Some(law(now, st.count));
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Debug)]
pub struct QuicTuning {
    pub cc: String,
    pub initial_mtu: u16,
    pub min_mtu: u16,
    pub mtu_upper: u16,
    pub dgram_sndbuf: usize,
    /// quinn datagram receive buffer: datagrams received but not yet read by the app.
    pub dgram_rcvbuf: usize,
    /// SO_RCVBUF / SO_SNDBUF of the outer UDP sockets.
    pub sockbuf: usize,
    pub keepalive_ms: u64,
    pub idle_timeout_ms: u64,
    pub gso: bool,
    pub ack_threshold: Option<u32>,
    pub initial_rtt_ms: u64,
    pub dcid: DcidMode,
    /// `TxGate` target in ms (0 = no gate: quinn's drop-oldest queue only).
    pub queue_ms: u64,
    /// Client: UDP size of every datagram that carries an Initial packet (0 = quinn's default,
    /// the minimum MTU). See `INITIAL_PAD`.
    pub initial_pad: u16,
    /// Client: the first packet after a move to a new socket is a lone PING (vendored
    /// quinn-proto, `TransportConfig::lone_ping_on_rebind`).
    pub lone_ping: bool,
    /// Each keep-alive interval is shortened by a random fraction of up to this much (vendored
    /// quinn-proto, `TransportConfig::keep_alive_jitter`): never longer than `keepalive_ms`.
    pub keepalive_jitter: f32,
    /// In-tunnel loss recovery (`arq`), offered / accepted when set; `None` = off.
    pub arq: Option<crate::arq::ArqCfg>,
}

/// Default `QuicTuning::initial_pad`: the middle of the 1320-1375-byte gap that the mobile
/// operators' first-datagram filter lets through whatever the content (see `DcidMode`), so a
/// fresh connection passes with an ordinary random DCID. The data path keeps its own MTU settings
/// (`min_mtu` 1400/1440): only datagrams that carry an Initial are this size.
pub const INITIAL_PAD: u16 = 1350;

/// Whether a first datagram of this many bytes passes the operators' filter whatever its content.
/// Measured: <= 80, 1320-1375 and >= 1428 pass; 81-1319 and 1376-1427 are cut when the first 16
/// bytes have >= 50 bits set (boundaries approximate, so a margin is kept on each side).
pub fn first_dgram_safe(len: usize) -> bool {
    len <= 72 || (1330..=1366).contains(&len) || len >= 1436
}

pub fn transport(t: &QuicTuning) -> Result<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    match t.cc.as_str() {
        "cubic" => { tc.congestion_controller_factory(Arc::new(CubicConfig::default())); }
        "bbr" => { tc.congestion_controller_factory(Arc::new(BbrConfig::default())); }
        "newreno" => { tc.congestion_controller_factory(Arc::new(NewRenoConfig::default())); }
        "rate" => { tc.congestion_controller_factory(Arc::new(RateFactory(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, PACE_GAIN, false))); }
        // rate:<gain>[:<startup gain>[:<mode>[:<min RTT expiry, s>[:<pace gain>]]]] (mode 0 =
        // startup as in 6863145; expiry 0 = the min RTT never expires, as before it existed;
        // pace 0 = quinn's pacer, as before `Rate::update_pace`; for A/B)
        s if s.starts_with("rate:") => {
            let mut it = s[5..].split(':');
            let g: f64 = it.next().unwrap_or("2").parse()?;
            let sg: f64 = it.next().map_or(Ok(STARTUP_GAIN), str::parse)?;
            let mode: u8 = it.next().map_or(Ok(1), str::parse)?;
            let exp: f64 = it.next().map_or(Ok(MIN_RTT_EXPIRE.as_secs_f64()), str::parse)?;
            let pace: f64 = it.next().map_or(Ok(PACE_GAIN), str::parse)?;
            // 6th field: the policed cap with quinn's pacing (pace 0): 0 (default, exactly the
            // behaviour before docs/throughput.md) or 1. With pace > 0 the cap is always on.
            let cap: u8 = it.next().map_or(Ok(0), str::parse)?;
            if !(1.0..=8.0).contains(&g) || !(1.0..=8.0).contains(&sg) || mode > 1 || !(0.0..=600.0).contains(&exp)
                || !(pace == 0.0 || (0.5..=4.0).contains(&pace)) {
                bail!("rate gains must be 1..8, mode 0 or 1, expiry 0..600 s, pace 0 or 0.5..4");
            }
            if cap > 1 {
                bail!("rate cap must be 0 or 1");
            }
            tc.congestion_controller_factory(Arc::new(RateFactory(g, sg, mode, Duration::from_secs_f64(exp), pace, cap == 1)));
        }
        s if s.starts_with("fixed:") => {
            let w: u64 = s[6..].parse()?;
            tc.congestion_controller_factory(Arc::new(FixedFactory(w)));
        }
        s => bail!("unknown --cc {s}"),
    }
    tc.initial_mtu(t.initial_mtu);
    tc.min_mtu(t.min_mtu);
    // Both only act on the client side (Initial padding) or after a client-side rebind.
    tc.initial_padding((t.initial_pad > 0).then_some(t.initial_pad));
    tc.lone_ping_on_rebind(t.lone_ping);
    // Only numbered datagrams (context `arq::CTX`, used once both ends agreed) are sent again.
    tc.datagram_retransmit(t.arq.as_ref().map(|a| a.quinn()));
    // With arq, small datagrams (pings, TCP ACKs, DNS) skip the bulk backlog in quinn's send
    // queue: the receiver's per-bucket reordering puts back the order within a flow, so only
    // packets of different flows overtake each other. This includes a peer that declined arq. One
    // FIFO for it (b747057) raised ping p95 under an 8-stream download from 61 to 190 ms
    // (realbench noarq-1127). A small segment overtaking its own flow costs at most one
    // duplicate ACK in the inner TCP.
    tc.datagram_small_first(if t.arq.is_some() { SMALL_FIRST } else { 0 });
    let mut mtud = quinn::MtuDiscoveryConfig::default();
    mtud.upper_bound(t.mtu_upper);
    tc.mtu_discovery_config(Some(mtud));
    tc.datagram_receive_buffer_size(Some(t.dgram_rcvbuf));
    tc.datagram_send_buffer_size(t.dgram_sndbuf);
    if t.keepalive_ms > 0 {
        tc.keep_alive_interval(Some(Duration::from_millis(t.keepalive_ms)));
        tc.keep_alive_jitter(t.keepalive_jitter);
    }
    tc.max_idle_timeout(Some(Duration::from_millis(t.idle_timeout_ms).try_into()?));
    tc.enable_segmentation_offload(t.gso);
    tc.initial_rtt(Duration::from_millis(t.initial_rtt_ms));
    if let Some(n) = t.ack_threshold {
        let mut af = quinn::AckFrequencyConfig::default();
        af.ack_eliciting_threshold(n.into());
        tc.ack_frequency_config(Some(af));
    }
    // Streams carry only the CONNECT-IP request and capsules (a few hundred bytes), so their
    // flow-control windows bound nothing that matters; keep them small (quinn: 1.25 MB per
    // stream, unlimited per connection, 10 MB send).
    tc.max_concurrent_uni_streams(16u32.into());
    tc.max_concurrent_bidi_streams(16u32.into());
    tc.stream_receive_window(quinn::VarInt::from_u32(256 * 1024));
    tc.receive_window(quinn::VarInt::from_u32(1024 * 1024));
    tc.send_window(1024 * 1024);
    Ok(tc)
}

/// Endpoint config shared by both ends. QUIC-bit greasing (RFC 9287) is OFF: quinn otherwise
/// clears the fixed bit on ~half of its short-header packets once the peer allows it. It was
/// switched off while chasing the mobile operator's kills of fresh flows (25-40% with greasing,
/// 10-25% without); the actual cause turned out to be the first datagram (see `DcidMode`), so the
/// greasing effect was never isolated. Off is what every mobile measurement since used.
pub fn endpoint_config() -> quinn::EndpointConfig {
    let mut c = quinn::EndpointConfig::default();
    c.grease_quic_bit(false);
    c
}

/// What the client puts in the Destination Connection ID of its first Initial.
///
/// The mobile operator's DPI kills a fresh UDP flow after 3 client packets when the first 16 bytes
/// of its first datagram have 50 or more bits set (measured: 89 recorded quinn connections split
/// perfectly at popcount 49/50; replaying a recording byte for byte reproduces its fate every
/// time, and splicing only the first 8 DCID bytes of a killed recording into a passing one kills
/// it). Those 16 bytes are the long-header first byte (0xc0 + 4 protected bits), the version
/// (0x00000001), the DCID length (0x14) and the first 10 DCID bytes, so with quinn's random
/// 20-byte DCID roughly a quarter of connections cross the line.
/// `Low` draws random 20-byte DCIDs until their first 10 bytes have at most 32 bits set: the
/// header then has at most 5 + 4 + 32 = 41 bits in that window. `High` (for the causal test)
/// forces at least 45, i.e. >= 50 in the window. `Random` is quinn's default.
/// `Random8` (the default since the `fingerprint` branch): 8 random bytes, the length browsers
/// use. It no longer needs to stay under the line, because the Initial's datagram is padded to
/// `INITIAL_PAD`, a size the filter does not cut; `Low` is kept for older first-flight shapes
/// (`--initial-pad 0`) and A/B tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum DcidMode {
    Random,
    Low,
    High,
    Random8,
}

impl std::str::FromStr for DcidMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "random" => Self::Random,
            "low" => Self::Low,
            "high" => Self::High,
            "random8" => Self::Random8,
            _ => bail!("initial_dcid must be random|low|high|random8"),
        })
    }
}

/// Send a short throw-away datagram as the very first packet of a fresh client socket.
///
/// The same DPI rule as for the Initial (see `DcidMode`) applies to the first datagram of every
/// new UDP flow, including the flow a QUIC migration creates: a first datagram of 81..1319 or
/// 1376..1427 bytes whose first 16 bytes have >= 50 bits set gets the flow cut after 3 packets.
/// Short-header packets nearly always have >= 50 bits there, so a migration whose first packet
/// is, say, a 101-byte tunnelled TCP ACK dies (measured: 4/41 moves under light traffic, all with
/// a first datagram of 101-102 bytes; every move that began with a 30-38-byte packet survived).
/// Datagrams of <= 80 bytes are never cut (measured 20..80 bytes, random content). This sends
/// 32 random bytes with the QUIC fixed bit clear, which the server's quinn drops as a malformed
/// header without answering (no stateless reset), before quinn sends anything on the socket.
pub fn send_primer(sock: &std::net::UdpSocket, to: SocketAddr) {
    send_primer_with(|b| sock.send_to(b, to).map(|_| ()));
}

fn send_primer_with(send: impl FnOnce(&[u8]) -> io::Result<()>) {
    let mut b = [0u8; 32];
    if rustls::crypto::ring::default_provider().secure_random.fill(&mut b).is_ok() {
        b[0] &= 0x3f;
        if let Err(e) = send(&b) {
            tracing::debug!("primer: {e}");
        }
    }
}

/// When a fresh migration socket sends the primer (`send_primer`).
///
/// `Always` (the behaviour before the `fingerprint` branch): every migration socket, at once.
/// `Auto` (default): only if the socket's first datagram is a size the filter can cut
/// (`first_dgram_safe`). With `QuicTuning::lone_ping` the first datagram after a move is a
/// ~40-byte PING, so the primer then goes out only if something else got there first.
/// `Never`: no primer. Fresh connections never send it (their first datagram is the Initial).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum PrimerMode {
    Always,
    Auto,
    Never,
}

impl std::str::FromStr for PrimerMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "always" => Self::Always,
            "auto" => Self::Auto,
            "never" => Self::Never,
            _ => bail!("primer must be always|auto|never"),
        })
    }
}

/// Popcount of the first 10 DCID bytes.
pub fn dcid_ones(cid: &[u8]) -> u32 {
    cid.iter().take(10).map(|b| b.count_ones()).sum()
}

pub fn dcid_provider(mode: DcidMode) -> Option<Arc<dyn Fn() -> quinn::ConnectionId + Send + Sync>> {
    let rng = rustls::crypto::ring::default_provider().secure_random;
    if mode == DcidMode::Random8 {
        return Some(Arc::new(move || {
            let mut b = [0u8; 8];
            rng.fill(&mut b).expect("random");
            quinn::ConnectionId::new(&b)
        }));
    }
    let ok: fn(u32) -> bool = match mode {
        DcidMode::Random | DcidMode::Random8 => return None,
        DcidMode::Low => |n| n <= 32,
        DcidMode::High => |n| n >= 45,
    };
    Some(Arc::new(move || {
        let mut b = [0u8; 20];
        loop {
            rng.fill(&mut b).expect("random");
            if ok(dcid_ones(&b)) {
                return quinn::ConnectionId::new(&b);
            }
        }
    }))
}

/// Periodic one-line connection stats.
pub fn stats_line(c: &quinn::Connection) -> String {
    let s = c.stats();
    format!(
        "rtt={:?} cwnd={} mtu={} sent_pkts={} lost_pkts={} lost_bytes={} cong_events={} udp_tx={}/{}B udp_rx={}/{}B dgram_tx={} dgram_rx={} maxdg={:?}",
        s.path.rtt, s.path.cwnd, s.path.current_mtu, s.path.sent_packets, s.path.lost_packets, s.path.lost_bytes,
        s.path.congestion_events, s.udp_tx.datagrams, s.udp_tx.bytes, s.udp_rx.datagrams, s.udp_rx.bytes,
        s.frame_tx.datagram, s.frame_rx.datagram, c.max_datagram_size()
    ) + &rate_shared(c).map_or(String::new(), |r| format!(" bw={} win={} minrtt_us={} drains={} raises={}",
        r.bw.load(Ordering::Relaxed) * 8, r.window.load(Ordering::Relaxed), r.min_rtt_us.load(Ordering::Relaxed),
        r.drains.load(Ordering::Relaxed), r.raises.load(Ordering::Relaxed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn repeated_moves_keep_the_most_recent_sockets() {
        let epoch = Instant::now();
        let sockets: Vec<_> = (0..PREV_MAX + 2).map(|_| {
            let s = udp_socket("127.0.0.1:0".parse().unwrap(), None, 64 * 1024).unwrap();
            KillableSocket::new(s, Default::default(), epoch, Default::default()).unwrap()
        }).collect();
        for pair in sockets.windows(2) {
            pair[1].listen_also(&pair[0]);
        }
        let current = sockets.last().unwrap();
        assert_eq!(current.prev_count(), PREV_MAX);
        // The socket from two moves ago used to be evicted instead of the oldest one.
        let recent = &sockets[sockets.len() - 3];
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(b"late", recent.local_addr().unwrap()).unwrap();
        let mut buf = [0; 128];
        let mut meta = [RecvMeta::default()];
        let recv = std::future::poll_fn(|cx| current.poll_recv(cx, &mut [IoSliceMut::new(&mut buf)], &mut meta));
        let n = tokio::time::timeout(Duration::from_secs(2), recv).await.expect("late reply lost").unwrap();
        assert_eq!(n, 1);
        assert_eq!(&buf[..meta[0].len], b"late");
        let prev = current.prev.lock().unwrap();
        for ((_, actual), expected) in prev.iter().zip(sockets.iter().rev().skip(1)) {
            assert!(Arc::ptr_eq(actual, expected));
        }
    }

    #[test]
    fn chart_request_expires_and_is_consumed_once() {
        let mut r = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, 0.0, 1400);
        let now = Instant::now();
        assert!(!r.take_rtt_probe(now));
        r.shared.rtt_probe_us.store(mono_us(now), Ordering::Relaxed);
        assert!(r.take_rtt_probe(now + Duration::from_millis(250)));
        assert!(!r.take_rtt_probe(now + Duration::from_millis(500)));
        r.shared.rtt_probe_us.store(mono_us(now), Ordering::Relaxed);
        assert!(!r.take_rtt_probe(now + Duration::from_secs(1)));
    }

    #[test]
    fn resume_excludes_only_older_rtt_samples_across_a_controller_change() {
        let mut r = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, 0.0, 1400);
        let sent = Instant::now();
        let wake = sent + Duration::from_secs(1);
        assert!(r.allow_rtt_sample(sent));
        r.shared.resumed(wake);
        r.shared.resumed(sent); // stale callback racing a later timer
        assert!(!r.allow_rtt_sample(sent));
        assert!(r.allow_rtt_sample(wake));
        let mut replacement = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, 0.0, 1400);
        replacement.replaces(&r);
        assert!(!replacement.allow_rtt_sample(sent));
        assert!(replacement.allow_rtt_sample(wake + Duration::from_millis(1)));
    }

    /// One pacing round of `ms` with `sent`/`acked`/`lost` bytes, then the pacer update.
    fn round(r: &mut Rate, now: &mut Instant, ms: u64, bw: u64, sent: u64, acked: u64, lost: u64) {
        r.pr_sent += sent;
        r.pr_lost += lost;
        r.acked += acked;
        *now += Duration::from_millis(ms);
        r.update_pace(*now, bw, Duration::from_millis(ms));
    }

    #[test]
    fn pace_off_keeps_quinn_pacing() {
        let mut r = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, 0.0, 1400);
        r.startup = false;
        let mut now = Instant::now();
        round(&mut r, &mut now, 80, 100_000_000, 8_000_000, 8_000_000, 0);
        assert_eq!(r.pacing_rate(), None);
    }

    #[test]
    fn stale_estimate_under_loss_caps_pacing() {
        // Estimate 110 MB/s (the policer's bucket), the path now delivers 60 MB/s and drops some.
        let bw = 110_000_000;
        let mut r = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, 1.0, 1400);
        r.startup = false;
        let mut now = Instant::now();
        round(&mut r, &mut now, 80, bw, 0, 0, 0);
        assert!(r.pacing_rate().unwrap() >= bw);
        for _ in 0..80 {
            round(&mut r, &mut now, 80, bw, 5_300_000, 4_800_000, 500_000);
        }
        let p = r.pacing_rate().unwrap();
        assert!(p <= 66_000_000 && p >= 54_000_000, "pace {p}");
        // The policer keeps cutting what goes above 60 MB/s: probes bring only loss, the cap stays.
        for _ in 0..80 {
            let s = r.pacing_rate().unwrap() * 80 / 1000;
            round(&mut r, &mut now, 80, bw, s, s.min(4_800_000), s.saturating_sub(4_800_000));
        }
        let p = r.pacing_rate().unwrap();
        assert!(p <= 72_000_000, "pace {p}");
        // The path grew: rounds at the cap deliver all of it, the cap grows until it no longer binds.
        for _ in 0..80 {
            let s = r.pacing_rate().unwrap() * 80 / 1000;
            round(&mut r, &mut now, 80, bw, s, s, 0);
        }
        assert!(r.pacing_rate().unwrap() >= bw);
        assert!(r.hi_until.is_none());
    }

    #[test]
    fn random_loss_at_the_estimate_does_not_cap() {
        // A busy link with 2 % random loss: delivery keeps up with the estimate.
        let bw = 5_000_000;
        let mut r = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, 1.0, 1400);
        r.startup = false;
        let mut now = Instant::now();
        for _ in 0..100 {
            round(&mut r, &mut now, 50, bw, 255_000, 250_000, 5_000);
        }
        assert!(r.pacing_rate().unwrap() >= bw);
    }

    #[test]
    fn policed_cap_follows_average_delivery_and_ignores_random_loss_while_rate_falls() {
        // Falling rate with 2 % random loss: rounds hear about more than they send, which made the
        // share against the sent bytes look lossy; against the round's feedback it is 2 %.
        let bw = 12_500_000;
        let mut r = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, 1.0, 1400);
        r.startup = false;
        let mut now = Instant::now();
        for i in 0..100u64 {
            let fb = 1_000_000 - i * 5_000;
            round(&mut r, &mut now, 80, bw, fb / 2, fb * 98 / 100, fb * 2 / 100);
        }
        assert!(r.hi_until.is_none(), "capped at {}", r.hi);
        // A policer at 6.25 MB/s under a 12.5 MB/s estimate: 50 % of the feedback lost.
        for _ in 0..20 {
            round(&mut r, &mut now, 80, bw, 1_000_000, 500_000, 500_000);
        }
        assert!(r.hi_until.is_some());
        assert!(r.pacing_rate().unwrap() <= 8_000_000, "pace {}", r.pacing_rate().unwrap());
    }

    #[test]
    fn pace_cap_is_a_ceiling_over_the_pace_gain() {
        // pace 1: the pacer runs at the estimate (x PACE_PROBE on a probe round), the ceiling only
        // clamps it. Before, it returned ahead of the policy: the ceiling itself when quinn's rate
        // was above it (unknown srtt here), quinn's pacer when below.
        let c = 50_000_000;
        for (srtt, window) in [(Duration::ZERO, 0), (Duration::from_millis(80), 1_000_000)] {
            let mut r = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, 1.0, 1400);
            (r.startup, r.ceil, r.tr_srtt) = (false, Some(c), srtt);
            r.window = r.window.max(window);
            let mut now = Instant::now();
            round(&mut r, &mut now, 80, 10_000_000, 0, 0, 0);
            let p = r.pacing_rate();
            assert!(p.is_some_and(|p| p >= 10_000_000 && p <= (10_000_000.0 * PACE_PROBE) as u64), "srtt {srtt:?}: pace {p:?}");
            // An estimate above the ceiling: the ceiling.
            round(&mut r, &mut now, 80, 100_000_000, 0, 0, 0);
            assert_eq!(r.pacing_rate(), Some(c), "srtt {srtt:?}");
        }
    }

    #[test]
    fn pace_cap_keeps_the_policed_cap_below_it() {
        // pace 0 with cap: a policer at 60 MB/s under a 110 MB/s estimate caps the pacer at what
        // the path delivers, below the 100 MB/s ceiling. Before, the ceiling replaced that cap
        // (quinn's rate above it, unknown srtt) or handed pacing back to quinn (93.75 MB/s, below).
        let (bw, c) = (110_000_000, 100_000_000);
        for (srtt, window) in [(Duration::ZERO, 0), (Duration::from_millis(80), 6_000_000)] {
            let mut r = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, 0.0, 1400);
            (r.startup, r.cap, r.ceil, r.tr_srtt) = (false, true, Some(c), srtt);
            r.window = r.window.max(window);
            let mut now = Instant::now();
            for _ in 0..80 {
                round(&mut r, &mut now, 80, bw, 5_300_000, 4_800_000, 500_000);
            }
            assert!(r.hi_until.is_some(), "srtt {srtt:?}: not capped");
            let p = r.pacing_rate();
            assert!(p.is_some_and(|p| (54_000_000..=66_000_000).contains(&p)), "srtt {srtt:?}: pace {p:?}");
        }
    }

    #[test]
    fn pace_cap_with_default_config_is_unchanged() {
        // Production: the default `rate` (pace 0, cap off) with MASKI_PACE_CAP_MBPS=550. The pacer
        // must stay exactly what the early return gave: the ceiling when quinn's 1.25 x window /
        // smoothed RTT is above it (or srtt unknown), quinn's own pacer otherwise.
        let old = |window: u64, srtt: Duration, c: u64| {
            let q = if srtt.is_zero() { u64::MAX } else { (window as f64 * 1.25 / srtt.as_secs_f64()) as u64 };
            if q > c { Some(c) } else { None }
        };
        let mut n = 0;
        for srtt_us in [0, 1, 500, 20_000, 80_000, 300_000, 2_000_000] {
            for window in [0, 1_000_000, 8_000_000, 64_000_000, 512_000_000] {
                for bw in [0, 1_000_000, 68_750_000, 1_000_000_000] {
                    for startup in [true, false] {
                        let srtt = Duration::from_micros(srtt_us);
                        let mut r = Rate::new(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, PACE_GAIN, 1400);
                        (r.startup, r.tr_srtt) = (startup, srtt);
                        r.window = r.window.max(window);
                        let q = if srtt.is_zero() { None } else { Some((r.window as f64 * 1.25 / srtt.as_secs_f64()) as u64) };
                        let cs = [Some(68_750_000), q, q.map(|q| q + 1), q.and_then(|q| q.checked_sub(1)).filter(|c| *c > 0)];
                        for c in cs.into_iter().flatten() {
                            r.ceil = Some(c);
                            let mut now = Instant::now();
                            for _ in 0..3 {
                                round(&mut r, &mut now, 80, bw, 5_000_000, 4_900_000, 100_000);
                                assert_eq!(r.pacing_rate(), old(r.window, srtt, c), "srtt {srtt:?} window {} bw {bw} startup {startup} c {c}", r.window);
                                n += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(n > 1000);
    }

    #[test]
    fn pace_cap_reaches_the_controller() {
        // The ceiling comes from the env through RateFactory only (Rate::new leaves it off).
        let r = Arc::new(RateFactory(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, PACE_GAIN, false)).build(Instant::now(), 1400);
        let r = r.into_any().downcast::<Rate>().unwrap();
        assert_eq!(r.ceil, pace_cap());
        if std::env::var("MASKI_PACE_CAP_MBPS").as_deref() == Ok("550") {
            assert_eq!(r.ceil, Some(68_750_000));
        }
    }

    #[test]
    fn cc_strings() {
        let mut t = QuicTuning { cc: "rate:2:2.5:1:10:1.0".into(), initial_mtu: 1440, min_mtu: 1440, mtu_upper: 1472, dgram_sndbuf: 1 << 22,
            dgram_rcvbuf: 1 << 24, sockbuf: SOCKBUF, keepalive_ms: 100, idle_timeout_ms: 30000, gso: true, ack_threshold: None,
            initial_rtt_ms: 333, dcid: DcidMode::Random8, queue_ms: 30, initial_pad: INITIAL_PAD, lone_ping: true, keepalive_jitter: 0.2, arq: None };
        assert!(transport(&t).is_ok());
        t.cc = "rate:2:2.5:1:10:0".into();
        assert!(transport(&t).is_ok());
        t.cc = "rate:2:2.5:1:10:0.2".into();
        assert!(transport(&t).is_err());
    }

    /// The client moving to another IP must not cut the server's feedback handles off its rate
    /// controller: quinn builds a fresh controller for such a path (`migrate` -> `PathData::new`),
    /// while the server's datagram reader and send gate keep the `RateShared` taken when the
    /// session started (server.rs, `rx_bytes` / `q_busy_*`). Sans-IO, in memory: two quinn-proto
    /// endpoints, the client's datagrams handed to the server from 10.0.0.2, then from 10.0.0.3.
    #[cfg(feature = "cli")]
    #[test]
    fn rate_shared_survives_migration() {
        use quinn_proto::{crypto::rustls::{QuicClientConfig, QuicServerConfig}, Connection, ConnectionHandle, DatagramEvent, Endpoint};
        let ck = rcgen::generate_simple_self_signed(vec!["x".into()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
        let prov = Arc::new(rustls::crypto::ring::default_provider());
        let mut stls = rustls::ServerConfig::builder_with_provider(prov.clone()).with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_no_client_auth().with_single_cert(vec![cert.clone()], key).unwrap();
        stls.alpn_protocols = vec![b"h3".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut ctls = rustls::ClientConfig::builder_with_provider(prov).with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_root_certificates(roots).with_no_client_auth();
        ctls.alpn_protocols = vec![b"h3".to_vec()];
        let mut tc = quinn::TransportConfig::default();
        tc.congestion_controller_factory(Arc::new(RateFactory(2.0, STARTUP_GAIN, 1, MIN_RTT_EXPIRE, PACE_GAIN, false)));
        let tc = Arc::new(tc);
        let mut sc = quinn_proto::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(stls).unwrap()));
        sc.transport_config(tc.clone());
        let mut cc = quinn_proto::ClientConfig::new(Arc::new(QuicClientConfig::try_from(ctls).unwrap()));
        cc.transport_config(tc);
        let srv: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let mut from: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let mut sep = Endpoint::new(Default::default(), Some(Arc::new(sc)), true, None);
        let mut cep = Endpoint::new(Default::default(), None, true, None);
        let mut now = Instant::now();
        let (cch, mut c) = cep.connect(now, cc, srv, "x").unwrap();
        let mut s: Option<(ConnectionHandle, Connection)> = None;
        // Deliver everything due, both ways, then advance to the next timer; `n` rounds.
        let mut run = |c: &mut Connection, s: &mut Option<(ConnectionHandle, Connection)>, now: &mut Instant, from: SocketAddr, n: usize| {
            let (mut buf, mut rbuf) = (Vec::new(), Vec::new());
            for _ in 0..n {
                let mut moved = false;
                while let Some(t) = c.poll_transmit(*now, 1, &mut buf) {
                    moved = true;
                    match sep.handle(*now, from, None, None, buf[..t.size].into(), &mut rbuf) {
                        Some(DatagramEvent::NewConnection(i)) => *s = Some(sep.accept(i, *now, &mut rbuf, None).unwrap()),
                        Some(DatagramEvent::ConnectionEvent(_, e)) => s.as_mut().unwrap().1.handle_event(e),
                        _ => {}
                    }
                    buf.clear();
                }
                while let Some(e) = c.poll_endpoint_events() { if let Some(e) = cep.handle_event(cch, e) { c.handle_event(e) } }
                if let Some((sch, sc)) = s.as_mut() {
                    while let Some(t) = sc.poll_transmit(*now, 1, &mut buf) {
                        moved = true;
                        if let Some(DatagramEvent::ConnectionEvent(_, e)) = cep.handle(*now, srv, None, None, buf[..t.size].into(), &mut rbuf) { c.handle_event(e) }
                        buf.clear();
                    }
                    while let Some(e) = sc.poll_endpoint_events() { if let Some(e) = sep.handle_event(*sch, e) { sc.handle_event(e) } }
                    while sc.poll().is_some() {}
                }
                while c.poll().is_some() {}
                if !moved {
                    *now = [c.poll_timeout(), s.as_mut().and_then(|s| s.1.poll_timeout())].into_iter().flatten().min().unwrap_or(*now + Duration::from_millis(10))
                        .min(*now + Duration::from_millis(10)).max(*now + Duration::from_millis(1));
                    c.handle_timeout(*now);
                    if let Some(s) = s.as_mut() { s.1.handle_timeout(*now) }
                }
            }
        };
        run(&mut c, &mut s, &mut now, from, 200);
        assert!(!c.is_handshaking() && s.as_ref().is_some_and(|s| !s.1.is_handshaking()), "handshake");
        let rate = |s: &Option<(ConnectionHandle, Connection)>| s.as_ref().unwrap().1.congestion_state().clone_box().into_any().downcast::<Rate>().unwrap();
        let (r0, h) = (rate(&s), rate(&s).shared);
        from = "10.0.0.3:5000".parse().unwrap();
        c.ping();
        run(&mut c, &mut s, &mut now, from, 200);
        assert_eq!(s.as_ref().unwrap().1.remote_address(), from, "the server took the new path");
        let r1 = rate(&s);
        assert!(r1.born != r0.born, "quinn built a new controller for the new IP");
        // What the server's reader adds to its handle reaches the controller now in use.
        h.rx_bytes.fetch_add(1000, Ordering::Relaxed);
        assert!(Arc::ptr_eq(&h, &r1.shared), "the new controller left the session's RateShared");
        assert_eq!(r1.shared.rx_bytes.load(Ordering::Relaxed), h.rx_bytes.load(Ordering::Relaxed));
    }
}
