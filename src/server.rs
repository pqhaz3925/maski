//! CONNECT-IP server: QUIC endpoint on a wildcard socket (quinn answers from the arrival address
//! via IP_PKTINFO), one TUN device, an address pool, HTTP datagrams straight between them.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use bytes::{Buf, Bytes, BytesMut};
use h3::ext::Protocol;
use http::{Method, Response, StatusCode};

use crate::net::{self, QuicTuning};
use crate::{arq, proto};
use crate::tunio;

/// Where `handle` writes the clients' packets: the TUN device, or a stand-in in tests.
pub(crate) trait TunTx: Send + Sync + 'static {
    fn send(&self, p: &[u8]) -> impl std::future::Future<Output = std::io::Result<usize>> + Send;
}

impl TunTx for tun::AsyncDevice {
    fn send(&self, p: &[u8]) -> impl std::future::Future<Output = std::io::Result<usize>> + Send {
        tun::AsyncDevice::send(self, p)
    }
}

pub struct ServerOpts {
    pub listen: SocketAddr,
    pub tun: String,
    /// Server's own tunnel address with the pool prefix, e.g. 10.90.0.1/24.
    pub addr: String,
    pub mtu: u16,
    pub cert_dir: PathBuf,
    pub cert_name: String,
    /// Certificate chain and key (PEM) instead of the self-signed one in `cert_dir`; re-read when
    /// they change (checked every minute) and on SIGHUP.
    pub cert_files: Option<(PathBuf, PathBuf)>,
    /// What everything but an authenticated CONNECT-IP gets (`web::Site`).
    pub site: crate::web::Site,
    /// Who may connect; fixed addresses are checked against the pool at start.
    pub users: Vec<crate::users::User>,
    pub tuning: QuicTuning,
    pub stats_secs: u64,
    /// When nothing has arrived from a client for this long, hold its downlink packets instead of
    /// sending them into a dead path, and flush them the moment it is heard again (0 = off).
    pub hold_ms: u64,
}

/// Downlink packets held while a client's path is silent. The inner TCP's own retransmissions
/// land here during an outage; delivering the newest of them as soon as the client is back lets
/// the sender leave its RTO backoff at once instead of after its next (exponentially later) timer.
#[derive(Default)]
struct Hold {
    dead: std::sync::atomic::AtomicBool,
    q: Mutex<std::collections::VecDeque<Bytes>>,
    /// Runs in `put` between the lock-free check and the lock: the window the race needs.
    #[cfg(test)]
    gap: Option<Box<dyn Fn() + Send + Sync>>,
}
const HOLD_MAX: usize = 256;

impl Hold {
    /// Queues `d` while the path is silent; gives it back when it must be sent now. The flag is
    /// read again under the queue lock because `resume` clears it and drains under that lock:
    /// a packet that saw the hold before it ended would otherwise land after the last drain and
    /// wait in the queue for the next outage.
    fn put(&self, d: Bytes) -> Option<Bytes> {
        if !self.dead.load(Ordering::Relaxed) { return Some(d); }
        #[cfg(test)]
        if let Some(g) = &self.gap { g() }
        let mut q = self.q.lock().unwrap();
        if !self.dead.load(Ordering::Relaxed) { return Some(d); }
        if q.len() >= HOLD_MAX { q.pop_front(); }
        q.push_back(d);
        None
    }

    /// Ends the hold: what was queued, or None when there was no hold.
    fn resume(&self) -> Option<Vec<Bytes>> {
        if !self.dead.load(Ordering::Relaxed) { return None; }
        let mut q = self.q.lock().unwrap();
        self.dead.swap(false, Ordering::AcqRel).then(|| q.drain(..).collect())
    }
}

/// The forwarding state of one CONNECT-IP request, owned by the task that reads its stream:
/// when the stream ends (closed, reset, connection gone) the address goes back to the pool and
/// the connection stops admitting datagrams for it, so the client can CONNECT again on the same
/// connection. Only what is still this stream's: another connection of the same user may have
/// taken the address over meanwhile.
///
/// The address is not kept here: a late ADDRESS_REQUEST may have moved the session (`repoint`),
/// and `assigned` is where the current one is. Locked before `sessions`, as `repoint` does, so
/// a move and the release cannot interleave.
struct Lease {
    st: Arc<State>,
    conn: usize,
    sid: u64,
    assigned: Arc<Mutex<Option<(u64, Ipv4Addr)>>>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut a = self.assigned.lock().unwrap();
        let Some((q, ip)) = *a else { return };
        if q != self.sid / 4 {
            return;
        }
        *a = None;
        let mut s = self.st.sessions.lock().unwrap();
        if s.get(&ip).is_some_and(|x| x.conn.stable_id() == self.conn && x.hdr == proto::datagram_header(self.sid)) {
            s.remove(&ip);
            tracing::info!("released {ip} (stream {})", self.sid);
        }
    }
}

struct Session {
    conn: quinn::Connection,
    /// Index into State::users.
    user: usize,
    hdr: Vec<u8>,
    hold: Arc<Hold>,
    gate: Arc<net::TxGate>,
    /// Datagrams this connection's reader took from quinn (see `stats`).
    rd: Arc<AtomicU64>,
    /// arq agreed with this client: numbering of what we send (its header is `arq_hdr`), and
    /// the receive side's counters.
    arq: Option<Arc<(arq::Tx, Vec<u8>)>>,
    arq_sh: Arc<arq::Shared>,
}

#[derive(Default)]
struct Counters {
    tun_rx: AtomicU64,
    tun_tx: AtomicU64,
    no_route: AtomicU64,
    too_large: AtomicU64,
    bad_dgram: AtomicU64,
    dgram_ok: AtomicU64,
    queue_drops: AtomicU64,
    /// Writes of client packets to the TUN that failed (last errno) or were short.
    tun_wr_err: AtomicU64,
    tun_wr_errno: AtomicU64,
    tun_wr_short: AtomicU64,
}

struct State {
    sessions: Mutex<HashMap<Ipv4Addr, Session>>,
    net: Ipv4Addr,
    prefix: u8,
    me: Ipv4Addr,
    users: crate::users::Users,
    c: Counters,
    hold_ms: u64,
    dgram_sndbuf: usize,
    queue_ms: u64,
    site: crate::web::Site,
    arq: Option<arq::ArqCfg>,
}

pub async fn run(o: ServerOpts) -> Result<()> {
    let (me, prefix) = tunio::parse_cidr(&o.addr)?;
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let netaddr = Ipv4Addr::from(u32::from(me) & mask);
    let tun = Arc::new(tunio::create(&tunio::TunCfg { name: Some(o.tun.clone()), addr: me, prefix,
        dest: None, mtu: o.mtu })?);
    tracing::info!("tun {} {}/{} mtu {}", o.tun, me, prefix, o.mtu);

    let provider = crate::tls::provider();
    let tlsb = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth();
    let mut tls = match &o.cert_files {
        Some((c, k)) => {
            let fc = crate::tls::FileCert::load(c, k, provider)?;
            tracing::info!("certificate from {}: sha256 {}", c.display(), crate::tls::fingerprint(&fc.leaf()));
            let f2 = fc.clone();
            tokio::spawn(async move {
                use tokio::signal::unix::{signal, SignalKind};
                let mut hup = signal(SignalKind::hangup()).expect("SIGHUP handler");
                let mut iv = tokio::time::interval(Duration::from_secs(crate::tls::FileCert::CHECK_SECS));
                loop {
                    let force = tokio::select! { _ = iv.tick() => false, _ = hup.recv() => true };
                    f2.reload(force);
                }
            });
            tlsb.with_cert_resolver(fc)
        }
        None => {
            let (cert, key) = crate::tls::load_or_create(&o.cert_dir, &o.cert_name)?;
            tracing::info!("certificate sha256 {}", crate::tls::fingerprint(&cert));
            tlsb.with_single_cert(vec![cert], key)?
        }
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = u32::MAX;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls)?));
    let mut tc = net::transport(&o.tuning)?;
    // No keep-alive PINGs before the first downlink datagram: a connection that never
    // authenticated (a scanner's, left idle) got one every ~0.1 s until the idle timeout, which
    // no web server does. A tunnel's first datagram follows its CONNECT-IP within one RTT.
    tc.keep_alive_after_datagram(true);
    // Transport parameters every prober sees, as nginx 1.31 announces them (quic.nginx.org,
    // 2026-11-15) where that is safe for maski: idle 65 s (the connection's timeout is the
    // smaller of both ends', and the clients announce 30 s), 128 bidi streams, 8585216 connection
    // and 65536 per-stream data. Streams carry only the CONNECT-IP request and capsules. Not
    // copied: nginx's 3 uni streams (h3 clients open a 4th, grease, stream), max_udp_payload
    // 65527 (quinn sizes its receive buffers by it) and active_connection_id_limit 2.
    tc.max_idle_timeout(Some(Duration::from_millis(65_000).try_into()?));
    tc.max_concurrent_bidi_streams(128u32.into());
    tc.receive_window(quinn::VarInt::from_u32(8_585_216));
    tc.stream_receive_window(quinn::VarInt::from_u32(65_536));
    sc.transport_config(Arc::new(tc));
    sc.migration(true);
    let sock = net::udp_socket(o.listen, None, o.tuning.sockbuf)?;
    let sock_stats = Arc::new(net::SockStats::default());
    // Reset and CID keys that survive a restart (see tls::load_or_create_endpoint_keys).
    let mut ec = crate::net::endpoint_config();
    // Version negotiation offers QUIC v1 only (quinn's default also lists drafts 29-34, which
    // marks it); every maski client speaks v1.
    ec.supported_versions(vec![1]);
    let (rk, ck, new) = crate::tls::load_or_create_endpoint_keys(&o.cert_dir)?;
    ec.reset_key(Arc::new(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &rk)));
    ec.cid_generator(move || Box::new(quinn_proto::HashedConnectionIdGenerator::from_key(ck)));
    tracing::info!("endpoint keys {} {}", if new { "created in" } else { "loaded from" }, o.cert_dir.join("quic-keys").display());
    let ep = quinn::Endpoint::new_with_abstract_socket(ec, Some(sc),
        net::UdpSock::new(sock, sock_stats.clone())?, Arc::new(quinn::TokioRuntime))?;
    tracing::info!("listening on udp {}", o.listen);

    let users = crate::users::Users::new(o.users, netaddr, prefix, me)?;
    tracing::info!("{} user(s)", users.len());
    let st = Arc::new(State { sessions: Mutex::new(HashMap::new()), net: netaddr, prefix, me, users, c: Counters::default(), hold_ms: o.hold_ms,
        dgram_sndbuf: o.tuning.dgram_sndbuf, queue_ms: o.tuning.queue_ms, site: o.site, arq: o.tuning.arq.clone() });

    // TUN -> clients.
    {
        let (st, tun) = (st.clone(), tun.clone());
        tokio::spawn(async move {
            loop {
                let mut b = BytesMut::with_capacity(2048);
                b.resize(8 + 2048 - 8, 0);
                let n = match tun.recv(&mut b[8..]).await {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::error!("tun read: {e}");
                        return;
                    }
                };
                st.c.tun_rx.fetch_add(1, Ordering::Relaxed);
                if n < 20 || b[8] >> 4 != 4 {
                    continue;
                }
                let dst = Ipv4Addr::new(b[8 + 16], b[8 + 17], b[8 + 18], b[8 + 19]);
                let (conn, hl, hold, gate, arq_tx, arq_sh) = {
                    let s = st.sessions.lock().unwrap();
                    match s.get(&dst) {
                        Some(sess) => {
                            let hl = sess.hdr.len();
                            b[8 - hl..8].copy_from_slice(&sess.hdr);
                            (sess.conn.clone(), hl, sess.hold.clone(), sess.gate.clone(), sess.arq.clone(), sess.arq_sh.clone())
                        }
                        None => {
                            st.c.no_route.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                };
                // Held packets keep context 0 (unnumbered): they are flushed and maybe sent twice
                // after an outage, and must not leave holes in the numbering.
                let res = match arq_tx {
                    // Unnumbered (context 0) when the numbering would not fit the datagram size.
                    Some(tx) if !hold.dead.load(Ordering::Relaxed) && arq_sh.fits(&conn, tx.1.len() + arq::HDR + n) => {
                        let (tx, ahdr) = &*tx;
                        let hl = ahdr.len() + arq::HDR;
                        let bk = arq::bucket(&b[8..8 + n]);
                        b[8 - hl..8 - arq::HDR].copy_from_slice(ahdr);
                        b.truncate(8 + n);
                        let _ = b.split_to(8 - hl);
                        gate.send_with(&conn, hl + n, || {
                            tx.stamp(bk, &mut b[hl - arq::HDR..hl]);
                            b.freeze()
                        })
                    }
                    _ => {
                        b.truncate(8 + n);
                        let _ = b.split_to(8 - hl);
                        match hold.put(b.freeze()) {
                            Some(d) => gate.send(&conn, d),
                            None => continue,
                        }
                    }
                };
                match res {
                    net::GateResult::Sent => { st.c.dgram_ok.fetch_add(1, Ordering::Relaxed); }
                    net::GateResult::Dropped => { st.c.queue_drops.fetch_add(1, Ordering::Relaxed); }
                    net::GateResult::Err(quinn::SendDatagramError::TooLarge) => { st.c.too_large.fetch_add(1, Ordering::Relaxed); }
                    net::GateResult::Err(e) => tracing::debug!("send_datagram: {e}"),
                }
            }
        });
    }

    // Stats every --stats-secs, and once on SIGUSR1 (production runs with --stats-secs 0).
    {
        let st = st.clone();
        let mut usr1 = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())?;
        tokio::spawn(async move {
            let every = Duration::from_secs(if o.stats_secs > 0 { o.stats_secs } else { 86400 * 365 });
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(every) => {}
                    _ = usr1.recv() => {}
                }
                stats(&st, &sock_stats);
            }
        });
    }

    while let Some(inc) = ep.accept().await {
        let (st, tun) = (st.clone(), tun.clone());
        tokio::spawn(async move {
            let remote = inc.remote_address();
            if let Err(e) = handle(inc, st, tun).await {
                tracing::warn!("{remote}: {e:#}");
            }
        });
    }
    Ok(())
}

/// Assign an address. A user with a fixed address always gets it (whatever the client asked
/// for), taking it over from the user's older connection. Otherwise the address the client asked
/// for, if it is in the pool, fixed to nobody, and free or held by the same user (that is how a
/// client that reconnected keeps its inner address and flows); else the first free one. One user
/// never takes over another user's address.
/// Per-stage packet accounting (docs/upload-loss.md). Down (TUN → clients): `tun_rx` packets read,
/// `no_route`, `accepted` by quinn, `queue_drops` refused by the gate, `too_large`. Up (clients →
/// TUN): `bad_dgram` refused (wrong context / source), `tun_tx` written, `tun_wr_err` (last
/// `errno`), `tun_wr_short`. Per session: up `qrx` DATAGRAM frames quinn received → `rd` read by
/// us (`rxgap` = qrx − rd: still queued in quinn or dropped by its receive buffer); down `qin`
/// accepted → `qtx` written into QUIC packets, `qlen` still queued, `qsilent` dropped by quinn's
/// send queue without a word.
fn stats(st: &State, sock: &net::SockStats) {
    let c = &st.c;
    tracing::info!("tun_rx={} tun_tx={} no_route={} too_large={} bad_dgram={} accepted={} queue_drops={} tun_wr_err={} errno={} tun_wr_short={} {}",
        c.tun_rx.load(Ordering::Relaxed), c.tun_tx.load(Ordering::Relaxed), c.no_route.load(Ordering::Relaxed),
        c.too_large.load(Ordering::Relaxed), c.bad_dgram.load(Ordering::Relaxed), c.dgram_ok.load(Ordering::Relaxed),
        c.queue_drops.load(Ordering::Relaxed), c.tun_wr_err.load(Ordering::Relaxed), c.tun_wr_errno.load(Ordering::Relaxed),
        c.tun_wr_short.load(Ordering::Relaxed), sock.line());
    for (ip, s) in st.sessions.lock().unwrap().iter() {
        let qs = s.conn.stats();
        let rd = s.rd.load(Ordering::Relaxed);
        let (qin, qlen, _, silent) = s.gate.queue_state(&s.conn);
        tracing::info!("{ip} {} {} | up qrx={} rd={} rxgap={} | down qin={} qtx={} qlen={} qsilent={} qfull={} gate={} | {}", s.conn.remote_address(),
            net::stats_line(&s.conn), qs.frame_rx.datagram, rd, qs.frame_rx.datagram.saturating_sub(rd), qin, qs.frame_tx.datagram,
            qlen, silent, s.gate.overflows.load(Ordering::Relaxed), s.gate.drops.load(Ordering::Relaxed), s.arq_sh.line(&s.conn));
    }
}

#[allow(clippy::too_many_arguments)]
fn allocate(st: &State, conn: &quinn::Connection, user: usize, hdr: Vec<u8>, want: Option<Ipv4Addr>, hold: Arc<Hold>, gate: Arc<net::TxGate>,
    rd: Arc<AtomicU64>, arq: Option<Arc<(arq::Tx, Vec<u8>)>>, arq_sh: Arc<arq::Shared>) -> Option<Ipv4Addr> {
    let mut s = st.sessions.lock().unwrap();
    let fixed = st.users.get(user).addr;
    let pick = fixed.or_else(|| want.filter(|&w| may_take(st, s.get(&w).map(|x| x.user), user, w)));
    if let Some(w) = pick {
        if let Some(old) = s.insert(w, Session { conn: conn.clone(), user, hdr, hold, gate, rd, arq, arq_sh }) {
            tracing::info!("{w} taken over from connection {} ({})", old.conn.stable_id(), old.conn.remote_address());
            old.conn.close(0u32.into(), b"address taken over");
        }
        return Some(w);
    }
    let base = u32::from(st.net);
    for i in 1..(1u32 << (32 - st.prefix)) - 1 {
        let ip = Ipv4Addr::from(base + i);
        if ip == st.me || s.contains_key(&ip) || st.users.is_reserved(ip) {
            continue;
        }
        s.insert(ip, Session { conn: conn.clone(), user, hdr, hold, gate, rd, arq, arq_sh });
        return Some(ip);
    }
    None
}

/// Whether pool address `w`, now held by user `holder` (None = free), may go to `user`: inside the
/// pool, not the server's, fixed to nobody, free or the same user's (a reconnect of that user).
fn may_take(st: &State, holder: Option<usize>, user: usize, w: Ipv4Addr) -> bool {
    pool_ok(st.net, st.prefix, st.me, w) && !st.users.is_reserved(w) && holder.is_none_or(|h| h == user)
}

fn pool_ok(net: Ipv4Addr, prefix: u8, me: Ipv4Addr, w: Ipv4Addr) -> bool {
    let off = u32::from(w).wrapping_sub(u32::from(net));
    off >= 1 && off < (1u32 << (32 - prefix)) - 1 && w != me
}

/// Where a session that holds `cur` goes on an ADDRESS_REQUEST for `want` that arrived after the
/// 300 ms wait in `handle` (`may`: `may_take` for this user). A client that reconnects asks for
/// the address its TUN and inner flows still use; the server gave it the first free one instead
/// (the old address is still held by its old connection), and every packet from the old address
/// is then refused as a foreign source (`bad_dgram`). A lost request capsule is resent one PTO
/// later, ~3 x RTT on a fresh connection (RFC 9002: rttvar = RTT/2 after the first sample), so at
/// 100 ms RTT one loss is enough to miss 300 ms. Fixed-address users and requests for "any"
/// keep what they have.
fn late_target(fixed: bool, cur: Ipv4Addr, want: Ipv4Addr, may: impl FnOnce(Ipv4Addr) -> bool) -> Ipv4Addr {
    if fixed || want.is_unspecified() || want == cur || !may(want) { cur } else { want }
}

/// Answer a late ADDRESS_REQUEST (`late_target`): move this connection's session to `want`
/// (taking it over from the user's older connection, as `allocate` does) and the inner-source
/// check with it. Returns the address the session has now.
fn repoint(st: &State, conn: &quinn::Connection, user: usize, assigned: &Mutex<Option<(u64, Ipv4Addr)>>, want: Ipv4Addr) -> Option<Ipv4Addr> {
    let mut a = assigned.lock().unwrap();
    let (q, cur) = (*a)?;
    let mut s = st.sessions.lock().unwrap();
    let to = late_target(st.users.get(user).addr.is_some(), cur, want, |w| may_take(st, s.get(&w).map(|x| x.user), user, w));
    if to == cur || s.get(&cur).is_none_or(|x| x.conn.stable_id() != conn.stable_id()) {
        return Some(cur);
    }
    let mine = s.remove(&cur)?;
    if let Some(old) = s.insert(to, mine) {
        tracing::info!("{to} taken over from connection {} ({})", old.conn.stable_id(), old.conn.remote_address());
        old.conn.close(0u32.into(), b"address taken over");
    }
    *a = Some((q, to));
    tracing::info!("{cur} -> {to}: late ADDRESS_REQUEST from {}", conn.remote_address());
    Some(to)
}

/// Whether a client datagram may go to the TUN: context 0, or the arq context while arq is on
/// (`numbered`, a 4-byte header after `off`), carrying at least an IPv4 header whose source is
/// the address assigned to stream `q`. Total on any input: a short datagram is refused, not
/// sliced out of bounds, and an IPv6 packet whose bytes 12..16 happen to match is not IPv4.
fn uplink_ok(d: &[u8], q: u64, ctx: u64, off: usize, numbered: bool, assigned: Option<(u64, Ipv4Addr)>) -> bool {
    let Some(p) = d.get(if numbered { off + arq::HDR } else { off }..) else { return false };
    (ctx == 0 || numbered) && p.len() >= 20 && p[0] >> 4 == 4 && p[0] & 15 >= 5
        && assigned.is_some_and(|(sq, ip)| sq == q && p[12..16] == ip.octets())
}

/// The capsules that answer a CONNECT-IP request: the client's address and the routes. The
/// server forwards a client's packets to any IPv4 destination (`uplink_ok` checks only the
/// source), so it advertises all of IPv4 (RFC 9484 §8.1), not just its pool; no IPv6 inside.
fn connect_capsules(req_id: u64, ip: Ipv4Addr) -> Vec<u8> {
    let mut caps = proto::address_assign(&[proto::Assigned { request_id: req_id, ip: IpAddr::V4(ip), prefix: 32 }]);
    let all = proto::Range { start: IpAddr::V4(Ipv4Addr::UNSPECIFIED), end: IpAddr::V4(Ipv4Addr::BROADCAST), proto: 0 };
    caps.extend(proto::route_advertisement(&[all]));
    caps
}

struct CloseOnDrop(quinn::Connection);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"datagram reader ended");
    }
}

async fn handle<T: TunTx>(inc: quinn::Incoming, st: Arc<State>, tun: Arc<T>) -> Result<()> {
    let conn = inc.await?;
    tracing::info!("connection from {} (local ip {:?})", conn.remote_address(), conn.local_ip());
    // 64 KB as Google's h3 servers advertise (h3's default is 2^62-1, which nobody sends).
    let mut h3c: h3::server::Connection<h3_quinn::Connection, Bytes> = h3::server::builder()
        .max_field_section_size(65536)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;

    // Datagrams -> TUN. Every datagram on this connection with context id 0 belongs to its one
    // CONNECT-IP stream; the session's own address is enforced as inner source.
    let assigned: Arc<Mutex<Option<(u64, Ipv4Addr)>>> = Arc::new(Mutex::new(None));
    let rd = Arc::new(AtomicU64::new(0));
    let arq_sh = Arc::new(arq::Shared::default());
    {
        let (conn, st, tun, assigned, rd, sh) = (conn.clone(), st.clone(), tun.clone(), assigned.clone(), rd.clone(), arq_sh.clone());
        // The reverse direction's load for the rate controller's min RTT expiry.
        let rs = net::rate_shared(&conn);
        tokio::spawn(async move {
            // However this task ends (connection gone, or a panic unwinding through it), the
            // connection goes with it: a live QUIC session whose uplink nobody reads is a dead
            // tunnel that keep-alives would hold open.
            let _close = CloseOnDrop(conn.clone());
            let mut rx: Option<arq::Rx> = None;
            // The request stream (quarter id) `rx` numbers for: a new request's client starts
            // its numbering afresh.
            let mut rx_q = u64::MAX;
            let mut pkts: Vec<Bytes> = Vec::new();
            loop {
                let dl = rx.as_ref().and_then(|r| r.deadline());
                let d = tokio::select! {
                    r = conn.read_datagram() => match r { Ok(d) => Some(d), Err(_) => break },
                    _ = tokio::time::sleep_until(dl.map_or_else(tokio::time::Instant::now, tokio::time::Instant::from_std)), if dl.is_some() => None,
                    _ = sh.wake.notified() => None,
                };
                let now = std::time::Instant::now();
                if let Some(d) = d {
                    rd.fetch_add(1, Ordering::Relaxed);
                    if let Some(r) = &rs {
                        r.rx_bytes.fetch_add(d.len() as u64, Ordering::Relaxed);
                    }
                    let Some((q, ctx, off)) = proto::parse_datagram(&d) else { continue };
                    let numbered = ctx == arq::CTX && sh.on.load(Ordering::Relaxed);
                    if !uplink_ok(&d, q, ctx, off, numbered, *assigned.lock().unwrap()) {
                        st.c.bad_dgram.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if numbered {
                        if rx_q != q {
                            (rx, rx_q) = (None, q);
                        }
                        let rx = rx.get_or_insert_with(|| arq::Rx::new(st.arq.clone().unwrap_or_default()));
                        rx.set_rtt(conn.rtt());
                        rx.push(&sh, now, &d, off, &mut pkts);
                    } else {
                        pkts.push(d.slice(off..));
                    }
                }
                if let Some(rx) = &mut rx {
                    if sh.flush.swap(false, Ordering::AcqRel) {
                        rx.flush(&sh, &mut pkts);
                    }
                    rx.expire(&sh, now, &mut pkts);
                }
                for p in pkts.drain(..) {
                    match tun.send(&p).await {
                        Ok(n) if n >= p.len() => { st.c.tun_tx.fetch_add(1, Ordering::Relaxed); }
                        Ok(_) => { st.c.tun_wr_short.fetch_add(1, Ordering::Relaxed); }
                        Err(e) => {
                            st.c.tun_wr_err.fetch_add(1, Ordering::Relaxed);
                            st.c.tun_wr_errno.store(e.raw_os_error().unwrap_or(-1) as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
        });
    }

    // The task reading the current CONNECT-IP stream; it owns that request's `Lease`.
    let mut cur: Option<tokio::task::JoinHandle<()>> = None;
    let res: Result<()> = async {
        loop {
            let Some(resolver) = h3c.accept().await? else { return Ok(()) };
            // A malformed request (e.g. an unknown `:protocol`) costs only its own stream, as on
            // any web server; it must not close the connection.
            let (req, stream) = match resolver.resolve_request().await {
                Ok(r) => r,
                Err(e) => {
                    tracing::info!("request: {e}");
                    continue;
                }
            };
            let proto = req.extensions().get::<Protocol>().copied();
            let authz = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
            let user = (req.method() == Method::CONNECT && proto == Some(Protocol::CONNECT_IP)).then(|| st.users.check(authz)).flatten();
            tracing::info!("request {} {} protocol={:?} capsule-protocol={:?} auth={}", req.method(), req.uri(), proto,
                req.headers().get("capsule-protocol"), if user.is_some() { "ok" } else if authz.is_empty() { "none" } else { "bad" });
            // Everything but an authenticated CONNECT-IP: a static web site's answer (`web`).
            let Some(user) = user else {
                let st = st.clone();
                tokio::spawn(async move {
                    let path = req.uri().path_and_query().map_or("/", |p| p.as_str()).to_string();
                    if let Err(e) = st.site.respond(req.method(), &path, stream).await {
                        tracing::debug!("web answer: {e:#}");
                    }
                });
                continue;
            };
            let mut stream = stream;
            let sid = stream.id().into_inner();
            // One CONNECT-IP at a time (`assigned` admits one stream's datagrams). A client that
            // replaced its request may get the new one here before the old stream's reset: give
            // that a moment, then refuse only this request. 503, not 4xx: our client takes a 4xx
            // as final and stops retrying.
            if let Some(mut h) = cur.take() {
                if tokio::time::timeout(Duration::from_millis(500), &mut h).await.is_err() {
                    cur = Some(h);
                    tracing::info!("CONNECT-IP on stream {sid} while another is open: refused");
                    let _ = stream.send_response(Response::builder().status(StatusCode::SERVICE_UNAVAILABLE).body(())?).await;
                    let _ = stream.finish().await;
                    continue;
                }
            }
            // An ADDRESS_REQUEST normally rides in the same flight as the request headers.
            let mut cr = proto::CapsuleReader::default();
            let (mut want, mut req_id) = (None, 0u64);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
            'wait: while let Ok(Ok(Some(mut d))) = tokio::time::timeout_at(deadline, stream.recv_data()).await {
                cr.push(&d.copy_to_bytes(d.remaining()));
                while let Some((t, p)) = cr.next() {
                    tracing::info!("client capsule type {t:#x} {:?}", proto::parse_assign(&p));
                    if t == proto::CAP_ADDRESS_REQUEST {
                        for a in proto::parse_assign(&p).unwrap_or_default() {
                            if let IpAddr::V4(ip) = a.ip {
                                req_id = a.request_id;
                                if !ip.is_unspecified() { want = Some(ip); }
                            }
                        }
                        break 'wait;
                    }
                }
            }
            let hold = Arc::new(Hold::default());
            let gate = Arc::new(net::TxGate::new(st.dgram_sndbuf, st.queue_ms).with_rate(net::rate_shared(&conn)));
            // arq when the client offers it and we run with it (header + numbering within the
            // 8 bytes of headroom of the TUN reader).
            let mut ahdr = proto::datagram_header(sid);
            ahdr.pop();
            proto::put_varint(&mut ahdr, arq::CTX);
            let use_arq = st.arq.is_some() && req.headers().get(arq::HEADER).is_some_and(|v| v == "1") && ahdr.len() + arq::HDR <= 8;
            arq_sh.on.store(use_arq, Ordering::Relaxed);
            let arq_tx = use_arq.then(|| Arc::new((arq::Tx::default(), ahdr)));
            let ip = allocate(&st, &conn, user, proto::datagram_header(sid), want, hold.clone(), gate.clone(), rd.clone(), arq_tx, arq_sh.clone())
                .ok_or_else(|| anyhow!("pool exhausted"))?;
            // Before the hold task starts: it ends once `assigned` is no longer this request's stream.
            *assigned.lock().unwrap() = Some((sid / 4, ip));
            let lease = Lease { st: st.clone(), conn: conn.stable_id(), sid, assigned: assigned.clone() };
            if st.hold_ms > 0 {
                let (conn, hold_ms, gate, arq_sh, assigned) = (conn.clone(), st.hold_ms, gate.clone(), arq_sh.clone(), assigned.clone());
                tokio::spawn(async move {
                    let mut iv = tokio::time::interval(Duration::from_millis(25));
                    let (mut last_rx, mut last_change) = (0u64, std::time::Instant::now());
                    // The first path after a radio switch often dies again within a second (the
                    // operator's NAT): keep what was flushed and send it again if the client
                    // shows up from yet another address shortly after.
                    let mut flushed: Option<(std::time::Instant, SocketAddr, Vec<Bytes>)> = None;
                    let mut prev_remote: Option<SocketAddr> = None;
                    loop {
                        tokio::select! { _ = iv.tick() => {}, _ = conn.closed() => return }
                        // This request's still? The stream, not the address, decides: a late
                        // ADDRESS_REQUEST moves the session (`repoint`) and its `Hold` with it while
                        // the stream lives on, and this task must keep watching for it. It ends
                        // when the Lease clears `assigned` (the stream ended) or another request's
                        // stream took it. The address is read again for the log lines.
                        let Some(ip) = assigned.lock().unwrap().and_then(|(q, ip)| (q == sid / 4).then_some(ip)) else {
                            return;
                        };
                        let rx = conn.stats().udp_rx.datagrams;
                        if rx != last_rx {
                            last_rx = rx;
                            let remote = conn.remote_address();
                            // Back after a silence too short for a hold, or from a new address: the
                            // queue's age is the path's outage, not a standing queue.
                            if !hold.dead.load(Ordering::Relaxed)
                                && (last_change.elapsed() > Duration::from_millis(400) || prev_remote.is_some_and(|p| p != remote)) {
                                gate.restart();
                            }
                            // The client moved: what the reorder buffer waits for died on the old path.
                            if prev_remote.is_some_and(|p| p != remote) {
                                arq_sh.request_flush();
                            }
                            prev_remote = Some(remote);
                            if let Some(q) = hold.resume() {
                                // What waited in quinn's queue waited for the path (see TxGate::restart).
                                gate.restart();
                                let sent = q.iter().filter(|d| matches!(gate.send(&conn, (*d).clone()), net::GateResult::Sent)).count();
                                tracing::info!("{ip}: HOLD end after {:?}, flushing {} packets to {remote} ({sent} accepted)", last_change.elapsed(), q.len());
                                if !q.is_empty() { flushed = Some((std::time::Instant::now(), remote, q)); }
                            } else if let Some((t, addr, q)) = &flushed {
                                if t.elapsed() > Duration::from_secs(4) {
                                    flushed = None;
                                } else if *addr != remote {
                                    tracing::info!("{ip}: client moved {addr} -> {remote} {:?} after a flush, re-sending {} packets",
                                        t.elapsed(), q.len());
                                    gate.restart();
                                    for d in q { let _ = gate.send(&conn, d.clone()); }
                                    flushed = None;
                                }
                            }
                            last_change = std::time::Instant::now();
                        } else if !hold.dead.load(Ordering::Relaxed) && last_change.elapsed() > Duration::from_millis(hold_ms) {
                            hold.dead.store(true, Ordering::Release);
                            tracing::info!("{ip}: HOLD start (client silent {:?})", last_change.elapsed());
                        }
                    }
                });
            }
            let mut resp = Response::builder().status(StatusCode::OK).header("capsule-protocol", "?1");
            if use_arq {
                resp = resp.header(arq::HEADER, "1");
            }
            resp = resp.header(proto::DNS_HEADER, st.me.to_string());
            stream.send_response(resp.body(())?).await?;
            stream.send_data(Bytes::from(connect_capsules(req_id, ip))).await?;
            tracing::info!("assigned {ip} to {} {} (stream {sid}, max datagram {:?}, arq {use_arq})", st.users.get(user).name, conn.remote_address(), conn.max_datagram_size());

            // Capsules from the client. An ADDRESS_REQUEST that missed the wait above is answered
            // here (`repoint`), with its request id, so the client can tell the answer apart. This
            // task owns the request's `Lease`: the stream's end releases the address it has then.
            let (st, conn, assigned) = (st.clone(), conn.clone(), assigned.clone());
            cur = Some(tokio::spawn(async move {
                let _lease = lease;
                loop {
                    match stream.recv_data().await {
                        Ok(Some(mut d)) => {
                            let b = d.copy_to_bytes(d.remaining());
                            cr.push(&b);
                            while let Some((t, p)) = cr.next() {
                                tracing::info!("client capsule type {t:#x} len {}", p.len());
                                if t != proto::CAP_ADDRESS_REQUEST { continue }
                                for a in proto::parse_assign(&p).unwrap_or_default() {
                                    let IpAddr::V4(w) = a.ip else { continue };
                                    let Some(ip) = repoint(&st, &conn, user, &assigned, w) else { continue };
                                    let cap = proto::address_assign(&[proto::Assigned { request_id: a.request_id, ip: IpAddr::V4(ip), prefix: 32 }]);
                                    if stream.send_data(Bytes::from(cap)).await.is_err() { return }
                                }
                            }
                        }
                        Ok(None) => { tracing::info!("request stream closed"); return; }
                        Err(e) => { tracing::info!("request stream: {e}"); return; }
                    }
                }
            }));
        }
    }
    .await;
    // Released here at the latest, however the connection's end reaches the stream: the Lease
    // goes with the aborted task and releases what `assigned` holds then (after a `repoint`,
    // the moved address).
    if let Some(h) = cur {
        h.abort();
        let _ = h.await;
    }
    res.context("h3")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The server forwards uplink packets to any destination (`uplink_ok` checks only the source),
    /// so the ROUTE_ADVERTISEMENT must say all of IPv4, not just the pool (RFC 9484 §4.7.3, §8.1).
    #[test]
    fn route_advertisement_is_what_is_routed() {
        let ip: Ipv4Addr = "10.90.5.7".parse().unwrap();
        let mut cr = proto::CapsuleReader::default();
        cr.push(&connect_capsules(7, ip));
        let (t, p) = cr.next().unwrap();
        assert_eq!(t, proto::CAP_ADDRESS_ASSIGN);
        assert_eq!(proto::parse_assign(&p).unwrap(), vec![proto::Assigned { request_id: 7, ip: IpAddr::V4(ip), prefix: 32 }]);
        let (t, p) = cr.next().unwrap();
        assert_eq!(t, proto::CAP_ROUTE_ADVERTISEMENT);
        let all = proto::Range { start: IpAddr::V4(Ipv4Addr::UNSPECIFIED), end: IpAddr::V4(Ipv4Addr::BROADCAST), proto: 0 };
        assert_eq!(proto::parse_routes(&p).unwrap(), vec![all]);
        assert!(cr.next().is_none());
    }

    #[test]
    fn late_address_request_moves_the_session() {
        let ip = |s: &str| -> Ipv4Addr { s.parse().unwrap() };
        let (net, me) = (ip("10.90.0.0"), ip("10.90.0.1"));
        let may = |w| pool_ok(net, 24, me, w);
        // Reconnect: the request (old address .2, still held by the user's old connection) came
        // after the 300 ms wait, so the session got the first free .3. The answer moves it back.
        assert_eq!(late_target(false, ip("10.90.0.3"), ip("10.90.0.2"), may), ip("10.90.0.2"));
        // Not allowed (someone else's / outside the pool / the server's own): keep what it has.
        assert_eq!(late_target(false, ip("10.90.0.3"), ip("10.90.0.2"), |_| false), ip("10.90.0.3"));
        for w in ["10.90.0.1", "10.90.0.255", "10.90.0.0", "10.91.0.2"] {
            assert_eq!(late_target(false, ip("10.90.0.3"), ip(w), may), ip("10.90.0.3"), "{w}");
        }
        // A fixed address and a request for any address stay.
        assert_eq!(late_target(true, ip("10.90.0.3"), ip("10.90.0.2"), may), ip("10.90.0.3"));
        assert_eq!(late_target(false, ip("10.90.0.3"), Ipv4Addr::UNSPECIFIED, may), ip("10.90.0.3"));
    }

    /// The sender saw the hold, then the hold ended (flag cleared, queue drained) before it took
    /// the lock: its packet must go out now or in that flush, not stay queued for the next hold.
    #[test]
    fn hold_no_packet_after_final_drain() {
        let b = Arc::new(std::sync::Barrier::new(2));
        let g = b.clone();
        let h = Arc::new(Hold { gap: Some(Box::new(move || { g.wait(); g.wait(); })), ..Default::default() });
        h.dead.store(true, Ordering::Release);
        let sender = { let h = h.clone(); std::thread::spawn(move || h.put(Bytes::from_static(b"p"))) };
        b.wait(); // the sender is past its check and before the lock
        let flushed = h.resume().expect("the hold was on");
        b.wait();
        let now = sender.join().unwrap();
        assert_eq!(now.is_some() as usize + flushed.len(), 1, "sent at once or flushed, exactly once");
        assert!(h.q.lock().unwrap().is_empty(), "packet stranded in the queue after the hold ended");
    }

    /// `[quarter stream id, context]` + `body`, as `proto::parse_datagram` reads it (both varints < 64).
    fn dgram(q: u8, ctx: u8, body: &[u8]) -> Vec<u8> {
        [&[q, ctx][..], body].concat()
    }

    fn ipv4(src: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&src);
        p
    }

    #[test]
    fn uplink_refuses_short_and_non_ipv4() {
        let me = Some((0u64, Ipv4Addr::new(10, 90, 0, 2)));
        let ok = |d: &[u8], numbered| {
            let (q, ctx, off) = proto::parse_datagram(d).unwrap();
            uplink_ok(d, q, ctx, off, numbered, me)
        };
        let good = ipv4([10, 90, 0, 2]);
        assert!(ok(&dgram(0, 0, &good), false));
        assert!(ok(&dgram(0, arq::CTX as u8, &[&[0u8; arq::HDR][..], &good].concat()), true));
        // A 3-byte numbered datagram: shorter than its own arq header (this used to panic).
        assert!(!ok(&dgram(0, arq::CTX as u8, &[1]), true));
        assert!(!ok(&dgram(0, arq::CTX as u8, &[0u8; arq::HDR + 19]), true));
        // IPv6 with the assigned address in bytes 12..16 (the middle of its source address).
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[12..16].copy_from_slice(&[10, 90, 0, 2]);
        assert!(!ok(&dgram(0, 0, &v6), false));
        // IPv4 with an IHL below 5, the wrong source, the wrong stream, an unknown context.
        let mut bad_ihl = good.clone();
        bad_ihl[0] = 0x44;
        assert!(!ok(&dgram(0, 0, &bad_ihl), false));
        assert!(!ok(&dgram(0, 0, &ipv4([10, 90, 0, 3])), false));
        assert!(!ok(&dgram(1, 0, &good), false));
        assert!(!ok(&dgram(0, 5, &good), false));
        assert!(!uplink_ok(&dgram(0, 0, &good), 0, 0, 2, false, None));
    }

    use h3::client::RequestStream;

    /// Packets the handler writes to the "TUN".
    struct FakeTun(tokio::sync::mpsc::UnboundedSender<Vec<u8>>);
    impl TunTx for FakeTun {
        fn send(&self, p: &[u8]) -> impl std::future::Future<Output = std::io::Result<usize>> + Send {
            let _ = self.0.send(p.to_vec());
            std::future::ready(Ok(p.len()))
        }
    }

    pub(crate) type Req = RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

    async fn connect_ip(sr: &mut SendReq, want: Option<Ipv4Addr>) -> (StatusCode, Req, u64, Option<Ipv4Addr>) {
        connect_ip_as(sr, "u", want).await
    }

    /// CONNECT-IP as `user` (password "pw"), asking for `want` in the same flight.
    pub(crate) async fn connect_ip_as(sr: &mut SendReq, user: &str, want: Option<Ipv4Addr>) -> (StatusCode, Req, u64, Option<Ipv4Addr>) {
        let req = http::Request::builder().method(Method::CONNECT).uri("https://localhost/.well-known/masque/ip/*/*/")
            .header("capsule-protocol", "?1").header("authorization", crate::users::auth_header(user, "pw"))
            .extension(Protocol::CONNECT_IP).body(()).unwrap();
        let mut s = sr.send_request(req).await.unwrap();
        // Before any read: h3-quinn's id() panics while a read is in flight.
        let sid = s.id().into_inner();
        let ask = proto::Assigned { request_id: 1, ip: IpAddr::V4(want.unwrap_or(Ipv4Addr::UNSPECIFIED)), prefix: 32 };
        s.send_data(Bytes::from(proto::address_request(&[ask]))).await.unwrap();
        let status = s.recv_response().await.expect("response").status();
        if status != StatusCode::OK {
            return (status, s, sid, None);
        }
        let mut cr = proto::CapsuleReader::default();
        loop {
            let mut d = s.recv_data().await.unwrap().expect("capsules");
            cr.push(&d.copy_to_bytes(d.remaining()));
            while let Some((t, p)) = cr.next() {
                if t == proto::CAP_ADDRESS_ASSIGN {
                    if let Some(IpAddr::V4(ip)) = proto::parse_assign(&p).unwrap_or_default().first().map(|a| a.ip) {
                        return (status, s, sid, Some(ip));
                    }
                }
            }
        }
    }

    /// A 20-byte IPv4 header from `src` on the datagram of request stream `sid`.
    fn dgram_from(sid: u64, src: Ipv4Addr) -> Bytes {
        let mut d = proto::datagram_header(sid);
        d.extend([0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0]);
        d.extend(src.octets());
        d.extend([10, 90, 0, 1]);
        Bytes::from(d)
    }

    struct Loopback {
        st: Arc<State>,
        conn: quinn::Connection,
        sr: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        /// What the handler wrote to the "TUN".
        tun: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        srv: tokio::task::JoinHandle<Result<()>>,
        _cep: quinn::Endpoint,
    }

    /// Server state for pool users `users` (password "pw") in 10.90.0.0/24, server 10.90.0.1.
    fn test_state(hold_ms: u64, users: &[&str], arq: Option<arq::ArqCfg>) -> Arc<State> {
        let (net, me) = ("10.90.0.0".parse().unwrap(), "10.90.0.1".parse().unwrap());
        let users = users.iter().map(|n| crate::users::User { name: (*n).into(), pass: "pw".into(), addr: None }).collect();
        let users = crate::users::Users::new(users, net, 24, me).unwrap();
        Arc::new(State { sessions: Mutex::new(HashMap::new()), net, prefix: 24, me, users, c: Counters::default(), hold_ms,
            dgram_sndbuf: 1 << 20, queue_ms: 0, site: crate::web::Site::new(None, "nginx".into()), arq })
    }

    pub(crate) fn server_endpoint(keepalive: Option<Duration>) -> quinn::Endpoint {
        let provider = crate::tls::provider();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_no_client_auth().with_single_cert(vec![ck.cert.der().clone()], key).unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap()));
        if keepalive.is_some() {
            let mut tc = quinn::TransportConfig::default();
            tc.keep_alive_interval(keepalive);
            sc.transport_config(Arc::new(tc));
        }
        quinn::Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    pub(crate) type SendReq = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

    /// An h3 client connection to `addr` from its own endpoint (own UDP socket, 127.0.0.1).
    pub(crate) async fn dial(addr: SocketAddr) -> (quinn::Connection, SendReq, quinn::Endpoint) {
        let provider = crate::tls::provider();
        let mut ctls = rustls::ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .dangerous().with_custom_certificate_verifier(crate::tls::verifier("any", provider).unwrap()).with_no_client_auth();
        ctls.alpn_protocols = vec![b"h3".to_vec()];
        let mut cep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        cep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(ctls).unwrap())));
        let conn = cep.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut driver, sr) = h3::client::builder().enable_extended_connect(true).enable_datagram(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone())).await.unwrap();
        tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
        (conn, sr, cep)
    }

    /// The real `handle` serving one QUIC connection over loopback, for user "u" in 10.90.0.0/24.
    async fn serve(hold_ms: u64) -> Loopback {
        let st = test_state(hold_ms, &["u"], None);
        let sep = server_endpoint(None);
        let (ttx, trx) = tokio::sync::mpsc::unbounded_channel();
        let srv = {
            let (st, sep) = (st.clone(), sep.clone());
            tokio::spawn(async move { handle(sep.accept().await.unwrap(), st, Arc::new(FakeTun(ttx))).await })
        };
        let (conn, sr, cep) = dial(sep.local_addr().unwrap()).await;
        Loopback { st, conn, sr, tun: trx, srv, _cep: cep }
    }

    /// The real `handle` for every connection to `addr` (loopback), sharing one state and one
    /// "TUN", as `run` does.
    pub(crate) struct LoopServer {
        st: Arc<State>,
        pub(crate) addr: SocketAddr,
        /// What the handlers wrote to the "TUN".
        pub(crate) tun: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        /// Remote addresses of the connections whose `handle` has returned.
        done: Arc<Mutex<Vec<SocketAddr>>>,
        ep: quinn::Endpoint,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for LoopServer {
        fn drop(&mut self) {
            self.task.abort();
            self.ep.close(0u32.into(), b"test over");
        }
    }

    impl LoopServer {
        /// The remote address of the connection whose session holds `ip`.
        pub(crate) fn holder(&self, ip: Ipv4Addr) -> Option<SocketAddr> {
            self.st.sessions.lock().unwrap().get(&ip).map(|s| s.conn.remote_address())
        }
        /// The addresses that have a session, in order.
        pub(crate) fn held(&self) -> Vec<Ipv4Addr> {
            let mut v: Vec<_> = self.st.sessions.lock().unwrap().keys().copied().collect();
            v.sort();
            v
        }
        pub(crate) fn bad_dgram(&self) -> u64 {
            self.st.c.bad_dgram.load(Ordering::Relaxed)
        }
        pub(crate) fn arq_stats(&self, ip: Ipv4Addr) -> Arc<arq::Shared> {
            self.st.sessions.lock().unwrap()[&ip].arq_sh.clone()
        }
        /// Close the connection that holds `ip` from the server's side.
        pub(crate) fn close_holder(&self, ip: Ipv4Addr, why: &'static [u8]) {
            if let Some(s) = self.st.sessions.lock().unwrap().get(&ip) {
                s.conn.close(0u32.into(), why);
            }
        }
        /// Whether the `handle` of the connection from `remote` has returned.
        pub(crate) fn ended(&self, remote: SocketAddr) -> bool {
            self.done.lock().unwrap().contains(&remote)
        }
    }

    pub(crate) async fn serve_all(hold_ms: u64, users: &[&str]) -> LoopServer {
        serve_all_with_arq(hold_ms, users, None).await
    }

    pub(crate) async fn serve_all_with_arq(hold_ms: u64, users: &[&str], arq: Option<arq::ArqCfg>) -> LoopServer {
        serve_with_options(hold_ms, users, arq, None).await
    }

    pub(crate) async fn serve_with_options(hold_ms: u64, users: &[&str], arq: Option<arq::ArqCfg>, keepalive: Option<Duration>) -> LoopServer {
        let st = test_state(hold_ms, users, arq);
        let ep = server_endpoint(keepalive);
        let (ttx, trx) = tokio::sync::mpsc::unbounded_channel();
        let done: Arc<Mutex<Vec<SocketAddr>>> = Default::default();
        let task = {
            let (st, ep, done) = (st.clone(), ep.clone(), done.clone());
            tokio::spawn(async move {
                while let Some(inc) = ep.accept().await {
                    let remote = inc.remote_address();
                    let (st, tun, done) = (st.clone(), Arc::new(FakeTun(ttx.clone())), done.clone());
                    tokio::spawn(async move {
                        if let Err(e) = handle(inc, st, tun).await {
                            tracing::info!("{remote}: {e:#}");
                        }
                        done.lock().unwrap().push(remote);
                    });
                }
            })
        };
        LoopServer { addr: ep.local_addr().unwrap(), st, tun: trx, done, ep, task }
    }

    /// Wait (polling) until `f` holds.
    pub(crate) async fn until(what: &str, f: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async { while !f() { tokio::time::sleep(Duration::from_millis(10)).await; } })
            .await.unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    /// The next ADDRESS_ASSIGN entry on `s` that answers request `id` (None: any), as (request id, address).
    async fn next_assign(s: &mut Req, id: Option<u64>) -> (u64, Ipv4Addr) {
        let mut cr = proto::CapsuleReader::default();
        loop {
            let mut d = s.recv_data().await.unwrap().expect("capsules");
            cr.push(&d.copy_to_bytes(d.remaining()));
            while let Some((t, p)) = cr.next() {
                if t != proto::CAP_ADDRESS_ASSIGN { continue }
                for a in proto::parse_assign(&p).unwrap_or_default() {
                    if let IpAddr::V4(ip) = a.ip {
                        if id.is_none_or(|i| i == a.request_id) {
                            return (a.request_id, ip);
                        }
                    }
                }
            }
        }
    }

    /// Fix #1 end to end: a reconnect (connection 2, same user) whose ADDRESS_REQUEST for the
    /// address X of connection 1 misses the server's 300 ms wait. The server first gives it the
    /// first free address Y; the late request then moves connection 2's session to X, taking X
    /// over from connection 1, which is closed. From then on X is connection 2's admitted inner
    /// source and Y is refused, also after connection 1's handler (and its Lease) has ended.
    #[tokio::test]
    async fn late_address_request_takes_the_address_over() {
        let mut srv = serve_all(0, &["u"]).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            let (c1, mut sr1, e1) = dial(srv.addr).await;
            let (status, _s1, _, x) = connect_ip(&mut sr1, None).await;
            assert_eq!(status, StatusCode::OK);
            let x = x.unwrap();
            assert_eq!(srv.holder(x), Some(e1.local_addr().unwrap()));

            // Connection 2: the request headers alone. The response comes after the 300 ms wait.
            let (c2, mut sr2, e2) = dial(srv.addr).await;
            let req = http::Request::builder().method(Method::CONNECT).uri("https://localhost/.well-known/masque/ip/*/*/")
                .header("capsule-protocol", "?1").header("authorization", crate::users::auth_header("u", "pw"))
                .extension(Protocol::CONNECT_IP).body(()).unwrap();
            let mut s2 = sr2.send_request(req).await.unwrap();
            let sid2 = s2.id().into_inner();
            assert_eq!(s2.recv_response().await.expect("response").status(), StatusCode::OK);
            let (id, y) = next_assign(&mut s2, None).await;
            assert_eq!(id, 0, "the first assign answers no request: the request missed the wait");
            assert_ne!(y, x);
            assert_eq!(srv.held(), vec![x, y]);
            assert_eq!(srv.holder(y), Some(e2.local_addr().unwrap()));
            // Before the late request: Y passes on connection 2, X is refused.
            c2.send_datagram(dgram_from(sid2, y)).unwrap();
            assert_eq!(srv.tun.recv().await.unwrap()[12..16], y.octets());
            c2.send_datagram(dgram_from(sid2, x)).unwrap();
            until("X refused before the late request", || srv.bad_dgram() == 1).await;

            // The late ADDRESS_REQUEST for X.
            let ask = proto::Assigned { request_id: 1, ip: IpAddr::V4(x), prefix: 32 };
            s2.send_data(Bytes::from(proto::address_request(&[ask]))).await.unwrap();
            let (_, got) = tokio::time::timeout(Duration::from_secs(2), next_assign(&mut s2, Some(1))).await
                .expect("no answer to the late ADDRESS_REQUEST");
            assert_eq!(got, x, "the late ADDRESS_REQUEST did not move the session to X");
            assert_eq!(srv.held(), vec![x], "Y still held");
            assert_eq!(srv.holder(x), Some(e2.local_addr().unwrap()), "X is not connection 2's");
            let why = tokio::time::timeout(Duration::from_secs(2), c1.closed()).await.expect("connection 1 still open");
            match why {
                quinn::ConnectionError::ApplicationClosed(a) => assert_eq!(&a.reason[..], b"address taken over"),
                e => panic!("connection 1: {e}"),
            }
            // Connection 1's handler and its Lease are gone, and did not release X.
            until("connection 1's handler to end", || srv.ended(e1.local_addr().unwrap())).await;
            assert_eq!(srv.holder(x), Some(e2.local_addr().unwrap()), "connection 1's end released X");

            // X is the admitted inner source now, Y is refused.
            c2.send_datagram(dgram_from(sid2, x)).unwrap();
            assert_eq!(srv.tun.recv().await.unwrap()[12..16], x.octets());
            c2.send_datagram(dgram_from(sid2, y)).unwrap();
            until("Y refused after the move", || srv.bad_dgram() == 2).await;
            assert!(srv.tun.try_recv().is_err(), "a packet from Y reached the TUN");
            assert!(c2.close_reason().is_none());
            c2.close(0u32.into(), b"done");
        }).await.expect("timed out");
    }

    /// A client that resets its CONNECT-IP stream and asks again on the same connection gets
    /// the same address back; the old stream's datagrams are no longer admitted.
    #[tokio::test]
    async fn connect_ip_again_after_reset() {
        let Loopback { st, conn, mut sr, tun: mut trx, srv, _cep } = serve(1000).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            let (status, mut s1, sid1, ip1) = connect_ip(&mut sr, None).await;
            assert_eq!(status, StatusCode::OK);
            let ip1 = ip1.unwrap();
            // Reset, and ask again at once: the reset may not have been processed yet.
            s1.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            let (status, mut s2, sid2, ip2) = connect_ip(&mut sr, Some(ip1)).await;
            assert_eq!(status, StatusCode::OK, "second CONNECT-IP");
            assert_eq!(ip2, Some(ip1));
            assert!(conn.close_reason().is_none(), "connection closed: {:?}", conn.close_reason());
            assert_eq!(st.sessions.lock().unwrap().get(&ip1).map(|s| s.hdr.clone()), Some(proto::datagram_header(sid2)));

            // The new stream's datagrams reach the TUN, the old one's do not.
            conn.send_datagram(dgram_from(sid1, ip1)).unwrap();
            conn.send_datagram(dgram_from(sid2, ip1)).unwrap();
            let p = trx.recv().await.unwrap();
            assert_eq!(p[12..16], ip1.octets());
            while st.c.bad_dgram.load(Ordering::Relaxed) == 0 { tokio::time::sleep(Duration::from_millis(10)).await; }
            assert!(trx.try_recv().is_err());

            // A third request while the second is open is refused, the connection stays.
            let (status, _s3, _, _) = connect_ip(&mut sr, None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(conn.close_reason().is_none());

            // Closing the request releases the address.
            s2.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            while !st.sessions.lock().unwrap().is_empty() { tokio::time::sleep(Duration::from_millis(10)).await; }
        }).await.expect("timed out");
        conn.close(0u32.into(), b"done");
        let _ = srv.await;
    }

    /// A late ADDRESS_REQUEST moves the session (`repoint`) while the stream lives on: the hold
    /// task keeps watching the moved session, and the stream's reset releases the address it was
    /// moved to, not the one first assigned, and ends the hold task.
    #[tokio::test]
    async fn repoint_then_reset_releases_the_moved_address() {
        let Loopback { st, conn, mut sr, tun: mut trx, srv, _cep } = serve(200).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            let (status, mut s, sid, ip1) = connect_ip(&mut sr, None).await;
            assert_eq!(status, StatusCode::OK);
            let ip1 = ip1.unwrap();
            let to: Ipv4Addr = "10.90.0.7".parse().unwrap();
            assert_ne!(ip1, to);
            // After the assign, so past the 300 ms wait: the capsule task answers it.
            let ask = proto::Assigned { request_id: 2, ip: IpAddr::V4(to), prefix: 32 };
            s.send_data(Bytes::from(proto::address_request(&[ask]))).await.unwrap();
            let mut cr = proto::CapsuleReader::default();
            let got = 'ans: loop {
                let mut d = s.recv_data().await.unwrap().expect("capsules");
                cr.push(&d.copy_to_bytes(d.remaining()));
                while let Some((t, p)) = cr.next() {
                    if t != proto::CAP_ADDRESS_ASSIGN { continue }
                    if let Some(a) = proto::parse_assign(&p).unwrap_or_default().into_iter().find(|a| a.request_id == 2) {
                        break 'ans a.ip;
                    }
                }
            };
            assert_eq!(got, IpAddr::V4(to));
            let hold = {
                let ss = st.sessions.lock().unwrap();
                assert!(!ss.contains_key(&ip1), "old address still held");
                let x = ss.get(&to).expect("moved session");
                assert_eq!(x.hdr, proto::datagram_header(sid));
                x.hold.clone()
            };
            // The moved address is the admitted inner source now.
            conn.send_datagram(dgram_from(sid, to)).unwrap();
            assert_eq!(trx.recv().await.unwrap()[12..16], to.octets());
            // The hold task survived the move: the client's silence starts a hold.
            while !hold.dead.load(Ordering::Relaxed) { tokio::time::sleep(Duration::from_millis(20)).await; }

            s.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            while !st.sessions.lock().unwrap().is_empty() { tokio::time::sleep(Duration::from_millis(10)).await; }
            // Only this test's reference is left: the session and the hold task are gone.
            while Arc::strong_count(&hold) > 1 { tokio::time::sleep(Duration::from_millis(10)).await; }
            assert!(conn.close_reason().is_none());
        }).await.expect("timed out");
        conn.close(0u32.into(), b"done");
        let _ = srv.await;
    }
}
