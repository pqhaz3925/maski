//! maski — spike of an L3 VPN over standard MASQUE CONNECT-IP (RFC 9484), HTTP/3 datagrams
//! (RFC 9297) on QUIC (quinn).

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use maski::{client, net, probe, server, tunio, users};

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct Tuning {
    /// rate[:gain[:startup gain[:startup mode 0|1[:min RTT expiry s[:pace gain]]]]] | cubic | bbr | newreno | fixed:<bytes>.
    /// pace gain 0 (default) = quinn's pacer (2.5x the estimate); e.g. `rate:2:2.5:1:10:1.25` paces at
    /// 1.25x the estimate, capped by the average delivery when a policer cuts (net::Rate::update_pace,
    /// docs/throughput.md); a 6th field 1 (`rate:2:2.5:1:10:0:1`) keeps quinn's pacer but adds that cap.
    /// `rate` (default): in-flight capped at
    /// gain (2) x delivery rate x min RTT, loss ignored (see net::Rate). Loss-based controllers
    /// collapse on the home line's random loss (cubic 30-45 Mbit/s, bbr ~190); `fixed` has no
    /// limit and fills a cellular operator's buffer.
    #[arg(long, default_value = "rate")]
    cc: String,
    /// Refuse datagrams while the oldest one in the send queue has waited longer than this
    /// (4x for packets <= 200 bytes); 0 = off (quinn then drops the oldest when the queue is full).
    #[arg(long, default_value_t = 30)]
    queue_ms: u64,
    /// UDP payload size assumed before MTU discovery.
    #[arg(long, default_value_t = 1440)]
    initial_mtu: u16,
    /// UDP payload size quinn never falls below (its black-hole detection otherwise drops to
    /// 1200 after a loss burst, and every 1400-byte inner packet becomes too large).
    #[arg(long, default_value_t = 1440)]
    min_mtu: u16,
    /// MTU discovery upper bound (UDP payload).
    #[arg(long, default_value_t = 1472)]
    mtu_upper: u16,
    /// quinn datagram send buffer (bytes); when full quinn drops the oldest datagram (counted as
    /// `qfull`). Only a memory cap: the delay is bounded by --queue-ms (docs/upload-loss.md),
    /// and above half of it the gate refuses single datagrams early (docs/throughput.md). 16 MB
    /// = ~250 ms at 500 Mbit/s; the iOS extension keeps 4 MB (memory limit).
    #[arg(long, default_value_t = 16 * 1024 * 1024)]
    dgram_sndbuf: usize,
    /// quinn datagram receive buffer (bytes): received datagrams not yet handed to the TUN.
    #[arg(long, default_value_t = 16 * 1024 * 1024)]
    dgram_rcvbuf: usize,
    /// SO_RCVBUF/SO_SNDBUF of the outer UDP sockets (bytes).
    #[arg(long, default_value_t = net::SOCKBUF)]
    sockbuf: usize,
    #[arg(long, default_value_t = 100)]
    keepalive_ms: u64,
    /// Shorten each keep-alive interval by a random fraction of up to this (0-0.5): the PINGs of
    /// an idle connection lose their exact period, and never come later than --keepalive-ms.
    #[arg(long, default_value_t = 0.2)]
    keepalive_jitter: f32,
    #[arg(long, default_value_t = 30000)]
    idle_timeout_ms: u64,
    /// Disable UDP GSO batching (Linux).
    #[arg(long)]
    no_gso: bool,
    /// Ask the peer (ACK frequency extension) to ACK only every N+1 ack-eliciting packets.
    #[arg(long)]
    ack_threshold: Option<u32>,
    /// RTT assumed before the first sample (drives Initial retransmits on a reconnect).
    #[arg(long, default_value_t = 333)]
    initial_rtt_ms: u64,
    /// Client: how to pick the first Initial's DCID (see net::DcidMode). `random8`: 8 random
    /// bytes, as browsers; `low` (the default before the Initial padding) keeps the first 16
    /// bytes of the first datagram under the mobile operators' popcount line.
    #[arg(long, value_enum, default_value = "random8")]
    initial_dcid: net::DcidMode,
    /// Client: UDP size of datagrams that carry an Initial (net::INITIAL_PAD; 0 = pad to
    /// --min-mtu, the behaviour before).
    #[arg(long, default_value_t = net::INITIAL_PAD)]
    initial_pad: u16,
    /// Client: do not send a lone PING as the first packet after a move to a new socket.
    #[arg(long)]
    no_lone_ping: bool,
    /// In-tunnel loss recovery (src/arq.rs): numbered datagrams, lost ones sent again by QUIC,
    /// put back in order per flow bucket at the receiver. Used only when both ends set it.
    #[arg(long)]
    arq: bool,
    /// arq: retransmissions per datagram.
    #[arg(long, default_value_t = 2)]
    arq_tries: u8,
    /// arq: a lost datagram is sent again only while younger than min(this, 4 x SRTT).
    #[arg(long, default_value_t = 500)]
    arq_max_age_ms: u64,
    /// arq: fixed reorder hold time in ms (0 = adaptive: at least clamp(2 x RTT + 25 ms, 20, --arq-hold-max-ms), longer while
    /// retransmissions take longer).
    #[arg(long, default_value_t = 0)]
    arq_hold_ms: u64,
    #[arg(long, default_value_t = 400)]
    arq_hold_max_ms: u64,
    /// arq: reorder buffer limit per connection (KB). Needs about rate x hold time: at 500 Mbit/s
    /// and ~210 ms, ~13 MB; with 4 MB the buffer overflowed on the home line (pl9: `overflows`
    /// 400-660 per 15 s, holes released early and their retransmissions arriving `late`); 16 MB
    /// removed the overflows and halved the gaps. The C API keeps 4096 (iOS memory).
    #[arg(long, default_value_t = 16384)]
    arq_buf_kb: usize,
    /// arq: retransmit budget, resent bytes at most this share of the numbered bytes sent
    /// (window ~4 RTTs); 0 = no limit. Lost datagrams over budget are not sent again
    /// (`retx_budget` in STATS) and the inner TCP sees the loss, as without arq: under a policer
    /// unlimited retransmissions hid its drops and the inner TCP pushed harder (upload test,
    /// wire loss 19 % instead of 1.7 %).
    #[arg(long, default_value_t = maski::arq::DEFAULT_RETX_SHARE)]
    arq_retx_share: f32,
}

impl Tuning {
    fn q(&self) -> net::QuicTuning {
        net::QuicTuning {
            cc: self.cc.clone(),
            initial_mtu: self.initial_mtu,
            min_mtu: self.min_mtu,
            mtu_upper: self.mtu_upper,
            dgram_sndbuf: self.dgram_sndbuf,
            dgram_rcvbuf: self.dgram_rcvbuf,
            sockbuf: self.sockbuf,
            keepalive_ms: self.keepalive_ms,
            idle_timeout_ms: self.idle_timeout_ms,
            gso: !self.no_gso,
            ack_threshold: self.ack_threshold,
            initial_rtt_ms: self.initial_rtt_ms,
            dcid: self.initial_dcid,
            queue_ms: self.queue_ms,
            initial_pad: self.initial_pad,
            lone_ping: !self.no_lone_ping,
            keepalive_jitter: self.keepalive_jitter,
            arq: self.arq.then(|| maski::arq::ArqCfg {
                tries: self.arq_tries,
                max_age: std::time::Duration::from_millis(self.arq_max_age_ms),
                hold_fixed: (self.arq_hold_ms > 0).then(|| std::time::Duration::from_millis(self.arq_hold_ms)),
                hold_max: std::time::Duration::from_millis(self.arq_hold_max_ms),
                buf_bytes: self.arq_buf_kb * 1024,
                retx_share: self.arq_retx_share,
                ..Default::default()
            }),
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the CONNECT-IP server.
    Server {
        #[arg(long, default_value = "0.0.0.0:443")]
        listen: SocketAddr,
        #[arg(long, default_value = "maski0")]
        tun: String,
        #[arg(long, default_value = "10.90.0.1/24")]
        addr: String,
        #[arg(long, default_value_t = 1400)]
        mtu: u16,
        #[arg(long, default_value = "./cert")]
        cert_dir: PathBuf,
        #[arg(long, default_value = "maski.local")]
        cert_name: String,
        /// Certificate chain (PEM, e.g. Let's Encrypt fullchain.pem) instead of the self-signed
        /// certificate in --cert-dir; re-read when it or the key changes, and on SIGHUP.
        #[arg(long, requires = "key")]
        cert: Option<PathBuf>,
        /// Private key (PEM) for --cert.
        #[arg(long, requires = "cert")]
        key: Option<PathBuf>,
        /// Serve this directory to everything that is not an authenticated CONNECT-IP (default: a
        /// built-in nginx welcome page; see web.rs).
        #[arg(long)]
        web_root: Option<PathBuf>,
        /// The `server` header and error-page signature of those answers.
        #[arg(long, default_value = "nginx")]
        server_header: String,
        /// Single user (no fixed address); may be combined with --users.
        #[arg(long, requires = "pass")]
        user: Option<String>,
        #[arg(long, env = "MASKI_PASS")]
        pass: Option<String>,
        /// Users file: `name password [fixed tunnel address]` per line (see users.rs).
        #[arg(long, required_unless_present = "user")]
        users: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        stats_secs: u64,
        /// Hold a client's downlink while it is silent this long, flush when it is back (0 = off).
        #[arg(long, default_value_t = 0)]
        hold_ms: u64,
        #[command(flatten)]
        tuning: Tuning,
    },
    /// Open N fresh connections one after another and test each (no TUN, no root needed).
    Probe {
        #[arg(long)]
        server: SocketAddr,
        #[arg(long, default_value = "www.example.com")]
        sni: String,
        #[arg(long)]
        interface: Option<String>,
        #[arg(long)]
        pin: String,
        #[arg(long)]
        user: String,
        #[arg(long, env = "MASKI_PASS")]
        pass: String,
        #[arg(long, default_value = "/.well-known/masque/ip/*/*/")]
        path: String,
        #[arg(long, default_value_t = 60)]
        count: u32,
        #[arg(long, default_value_t = 1000)]
        gap_ms: u64,
        /// Pin rustls's ClientHello extension-order seed (default: random per connection).
        #[arg(long)]
        ext_seed: Option<u16>,
        /// Comma list of seeds to cycle through.
        #[arg(long, value_delimiter = ',')]
        seeds: Vec<u16>,
        /// Comma list of DCID modes to cycle through per attempt (random,low,high).
        #[arg(long, value_delimiter = ',', value_enum)]
        dcid_cycle: Vec<net::DcidMode>,
        /// Comma list of primer settings (true,false) to cycle through, one step per full DCID
        /// cycle: each fresh socket first sends the 32-byte throw-away datagram (net::send_primer).
        #[arg(long, value_delimiter = ',')]
        primer_cycle: Vec<bool>,
        #[arg(long, default_value = "probe.csv")]
        out: String,
        #[command(flatten)]
        tuning: Tuning,
    },
    /// One HTTP/3 request on a fresh connection, printed as a scanner would see the answer.
    Request {
        #[arg(long)]
        server: SocketAddr,
        #[arg(long, default_value = "maski.local")]
        sni: String,
        #[arg(long)]
        interface: Option<String>,
        /// As for `client` (hex, any, webpki, ca:<file>).
        #[arg(long, default_value = "any")]
        pin: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long, default_value = "/")]
        path: String,
        /// Extended CONNECT with this `:protocol` (connect-ip, connect-udp, websocket, ...).
        #[arg(long)]
        protocol: Option<String>,
        /// user:password for `Authorization: Basic`.
        #[arg(long)]
        auth: Option<String>,
        #[command(flatten)]
        tuning: Tuning,
    },
    /// Run the client (needs root for the TUN device).
    Client {
        #[arg(long)]
        server: SocketAddr,
        #[arg(long, default_value = "maski.local")]
        sni: String,
        /// Pin every outer UDP socket to this interface (IP_BOUND_IF / SO_BINDTODEVICE).
        #[arg(long)]
        interface: Option<String>,
        /// SHA-256 of the server certificate (hex), or "any".
        #[arg(long)]
        pin: String,
        #[arg(long)]
        user: String,
        #[arg(long, env = "MASKI_PASS")]
        pass: String,
        #[arg(long, default_value = "/.well-known/masque/ip/*/*/")]
        path: String,
        /// TUN MTU (default 1400; 1396 with --arq, so that a full-size inner packet still fits
        /// one datagram with the 4-byte arq number at the 1440-byte minimum path MTU: at 1400 the
        /// numbered packet was 2 bytes too big there and bulk traffic went unnumbered, i.e.
        /// without arq).
        #[arg(long)]
        tun_mtu: Option<u16>,
        #[arg(long, default_value = "10.90.0.0/24")]
        route: String,
        #[arg(long)]
        tun_peer: Option<Ipv4Addr>,
        /// Migrate to a new socket when nothing arrived for this long (0 = off).
        #[arg(long, default_value_t = 400)]
        dead_ms: u64,
        #[arg(long, default_value_t = 0)]
        stats_secs: u64,
        #[arg(long)]
        send_wait: bool,
        /// What to do when the path goes silent: migrate (same QUIC connection, new socket),
        /// reconnect (new socket + new QUIC connection + new CONNECT-IP asking for the same inner
        /// address), or hybrid (migrate first, reconnect if still silent after another dead-ms).
        #[arg(long, default_value = "migrate")]
        recover: String,
        /// Reconnect: a fresh QUIC handshake (own socket) every this many ms, each allowed 4x as long;
        /// the first to complete sends the CONNECT-IP request.
        #[arg(long, default_value_t = 1000)]
        attempt_ms: u64,
        /// After an outage, migrate once more this long after traffic resumes (0 = off).
        #[arg(long, default_value_t = 0)]
        remigrate_ms: u64,
        /// recover=migrate: after this long with nothing received (and moves done), also race
        /// fresh connections; the old one is kept and wins if it answers first (0 = off). For a
        /// server that restarted without its old keys.
        #[arg(long, default_value_t = 5000)]
        race_ms: u64,
        /// When a migration socket sends the short throw-away datagram first (net::PrimerMode):
        /// always (the behaviour before), auto (only before a first datagram of a size the
        /// operators' filter cuts), never.
        #[arg(long, value_enum, default_value = "auto")]
        primer: net::PrimerMode,
        /// Same as --primer never.
        #[arg(long, conflicts_with = "primer")]
        no_primer: bool,
        /// Give up on the first connection after this many handshake attempts (0 = never).
        #[arg(long, default_value_t = 0)]
        first_attempts: u32,
        /// Interfaces to fall back to when the pinned one is dead (comma list; needs --interface).
        #[arg(long, value_delimiter = ',')]
        alt_interface: Vec<String>,
        /// Exit after this many seconds (0 = run until Ctrl-C); for test runs under sudo.
        #[arg(long, default_value_t = 0)]
        exit_after_secs: u64,
        /// tokio worker threads (0 = a single-threaded runtime, as in the Apple extension).
        #[arg(long, default_value_t = 4)]
        threads: usize,
        #[command(flatten)]
        tuning: Tuning,
    },
    /// Run the client for another process that owns the TUN (the Mac tunnel extension): see
    /// `helper` in main.rs. Needs no root. Built with `--features ffi`.
    #[cfg(feature = "ffi")]
    Helper {
        /// Where to listen: a unix stream socket path (in the app's group container; works from a
        /// terminal that may access it) or `tcp:127.0.0.1:PORT` (for a launchd agent).
        #[arg(long)]
        sock: String,
    },
}

/// `maski helper`: the client for a process that has the TUN but should not run QUIC itself — the
/// Mac tunnel extension, whose threads macOS keeps on the efficiency cores (docs/throughput.md).
/// Per connection on the unix socket: the peer's configuration (0xFFFE, u32 length, the C API's
/// JSON), our answer once connected (0xFFFF, address, u16 max packet; or 0xFFFD, u16 length, error
/// text), then IP packets both ways (u16 length, packet). The client lives as long as the peer.
#[cfg(feature = "ffi")]
async fn helper(path: &str) -> anyhow::Result<()> {
    if let Some(addr) = path.strip_prefix("tcp:") {
        let a: std::net::SocketAddr = addr.parse()?;
        anyhow::ensure!(a.ip().is_loopback(), "the helper listens on loopback only");
        let listener = tokio::net::TcpListener::bind(a).await?;
        tracing::info!("helper: listening on {path}");
        loop {
            let (stream, _) = listener.accept().await?;
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                if let Err(e) = helper_serve(stream).await {
                    tracing::info!("helper: peer ended: {e:#}");
                }
            });
        }
    }
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    tracing::info!("helper: listening on {path}");
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            if let Err(e) = helper_serve(stream).await {
                tracing::info!("helper: peer ended: {e:#}");
            }
        });
    }
}

#[cfg(feature = "ffi")]
async fn helper_serve<S>(stream: S) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + std::os::fd::AsFd + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    static DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    {
        let sr = socket2::SockRef::from(&stream);
        let _ = sr.set_send_buffer_size(4 << 20);
        let _ = sr.set_recv_buffer_size(4 << 20);
    }
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut head = [0u8; 6];
    rd.read_exact(&mut head).await?;
    anyhow::ensure!(head[0] == 0xff && head[1] == 0xfe, "not a configuration frame");
    let len = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
    anyhow::ensure!(len < 64 * 1024, "configuration too long");
    let mut json = vec![0u8; len];
    rd.read_exact(&mut json).await?;
    let opts = maski::ffi::client_opts_from_json(std::str::from_utf8(&json)?)?;
    tracing::info!("helper: peer wants {} as {} on {:?}", opts.server, opts.user, opts.interface);
    let mut probe = [0u8; 1];
    let h = tokio::select! {
        r = client::start(opts) => match r {
            Ok(h) => h,
            Err(e) => {
                let m = format!("{e:#}");
                let m = &m.as_bytes()[..m.len().min(1000)];
                let mut f = vec![0xff, 0xfd];
                f.extend_from_slice(&(m.len() as u16).to_be_bytes());
                f.extend_from_slice(m);
                let _ = wr.write_all(&f).await;
                return Err(e);
            }
        },
        // The peer sends nothing before our answer: anything here is its end.
        _ = rd.read(&mut probe) => anyhow::bail!("gone before the client connected"),
    };
    let a = h.addr().octets();
    let mp = (h.max_packet().unwrap_or(0) as u16).to_be_bytes();
    let r: anyhow::Result<()> = async {
        wr.write_all(&[0xff, 0xff, a[0], a[1], a[2], a[3], mp[0], mp[1]]).await?;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
        h.set_output(Some(client::PacketOut::Callback(Arc::new(move |pkts: &[&[u8]]| {
            let mut v = Vec::with_capacity(pkts.iter().map(|p| p.len() + 2).sum());
            for p in pkts {
                v.extend_from_slice(&(p.len() as u16).to_be_bytes());
                v.extend_from_slice(p);
            }
            if tx.try_send(v).is_err() {
                let d = DROPS.fetch_add(pkts.len() as u64, std::sync::atomic::Ordering::Relaxed) + pkts.len() as u64;
                if d.is_power_of_two() { tracing::info!("helper: queue to the peer full, about {d} packets dropped so far"); }
            }
        }))));
        let w = tokio::spawn(async move {
            while let Some(v) = rx.recv().await {
                if wr.write_all(&v).await.is_err() { break; }
            }
        });
        tracing::info!("helper: connected, tunnel address {}", h.addr());
        let mut buf = vec![0u8; 256 * 1024];
        let mut have = 0usize;
        loop {
            let n = match rd.read(&mut buf[have..]).await { Ok(0) | Err(_) => break, Ok(n) => n };
            have += n;
            let mut off = 0;
            while have - off >= 2 {
                let len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
                if len == 0 || len > 2000 { off = have; break; }
                if have - off - 2 < len { break; }
                let mut b = bytes::BytesMut::with_capacity(client::HEADROOM + len);
                b.resize(client::HEADROOM, 0);
                b.extend_from_slice(&buf[off + 2..off + 2 + len]);
                h.send_buf(b, len);
                off += 2 + len;
            }
            buf.copy_within(off..have, 0);
            have -= off;
        }
        w.abort();
        Ok(())
    }.await;
    h.set_output(None);
    h.stop();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    tracing::info!("helper: peer gone, client stopped");
    r
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let cli = Cli::parse();
    let threads = match &cli.cmd { Cmd::Client { threads, .. } => *threads, _ => 4 };
    let rt = if threads == 0 {
        tokio::runtime::Builder::new_current_thread().enable_all().build()?
    } else {
        tokio::runtime::Builder::new_multi_thread().worker_threads(threads).enable_all().build()?
    };
    rt.block_on(async move {
        match cli.cmd {
            Cmd::Server { listen, tun, addr, mtu, cert_dir, cert_name, cert, key, web_root, server_header, user, pass, users: users_file, stats_secs, hold_ms, tuning } => {
                let mut list = match &users_file { Some(f) => users::load(f)?, None => vec![] };
                if let (Some(name), Some(pass)) = (user, pass) {
                    list.push(users::User { name, pass, addr: None });
                }
                server::run(server::ServerOpts { listen, tun, addr, mtu, cert_dir, cert_name, cert_files: cert.zip(key),
                    site: maski::web::Site::new(web_root, server_header), users: list,
                    tuning: tuning.q(), stats_secs, hold_ms }).await
            }
            #[cfg(feature = "ffi")]
            Cmd::Helper { sock } => helper(&sock).await,
            Cmd::Probe { server, sni, interface, pin, user, pass, path, count, gap_ms, ext_seed, seeds, dcid_cycle, primer_cycle, out, tuning } => {
                probe::run(probe::ProbeOpts { server, sni, interface, pin, user, pass, path, count, gap_ms, ext_seed, seeds, dcid_cycle, primer_cycle, out,
                    tuning: tuning.q() }).await
            }
            Cmd::Request { server, sni, interface, pin, method, path, protocol, auth, tuning } => {
                let auth = auth.as_deref().map(|a| a.split_once(':').unwrap_or((a, "")));
                probe::request(server, &sni, &pin, interface.as_deref(), &method, &path, protocol.as_deref(), auth, &tuning.q()).await
            }
            Cmd::Client { server, sni, interface, pin, user, pass, path, tun_mtu, route, tun_peer, dead_ms, stats_secs,
                send_wait, recover, attempt_ms, remigrate_ms, race_ms, primer, no_primer, first_attempts, alt_interface, exit_after_secs, threads: _, tuning } => {
                let h = client::start(client::ClientOpts { server, sni, interface, pin, user, pass, path,
                    tuning: tuning.q(), dead_ms, stats_secs, send_wait, recover: recover.clone(), attempt_ms, remigrate_ms, first_attempts,
                    primer: if no_primer { net::PrimerMode::Never } else { primer }, alternates: alt_interface, race_ms }).await?;
                let addr = h.addr();
                let (rnet, rprefix) = tunio::parse_cidr(&route)?;
                let peer = tun_peer.unwrap_or_else(|| Ipv4Addr::from(u32::from(rnet) + 1));
                let tun_mtu = tun_mtu.unwrap_or(if tuning.arq { 1400 - maski::arq::HDR as u16 } else { 1400 });
                let tun = Arc::new(tunio::create(&tunio::TunCfg { name: None, addr, prefix: rprefix, dest: Some(peer), mtu: tun_mtu })?);
                h.set_output(Some(client::PacketOut::Tun(tun.clone())));
                let t2 = tun.clone();
                h.set_addr_sink(Some(Arc::new(move |addr| {
                    if let Err(e) = tunio::readdress(&t2, &tunio::TunCfg { name: None, addr, prefix: rprefix, dest: Some(peer), mtu: tun_mtu }) {
                        tracing::warn!("re-addressing the tun to {addr}: {e:#}");
                    }
                })));
                tracing::info!("tunnel address {addr}, route {route} via tun, mtu {tun_mtu}, recover={recover} dead_ms={dead_ms} keepalive_ms={}",
                    tuning.keepalive_ms);
                tokio::spawn(client::pump_tun(h.clone(), tun));
                // SIGUSR1 = migrate now, SIGUSR2 = black-hole the current socket (simulated path
                // death), SIGHUP = reconnect now.
                use tokio::signal::unix::{signal, SignalKind};
                let mut u1 = signal(SignalKind::user_defined1())?;
                let mut u2 = signal(SignalKind::user_defined2())?;
                let mut hup = signal(SignalKind::hangup())?;
                // $MASKI_HOLE_FILE is also polled (every 200 ms, applied when it changes), so a
                // test can drive the black hole of a root client without signalling it.
                let hole_file = std::env::var("MASKI_HOLE_FILE").ok();
                let mut hole_seen = String::new();
                let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));
                let deadline = (exit_after_secs > 0).then(|| tokio::time::Instant::now() + std::time::Duration::from_secs(exit_after_secs));
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) { break; }
                            if let Some(l) = hole_file.as_ref().and_then(|f| std::fs::read_to_string(f).ok()) {
                                if !l.trim().is_empty() && l != hole_seen {
                                    let mut w = l.split_whitespace();
                                    let i = w.next().filter(|i| *i != "-");
                                    let m = w.next().and_then(|m| m.parse().ok()).unwrap_or(1);
                                    h.test_blackhole(i, m);
                                    hole_seen = l;
                                }
                            }
                        }
                        // With $MASKI_IFACE_FILE set, SIGUSR1 is a network change to the interface
                        // named in that file (as the Apple extension's maski_network_changed).
                        _ = u1.recv() => match std::env::var("MASKI_IFACE_FILE").ok().and_then(|f| std::fs::read_to_string(f).ok()) {
                            Some(i) => h.network_changed(Some(i.trim())),
                            None => h.migrate("command"),
                        },
                        // With $MASKI_HOLE_FILE set, SIGUSR2 applies "<interface|-> <mode>" from that
                        // file (test black hole, see Handle::test_blackhole).
                        _ = u2.recv() => match std::env::var("MASKI_HOLE_FILE").ok().and_then(|f| std::fs::read_to_string(f).ok()) {
                            Some(l) => {
                                let mut w = l.split_whitespace();
                                let i = w.next().filter(|i| *i != "-");
                                let m = w.next().and_then(|m| m.parse().ok()).unwrap_or(1);
                                h.test_blackhole(i, m);
                            }
                            None => h.kill_current(),
                        },
                        _ = hup.recv() => h.reconnect("command"),
                        _ = tokio::signal::ctrl_c() => break,
                    }
                }
                tracing::info!("{}", h.stats_line());
                h.stop();
                Ok(())
            }
        }
    })
}
