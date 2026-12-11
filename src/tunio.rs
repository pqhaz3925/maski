//! TUN device setup (Linux `maski0`, macOS `utunN`).

use std::net::Ipv4Addr;

use anyhow::{anyhow, bail, Context, Result};

pub struct TunCfg {
    pub name: Option<String>,
    pub addr: Ipv4Addr,
    pub prefix: u8,
    /// Point-to-point peer (macOS utun); the route for addr/prefix goes via it.
    pub dest: Option<Ipv4Addr>,
    pub mtu: u16,
}

pub fn parse_cidr(s: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip, p) = s.split_once('/').ok_or_else(|| anyhow!("CIDR expected, got {s}"))?;
    let p: u8 = p.parse()?;
    if p > 32 {
        bail!("bad prefix /{p}");
    }
    Ok((ip.parse()?, p))
}

pub fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) })
}

#[cfg(feature = "cli")]
pub fn create(cfg: &TunCfg) -> Result<tun::AsyncDevice> {
    use tun::AbstractDevice;
    let mut c = tun::Configuration::default();
    if let Some(n) = &cfg.name {
        c.tun_name(n);
    }
    c.address(cfg.addr).netmask(mask(cfg.prefix)).mtu(cfg.mtu).up();
    if let Some(d) = cfg.dest {
        c.destination(d);
    }
    let dev = tun::create_as_async(&c).context("creating tun")?;
    let name = dev.tun_name().unwrap_or_default();
    tracing::info!("tun device {name}");
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("ip").args(["link", "set", "dev", &name, "txqueuelen", "10000"]).status();
    }
    Ok(dev)
}

/// Give the device `cfg.addr` in place of its address (the server assigned another one on a
/// reconnect). Through the system tools: `tun`'s `set_address` needs the device `&mut`, and ours
/// is shared with the packet loops.
#[cfg(feature = "cli")]
pub fn readdress(dev: &tun::AsyncDevice, cfg: &TunCfg) -> Result<()> {
    use tun::AbstractDevice;
    let name = dev.tun_name()?;
    let run = |cmd: &str, args: &[&str]| -> Result<()> {
        let o = std::process::Command::new(cmd).args(args).output().with_context(|| cmd.to_string())?;
        if !o.status.success() {
            bail!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(())
    };
    let a = cfg.addr.to_string();
    #[cfg(target_os = "macos")]
    {
        // Without `alias` ifconfig replaces the first address. The route `create` added for the
        // prefix via the peer may go with the old address: add it again ("exists" is fine).
        let d = cfg.dest.unwrap_or(cfg.addr).to_string();
        run("ifconfig", &[&name, "inet", &a, &d, "netmask", &mask(cfg.prefix).to_string()])?;
        let net = Ipv4Addr::from(u32::from(cfg.addr) & u32::from(mask(cfg.prefix)));
        let _ = run("route", &["-n", "add", "-net", &format!("{net}/{}", cfg.prefix), &d]);
    }
    #[cfg(target_os = "linux")]
    {
        run("ip", &["addr", "flush", "dev", &name])?;
        run("ip", &["addr", "add", &format!("{a}/{}", cfg.prefix), "dev", &name])?;
    }
    tracing::info!("tun {name}: address {a}");
    Ok(())
}

/// Wrap an already-open utun/tun file descriptor (e.g. the one behind an Apple
/// `NEPacketTunnelFlow`). The descriptor is not closed when the device is dropped.
///
/// `rcvbuf` > 0 raises the descriptor's SO_RCVBUF (halving until the kernel accepts it). On macOS
/// the utun hands the packets the system routes into the tunnel to this socket
/// (`ctl_enqueuembuf`); when its receive buffer is full they are dropped and counted only in the
/// system-wide `netstat -s -p kctl` "packets dropped due to full socket buffers" (2026-11-13: ~6000
/// drops in one 15 s 8-stream upload of the Mac app, ~1.5 % of the packets, the inner TCP's losses).
pub fn from_fd(fd: i32, mtu: u16, rcvbuf: usize) -> Result<tun::AsyncDevice> {
    #[cfg(unix)]
    {
        let get = |opt: i32| -> i32 {
            let mut v: libc::c_int = 0;
            let mut l = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let r = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, opt, &mut v as *mut _ as *mut libc::c_void, &mut l) };
            if r == 0 { v } else { -1 }
        };
        let before = get(libc::SO_RCVBUF);
        let mut want = rcvbuf;
        while want >= 65536 {
            let v = want as libc::c_int;
            let r = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &v as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
            if r == 0 { break; }
            want /= 2;
        }
        tracing::info!("tun fd {fd}: SO_RCVBUF {before} -> {} (asked {rcvbuf}), SO_SNDBUF {}", get(libc::SO_RCVBUF), get(libc::SO_SNDBUF));
    }
    let mut c = tun::Configuration::default();
    c.raw_fd(fd).close_fd_on_drop(false).mtu(mtu);
    tun::create_as_async(&c).context("wrapping tun fd")
}
