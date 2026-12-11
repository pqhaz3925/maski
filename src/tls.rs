//! Server certificates (self-signed, or a chain from PEM files reloaded on change) and the
//! client's verification (SHA-256 pin of the leaf, or WebPKI on the SNI name).

use std::sync::Arc;

use anyhow::Result;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// rustls (0.23.x) shuffles the ClientHello extensions with a 16-bit seed it draws from the
/// provider's `secure_random` (`random_u16`, a 2-byte fill). This wrapper records that seed and can
/// pin it: `forced = Some(seed)` makes every ClientHello use the same extension order. All other
/// randomness (client random, keys, nonces) is untouched.
#[derive(Debug)]
pub struct SeedRandom {
    inner: &'static dyn rustls::crypto::SecureRandom,
    forced: Option<u16>,
    pub last: std::sync::atomic::AtomicU32,
}

impl rustls::crypto::SecureRandom for SeedRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        if buf.len() == 2 {
            match self.forced {
                Some(v) => buf.copy_from_slice(&v.to_be_bytes()),
                None => self.inner.fill(buf)?,
            }
            self.last.store(u16::from_be_bytes([buf[0], buf[1]]) as u32, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
        self.inner.fill(buf)
    }
    fn fips(&self) -> bool {
        false
    }
}

/// Client provider with a controllable ClientHello extension-order seed.
pub fn client_provider(ext_seed: Option<u16>) -> (Arc<CryptoProvider>, &'static SeedRandom) {
    let base = rustls::crypto::ring::default_provider();
    let rnd: &'static SeedRandom = Box::leak(Box::new(SeedRandom {
        inner: base.secure_random, forced: ext_seed, last: std::sync::atomic::AtomicU32::new(u32::MAX) }));
    (Arc::new(CryptoProvider { secure_random: rnd, ..base }), rnd)
}

/// Load `cert.der`/`key.der` from `dir`, generating them on first use.
///
/// The key is written first and the certificate last, each to a temporary file that is renamed
/// into place (the key with mode 600), so `cert.der` present means `key.der` is complete: a crash
/// during the first start leaves no pair or a lone key, and the next start makes the pair again.
/// A certificate without its key (older binaries wrote the certificate first; a deleted key) is
/// an error, not a silent new pair: a new certificate has a new fingerprint and every client
/// pinned to the old one would stop connecting. A key readable by others (older binaries wrote it
/// with the umask, usually 644) is set to 600.
#[cfg(feature = "cli")]
pub fn load_or_create(dir: &std::path::Path, name: &str)
    -> Result<(CertificateDer<'static>, rustls::pki_types::PrivateKeyDer<'static>)> {
    use anyhow::Context;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::os::unix::fs::PermissionsExt;
    let (cp, kp) = (dir.join("cert.der"), dir.join("key.der"));
    initialize_file(dir, &cp, |directory| {
        let ck = rcgen::generate_simple_self_signed(vec![name.to_string()])?;
        write_new(&kp, &ck.key_pair.serialize_der(), 0o600)?;
        // Make the key's rename durable before publishing the certificate.
        directory.sync_all()?;
        write_new(&cp, ck.cert.der(), 0o644)
    })?;
    if !kp.try_exists()? {
        anyhow::bail!("{} without {}: restore the key, or delete the certificate to make a new pair \
            (a new fingerprint: pinned clients need the new pin)", cp.display(), kp.display());
    }
    let mode = std::fs::metadata(&kp).context("key.der")?.permissions().mode();
    if mode & 0o077 != 0 {
        std::fs::set_permissions(&kp, std::fs::Permissions::from_mode(0o600)).context("key.der: chmod 600")?;
        tracing::warn!("{}: was mode {:o}, set to 600", kp.display(), mode & 0o777);
    }
    let cert = CertificateDer::from(std::fs::read(&cp).context("cert.der")?);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::fs::read(&kp).context("key.der")?));
    Ok((cert, key))
}

/// Install a new file once, serializing competing first starts on the directory inode.
/// Check the directory entry itself so a broken symlink is reported on read and preserved.
#[cfg(feature = "cli")]
fn initialize_file(dir: &std::path::Path, target: &std::path::Path,
    generate: impl FnOnce(&std::fs::File) -> Result<()>) -> Result<bool> {
    let exists = || match target.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    };
    if exists()? {
        return Ok(false);
    }
    std::fs::create_dir_all(dir)?;
    let directory = std::fs::File::open(dir)?;
    lock_directory(&directory)?;
    if exists()? {
        return Ok(false);
    }
    generate(&directory)?;
    directory.sync_all()?;
    Ok(true)
}

/// Exclusive lock released when the directory handle is dropped. CLI targets are Linux and macOS.
#[cfg(feature = "cli")]
fn lock_directory(directory: &std::fs::File) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    loop {
        // SAFETY: the borrowed handle stays open throughout flock.
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Write `data` to `p` through `p.tmp` (created with `mode`, synced, renamed over `p`).
#[cfg(feature = "cli")]
fn write_new(p: &std::path::Path, data: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut tmp = p.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, p)?;
    Ok(())
}

/// The server endpoint's stateless-reset key (64 bytes) and connection-ID hash key (8 bytes),
/// kept in `dir/quic-keys` (mode 600, created on first use) so that they survive a restart.
///
/// quinn draws both at random per process. A restarted server then finds the CIDs of its old
/// connections invalid ("dropping packet with invalid CID") and answers nothing; the client
/// cannot tell that from a dead path and keeps re-hopping until its idle timeout (30 s; measured
/// 25 s of no traffic after a 5 s restart). With the same keys the new process answers each such
/// packet with a stateless reset carrying the token the old process issued for that CID, the
/// client's QUIC closes at once and the client reconnects.
#[cfg(feature = "cli")]
pub fn load_or_create_endpoint_keys(dir: &std::path::Path) -> Result<([u8; 64], u64, bool)> {
    let p = dir.join("quic-keys");
    let new = initialize_file(dir, &p, |_| {
        let mut b = [0u8; 72];
        provider().secure_random.fill(&mut b).map_err(|_| anyhow::anyhow!("no randomness"))?;
        write_new(&p, &b, 0o600)
    })?;
    let b = std::fs::read(&p)?;
    anyhow::ensure!(b.len() == 72, "{}: expected 72 bytes, found {}", p.display(), b.len());
    let mut rk = [0u8; 64];
    rk.copy_from_slice(&b[..64]);
    Ok((rk, u64::from_le_bytes(b[64..72].try_into().unwrap()), new))
}

/// A certificate chain and key from PEM files (e.g. Let's Encrypt `fullchain.pem` /
/// `privkey.pem`), re-read when either file's mtime changes (checked every `CHECK_SECS` and on
/// SIGHUP via `reload_now`); a broken new pair is logged and the old one kept.
#[cfg(feature = "cli")]
#[derive(Debug)]
pub struct FileCert {
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
    provider: Arc<CryptoProvider>,
    cur: std::sync::RwLock<(Arc<rustls::sign::CertifiedKey>, Option<std::time::SystemTime>)>,
}

#[cfg(feature = "cli")]
impl FileCert {
    pub const CHECK_SECS: u64 = 60;

    pub fn load(cert: &std::path::Path, key: &std::path::Path, provider: Arc<CryptoProvider>) -> Result<Arc<Self>> {
        let ck = Self::read(cert, key, &provider)?;
        let m = Self::mtime(cert, key);
        Ok(Arc::new(Self { cert: cert.into(), key: key.into(), provider, cur: std::sync::RwLock::new((Arc::new(ck), m)) }))
    }

    fn mtime(cert: &std::path::Path, key: &std::path::Path) -> Option<std::time::SystemTime> {
        let c = std::fs::metadata(cert).and_then(|m| m.modified()).ok()?;
        let k = std::fs::metadata(key).and_then(|m| m.modified()).ok()?;
        Some(c.max(k))
    }

    fn read(cert: &std::path::Path, key: &std::path::Path, provider: &CryptoProvider) -> Result<rustls::sign::CertifiedKey> {
        use anyhow::Context;
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::PrivateKeyDer;
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
            .with_context(|| format!("{}", cert.display()))?
            .collect::<Result<_, _>>()
            .with_context(|| format!("{}", cert.display()))?;
        anyhow::ensure!(!chain.is_empty(), "{}: no certificate", cert.display());
        let key = PrivateKeyDer::from_pem_file(key).with_context(|| format!("{}", key.display()))?;
        let ck = rustls::sign::CertifiedKey::from_der(chain, key, provider)?;
        Ok(ck)
    }

    /// The leaf certificate in use (for the log line with its SHA-256).
    pub fn leaf(&self) -> CertificateDer<'static> {
        self.cur.read().unwrap().0.cert[0].clone()
    }

    /// Re-read the files if they changed (or `force`). Returns true when a new pair is in use.
    pub fn reload(&self, force: bool) -> bool {
        let m = Self::mtime(&self.cert, &self.key);
        if !force && m == self.cur.read().unwrap().1 {
            return false;
        }
        match Self::read(&self.cert, &self.key, &self.provider) {
            Ok(ck) => {
                tracing::info!("certificate reloaded from {}: sha256 {}", self.cert.display(), fingerprint(&ck.cert[0]));
                *self.cur.write().unwrap() = (Arc::new(ck), m);
                true
            }
            Err(e) => {
                tracing::warn!("certificate reload from {} failed, keeping the old one: {e:#}", self.cert.display());
                // Do not retry the same broken files every minute.
                self.cur.write().unwrap().1 = m;
                false
            }
        }
    }
}

#[cfg(feature = "cli")]
impl rustls::server::ResolvesServerCert for FileCert {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.cur.read().unwrap().0.clone())
    }
}

/// The client's certificate check, from the `pin` setting:
/// - 64 hex digits (colons allowed): SHA-256 of the server's leaf certificate (self-signed setups);
/// - `any`: no check (interop tests only);
/// - `webpki`: the chain must lead to a root in the built-in Mozilla list (webpki-roots) and the
///   certificate must be valid for the SNI name: a server with a real (e.g. Let's Encrypt)
///   certificate, which survives renewals that a leaf pin would not;
/// - `ca:<file>`: the same, against the PEM roots in that file (a private CA; tests).
pub fn verifier(pin: &str, provider: Arc<CryptoProvider>) -> Result<Arc<dyn ServerCertVerifier>> {
    let roots = if pin == "webpki" {
        rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
    } else if let Some(f) = pin.strip_prefix("ca:") {
        use anyhow::Context;
        use rustls::pki_types::pem::PemObject;
        let mut r = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(f).with_context(|| f.to_string())? {
            r.add(c.with_context(|| f.to_string())?)?;
        }
        anyhow::ensure!(!r.is_empty(), "{f}: no certificate");
        r
    } else {
        return Ok(PinVerifier::new(pin, provider)?);
    };
    Ok(rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build()?)
}

pub fn fingerprint(cert: &[u8]) -> String {
    hex::encode(Sha256::digest(cert))
}

/// Start of the error a pin mismatch fails the handshake with (the client counts these).
pub const PIN_MISMATCH: &str = "certificate pin mismatch";

#[derive(Debug)]
pub struct PinVerifier {
    /// `None` = accept any certificate (interop testing only).
    pin: Option<Vec<u8>>,
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    pub fn new(pin: &str, provider: Arc<CryptoProvider>) -> Result<Arc<Self>> {
        let pin = if pin == "any" { None } else { Some(hex::decode(pin.replace(':', ""))?) };
        Ok(Arc::new(Self { pin, provider }))
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>,
        _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        match &self.pin {
            None => Ok(ServerCertVerified::assertion()),
            Some(p) if p.as_slice() == Sha256::digest(end_entity.as_ref()).as_slice() => Ok(ServerCertVerified::assertion()),
            Some(_) => Err(rustls::Error::General(format!("{PIN_MISMATCH}: {}", fingerprint(end_entity)))),
        }
    }

    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(all(test, feature = "cli"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("maski-tls-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }
    fn mode(p: &std::path::Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// Neon audit #4: the key was written with the umask (644) and after the certificate.
    #[test]
    fn new_key_is_600_and_written_before_the_cert() {
        let d = dir("new");
        let (c1, _) = load_or_create(&d, "x").unwrap();
        assert_eq!(mode(&d.join("key.der")), 0o600);
        assert!(!d.join("key.der.tmp").exists() && !d.join("cert.der.tmp").exists());
        // Loaded again: the same pair.
        let (c2, _) = load_or_create(&d, "x").unwrap();
        assert_eq!(c1, c2);
        // A lone key (a crash between the two writes): a new pair.
        std::fs::remove_file(d.join("cert.der")).unwrap();
        let (c3, _) = load_or_create(&d, "x").unwrap();
        assert_ne!(c1, c3);
        assert_eq!(mode(&d.join("key.der")), 0o600);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn concurrent_first_start_keeps_one_matching_pair() {
        let d = dir("concurrent");
        let barrier = std::sync::Barrier::new(12);
        let results = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..12).map(|_| scope.spawn(|| {
                barrier.wait();
                load_or_create(&d, "x")
            })).collect();
            threads.into_iter().map(|thread| thread.join().unwrap()).collect::<Vec<_>>()
        });
        let (saved, _) = load_or_create(&d, "x").unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        for pair in results {
            let (cert, key) = pair.unwrap();
            assert_eq!(fingerprint(&cert), fingerprint(&saved));
            rustls::sign::CertifiedKey::from_der(vec![cert], key, &provider()).unwrap();
        }
    }

    #[test]
    fn concurrent_endpoint_initialization_publishes_one_complete_key_file() {
        let d = dir("concurrent-quic");
        let barrier = std::sync::Barrier::new(12);
        let results = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..12).map(|_| scope.spawn(|| {
                barrier.wait();
                load_or_create_endpoint_keys(&d)
            })).collect();
            threads.into_iter().map(|thread| thread.join().unwrap()).collect::<Vec<_>>()
        });
        let (reset, cid, new) = load_or_create_endpoint_keys(&d).unwrap();
        assert!(!new);
        assert_eq!(mode(&d.join("quic-keys")), 0o600);
        std::fs::remove_dir_all(&d).unwrap();
        let pairs = results.into_iter().collect::<Result<Vec<_>>>().unwrap();
        assert_eq!(pairs.iter().filter(|(_, _, new)| *new).count(), 1);
        assert!(pairs.iter().all(|(r, c, _)| r == &reset && *c == cid));
    }

    #[test]
    fn endpoint_restart_replaces_an_unpublished_temp_and_preserves_a_damaged_final_file() {
        let d = dir("interrupted-quic");
        std::fs::create_dir(&d).unwrap();
        let tmp = d.join("quic-keys.tmp");
        let file = d.join("quic-keys");
        std::fs::write(&tmp, [1, 2]).unwrap();
        let (_, _, new) = load_or_create_endpoint_keys(&d).unwrap();
        assert!(new);
        assert!(!tmp.exists());
        std::fs::write(&file, [3, 4, 5]).unwrap();
        let err = load_or_create_endpoint_keys(&d).unwrap_err();
        assert!(err.to_string().contains("expected 72 bytes, found 3"));
        assert_eq!(std::fs::read(file).unwrap(), [3, 4, 5]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn old_644_key_is_set_to_600() {
        let d = dir("old");
        let (c1, _) = load_or_create(&d, "x").unwrap();
        std::fs::set_permissions(d.join("key.der"), std::fs::Permissions::from_mode(0o644)).unwrap();
        let (c2, _) = load_or_create(&d, "x").unwrap();
        assert_eq!(c1, c2);
        assert_eq!(mode(&d.join("key.der")), 0o600);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A certificate without its key is an error, not a new pair (a new fingerprint would lock
    /// out every pinned client); the certificate is left as it was.
    #[test]
    fn cert_without_key_is_an_error() {
        let d = dir("nokey");
        let (c1, _) = load_or_create(&d, "x").unwrap();
        std::fs::remove_file(d.join("key.der")).unwrap();
        let e = load_or_create(&d, "x").unwrap_err().to_string();
        assert!(e.contains("key.der"), "{e}");
        assert_eq!(std::fs::read(d.join("cert.der")).unwrap(), c1.as_ref());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
