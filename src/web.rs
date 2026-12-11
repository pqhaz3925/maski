//! What the server answers to every request that is not an authenticated CONNECT-IP: the answer
//! of a plain static nginx site, so that a scanner speaking HTTP/3 (or MASQUE) cannot tell this
//! server from one by status codes, headers or bodies.
//!
//! - `GET`/`HEAD` of an existing file: 200 with the headers nginx sends for a static file
//!   (`server`, `date`, `content-type`, `content-length`, `last-modified`, `etag`,
//!   `accept-ranges`); of anything else: nginx's 404 page.
//! - Other methods: 405 (nginx's page) on an existing file, 404 otherwise.
//! - `CONNECT`, with or without `:protocol` (CONNECT-IP without or with wrong credentials,
//!   CONNECT-UDP, WebSocket, ...): nginx's 405, as nginx answers CONNECT. The same bytes whether
//!   or not credentials were sent, and no `Proxy-Authenticate`. A maski client takes a 4xx answer
//!   to its own CONNECT-IP as "wrong user or password"; a scanner without credentials never sees
//!   anything else.
//!
//! The site is either a built-in page (nginx's default welcome page at `/` and `/index.html`) or
//! a directory of files (`--web-root`).

use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderValue, Method, Response, StatusCode};

const WELCOME: &[u8] = b"<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href=\"http://nginx.org/\">nginx.org</a>.<br/>
Commercial support is available at
<a href=\"http://nginx.com/\">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
";

/// Largest file served from `--web-root` (a decoy site, not a file server).
const MAX_FILE: u64 = 8 << 20;

pub struct Site {
    root: Option<PathBuf>,
    /// The `server` header and the signature in error pages.
    server: String,
    /// `last-modified` of the built-in page.
    builtin_mtime: SystemTime,
}

/// A complete answer: status, headers (without `date`, added when sent) and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: StatusCode,
    pub headers: Vec<(&'static str, String)>,
    pub body: Bytes,
}

impl Site {
    pub fn new(root: Option<PathBuf>, server: String) -> Self {
        // A fixed, plausible install time for the built-in page (not the process start, which
        // would change with every restart).
        Self { root, server, builtin_mtime: UNIX_EPOCH + std::time::Duration::from_secs(1_744_646_400) }
    }

    fn error(&self, status: StatusCode) -> Answer {
        let reason = match status.as_u16() {
            405 => "Not Allowed".to_string(),
            s => format!("{}", StatusCode::from_u16(s).ok().and_then(|c| c.canonical_reason()).unwrap_or("")),
        };
        let t = format!("{} {}", status.as_u16(), reason);
        let body = format!("<html>\r\n<head><title>{t}</title></head>\r\n<body>\r\n<center><h1>{t}</h1></center>\r\n<hr><center>{}</center>\r\n</body>\r\n</html>\r\n", self.server);
        Answer { status, headers: vec![("content-type", "text/html".into()), ("content-length", body.len().to_string())], body: Bytes::from(body) }
    }

    /// The file a request path names: (body, mtime, content type).
    fn lookup(&self, path: &str) -> Option<(Bytes, SystemTime, &'static str)> {
        let path = path.split(['?', '#']).next().unwrap_or("");
        let Some(root) = &self.root else {
            return matches!(path, "/" | "/index.html").then(|| (Bytes::from_static(WELCOME), self.builtin_mtime, "text/html"));
        };
        let rel = percent_decode(path.strip_prefix('/')?)?;
        let rel = Path::new(&rel);
        // Only plain names: no "..", no absolute parts, no hidden files.
        for c in rel.components() {
            match c {
                Component::Normal(s) if !s.to_string_lossy().starts_with('.') => {}
                _ => return None,
            }
        }
        let mut p = root.join(rel);
        if p.is_dir() {
            p = p.join("index.html");
        }
        let m = std::fs::metadata(&p).ok()?;
        if !m.is_file() || m.len() > MAX_FILE {
            return None;
        }
        let body = std::fs::read(&p).ok()?;
        Some((Bytes::from(body), m.modified().unwrap_or(UNIX_EPOCH), content_type(&p)))
    }

    /// The answer to a request that is not an authenticated CONNECT-IP.
    pub fn answer(&self, method: &Method, path: &str) -> Answer {
        if *method == Method::CONNECT {
            return self.error(StatusCode::METHOD_NOT_ALLOWED);
        }
        let file = self.lookup(path);
        match (method, file) {
            (m, Some((body, mtime, ct))) if *m == Method::GET || *m == Method::HEAD => {
                let secs = mtime.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                let headers = vec![
                    ("content-type", ct.to_string()),
                    ("content-length", body.len().to_string()),
                    ("last-modified", http_date(secs)),
                    ("etag", format!("\"{:x}-{:x}\"", secs, body.len())),
                    ("accept-ranges", "bytes".to_string()),
                ];
                Answer { status: StatusCode::OK, headers, body: if *m == Method::HEAD { Bytes::new() } else { body } }
            }
            (_, Some(_)) => self.error(StatusCode::METHOD_NOT_ALLOWED),
            (m, None) => {
                let mut a = self.error(StatusCode::NOT_FOUND);
                if *m == Method::HEAD {
                    a.body = Bytes::new();
                }
                a
            }
        }
    }

    /// Send `answer(method, path)` on an h3 request stream and finish it.
    pub async fn respond<S>(&self, method: &Method, path: &str, mut stream: h3::server::RequestStream<S, Bytes>) -> anyhow::Result<()>
    where
        S: h3::quic::BidiStream<Bytes>,
    {
        let a = self.answer(method, path);
        let mut r = Response::builder().status(a.status);
        r = r.header("server", HeaderValue::from_str(&self.server)?);
        r = r.header("date", http_date(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())));
        for (k, v) in &a.headers {
            r = r.header(*k, v.as_str());
        }
        stream.send_response(r.body(())?).await?;
        if !a.body.is_empty() {
            stream.send_data(a.body).await?;
        }
        stream.finish().await?;
        Ok(())
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).ok()?;
    (!s.contains('\0')).then_some(s)
}

fn content_type(p: &Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).as_deref() {
        Some("html" | "htm") => "text/html",
        Some("css") => "text/css",
        Some("js" | "mjs") => "application/javascript",
        Some("json") => "application/json",
        Some("txt") => "text/plain",
        Some("xml") => "text/xml",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

/// IMF-fixdate (RFC 9110 5.6.7), e.g. `Sun, 06 Nov 1994 08:49:37 GMT`.
pub fn http_date(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    const WD: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!("{}, {:02} {} {} {:02}:{:02}:{:02} GMT", WD[days.rem_euclid(7) as usize], d, MON[(m - 1) as usize], y,
        rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site() -> Site {
        Site::new(None, "nginx".into())
    }

    #[test]
    fn date() {
        assert_eq!(http_date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(http_date(1_794_528_000), "Fri, 13 Nov 2026 00:00:00 GMT");
    }

    #[test]
    fn builtin_site() {
        let s = site();
        let a = s.answer(&Method::GET, "/");
        assert_eq!(a.status, StatusCode::OK);
        assert_eq!(a.body.len(), WELCOME.len());
        assert!(a.headers.iter().any(|(k, v)| *k == "etag" && v.starts_with('"')));
        let h = s.answer(&Method::HEAD, "/index.html");
        assert_eq!((h.status, h.headers.clone(), h.body.len()), (StatusCode::OK, a.headers.clone(), 0));
        assert_eq!(s.answer(&Method::GET, "/x").status, StatusCode::NOT_FOUND);
        assert_eq!(s.answer(&Method::POST, "/").status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(s.answer(&Method::POST, "/nope").status, StatusCode::NOT_FOUND);
    }

    /// Every flavour of CONNECT gets the same bytes, and nothing says "proxy".
    #[test]
    fn connect_is_one_answer() {
        let s = site();
        let a = s.answer(&Method::CONNECT, "/.well-known/masque/ip/*/*/");
        assert_eq!(a.status, StatusCode::METHOD_NOT_ALLOWED);
        for p in ["/", "/x", "/.well-known/masque/udp/1.2.3.4/53/", "example.com:443"] {
            assert_eq!(s.answer(&Method::CONNECT, p), a);
        }
        assert!(a.headers.iter().all(|(k, _)| !k.contains("proxy")));
        assert!(std::str::from_utf8(&a.body).unwrap().contains("<title>405 Not Allowed</title>"));
    }

    #[test]
    fn root_dir() {
        let d = std::env::temp_dir().join(format!("maski-web-{}", std::process::id()));
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("index.html"), b"<p>hi</p>").unwrap();
        std::fs::write(d.join("sub/a.css"), b"p{}").unwrap();
        std::fs::write(d.join(".secret"), b"x").unwrap();
        let s = Site::new(Some(d.clone()), "nginx".into());
        assert_eq!(s.answer(&Method::GET, "/").body, Bytes::from_static(b"<p>hi</p>"));
        let c = s.answer(&Method::GET, "/sub/a.css?v=1");
        assert_eq!(c.status, StatusCode::OK);
        assert!(c.headers.contains(&("content-type", "text/css".into())));
        assert_eq!(s.answer(&Method::GET, "/sub/%61.css").status, StatusCode::OK);
        for bad in ["/.secret", "/../etc/passwd", "/sub/../../x", "/%2e%2e/x", "/nope"] {
            assert_eq!(s.answer(&Method::GET, bad).status, StatusCode::NOT_FOUND, "{bad}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
