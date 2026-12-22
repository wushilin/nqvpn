//! Member-side join client (§3.2): one HTTPS POST at startup and at
//! every renewal, never on a hot path. Dependency-light on purpose — a
//! hand-written HTTP/1.1 request over a rustls stream.
//!
//! TLS is always on and verified by default: a certificate whose
//! fingerprint is pinned (the token carries the self-signed
//! coordinator's), one from a `ca` file, or one that chains to the
//! system roots. `trust_any_cert = true` skips verification, and only
//! when there is no pin and no CA to verify against — it never overrides
//! a pin.

use crate::api::{ErrorBody, JoinRequest, JoinResponse};
use crate::errors::ErrorCode;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Largest response we will read. Join responses are a few KB.
const MAX_RESPONSE: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot resolve {0}")]
    Resolve(String),
    #[error("could not connect to any address of {0}: {1}")]
    Connect(String, String),
    #[error("not a usable coordinator URL, expected https://host[:port][/path] (got {0:?})")]
    BadUrl(String),
    #[error("tls: {0}")]
    Tls(String),
    #[error("malformed HTTP response")]
    Malformed,
    #[error("response larger than {MAX_RESPONSE} bytes")]
    TooLarge,
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// The coordinator rejected the join with a structured error. The
    /// code alone decides what happens next (see `ErrorCode`).
    #[error("{code}: {message} ({})", code.hint())]
    Rejected { status: u16, code: ErrorCode, message: String },
}

impl JoinError {
    /// Retrying will never help by itself: an operator must act.
    pub fn is_terminal(&self) -> bool {
        matches!(self, JoinError::Rejected { code, .. } if code.is_terminal())
    }

    pub fn code(&self) -> Option<&ErrorCode> {
        match self {
            JoinError::Rejected { code, .. } => Some(code),
            _ => None,
        }
    }
}

/// How the member verifies the coordinator's HTTPS certificate. The
/// default verifies (`trust_any_cert: false`).
#[derive(Debug, Clone, Default)]
pub struct JoinTls {
    /// Accept any certificate — but only when there is no pinned
    /// fingerprint and no CA; those are always enforced. Off by default:
    /// the token pins a self-signed coordinator, so a fresh deployment
    /// verifies without it.
    pub trust_any_cert: bool,
    /// Extra PEM roots to trust when verifying (self-signed coordinator
    /// certificate, private CA), as a file path. Its presence turns
    /// verification on even with `trust_any_cert`.
    pub ca_pem: Option<PathBuf>,
    /// Extra PEM roots inline (the coordinator's own certificate). Its
    /// presence turns verification on even with `trust_any_cert`.
    pub ca_cert: Option<String>,
    /// Coordinator certificate fingerprints to trust: the token's, plus
    /// any the operator pre-staged for a rotation. When non-empty, a
    /// certificate matching any of them is accepted with no CA file.
    pub pinned_fps: Vec<String>,
}

impl JoinTls {
    /// The extra CA / self-signed certificates to trust, from the inline
    /// PEM and the file, as DER.
    pub fn extra_ca(&self) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
        let mut out = Vec::new();
        if let Some(pem) = &self.ca_cert {
            out.extend(crate::quic::certs_from_pem(pem.as_bytes()));
        }
        if let Some(path) = &self.ca_pem {
            let pem = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
            out.extend(crate::quic::certs_from_pem(&pem));
        }
        Ok(out)
    }
}

/// `<host>:<port>:<to-host>:<to-port>` (`--resolve`): dial the second
/// address whenever the coordinator or a relay is to be reached at the
/// first — for a port forward in front of one that is blocked from here.
/// Only the socket changes: the URL, the certificate's name and the pin
/// stay the original's. The one difference on the wire is that the
/// handshake never carries the original name (SNI), since a name that is
/// blocked is often blocked there too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolve {
    pub host: String,
    pub port: u16,
    pub to_host: String,
    pub to_port: u16,
}

impl std::str::FromStr for Resolve {
    type Err = String;
    fn from_str(s: &str) -> Result<Resolve, String> {
        /// `host:port` or `[v6]:port` off the front, and what follows it.
        fn take(s: &str) -> Option<(String, u16, &str)> {
            let (host, rest) = match s.strip_prefix('[') {
                Some(v6) => {
                    let (h, rest) = v6.split_once(']')?;
                    h.parse::<std::net::Ipv6Addr>().ok()?;
                    (h, rest.strip_prefix(':')?)
                }
                None => s.split_once(':')?,
            };
            let (port, rest) = rest.split_once(':').unwrap_or((rest, ""));
            let port = port.parse().ok().filter(|p| *p != 0)?;
            let ok = !host.is_empty() && !host.contains(|c: char| c.is_whitespace() || c == '/');
            ok.then(|| (host.to_string(), port, rest))
        }
        take(s.trim())
            .and_then(|(host, port, rest)| {
                let (to_host, to_port, end) = take(rest)?;
                end.is_empty().then_some(Resolve { host, port, to_host, to_port })
            })
            .ok_or_else(|| "expected <host>:<port>:<to-host>:<to-port> (IPv6 in [brackets])".into())
    }
}

impl std::fmt::Display for Resolve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let b = |h: &str| if h.contains(':') { format!("[{h}]") } else { h.to_string() };
        write!(f, "{}:{}:{}:{}", b(&self.host), self.port, b(&self.to_host), self.to_port)
    }
}

impl Resolve {
    /// The first rule for `host:port`, if any.
    pub fn find<'a>(rules: &'a [Resolve], host: &str, port: u16) -> Option<&'a Resolve> {
        rules.iter().find(|r| r.port == port && r.host.eq_ignore_ascii_case(host))
    }

    /// The first rule for a `host:port` string, if any.
    pub fn find_addr<'a>(rules: &'a [Resolve], addr: &str) -> Option<&'a Resolve> {
        let (host, port) = addr.rsplit_once(':')?;
        let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        Self::find(rules, host, port.parse().ok()?)
    }

    /// What to dial for `addr`: where its rule points, or `addr` itself.
    /// One step: the result is not looked up again.
    pub fn apply(rules: &[Resolve], addr: &str) -> String {
        Self::find_addr(rules, addr).map_or_else(|| addr.to_string(), Resolve::to_addr)
    }

    /// The address to dial instead, as `host:port`.
    pub fn to_addr(&self) -> String {
        if self.to_host.contains(':') { format!("[{}]:{}", self.to_host, self.to_port) } else { format!("{}:{}", self.to_host, self.to_port) }
    }
}

/// `https://host[:port][/...]` -> (host, port). Only https is accepted:
/// the secret travels in this request.
pub fn parse_url(url: &str) -> Result<(String, u16), JoinError> {
    let rest = url.strip_prefix("https://").ok_or_else(|| JoinError::BadUrl(url.to_string()))?;
    let host_port = rest.split('/').next().unwrap_or_default();
    if host_port.is_empty() {
        return Err(JoinError::BadUrl(url.to_string()));
    }
    // `[v6]:port`, `v6`, `host:port`, `host`.
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').ok_or_else(|| JoinError::BadUrl(url.to_string()))?;
        let port = tail.strip_prefix(':').map(|p| p.parse::<u16>()).transpose()
            .map_err(|_| JoinError::BadUrl(url.to_string()))?;
        (h.to_string(), port.unwrap_or(443))
    } else if host_port.matches(':').count() == 1 {
        let (h, p) = host_port.split_once(':').expect("one colon");
        (h.to_string(), p.parse().map_err(|_| JoinError::BadUrl(url.to_string()))?)
    } else {
        // A bare hostname, or a bare IPv6 literal: default port.
        (host_port.to_string(), 443)
    };
    Ok((host, port))
}

/// A coordinator URL typed by a person (`coordinator_url`), checked up
/// front so a typo fails at startup rather than in the retry loop. A
/// trailing slash is optional and dropped.
pub fn coordinator_url(url: &str) -> Result<String, JoinError> {
    let url = url.trim();
    parse_url(url)?;
    join_target(url)?;
    Ok(url.trim_end_matches('/').to_string())
}

/// The `Host` header and request path of a join: the coordinator's API
/// may live under a path (behind a reverse proxy). Both go into the
/// request verbatim, so anything that could break out of it is refused.
fn join_target(url: &str) -> Result<(&str, String), JoinError> {
    let bad = || JoinError::BadUrl(url.to_string());
    let rest = url.strip_prefix("https://").ok_or_else(bad)?;
    if !rest.bytes().all(|b| b.is_ascii_graphic() && b != b'?' && b != b'#') {
        return Err(bad());
    }
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path = path.trim_matches('/');
    let sep = if path.is_empty() { "" } else { "/" };
    Ok((authority, format!("{sep}{path}/api/v1/join")))
}

/// The address a member dials for the QUIC control plane: the API host
/// with the port the join response announced.
pub fn control_addr(api_url: &str, control_port: u16) -> Result<String, JoinError> {
    let (host, _) = parse_url(api_url)?;
    Ok(if host.contains(':') { format!("[{host}]:{control_port}") } else { format!("{host}:{control_port}") })
}

fn tls_config(tls: &JoinTls, send_sni: bool) -> Result<Arc<rustls::ClientConfig>, JoinError> {
    let provider = crate::quic::provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| JoinError::Tls(e.to_string()))?;
    // The same trust decision the QUIC control plane uses, so both
    // channels trust the coordinator identically.
    let extra = tls.extra_ca().map_err(JoinError::Tls)?;
    let verifier = crate::quic::coordinator_verifier(&tls.pinned_fps, tls.trust_any_cert, &extra).map_err(|e| JoinError::Tls(e.to_string()))?;
    let mut cfg = builder.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth();
    cfg.enable_sni = send_sni;
    Ok(Arc::new(cfg))
}

/// Connect to the first address of `host:port` that answers, rather
/// than only the first one resolution happens to return.
fn connect_any(host: &str, port: u16) -> Result<TcpStream, JoinError> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| JoinError::Resolve(format!("{host}:{port}")))?
        .collect();
    if addrs.is_empty() {
        return Err(JoinError::Resolve(format!("{host}:{port}")));
    }
    let mut last = String::new();
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, Duration::from_secs(10)) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("{addr}: {e}"),
        }
    }
    Err(JoinError::Connect(format!("{host}:{port}"), last))
}

pub fn join(api: &str, req: &JoinRequest, tls: &JoinTls, resolve: &[Resolve]) -> Result<JoinResponse, JoinError> {
    let (host, port) = parse_url(api)?;
    let (authority, path) = join_target(api)?;
    let body = serde_json::to_string(req)?;
    let via = Resolve::find(resolve, &host, port);
    let sock = match via {
        Some(r) => connect_any(&r.to_host, r.to_port)?,
        None => connect_any(&host, port)?,
    };
    sock.set_read_timeout(Some(Duration::from_secs(20)))?;
    sock.set_write_timeout(Some(Duration::from_secs(20)))?;

    let server_name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|e| JoinError::Tls(format!("server name {host:?}: {e}")))?;
    let conn = rustls::ClientConnection::new(tls_config(tls, via.is_none())?, server_name)
        .map_err(|e| JoinError::Tls(e.to_string()))?;
    let mut stream = rustls::StreamOwned::new(conn, sock);

    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).map_err(tls_io)?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_RESPONSE {
                    return Err(JoinError::TooLarge);
                }
            }
            // rustls reports a peer that closed without close_notify as
            // an error; with Connection: close that is the normal end.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(tls_io(e)),
        }
    }
    parse_response(&raw)
}

fn tls_io(e: std::io::Error) -> JoinError {
    if e.kind() == std::io::ErrorKind::InvalidData {
        JoinError::Tls(e.to_string())
    } else {
        JoinError::Io(e)
    }
}

fn parse_response(raw: &[u8]) -> Result<JoinResponse, JoinError> {
    let text = String::from_utf8_lossy(raw);
    let (head, payload) = text.split_once("\r\n\r\n").ok_or(JoinError::Malformed)?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or(JoinError::Malformed)?;
    let chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    let payload = if chunked { dechunk(payload).ok_or(JoinError::Malformed)? } else { payload.to_string() };
    if status != 200 {
        let (code, message) = match serde_json::from_str::<ErrorBody>(&payload) {
            Ok(e) => (ErrorCode::parse(&e.error.code), e.error.message),
            Err(_) => (ErrorCode::Unknown(format!("http_{status}")), payload.trim().to_string()),
        };
        return Err(JoinError::Rejected { status, code, message });
    }
    Ok(serde_json::from_str(&payload)?)
}

/// Minimal chunked-transfer decoding, in case a proxy re-chunks the body.
fn dechunk(body: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let (size_line, tail) = rest.split_once("\r\n")?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        out.push_str(tail.get(..size)?);
        rest = tail.get(size + 2..)?;
    }
}

/// Retry schedule for a member that has lost its coordinator session or
/// was refused.
///
/// Terminal conditions — a disabled member, a changed secret — are fixed
/// *at the coordinator*, and the member has no way to know it happened
/// except by asking again. Exiting means a human must notice and restart
/// something on every affected machine, which is the failure mode this
/// schedule exists to remove: terminal failures poll slowly and forever,
/// transient ones back off quickly.
pub fn retry_delay(terminal: bool, consecutive: u32) -> Duration {
    if terminal {
        // Refused (disabled, deleted, token regenerated): the operator
        // may simply enable the member again, so keep asking — 1, 2,
        // 4, 8, 16 seconds, then every 30 s.
        let secs = 1u64 << consecutive.clamp(1, 16).saturating_sub(1);
        return Duration::from_secs(secs.min(30));
    }
    // Tight: a member that lost its coordinator is back within seconds
    // of the coordinator being back. 1, 2, 4, 5, 5, ...
    let secs = 1u64 << consecutive.min(3);
    Duration::from_secs(secs.min(5))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing() {
        assert_eq!(parse_url("https://coord.example:8443/").unwrap(), ("coord.example".into(), 8443));
        assert_eq!(parse_url("https://coord.example").unwrap(), ("coord.example".into(), 443));
        assert_eq!(parse_url("https://10.0.0.1:18443/api").unwrap(), ("10.0.0.1".into(), 18443));
        assert_eq!(parse_url("https://[fd00::1]:9/").unwrap(), ("fd00::1".into(), 9));
        assert!(matches!(parse_url("http://coord.example:8443"), Err(JoinError::BadUrl(_))));
        assert!(matches!(parse_url("coord.example:8443"), Err(JoinError::BadUrl(_))));
        assert_eq!(control_addr("https://coord.example:8443", 14433).unwrap(), "coord.example:14433");
        assert_eq!(control_addr("https://[fd00::1]:8443", 14433).unwrap(), "[fd00::1]:14433");
    }

    #[test]
    fn a_join_goes_under_the_path_of_the_url() {
        let t = |u: &'static str| join_target(u).unwrap();
        assert_eq!(t("https://c.example:8443"), ("c.example:8443", "/api/v1/join".into()));
        assert_eq!(t("https://c.example/"), ("c.example", "/api/v1/join".into()));
        assert_eq!(t("https://c.example/nqvpn"), ("c.example", "/nqvpn/api/v1/join".into()));
        assert_eq!(t("https://[fd00::1]:9/a/b/"), ("[fd00::1]:9", "/a/b/api/v1/join".into()));
        for bad in ["http://c", "https://c/a b", "https://c/a\r\nX: y", "https://c/a?b", "https://c/a#b"] {
            assert!(matches!(join_target(bad), Err(JoinError::BadUrl(_))), "{bad:?}");
            assert!(coordinator_url(bad).is_err(), "{bad:?}");
        }
        for ok in ["https://c.example/ctx", "https://c.example/ctx/", " https://c.example/ctx/ "] {
            assert_eq!(coordinator_url(ok).unwrap(), "https://c.example/ctx");
        }
        assert!(coordinator_url("https:///ctx").is_err());
        assert!(coordinator_url("c.example/ctx").is_err());
    }

    #[test]
    fn resolve_rules_parse_match_and_print() {
        let r: Resolve = "coord.example:8443:203.0.113.7:9443".parse().unwrap();
        assert_eq!((r.host.as_str(), r.port, r.to_host.as_str(), r.to_port), ("coord.example", 8443, "203.0.113.7", 9443));
        let v6: Resolve = "[fd00::1]:8443:[2001:db8::2]:9443".parse().unwrap();
        assert_eq!((v6.host.as_str(), v6.to_host.as_str()), ("fd00::1", "2001:db8::2"));
        assert_eq!(v6.to_string(), "[fd00::1]:8443:[2001:db8::2]:9443");
        let rules = [r.clone(), v6];
        assert_eq!(Resolve::find(&rules, "Coord.Example", 8443), Some(&r));
        assert_eq!(Resolve::find(&rules, "coord.example", 14433), None, "the port is part of the match");
        assert_eq!(Resolve::apply(&rules, "coord.example:8443"), "203.0.113.7:9443");
        assert_eq!(Resolve::apply(&rules, "[fd00::1]:8443"), "[2001:db8::2]:9443");
        for same in ["coord.example:8444", "other.example:8443", "garbage"] {
            assert_eq!(Resolve::apply(&rules, same), same, "no rule, no change");
        }
        let hops: Vec<Resolve> = ["a:1:b:2", "b:2:c:3"].iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(Resolve::apply(&hops, "a:1"), "b:2", "rules do not feed each other");
        for bad in ["", "h:1", "h:1:g", "h:1:g:", "h:1:g:2:3", "h:x:g:2", ":1:g:2", "h:1::2", "h:0:g:2", "h:1:g:0", "fd00::1:8443:g:2", "https://h:1:g:2", "[h]:1:g:2"] {
            assert!(bad.parse::<Resolve>().is_err(), "{bad}");
        }
    }

    /// The first bytes a join sends when dialing a listener of ours.
    fn client_hello(url: impl Fn(u16) -> String, rule: impl Fn(u16) -> Vec<Resolve>) -> Vec<u8> {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            buf.truncate(n);
            buf
        });
        let req = JoinRequest { secret: "s".into(), pubkey: String::new(), cert_fingerprint: String::new() };
        assert!(join(&url(port), &req, &JoinTls::default(), &rule(port)).is_err(), "the listener hangs up");
        server.join().unwrap()
    }

    #[test]
    fn a_redirected_join_changes_only_the_port_if_asked_and_never_names_the_host() {
        let names_host = |hello: &[u8]| hello.windows(9).any(|w| w == b"localhost");
        let direct = client_hello(|p| format!("https://localhost:{p}"), |_| Vec::new());
        assert!(names_host(&direct), "a direct join sends SNI as usual");
        // Same host, another port: nothing listens on port 1.
        let via = client_hello(|_| "https://localhost:1".into(), |p| vec![format!("localhost:1:localhost:{p}").parse().unwrap()]);
        assert!(!via.is_empty() && !names_host(&via), "a redirected join sends no SNI");
    }

    #[test]
    fn terminal_codes_stop_retrying() {
        let terminal = JoinError::Rejected { status: 403, code: ErrorCode::ClientDisabled, message: String::new() };
        assert!(terminal.is_terminal());
        let retryable = JoinError::Rejected { status: 429, code: ErrorCode::RateLimited, message: String::new() };
        assert!(!retryable.is_terminal());
    }

    #[test]
    fn responses_parse_including_chunked_and_errors() {
        let body = r#"{"error":{"code":"bad_credentials","message":"nope"}}"#;
        let raw = format!("HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        match parse_response(raw.as_bytes()) {
            Err(JoinError::Rejected { status: 401, code: ErrorCode::BadCredentials, .. }) => {}
            other => panic!("{other:?}"),
        }
        let chunked = format!(
            "HTTP/1.1 401 x\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        assert!(matches!(parse_response(chunked.as_bytes()), Err(JoinError::Rejected { status: 401, .. })));
        assert!(matches!(parse_response(b"garbage"), Err(JoinError::Malformed)));
    }

    #[test]
    fn a_refusal_backs_off_exponentially_and_never_gives_up() {
        assert_eq!(retry_delay(true, 1), Duration::from_secs(1));
        assert_eq!(retry_delay(true, 2), Duration::from_secs(2));
        assert_eq!(retry_delay(true, 5), Duration::from_secs(16));
        assert_eq!(retry_delay(true, 6), Duration::from_secs(30));
        assert_eq!(retry_delay(true, u32::MAX), Duration::from_secs(30));
    }

    #[test]
    fn transient_failures_back_off_but_are_capped() {
        let d = |n| retry_delay(false, n).as_secs();
        assert_eq!(d(0), 1);
        assert_eq!(d(2), 4);
        assert_eq!(d(3), 5);
        assert_eq!(d(u32::MAX), 5);
    }

    #[test]
    fn strict_mode_builds_a_root_store() {
        assert!(tls_config(&JoinTls { trust_any_cert: false, ca_pem: None, ca_cert: None, pinned_fps: Vec::new() }, true).is_ok());
        assert!(tls_config(&JoinTls { trust_any_cert: true, ..JoinTls::default() }, true).is_ok());
        assert!(!JoinTls::default().trust_any_cert, "verification is the default");
    }
}
