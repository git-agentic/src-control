//! sc-native HTTP transport (P26): `sc+http://` URL parsing (Task 1), the
//! opening codec (Task 2), and the client [`HttpTransport`] + `sc+http://`
//! routing in `open_transport` (Task 3). The server (`sc serve --http`)
//! lands in Task 4.

use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use scl_core::ObjectId;

use crate::error::{Error, Result};
use crate::stdio_transport::WireClient;
use crate::transport::Transport;

/// Default port for `sc+http://` URLs when the authority omits one.
pub const DEFAULT_PORT: u16 = 8730;

/// Max bytes of request-line + headers the server (or client, for a status
/// line + headers) will read before the blank line, guarding against an
/// unterminated/hostile opening. Untrusted-input bound: the read loop below
/// errors out once the accumulator crosses this cap, so a peer that never
/// sends `\r\n\r\n` cannot force an unbounded read/allocation.
pub(crate) const MAX_OPENING_BYTES: usize = 8 * 1024;

/// Read from `r` one byte at a time, accumulating into a buffer, until the
/// 4-byte sequence `\r\n\r\n` has been seen or `MAX_OPENING_BYTES` is
/// exceeded. Returns the accumulated bytes (including the terminator).
///
/// This is the untrusted-input-robustness gate for HTTP transport: `r` is a
/// socket the peer controls, so the loop must never read more than
/// `MAX_OPENING_BYTES` before giving up, regardless of what (or how much,
/// or how slowly) the peer sends.
fn read_bounded_opening(r: &mut impl Read) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if buf.len() >= MAX_OPENING_BYTES {
            return Err(Error::InvalidArgument(format!(
                "HTTP opening exceeded {MAX_OPENING_BYTES} bytes without a terminating blank line"
            )));
        }
        let n = r.read(&mut byte).map_err(|e| match e.kind() {
            // A socket read timeout surfaces as WouldBlock (unix) or TimedOut
            // (windows): the peer went quiet, which is a lost connection, not
            // a malformed opening.
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                Error::ConnectionLost("timed out waiting for the HTTP opening".to_string())
            }
            _ => Error::InvalidArgument(format!("HTTP opening read failed: {e}")),
        })?;
        if n == 0 {
            return Err(Error::InvalidArgument(
                "HTTP opening ended before a terminating blank line".to_string(),
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

/// A parsed client HTTP opening: the request-target and an optional
/// `Authorization: Bearer` token. Only the bearer header is extracted (P29);
/// all other headers are ignored.
#[derive(Debug)]
pub(crate) struct ClientOpening {
    pub target: String,
    pub bearer: Option<String>,
}

/// CLIENT: write `POST <path> HTTP/1.1\r\nHost: <host>\r\nUser-Agent: sc/2\r\n\r\n`,
/// plus an `Authorization: Bearer` header when a token is supplied.
pub(crate) fn write_client_opening(
    w: &mut impl Write,
    host: &str,
    path: &str,
    bearer: Option<&str>,
) -> Result<()> {
    // A write timeout is the peer not reading (the client's bound firing), a
    // lost connection like the read-side timeout; any other failure is a bad
    // opening.
    let werr = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            Error::ConnectionLost("timed out writing the HTTP opening".to_string())
        }
        _ => Error::InvalidArgument(format!("HTTP opening write failed: {e}")),
    };
    write!(
        w,
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sc/2\r\n"
    )
    .map_err(werr)?;
    if let Some(tok) = bearer {
        write!(w, "Authorization: Bearer {tok}\r\n").map_err(werr)?;
    }
    write!(w, "\r\n").map_err(werr)
}

/// SERVER: read the request line + headers up to the blank line (bounded by
/// [`MAX_OPENING_BYTES`]). Returns the request-target and the bearer token if
/// an `Authorization: Bearer <token>` header (case-insensitive name) is
/// present. Errors (→ the caller sends 400) on: a bad request line, no
/// `\r\n\r\n` within the cap, or non-HTTP bytes.
pub(crate) fn read_client_opening(r: &mut impl Read) -> Result<ClientOpening> {
    let buf = read_bounded_opening(r)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");

    let request_line = lines
        .next()
        .ok_or_else(|| Error::InvalidArgument("empty HTTP request line".to_string()))?;
    let mut parts = request_line.split(' ');
    let _method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("bad HTTP request line: {request_line}")))?;
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("bad HTTP request line: {request_line}")))?;
    let version = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument(format!("bad HTTP request line: {request_line}")))?;
    if !version.starts_with("HTTP/") {
        return Err(Error::InvalidArgument(format!(
            "bad HTTP request line (missing HTTP/ version): {request_line}"
        )));
    }

    let mut bearer = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                let v = value.trim();
                if let Some(tok) = v
                    .strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
                {
                    bearer = Some(tok.trim().to_string());
                }
            }
        }
    }

    Ok(ClientOpening {
        target: target.to_string(),
        bearer,
    })
}

/// SERVER: write `HTTP/1.1 <code> <reason>\r\nContent-Length: 0\r\n\r\n`.
/// Supports 200 OK / 404 Not Found / 400 Bad Request / 401 Unauthorized.
pub(crate) fn write_status(w: &mut impl Write, code: u16) -> Result<()> {
    let reason = match code {
        200 => "OK",
        404 => "Not Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        503 => "Service Unavailable",
        _ => {
            return Err(Error::InvalidArgument(format!(
                "unsupported HTTP status code: {code}"
            )))
        }
    };
    write!(w, "HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\n\r\n")
        .map_err(|e| Error::InvalidArgument(format!("HTTP status write failed: {e}")))
}

/// Run the three untrusted-opening parsers over `data`. Public only so the
/// fuzz crate can reach the crate-private readers.
#[doc(hidden)]
pub fn fuzz_openings(data: &[u8]) {
    let _ = read_client_opening(&mut &data[..]);
    let _ = read_status(&mut &data[..]);
    let _ = read_bounded_opening(&mut &data[..]);
}

/// CLIENT: read the status line + headers up to the blank line (bounded).
/// Returns the numeric status code.
pub(crate) fn read_status(r: &mut impl Read) -> Result<u16> {
    let buf = read_bounded_opening(r)?;
    let text = String::from_utf8_lossy(&buf);
    let status_line = text
        .split("\r\n")
        .next()
        .ok_or_else(|| Error::InvalidArgument("empty HTTP status line".to_string()))?;
    let mut parts = status_line.split(' ');
    let version = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument(format!("bad HTTP status line: {status_line}")))?;
    if !version.starts_with("HTTP/") {
        return Err(Error::InvalidArgument(format!(
            "bad HTTP status line (missing HTTP/ version): {status_line}"
        )));
    }
    let code = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument(format!("bad HTTP status line: {status_line}")))?
        .parse::<u16>()
        .map_err(|_| Error::InvalidArgument(format!("bad HTTP status code: {status_line}")))?;
    Ok(code)
}

/// A parsed sc-native HTTP URL: `sc+http://host[:port]/repo/path` or
/// `sc+https://host[:port]/repo/path` (P32).
///
/// Port defaults to [`DEFAULT_PORT`] when omitted. `path` is everything
/// after the authority, leading `/` kept; an empty remainder becomes `/`.
/// `tls` distinguishes the two schemes — it IS the TLS client decision (see
/// [`HttpTransport::connect_with_pins`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScHttpUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub tls: bool,
}

impl ScHttpUrl {
    /// Parse an `sc+http://` or `sc+https://` URL; anything malformed is
    /// `InvalidArgument` with a message naming the URL (mirrors
    /// `SshUrl::parse`'s style — URL parsing fails before any connection
    /// exists, so `Protocol`'s wire-protocol-error semantics don't apply
    /// here). Plain `https://`/`http://` are GIT urls (P18), never
    /// sc-native, and are rejected here.
    pub fn parse(url: &str) -> Result<ScHttpUrl> {
        let (rest, tls) = if let Some(r) = url.strip_prefix("sc+http://") {
            (r, false)
        } else if let Some(r) = url.strip_prefix("sc+https://") {
            (r, true)
        } else {
            return Err(Error::InvalidArgument(format!(
                "not an sc+http(s):// url: {url}"
            )));
        };
        let slash = rest.find('/').unwrap_or(rest.len());
        let (authority, path) = rest.split_at(slash);
        let (host, port) = match split_authority(authority) {
            Some((h, Some(p))) => {
                let port = p.parse::<u16>().map_err(|_| {
                    Error::InvalidArgument(format!("bad port in sc+http url: {url}"))
                })?;
                (h, port)
            }
            Some((h, None)) => (h, DEFAULT_PORT),
            None => {
                return Err(Error::InvalidArgument(format!(
                    "malformed bracketed host in sc+http url: {url}"
                )))
            }
        };
        if host.is_empty() {
            return Err(Error::InvalidArgument(format!(
                "sc+http url has empty host: {url}"
            )));
        }
        let path = if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        };
        // CARRY-IN from the Task 2 review: `write_client_opening` interpolates
        // host/path into the request line/header with no CRLF escaping — a
        // host or path containing '\r'/'\n' could inject extra header lines
        // or a bogus request line into the opening. `ScHttpUrl` values come
        // from local remote config (lower risk than reading them off the
        // wire), but reject them here too, cheaply, at parse time rather than
        // trusting every future caller of `write_client_opening` to check.
        if host.contains(['\r', '\n']) || path.contains(['\r', '\n']) {
            return Err(Error::InvalidArgument(format!(
                "sc+http url host/path must not contain CR or LF: {url}"
            )));
        }
        Ok(ScHttpUrl {
            host,
            port,
            path,
            tls,
        })
    }

    /// `host:port`, for `TcpStream::connect`; an IPv6 literal is re-bracketed
    /// (`[::1]:7777`). `host` itself stays bare, which is what TLS name
    /// checks and the pin file key on.
    pub fn authority(&self) -> String {
        crate::tls_pins::host_port(&self.host, self.port)
    }
}

/// Whether the token goes to `url`. A URL from a repository's configuration must
/// not choose who receives it, or that it travels without TLS.
fn token_is_for(remote: &str, url: &ScHttpUrl) -> Result<bool> {
    let r = ScHttpUrl::parse(remote)?;
    Ok((r.tls, r.port) == (url.tls, url.port) && r.host.eq_ignore_ascii_case(&url.host))
}

/// Split a URL authority into host and optional port text. A bracketed IPv6
/// literal (`[::1]:7777`) yields the address in its canonical text form, so
/// `[::1]` and `[0:0:0:0:0:0:0:1]` share one pin key; `None` means the brackets
/// are malformed or do not hold an IPv6 address. An unbracketed authority
/// splits on its first `:`, so a bare IPv6 literal falls out as an empty host
/// or a bad port for the caller to reject.
pub(crate) fn split_authority(authority: &str) -> Option<(String, Option<&str>)> {
    let Some(rest) = authority.strip_prefix('[') else {
        return Some(match authority.split_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        });
    };
    let (host, tail) = rest.split_once(']')?;
    let host = host.parse::<std::net::Ipv6Addr>().ok()?.to_string();
    match tail {
        "" => Some((host, None)),
        t => Some((host, Some(t.strip_prefix(':')?))),
    }
}

/// Client-side maybe-TLS halves: the opening codec, status reads, and
/// `WireClient` are all generic over Read/Write, so one enum layer at the
/// seam keeps plaintext and TLS on the identical code path after connect —
/// the same shape as the server's `SrvRead`/`SrvWrite` above.
enum HttpReadHalf {
    Plain(TcpStream),
    Tls(scl_tlsio::TlsClientReadHalf),
}
enum HttpWriteHalf {
    Plain(TcpStream),
    Tls(scl_tlsio::TlsClientWriteHalf),
}
impl std::fmt::Debug for HttpReadHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpReadHalf::Plain(_) => f.write_str("HttpReadHalf::Plain"),
            HttpReadHalf::Tls(_) => f.write_str("HttpReadHalf::Tls"),
        }
    }
}
impl std::fmt::Debug for HttpWriteHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpWriteHalf::Plain(_) => f.write_str("HttpWriteHalf::Plain"),
            HttpWriteHalf::Tls(_) => f.write_str("HttpWriteHalf::Tls"),
        }
    }
}
impl Read for HttpReadHalf {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            HttpReadHalf::Plain(s) => s.read(buf),
            HttpReadHalf::Tls(r) => r.read(buf),
        }
    }
}
impl Write for HttpWriteHalf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            HttpWriteHalf::Plain(s) => s.write(buf),
            HttpWriteHalf::Tls(w) => w.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            HttpWriteHalf::Plain(s) => s.flush(),
            HttpWriteHalf::Tls(w) => w.flush(),
        }
    }
}

/// A [`Transport`] that speaks the wire protocol over a `TcpStream`
/// established via the HTTP opening: connect (through a TLS handshake first
/// when `url.tls`), write the client opening line, read+map the status
/// BEFORE any wire-protocol byte crosses the socket, then hand the (split)
/// stream to the same [`WireClient`] `StdioTransport` uses over a child
/// process's stdio.
#[derive(Debug)]
pub struct HttpTransport {
    client: WireClient<BufReader<HttpReadHalf>, HttpWriteHalf>,
}

impl HttpTransport {
    /// Connect to `url`, perform the HTTP opening, and hand off to
    /// `WireClient::handshake`. The status line is read and mapped BEFORE
    /// the wire-protocol handshake begins: 200 proceeds, 404 means the
    /// server-side path isn't a repo ([`Error::NotARepo`]), anything else is
    /// a clearly-named [`Error::Protocol`] — none of these are wire-protocol
    /// errors, so they must not be mistaken for a `HELLO` failure.
    pub fn connect(url: &ScHttpUrl) -> Result<HttpTransport> {
        let var = |name| std::env::var(name).ok().filter(|s| !s.is_empty());
        let token = var("SC_HTTP_TOKEN");
        let send = match var("SC_HTTP_REMOTE") {
            Some(remote) => token_is_for(&remote, url)?,
            None => false,
        };
        let result = Self::connect_with_token(url, token.as_deref().filter(|_| send));
        if token.is_some() && !send {
            // Only worth saying when the server wanted it.
            if let Err(Error::Remote(why)) = &result {
                return Err(Error::Remote(format!(
                    "{why}. SC_HTTP_TOKEN was not sent, because SC_HTTP_REMOTE does not name \
                     this server. If the token is for it, set SC_HTTP_REMOTE={}://{}",
                    if url.tls { "sc+https" } else { "sc+http" },
                    url.authority()
                )));
            }
        }
        result
    }

    /// Connect presenting an explicit bearer `token` (or none). `connect`
    /// reads the token from `SC_HTTP_TOKEN`; this split keeps the env read
    /// out of the socket logic and testable without mutating process env
    /// (`std::env::set_var` is process-global and racy under parallel
    /// tests). For a `sc+https://` url, the TLS pin policy is resolved from
    /// env (`SC_HTTPS_KNOWN_HOSTS`/`SC_HTTPS_FINGERPRINT`/`SC_HTTPS_STRICT`)
    /// and delegated to [`Self::connect_with_pins`], the testable,
    /// env-free core.
    pub fn connect_with_token(url: &ScHttpUrl, token: Option<&str>) -> Result<HttpTransport> {
        let ignored = ignored_https_knobs(url, |k| std::env::var_os(k));
        // Once per process: a command that connects repeatedly (batched lazy
        // fetches) should not repeat the same warning.
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !ignored.is_empty() && !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!(
                "warning: {} set but {} is plaintext sc+http:// — it has no effect; use an \
                 sc+https:// URL for TLS",
                ignored.join(", "),
                url.authority()
            );
        }
        let policy = if url.tls {
            Some(crate::tls_pins::TlsClientPolicy::from_env()?)
        } else {
            None
        };
        Self::connect_with_pins(url, token, policy.as_ref())
    }

    /// The testable core: env-free. `policy` must be `Some` iff `url.tls` —
    /// the pin policy IS the TLS client decision.
    ///
    /// CRITICAL ordering property: for a TLS connect, no application byte —
    /// the opening line, the bearer token — may be written before the pin
    /// disposition is settled. `scl_tlsio::client_connect` completes the
    /// full handshake (and pin check) before returning, so the opening write
    /// below always happens strictly after that decision, never before.
    pub fn connect_with_pins(
        url: &ScHttpUrl,
        token: Option<&str>,
        policy: Option<&crate::tls_pins::TlsClientPolicy>,
    ) -> Result<HttpTransport> {
        Self::connect_bounded(
            url,
            token,
            policy,
            CLIENT_OPENING_TIMEOUT,
            CLIENT_HANDSHAKE_TIMEOUT,
        )
    }

    /// [`Self::connect_with_pins`] with the two bounds as parameters, so a test
    /// can use short ones. `opening` covers the connect, the TLS handshake, the
    /// opening line and the status line; `handshake` covers the wire handshake
    /// that follows the 200, which can legitimately be slow (a bucket-backed
    /// server opens its bucket before it answers HELLO). Both are inactivity
    /// bounds on each read or write, not a total deadline: a peer that goes
    /// silent fails the connect, instead of hanging it. Once the handshake is
    /// done both are lifted; a long transfer is governed by the server's
    /// session timeout.
    fn connect_bounded(
        url: &ScHttpUrl,
        token: Option<&str>,
        policy: Option<&crate::tls_pins::TlsClientPolicy>,
        opening: Duration,
        handshake: Duration,
    ) -> Result<HttpTransport> {
        if let Some(t) = token {
            if t.contains(['\r', '\n']) {
                return Err(Error::InvalidArgument(
                    "SC_HTTP_TOKEN must not contain CR or LF".to_string(),
                ));
            }
        }

        // Two trust decisions in one policy is a caller bug: refuse it before
        // any socket exists, so a caller cannot believe a pin is being checked
        // while CA validation silently wins (`from_env` rejects it too).
        if let Some(p) = policy {
            if p.ca.is_some() && p.pre_pin.is_some() {
                return Err(Error::InvalidArgument(
                    "a TLS policy cannot combine CA validation with a pre-pin".to_string(),
                ));
            }
        }

        let stream = connect_within(&url.authority(), opening)
            .map_err(|e| Error::ConnectionLost(format!("sc+http connect to {url:?}: {e}")))?;
        // Socket options are shared by every clone of the stream, so these
        // bound the TLS handshake and both halves below; `ctl` lifts them
        // once the opening is done.
        let _ = stream.set_nodelay(true);
        let ctl = stream
            .try_clone()
            .map_err(|e| Error::ConnectionLost(format!("sc+http socket clone: {e}")))?;
        stream
            .set_read_timeout(Some(opening))
            .and_then(|()| stream.set_write_timeout(Some(opening)))
            .map_err(|e| Error::ConnectionLost(format!("sc+http set timeouts: {e}")))?;

        let (mut r, mut w) = match (url.tls, policy) {
            (false, _) => {
                // Split the stream into independent read/write halves up
                // front — `try_clone` duplicates the socket handle (both `r`
                // and `w` refer to the same TCP connection, matching
                // StdioTransport's separate ChildStdout/ChildStdin). The
                // status line is read through this SAME `BufReader` that
                // goes on to become the WireClient's `r`, not a throwaway
                // clone: `BufReader::read` can pull more than one byte from
                // the kernel into its internal buffer per call, so a
                // separate, later-dropped reader could silently swallow the
                // first wire-protocol frame byte(s) if the server ever raced
                // ahead of the status line. Reusing one buffer means
                // anything it over-reads stays available for the handshake
                // that follows.
                let rd = stream
                    .try_clone()
                    .map_err(|e| Error::ConnectionLost(format!("sc+http socket clone: {e}")))?;
                (
                    BufReader::new(HttpReadHalf::Plain(rd)),
                    HttpWriteHalf::Plain(stream),
                )
            }
            // CA validation (ADR-0054): chain, validity and name against a CA,
            // not a pin; the pin file is neither read nor written, and the
            // handshake still completes before any application byte.
            (true, Some(p)) if p.ca.is_some() => {
                let trust = match p.ca.as_ref().expect("guarded by is_some") {
                    crate::tls_pins::CaSource::File(f) => scl_tlsio::CaTrust::from_pem_file(f),
                    crate::tls_pins::CaSource::System => scl_tlsio::CaTrust::system(),
                }?;
                for w in trust.warnings() {
                    eprintln!("warning: sc+https CA trust: {w}");
                }
                let tls = scl_tlsio::client_connect_ca(stream, &url.host, &trust)
                    .map_err(|e| lost_if_timeout(e.into()))?;
                let (rh, wh) = tls.split();
                (
                    BufReader::new(HttpReadHalf::Tls(rh)),
                    HttpWriteHalf::Tls(wh),
                )
            }
            (true, Some(p)) => {
                let expected = match p.pre_pin {
                    Some(pin) => Some(pin),
                    None => crate::tls_pins::lookup(&p.known_hosts, &url.host, url.port)?,
                };
                let known_before = expected.is_some();
                let pin_source = if p.pre_pin.is_some() {
                    "SC_HTTPS_FINGERPRINT".to_string()
                } else {
                    p.known_hosts.display().to_string()
                };
                match scl_tlsio::client_connect(stream, &url.host, expected, p.strict) {
                    Ok((tls_stream, seen)) => {
                        if !known_before {
                            // Accept-new TOFU: pin silently, ANNOUNCE loudly.
                            crate::tls_pins::record(&p.known_hosts, &url.host, url.port, &seen)?;
                            eprintln!(
                                "sc+https: first connection to {}:{} — pinned {}",
                                url.host,
                                url.port,
                                scl_tlsio::fingerprint_hex(&seen)
                            );
                            eprintln!(
                                "sc+https: verify against `sc serve fingerprint` on the \
                                 server; stored in {}",
                                p.known_hosts.display()
                            );
                        }
                        let (rh, wh) = tls_stream.split();
                        (
                            BufReader::new(HttpReadHalf::Tls(rh)),
                            HttpWriteHalf::Tls(wh),
                        )
                    }
                    Err(scl_tlsio::Error::PinMismatch { expected, seen }) => {
                        return Err(Error::TlsPinMismatch {
                            host: url.authority(),
                            file: pin_source,
                            pinned: scl_tlsio::fingerprint_hex(&expected),
                            seen: scl_tlsio::fingerprint_hex(&seen),
                        })
                    }
                    Err(scl_tlsio::Error::UnknownHostStrict) => {
                        return Err(Error::TlsStrictUnknownHost(url.authority()))
                    }
                    Err(e) => return Err(lost_if_timeout(e.into())),
                }
            }
            (true, None) => {
                return Err(Error::InvalidArgument(
                    "internal: sc+https connect without a pin policy".to_string(),
                ))
            }
        };

        write_client_opening(
            &mut w,
            &crate::tls_pins::bracket_host(&url.host),
            &url.path,
            token,
        )?;
        w.flush()
            .map_err(|e| Error::ConnectionLost(format!("sc+http opening flush: {e}")))?;

        // Status mapping happens BEFORE the wire-protocol handshake: 200
        // proceeds, 401 means the server rejected the bearer (or required
        // one and got none), 404 means the server-side path isn't a repo,
        // anything else is a clearly-named protocol error — none of these
        // are HELLO-handshake failures, so they must not be reported as one.
        let status = read_status(&mut r)?;
        match status {
            200 => {}
            401 => {
                return Err(Error::Remote(
                    "sc+http authentication required or token rejected; set SC_HTTP_TOKEN to a \
                     valid token (sc serve token add on the server)"
                        .to_string(),
                ))
            }
            404 => return Err(Error::NotARepo),
            503 => return Err(Error::ServerBusy),
            other => {
                return Err(Error::Protocol(format!(
                    "sc+http server returned unexpected status {other}"
                )))
            }
        }

        // The 200 is in: the wire handshake gets its own, longer, bound.
        ctl.set_read_timeout(Some(handshake))
            .map_err(|e| Error::ConnectionLost(format!("sc+http set timeouts: {e}")))?;
        let client = WireClient::handshake(r, w).map_err(lost_if_timeout)?;
        ctl.set_read_timeout(None)
            .and_then(|()| ctl.set_write_timeout(None))
            .map_err(|e| Error::ConnectionLost(format!("sc+http clear timeouts: {e}")))?;
        Ok(HttpTransport { client })
    }
}

impl Transport for HttpTransport {
    fn list_refs(&self) -> Result<Vec<(String, ObjectId)>> {
        self.client.list_refs()
    }
    fn head_branch(&self) -> Result<String> {
        self.client.head_branch()
    }
    fn has_object(&self, id: &ObjectId) -> Result<bool> {
        self.client.has_object(id)
    }
    fn get_object(&self, id: &ObjectId) -> Result<Vec<u8>> {
        self.client.get_object(id)
    }
    fn put_object(&self, id: &ObjectId, bytes: &[u8]) -> Result<()> {
        self.client.put_object(id, bytes)
    }
    fn update_ref(
        &self,
        branch: &str,
        id: &ObjectId,
        expected_old: Option<&ObjectId>,
    ) -> Result<()> {
        self.client.update_ref(branch, id, expected_old)
    }
    fn get_pack(
        &self,
        wants: &[ObjectId],
        haves: &[ObjectId],
        filter: Option<&crate::promisor::PackFilter>,
        out: &mut dyn Write,
    ) -> Result<()> {
        self.client.get_pack(wants, haves, filter, out)
    }
    fn put_pack(&self, src: &mut dyn Read) -> Result<Vec<ObjectId>> {
        self.client.put_pack(src)
    }
    fn get_objects(&self, ids: &[ObjectId], out: &mut dyn Write) -> Result<Vec<ObjectId>> {
        self.client.get_objects(ids, out)
    }
}

/// One overall bound on how long an accepted connection may take from accept
/// to a complete HTTP opening (the TLS handshake, when there is one, plus the
/// request line, headers and blank line) before the server gives up on it.
/// Guards the slow-loris case: `read_client_opening` bounds the opening in
/// BYTES (`MAX_OPENING_BYTES`) but a per-read socket timeout does not bound
/// it in TIME, since a peer sending one byte just inside each timeout would
/// hold a connection slot (8 KiB at 29 s a byte is about 66 hours) before any
/// token check. So the budget is a deadline fixed at accept: every socket read
/// first narrows the socket timeout to what is left, and the connection fails
/// as timed out when none is. The deadline is REPLACED (not cleared) by
/// `limits.timeout_secs`'s session read+write timeouts after the 200 status is
/// written, before handing off to `wire::serve` — see `handle_http_connection`
/// for the sequencing.
const OPENING_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the client allows the connect, TLS handshake, opening and wire
/// handshake to take before giving up on a silent or stalled peer. Matches the
/// server's opening bound; lifted once the handshake completes.
const CLIENT_OPENING_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the client waits for each part of the wire handshake after the
/// server's 200. Longer than the opening bound because a bucket-backed server
/// opens its bucket (replaying a log tail) before it answers HELLO.
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(300);

/// `TcpStream::connect` with a bound on each resolved address, so an
/// unroutable or black-holed host fails in `timeout` rather than the OS default.
fn connect_within(authority: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    use std::net::ToSocketAddrs;
    let deadline = std::time::Instant::now() + timeout;
    // Name resolution is a blocking libc call with no timeout of its own, so it
    // runs on a helper thread the connect only waits on up to the deadline. A
    // resolver that stalls leaves that thread parked until it returns; the
    // connect itself fails on time.
    let (tx, rx) = std::sync::mpsc::channel();
    let target = authority.to_string();
    std::thread::spawn(move || {
        let _ = tx.send(target.to_socket_addrs().map(|a| a.collect::<Vec<_>>()));
    });
    let addrs = rx.recv_timeout(timeout).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "name resolution did not finish within the bound",
        )
    })??;
    let mut last = None;
    let total = addrs.len();
    for (i, addr) in addrs.into_iter().enumerate() {
        // One deadline for the whole connect, not one bound per address: a
        // dual-stack host with unreachable addresses must not take n x timeout.
        // Each attempt gets an even share of what is left, so a first address
        // that silently drops packets cannot starve a reachable later one.
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let slice = attempt_share(remaining, total - i);
        match TcpStream::connect_timeout(&addr, slice) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "no address connected within the bound",
        )
    }))
}

/// The share of `remaining` one connect attempt may use when `left` addresses
/// (itself included) are still to try: an even split, so every address gets a
/// turn inside the overall deadline.
fn attempt_share(remaining: Duration, left: usize) -> Duration {
    remaining / u32::try_from(left.max(1)).unwrap_or(u32::MAX)
}

/// A timeout from the client's opening bound, in whatever shape the layer that
/// hit it reported it (plain I/O from the wire framing, or wrapped by TLS), as
/// the one typed `ConnectionLost` a caller can match. Every other error passes
/// through unchanged.
fn lost_if_timeout(e: Error) -> Error {
    let timed_out = |io: &std::io::Error| {
        matches!(
            io.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )
    };
    match &e {
        Error::Io(io) | Error::Tls(scl_tlsio::Error::Io(io)) if timed_out(io) => {
            Error::ConnectionLost("sc+http timed out waiting for the server".to_string())
        }
        _ => e,
    }
}

/// The `SC_HTTPS_*` environment knobs that are set but cannot apply to `url`:
/// all of them configure TLS, so on a plaintext `sc+http://` URL they silently
/// do nothing (a scheme-downgrade footgun worth a warning). Empty for an
/// `sc+https://` URL. `env` is injected so this is testable without mutating
/// the process environment.
fn ignored_https_knobs(
    url: &ScHttpUrl,
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<&'static str> {
    if url.tls {
        return Vec::new();
    }
    [
        "SC_HTTPS_STRICT",
        "SC_HTTPS_FINGERPRINT",
        "SC_HTTPS_KNOWN_HOSTS",
        "SC_HTTPS_CA_FILE",
        "SC_HTTPS_CA",
    ]
    .into_iter()
    .filter(|k| match (*k, env(k)) {
        // The CA knobs fail closed when present-but-empty (an unset shell
        // variable), so presence alone is the signal; for the rest an empty
        // value is the same as unset.
        ("SC_HTTPS_CA_FILE" | "SC_HTTPS_CA", v) => v.is_some(),
        (_, v) => v.is_some_and(|v| !v.is_empty()),
    })
    .collect()
}

/// Exponential accept-error backoff (P31): Go net/http's shape — 5ms
/// doubling to a 1s cap, reset on the next successful accept. Turns fd
/// exhaustion (EMFILE) from a busy-loop into a paced retry. Hardcoded: no
/// operator tuning story exists (Go ships it knobless too).
struct AcceptBackoff {
    cur: Duration,
}
impl AcceptBackoff {
    const START: Duration = Duration::from_millis(5);
    const CAP: Duration = Duration::from_secs(1);
    fn new() -> Self {
        Self { cur: Self::START }
    }
    fn on_error(&mut self) -> Duration {
        let d = self.cur;
        self.cur = (self.cur * 2).min(Self::CAP);
        d
    }
    fn on_success(&mut self) {
        self.cur = Self::START;
    }
}

/// Server-side resource bounds for `sc serve --http` (P31): a hostile or
/// merely slow-and-many-clients peer population must not be able to exhaust
/// server memory, fds, or threads. `0` disables the corresponding limit in
/// every field of this struct, matching the `0 = unbounded` convention also
/// used by [`crate::wire::WirePolicy::ro_drain_cap`] (wire.rs — a different
/// struct, not a field of this one).
///
/// Defaults, each with its own provenance/divergence noted (see the P31
/// design doc for the full survey):
/// - `max_connections: 32` — matches `git-daemon`'s `--max-connections`
///   default, the closest prior-art analog for a bare TCP git-style server.
/// - `timeout_secs: 300` — on by default, unlike `git-daemon`'s `--timeout`
///   (which defaults to 0/disabled). A silent or write-stalled peer parking
///   a thread forever is exactly the DoS shape this phase closes, so the
///   safer default is chosen deliberately over matching git-daemon here.
/// - `max_pack_size: DEFAULT_MAX_PACK_SIZE` (16 GiB) — also a deliberate
///   divergence: no comparable git-daemon knob exists, so this default is set
///   generously (see Task 3) rather than borrowed from prior art.
#[derive(Debug, Clone, Copy)]
pub struct ServeLimits {
    /// Max concurrent connections; beyond this, a new connection is shed with
    /// `503 Service Unavailable` before its opening is even read. `0` =
    /// unlimited.
    pub max_connections: u32,
    /// Per-connection idle/session timeout in seconds, applied to both the
    /// read and write halves once the session begins (see
    /// `handle_http_connection`). `0` = disabled.
    pub timeout_secs: u64,
    /// Forwarded to [`crate::wire::WirePolicy::max_pack_size`]. `0` =
    /// unlimited.
    pub max_pack_size: u64,
    /// Forwarded to [`crate::wire::WirePolicy::max_conn_bytes`] (#233).
    /// The CLI refuses `0`. The default is
    /// [`crate::wire::default_max_conn_bytes`] of the default pack cap.
    pub max_conn_bytes: u64,
    /// Forwarded to [`crate::wire::WirePolicy::allow_private_branches`]: not a
    /// bound, but the one served-store policy the HTTP path carries beside the
    /// limits. Only a `sc+git::` store looks at it; `false` refuses
    /// private-branch objects (ADR-0060).
    pub allow_private_branches: bool,
}
impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            max_connections: 32,
            timeout_secs: 300,
            max_pack_size: crate::wire::DEFAULT_MAX_PACK_SIZE,
            max_conn_bytes: crate::wire::default_max_conn_bytes(crate::wire::DEFAULT_MAX_PACK_SIZE),
            allow_private_branches: false,
        }
    }
}

/// Decrements the live-connection count on drop, so every exit path — clean
/// return, error, panic unwind — frees its slot (the TempPackGuard
/// discipline applied to connection slots).
struct SlotGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Is `host` a loopback address (always safe to bind)? IPv4 `127.0.0.0/8`,
/// IPv6 `::1`, or the literal `localhost`. Everything else (`0.0.0.0`, a LAN
/// IP, `::`) is non-loopback and subject to the fail-closed bind gate in
/// [`bind_is_allowed`].
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

/// Does the `host:port` listen address bind loopback only? (Used by the CLI's
/// default-budget startup warning, #233.)
pub fn addr_is_loopback(addr: &str) -> bool {
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    is_loopback_host(host.trim_start_matches('[').trim_end_matches(']'))
}

/// The fail-closed bind decision (P29, tightened by P32/ADR-0042): a
/// non-loopback `addr` is allowed only if justified by `--read-only`,
/// `--allow-public`, or — once TLS is available — `--tls` plus ≥1 configured
/// serve token. A PLAINTEXT public bind justified only by tokens (the P29
/// rule) is refused: the token would cross the wire in the clear, which is
/// the exact exposure this phase closes. Deliberate, narrow pre-1.0 break.
/// Factored out of [`serve_http`] so tests can exercise the decision without
/// binding a public port.
fn bind_is_allowed(
    addr: &str,
    root: &std::path::Path,
    read_only: bool,
    allow_public: bool,
    tls: bool,
) -> Result<bool> {
    if addr_is_loopback(addr) {
        return Ok(true);
    }
    if read_only || allow_public {
        return Ok(true);
    }
    if !tls {
        return Ok(false);
    }
    let tokens_configured =
        !crate::serve_tokens::load(&crate::layout::Layout::at(root))?.is_empty();
    Ok(tokens_configured)
}

/// Is a valid bearer token MANDATORY on every connection for a server bound to
/// `addr` under these flags? True exactly when the bind is non-loopback and its
/// ONLY possible justification was configured tokens (not `--read-only`, not
/// `--allow-public`). In that state an empty token set at connection time means
/// the operator removed the sole justification out from under a public server —
/// the handler must then fail closed (reject) rather than serve open. Loopback,
/// `--read-only` (public read-mirror), and `--allow-public` (deliberately open)
/// all keep their standing posture when tokens vanish, so this is false for them.
/// (P32: the TLS+tokens public posture rides this same rule unchanged — it is
/// still non-loopback && !ro && !allow_public, so tokens are still the sole
/// justification and auth stays mandatory, fail-closed 401 if they vanish.)
fn auth_is_mandatory(addr: &str, read_only: bool, allow_public: bool) -> bool {
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    !is_loopback_host(host) && !read_only && !allow_public
}

/// Does an already-accepted bind owe its operator a plaintext-token
/// warning? True when the bind is non-loopback, TLS is off, and ≥1 serve
/// token is configured — i.e. the bind proceeded justified by
/// `--read-only`/`--allow-public` (never by tokens alone; [`bind_is_allowed`]
/// already refuses that combination), but bearer tokens still exist and will
/// be presented/accepted in cleartext on every connection (I3, P32
/// final-review fix wave). Mirrors [`bind_is_allowed`]'s host extraction;
/// kept as a separate function since the two answer different questions —
/// may this bind proceed vs. should we warn about one that already has.
fn plaintext_token_warning_applies(addr: &str, root: &std::path::Path, tls: bool) -> Result<bool> {
    if tls {
        return Ok(false);
    }
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if is_loopback_host(host) {
        return Ok(false);
    }
    let tokens_configured =
        !crate::serve_tokens::load(&crate::layout::Layout::at(root))?.is_empty();
    Ok(tokens_configured)
}

/// How `sc serve --http` provides its TLS identity (P32). `Off` keeps the
/// P26 plaintext listener; `AutoMint` loads-or-mints `.sc/serve-tls/`;
/// `Pem` loads an operator-supplied pair (certbot etc.).
#[derive(Debug, Clone)]
pub enum TlsMode {
    Off,
    AutoMint,
    Pem {
        cert: std::path::PathBuf,
        key: std::path::PathBuf,
    },
}

/// Resolve a [`TlsMode`] into a ready-to-use server config, or `None` for
/// [`TlsMode::Off`]. Factored out of [`serve_http`] so the config can be
/// built BEFORE the bind gate (Task 6 needs `tls_config.is_some()` to relax
/// the non-loopback refusal for a TLS-protected listener).
fn resolve_tls(
    root: &std::path::Path,
    tls: &TlsMode,
) -> Result<Option<scl_tlsio::TlsServerConfig>> {
    let identity = match tls {
        TlsMode::Off => return Ok(None),
        TlsMode::AutoMint => {
            require_repo_for_tls_identity(root)?;
            load_or_mint_serve_identity(&crate::layout::Layout::at(root).serve_tls_dir())?
        }
        TlsMode::Pem { cert, key } => scl_tlsio::load_pem(cert, key)?,
    };
    Ok(Some(scl_tlsio::server_config(identity)?))
}

/// Load or mint the serve-TLS identity with its private key created owner-only
/// from the first byte (`scl_core::owner_only`; Windows DACL since #281). The
/// leaf `scl-tlsio` crate cannot depend on `scl-core`, so the creator is
/// injected here, the single place the key's permissions are decided.
pub(crate) fn load_or_mint_serve_identity(
    dir: &std::path::Path,
) -> scl_tlsio::Result<scl_tlsio::ServerIdentity> {
    scl_tlsio::load_or_mint(dir, &scl_core::owner_only::create_new_owner_only_or_warn)
}

/// The serve-TLS identity lives in `<root>/.sc/serve-tls/`, so minting one
/// under a root that is not a repo would create a stray `.sc/` there (or fail
/// obscurely). Refuse first, naming the fix.
fn require_repo_for_tls_identity(root: &std::path::Path) -> Result<()> {
    if root.join(".sc").is_dir() {
        return Ok(());
    }
    Err(Error::InvalidArgument(format!(
        "{} has no .sc directory, so there is nowhere to keep the serve TLS identity \
         (.sc/serve-tls/); run `sc init` there, or point at a repo",
        root.display()
    )))
}

/// The repo's serve-TLS fingerprint (`sha256:<hex>`), minting the identity
/// if it doesn't exist yet — so an operator can distribute the pin BEFORE
/// first serve (`sc serve fingerprint`, P32). Same load-or-mint path the
/// server uses; no drift possible.
pub fn serve_tls_fingerprint(root: &std::path::Path) -> Result<String> {
    require_repo_for_tls_identity(root)?;
    let id = load_or_mint_serve_identity(&crate::layout::Layout::at(root).serve_tls_dir())?;
    Ok(scl_tlsio::fingerprint_hex(&id.spki_sha256))
}

/// Bind `addr`, serve the single repo at `root` to `sc+http://` clients
/// until the listener is dropped or the process exits. Thin wrapper around
/// [`serve_http_listener`] — see that function for the accept-loop
/// behavior; this just does the binding.
///
/// Fail-closed bind gate (P29): a non-loopback `addr` is refused up front
/// unless justified by `read_only`, `allow_public`, or ≥1 configured serve
/// token (see `bind_is_allowed`) — an unauthenticated server must not
/// silently listen on a public interface.
pub fn serve_http(
    addr: &str,
    root: &std::path::Path,
    read_only: bool,
    allow_public: bool,
    limits: ServeLimits,
    tls: TlsMode,
    store: Option<&str>,
) -> Result<()> {
    crate::wire::validate_max_pack_size(limits.max_pack_size, scl_core::max_object_size())?;
    // `0` is the embedder opt-out (unlimited); the CLI refuses it before here.
    if limits.max_conn_bytes != 0 {
        crate::wire::validate_max_conn_bytes(
            limits.max_conn_bytes,
            limits.max_pack_size,
            scl_core::max_object_size(),
        )?;
    }
    let tls_config = resolve_tls(root, &tls)?;
    if !bind_is_allowed(addr, root, read_only, allow_public, tls_config.is_some())? {
        return Err(Error::InvalidArgument(format!(
            "refusing to bind non-loopback address {addr}: use --tls with a configured serve \
             token (sc serve token add), or --read-only, or --allow-public; a plaintext public \
             bind would send bearer tokens and repo traffic in the clear (use 127.0.0.1 for \
             local-only serving)"
        )));
    }
    let mandatory_auth = auth_is_mandatory(addr, read_only, allow_public);
    if plaintext_token_warning_applies(addr, root, tls_config.is_some())? {
        eprintln!(
            "warning: {addr} is bound publicly with serve tokens configured but no --tls — \
             bearer tokens will cross the wire in cleartext on every connection; use --tls for \
             confidential token transport"
        );
    }
    let listener = TcpListener::bind(addr)
        .map_err(|e| Error::ConnectionLost(format!("sc+http bind {addr}: {e}")))?;
    // Announce the actually-bound address on stdout, then flush. stdout is
    // free in `--http` mode (the wire protocol rides the TCP socket, never
    // stdout — unlike `--stdio`), so this is a safe place to report the
    // resolved port. This gives real users startup feedback AND lets a
    // caller that binds `:0` (an OS-assigned port) learn which port it got —
    // the CLI http tests rely on exactly this to avoid fixed-port collisions.
    let bound = listener
        .local_addr()
        .map_err(|e| Error::ConnectionLost(format!("sc+http local_addr: {e}")))?;
    println!("listening on {bound}");
    if let Some(cfg) = &tls_config {
        println!(
            "tls fingerprint: {}",
            scl_tlsio::fingerprint_hex(&cfg.spki_sha256)
        );
    }
    std::io::Write::flush(&mut std::io::stdout()).ok();
    serve_http_listener(
        listener,
        root,
        read_only,
        mandatory_auth,
        limits,
        tls_config,
        store.map(str::to_string),
    )
}

/// Accept-loop core, factored out of [`serve_http`] so tests can bind
/// `127.0.0.1:0`, read back the OS-assigned port via `local_addr()`, and
/// hand the already-bound listener in here directly.
///
/// Thread-per-connection: each accepted stream is handled on its own thread
/// so one slow or misbehaving client cannot block others. The `.sc/`
/// single-writer lock inside the commit/push path already serializes
/// concurrent pushes; concurrent read-only fetches need no extra guard
/// here.
///
/// Runs until the listener is dropped/closed (`incoming()` yields `None`)
/// or a fatal accept-level error occurs; a per-connection error (bad
/// opening, a `wire::serve` failure, a dropped socket) is logged to stderr
/// and the loop continues — it must never take down the whole server.
///
/// P31 additions: a live-connection counter enforces `limits.max_connections`
/// (shedding with `503` BEFORE spawning a thread or reading an opening, so a
/// shed connection costs no fd beyond the accept itself); a per-`accept()`
/// error is paced by `AcceptBackoff` instead of busy-looping.
pub fn serve_http_listener(
    listener: TcpListener,
    root: &std::path::Path,
    read_only: bool,
    mandatory_auth: bool,
    limits: ServeLimits,
    tls: Option<scl_tlsio::TlsServerConfig>,
    store: Option<String>,
) -> Result<()> {
    let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut backoff = AcceptBackoff::new();
    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(s) => {
                backoff.on_success();
                s
            }
            Err(e) => {
                eprintln!("sc serve --http: accept error: {e}");
                std::thread::sleep(backoff.on_error());
                continue;
            }
        };
        // Connection cap: acquire a slot BEFORE spawning; shed with 503 when full.
        let guard = {
            let prev = live.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let g = SlotGuard(live.clone());
            if limits.max_connections != 0 && prev >= limits.max_connections as usize {
                if tls.is_none() {
                    let _ = write_status(&mut stream, 503);
                }
                // Under TLS: close without a status. Sending a readable 503
                // would require a TLS handshake ON THE ACCEPT THREAD, letting
                // one slow client stall all accepts — the property P31
                // exists to protect. (git-daemon sheds the same way: plain
                // close.)
                continue; // g drops here → count restored; no thread, no handshake
            }
            g
        };
        let root = root.to_path_buf();
        let tls = tls.clone();
        let store = store.clone();
        let spawn_result = std::thread::Builder::new().spawn(move || {
            let _guard = guard; // slot held for the connection's lifetime
            if let Err(e) = handle_http_connection(
                stream,
                &root,
                read_only,
                mandatory_auth,
                limits,
                tls.as_ref(),
                store.as_deref(),
                OPENING_TIMEOUT,
            ) {
                eprintln!("sc serve --http: connection error: {e}");
            }
        });
        // OS thread creation can fail (e.g. EAGAIN under fd/thread exhaustion).
        // `std::thread::spawn` PANICS in that case, which would kill this whole
        // accept loop — exactly the "accept loop stays alive" property this
        // phase exists to guarantee. `Builder::spawn` instead returns an
        // `io::Result`; on `Err`, the closure we tried to spawn is dropped
        // right here, which drops the moved-in `stream` and `SlotGuard` for us
        // (closing the socket and freeing the slot) — the client just sees a
        // plain close, not a 503, since writing a response would require
        // restructuring the guard/stream ownership above. We shed with the
        // same backoff used for accept() errors and keep looping.
        if let Err(e) = spawn_result {
            eprintln!("sc serve --http: thread spawn failed: {e}");
            std::thread::sleep(backoff.on_error());
        }
    }
    Ok(())
}

/// Handle one accepted connection end to end: bounded-time opening read →
/// validate `root` is a repo → status line → `wire::serve`.
///
/// One deadline, [`OPENING_TIMEOUT`] from accept, bounds the TLS handshake and
/// `read_client_opening` together (closing the slow-loris gap: the opening is
/// bounded in bytes but a per-read timeout would not bound it in time). It is
/// REPLACED (P31, not simply cleared) by `limits.timeout_secs`'s session
/// timeout — on both the read and write sides — AFTER the 200 status is
/// written and BEFORE handing off to `wire::serve`: a legitimate large pack
/// transfer must not be cut off mid-transfer by the short opening timeout,
/// but a session that goes silent (or, on the write side, stalls reading a
/// streamed response) must still be reaped rather than parking the thread
/// forever.
/// Server-side maybe-TLS halves: the opening codec, status writes, and
/// `wire::serve` are all generic over Read/Write, so one enum layer at the
/// seam keeps plaintext and TLS on the identical code path after wrap.
enum SrvRead {
    /// The socket, and the opening deadline while one applies.
    Plain(TcpStream, Option<Instant>),
    Tls(scl_tlsio::TlsServerReadHalf),
}
enum SrvWrite {
    Plain(TcpStream),
    Tls(scl_tlsio::TlsServerWriteHalf),
}
impl Read for SrvRead {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            SrvRead::Plain(s, deadline) => {
                if let Some(at) = *deadline {
                    let left = at.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(std::io::ErrorKind::TimedOut.into());
                    }
                    s.set_read_timeout(Some(left))?;
                }
                s.read(buf)
            }
            SrvRead::Tls(r) => r.read(buf),
        }
    }
}
impl Write for SrvWrite {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            SrvWrite::Plain(s) => s.write(buf),
            SrvWrite::Tls(w) => w.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            SrvWrite::Plain(s) => s.flush(),
            SrvWrite::Tls(w) => w.flush(),
        }
    }
}
impl SrvRead {
    /// P31 session timeouts, below TLS when wrapped; they replace the opening
    /// deadline. SO_RCVTIMEO/SO_SNDTIMEO live on the socket (shared across
    /// `try_clone` fds), so setting them through either half governs the whole
    /// connection — the same fact the plaintext path has relied on since P31.
    fn set_session_timeouts(&mut self, d: Option<Duration>) -> std::io::Result<()> {
        match self {
            SrvRead::Plain(s, deadline) => {
                *deadline = None;
                s.set_read_timeout(d)?;
                s.set_write_timeout(d)
            }
            SrvRead::Tls(r) => r.set_socket_timeouts(d, d),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_http_connection(
    stream: TcpStream,
    root: &std::path::Path,
    server_read_only: bool,
    mandatory_auth: bool,
    limits: ServeLimits,
    tls: Option<&scl_tlsio::TlsServerConfig>,
    store: Option<&str>,
    opening_timeout: Duration,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let deadline = Instant::now() + opening_timeout;
    let (mut reader, mut writer) = match tls {
        None => {
            let r = stream
                .try_clone()
                .map_err(|e| Error::ConnectionLost(format!("sc+http socket clone: {e}")))?;
            (
                BufReader::new(SrvRead::Plain(r, Some(deadline))),
                SrvWrite::Plain(stream),
            )
        }
        Some(cfg) => {
            let t = scl_tlsio::server_stream(cfg, stream, Some(deadline))?;
            let (r, w) = t.split();
            (BufReader::new(SrvRead::Tls(r)), SrvWrite::Tls(w))
        }
    };

    let opening = match read_client_opening(&mut reader) {
        Ok(o) => o,
        Err(_) => {
            // Malformed/slow-loris opening: best-effort 400, then close.
            let _ = write_status(&mut writer, 400);
            return Ok(());
        }
    };
    // The request-target isn't used to route (one repo per listener).
    let _ = &opening.target;

    // Auth gate (P29): if ≥1 token is configured, a valid bearer is
    // REQUIRED on every connection, loopback included — the bind gate only
    // decides whether the port may be opened at all, not who may use it
    // once it is. No tokens configured means auth is off entirely (today's
    // pre-P29 behavior). A matched token's scope sets this connection's
    // read-only flag; `--read-only` below is a floor an `rw` token cannot
    // elevate.
    // Tokens live under `.sc/`; without a repo directory there are none, and
    // reading through a non-directory `.sc` would error and drop the
    // connection with no status instead of answering below.
    let has_repo = root.join(".sc").is_dir();
    let tokens = if has_repo {
        match crate::serve_tokens::load(&crate::layout::Layout::at(root)) {
            Ok(tokens) => tokens,
            // A token store that cannot be read is a refusal, not a dropped
            // connection: behind mandatory auth every unauthenticated client
            // gets the same 401, so a broken store is not a presence signal.
            Err(e) if mandatory_auth => {
                eprintln!("sc serve --http: refusing connection — token store unavailable: {e}");
                write_status(&mut writer, 401)?;
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    } else {
        Vec::new()
    };
    let token_read_only = if tokens.is_empty() {
        if mandatory_auth {
            // The public bind's sole justification (tokens) was removed while
            // running — fail closed, do NOT serve an open unauthenticated server.
            let why = if has_repo {
                "none are configured (re-add a token, or restart with --read-only / \
                 --allow-public)"
            } else {
                "the served root has no `.sc/` directory (the repo was removed while running)"
            };
            eprintln!(
                "sc serve --http: refusing connection — this non-loopback server was \
                 justified only by tokens, but {why}"
            );
            write_status(&mut writer, 401)?;
            return Ok(());
        }
        false // loopback, or --read-only / --allow-public public bind: proceed unauthenticated
    } else {
        match opening
            .bearer
            .as_deref()
            .and_then(|t| crate::serve_tokens::verify(&tokens, t, crate::serve_tokens::now()))
        {
            Some(crate::serve_tokens::Scope::Ro) => true,
            Some(crate::serve_tokens::Scope::Rw) => false,
            None => {
                write_status(&mut writer, 401)?;
                return Ok(());
            }
        }
    };

    // Repo presence is checked only AFTER the auth gate, so a client that does
    // not hold a valid token sees the same 401 whether or not a repo is served
    // here. Tokens live under `.sc/`, so a bearer can only be required when the
    // repo exists; with no tokens configured (open loopback, `--read-only` or
    // `--allow-public`) there is no gate to leak around and the 404 stays.
    if !has_repo {
        write_status(&mut writer, 404)?;
        return Ok(());
    }

    write_status(&mut writer, 200)?;

    // P31: the opening timeout is REPLACED (not cleared) by the session
    // timeout, on BOTH read and write sides — a write timeout covers a client
    // that stops reading mid-GetPack. Under P25 chunking a per-syscall timeout
    // is progress-based: only true zero-byte stalls trip it. 0 disables.
    let session = if limits.timeout_secs == 0 {
        None
    } else {
        Some(Duration::from_secs(limits.timeout_secs))
    };
    reader
        .get_mut()
        .set_session_timeouts(session)
        .map_err(|e| Error::ConnectionLost(format!("sc+http set session timeouts: {e}")))?;

    let read_only = server_read_only || token_read_only;
    let policy = crate::wire::WirePolicy {
        read_only,
        max_pack_size: limits.max_pack_size,
        ro_drain_cap: crate::wire::RO_DRAIN_CAP,
        max_conn_bytes: limits.max_conn_bytes,
        allow_private_branches: limits.allow_private_branches,
    };
    match store {
        Some(url) => {
            crate::wire::serve_bucket_with_policy(url, root, &mut reader, &mut writer, policy)
        }
        None => crate::wire::serve_with_policy(root, &mut reader, &mut writer, policy),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_full() {
        let u = ScHttpUrl::parse("sc+http://example.com:8730/srv/repo").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 8730);
        assert_eq!(u.path, "/srv/repo");
    }

    #[test]
    fn parse_default_port() {
        let u = ScHttpUrl::parse("sc+http://host/repo").unwrap();
        assert_eq!(u.host, "host");
        assert_eq!(u.port, DEFAULT_PORT);
        assert_eq!(u.path, "/repo");
    }

    #[test]
    fn parse_empty_path() {
        let u = ScHttpUrl::parse("sc+http://host:9000").unwrap();
        assert_eq!(u.host, "host");
        assert_eq!(u.port, 9000);
        assert_eq!(u.path, "/");
    }

    #[test]
    fn parse_bracketed_ipv6_literal() {
        let u = ScHttpUrl::parse("sc+http://[::1]:7777/repo").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("::1", 7777, "/repo")
        );
        assert!(!u.tls);
        assert_eq!(u.authority(), "[::1]:7777");
        // Spellings of one address share a host, hence one pin key.
        let long = ScHttpUrl::parse("sc+http://[0:0:0:0:0:0:0:1]:7777/repo").unwrap();
        assert_eq!(long.host, "::1");

        let u = ScHttpUrl::parse("sc+https://[2001:db8::1]/r").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("2001:db8::1", DEFAULT_PORT));
        assert!(u.tls);
        assert_eq!(u.authority(), format!("[2001:db8::1]:{DEFAULT_PORT}"));
    }

    #[test]
    fn parse_rejects_malformed_bracketed_hosts() {
        for bad in [
            "sc+http://[::1/repo",
            "sc+http://[::1]x/repo",
            "sc+http://[::1]:notaport/repo",
            "sc+http://[]/repo",
            "sc+http://[host]/repo",
            "sc+http://::1:7777/repo",
        ] {
            assert!(ScHttpUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_rejects_other_schemes() {
        assert!(ScHttpUrl::parse("http://h/r").is_err());
        assert!(ScHttpUrl::parse("ssh://h/r").is_err());
        assert!(ScHttpUrl::parse("/local/path").is_err());
    }

    #[test]
    fn authority_form() {
        let u = ScHttpUrl::parse("sc+http://host:9000/repo").unwrap();
        assert_eq!(u.authority(), "host:9000");
    }

    #[test]
    fn client_opening_round_trips() {
        let mut buf = Vec::new();
        write_client_opening(&mut buf, "h", "/repo", None).unwrap();
        let opening = read_client_opening(&mut &buf[..]).unwrap();
        assert_eq!(opening.target, "/repo");
    }

    #[test]
    fn opening_parses_bearer_case_insensitively() {
        let mut buf = Vec::new();
        write_client_opening(&mut buf, "h", "/repo", Some("sct-abc")).unwrap();
        let opening = read_client_opening(&mut &buf[..]).unwrap();
        assert_eq!(opening.target, "/repo");
        assert_eq!(opening.bearer.as_deref(), Some("sct-abc"));
    }

    #[test]
    fn opening_without_auth_has_no_bearer() {
        let mut buf = Vec::new();
        write_client_opening(&mut buf, "h", "/repo", None).unwrap();
        let opening = read_client_opening(&mut &buf[..]).unwrap();
        assert_eq!(opening.target, "/repo");
        assert_eq!(opening.bearer, None);
    }

    #[test]
    fn opening_parses_lowercase_authorization_header() {
        // Servers must accept a client that lowercases the header name.
        let raw = "POST /r HTTP/1.1\r\nHost: h\r\nauthorization: Bearer sct-xyz\r\n\r\n";
        let opening = read_client_opening(&mut raw.as_bytes()).unwrap();
        assert_eq!(opening.bearer.as_deref(), Some("sct-xyz"));
    }

    #[test]
    fn write_status_supports_401() {
        let mut buf = Vec::new();
        write_status(&mut buf, 401).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    }

    #[test]
    fn read_opening_rejects_malformed() {
        // No `\r\n\r\n` at all: the peer stops sending (EOF) before a
        // terminator — bounded, not a hang.
        let no_terminator = b"POST /repo HTTP/1.1\r\nHost: h\r\n";
        assert!(read_client_opening(&mut &no_terminator[..]).is_err());

        // Bad first line: no method/target/version structure.
        let garbage = b"garbage\r\n\r\n";
        assert!(read_client_opening(&mut &garbage[..]).is_err());

        // Opening exceeding the cap, no blank line anywhere: must error
        // bounded by MAX_OPENING_BYTES rather than reading forever.
        let oversized = vec![b'a'; MAX_OPENING_BYTES + 1024];
        let err = read_client_opening(&mut &oversized[..]).unwrap_err();
        match err {
            Error::InvalidArgument(msg) => assert!(msg.contains("exceeded")),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
    }

    #[test]
    fn status_round_trips() {
        for code in [200u16, 404, 400, 401] {
            let mut buf = Vec::new();
            write_status(&mut buf, code).unwrap();
            let got = read_status(&mut &buf[..]).unwrap();
            assert_eq!(got, code);
        }
    }

    #[test]
    fn read_status_rejects_non_http() {
        let garbage = b"garbage\r\n\r\n";
        assert!(read_status(&mut &garbage[..]).is_err());
    }

    #[test]
    fn read_status_bounded_against_unterminated_stream() {
        // A hostile/streaming peer that never sends a blank line must not
        // cause an unbounded read: this simulates an infinite reader by
        // supplying more than MAX_OPENING_BYTES of non-terminating bytes.
        let oversized = vec![b'x'; MAX_OPENING_BYTES + 4096];
        let err = read_status(&mut &oversized[..]).unwrap_err();
        match err {
            Error::InvalidArgument(msg) => assert!(msg.contains("exceeded")),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_crlf_in_host_or_path() {
        // CARRY-IN from the Task 2 review: `write_client_opening` has no CRLF
        // escaping, so a host/path smuggling '\r'/'\n' could inject extra
        // header lines or a bogus request line into the opening. Guard at
        // parse time, with no colon in the crafted host so the CRLF check —
        // not an incidental bad-port parse failure — is provably what fires.
        let err = ScHttpUrl::parse("sc+http://good\rhost/repo").unwrap_err();
        match err {
            Error::InvalidArgument(msg) => assert!(msg.contains("CR or LF"), "got: {msg}"),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
        let err = ScHttpUrl::parse("sc+http://host/re\rpo").unwrap_err();
        match err {
            Error::InvalidArgument(msg) => assert!(msg.contains("CR or LF"), "got: {msg}"),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
    }

    // ── HttpTransport client end-to-end (Task 3): a loopback TCP server
    // thread stands in for Task 4's `sc serve --http`, since the CLI/server
    // side lands in a later task. ──

    /// Spin a `TcpListener` on an OS-assigned loopback port; on the single
    /// connection it accepts, read the client opening, reply with `code`,
    /// and — only for 200 — hand the connection to `wire::serve` against
    /// `root`. Returns the bound port and the server thread's join handle.
    fn spawn_loopback_server(
        root: std::path::PathBuf,
        code: u16,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (sock, _addr) = listener.accept().unwrap();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut sock = sock;
            let _opening = read_client_opening(&mut reader).unwrap();
            write_status(&mut sock, code).unwrap();
            if code == 200 {
                crate::wire::serve(&root, &mut reader, &mut sock).unwrap();
            }
        });
        (port, handle)
    }

    /// A bound short enough for a silent-peer test to finish quickly.
    const SHORT: Duration = Duration::from_millis(300);

    fn tmp_repo(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("scl-http-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        crate::repo::Repo::init(&root).unwrap();
        root
    }

    /// P26 Task 3 correctness heart, end-to-end: a real loopback TCP server
    /// (standing in for Task 4's HTTP server) serves the wire protocol after
    /// the HTTP opening; the client dials it via `Repo::clone_url` (the exact
    /// fn `sc clone` calls), which routes through `open_transport`'s new
    /// `sc+http://` arm into `HttpTransport::connect`. Forces a tiny
    /// `SC_PACK_CHUNK` so the pack transfer streams many chunks over the
    /// real TCP socket, not one frame.
    #[test]
    fn client_clones_over_loopback_http() {
        let _env_guard = PACK_CHUNK_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        std::env::set_var("SC_PACK_CHUNK", "37");

        let src_root = tmp_repo("clone-src");
        for i in 0..5 {
            std::fs::write(
                src_root.join(format!("f{i}.txt")),
                format!("payload number {i} — filler filler filler filler").repeat(20),
            )
            .unwrap();
        }
        let src = crate::repo::Repo::open(&src_root).unwrap();
        let tip = src.commit("t", "many files").unwrap();

        let (port, server) = spawn_loopback_server(src_root.clone(), 200);

        let dst_root =
            std::env::temp_dir().join(format!("scl-http-clone-dst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dst_root);
        let url = format!("sc+http://127.0.0.1:{port}/repo");
        let dst = crate::repo::Repo::clone_url(&url, &dst_root).unwrap();

        std::env::remove_var("SC_PACK_CHUNK");
        server.join().unwrap();

        assert_eq!(dst.head_tip().unwrap(), Some(tip));
        // Same object set: every object reachable from src's tip is present
        // in dst too (mirrors the sync.rs ssh-transport tests' assertion
        // style — content-addressed ids make "same tip" + "has every
        // reachable object" the correctness bar, not a byte-for-byte store
        // dump).
        {
            let store_arc = src.vfs().store();
            let mut src_store = store_arc.lock().unwrap();
            let reachable = crate::reachable::reachable_objects(&mut *src_store, &[tip]).unwrap();
            let dst_store_arc = dst.vfs().store();
            let mut dst_store = dst_store_arc.lock().unwrap();
            for id in &reachable {
                assert!(
                    dst_store.get(id).is_ok(),
                    "dst missing reachable object {id}"
                );
            }
        }

        drop(src);
        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    /// A server that answers 404 (the path isn't a repo) must be mapped to
    /// `Error::NotARepo` BEFORE any wire-protocol handshake — the server
    /// thread here never calls `wire::serve` at all, so a client that tried
    /// to handshake anyway would hang forever waiting for a HELLO reply that
    /// never comes.
    #[test]
    fn connect_maps_404_to_not_a_repo_before_handshake() {
        let root = tmp_repo("404");
        let (port, server) = spawn_loopback_server(root.clone(), 404);

        let url = ScHttpUrl::parse(&format!("sc+http://127.0.0.1:{port}/nope")).unwrap();
        let err = HttpTransport::connect(&url).unwrap_err();
        assert!(matches!(err, Error::NotARepo), "got {err:?}");

        server.join().unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A bracketed IPv6 literal URL dials the bare address: the 404 mapping is
    /// only reachable once TCP connect and the opening both worked.
    #[test]
    fn connect_dials_a_bracketed_ipv6_literal() {
        // Hosts without IPv6 loopback cannot run this.
        let Ok(listener) = std::net::TcpListener::bind("[::1]:0") else {
            eprintln!("skipping: no IPv6 loopback on this host");
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut sock = sock;
            read_client_opening(&mut reader).unwrap();
            write_status(&mut sock, 404).unwrap();
        });
        let url = ScHttpUrl::parse(&format!("sc+http://[::1]:{port}/nope")).unwrap();
        let err = HttpTransport::connect(&url).unwrap_err();
        assert!(matches!(err, Error::NotARepo), "got {err:?}");
        server.join().unwrap();
    }

    // SC_PACK_CHUNK env mutation races other tests that also transfer packs
    // — mirrors `stdio_transport::tests::PACK_CHUNK_ENV_LOCK`.
    static PACK_CHUNK_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // ── Task 4: the real server (`serve_http_listener`), not the loopback
    // stand-in above. ──

    /// Bind `serve_http_listener` on an OS-assigned loopback port in a
    /// background thread and return the port plus the join handle. The
    /// listener runs until the test process exits (there's no clean
    /// shutdown hook — matches the brief's "until the listener is dropped"
    /// contract, which for a `for stream in listener.incoming()` loop means
    /// the listener living for the process lifetime once handed off to a
    /// thread that owns it).
    fn spawn_real_http_server(root: std::path::PathBuf) -> u16 {
        spawn_real_http_server_policy(root, false)
    }

    fn spawn_real_http_server_policy(root: std::path::PathBuf, read_only: bool) -> u16 {
        spawn_real_http_server_policy_auth(root, read_only, false)
    }

    fn spawn_real_http_server_policy_auth(
        root: std::path::PathBuf,
        read_only: bool,
        mandatory_auth: bool,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            serve_http_listener(
                listener,
                &root,
                read_only,
                mandatory_auth,
                ServeLimits::default(),
                None,
                None,
            )
            .unwrap();
        });
        port
    }

    /// End-to-end proof of `serve_http`/`serve_http_listener`, covering all
    /// four scenarios the Task 4 brief calls out: (a) clone lands
    /// byte-identical, (b) a push from a second repo lands and a later
    /// fetch sees it, (c) a signed commit (P22) verifies clean in the
    /// clone, (d) a server whose root lacks `.sc/` answers `NotARepo`.
    /// Forces a tiny `SC_PACK_CHUNK` so real TCP pack transfer streams many
    /// chunks, not one frame.
    #[test]
    fn real_server_clone_push_fetch_sign_and_404() {
        let _env_guard = PACK_CHUNK_ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        std::env::set_var("SC_PACK_CHUNK", "37");

        // --- (d) a root without `.sc/` answers NotARepo, no handshake. ---
        let bare_dir = std::env::temp_dir()
            .join(format!("scl-http-bare-{}", std::process::id()))
            .join("nested"); // nested dir with no .sc/ anywhere useful
        std::fs::create_dir_all(&bare_dir).unwrap();
        let bare_port = spawn_real_http_server(bare_dir.clone());
        let url = ScHttpUrl::parse(&format!("sc+http://127.0.0.1:{bare_port}/nope")).unwrap();
        let err = HttpTransport::connect(&url).unwrap_err();
        assert!(matches!(err, Error::NotARepo), "got {err:?}");

        // --- (a) clone lands byte-identical over the real server. ---
        //
        // `src` is opened (and its RepoLock held) only inside tight scopes
        // below, never across a network call: `serve_http_listener`'s
        // server thread opens the SAME root via `LocalTransport` for every
        // connection, and a push's `update_ref` transiently acquires that
        // same root's `RepoLock` (`transport.rs`'s single-writer discipline)
        // — holding `src` open across that call would self-deadlock/collide
        // with our own in-process lock, since `RepoLock` is exclusive
        // per-root regardless of which handle in this process asked first.
        let src_root = tmp_repo("real-clone-src");
        for i in 0..5 {
            std::fs::write(
                src_root.join(format!("f{i}.txt")),
                format!("payload number {i} — filler filler filler filler").repeat(20),
            )
            .unwrap();
        }
        let tip1 = {
            let src = crate::repo::Repo::open(&src_root).unwrap();
            src.commit("t", "initial").unwrap()
        };

        let port = spawn_real_http_server(src_root.clone());
        let clone_url = format!("sc+http://127.0.0.1:{port}/repo");

        let dst_root =
            std::env::temp_dir().join(format!("scl-http-real-dst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dst_root);
        let dst = crate::repo::Repo::clone_url(&clone_url, &dst_root).unwrap();
        assert_eq!(dst.head_tip().unwrap(), Some(tip1));
        {
            let src = crate::repo::Repo::open(&src_root).unwrap();
            let store_arc = src.vfs().store();
            let mut src_store = store_arc.lock().unwrap();
            let reachable = crate::reachable::reachable_objects(&mut *src_store, &[tip1]).unwrap();
            drop(src_store);
            drop(src);
            let dst_store_arc = dst.vfs().store();
            let mut dst_store = dst_store_arc.lock().unwrap();
            for id in &reachable {
                assert!(
                    dst_store.get(id).is_ok(),
                    "dst missing reachable object {id}"
                );
            }
        }

        // --- (b) push from a second (third) repo lands, a later fetch sees it. ---
        let third_root =
            std::env::temp_dir().join(format!("scl-http-real-third-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&third_root);
        let third = crate::repo::Repo::clone_url(&clone_url, &third_root).unwrap();
        std::fs::write(third_root.join("from_third.txt"), b"pushed over http").unwrap();
        let pushed_tip = third.commit("t", "pushed commit").unwrap();
        // `clone_url` already recorded "origin" -> clone_url in third's config.
        third.push("origin").unwrap();
        drop(third);

        // src's own history (read directly, not via the server) now has the
        // pushed commit as its tip.
        {
            let src = crate::repo::Repo::open(&src_root).unwrap();
            assert_eq!(src.head_tip().unwrap(), Some(pushed_tip));
        }

        // dst fetches from src (over the same real server) and sees it;
        // `clone_url` already recorded "origin" -> clone_url in dst's config.
        let fetched = dst.fetch("origin").unwrap();
        assert!(
            fetched.iter().any(|(_, id)| *id == pushed_tip),
            "fetch over http didn't see the pushed tip"
        );
        drop(dst);

        // --- (c) a signed commit (P22) verifies clean in the clone. ---
        let (_seed, identity) = scl_crypto::generate_identity_v2();
        let signed_tip = {
            let src = crate::repo::Repo::open(&src_root).unwrap();
            let signed_tip = src.commit("t", "signed commit").unwrap();
            src.sign_snapshot(signed_tip, &identity).unwrap();
            signed_tip
        };

        let signed_dst_root =
            std::env::temp_dir().join(format!("scl-http-real-signed-dst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&signed_dst_root);
        let signed_dst = crate::repo::Repo::clone_url(&clone_url, &signed_dst_root).unwrap();
        assert_eq!(signed_dst.head_tip().unwrap(), Some(signed_tip));

        let signer = identity.signing.as_ref().unwrap().public().to_bytes();
        let mut trust = std::collections::HashMap::new();
        trust.insert(signer, "alice".to_string());
        let status = signed_dst.sig_status(&signed_tip, &trust).unwrap();
        assert_eq!(
            status,
            crate::signatures::SigStatus::Trusted("alice".to_string())
        );

        std::env::remove_var("SC_PACK_CHUNK");
        drop(signed_dst);
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);
        let _ = std::fs::remove_dir_all(&third_root);
        let _ = std::fs::remove_dir_all(&signed_dst_root);
        let _ = std::fs::remove_dir_all(bare_dir.parent().unwrap());
    }

    /// `--no-transcripts` (#211) over a real served remote: the server
    /// over-sends transcripts on clone/fetch and the client drops them, and a
    /// push leaves them out of the upload. Snapshots verify throughout.
    #[test]
    fn no_transcripts_clone_fetch_push_over_real_http() {
        use crate::repo::Repo;
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let recipients = [identity.enc.public()];
        let src_root = tmp_repo("notrans-src");
        let (snap1, tid1) = {
            let src = Repo::open(&src_root).unwrap();
            std::fs::write(src_root.join("a.txt"), b"one").unwrap();
            let snap = src.commit("t", "c1").unwrap();
            src.sign_snapshot(snap, &identity).unwrap();
            let tid = src
                .attach_transcript(snap, "claude-code", "s1", b"body", &recipients)
                .unwrap();
            src.sign_transcript(tid, &identity).unwrap();
            (snap, tid)
        };
        let port = spawn_real_http_server(src_root.clone());
        let url = format!("sc+http://127.0.0.1:{port}/repo");

        // No transcript object, index entry or signature for `tid` in `r`.
        let absent = |r: &Repo, tid: ObjectId| {
            let arc = r.store_arc();
            assert!(!arc.lock().unwrap().contains(&tid));
            assert!(crate::transcripts::load(r.layout()).unwrap().is_empty());
            assert!(r.signatures_for(&tid).unwrap().is_empty());
        };

        // clone: snapshot and its signature arrive, the transcript does not.
        let dst_root =
            std::env::temp_dir().join(format!("scl-http-notrans-dst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dst_root);
        let dst = Repo::clone_url_opts(&url, &dst_root, None, true).unwrap();
        assert_eq!(dst.head_tip().unwrap(), Some(snap1));
        assert_eq!(dst.signatures_for(&snap1).unwrap().len(), 1);
        absent(&dst, tid1);

        // A second opted-out clone, to fetch with after the push below.
        let dst2_root =
            std::env::temp_dir().join(format!("scl-http-notrans-dst2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dst2_root);
        let dst2 = Repo::clone_url_opts(&url, &dst2_root, None, true).unwrap();
        absent(&dst2, tid1);

        // push: the snapshot lands on the server, its transcript does not.
        std::fs::write(dst_root.join("b.txt"), b"two").unwrap();
        let snap2 = dst.commit("t", "c2").unwrap();
        dst.sign_snapshot(snap2, &identity).unwrap();
        let tid2 = dst
            .attach_transcript(snap2, "claude-code", "s2", b"body2", &recipients)
            .unwrap();
        dst.push_opts("origin", true).unwrap();
        drop(dst);
        {
            let src = Repo::open(&src_root).unwrap();
            assert_eq!(src.head_tip().unwrap(), Some(snap2));
            assert_eq!(src.signatures_for(&snap2).unwrap().len(), 1);
            let idx = crate::transcripts::load(src.layout()).unwrap();
            assert!(idx.contains(&(snap1, tid1)) && !idx.iter().any(|(_, t)| *t == tid2));
        }

        // fetch: the new snapshot arrives; the server re-sends tid1 and the
        // client drops it.
        let fetched = dst2.fetch_opts("origin", true).unwrap();
        assert!(fetched.iter().any(|(_, id)| *id == snap2));
        absent(&dst2, tid1);

        // Per command: a plain fetch brings it in.
        dst2.fetch("origin").unwrap();
        assert!(dst2
            .transcripts_for(&snap1)
            .unwrap()
            .iter()
            .any(|(t, _)| *t == tid1));

        drop(dst2);
        for root in [&src_root, &dst_root, &dst2_root] {
            std::fs::remove_dir_all(root).unwrap();
            assert!(!root.exists());
        }
    }

    // ── Task 4: loopback classifier + fail-closed bind gate + bearer auth
    // gate + read-only threading. ──

    #[test]
    fn loopback_classification() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.5.6.7"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("192.168.1.9"));
        assert!(!is_loopback_host("::"));
    }

    #[test]
    fn bind_refuses_public_without_justification() {
        let root = tmp_repo("bindgate");

        // Non-loopback, no --read-only / --allow-public / tokens → refused,
        // and refused *before* any bind is attempted (port 0 would always
        // succeed to bind if we got that far).
        let err = serve_http(
            "0.0.0.0:0",
            &root,
            false,
            false,
            ServeLimits::default(),
            TlsMode::Off,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidArgument(_)),
            "public bind refused: {err:?}"
        );

        // Justified by --read-only.
        assert!(bind_is_allowed("0.0.0.0:0", &root, true, false, false).unwrap());
        // Justified by --allow-public.
        assert!(bind_is_allowed("0.0.0.0:0", &root, false, true, false).unwrap());
        // Still refused with neither justification and no tokens yet.
        assert!(!bind_is_allowed("0.0.0.0:0", &root, false, false, false).unwrap());

        // A configured token WITHOUT TLS no longer justifies a public bind
        // (P32/ADR-0042, decision 5 — the P29 rule broke here on purpose:
        // a plaintext token crosses the wire in the clear).
        add_test_token(&root);
        assert!(!bind_is_allowed("0.0.0.0:0", &root, false, false, false).unwrap());
        // With TLS, the same configured token justifies the bind.
        assert!(bind_is_allowed("0.0.0.0:0", &root, false, false, true).unwrap());

        // Loopback always allowed regardless of flags/tokens/tls.
        assert!(bind_is_allowed("127.0.0.1:0", &root, false, false, false).unwrap());
        assert!(bind_is_allowed("[::1]:0", &root, false, false, false).unwrap());

        let _ = std::fs::remove_dir_all(&root);
    }

    /// The I3 plaintext-token warning decision: only fires for a
    /// non-loopback, TLS-off bind that has ≥1 token configured (the
    /// `--read-only`/`--allow-public`-justified case `bind_is_allowed`
    /// already lets through) — never for loopback, never once `--tls` is on,
    /// never with no tokens configured.
    #[test]
    fn plaintext_token_warning_fires_only_for_public_plaintext_with_tokens() {
        let root = tmp_repo("tokenwarn");

        // No tokens configured yet: never warns, loopback or not, TLS or not.
        assert!(!plaintext_token_warning_applies("0.0.0.0:0", &root, false).unwrap());
        assert!(!plaintext_token_warning_applies("127.0.0.1:0", &root, false).unwrap());

        add_test_token(&root);

        // Public, plaintext, tokens configured: warns.
        assert!(plaintext_token_warning_applies("0.0.0.0:0", &root, false).unwrap());
        // Same, but TLS on: no warning (tokens are confidential in transit).
        assert!(!plaintext_token_warning_applies("0.0.0.0:0", &root, true).unwrap());
        // Loopback: never warns regardless of TLS.
        assert!(!plaintext_token_warning_applies("127.0.0.1:0", &root, false).unwrap());
        assert!(!plaintext_token_warning_applies("[::1]:0", &root, false).unwrap());

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Configure one `rw` serve token on `root`'s `.sc/serve-tokens.toml`,
    /// via the same mechanism the P29 gate tests use — shared here so the
    /// P32 gate-lattice test doesn't duplicate the inline setup.
    fn add_test_token(root: &std::path::Path) {
        crate::serve_tokens::add(
            &crate::layout::Layout::at(root),
            "t",
            crate::serve_tokens::Scope::Rw,
        )
        .unwrap();
    }

    /// The full P32 bind-decision lattice: loopback always; non-loopback
    /// needs `--read-only`/`--allow-public` on their own, or TLS plus a
    /// configured token; a configured token WITHOUT TLS no longer justifies
    /// a public bind (the P32 break from the P29 rule, ADR-0042 decision 5).
    #[test]
    fn gate_lattice_p32() {
        let root = tmp_repo("gate32");
        let no_tls = false;
        let tls = true;

        // Loopback: always, TLS or not, tokens or not.
        assert!(bind_is_allowed("127.0.0.1:1", &root, false, false, no_tls).unwrap());
        assert!(bind_is_allowed("127.0.0.1:1", &root, false, false, tls).unwrap());

        // Non-loopback, nothing configured: refused either way.
        assert!(!bind_is_allowed("0.0.0.0:1", &root, false, false, no_tls).unwrap());
        assert!(!bind_is_allowed("0.0.0.0:1", &root, false, false, tls).unwrap());

        // --read-only / --allow-public: justify on their own, unchanged.
        assert!(bind_is_allowed("0.0.0.0:1", &root, true, false, no_tls).unwrap());
        assert!(bind_is_allowed("0.0.0.0:1", &root, false, true, no_tls).unwrap());

        // Configure a token…
        add_test_token(&root);

        // …tokens + TLS: the blessed public posture.
        assert!(bind_is_allowed("0.0.0.0:1", &root, false, false, tls).unwrap());
        // …tokens WITHOUT TLS: no longer justifies (the P32 break, decision 5).
        assert!(!bind_is_allowed("0.0.0.0:1", &root, false, false, no_tls).unwrap());

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Read the client opening + status line only, without proceeding to the
    /// wire-protocol handshake — used to observe the auth gate's raw status
    /// code (401 on a missing/invalid bearer) rather than a mapped `Error`.
    fn connect_raw_status(port: u16, bearer: Option<&str>) -> u16 {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write_client_opening(&mut stream, "127.0.0.1", "/repo", bearer).unwrap();
        let mut r = BufReader::new(stream.try_clone().unwrap());
        read_status(&mut r).unwrap()
    }

    /// Full client connect presenting a bearer token, standing in for the
    /// client-side token support `sc+http://` clients gain in Task 5 (this
    /// task only needs to *drive* the auth matrix, not ship the CLI/env
    /// plumbing) — mirrors `HttpTransport::connect` exactly except for the
    /// `bearer` argument to `write_client_opening`.
    fn connect_with_bearer(
        port: u16,
        bearer: Option<&str>,
    ) -> Result<WireClient<BufReader<TcpStream>, TcpStream>> {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .map_err(|e| Error::ConnectionLost(format!("connect: {e}")))?;
        write_client_opening(&mut stream, "127.0.0.1", "/repo", bearer)?;
        let mut r = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| Error::ConnectionLost(format!("socket clone: {e}")))?,
        );
        let w = stream;
        let status = read_status(&mut r)?;
        if status != 200 {
            return Err(Error::Protocol(format!("unexpected status {status}")));
        }
        WireClient::handshake(r, w)
    }

    /// The auth matrix, end to end over a real loopback server: no bearer
    /// (and a garbage bearer) is rejected 401 even though the connection is
    /// loopback; a matched `ro` token can read but a write is rejected
    /// `Error::ReadOnly`; a matched `rw` token can write.
    #[test]
    fn tokens_configured_requires_bearer_and_scope_gates_writes() {
        let root = tmp_repo("auth-matrix");
        let layout = crate::layout::Layout::at(&root);
        let ro_raw =
            crate::serve_tokens::add(&layout, "ro", crate::serve_tokens::Scope::Ro).unwrap();
        let rw_raw =
            crate::serve_tokens::add(&layout, "rw", crate::serve_tokens::Scope::Rw).unwrap();

        let port = spawn_real_http_server_policy(root.clone(), false);

        // No bearer at all → 401, even on loopback, once tokens exist.
        assert_eq!(connect_raw_status(port, None), 401);
        // A bearer that matches no token → 401.
        assert_eq!(connect_raw_status(port, Some("sct-not-a-real-token")), 401);

        // ro token: handshake succeeds, reads work, a write is refused.
        // `put_object` takes a canonically-encoded object (id = BLAKE3 of
        // the encoding, not of the raw bytes) — build a real blob via
        // `Object::blob(..).encode()`, matching how `Store::put` does it.
        let ro_client = connect_with_bearer(port, Some(&ro_raw)).unwrap();
        ro_client.list_refs().unwrap();
        let obj = scl_core::object::Object::blob(b"hello from ro".to_vec());
        let encoded = obj.encode();
        let id = obj.id();
        let err = ro_client.put_object(&id, &encoded).unwrap_err();
        assert!(
            matches!(err, Error::ReadOnly),
            "ro token write refused: {err:?}"
        );

        // rw token: a write succeeds.
        let rw_client = connect_with_bearer(port, Some(&rw_raw)).unwrap();
        let obj2 = scl_core::object::Object::blob(b"hello from rw".to_vec());
        let encoded2 = obj2.encode();
        let id2 = obj2.id();
        rw_client.put_object(&id2, &encoded2).unwrap();

        let _ = std::fs::remove_dir_all(&root);
    }

    /// `--read-only` is a server-wide floor an `rw` token cannot elevate.
    #[test]
    fn server_read_only_floors_rw_token() {
        let root = tmp_repo("ro-floor");
        let layout = crate::layout::Layout::at(&root);
        let rw_raw =
            crate::serve_tokens::add(&layout, "rw", crate::serve_tokens::Scope::Rw).unwrap();

        let port = spawn_real_http_server_policy(root.clone(), true);

        let client = connect_with_bearer(port, Some(&rw_raw)).unwrap();
        let obj = scl_core::object::Object::blob(b"blocked by server read-only floor".to_vec());
        let encoded = obj.encode();
        let id = obj.id();
        let err = client.put_object(&id, &encoded).unwrap_err();
        assert!(matches!(err, Error::ReadOnly), "{err:?}");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// No tokens configured (pre-P29 default) → no auth gate at all; a
    /// bearer-less connection proceeds exactly as before. This is the
    /// backward-compatibility pin for the auth gate.
    #[test]
    fn no_tokens_configured_no_auth_required() {
        let root = tmp_repo("no-tokens");
        let port = spawn_real_http_server_policy(root.clone(), false);
        let client = connect_with_bearer(port, None).unwrap();
        client.list_refs().unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    // ── Review fix: fail closed when a token-only public bind loses its
    // last token while running (see `auth_is_mandatory`). ──

    #[test]
    fn auth_is_mandatory_matrix() {
        // Non-loopback, no --read-only / --allow-public → tokens are the
        // only possible justification, so auth is mandatory.
        assert!(auth_is_mandatory("0.0.0.0:8730", false, false));
        assert!(auth_is_mandatory("192.168.1.5:8730", false, false));

        // Loopback: always false regardless of flags.
        assert!(!auth_is_mandatory("127.0.0.1:8730", false, false));
        assert!(!auth_is_mandatory("[::1]:8730", false, false));
        assert!(!auth_is_mandatory("localhost:8730", false, false));

        // Non-loopback but justified by --read-only or --allow-public: that
        // justification stands on its own even with zero tokens, so not
        // mandatory.
        assert!(!auth_is_mandatory("0.0.0.0:8730", true, false));
        assert!(!auth_is_mandatory("0.0.0.0:8730", false, true));
    }

    /// A non-loopback bind whose sole justification was tokens (mirrored
    /// here by passing `mandatory_auth=true` directly, exactly what
    /// `serve_http` would compute for such a bind) must reject every
    /// connection with 401 once no tokens are configured — never fall
    /// through to an open, unauthenticated server. Exercises the handler
    /// path directly via a loopback bind (network exposure isn't the point
    /// here; the fail-closed decision is).
    #[test]
    fn mandatory_auth_rejects_when_tokens_removed() {
        let root = tmp_repo("mandatory-auth-no-tokens");
        // Deliberately no tokens configured.
        let port = spawn_real_http_server_policy_auth(root.clone(), false, true);

        assert_eq!(connect_raw_status(port, None), 401);
        assert_eq!(connect_raw_status(port, Some("sct-not-a-real-token")), 401);

        let _ = std::fs::remove_dir_all(&root);
    }

    /// An expired token is the same 401 as an unknown one, on a token-justified
    /// public bind and on the loopback default alike (the entry still counts as
    /// a configured token, so auth stays on).
    #[test]
    fn expired_token_is_401_on_both_policies() {
        let root = tmp_repo("expired-token");
        let layout = crate::layout::Layout::at(&root);
        let raw = crate::serve_tokens::add_expiring(
            &layout,
            "dead",
            crate::serve_tokens::Scope::Rw,
            Some(1),
        )
        .unwrap();
        for mandatory in [true, false] {
            let port = spawn_real_http_server_policy_auth(root.clone(), false, mandatory);
            assert_eq!(
                connect_raw_status(port, Some(&raw)),
                401,
                "mandatory={mandatory}"
            );
            assert_eq!(connect_raw_status(port, None), 401, "mandatory={mandatory}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A mandatory-auth listener (tokens are the sole justification for its
    /// public bind) answers 401 to everyone when its root holds no repo, not
    /// 404: an unauthenticated probe must not learn whether a repo is served.
    /// With auth off (the loopback default) the 404 stays, as there is no
    /// gate to leak around.
    #[test]
    fn missing_repo_is_401_behind_mandatory_auth_and_404_without_it() {
        let bare = std::env::temp_dir().join(format!("scl-http-oracle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bare);
        std::fs::create_dir_all(&bare).unwrap();

        let gated = spawn_real_http_server_policy_auth(bare.clone(), false, true);
        assert_eq!(connect_raw_status(gated, None), 401);
        assert_eq!(connect_raw_status(gated, Some("sct-not-a-real-token")), 401);

        let open = spawn_real_http_server_policy_auth(bare.clone(), false, false);
        assert_eq!(connect_raw_status(open, None), 404);

        // A `.sc` that is a regular file is no repo either: still a status,
        // never a dropped connection from the token read.
        std::fs::write(bare.join(".sc"), b"not a directory").unwrap();
        assert_eq!(connect_raw_status(open, None), 404);
        assert_eq!(connect_raw_status(gated, None), 401);

        std::fs::remove_dir_all(&bare).unwrap();
        assert!(!bare.exists(), "test must leave no residue");

        // A malformed token store behind mandatory auth is a 401 too.
        let broken = tmp_repo("oracle-broken-tokens");
        std::fs::write(
            crate::layout::Layout::at(&broken).serve_tokens_path(),
            b"this is = not [valid toml",
        )
        .unwrap();
        let gated = spawn_real_http_server_policy_auth(broken.clone(), false, true);
        assert_eq!(connect_raw_status(gated, None), 401);
        std::fs::remove_dir_all(&broken).unwrap();
        assert!(!broken.exists(), "test must leave no residue");
    }

    /// `sc serve fingerprint` and `--tls` auto-mint keep the identity in
    /// `.sc/serve-tls/`, so a root that is not a repo is refused up front
    /// rather than gaining a stray `.sc/`.
    #[test]
    fn tls_identity_is_not_minted_outside_a_repo() {
        let bare = std::env::temp_dir().join(format!("scl-http-mint-bare-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bare);
        std::fs::create_dir_all(&bare).unwrap();

        let err = serve_tls_fingerprint(&bare).unwrap_err();
        assert!(err.to_string().contains("sc init"), "got {err}");
        let err = match resolve_tls(&bare, &TlsMode::AutoMint) {
            Err(e) => e,
            Ok(_) => panic!("auto-mint outside a repo must be refused"),
        };
        assert!(err.to_string().contains("no .sc directory"), "got {err}");
        assert!(!bare.join(".sc").exists(), "nothing may be created");

        // Inside a repo it still mints.
        let repo = tmp_repo("mint-ok");
        assert!(serve_tls_fingerprint(&repo).unwrap().starts_with("sha256:"));
        std::fs::remove_dir_all(&repo).unwrap();

        std::fs::remove_dir_all(&bare).unwrap();
        assert!(!bare.exists(), "test must leave no residue");
    }

    /// A peer that accepts the TCP connection and then says nothing must fail
    /// the client's connect within the opening bound, not hang it: neither the
    /// status line nor the wire handshake ever arrives.
    #[test]
    fn a_silent_server_fails_the_connect_within_the_opening_bound() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // Hold accepted sockets open and mute until the test ends.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _conn = listener.accept().unwrap();
            let _ = rx.recv();
        });
        let url = ScHttpUrl {
            host: "127.0.0.1".to_string(),
            port,
            path: "/repo".to_string(),
            tls: false,
        };

        let started = std::time::Instant::now();
        let err = HttpTransport::connect_bounded(&url, None, None, SHORT, SHORT).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the connect was not bounded: {err:?} after {:?}",
            started.elapsed()
        );
        assert!(matches!(err, Error::ConnectionLost(_)), "got {err:?}");
        tx.send(()).unwrap();
        holder.join().unwrap();
    }

    /// `connect_within` resolves the name under the deadline and reports a
    /// failure to connect as an error rather than hanging.
    #[test]
    fn connect_within_reaches_a_listener_and_fails_on_a_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(connect_within(&format!("127.0.0.1:{port}"), SHORT * 10).is_ok());
        // A freed port could be taken by another test at once.
        assert!(connect_within("127.0.0.1:1", SHORT * 10).is_err());
        // A name that cannot resolve is an error too, within the bound.
        let started = std::time::Instant::now();
        assert!(connect_within("host.invalid:1", Duration::from_secs(5)).is_err());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn each_connect_attempt_gets_an_even_share_of_the_deadline() {
        let t = Duration::from_secs(30);
        assert_eq!(attempt_share(t, 1), t, "the only address gets everything");
        assert_eq!(attempt_share(t, 2), Duration::from_secs(15));
        assert_eq!(attempt_share(t, 3), Duration::from_secs(10));
        // Run three attempts back to back, each using its whole share: the
        // deadline is used up exactly, never exceeded.
        let mut left = t;
        for remaining in (1..=3).rev() {
            left -= attempt_share(left, remaining);
        }
        assert_eq!(left, Duration::ZERO);
        assert_eq!(attempt_share(t, 0), t, "no divide by zero");
    }

    /// A peer that accepts but never reads must fail the connect when the
    /// opening does not fit the socket buffers, as `ConnectionLost` like every
    /// other timeout (not as a bad-opening `InvalidArgument`).
    #[test]
    fn a_peer_that_never_reads_fails_the_opening_write_as_lost() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _conn = listener.accept().unwrap();
            let _ = rx.recv();
        });
        let url = ScHttpUrl {
            host: "127.0.0.1".to_string(),
            port,
            path: "/repo".to_string(),
            tls: false,
        };
        // Above the send + receive buffers loopback autotunes to (4 MiB each
        // on macOS, 4 and 6 MiB on Linux), so the write must block. Not
        // larger: the elapsed bound below also counts a per-MiB cost of the
        // blocked write (64 MiB took ~4 s on an idle Mac, #266), which a slow
        // CI host stretched past the bound.
        let huge = "t".repeat(16 * 1024 * 1024);
        let started = std::time::Instant::now();
        let err =
            HttpTransport::connect_bounded(&url, Some(&huge), None, SHORT, SHORT).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "unbounded: {err:?}"
        );
        // The message pins the failure to the opening write: a later status
        // read timing out is also `ConnectionLost`, with a different message.
        assert!(
            matches!(&err, Error::ConnectionLost(m) if m == "timed out writing the HTTP opening"),
            "got {err:?}"
        );
        tx.send(()).unwrap();
        holder.join().unwrap();
    }

    /// The bound also covers the wire handshake: a server that sends the 200
    /// opening and then goes silent fails the connect as `ConnectionLost`.
    #[test]
    fn a_server_silent_after_the_opening_fails_the_wire_handshake_as_lost() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            // Read the client opening, answer 200, then say nothing.
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let _ = read_client_opening(&mut reader);
            write_status(&mut conn, 200).unwrap();
            let _ = rx.recv();
        });
        let url = ScHttpUrl {
            host: "127.0.0.1".to_string(),
            port,
            path: "/repo".to_string(),
            tls: false,
        };
        let started = std::time::Instant::now();
        let err = HttpTransport::connect_bounded(&url, None, None, SHORT, SHORT).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "unbounded: {err:?}"
        );
        assert!(matches!(err, Error::ConnectionLost(_)), "got {err:?}");
        tx.send(()).unwrap();
        holder.join().unwrap();
    }

    /// The same bound covers the TLS handshake: a peer that accepts and never
    /// answers the ClientHello fails the connect instead of hanging it.
    #[test]
    fn a_silent_tls_peer_fails_the_connect_within_the_opening_bound() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _conn = listener.accept().unwrap();
            let _ = rx.recv();
        });
        let url = ScHttpUrl {
            host: "127.0.0.1".to_string(),
            port,
            path: "/repo".to_string(),
            tls: true,
        };
        let home = std::env::temp_dir().join(format!("scl-http-silent-tls-{}", std::process::id()));
        let policy = crate::tls_pins::TlsClientPolicy {
            known_hosts: home.join("known_hosts"),
            pre_pin: None,
            strict: false,
            ca: None,
        };

        let started = std::time::Instant::now();
        let err =
            HttpTransport::connect_bounded(&url, None, Some(&policy), SHORT, SHORT).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the TLS handshake was not bounded: {err:?}"
        );
        assert!(matches!(err, Error::ConnectionLost(_)), "got {err:?}");
        assert!(
            !home.join("known_hosts").exists(),
            "a failed handshake must not write a pin"
        );
        tx.send(()).unwrap();
        holder.join().unwrap();
    }

    /// Both client bounds are lifted once the handshake is done, so a long
    /// transfer or a slow server reply is not cut off by them.
    #[test]
    fn the_client_bounds_are_lifted_after_the_handshake() {
        let root = tmp_repo("opening-bound-lifted");
        let port = spawn_real_http_server(root.clone());
        let url = ScHttpUrl {
            host: "127.0.0.1".to_string(),
            port,
            path: "/repo".to_string(),
            tls: false,
        };
        let transport = HttpTransport::connect_bounded(&url, None, None, SHORT, SHORT).unwrap();
        // A timeout only fires while a read waits, so an idle sleep proves
        // nothing: look at the socket options the live transport holds.
        transport.client.with_halves(|r, w| match (r.get_ref(), w) {
            (HttpReadHalf::Plain(rd), HttpWriteHalf::Plain(wr)) => {
                assert_eq!(rd.read_timeout().unwrap(), None, "read bound not lifted");
                assert_eq!(wr.write_timeout().unwrap(), None, "write bound not lifted");
            }
            _ => panic!("expected a plaintext transport"),
        });
        transport.list_refs().unwrap();
        drop(transport);

        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists(), "test must leave no residue");
    }

    #[test]
    fn https_knobs_on_a_plaintext_url_are_reported_and_otherwise_silent() {
        let plain = ScHttpUrl::parse("sc+http://127.0.0.1:1/x").unwrap();
        let secure = ScHttpUrl::parse("sc+https://127.0.0.1:1/x").unwrap();
        let env = |k: &str| match k {
            "SC_HTTPS_STRICT" => Some("1".into()),
            "SC_HTTPS_CA" => Some("system".into()),
            "SC_HTTPS_FINGERPRINT" => Some(std::ffi::OsString::new()), // empty counts as unset
            "SC_HTTPS_CA_FILE" => Some(std::ffi::OsString::new()),     // but not for a CA knob
            _ => None,
        };
        assert_eq!(
            ignored_https_knobs(&plain, env),
            vec!["SC_HTTPS_STRICT", "SC_HTTPS_CA_FILE", "SC_HTTPS_CA"]
        );
        assert!(ignored_https_knobs(&secure, env).is_empty());
        assert!(ignored_https_knobs(&plain, |_| None).is_empty());

        // A value that is not valid UTF-8 is still a value that was set.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let odd = |k: &str| {
                (k == "SC_HTTPS_CA_FILE").then(|| std::ffi::OsString::from_vec(vec![0xff, 0xfe]))
            };
            assert_eq!(ignored_https_knobs(&plain, odd), vec!["SC_HTTPS_CA_FILE"]);
        }
    }

    #[test]
    fn a_token_goes_only_to_the_server_it_is_for() {
        let url = |s| ScHttpUrl::parse(s).unwrap();
        let mine = "sc+https://git.example.com:9000";
        assert!(token_is_for(mine, &url("sc+https://GIT.example.com:9000/any/repo")).unwrap());
        for other in [
            "sc+http://git.example.com:9000/repo",
            "sc+https://git.example.com/repo",
            "sc+https://git.example.com.evil.test:9000/repo",
        ] {
            assert!(!token_is_for(mine, &url(other)).unwrap(), "{other}");
        }
        assert!(token_is_for("git.example.com", &url("sc+http://git.example.com/")).is_err());
    }

    // ── Task 5: client-side `SC_HTTP_TOKEN` support (`connect_with_token`). ──

    /// `HttpTransport::connect_with_token` presents the given bearer and maps
    /// a missing/invalid one to a 401 → a clear authentication `Error`
    /// (rather than a wire-handshake failure). Drives `connect_with_token`
    /// directly with an explicit token instead of mutating the process-global
    /// `SC_HTTP_TOKEN` env var, which would be racy under parallel tests.
    #[test]
    fn client_presents_sc_http_token_and_maps_401() {
        let root = tmp_repo("client-token");
        let layout = crate::layout::Layout::at(&root);
        let rw_raw =
            crate::serve_tokens::add(&layout, "rw", crate::serve_tokens::Scope::Rw).unwrap();

        let port = spawn_real_http_server_policy(root.clone(), false);
        let url = ScHttpUrl {
            host: "127.0.0.1".to_string(),
            port,
            path: "/repo".to_string(),
            tls: false,
        };

        // A valid rw token is accepted and the wire protocol proceeds.
        let transport = HttpTransport::connect_with_token(&url, Some(&rw_raw)).unwrap();
        transport.list_refs().unwrap();

        // No token at all, once tokens are configured, is rejected with a
        // clear authentication error (not `NotARepo`, not a generic
        // handshake failure).
        let err = HttpTransport::connect_with_token(&url, None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("authentication"),
            "expected an authentication error, got: {msg}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    // ── Task 4: AcceptBackoff + 503 busy status (pure parts). ──

    #[test]
    fn accept_backoff_doubles_and_resets() {
        let mut b = AcceptBackoff::new();
        assert_eq!(b.on_error(), Duration::from_millis(5));
        assert_eq!(b.on_error(), Duration::from_millis(10));
        assert_eq!(b.on_error(), Duration::from_millis(20));
        for _ in 0..20 {
            b.on_error();
        }
        assert_eq!(b.on_error(), Duration::from_secs(1)); // capped
        b.on_success();
        assert_eq!(b.on_error(), Duration::from_millis(5)); // reset
    }

    #[test]
    fn status_503_round_trips() {
        let mut buf = Vec::new();
        write_status(&mut buf, 503).unwrap();
        assert_eq!(read_status(&mut &buf[..]).unwrap(), 503);
    }

    // ── Task 4: connection slots + 503, session timeouts (socket-level). ──

    fn tmp_served_root(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("scl-http-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".sc")).unwrap();
        root
    }

    fn spawn_listener(root: &std::path::Path, limits: ServeLimits) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let root = root.to_path_buf();
        std::thread::spawn(move || {
            let _ = serve_http_listener(listener, &root, false, false, limits, None, None);
        });
        addr
    }

    /// A peer sending one byte of a never-ending header well inside any
    /// per-read timeout still loses the connection at the opening deadline,
    /// before any token check.
    #[test]
    fn a_trickled_opening_fails_at_the_overall_deadline() {
        let root = tmp_served_root("trickle");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let deadline = Duration::from_millis(600);
        let served = root.clone();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let t0 = Instant::now();
            let r = handle_http_connection(
                stream,
                &served,
                false,
                false,
                ServeLimits::default(),
                None,
                None,
                deadline,
            );
            (r, t0.elapsed())
        });
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"POST / HTTP/1.1\r\n").unwrap();
        while !server.is_finished() {
            if c.write_all(b"X").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let (r, took) = server.join().unwrap();
        r.unwrap(); // a timed-out opening is answered 400 and closed, not an error
        assert!(
            took >= deadline && took < deadline + Duration::from_secs(2),
            "closed after {took:?}, expected about {deadline:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn open_ok(addr: std::net::SocketAddr) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        write_client_opening(&mut s, "127.0.0.1", "/", None).unwrap();
        assert_eq!(read_status(&mut s).unwrap(), 200);
        s
    }

    #[test]
    fn connection_limit_shed_and_recover() {
        let root = tmp_served_root("slots");
        let limits = ServeLimits {
            max_connections: 1,
            timeout_secs: 0,
            ..Default::default()
        };
        let addr = spawn_listener(&root, limits);

        let held = open_ok(addr); // occupies the single slot

        // Second connection: shed with 503 before any opening is read.
        let mut second = TcpStream::connect(addr).unwrap();
        assert_eq!(read_status(&mut second).unwrap(), 503);

        // Free the slot; a fresh connection now succeeds (poll: the server
        // notices the disconnect on its next read).
        drop(held);
        let ok = (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            let mut s = match TcpStream::connect(addr) {
                Ok(s) => s,
                Err(_) => return false,
            };
            write_client_opening(&mut s, "127.0.0.1", "/", None).is_ok()
                && read_status(&mut s).ok() == Some(200)
        });
        assert!(ok, "slot was never freed");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn errored_connection_frees_its_slot() {
        let root = tmp_served_root("errslot");
        let limits = ServeLimits {
            max_connections: 1,
            timeout_secs: 0,
            ..Default::default()
        };
        let addr = spawn_listener(&root, limits);

        // A connection whose handler errors (garbage opening → 400) must free
        // its slot via the guard, not leak it.
        let mut bad = TcpStream::connect(addr).unwrap();
        bad.write_all(b"garbage\r\n\r\n").unwrap();
        let _ = read_status(&mut bad); // 400 (best-effort)
        drop(bad);

        let ok = (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            let mut s = match TcpStream::connect(addr) {
                Ok(s) => s,
                Err(_) => return false,
            };
            write_client_opening(&mut s, "127.0.0.1", "/", None).is_ok()
                && read_status(&mut s).ok() == Some(200)
        });
        assert!(ok, "errored connection leaked its slot");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A client that stops READING mid-GetPack must be reaped by the write
    /// timeout (today it parks the server thread in a blocking write forever).
    /// Server sends a pack big enough to overflow socket buffers; the client
    /// never reads; after the timeout the server closes.
    ///
    /// Why it cannot flake: the server must reap the connection within ~1s
    /// through ONE OF TWO PATHS. (a) If the ~4 MiB GetPack response overflows
    /// the loopback socket buffers, the server blocks in `write` and the 1s
    /// WRITE timeout fires. (b) If the kernel buffers absorb the whole
    /// response, the server finishes writing, returns to its request loop,
    /// blocks in `read_frame_opt` on the silent client, and the 1s READ
    /// timeout fires. Either way the client's drain loop observes EOF/reset
    /// well inside its 5s margins.
    #[test]
    fn write_side_stall_is_reaped_by_timeout() {
        let root = std::env::temp_dir().join(format!("scl-http-wstall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        crate::repo::Repo::init(&root).unwrap();
        // A few MiB of committed content, so GetPack has real bytes to send —
        // enough (and high-entropy enough to resist the pack's zstd
        // compression) to overflow socket send/receive buffers and force the
        // server's write to actually block once the client stops reading.
        // A forced newline every 8 bytes keeps every "line" well under the
        // scanner's B64_MIN_RUN (20 chars), so this pseudo-random content
        // never trips the P5 commit-time secret scan.
        let mut big = Vec::with_capacity(4 * 1024 * 1024);
        let mut state: u64 = 0x243F_6A88_85A3_08D3;
        while big.len() < 4 * 1024 * 1024 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            big.extend_from_slice(&state.to_le_bytes());
            big.push(b'\n');
        }
        std::fs::write(root.join("big.bin"), &big).unwrap();
        let repo = crate::repo::Repo::open(&root).unwrap();
        let tip = repo.commit("t", "big file").unwrap();
        drop(repo);

        let limits = ServeLimits {
            max_connections: 0,
            timeout_secs: 1,
            ..Default::default()
        };
        let addr = spawn_listener(&root, limits);

        let mut s = open_ok(addr);
        // Speak just enough wire protocol to trigger a GetPack, then stop
        // reading: HELLO handshake, then a GetPack for the branch tip with
        // empty haves.
        crate::wire::write_frame(
            &mut s,
            &crate::wire::Request::Hello {
                version: crate::wire::PROTOCOL_VERSION,
            }
            .encode(),
        )
        .unwrap();
        // Read (and discard) the HELLO reply frame so the request stream
        // stays in sync before the GetPack request.
        let _ = crate::wire::read_frame(&mut s).unwrap();
        crate::wire::write_frame(
            &mut s,
            &crate::wire::Request::GetPack {
                wants: vec![tip],
                haves: vec![],
                filter: vec![],
                blob_limit: None,
            }
            .encode(),
        )
        .unwrap();
        // After sending the GetPack request, sleep instead of reading —
        // never drain the response, so the server's write eventually blocks.
        std::thread::sleep(Duration::from_secs(5));
        // The server must have dropped the connection rather than blocking
        // forever: our next read eventually sees EOF or a reset.
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut sink = [0u8; 4096];
        loop {
            match s.read(&mut sink) {
                Ok(0) | Err(_) => break, // EOF or reset — server gave up: pass
                Ok(_) => continue,       // drain what was already buffered
            }
        }
        // Spool dir is clean.
        let tmp = root.join(".sc").join("tmp");
        assert!(!tmp.exists() || std::fs::read_dir(&tmp).unwrap().next().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn silent_session_is_reaped_by_timeout() {
        let root = tmp_served_root("reap");
        let limits = ServeLimits {
            max_connections: 0,
            timeout_secs: 1,
            ..Default::default()
        };
        let addr = spawn_listener(&root, limits);

        let mut s = open_ok(addr); // handshake never sent; go silent
        std::thread::sleep(Duration::from_secs(3));
        // Server must have dropped us: the read sees EOF/reset, not a hang.
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 1];
        match s.read(&mut buf) {
            Ok(0) => {}  // clean EOF — dropped
            Err(_) => {} // reset — also dropped
            Ok(_) => panic!("server sent data to a silent client"),
        }
        // Spool dir is clean.
        let tmp = root.join(".sc").join("tmp");
        assert!(!tmp.exists() || std::fs::read_dir(&tmp).unwrap().next().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    // ── Task 4: TLS-wrapped server seam. ──

    /// The auto-minted serve key is owner-only from its first byte: `0600` on
    /// unix, a single explicit DACL ACE on Windows (#281).
    #[test]
    fn minted_serve_tls_key_is_owner_only() {
        let root = std::env::temp_dir().join(format!("scl-serve-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join(".sc").join("serve-tls");
        let a = load_or_mint_serve_identity(&dir).unwrap();
        let b = load_or_mint_serve_identity(&dir).unwrap();
        assert_eq!(a.spki_sha256, b.spki_sha256, "second call loads");
        let key = dir.join("key.pem");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "key.pem must be 0600");
        }
        #[cfg(windows)]
        crate::test_support::assert_owner_only_dacl(&key);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    /// Bind a TLS listener over a fresh repo; returns (addr, spki, join guard).
    fn spawn_tls_server(root: &std::path::Path) -> (String, [u8; 32]) {
        let id = load_or_mint_serve_identity(&root.join(".sc").join("serve-tls")).unwrap();
        let spki = id.spki_sha256;
        let cfg = scl_tlsio::server_config(id).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let root = root.to_path_buf();
        std::thread::spawn(move || {
            let _ = serve_http_listener(
                listener,
                &root,
                false,
                false,
                ServeLimits::default(),
                Some(cfg),
                None,
            );
        });
        (addr, spki)
    }

    #[test]
    fn tls_server_answers_opening_over_tls_and_rejects_plaintext() {
        let root = tmp_repo("tls-opening"); // reuse the file's existing repo-fixture helper
        let (addr, spki) = spawn_tls_server(&root);

        // Send the same complete opening on both connections. Formatting it
        // directly onto the socket lets TLS reject the first fragment while
        // the plaintext client is still writing the remaining headers.
        let mut opening = Vec::new();
        write_client_opening(&mut opening, "127.0.0.1", "/", None).unwrap();

        // A TLS client (raw tlsio, pinned) gets a 200 through the TLS channel.
        let tcp = std::net::TcpStream::connect(&addr).unwrap();
        let (stream, seen) =
            scl_tlsio::client_connect(tcp, "127.0.0.1", Some(spki), false).unwrap();
        assert_eq!(seen, spki);
        let (r, mut w) = stream.split();
        use std::io::Write as _;
        w.write_all(&opening).unwrap();
        w.flush().unwrap();
        let mut br = std::io::BufReader::new(r);
        assert_eq!(read_status(&mut br).unwrap(), 200);

        // A PLAINTEXT client against the TLS listener fails cleanly (the
        // server-side handshake errors; the client sees close/garbage, not 200).
        let mut plain = std::net::TcpStream::connect(&addr).unwrap();
        plain
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        plain.write_all(&opening).unwrap();
        let mut resp = Vec::new();
        use std::io::Read as _;
        let _ = plain.read_to_end(&mut resp);
        assert!(
            !String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"),
            "plaintext client must not reach the opening handler on a TLS listener"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn serve_tls_fingerprint_mints_and_is_stable() {
        let root = tmp_repo("tls-fpr");
        let f1 = serve_tls_fingerprint(&root).unwrap();
        assert!(f1.starts_with("sha256:"), "got: {f1}");
        assert!(root.join(".sc").join("serve-tls").join("key.pem").exists());
        let f2 = serve_tls_fingerprint(&root).unwrap();
        assert_eq!(f1, f2, "fingerprint must load, not re-mint");
        std::fs::remove_dir_all(&root).unwrap();
    }

    // ── Task 5: client seam — sc+https:// URLs, TOFU connect flow. ──

    #[test]
    fn parse_sc_https_sets_tls() {
        let u = ScHttpUrl::parse("sc+https://example.com:9443/srv/repo").unwrap();
        assert!(u.tls);
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("example.com", 9443, "/srv/repo")
        );
        let u = ScHttpUrl::parse("sc+https://host/repo").unwrap();
        assert_eq!(u.port, DEFAULT_PORT);
        let u = ScHttpUrl::parse("sc+http://host/repo").unwrap();
        assert!(!u.tls);
        // Plain https:// is a GIT url (P18), never sc-native.
        assert!(ScHttpUrl::parse("https://host/repo").is_err());
    }

    /// The full client TOFU lifecycle against a real TLS listener:
    /// first connect pins, second is quiet, a swapped key hard-fails,
    /// pre-pin never persists, strict refuses unknown.
    #[test]
    fn tofu_lifecycle_end_to_end() {
        let root = tmp_repo("tofu-e2e");
        let (addr, spki) = spawn_tls_server(&root);
        let (host, port) = addr
            .rsplit_once(':')
            .map(|(h, p)| (h.to_string(), p.parse::<u16>().unwrap()))
            .unwrap();
        let url = ScHttpUrl {
            host: host.clone(),
            port,
            path: "/".into(),
            tls: true,
        };

        let pins_dir = std::env::temp_dir().join(format!("scl-tofu-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&pins_dir);
        let kh = pins_dir.join("known_hosts");
        let policy = crate::tls_pins::TlsClientPolicy {
            known_hosts: kh.clone(),
            pre_pin: None,
            strict: false,
            ca: None,
        };

        // 1. Unknown host, accept-new: connects AND records the pin.
        HttpTransport::connect_with_pins(&url, None, Some(&policy)).unwrap();
        assert_eq!(
            crate::tls_pins::lookup(&kh, &host, port).unwrap(),
            Some(spki)
        );

        // 2. Second connect: pin already known, still connects.
        HttpTransport::connect_with_pins(&url, None, Some(&policy)).unwrap();

        // 3. Strict mode with a pin present: fine. Strict against an UNKNOWN
        //    host (fresh pin file): refused with the typed error.
        let strict_known = crate::tls_pins::TlsClientPolicy {
            known_hosts: kh.clone(),
            pre_pin: None,
            strict: true,
            ca: None,
        };
        HttpTransport::connect_with_pins(&url, None, Some(&strict_known)).unwrap();
        let fresh = pins_dir.join("fresh_kh");
        let strict_unknown = crate::tls_pins::TlsClientPolicy {
            known_hosts: fresh.clone(),
            pre_pin: None,
            strict: true,
            ca: None,
        };
        match HttpTransport::connect_with_pins(&url, None, Some(&strict_unknown)) {
            Err(Error::TlsStrictUnknownHost(_)) => {}
            other => panic!("expected TlsStrictUnknownHost, got {other:?}"),
        }
        assert!(!fresh.exists(), "strict refusal must not write a pin");

        // 4. Pre-pin (SC_HTTPS_FINGERPRINT semantics): connects, never persists.
        let prepin_file = pins_dir.join("prepin_kh");
        let prepin = crate::tls_pins::TlsClientPolicy {
            known_hosts: prepin_file.clone(),
            pre_pin: Some(spki),
            strict: true,
            ca: None,
        };
        HttpTransport::connect_with_pins(&url, None, Some(&prepin)).unwrap();
        assert!(!prepin_file.exists(), "pre-pin must not persist");

        // 5. A WRONG stored pin hard-fails with recovery context.
        let bad = pins_dir.join("bad_kh");
        crate::tls_pins::record(&bad, &host, port, &[0x24u8; 32]).unwrap();
        let badpol = crate::tls_pins::TlsClientPolicy {
            known_hosts: bad.clone(),
            pre_pin: None,
            strict: false,
            ca: None,
        };
        match HttpTransport::connect_with_pins(&url, None, Some(&badpol)) {
            Err(Error::TlsPinMismatch {
                host: h,
                file,
                pinned,
                seen,
            }) => {
                assert!(h.contains(&host));
                assert!(file.contains("bad_kh"));
                assert!(pinned.starts_with("sha256:") && seen.starts_with("sha256:"));
                assert_eq!(seen, scl_tlsio::fingerprint_hex(&spki));
            }
            other => panic!("expected TlsPinMismatch, got {other:?}"),
        }

        std::fs::remove_dir_all(&pins_dir).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// CA validation replaces pinning (ADR-0054): a server the CA does not
    /// vouch for is refused, the pin file is neither created nor read, and an
    /// unusable CA bundle fails the connection instead of falling back to
    /// accept-new.
    #[test]
    fn a_ca_policy_never_touches_the_pin_file_and_fails_closed() {
        let root = tmp_repo("tls-ca-policy");
        let (addr, _spki) = spawn_tls_server(&root);
        let (host, port) = addr
            .rsplit_once(':')
            .map(|(h, p)| (h.to_string(), p.parse::<u16>().unwrap()))
            .unwrap();
        let url = ScHttpUrl {
            host,
            port,
            path: "/".into(),
            tls: true,
        };
        let dir = std::env::temp_dir().join(format!("scl-ca-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kh = dir.join("known_hosts");
        let policy = |ca| crate::tls_pins::TlsClientPolicy {
            known_hosts: kh.clone(),
            pre_pin: None,
            strict: false,
            ca: Some(ca),
        };

        // The server's own self-signed certificate is not a CA for the name
        // dialled (it covers `sc-serve`, not 127.0.0.1): refused.
        let own_cert = root.join(".sc/serve-tls/cert.pem");
        let as_ca = policy(crate::tls_pins::CaSource::File(own_cert));
        match HttpTransport::connect_with_pins(&url, None, Some(&as_ca)) {
            Err(Error::Tls(e)) => {
                assert!(e.to_string().contains("certificate validation"), "got {e}")
            }
            other => panic!(
                "expected a CA validation failure, got {:?}",
                other.map(|_| ())
            ),
        }
        assert!(!kh.exists(), "CA mode must not write a pin");

        // A missing or empty bundle fails closed, never falls back to TOFU.
        let missing = policy(crate::tls_pins::CaSource::File(dir.join("absent.pem")));
        assert!(matches!(
            HttpTransport::connect_with_pins(&url, None, Some(&missing)),
            Err(Error::Tls(_))
        ));
        std::fs::write(dir.join("empty.pem"), "").unwrap();
        let empty = policy(crate::tls_pins::CaSource::File(dir.join("empty.pem")));
        assert!(matches!(
            HttpTransport::connect_with_pins(&url, None, Some(&empty)),
            Err(Error::Tls(_))
        ));
        assert!(!kh.exists(), "still no pin written");

        // A policy that asks for both trust decisions is refused up front.
        let both = crate::tls_pins::TlsClientPolicy {
            known_hosts: kh.clone(),
            pre_pin: Some([0x11; 32]),
            strict: false,
            ca: Some(crate::tls_pins::CaSource::System),
        };
        assert!(matches!(
            HttpTransport::connect_with_pins(&url, None, Some(&both)),
            Err(Error::InvalidArgument(m)) if m.contains("cannot combine")
        ));
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Transport verbs work over TLS end to end (list_refs against the real
    /// server — the full clone/push/fetch acceptance rides the CLI test in
    /// Task 7).
    #[test]
    fn transport_verbs_over_tls() {
        let root = tmp_repo("tls-verbs");
        let (addr, spki) = spawn_tls_server(&root);
        let (host, port) = addr
            .rsplit_once(':')
            .map(|(h, p)| (h.to_string(), p.parse::<u16>().unwrap()))
            .unwrap();
        let url = ScHttpUrl {
            host,
            port,
            path: "/".into(),
            tls: true,
        };
        let policy = crate::tls_pins::TlsClientPolicy {
            known_hosts: std::env::temp_dir().join(format!("scl-verbs-kh-{}", std::process::id())),
            pre_pin: Some(spki),
            strict: false,
            ca: None,
        };
        let t = HttpTransport::connect_with_pins(&url, None, Some(&policy)).unwrap();
        // A fresh `tmp_repo` has no commits, so `list_refs()` is legitimately
        // empty (no branch file has been written yet) — assert on
        // `head_branch()` instead, which mirrors what the plaintext
        // `no_tokens_configured_no_auth_required` test above exercises right
        // after connect (a successful call, unborn branch and all).
        t.list_refs().unwrap();
        assert_eq!(t.head_branch().unwrap(), "main");
        let _ = std::fs::remove_file(&policy.known_hosts);
        std::fs::remove_dir_all(&root).unwrap();
    }

    // ── Task 5 (P36c): bucket-backed serve — the `store` parameter threads
    // through unchanged gates (`.sc` presence, tokens, read-only floor, TLS,
    // limits, timeouts) against `root` (the serve HOME), and only the final
    // hand-off routes to `serve_bucket_with_policy` instead of
    // `serve_with_policy`. The headline property: two disposable server
    // instances, each with its own HOME, serving the SAME bucket, see each
    // other's writes with no propagation delay (strict consistency — there
    // is no "eventually" for a bucket WAL). ──

    /// Seed a one-commit bucket WAL directly via `BucketTransport` — same
    /// shape as `bucket_transport::tests::push_via_trait_round_trips_into_a_fresh_bucket`
    /// and `wire::tests::bucket_stdio_serve_round_trips_refs_and_packs`'s
    /// seeding: a scratch repo mints the objects, then a raw
    /// `BucketTransport::open` pushes them in — never through an HTTP server.
    fn seed_bucket_history(store: &str, tag: &str, content: &[u8]) -> ObjectId {
        let root =
            std::env::temp_dir().join(format!("scl-http-bkseed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let repo = crate::repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("f.txt"), content).unwrap();
        let tip = repo.commit("t", "c").unwrap();
        let store_arc = repo.vfs().store();
        let mut objstore = store_arc.lock().unwrap();
        let ids = crate::reachable::reachable_objects(&mut *objstore, &[tip]).unwrap();
        let objects: Vec<(ObjectId, Vec<u8>)> = ids
            .iter()
            .map(|id| (*id, objstore.get(id).unwrap().encode()))
            .collect();
        drop(objstore);
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();

        let t = crate::bucket_transport::BucketTransport::open(store).unwrap();
        let (pack, _idx) = scl_core::pack::build_pack(&objects).unwrap();
        t.put_pack(&mut std::io::Cursor::new(pack)).unwrap();
        t.update_ref("main", &tip, None).unwrap();
        tip
    }

    /// Spawn a `serve_http_listener` whose `root` is a plain sc repo used
    /// only as the serve HOME (`.sc` presence gate, tokens) while every
    /// object read/write routes to `store` instead.
    fn spawn_bucket_http_server_policy(
        home: std::path::PathBuf,
        store: String,
        read_only: bool,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            serve_http_listener(
                listener,
                &home,
                read_only,
                false,
                ServeLimits::default(),
                None,
                Some(store),
            )
            .unwrap();
        });
        port
    }

    fn spawn_bucket_http_server(home: std::path::PathBuf, store: String) -> u16 {
        spawn_bucket_http_server_policy(home, store, false)
    }

    /// Two disposable server instances (`home_a`, `home_b`), each with its
    /// own serve HOME, both serving the SAME bucket: a push landed through
    /// instance A is visible through instance B on the very next connection
    /// — no coordinator, no replication lag, no "eventually" (ADR-0046's
    /// strict-consistency contract, now exercised end to end through the
    /// HTTP server rather than just `BucketTransport`/`wire::serve_bucket_with_policy`).
    #[test]
    fn two_disposable_instances_serve_one_bucket_with_strict_consistency() {
        let pid = std::process::id();
        let broot = std::env::temp_dir().join(format!("scl-http-bstore-{pid}"));
        let home_a = tmp_repo("bstore-home-a"); // existing helper — an sc repo as serve home
        let home_b = tmp_repo("bstore-home-b");
        let _ = std::fs::remove_dir_all(&broot);
        let store = format!("sc+wal://{}", broot.display());

        // seed the bucket with one commit on "main"
        let tip1 = seed_bucket_history(&store, "seed", b"first commit");

        let port_a = spawn_bucket_http_server(home_a.clone(), store.clone());
        let port_b = spawn_bucket_http_server(home_b.clone(), store.clone());

        // clone through instance A
        let dst = std::env::temp_dir().join(format!("scl-http-bstore-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&dst);
        let dst_repo =
            crate::repo::Repo::clone_url(&format!("sc+http://127.0.0.1:{port_a}/x"), &dst).unwrap();
        assert_eq!(dst_repo.head_tip().unwrap(), Some(tip1));

        // push through instance A…
        std::fs::write(dst.join("f2.txt"), b"instance hop").unwrap();
        let tip2 = dst_repo.commit("t", "c2").unwrap();
        dst_repo.push("origin").unwrap();
        drop(dst_repo);

        // …and observe it through instance B with no propagation delay:
        // strict consistency — "there is no eventually" (spec).
        let dst2 = std::env::temp_dir().join(format!("scl-http-bstore-dst2-{pid}"));
        let _ = std::fs::remove_dir_all(&dst2);
        let d2 = crate::repo::Repo::clone_url(&format!("sc+http://127.0.0.1:{port_b}/x"), &dst2)
            .unwrap();
        assert_eq!(d2.head_tip().unwrap(), Some(tip2));
        drop(d2);

        for p in [&broot, &home_a, &home_b, &dst, &dst2] {
            std::fs::remove_dir_all(p).unwrap();
        }
    }

    /// The read-only floor (`server_read_only || token_read_only`) holds in
    /// store mode exactly as it does for a local repo — mirrors
    /// `server_read_only_floors_rw_token` (:1719), but the write attempt
    /// goes through `Repo::push` against a bucket-backed server instead of a
    /// raw `Transport::put_object` call: a push must fail with the wire
    /// `ReadOnly` error while a plain clone still succeeds.
    #[test]
    fn read_only_floor_holds_in_store_mode() {
        let pid = std::process::id();
        let broot = std::env::temp_dir().join(format!("scl-http-bstore-ro-{pid}"));
        let home = tmp_repo("bstore-home-ro");
        let _ = std::fs::remove_dir_all(&broot);
        let store = format!("sc+wal://{}", broot.display());
        let tip1 = seed_bucket_history(&store, "seed-ro", b"read-only seed");

        let port = spawn_bucket_http_server_policy(home.clone(), store.clone(), true);

        // clone still works under the read-only floor.
        let dst = std::env::temp_dir().join(format!("scl-http-bstore-ro-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&dst);
        let dst_repo =
            crate::repo::Repo::clone_url(&format!("sc+http://127.0.0.1:{port}/x"), &dst).unwrap();
        assert_eq!(dst_repo.head_tip().unwrap(), Some(tip1));

        // a push is rejected with the wire ReadOnly error.
        std::fs::write(dst.join("blocked.txt"), b"should never land").unwrap();
        dst_repo.commit("t", "blocked commit").unwrap();
        let err = dst_repo.push("origin").unwrap_err();
        assert!(matches!(err, Error::ReadOnly), "{err:?}");
        drop(dst_repo);

        for p in [&broot, &home, &dst] {
            std::fs::remove_dir_all(p).unwrap();
        }
    }
}
