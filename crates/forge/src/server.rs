//! The HTTP listener: hyper (http1) over tokio. Bounded body, header-read
//! timeout and connection cap here; routing, SQLite and Argon2 run on blocking
//! threads in `routes::dispatch`.

use crate::cgi::{self, RespBody};
use crate::http::{Req, Resp};
use crate::limits::Proxies;
use crate::routes::{dispatch, App};
use crate::transport;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// `Server:` header value: the server's own identity (`/version` answers
/// Gitea's number because clients sniff it).
const SERVER: &str = concat!("sc-forge/", env!("CARGO_PKG_VERSION"));

/// Listener limits.
#[derive(Clone)]
pub struct Limits {
    pub max_body: usize,
    pub max_connections: usize,
    pub header_timeout: Duration,
    /// Time allowed to receive a request body once its headers arrived.
    pub body_timeout: Duration,
    /// Idle time before TCP keepalive probes a connection's peer. A client that vanished without
    /// a close the server received (a dead host, a dropped NAT entry, and on macOS loopback in
    /// tests, #316) is then noticed by the probes instead of only at the transport idle timeout.
    pub tcp_keepalive: Duration,
    /// Time a client may take nothing of a response that is waiting for it.
    pub write_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_body: 1 << 20,
            max_connections: 512,
            header_timeout: Duration::from_secs(10),
            body_timeout: Duration::from_secs(30),
            tcp_keepalive: Duration::from_secs(15),
            write_timeout: Duration::from_secs(120),
        }
    }
}

/// Refuse to bind a non-loopback address in plaintext unless the operator said
/// so: tokens and passwords cross this socket.
pub fn bind_gate(
    addr: &SocketAddr,
    behind_proxy: bool,
    allow_plaintext: bool,
) -> Result<(), String> {
    if addr.ip().is_loopback() || behind_proxy || allow_plaintext {
        return Ok(());
    }
    Err(format!(
        "refusing to listen on {addr}: it is not loopback and this server speaks plaintext HTTP; \
         put it behind a TLS proxy and pass --behind-proxy, or pass --allow-plaintext"
    ))
}

/// Answer one request and write its access-log line: method, path without the query (a query may
/// carry anything), status, time to the response head (a git transfer streams after that), and the
/// client address. Never a header or a body. Successful health probes are not logged.
async fn handle(
    app: Arc<App>,
    limits: Limits,
    peer: IpAddr,
    req: Request<Incoming>,
) -> Result<Response<RespBody>, std::convert::Infallible> {
    let started = std::time::Instant::now();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    // Resolved once, from every forwarded-for field in order and as raw bytes, and reused for the
    // limiter and the access log: a malformed or repeated field must not change who they see.
    let source = match app.proxies.header.as_deref() {
        Some(h) => {
            let values: Vec<&[u8]> = req
                .headers()
                .get_all(h)
                .iter()
                .map(|v| v.as_bytes())
                .collect();
            app.proxies.resolve_values(peer, &values)
        }
        None => peer,
    };
    let resp = handle_request(app, limits, source, req).await;
    if let Ok(r) = &resp {
        let status = r.status().as_u16();
        if !(status == 200 && matches!(path.as_str(), "/healthz" | "/api/healthz")) {
            crate::log::emit(
                if status >= 500 { "ERROR" } else { "INFO" },
                "request",
                Some(serde_json::json!({
                    "method": method,
                    "path": path,
                    "status": status,
                    "ms": started.elapsed().as_millis() as u64,
                    "source": source.to_string(),
                })),
            );
        }
    }
    resp
}

async fn handle_request(
    app: Arc<App>,
    limits: Limits,
    source: IpAddr,
    req: Request<Incoming>,
) -> Result<Response<RespBody>, std::convert::Infallible> {
    let (parts, body) = req.into_parts();
    let headers = parts
        .headers
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
        .collect::<std::collections::HashMap<_, _>>();
    // Git transport paths stream their body: route them before the bounded read below.
    match transport::parse(parts.uri.path()) {
        transport::Route::NotGit => {}
        transport::Route::Unknown => return Ok(cgi::answer(transport::not_found())),
        transport::Route::Git(g) => {
            let r = Req {
                method: parts.method.as_str().to_string(),
                path: parts.uri.path().to_string(),
                query: parts.uri.query().unwrap_or("").to_string(),
                headers,
                body: Vec::new(),
                source,
            };
            return Ok(cgi::handle(app, r, body, g).await);
        }
    }
    let body = match tokio::time::timeout(
        limits.body_timeout,
        Limited::new(body, limits.max_body).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes().to_vec(),
        Ok(Err(_)) => {
            return Ok(to_response(crate::http::error(
                &app.base,
                413,
                "request body too large",
            )))
        }
        Err(_) => {
            return Ok(to_response(crate::http::error(
                &app.base,
                408,
                "request body timed out",
            )))
        }
    };
    let r = Req {
        method: parts.method.as_str().to_string(),
        path: parts.uri.path().to_string(),
        query: parts.uri.query().unwrap_or("").to_string(),
        headers,
        body,
        source,
    };
    // Subscribe before reading so a commit between the query and sleep cannot be missed.
    let mut changes = (r.param("wait") == Some("1")).then(|| app.changes.subscribe());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let r = Arc::new(r);
    let resp = loop {
        let (shared, req) = (app.clone(), r.clone());
        let Ok(response) = tokio::task::spawn_blocking(move || dispatch(&shared, &req)).await
        else {
            return Ok(to_response(crate::http::error(
                &app.base,
                500,
                "internal server error",
            )));
        };
        let Some(rx) = &mut changes else {
            break response;
        };
        let Some(repo) = response.wait_repo else {
            break response;
        };
        if tokio::time::Instant::now() >= deadline {
            break response;
        }
        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Ok(id)) if repo != id => continue,
                Err(_) => return Ok(to_response(response)),
                _ => break,
            }
        }
        // Re-run authentication and repository access after every wakeup.
    };
    if !resp.delay.is_zero() {
        tokio::time::sleep(resp.delay).await;
    }
    Ok(to_response(resp))
}

fn to_response(r: Resp) -> Response<RespBody> {
    let mut b = Response::builder()
        .status(r.status)
        .header("server", SERVER);
    for (k, v) in r.headers {
        b = b.header(k, v);
    }
    // A header value hyper refuses must not panic the connection task: answer 500.
    let body = match r.hold {
        Some(hold) => Held {
            inner: Full::new(Bytes::from(r.body)),
            _hold: hold,
        }
        .map_err(|e| match e {})
        .boxed(),
        None => full(Bytes::from(r.body)),
    };
    b.body(body).unwrap_or_else(|_| {
        let mut e = Response::new(full(Bytes::from_static(
            b"{\"message\":\"internal server error\"}",
        )));
        *e.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
        e
    })
}

/// A buffered body that keeps `_hold` alive until hyper drops it.
struct Held {
    inner: Full<Bytes>,
    _hold: Box<dyn std::any::Any + Send + Sync>,
}

impl hyper::body::Body for Held {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        std::pin::Pin::new(&mut self.inner).poll_frame(cx)
    }

    // Never true, or hyper drops the body and `_hold` once the bytes are queued,
    // before the client has read them.
    fn is_end_stream(&self) -> bool {
        false
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

fn full(b: Bytes) -> RespBody {
    Full::new(b).map_err(|e| match e {}).boxed()
}

/// Parse and normalize `--public-url`: `http(s)://host[:port][/path]` with a real host,
/// no user-info, no query or fragment. Returns the normalized base (percent-encoded,
/// no trailing slash) that every URL in a body or `Link` header is built from, so a
/// raw space or angle bracket in the path can never reach a header.
pub fn validate_public_url(input: &str) -> Result<String, String> {
    let bad = |why: &str| format!("--public-url {input:?} is not usable: {why}");
    // WHATWG parsing forgives extra or backward slashes (`http:///x` becomes host `x`);
    // an operator typing that made a mistake, so require the literal `scheme://host` shape.
    let after = input
        .strip_prefix("http://")
        .or_else(|| input.strip_prefix("https://"));
    if after.is_none_or(|r| r.starts_with(['/', '\\'])) {
        return Err(bad(
            "it must start with http:// or https:// followed by a host",
        ));
    }
    // `http://@host` parses as an empty user name; any `@` before the path is user-info.
    let authority = after
        .and_then(|r| r.split(['/', '?', '#']).next())
        .unwrap_or("");
    if authority.contains('@') {
        return Err(bad("it must not contain user-info"));
    }
    if authority.ends_with(':') {
        return Err(bad("the port after ':' is empty"));
    }
    let url = url::Url::parse(input).map_err(|e| bad(&e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(bad("the scheme must be http or https"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("it must not contain user-info"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(bad("it must not contain a query or fragment"));
    }
    match url.host() {
        Some(url::Host::Domain(d)) => {
            // WHATWG parsing tolerates empty labels and edge hyphens; a base URL should not.
            if d.split('.')
                .any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-'))
            {
                return Err(bad("the host has an empty or hyphen-edged label"));
            }
        }
        Some(_) => {}
        None => return Err(bad("it has no host")),
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// A connection that fails when a write waits longer than `limit` for the client.
/// hyper has no such deadline, so a client that stops reading would hold the
/// response and its connection slot forever.
struct WriteDeadline {
    stream: TcpStream,
    limit: Duration,
    waiting: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl WriteDeadline {
    fn new(stream: TcpStream, limit: Duration) -> Self {
        WriteDeadline {
            stream,
            limit,
            waiting: None,
        }
    }

    fn check(
        &mut self,
        cx: &mut Context<'_>,
        wrote: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if wrote.is_ready() {
            self.waiting = None;
            return wrote;
        }
        let limit = self.limit;
        let timer = self
            .waiting
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        timer
            .as_mut()
            .poll(cx)
            .map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for WriteDeadline {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for WriteDeadline {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let wrote = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.check(cx, wrote)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let wrote = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.check(cx, wrote)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Serve until `shutdown` resolves, then wait up to `drain` for in-flight
/// connections. A connection beyond `max_connections` is closed at accept.
pub async fn serve(
    listener: TcpListener,
    app: Arc<App>,
    limits: Limits,
    shutdown: impl std::future::Future<Output = ()>,
    drain: Duration,
) {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let mut conns = JoinSet::new();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                // Best effort: without probes a vanished peer still ends at the idle timeout.
                let keepalive = socket2::TcpKeepalive::new().with_time(limits.tcp_keepalive);
                if let Err(e) = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive) {
                    crate::log::warning!("could not enable TCP keepalive: {e}");
                }
                let (app, limits) = (app.clone(), limits.clone());
                let header_timeout = limits.header_timeout;
                let write_timeout = limits.write_timeout;
                let mut stop = stop_rx.clone();
                conns.spawn(async move {
                    let svc = service_fn(move |req| handle(app.clone(), limits.clone(), peer.ip(), req));
                    let mut http = hyper::server::conn::http1::Builder::new();
                    http.timer(TokioTimer::new()).header_read_timeout(header_timeout);
                    let conn = http.serve_connection(TokioIo::new(WriteDeadline::new(stream, write_timeout)), svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = stop.changed() => {
                            // Finish the request in flight, close an idle keep-alive at once.
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                    drop(permit);
                });
            }
        }
    }
    // No new connection from here on: the listening socket closes now, not when the drain ends.
    drop(listener);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(drain, async { while conns.join_next().await.is_some() {} }).await;
    // Whatever git is still running at the deadline ends now; wait for the children to be reaped.
    let registry = app.life.registry.clone();
    registry.cancel_all();
    let _ =
        tokio::task::spawn_blocking(move || registry.wait_all_idle(Duration::from_secs(10))).await;
}

/// Build the shared state from CLI inputs.
pub fn make_app(
    data_dir: std::path::PathBuf,
    public_url: &str,
    proxies: Proxies,
    argon_slots: usize,
    life: crate::lifecycle::Lifecycle,
) -> Arc<App> {
    Arc::new(App::new(data_dir, public_url, proxies, argon_slots, life))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_url_is_parsed_and_normalized() {
        for ok in [
            "http://127.0.0.1:3000",
            "https://git.example.com/forge",
            "http://[::1]:3000",
            "http://[2001:db8::1]/forge",
            "http://localhost",
        ] {
            assert!(validate_public_url(ok).is_ok(), "{ok}");
        }
        assert_eq!(
            validate_public_url("https://git.example.com/forge/").unwrap(),
            "https://git.example.com/forge"
        );
        assert_eq!(
            validate_public_url("http://h/a b<c>").unwrap(),
            "http://h/a%20b%3Cc%3E",
            "raw characters are encoded, not passed through"
        );
        assert_eq!(validate_public_url("http://h").unwrap(), "http://h");
        assert_eq!(
            validate_public_url("http://exämple.com").unwrap(),
            "http://xn--exmple-cua.com",
            "unicode hosts become their ASCII form"
        );
        for bad in [
            "",
            "ftp://x",
            "http://",
            "http:///forge",
            "http://:3000",
            "http://@host",
            "http://user@/forge",
            "http://user:pw@example.com",
            "http://[]/forge",
            "http://[::1/forge",
            "http://host:",
            "http://host:abc",
            "http://host:70000",
            "http://host:65536",
            "http://h?x",
            "http://h/p#f",
            "http://h#f",
            "http://api..example.com",
            "http://api.-example.com",
            "http://-a.example.com",
            "http://a-.example.com",
            "http://ex ample",
            "http://x\r\nSet-Cookie: a",
        ] {
            assert!(validate_public_url(bad).is_err(), "{bad:?}");
        }
        assert!(validate_public_url("http://host:65535").is_ok());
    }
}
