//! In-process mock HTTP server for tests.
//!
//! Provides a fluent `TestServer` builder with
//! configurable per-route behaviours:
//! immediate responses, delays, mid-body stalls, connection drops, and redirect variants.
//! Hit counts per path are tracked so coalescing and retry logic can be asserted.
//!
//! # Example
//! ```ignore
//! let server = TestServer::new()
//!     .route("/ok",   RouteConfig::ok(b"hello"))
//!     .route("/slow", RouteConfig::stall_mid_body(0, Duration::from_secs(5)))
//!     .route("/drop", RouteConfig::drop_mid_body(64, 4096))
//!     .start().await;
//!
//! let url = server.url("/ok");
//! assert_eq!(server.hit_count("/ok"), 0);
//! // … make request …
//! assert_eq!(server.hit_count("/ok"), 1);
//! ```

// This is a test utility: panicking on setup failure is the desired behavior, and the crate-wide
// unwrap/expect/panic denial only exempts cfg(test), not the `test-support` feature build.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::net::events::NetEvent;
use crate::net::observer::NetObserver;
use crate::net::types::BlockReason;
use dashmap::DashMap;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use url::Url;

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        407 => "Proxy Authentication Required",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

/// Behaviour for a single route.
#[derive(Clone)]
pub enum RouteConfig {
    /// Respond with 200 and `body` immediately.
    Ok(Vec<u8>),
    /// Respond with 200, `body`, and extra `(name, value)` response headers.
    OkWithHeaders(Vec<(String, String)>, Vec<u8>),
    /// Respond with `code` and `body` immediately.
    Status(u16, Vec<u8>),
    /// Respond with `code` and `headers` to the first `failures` requests, then 200 + `body`.
    StatusThenOk {
        /// Status of the failing responses
        code: u16,
        /// Extra response headers on the failing responses, e.g. `Retry-After`
        headers: Vec<(String, String)>,
        /// How many requests fail before one succeeds
        failures: usize,
        /// Body of the successful response
        body: Vec<u8>,
    },
    /// Wait `delay` before sending 200 + `body` (simulates a slow server).
    Delay(Duration, Vec<u8>),
    /// Send headers and `initial` body bytes immediately, then stall for `stall` before
    /// closing. Use to trigger read-idle-timeout errors.
    StallMidBody {
        /// Number of body bytes to send before stalling
        initial: usize,
        /// How long to stall before closing the connection
        stall: Duration,
    },
    /// Declare `total` bytes in Content-Length but only send `prefix` bytes then drop the
    /// connection. Use to trigger unexpected-EOF / IO errors.
    DropMidBody {
        /// Number of body bytes actually sent
        prefix: usize,
        /// Byte count declared in the Content-Length header
        total: usize,
    },
    /// 302 redirect to another `path` on this server.
    RedirectTo(String),
    /// 302 redirect to `path` on this server with `user:password@` in front of the host.
    RedirectToWithCredentials {
        /// The `user:password` part
        userinfo: String,
        /// Path to redirect to
        path: String,
    },
    /// Wait `delay`, then 302 redirect to another `path` on this server. Use to exercise the
    /// redirect chain deadline.
    RedirectWithDelay {
        /// Path to redirect to
        target: String,
        /// Sleep before responding
        delay: Duration,
    },
    /// 307 redirect to another `path` on this server. Unlike the 302 variants, the client
    /// must preserve the method and replay the request body.
    Redirect307(String),
    /// 302 redirect to a verbatim absolute URL, which may point off this server.
    /// Use to exercise cross-origin and cross-scheme redirect handling.
    RedirectAbsolute(String),
    /// Like [`RedirectAbsolute`](Self::RedirectAbsolute), with extra `(name, value)` response
    /// headers on the 302 — e.g. the `Access-Control-Allow-Origin` a CORS-checked redirect hop
    /// needs.
    RedirectAbsoluteWithHeaders {
        /// Extra response headers on the 302
        headers: Vec<(String, String)>,
        /// Verbatim absolute redirect target
        target: String,
    },
    /// CORS-aware route: answers an `OPTIONS` preflight with 204 plus the configured grant
    /// headers, and any other method with 200, `body`, and the allow-origin/credentials
    /// headers. Preflight hits are counted separately — see
    /// [`TestServerHandle::hit_count`].
    Cors(CorsRouteOptions),
    /// 302 redirect to the same path on every request — creates an infinite redirect loop.
    RedirectSelf,
    /// 302 without a Location header (malformed redirect).
    NoLocationRedirect,
    /// 302 redirect to `target` that also carries a `Set-Cookie: cookie` header.
    /// Use to verify that cookies set on intermediate redirect hops reach the jar.
    RedirectWithCookie {
        /// Path to redirect to
        target: String,
        /// Value sent in the `Set-Cookie` header
        cookie: String,
    },
    /// Respond 200 with the request's `Cookie` header value as the body (empty if absent).
    /// Use to verify which cookies a request actually carried.
    EchoCookieHeader,
    /// Respond 200 with the request's `Referer` header value as the body, or the literal
    /// `<absent>` when there is no such header — so a missing header is distinguishable from a
    /// present but empty one. Use to verify what referrer a request actually carried.
    EchoRefererHeader,
    /// Respond 200 with the value of the named request header as the body, or the literal
    /// `<absent>` when the request carried no such header. The name is matched
    /// case-insensitively. Use to verify any header a request actually carried.
    EchoRequestHeader(String),
    /// Respond 200 with every request header line as the body, one `name: value` per line,
    /// exactly as they arrived. Use to verify the *whole* header set a request carried, which
    /// is the only way to catch a header the HTTP client added on its own.
    EchoRequestHeaders,
    /// 302 redirect to `target` that also carries a `Referrer-Policy: policy` header.
    /// Use to verify a policy change applied mid-redirect-chain.
    RedirectWithReferrerPolicy {
        /// Path to redirect to
        target: String,
        /// Value sent in the `Referrer-Policy` header
        policy: String,
    },
    /// Accept the TCP connection but never send any data.
    /// Use to trigger `req_timeout` (the client's request timeout).
    HangAfterConnect,
    /// HTTP/1.1 chunked transfer encoding with the given chunks.
    /// Use to test that the body is correctly assembled across multiple chunks.
    Chunked(Vec<Vec<u8>>),
    /// Like `Chunked`, but sleeps `delay` before each chunk: headers arrive immediately, the
    /// body dribbles in. Use when a test must subscribe to a stream before the body completes.
    ChunkedWithDelay {
        /// Body chunks to send, in order
        chunks: Vec<Vec<u8>>,
        /// Sleep before each chunk
        delay: Duration,
    },
    /// Gzip-compress `body` and respond with `Content-Encoding: gzip`.
    /// Use to verify that `auto_decode: true` decompresses and `auto_decode: false` returns raw bytes.
    GzipOk(Vec<u8>),
    /// Read `Content-Length` bytes from the request body and echo them back as a 200 response.
    /// Use to verify that POST/PUT bodies are transmitted correctly.
    EchoBody,
    /// Cacheable route: answers 200 with the configured validators and cache directives, and
    /// `304` when the request's `If-None-Match` or `If-Modified-Since` matches them. Every
    /// request counts as a hit on the path, so a test can tell a stored response from a fresh
    /// one by the hit count alone.
    Cacheable(CacheRouteOptions),
    /// Demand credentials: answer with `401` (or `407` when `proxy` is set) plus the configured
    /// challenge header until a request arrives whose `Authorization` (`Proxy-Authorization`)
    /// value is exactly `expect`, then answer 200 with `body`. An `expect` no client sends keeps
    /// challenging, for testing the retry cap. Every attempt counts as a hit on the path.
    RequireAuth {
        /// Challenge the origin server (`401`/`WWW-Authenticate`) or a proxy
        /// (`407`/`Proxy-Authenticate`)
        proxy: bool,
        /// Value of the challenge header, e.g. `Basic realm="Secure Area"`
        challenge: String,
        /// Credentials header value that unlocks the route, e.g. `Basic dTpw`
        expect: String,
        /// Body of the successful response
        body: Vec<u8>,
    },
}

/// What a [`RouteConfig::Cacheable`] route sends. The defaults describe a response no cache may
/// keep: no directives, no validators, and a fixed body.
#[derive(Clone, Debug, Default)]
pub struct CacheRouteOptions {
    /// `Cache-Control` on the response, when set.
    pub cache_control: Option<String>,
    /// `ETag` on the response, and the value `If-None-Match` is compared against.
    pub etag: Option<String>,
    /// `Last-Modified` on the response, and the value `If-Modified-Since` is compared against.
    pub last_modified: Option<String>,
    /// `Vary` on the response, when set.
    pub vary: Option<String>,
    /// Extra `(name, value)` response headers.
    pub extra_headers: Vec<(String, String)>,
    /// Body of the 200 response.
    pub body: Vec<u8>,
    /// Replace `body` with `hit-<n>`, `n` counting this route's requests from 1. Use to tell
    /// which response a caller ended up with.
    pub counting_body: bool,
    /// Wait this long before answering, when set.
    pub delay: Option<std::time::Duration>,
}

impl CacheRouteOptions {
    /// Response with `Cache-Control: max-age=<seconds>` and nothing else.
    pub fn max_age(seconds: u64, body: impl Into<Vec<u8>>) -> Self {
        Self {
            cache_control: Some(format!("max-age={seconds}")),
            body: body.into(),
            ..Self::default()
        }
    }

    /// Add an `ETag`, which also makes the route answer a matching `If-None-Match` with `304`.
    #[must_use]
    pub fn with_etag(mut self, etag: impl Into<String>) -> Self {
        self.etag = Some(etag.into());
        self
    }

    /// Add a `Last-Modified`, which also makes the route answer a matching `If-Modified-Since`
    /// with `304`.
    #[must_use]
    pub fn with_last_modified(mut self, value: impl Into<String>) -> Self {
        self.last_modified = Some(value.into());
        self
    }

    /// Add a `Vary`.
    #[must_use]
    pub fn with_vary(mut self, value: impl Into<String>) -> Self {
        self.vary = Some(value.into());
        self
    }

    /// Replace `Cache-Control` with another directive set.
    #[must_use]
    pub fn with_cache_control(mut self, value: impl Into<String>) -> Self {
        self.cache_control = Some(value.into());
        self
    }

    /// Number the body per request: `hit-1`, `hit-2`, ...
    #[must_use]
    pub fn counting(mut self) -> Self {
        self.counting_body = true;
        self
    }

    /// Answer every request after `delay`.
    #[must_use]
    pub fn delayed(mut self, delay: std::time::Duration) -> Self {
        self.delay = Some(delay);
        self
    }
}

/// What a [`RouteConfig::Cors`] route sends. The defaults describe the most permissive
/// credential-less server: `Access-Control-Allow-Origin: *`, everything else absent.
#[derive(Clone, Debug)]
pub struct CorsRouteOptions {
    /// `Access-Control-Allow-Origin` on both the preflight and the actual response.
    pub allow_origin: String,
    /// `Access-Control-Allow-Methods` on the preflight response, when set.
    pub allow_methods: Option<String>,
    /// `Access-Control-Allow-Headers` on the preflight response, when set.
    pub allow_headers: Option<String>,
    /// Send `Access-Control-Allow-Credentials: true` on both responses.
    pub allow_credentials: bool,
    /// `Access-Control-Max-Age` on the preflight response, when set.
    pub max_age: Option<u64>,
    /// `Access-Control-Expose-Headers` on the actual response, when set.
    pub expose_headers: Option<String>,
    /// Extra `(name, value)` headers on the actual response.
    pub extra_headers: Vec<(String, String)>,
    /// Body of the actual (non-`OPTIONS`) response.
    pub body: Vec<u8>,
}

impl Default for CorsRouteOptions {
    fn default() -> Self {
        Self {
            allow_origin: "*".to_string(),
            allow_methods: None,
            allow_headers: None,
            allow_credentials: false,
            max_age: None,
            expose_headers: None,
            extra_headers: Vec::new(),
            body: b"cors ok".to_vec(),
        }
    }
}

impl RouteConfig {
    /// Shorthand for [`RouteConfig::Ok`]
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self::Ok(body.into())
    }
    /// Shorthand for [`RouteConfig::Cors`]
    pub fn cors(options: CorsRouteOptions) -> Self {
        Self::Cors(options)
    }
    /// Shorthand for [`RouteConfig::RedirectAbsoluteWithHeaders`]
    pub fn redirect_absolute_with_headers(
        headers: &[(&str, &str)],
        target: impl Into<String>,
    ) -> Self {
        Self::RedirectAbsoluteWithHeaders {
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            target: target.into(),
        }
    }
    /// Shorthand for [`RouteConfig::OkWithHeaders`]
    pub fn ok_with_headers(headers: &[(&str, &str)], body: impl Into<Vec<u8>>) -> Self {
        Self::OkWithHeaders(
            headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body.into(),
        )
    }
    /// Shorthand for [`RouteConfig::Status`]
    pub fn status(code: u16, body: impl Into<Vec<u8>>) -> Self {
        Self::Status(code, body.into())
    }
    /// Shorthand for [`RouteConfig::StatusThenOk`] without extra headers
    pub fn status_then_ok(code: u16, failures: usize, body: impl Into<Vec<u8>>) -> Self {
        Self::StatusThenOk {
            code,
            headers: Vec::new(),
            failures,
            body: body.into(),
        }
    }
    /// Shorthand for [`RouteConfig::Delay`]
    pub fn delay(d: Duration, body: impl Into<Vec<u8>>) -> Self {
        Self::Delay(d, body.into())
    }
    /// Shorthand for [`RouteConfig::StallMidBody`]
    pub fn stall_mid_body(initial: usize, stall: Duration) -> Self {
        Self::StallMidBody { initial, stall }
    }
    /// Shorthand for [`RouteConfig::DropMidBody`]
    pub fn drop_mid_body(prefix: usize, total: usize) -> Self {
        Self::DropMidBody { prefix, total }
    }
    /// Shorthand for [`RouteConfig::RedirectTo`]
    pub fn redirect_to(path: impl Into<String>) -> Self {
        Self::RedirectTo(path.into())
    }
    /// Shorthand for [`RouteConfig::RedirectToWithCredentials`]
    pub fn redirect_to_with_credentials(
        userinfo: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self::RedirectToWithCredentials {
            userinfo: userinfo.into(),
            path: path.into(),
        }
    }
    /// Shorthand for [`RouteConfig::RedirectWithDelay`]
    pub fn redirect_with_delay(path: impl Into<String>, delay: Duration) -> Self {
        Self::RedirectWithDelay {
            target: path.into(),
            delay,
        }
    }
    /// Shorthand for [`RouteConfig::Redirect307`]
    pub fn redirect_307(path: impl Into<String>) -> Self {
        Self::Redirect307(path.into())
    }
    /// Shorthand for [`RouteConfig::RedirectAbsolute`]
    pub fn redirect_absolute(target: impl Into<String>) -> Self {
        Self::RedirectAbsolute(target.into())
    }
    /// Shorthand for [`RouteConfig::GzipOk`]
    pub fn gzip_ok(body: impl Into<Vec<u8>>) -> Self {
        Self::GzipOk(body.into())
    }
    /// Shorthand for a [`RouteConfig::Cacheable`] with `Cache-Control: max-age=<seconds>`.
    pub fn cacheable(seconds: u64, body: impl Into<Vec<u8>>) -> Self {
        Self::Cacheable(CacheRouteOptions::max_age(seconds, body))
    }
    /// Shorthand for [`RouteConfig::EchoBody`]
    pub fn echo_body() -> Self {
        Self::EchoBody
    }
    /// Shorthand for a [`RouteConfig::RequireAuth`] challenging as the origin server.
    pub fn require_auth(
        challenge: impl Into<String>,
        expect: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self::RequireAuth {
            proxy: false,
            challenge: challenge.into(),
            expect: expect.into(),
            body: body.into(),
        }
    }
    /// Shorthand for a [`RouteConfig::RequireAuth`] challenging as a proxy.
    pub fn require_proxy_auth(
        challenge: impl Into<String>,
        expect: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self::RequireAuth {
            proxy: true,
            challenge: challenge.into(),
            expect: expect.into(),
            body: body.into(),
        }
    }
    /// Shorthand for [`RouteConfig::RedirectSelf`]
    pub fn redirect_self() -> Self {
        Self::RedirectSelf
    }
    /// Shorthand for [`RouteConfig::NoLocationRedirect`]
    pub fn no_location_redirect() -> Self {
        Self::NoLocationRedirect
    }
    /// Shorthand for [`RouteConfig::RedirectWithCookie`]
    pub fn redirect_with_cookie(target: impl Into<String>, cookie: impl Into<String>) -> Self {
        Self::RedirectWithCookie {
            target: target.into(),
            cookie: cookie.into(),
        }
    }
    /// Shorthand for [`RouteConfig::EchoCookieHeader`]
    pub fn echo_cookie_header() -> Self {
        Self::EchoCookieHeader
    }
    /// Shorthand for [`RouteConfig::EchoRefererHeader`]
    pub fn echo_referer_header() -> Self {
        Self::EchoRefererHeader
    }
    /// Shorthand for [`RouteConfig::EchoRequestHeader`]
    pub fn echo_request_header(name: impl Into<String>) -> Self {
        Self::EchoRequestHeader(name.into())
    }
    /// Shorthand for [`RouteConfig::EchoRequestHeaders`]
    pub fn echo_request_headers() -> Self {
        Self::EchoRequestHeaders
    }
    /// Shorthand for [`RouteConfig::RedirectWithReferrerPolicy`]
    pub fn redirect_with_referrer_policy(
        target: impl Into<String>,
        policy: impl Into<String>,
    ) -> Self {
        Self::RedirectWithReferrerPolicy {
            target: target.into(),
            policy: policy.into(),
        }
    }
    /// Shorthand for [`RouteConfig::HangAfterConnect`]
    pub fn hang_after_connect() -> Self {
        Self::HangAfterConnect
    }
    /// Shorthand for [`RouteConfig::Chunked`]
    pub fn chunked(chunks: Vec<&[u8]>) -> Self {
        Self::Chunked(chunks.into_iter().map(|c| c.to_vec()).collect())
    }
    /// Shorthand for [`RouteConfig::ChunkedWithDelay`]
    pub fn chunked_with_delay(chunks: Vec<&[u8]>, delay: Duration) -> Self {
        Self::ChunkedWithDelay {
            chunks: chunks.into_iter().map(|c| c.to_vec()).collect(),
            delay,
        }
    }
}

async fn send_response<S: AsyncWrite + Unpin>(stream: &mut S, code: u16, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        code,
        reason(code),
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes()).await;
    let _ = stream.write_all(body).await;
}

/// Reads one request and returns its head and the body its `Content-Length` declares. Closing with
/// a part unread resets the connection, and on some platforms the client then loses the response.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> (Vec<u8>, Vec<u8>) {
    let mut buf = Vec::with_capacity(4096);
    let head_len = loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        if stream.read_buf(&mut buf).await.unwrap_or(0) == 0 {
            return (buf, Vec::new());
        }
    };
    let mut body = buf.split_off(head_len);
    let content_length: usize = std::str::from_utf8(&buf)
        .unwrap_or("")
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    while body.len() < content_length {
        if stream.read_buf(&mut body).await.unwrap_or(0) == 0 {
            break;
        }
    }
    body.truncate(content_length);
    (buf, body)
}

/// Serve one connection. Generic over the stream so the same routing logic drives both the plain
/// TCP listener and a TLS-wrapped one.
///
/// `base` is this server's own scheme://host:port, used for absolute redirect targets.
async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    routes: Arc<HashMap<String, RouteConfig>>,
    default: Arc<RouteConfig>,
    hits: Arc<DashMap<String, AtomicUsize>>,
    base: Arc<String>,
) {
    let (head, request_body) = read_request(&mut stream).await;
    let req = std::str::from_utf8(&head).unwrap_or("");
    let request_line = req.lines().next().unwrap_or("");
    let method = request_line.split_whitespace().next().unwrap_or("GET");
    let raw_path = request_line.split_whitespace().nth(1).unwrap_or("/");
    // Strip query string so routes are matched and counted by path only.
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_string();

    // OPTIONS requests — CORS preflights — are counted under `OPTIONS <path>` instead of the
    // path itself, so a test can tell "the preflight ran" and "the actual request ran" apart.
    let hit_key = if method == "OPTIONS" {
        format!("OPTIONS {path}")
    } else {
        path.clone()
    };
    // 1 for the first request to this path, so a counting route's body says which request it is.
    let hit_no = hits
        .entry(hit_key)
        .or_insert_with(|| AtomicUsize::new(0))
        .fetch_add(1, Ordering::Relaxed)
        + 1;

    let cfg = routes
        .get(&path)
        .cloned()
        .unwrap_or_else(|| (*default).clone());

    match cfg {
        RouteConfig::Ok(body) => {
            send_response(&mut stream, 200, &body).await;
        }
        RouteConfig::OkWithHeaders(headers, body) => {
            let extra: String = headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}\r\n"))
                .collect();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                extra,
                body.len()
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
        RouteConfig::Status(code, body) => {
            send_response(&mut stream, code, &body).await;
        }
        RouteConfig::Delay(d, body) => {
            tokio::time::sleep(d).await;
            send_response(&mut stream, 200, &body).await;
        }
        RouteConfig::StatusThenOk {
            code,
            headers,
            failures,
            body,
        } => {
            if hit_no > failures {
                send_response(&mut stream, 200, &body).await;
            } else {
                let extra: String = headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}\r\n"))
                    .collect();
                let hdr = format!(
                    "HTTP/1.1 {} {}\r\n{}Content-Length: 0\r\nConnection: close\r\n\r\n",
                    code,
                    reason(code),
                    extra
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
            }
        }
        RouteConfig::StallMidBody { initial, stall } => {
            // Declare more bytes than we send so the client waits.
            let declared = initial + 8192;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                declared
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
            if initial > 0 {
                let _ = stream.write_all(&vec![b'X'; initial]).await;
                let _ = stream.flush().await;
            }
            tokio::time::sleep(stall).await;
            // stream drops → connection closes
        }
        RouteConfig::DropMidBody { prefix, total } => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                total
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
            if prefix > 0 {
                let _ = stream.write_all(&vec![b'X'; prefix]).await;
                let _ = stream.flush().await;
            }
            // stream drops → premature EOF
        }
        RouteConfig::RedirectTo(target) => {
            let hdr = format!(
                "HTTP/1.1 302 Found\r\nLocation: {}{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                base, target
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
        }
        RouteConfig::RedirectToWithCredentials { userinfo, path } => {
            let target = base.replacen("://", &format!("://{userinfo}@"), 1);
            let hdr = format!(
                "HTTP/1.1 302 Found\r\nLocation: {}{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                target, path
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
        }
        RouteConfig::RedirectWithDelay { target, delay } => {
            tokio::time::sleep(delay).await;
            let hdr = format!(
                "HTTP/1.1 302 Found\r\nLocation: {}{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                base, target
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
        }
        RouteConfig::Redirect307(target) => {
            let hdr = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                base, target
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
        }
        RouteConfig::RedirectAbsolute(target) => {
            let hdr = format!(
                "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                target
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
        }
        RouteConfig::RedirectAbsoluteWithHeaders { headers, target } => {
            let extra: String = headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}\r\n"))
                .collect();
            let hdr = format!(
                "HTTP/1.1 302 Found\r\nLocation: {}\r\n{}Content-Length: 0\r\nConnection: close\r\n\r\n",
                target, extra
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
        }
        RouteConfig::Cors(opts) => {
            let mut extra = format!("Access-Control-Allow-Origin: {}\r\n", opts.allow_origin);
            if opts.allow_credentials {
                extra.push_str("Access-Control-Allow-Credentials: true\r\n");
            }
            if method == "OPTIONS" {
                if let Some(ref m) = opts.allow_methods {
                    extra.push_str(&format!("Access-Control-Allow-Methods: {m}\r\n"));
                }
                if let Some(ref h) = opts.allow_headers {
                    extra.push_str(&format!("Access-Control-Allow-Headers: {h}\r\n"));
                }
                if let Some(age) = opts.max_age {
                    extra.push_str(&format!("Access-Control-Max-Age: {age}\r\n"));
                }
                let hdr = format!(
                    "HTTP/1.1 204 No Content\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
            } else {
                if let Some(ref e) = opts.expose_headers {
                    extra.push_str(&format!("Access-Control-Expose-Headers: {e}\r\n"));
                }
                for (k, v) in &opts.extra_headers {
                    extra.push_str(&format!("{k}: {v}\r\n"));
                }
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    extra,
                    opts.body.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&opts.body).await;
            }
        }
        RouteConfig::RedirectSelf => {
            let hdr = format!(
                "HTTP/1.1 302 Found\r\nLocation: {}{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                base, path
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
        }
        RouteConfig::NoLocationRedirect => {
            let _ = stream
                .write_all(b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
        RouteConfig::RedirectWithCookie { target, cookie } => {
            let hdr = format!(
                "HTTP/1.1 302 Found\r\nLocation: {}{}\r\nSet-Cookie: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                base, target, cookie
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
        }
        RouteConfig::Cacheable(options) => {
            if let Some(delay) = options.delay {
                tokio::time::sleep(delay).await;
            }
            let header_value = |name: &str| {
                let needle = format!("{name}:");
                req.lines()
                    .find(|l| l.to_ascii_lowercase().starts_with(&needle))
                    .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
            };
            let mut response_headers: Vec<(String, String)> = Vec::new();
            for (name, value) in [
                ("Cache-Control", options.cache_control.clone()),
                ("ETag", options.etag.clone()),
                ("Last-Modified", options.last_modified.clone()),
                ("Vary", options.vary.clone()),
            ] {
                if let Some(value) = value {
                    response_headers.push((name.to_string(), value));
                }
            }
            response_headers.extend(options.extra_headers.clone());

            let matches_etag = matches!(
                (header_value("if-none-match"), options.etag.as_ref()),
                (Some(ref sent), Some(etag)) if sent == etag
            );
            let matches_date = matches!(
                (header_value("if-modified-since"), options.last_modified.as_ref()),
                (Some(ref sent), Some(modified)) if sent == modified
            );

            if matches_etag || matches_date {
                let extra: String = response_headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}\r\n"))
                    .collect();
                let hdr = format!("HTTP/1.1 304 Not Modified\r\n{extra}Connection: close\r\n\r\n");
                let _ = stream.write_all(hdr.as_bytes()).await;
            } else {
                let body = if options.counting_body {
                    format!("hit-{hit_no}").into_bytes()
                } else {
                    options.body.clone()
                };
                let extra: String = response_headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}\r\n"))
                    .collect();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    extra,
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
        }
        RouteConfig::RequireAuth {
            proxy,
            challenge,
            expect,
            body,
        } => {
            let header = if proxy {
                "proxy-authorization:"
            } else {
                "authorization:"
            };
            let sent = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with(header))
                .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()));
            if sent.as_deref() == Some(expect.as_str()) {
                send_response(&mut stream, 200, &body).await;
            } else {
                let (code, name) = if proxy {
                    (407, "Proxy-Authenticate")
                } else {
                    (401, "WWW-Authenticate")
                };
                let hdr = format!(
                    "HTTP/1.1 {} {}\r\n{}: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    code,
                    reason(code),
                    name,
                    challenge
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
            }
        }
        RouteConfig::EchoCookieHeader => {
            let cookie = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
                .unwrap_or_default();
            send_response(&mut stream, 200, cookie.as_bytes()).await;
        }
        RouteConfig::RedirectWithReferrerPolicy { target, policy } => {
            let hdr = format!(
                "HTTP/1.1 302 Found\r\nLocation: {}{}\r\nReferrer-Policy: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                base, target, policy
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
        }
        RouteConfig::EchoRefererHeader => {
            let referer = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("referer:"))
                .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
                .unwrap_or_else(|| "<absent>".to_string());
            send_response(&mut stream, 200, referer.as_bytes()).await;
        }
        RouteConfig::EchoRequestHeader(name) => {
            let needle = format!("{}:", name.to_ascii_lowercase());
            let value = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with(&needle))
                .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
                .unwrap_or_else(|| "<absent>".to_string());
            send_response(&mut stream, 200, value.as_bytes()).await;
        }
        RouteConfig::EchoRequestHeaders => {
            // Skip the request line; everything up to the blank line is a header.
            let headers = req
                .lines()
                .skip(1)
                .take_while(|l| !l.trim().is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            send_response(&mut stream, 200, headers.as_bytes()).await;
        }
        RouteConfig::HangAfterConnect => {
            // Hold the connection open without sending anything.
            // The client's req_timeout will fire.
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
        RouteConfig::Chunked(chunks) => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            for chunk in &chunks {
                let _ = stream
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await;
                let _ = stream.write_all(chunk).await;
                let _ = stream.write_all(b"\r\n").await;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
        RouteConfig::ChunkedWithDelay { chunks, delay } => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.flush().await;
            for chunk in &chunks {
                tokio::time::sleep(delay).await;
                let _ = stream
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await;
                let _ = stream.write_all(chunk).await;
                let _ = stream.write_all(b"\r\n").await;
                let _ = stream.flush().await;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
        RouteConfig::EchoBody => {
            send_response(&mut stream, 200, &request_body).await;
        }
        RouteConfig::GzipOk(body) => {
            use flate2::{write::GzEncoder, Compression};
            use std::io::Write as _;
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&body).unwrap();
            let compressed = enc.finish().unwrap();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                compressed.len()
            );
            let _ = stream.write_all(hdr.as_bytes()).await;
            let _ = stream.write_all(&compressed).await;
        }
    }
}

/// `(year, month, day)`, see [`TestServer::tls_validity`].
pub type Ymd = (i32, u8, u8);

/// Fluent builder for an in-process mock HTTP server.
pub struct TestServer {
    routes: HashMap<String, RouteConfig>,
    default: RouteConfig,
    tls_domain: Option<String>,
    tls_validity: Option<(Ymd, Ymd)>,
}

impl Default for TestServer {
    fn default() -> Self {
        Self::new()
    }
}

impl TestServer {
    /// Create a server whose unmatched routes return `200 hello`.
    pub fn new() -> Self {
        Self {
            routes: HashMap::new(),
            default: RouteConfig::Ok(b"hello".to_vec()),
            tls_domain: None,
            tls_validity: None,
        }
    }

    /// Serve HTTPS with a self-signed certificate for `domain` instead of plain HTTP.
    ///
    /// The server still listens on 127.0.0.1; `domain` is only the name in the certificate and in
    /// [`TestServerHandle::url`]. Point a client at it with [`TestServerHandle::socket_addr`] and
    /// [`TestServerHandle::cert_pem`].
    pub fn tls(mut self, domain: &str) -> Self {
        self.tls_domain = Some(domain.to_string());
        self
    }

    /// Set the validity period of the [`tls`](Self::tls) certificate, to test expired or
    /// not-yet-valid certificates. Defaults to rcgen's 1975..4096.
    pub fn tls_validity(mut self, not_before: Ymd, not_after: Ymd) -> Self {
        self.tls_validity = Some((not_before, not_after));
        self
    }

    /// Add a route. A later call with the same path overrides the earlier one.
    pub fn route(mut self, path: &str, config: RouteConfig) -> Self {
        self.routes.insert(path.to_string(), config);
        self
    }

    /// Override the fallback behaviour for unregistered paths.
    pub fn default_route(mut self, config: RouteConfig) -> Self {
        self.default = config;
        self
    }

    /// Bind a random port, start accepting connections, and return a [`TestServerHandle`].
    pub async fn start(self) -> TestServerHandle {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits: Arc<DashMap<String, AtomicUsize>> = Arc::new(DashMap::new());
        let shutdown = CancellationToken::new();

        let tls = self.tls_domain.as_ref().map(|domain| {
            let signing_key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec![domain.clone()]).unwrap();
            if let Some(((y1, m1, d1), (y2, m2, d2))) = self.tls_validity {
                params.not_before = rcgen::date_time_ymd(y1, m1, d1);
                params.not_after = rcgen::date_time_ymd(y2, m2, d2);
            }
            let cert = params.self_signed(&signing_key).unwrap();
            let cert_pem = cert.pem().into_bytes();
            let cert_der = cert.der().to_vec();
            let key = tokio_rustls::rustls::pki_types::PrivateKeyDer::try_from(
                rcgen::KeyPair::serialize_der(&signing_key),
            )
            .unwrap();
            let provider = tokio_rustls::rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .unwrap_or_else(|| {
                    Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider())
                });
            let server_config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], key)
                .unwrap();
            (
                domain.clone(),
                cert_pem,
                cert_der,
                tokio_rustls::TlsAcceptor::from(Arc::new(server_config)),
            )
        });

        let base = Arc::new(match &tls {
            Some((domain, _, _, _)) => format!("https://{}:{}", domain, addr.port()),
            None => format!("http://127.0.0.1:{}", addr.port()),
        });

        let routes = Arc::new(self.routes);
        let default = Arc::new(self.default);
        let hits_srv = hits.clone();
        let shutdown_srv = shutdown.clone();
        let acceptor = tls.as_ref().map(|(_, _, _, a)| a.clone());
        let base_srv = base.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_srv.cancelled() => break,
                    result = listener.accept() => {
                        let Ok((stream, _)) = result else { break };
                        let routes = routes.clone();
                        let default = default.clone();
                        let hits = hits_srv.clone();
                        let base = base_srv.clone();
                        let acceptor = acceptor.clone();

                        tokio::spawn(async move {
                            match acceptor {
                                // The client observes a failed handshake; nothing to do here.
                                Some(acceptor) => {
                                    if let Ok(tls_stream) = acceptor.accept(stream).await {
                                        handle_conn(tls_stream, routes, default, hits, base).await
                                    }
                                }
                                None => handle_conn(stream, routes, default, hits, base).await,
                            }
                        });
                    }
                }
            }
        });

        TestServerHandle {
            addr,
            hits,
            shutdown,
            tls: tls.map(|(domain, cert_pem, cert_der, _)| TlsInfo {
                domain,
                cert_pem,
                cert_der,
            }),
        }
    }
}

/// The certificate and name of a TLS-enabled [`TestServer`].
struct TlsInfo {
    domain: String,
    cert_pem: Vec<u8>,
    cert_der: Vec<u8>,
}

/// Handle to a running [`TestServer`]. Cancels the server when dropped.
pub struct TestServerHandle {
    addr: std::net::SocketAddr,
    hits: Arc<DashMap<String, AtomicUsize>>,
    shutdown: CancellationToken,
    tls: Option<TlsInfo>,
}

impl TestServerHandle {
    /// URL for `path` on this server (e.g. `server.url("/items/1")`).
    ///
    /// Under [`TestServer::tls`] this is `https://<domain>:<port>`, which does not resolve on its
    /// own — point the client at [`socket_addr`](Self::socket_addr).
    pub fn url(&self, path: &str) -> Url {
        let base = match &self.tls {
            Some(t) => format!("https://{}:{}", t.domain, self.addr.port()),
            None => format!("http://127.0.0.1:{}", self.addr.port()),
        };
        Url::parse(&format!("{base}{path}")).unwrap()
    }

    /// Base URL (`/`) of this server.
    pub fn base_url(&self) -> Url {
        self.url("/")
    }

    /// The address the server actually listens on, always on 127.0.0.1.
    ///
    /// Pair with `reqwest::ClientBuilder::resolve` to point a TLS server's domain here without
    /// involving DNS.
    pub fn socket_addr(&self) -> std::net::SocketAddr {
        self.addr
    }

    /// The server's self-signed certificate in PEM form, or `None` if TLS is not enabled.
    ///
    /// Pass to `reqwest::Certificate::from_pem` and `ClientBuilder::tls_certs_only` so the client
    /// trusts this server. Prefer `tls_certs_only` over `add_root_certificate`: the latter keeps
    /// the platform certificate verifier, which on Windows and macOS consults the OS trust store
    /// and rejects a CA generated in-process.
    pub fn cert_pem(&self) -> Option<&[u8]> {
        self.tls.as_ref().map(|t| t.cert_pem.as_slice())
    }

    /// The server's self-signed certificate in DER form, or `None` if TLS is not enabled.
    pub fn cert_der(&self) -> Option<&[u8]> {
        self.tls.as_ref().map(|t| t.cert_der.as_slice())
    }

    /// The domain in the server's certificate, or `None` if TLS is not enabled.
    pub fn tls_domain(&self) -> Option<&str> {
        self.tls.as_ref().map(|t| t.domain.as_str())
    }

    /// Number of times `path` has been requested since the server started.
    ///
    /// `OPTIONS` requests — CORS preflights — are counted separately: ask for them with
    /// `hit_count("OPTIONS /path")`.
    pub fn hit_count(&self, path: &str) -> usize {
        self.hits
            .get(path)
            .map(|e| e.load(Ordering::Relaxed))
            .unwrap_or(0)
    }
}

impl Drop for TestServerHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// How a client reaches the target of a [`tunnel`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunnelKind {
    /// As if it were the target itself.
    Plain,
    /// `CONNECT` to an HTTP proxy.
    HttpConnect,
    /// SOCKS5 without authentication.
    #[cfg(feature = "socks")]
    Socks5,
}

/// Listens on `bind` and passes every connection on to `target`, wherever the client asks the
/// proxy to go. Returns the address it listens on.
#[cfg(test)]
pub(crate) async fn tunnel(
    kind: TunnelKind,
    bind: &str,
    target: std::net::SocketAddr,
) -> std::net::SocketAddr {
    async fn open(kind: TunnelKind, client: &mut tokio::net::TcpStream) -> std::io::Result<()> {
        match kind {
            TunnelKind::Plain => {}
            TunnelKind::HttpConnect => {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(client.read_u8().await?);
                }
                assert!(head.starts_with(b"CONNECT "), "not a tunnel request");
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
            }
            #[cfg(feature = "socks")]
            TunnelKind::Socks5 => {
                let mut start = [0; 2];
                client.read_exact(&mut start).await?;
                client.read_exact(&mut vec![0; start[1].into()]).await?;
                client.write_all(&[5, 0]).await?;
                let mut request = [0; 4];
                client.read_exact(&mut request).await?;
                let address = match request[3] {
                    1 => 4,
                    4 => 16,
                    _ => client.read_u8().await?.into(),
                };
                client.read_exact(&mut vec![0; address + 2]).await?;
                client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            }
        }
        Ok(())
    }

    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .unwrap_or_else(|e| panic!("no listener on {bind}: {e}"));
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                if open(kind, &mut client).await.is_ok() {
                    let mut server = tokio::net::TcpStream::connect(target).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    addr
}

/// A [`NetObserver`] that records every event it receives, for tests that need to assert on
/// the event stream rather than just the final result.
///
/// Some behaviour is only observable this way: a mixed content *upgrade* rewrites the URL and
/// then fetches normally, so the returned result looks identical whether or not the rewrite
/// happened. The emitted event is the only evidence.
#[derive(Default)]
pub struct RecordingObserver {
    events: Mutex<Vec<NetEvent>>,
}

impl RecordingObserver {
    /// Create an observer with an empty event log.
    pub fn new() -> Self {
        Self::default()
    }

    /// The reason of the first [`NetEvent::Blocked`] recorded, if any.
    pub fn blocked_reason(&self) -> Option<BlockReason> {
        self.events.lock().unwrap().iter().find_map(|e| match e {
            NetEvent::Blocked { reason, .. } => Some(*reason),
            _ => None,
        })
    }

    /// Every [`NetEvent::Connected`] duration recorded, in order.
    pub fn connects(&self) -> Vec<std::time::Duration> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Connected { elapsed } => Some(*elapsed),
                _ => None,
            })
            .collect()
    }

    /// Every [`NetEvent::DnsResolved`] recorded, as `(host, addr_count)`.
    pub fn dns_lookups(&self) -> Vec<(String, usize)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::DnsResolved {
                    host, addr_count, ..
                } => Some((host.clone(), *addr_count)),
                _ => None,
            })
            .collect()
    }

    /// Every [`NetEvent::DnsResolved`] recorded, as `(host, addrs, source, cached)`.
    pub fn dns_answers(&self) -> Vec<(String, Vec<std::net::SocketAddr>, Option<String>, bool)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::DnsResolved {
                    host,
                    addrs,
                    source,
                    cached,
                    ..
                } => Some((host.clone(), addrs.clone(), source.clone(), *cached)),
                _ => None,
            })
            .collect()
    }

    /// Every [`NetEvent::DnsFailed`] recorded, as `(host, kind)`.
    pub fn dns_failures(&self) -> Vec<(String, crate::net::transport::DnsFailureKind)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::DnsFailed { host, kind, .. } => Some((host.clone(), *kind)),
                _ => None,
            })
            .collect()
    }

    /// Every CORS preflight recorded, as `(url, completed)` in order - `completed` is
    /// whether a matching [`NetEvent::CorsPreflightDone`] followed the announcement, so a
    /// preflight that never got a response is visible as `false`.
    pub fn cors_preflights(&self) -> Vec<(String, bool)> {
        let events = self.events.lock().unwrap();
        let mut out: Vec<(String, bool)> = Vec::new();
        for e in events.iter() {
            match e {
                NetEvent::CorsPreflight { url } => out.push((url.to_string(), false)),
                NetEvent::CorsPreflightDone { url, .. } => {
                    // Pair with the most recent unfinished announcement of the same URL;
                    // a redirect chain can preflight the same hop more than once.
                    let u = url.to_string();
                    if let Some(slot) = out.iter_mut().rev().find(|(h, done)| *h == u && !done) {
                        slot.1 = true;
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Every [`NetEvent::CorsPreflightSent`] recorded, as `(url, headers)` in order, one per
    /// `OPTIONS` sent.
    pub fn cors_preflights_sent(&self) -> Vec<(url::Url, http::HeaderMap)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::CorsPreflightSent { url, headers } => {
                    Some((url.clone(), headers.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// Every [`NetEvent::ResponseHeaders`] recorded, as `(url, status)` in order - one per
    /// hop, so a redirect chain lists every hop it waited on.
    pub fn response_headers(&self) -> Vec<(String, u16)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::ResponseHeaders { url, status, .. } => Some((url.to_string(), *status)),
                _ => None,
            })
            .collect()
    }

    /// Every [`NetEvent::ResponseConnection`] recorded, as `(url, version, peer)` in order.
    pub fn connections(&self) -> Vec<(String, http::Version, crate::net::types::ConnectionPeer)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::ResponseConnection { url, version, peer } => {
                    Some((url.to_string(), *version, *peer))
                }
                _ => None,
            })
            .collect()
    }

    /// Every [`NetEvent::Failed`] recorded, as its error rendered to a string.
    pub fn failures(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Failed { error, .. } => Some(error.to_string()),
                _ => None,
            })
            .collect()
    }

    /// The [`NetError`](crate::net::types::NetError) of every [`NetEvent::Failed`] recorded.
    /// Panics on one that carries something else.
    #[cfg(test)]
    pub(crate) fn failed_errors(&self) -> Vec<crate::net::types::NetError> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Failed { error, .. } => Some(
                    error
                        .downcast_ref::<crate::net::types::NetError>()
                        .unwrap_or_else(|| panic!("not a NetError: {error:?}"))
                        .clone(),
                ),
                _ => None,
            })
            .collect()
    }

    /// The `joined` of the first [`NetEvent::Accepted`] recorded, if there is one.
    pub fn joined(&self) -> Option<Option<crate::types::RequestId>> {
        self.events.lock().unwrap().iter().find_map(|e| match e {
            NetEvent::Accepted { joined, .. } => Some(*joined),
            _ => None,
        })
    }

    /// Every [`NetEvent::SecurityUpgraded`] recorded, as `(from, to, reason)`, in order.
    pub fn upgrades(&self) -> Vec<(String, String, crate::net::types::UpgradeReason)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::SecurityUpgraded { from, to, reason } => {
                    Some((from.to_string(), to.to_string(), *reason))
                }
                _ => None,
            })
            .collect()
    }

    /// Every [`NetEvent::RequestModified`] recorded, as `(url, change)`, in order.
    pub fn modifications(&self) -> Vec<(String, crate::net::types::RequestChange)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::RequestModified { url, change } => {
                    Some((url.to_string(), change.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// Every event recorded, as its `{:?}`, in order.
    pub fn debug_events(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|e| format!("{e:?}"))
            .collect()
    }

    /// The variant name of every event recorded, in order (`"Started"`, `"RequestSent"`, ...),
    /// for tests about where an event falls in the stream.
    pub fn event_names(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|e| {
                format!("{e:?}")
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .collect()
            })
            .collect()
    }

    /// Every [`NetEvent::Warning`] message recorded, in order.
    pub fn warnings(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Warning { message, .. } => Some(message.clone()),
                _ => None,
            })
            .collect()
    }

    /// All [`NetEvent::TlsFailed`] errors recorded, in order.
    pub fn tls_errors(&self) -> Vec<crate::net::tls::TlsError> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::TlsFailed { error, .. } => Some(error.clone()),
                _ => None,
            })
            .collect()
    }

    /// Every [`NetEvent::AuthRequired`] recorded, as `(challenges, retried)` pairs, in order.
    pub fn auth_required(&self) -> Vec<(Vec<crate::net::auth::AuthChallenge>, bool)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::AuthRequired {
                    challenges,
                    retried,
                    ..
                } => Some((challenges.clone(), *retried)),
                _ => None,
            })
            .collect()
    }

    /// Every [`NetEvent::Cache`] outcome recorded, in order.
    pub fn cache_outcomes(&self) -> Vec<crate::net::cache::CacheOutcome> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Cache { outcome, .. } => Some(*outcome),
                _ => None,
            })
            .collect()
    }

    /// Every request line reported, as (method, url, headers), in order. A redirect chain
    /// yields one per hop.
    pub fn requests_sent(&self) -> Vec<(http::Method, url::Url, http::HeaderMap)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::RequestSent {
                    url,
                    method,
                    headers,
                } => Some((method.clone(), url.clone(), headers.clone())),
                _ => None,
            })
            .collect()
    }

    /// Every body preview reported, as (bytes, truncated).
    pub fn body_previews(&self) -> Vec<(Vec<u8>, bool)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::BodyPreview {
                    body, truncated, ..
                } => Some((body.clone(), *truncated)),
                _ => None,
            })
            .collect()
    }

    /// How many `Finished` events were recorded. A request reports exactly one terminal
    /// event, so this doubles as "did this request end cleanly".
    pub fn len_finished(&self) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, NetEvent::Finished { .. }))
            .count()
    }

    /// The byte count of every `Progress` event, in order.
    pub fn progress(&self) -> Vec<u64> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Progress { received_bytes, .. } => Some(*received_bytes),
                _ => None,
            })
            .collect()
    }

    /// The URL of every `Finished` event.
    pub fn finished_urls(&self) -> Vec<url::Url> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Finished { url, .. } => Some(url.clone()),
                _ => None,
            })
            .collect()
    }

    /// Every `Finished` event, as `(received_bytes, elapsed)`.
    pub fn finished(&self) -> Vec<(u64, std::time::Duration)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Finished {
                    received_bytes,
                    elapsed,
                    ..
                } => Some((*received_bytes, *elapsed)),
                _ => None,
            })
            .collect()
    }

    /// Every `Cancelled` reason, in order.
    pub fn cancellations(&self) -> Vec<&'static str> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Cancelled { reason, .. } => Some(*reason),
                _ => None,
            })
            .collect()
    }

    /// Number of events recorded so far.
    pub fn len(&self) -> usize {
        self.events.lock().unwrap().len()
    }

    /// True when no events have been recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl RecordingObserver {
    /// `(attempt, reason)` of each [`NetEvent::Retrying`] recorded, in order.
    pub fn retries(&self) -> Vec<(u32, String)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                NetEvent::Retrying {
                    attempt, reason, ..
                } => Some((*attempt, reason.clone())),
                _ => None,
            })
            .collect()
    }
}

impl NetObserver for RecordingObserver {
    fn on_event(&self, ev: NetEvent) {
        self.events.lock().unwrap().push(ev);
    }

    /// Effectively unlimited, so a test sees whatever the stack emits. Tests that exercise
    /// the cap set their own limit.
    fn body_capture_limit(
        &self,
        _headers: &http::HeaderMap,
        _content_length: Option<u64>,
    ) -> Option<usize> {
        Some(usize::MAX / 2)
    }
}

/// A loopback port nothing listens on: one the OS just handed out and took back. Port 1, the
/// usual stand-in, is a bad port the fetcher refuses before connecting, so a test of a refused
/// connection would test the refusal instead.
pub fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .expect("bind an ephemeral loopback port")
}

/// An HTTPS server for `a.test` whose responses have as large a head as the path asks for. Over
/// HTTP/1.1 the head of `/<n>` has `n` header lines. Over HTTP/2 its header list has a size of
/// `n`, counted as in RFC 9113 section 6.5.2. Half the headers are `Set-Cookie`, the others have
/// a name each.
#[cfg(test)]
pub(crate) struct LargeHeadServer {
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) cert_pem: Vec<u8>,
}

#[cfg(test)]
impl LargeHeadServer {
    pub(crate) async fn start(http2: bool) -> Self {
        use tokio_rustls::rustls;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        config.alpn_protocols = vec![if http2 { &b"h2"[..] } else { b"http/1.1" }.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    if http2 {
                        Self::serve_h2(stream).await;
                    } else {
                        Self::serve_h1(stream).await;
                    }
                });
            }
        });
        Self {
            addr,
            cert_pem: cert.pem().into_bytes(),
        }
    }

    pub(crate) fn url(&self, n: usize) -> Url {
        Url::parse(&format!("https://a.test:{}/{n}", self.addr.port())).unwrap()
    }

    /// The name of header `i`.
    fn name(i: usize) -> http::HeaderName {
        if i.is_multiple_of(2) {
            http::header::SET_COOKIE
        } else {
            format!("x-{i}").parse().unwrap()
        }
    }

    async fn serve_h1(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
        let mut head = Vec::new();
        let mut buf = [0; 1024];
        while let Ok(read @ 1..) = stream.read(&mut buf).await {
            head.extend_from_slice(&buf[..read]);
            if !head.ends_with(b"\r\n\r\n") {
                continue;
            }
            let text = String::from_utf8(std::mem::take(&mut head)).unwrap();
            let lines: usize = text.split([' ', '/']).nth(2).unwrap().parse().unwrap();
            let mut resp = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n".to_string();
            for i in 1..lines {
                resp.push_str(&format!("{}: c{i}=v\r\n", Self::name(i)));
            }
            resp.push_str("\r\nok");
            if stream.write_all(resp.as_bytes()).await.is_err() {
                return;
            }
        }
    }

    async fn serve_h2(stream: impl AsyncRead + AsyncWrite + Unpin) {
        let Ok(mut conn) = h2::server::handshake(stream).await else {
            return;
        };
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            let size: usize = req.uri().path()[1..].parse().unwrap();
            let mut resp = http::Response::new(());
            // Without `:status: 200`.
            let mut left = size - (7 + 3 + 32);
            let mut i = 0;
            while left > 0 {
                // The last one takes what is left, which has to be enough for a header.
                let name = Self::name(i);
                let overhead = name.as_str().len() + 32;
                let len = if left < 2000 { left } else { 1000 } - overhead;
                let value = format!("{:v<len$}", format!("c{i}="));
                resp.headers_mut().append(name, value.parse().unwrap());
                left -= len + overhead;
                i += 1;
            }
            if let Ok(mut body) = respond.send_response(resp, false) {
                let _ = body.send_data("ok".into(), true);
            }
        }
    }
}
