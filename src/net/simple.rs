//! One-shot GET helpers for callers that don't need the full scheduler.
//!
//! These send the same [`DEFAULT_USER_AGENT`] the [`Fetcher`](crate::Fetcher) does unless
//! [`SimpleOptions::user_agent`] says otherwise. reqwest sets no `User-Agent` of its own, so
//! without it these requests would go out with the header absent entirely - which servers are
//! entitled to refuse, and some do (Wikimedia answers a header-less request with 403). A caller
//! reaching for the simple API is still the same client as one using the scheduler, and should
//! look like it.
//!
//! Bodies are capped at 10 MiB unless [`SimpleOptions::max_body`] says otherwise.
//!
//! # No URL policy
//!
//! These helpers fetch the URL they are given. Apart from bad ports, which are refused, none of
//! the [`Fetcher`](crate::Fetcher)'s policy applies: no URL hook, HSTS, mixed content, cookie
//! jar or DNS policy, so there is no SSRF protection. Do not pass them a URL that a page
//! controls. Use the [`Fetcher`](crate::Fetcher) for those, with a
//! [`FetcherContext::is_url_allowed`](crate::FetcherContext::is_url_allowed) of your own, which
//! allows every URL by default. It sees the URL, not the addresses a name resolves to: refusing
//! private ones takes a DNS policy, such as
//! [`PublicOnlyResolver`](crate::net::dns::PublicOnlyResolver).
//!
//! - A `file:` URL reads any regular file the process can read. The
//!   [`Fetcher`](crate::Fetcher) takes `http` and `https` only.
//! - `user:password@` in the URL passed in is sent as `Authorization: Basic`, in place of any
//!   `Authorization` in [`SimpleOptions::headers`]. The [`Fetcher`](crate::Fetcher) strips it.
//! - Redirects are followed up to 10 hops, across hosts, but never from `https` down to `http`
//!   and never to `file:`.
//!
//! On wasm32 `file:` is an unsupported scheme, a URL with credentials is refused, as the browser's
//! `fetch()` does, and redirects are up to the browser.
//!
//! # Errors
//!
//! The text of an error has no credentials, path or query of a URL in it, `Debug` included: they
//! can be secret, and errors end up in logs.
//!
//! [`DEFAULT_USER_AGENT`]: crate::net::fetcher::DEFAULT_USER_AGENT

use crate::net::types::without_path;
use crate::net::utils::{header_value, mark_sensitive};
use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::StreamExt;
use http::{header, HeaderMap};
use std::fmt::{Debug, Formatter};
use std::time::Duration;
use url::Url;

#[cfg(not(target_arch = "wasm32"))]
use crate::http::response::Response;
#[cfg(not(target_arch = "wasm32"))]
use crate::net::proxy::ProxyConfig;

#[cfg_attr(not(target_arch = "wasm32"), path = "simple/native.rs")]
#[cfg_attr(target_arch = "wasm32", path = "simple/wasm.rs")]
mod platform;

/// Maximum body size accepted by the simple API (10 MiB).
const MAX_SIMPLE_BODY: u64 = 10 * 1024 * 1024;

/// What to send with a one-shot request, for the `_with` variants of the simple helpers.
///
/// [`SimpleOptions::default`] is exactly what [`simple_get`], [`sync_get`] and [`sync_fetch`]
/// do, so the plain helpers are these with the defaults.
///
/// ```no_run
/// use gosub_sonar::SimpleOptions;
///
/// let opts = SimpleOptions::default()
///     .with_user_agent("MyBrowser/1.0")
///     .with_cookies("session=abc; theme=dark");
/// ```
///
/// Each call builds its own client, so there is no connection reuse and no cookie jar carried
/// between calls. Cookies are what you pass in and, for [`sync_fetch`], what comes back in
/// [`Response::cookies`]; nothing is remembered. Use [`Fetcher`](crate::Fetcher) for a real
/// jar, pooled connections, or per-hop cookie handling across redirects.
///
/// `Authorization`, `Cookie` and `Proxy-Authorization` headers, and credentials in the URL, are
/// not sent after a redirect to another origin (scheme, host and port), also when a later one
/// leads back. Other headers are, except `Referer`. On wasm32 this is up to the browser.
///
/// A redirected request gets a `Referer` with the URL it came from: in full within the origin,
/// only the origin to another one or for a URL over 4096 bytes, and none from a secure origin to
/// an insecure one ([`StrictOriginWhenCrossOrigin`]). A `Referer` in
/// [`headers`](SimpleOptions::headers) is sent instead, up to the first redirect to another
/// origin; after that there is none. Credentials and a fragment are taken out of it, and one that
/// may have them but is no URL is not sent. On wasm32 this too is up to the browser, which
/// ignores a `Referer` in the headers.
///
/// `Debug` leaves out [`cookies`](SimpleOptions::cookies) and the values of the `Authorization`,
/// `Proxy-Authorization` and `Cookie` headers. Mark the value of another one
/// [sensitive](http::HeaderValue::set_sensitive) to leave it out too.
///
/// [`StrictOriginWhenCrossOrigin`]: crate::net::referrer::ReferrerPolicy::StrictOriginWhenCrossOrigin
#[derive(Clone)]
pub struct SimpleOptions {
    /// Headers sent with the request. Empty by default.
    pub headers: HeaderMap,

    /// `User-Agent` for the request. `None` sends [`DEFAULT_USER_AGENT`], as the
    /// [`Fetcher`](crate::Fetcher) does. On wasm32 `None` leaves it to the browser. Ignored if
    /// [`headers`](SimpleOptions::headers) already carries a `User-Agent`, so a hand-written one
    /// always wins, as with [`cookies`](SimpleOptions::cookies).
    ///
    /// [`DEFAULT_USER_AGENT`]: crate::net::fetcher::DEFAULT_USER_AGENT
    pub user_agent: Option<String>,

    /// Cookies to send, in `Cookie` header format: `"name=value; name2=value2"`. Ignored if
    /// [`headers`](SimpleOptions::headers) already carries a `Cookie` header, so a hand-written
    /// one always wins. An unusable value fails the call rather than being dropped.
    pub cookies: Option<String>,

    /// Timeout for the TCP and TLS handshake. Ignored on wasm32, where the browser's `fetch()`
    /// owns timeouts.
    pub connect_timeout: Duration,

    /// Deadline for the whole request, headers and body together. Ignored on wasm32.
    pub timeout: Duration,

    /// Cap on the response body, and on a `file:` read. Defaults to 10 MiB. Checked against
    /// `Content-Length` and again while streaming, so a lying header cannot get past it.
    pub max_body: u64,

    /// Which proxy the request goes through. Defaults to [`ProxyConfig::System`], which reads
    /// `HTTP_PROXY` and friends from the environment - see [`proxy`](mod@crate::net::proxy).
    ///
    /// Native-only: on wasm32 the browser's `fetch()` uses the user's own proxy settings.
    #[cfg(not(target_arch = "wasm32"))]
    pub proxy: ProxyConfig,

    /// Bad ports to fetch from anyway, as
    /// [`FetcherConfig::allowed_bad_ports`](crate::net::fetcher::FetcherConfig::allowed_bad_ports).
    /// Empty by default: every bad port is refused, redirects included.
    pub allowed_bad_ports: Vec<u16>,
}

// By hand for the credentials; the rest is what the derive prints.
impl Debug for SimpleOptions {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut headers = self.headers.clone();
        mark_sensitive(&mut headers);
        let mut s = f.debug_struct("SimpleOptions");
        s.field("headers", &headers)
            .field("user_agent", &self.user_agent)
            .field("cookies", &self.cookies.as_ref().map(|_| "<redacted>"))
            .field("connect_timeout", &self.connect_timeout)
            .field("timeout", &self.timeout)
            .field("max_body", &self.max_body);
        #[cfg(not(target_arch = "wasm32"))]
        s.field("proxy", &self.proxy);
        s.field("allowed_bad_ports", &self.allowed_bad_ports)
            .finish()
    }
}

impl Default for SimpleOptions {
    fn default() -> Self {
        Self {
            headers: HeaderMap::new(),
            user_agent: None,
            cookies: None,
            connect_timeout: Duration::from_secs(10),
            timeout: Duration::from_secs(30),
            max_body: MAX_SIMPLE_BODY,
            #[cfg(not(target_arch = "wasm32"))]
            proxy: ProxyConfig::default(),
            allowed_bad_ports: Vec::new(),
        }
    }
}

impl SimpleOptions {
    /// Send these headers with the request, replacing any set earlier.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Send this `User-Agent`.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Send these cookies, in `Cookie` header format - see [`SimpleOptions::cookies`].
    #[must_use]
    pub fn with_cookies(mut self, cookies: impl Into<String>) -> Self {
        self.cookies = Some(cookies.into());
        self
    }

    /// Set the connect and total-request timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, connect: Duration, total: Duration) -> Self {
        self.connect_timeout = connect;
        self.timeout = total;
        self
    }

    /// Cap the response body at `max_body` bytes.
    #[must_use]
    pub fn with_max_body(mut self, max_body: u64) -> Self {
        self.max_body = max_body;
        self
    }

    /// Fetch from these bad ports anyway - see
    /// [`allowed_bad_ports`](SimpleOptions::allowed_bad_ports).
    pub fn with_allowed_bad_ports(mut self, ports: Vec<u16>) -> Self {
        self.allowed_bad_ports = ports;
        self
    }

    /// Route the request through `proxy` - see [`SimpleOptions::proxy`].
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn with_proxy(mut self, proxy: ProxyConfig) -> Self {
        self.proxy = proxy;
        self
    }

    /// The headers actually sent: [`headers`](SimpleOptions::headers) plus a `User-Agent` and a
    /// `Cookie` header built from [`user_agent`](SimpleOptions::user_agent) and
    /// [`cookies`](SimpleOptions::cookies), each unless one was set by hand.
    fn effective_headers(&self) -> Result<HeaderMap> {
        let mut headers = self.headers.clone();
        if !headers.contains_key(header::USER_AGENT) {
            if let Some(user_agent) = platform::user_agent(self.user_agent.as_deref()) {
                let value = header_value(user_agent)
                    .with_context(|| format!("unusable User-Agent header value {user_agent:?}"))?;
                headers.insert(header::USER_AGENT, value);
            }
        }
        platform::accept_encoding(&mut headers);
        if let Some(ref cookies) = self.cookies {
            if !headers.contains_key(header::COOKIE) {
                // Without the value: errors end up in logs, and cookies do not belong there.
                let value = header_value(cookies).context("unusable Cookie header value")?;
                headers.insert(header::COOKIE, value);
            }
        }
        Ok(headers)
    }
}

/// Fail for a URL on a bad port; see [`port_blocking`](crate::net::port_blocking). Redirects are
/// checked by [`allow_redirect`]. On wasm32 the browser's fetch() blocks them itself.
fn refuse_bad_port(url: &Url, allowed_bad_ports: &[u16]) -> Result<()> {
    if crate::net::port_blocking::should_block(url, allowed_bad_ports) {
        anyhow::bail!("refusing to fetch {}: bad port", without_path(url));
    }
    Ok(())
}

/// Perform a simple one-shot GET request and return the body as bytes.
/// Handles http, https, and (except on wasm32) file:// URLs.
/// Use this for standalone callers (tools, scripts) that don't need the full
/// priority-scheduler Fetcher.
///
/// The body is capped at 10 MiB. No URL policy applies, so not for URLs a page controls: see
/// the [module docs](self#no-url-policy).
///
/// Use [`simple_get_with`] to send headers, a `User-Agent`, or cookies.
pub async fn simple_get(url: &Url) -> Result<Bytes> {
    simple_get_with(url, &SimpleOptions::default()).await
}

/// [`simple_get`] with explicit request options - see [`SimpleOptions`].
///
/// For a `file:` URL only [`SimpleOptions::max_body`] applies; the rest mean nothing off the
/// network and are ignored.
///
/// ```no_run
/// # async fn example() -> anyhow::Result<()> {
/// use gosub_sonar::{simple_get_with, SimpleOptions};
/// use url::Url;
///
/// let opts = SimpleOptions::default()
///     .with_user_agent("MyBrowser/1.0")
///     .with_cookies("session=abc");
/// let bytes = simple_get_with(&Url::parse("https://example.org")?, &opts).await?;
/// # Ok(())
/// # }
/// ```
pub async fn simple_get_with(url: &Url, opts: &SimpleOptions) -> Result<Bytes> {
    let max_body = opts.max_body;
    match url.scheme() {
        "file" => platform::read_file(url, max_body).await,
        "http" | "https" => {
            refuse_bad_port(url, &opts.allowed_bad_ports)?;
            let deadline = platform::deadline(opts);
            let resp = platform::get(url, opts).await?;
            let status = resp.status();
            if !status.is_success() {
                anyhow::bail!("HTTP {status} fetching {}", without_path(url));
            }
            let (headers, mut stream) = platform::decoded(resp, deadline);
            if let Some(len) = content_length(&headers) {
                if len > max_body {
                    anyhow::bail!("response too large ({len} bytes, limit {max_body} bytes)");
                }
            }
            let mut body = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                body.extend_from_slice(&chunk);
                if body.len() as u64 > max_body {
                    anyhow::bail!("response body exceeds {max_body} bytes");
                }
            }
            Ok(Bytes::from(body))
        }
        scheme => anyhow::bail!("Unsupported URL scheme: {scheme}"),
    }
}

/// The `Content-Length` in `headers`, if one is there and readable.
fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// Perform a one-shot synchronous GET and return the body as bytes.
///
/// Like [`simple_get`] but sync and safe to call from any context (including inside a Tokio
/// runtime). Errors on non-2xx status codes. No URL policy applies here either: see the
/// [module docs](self#no-url-policy).
///
/// Native-only: blocking a thread is impossible on wasm32.
///
/// Use [`sync_get_with`] to send headers, a `User-Agent`, or cookies.
#[cfg(not(target_arch = "wasm32"))]
pub fn sync_get(url: &Url) -> Result<Bytes> {
    sync_get_with(url, &SimpleOptions::default())
}

/// [`sync_get`] with explicit request options - see [`SimpleOptions`].
///
/// Native-only: blocking a thread is impossible on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub fn sync_get_with(url: &Url, opts: &SimpleOptions) -> Result<Bytes> {
    let url = url.clone();
    let opts = opts.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| anyhow::anyhow!("tokio runtime: {e}"))?;
        rt.block_on(simple_get_with(&url, &opts))
    })
    .join()
    .map_err(|_| anyhow::anyhow!("sync_get: HTTP thread panicked"))?
}

/// Perform a one-shot synchronous GET, returning the full response (status, headers, body).
///
/// Safe to call from **any** context — including from within a Tokio async runtime.
/// The request always runs on a dedicated OS thread with its own Tokio runtime, so it
/// never conflicts with an already-active runtime on the calling thread.
///
/// Use this for code that must issue a request synchronously, such as a command line tool. No
/// URL policy applies, and a `file:` URL is read from disk, so not for URLs a page controls: see
/// the [module docs](self#no-url-policy).
///
/// Native-only: blocking a thread is impossible on wasm32.
///
/// Use [`sync_fetch_with`] to send headers, a `User-Agent`, or cookies. Cookies set by the
/// response come back in [`Response::cookies`] either way.
#[cfg(not(target_arch = "wasm32"))]
pub fn sync_fetch(url: &Url) -> Result<Response> {
    sync_fetch_with(url, &SimpleOptions::default())
}

/// [`sync_fetch`] with explicit request options - see [`SimpleOptions`].
///
/// Native-only: blocking a thread is impossible on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub fn sync_fetch_with(url: &Url, opts: &SimpleOptions) -> Result<Response> {
    let url = url.clone();
    let opts = opts.clone();
    std::thread::spawn(move || platform::do_sync_fetch(url, opts))
        .join()
        .map_err(|_| anyhow::anyhow!("sync_fetch: HTTP thread panicked"))?
}

#[cfg(test)]
mod tests {
    #[cfg(not(target_arch = "wasm32"))]
    use super::platform::{allow_redirect, configure, follow, MAX_SIMPLE_REDIRECTS};
    use super::*;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::net::fetcher::DEFAULT_USER_AGENT;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::net::proxy::ProxyRule;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::net::test_support::{RouteConfig, TestServer};
    use url::Url;

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn redirects_are_limited_and_never_downgrade() {
        let u = |s: &str| Url::parse(s).unwrap();
        assert!(allow_redirect(&[u("http://a.test/")], &u("http://b.test/"), &[]).is_ok());
        assert!(allow_redirect(&[u("http://a.test/")], &u("https://b.test/"), &[]).is_ok());
        assert!(allow_redirect(&[u("https://a.test/")], &u("http://b.test/"), &[]).is_err());
        assert!(allow_redirect(
            &[u("https://a.test/"), u("http://b.test/")],
            &u("http://c.test/"),
            &[]
        )
        .is_err());
        assert!(allow_redirect(&[u("http://a.test/")], &u("ftp://b.test/"), &[]).is_err());
        assert!(allow_redirect(&[u("http://a.test/")], &u("http://b.test:25/"), &[]).is_err());
        assert!(refuse_bad_port(&u("http://b.test:6667/"), &[]).is_err());
        assert!(refuse_bad_port(&u("http://b.test:8080/"), &[]).is_ok());
        assert!(allow_redirect(&[u("http://a.test/")], &u("http://b.test:25/"), &[25]).is_ok());
        assert!(refuse_bad_port(&u("http://b.test:6667/"), &[6667]).is_ok());
        // The first URL and MAX_SIMPLE_REDIRECTS - 1 redirects: one more may follow.
        let below = vec![u("http://a.test/"); MAX_SIMPLE_REDIRECTS];
        assert!(allow_redirect(&below, &u("http://b.test/"), &[]).is_ok());
        let at = vec![u("http://a.test/"); MAX_SIMPLE_REDIRECTS + 1];
        assert!(allow_redirect(&at, &u("http://b.test/"), &[]).is_err());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn simple_get_refuses_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let url = Url::from_directory_path(dir.path()).unwrap();
        assert!(simple_get(&url).await.is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn simple_get_reads_file_url() {
        use std::io::Write;
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(b"file content").unwrap();
        let url = Url::from_file_path(f.path()).unwrap();
        let bytes = simple_get(&url).await.unwrap();
        assert_eq!(&bytes[..], b"file content");
    }

    #[test]
    fn sync_get_fetches_from_http_server() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                );
            }
        });
        let url = Url::parse(&format!("http://127.0.0.1:{}/", port)).unwrap();
        let bytes = sync_get(&url).unwrap();
        assert_eq!(&bytes[..], b"hello");
    }

    /// reqwest sets no `User-Agent` of its own, so a builder that does not ask for one sends the
    /// header absent entirely - and servers are entitled to refuse that (Wikimedia answers a
    /// header-less request with 403). Capture the raw request and assert the header is there.
    #[test]
    fn sync_fetch_sends_a_user_agent() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                );
            }
        });
        let url = Url::parse(&format!("http://127.0.0.1:{}/", port)).unwrap();
        let _ = sync_fetch(&url).unwrap();

        let request = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("no request captured");
        let sent = request
            .lines()
            .find_map(|line| {
                line.strip_prefix("user-agent: ")
                    .or_else(|| line.strip_prefix("User-Agent: "))
            })
            .map(str::trim);
        assert_eq!(sent, Some(DEFAULT_USER_AGENT), "request was:\n{request}");
    }

    #[test]
    fn sync_fetch_returns_full_response() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                );
            }
        });
        let url = Url::parse(&format!("http://127.0.0.1:{}/", port)).unwrap();
        let resp = sync_fetch(&url).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(&resp.body[..], b"hello");
        assert!(resp.headers.contains_key("content-type"));
    }

    #[test]
    fn effective_headers_adds_a_cookie_header() {
        let opts = SimpleOptions::default().with_cookies("a=1; b=2");
        let headers = opts.effective_headers().unwrap();
        assert_eq!(headers.get(header::COOKIE).unwrap(), "a=1; b=2");
    }

    /// A `Cookie` header set by hand is the caller being explicit; `cookies` must not clobber it.
    #[test]
    fn effective_headers_keeps_a_hand_written_cookie_header() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "explicit=1".parse().unwrap());
        let opts = SimpleOptions::default()
            .with_headers(headers)
            .with_cookies("ignored=2");
        assert_eq!(
            opts.effective_headers()
                .unwrap()
                .get(header::COOKIE)
                .unwrap(),
            "explicit=1"
        );
    }

    /// A `User-Agent` set by hand is the caller being explicit; neither `user_agent` nor the
    /// default may replace it.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn sync_fetch_keeps_a_hand_written_user_agent() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let srv = rt.block_on(async {
            TestServer::new()
                .route("/ua", RouteConfig::echo_request_header("User-Agent"))
                .start()
                .await
        });

        let mut headers = HeaderMap::new();
        headers.insert(header::USER_AGENT, "Explicit/1.0".parse().unwrap());
        let resp = sync_fetch_with(
            &srv.url("/ua"),
            &SimpleOptions::default().with_headers(headers.clone()),
        )
        .unwrap();
        assert_eq!(&resp.body[..], b"Explicit/1.0");

        let opts = SimpleOptions::default()
            .with_headers(headers)
            .with_user_agent("Ignored/2.0");
        let resp = sync_fetch_with(&srv.url("/ua"), &opts).unwrap();
        assert_eq!(&resp.body[..], b"Explicit/1.0");
    }

    /// Non-ASCII cookies and user agents are sent as UTF-8.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn simple_get_with_sends_non_ascii_values() {
        let srv = TestServer::new()
            .route("/ua", RouteConfig::echo_request_header("User-Agent"))
            .route("/cookie", RouteConfig::echo_cookie_header())
            .start()
            .await;
        let opts = SimpleOptions::default()
            .with_user_agent("Br\u{f6}wser/1.0")
            .with_cookies("sid=1; name=h\u{e9}llo");
        let ua = simple_get_with(&srv.url("/ua"), &opts).await.unwrap();
        assert_eq!(&ua[..], "Br\u{f6}wser/1.0".as_bytes());
        let cookie = simple_get_with(&srv.url("/cookie"), &opts).await.unwrap();
        assert_eq!(&cookie[..], "sid=1; name=h\u{e9}llo".as_bytes());
    }

    /// `u64::MAX` is how a caller says "no cap"; the read limit must not wrap to zero.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn file_reads_take_an_unbounded_cap() {
        use std::io::Write;
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(b"file content").unwrap();
        let url = Url::from_file_path(f.path()).unwrap();
        let opts = SimpleOptions::default().with_max_body(u64::MAX);

        let bytes = simple_get_with(&url, &opts).await.unwrap();
        assert_eq!(&bytes[..], b"file content");
        let resp = sync_fetch_with(&url, &opts).unwrap();
        assert_eq!(&resp.body[..], b"file content");
    }

    #[test]
    fn effective_headers_reports_an_unusable_cookie_value() {
        let err = SimpleOptions::default()
            .with_cookies("bad\nvalue")
            .effective_headers()
            .unwrap_err();
        assert!(
            err.to_string().contains("Cookie"),
            "error should name the header, got: {err}"
        );
    }

    /// The error can end up in a log, so it must not have the cookies in it.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn the_error_for_unusable_cookies_does_not_repeat_them() {
        let url = Url::parse("http://a.test/").unwrap();
        for cookies in ["sid=s3cret\n", "\0sid=s3cret", "a=1; sid=s3cret\x7f; b=2"] {
            let opts = SimpleOptions::default().with_cookies(cookies);
            for err in [
                sync_get_with(&url, &opts).unwrap_err(),
                sync_fetch_with(&url, &opts).unwrap_err(),
            ] {
                assert_eq!(err.to_string(), "unusable Cookie header value");
                // Debug also prints the causes.
                assert!(!format!("{err:?}").contains("s3cret"), "{err:?}");
            }
        }
    }

    /// The options as they were given, without what is secret in them.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn debug_of_the_options_has_no_credentials() {
        let mut headers = HeaderMap::new();
        for name in ["authorization", "proxy-authorization", "cookie"] {
            headers.insert(name, "s3cret".parse().unwrap());
        }
        headers.append("cookie", "s3cret=2".parse().unwrap());
        let mut key = http::HeaderValue::from_static("s3cret");
        key.set_sensitive(true);
        headers.insert("x-api-key", key);
        headers.insert("accept", "text/html".parse().unwrap());
        let opts = SimpleOptions::default()
            .with_headers(headers)
            .with_user_agent("UA/1.0")
            .with_cookies("sid=s3cret");

        let text = format!("{opts:?}");
        for shown in [
            r#""authorization": Sensitive"#,
            r#""proxy-authorization": Sensitive"#,
            r#""cookie": Sensitive, "cookie": Sensitive"#,
            r#""x-api-key": Sensitive"#,
            r#""accept": "text/html""#,
            r#"user_agent: Some("UA/1.0"), cookies: Some("<redacted>")"#,
        ] {
            assert!(text.contains(shown), "{shown} in {text}");
        }
        for text in [text, format!("{opts:#?}")] {
            assert!(!text.contains("s3cret"), "{text}");
        }
        // Only the text: what is sent is not marked.
        assert!(!opts.headers["authorization"].is_sensitive());

        assert_eq!(
            format!("{:?}", SimpleOptions::default()),
            "SimpleOptions { headers: {}, user_agent: None, cookies: None, connect_timeout: 10s, \
             timeout: 30s, max_body: 10485760, proxy: System, allowed_bad_ports: [] }"
        );
    }

    /// Check that no text of `err` has a "s3cret" in it, and that it has `expected`.
    #[cfg(not(target_arch = "wasm32"))]
    #[track_caller]
    fn assert_no_secret(err: anyhow::Error, expected: &str) {
        for text in [
            format!("{err}"),
            format!("{err:#}"),
            format!("{err:?}"),
            format!("{err:#?}"),
        ] {
            assert!(!text.contains("s3cret"), "{text}");
        }
        let text = format!("{err:#}");
        assert!(text.contains(expected), "{expected} in {text}");
    }

    /// Credentials, path and query of a URL can all be secret, and errors end up in logs.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn errors_have_no_credentials_path_or_query() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let srv = rt.block_on(
            TestServer::new()
                .route("/s3cret/404", RouteConfig::status(404, b""))
                .route("/s3cret/hang", RouteConfig::hang_after_connect())
                .route("/s3cret/cut", RouteConfig::drop_mid_body(1, 9))
                .route(
                    "/s3cret/port",
                    RouteConfig::redirect_absolute("http://s3cret:s3cret@b.test:25/s3cret?s3cret"),
                )
                .route(
                    "/s3cret/scheme",
                    RouteConfig::redirect_absolute("ftp://s3cret:s3cret@b.test/s3cret?s3cret"),
                )
                .route(
                    "/s3cret/to-hang",
                    RouteConfig::redirect_to("/s3cret/hang?s3cret"),
                )
                .start(),
        );
        let second = Duration::from_secs(1);
        let opts = SimpleOptions::default()
            .with_timeouts(second, second / 2)
            .with_proxy(ProxyConfig::Disabled);
        let secret = |path: &str| {
            let mut url = srv.url(path);
            url.set_username("s3cret").unwrap();
            url.set_password(Some("s3cret")).unwrap();
            url.set_query(Some("s3cret"));
            url.set_fragment(Some("s3cret"));
            url
        };

        let not_found = format!("HTTP 404 Not Found fetching {}...", srv.url("/"));
        let err = sync_get_with(&secret("/s3cret/404"), &opts).unwrap_err();
        assert_no_secret(err, &not_found);

        let mut bad_port = secret("/s3cret");
        bad_port.set_host(Some("a.test")).unwrap();
        bad_port.set_port(Some(25)).unwrap();
        for (url, expected) in [
            (bad_port, "refusing to fetch http://a.test:25/...: bad port"),
            (
                secret("/s3cret/port"),
                "redirect to a bad port refused: http://b.test:25/...",
            ),
            (
                secret("/s3cret/scheme"),
                "redirect to an unsupported scheme: ftp://b.test/...",
            ),
            (secret("/s3cret/hang"), "error sending request: "),
            (secret("/s3cret/to-hang"), "error sending request: "),
            (secret("/s3cret/cut"), "body"),
            // Too long for the client.
            (
                secret(&format!("/s3cret{}", "a".repeat(70_000))),
                "builder error: ",
            ),
        ] {
            assert_no_secret(sync_get_with(&url, &opts).unwrap_err(), expected);
            assert_no_secret(sync_fetch_with(&url, &opts).unwrap_err(), expected);
        }
    }

    /// On Windows a `file:` URL with a host is a network path.
    #[cfg(unix)]
    #[test]
    fn the_error_for_an_invalid_file_url_has_no_path() {
        let url = Url::parse("file://a.test/s3cret?s3cret").unwrap();
        let expected = "invalid file URL: file://a.test/...";
        assert_no_secret(sync_get(&url).unwrap_err(), expected);
        assert_no_secret(sync_fetch(&url).unwrap_err(), expected);
    }

    #[test]
    fn defaults_match_the_plain_helpers() {
        let opts = SimpleOptions::default();
        assert!(opts.headers.is_empty());
        assert!(opts.user_agent.is_none());
        assert!(opts.cookies.is_none());
        assert_eq!(opts.connect_timeout, Duration::from_secs(10));
        assert_eq!(opts.timeout, Duration::from_secs(30));
        assert_eq!(opts.max_body, MAX_SIMPLE_BODY);
    }

    /// Exactly MAX_SIMPLE_REDIRECTS redirects are followed; one more is an error.
    #[tokio::test(flavor = "current_thread")]
    async fn simple_get_follows_up_to_the_redirect_limit() {
        let max = MAX_SIMPLE_REDIRECTS;
        // /c{n} redirects to /c{n-1}, so /c{n} is a chain of exactly n redirects.
        let mut srv = TestServer::new().route("/c0", RouteConfig::ok(b"end"));
        for n in 1..=max + 1 {
            srv = srv.route(
                &format!("/c{n}"),
                RouteConfig::redirect_to(format!("/c{}", n - 1)),
            );
        }
        let srv = srv.start().await;

        let body = simple_get(&srv.url(&format!("/c{max}"))).await;
        assert_eq!(&body.expect("a chain at the limit")[..], b"end");
        assert!(
            simple_get(&srv.url(&format!("/c{}", max + 1)))
                .await
                .is_err(),
            "one redirect over the limit"
        );
    }

    /// A gzip body comes back decoded, and the request says which codings it takes. The
    /// client decodes nothing itself: `decoded` does, as the fetcher does.
    #[tokio::test(flavor = "current_thread")]
    async fn simple_get_decodes_a_gzip_body() {
        let srv = TestServer::new()
            .route("/gz", RouteConfig::gzip_ok(b"plain text".to_vec()))
            .route("/ae", RouteConfig::echo_request_header("Accept-Encoding"))
            .start()
            .await;
        let body = simple_get(&srv.url("/gz")).await.unwrap();
        assert_eq!(&body[..], b"plain text");
        let body = simple_get(&srv.url("/ae")).await.unwrap();
        assert_eq!(&body[..], b"gzip, br, deflate");
    }

    /// `sync_fetch` decodes too, and its headers describe the body it returns.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn sync_fetch_decodes_a_gzip_body() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let srv = rt.block_on(async {
            TestServer::new()
                .route("/gz", RouteConfig::gzip_ok(b"plain text".to_vec()))
                .start()
                .await
        });
        let resp = sync_fetch(&srv.url("/gz")).unwrap();
        assert_eq!(&resp.body[..], b"plain text");
        assert!(
            !resp.headers.contains_key("content-encoding"),
            "{:?}",
            resp.headers
        );
        assert!(
            !resp.headers.contains_key("content-length"),
            "{:?}",
            resp.headers
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn simple_get_with_sends_custom_headers() {
        let srv = TestServer::new()
            .route("/h", RouteConfig::echo_request_header("X-Custom"))
            .start()
            .await;

        let mut headers = HeaderMap::new();
        headers.insert("X-Custom", "from-caller".parse().unwrap());
        let opts = SimpleOptions::default().with_headers(headers);

        let body = simple_get_with(&srv.url("/h"), &opts).await.unwrap();
        assert_eq!(&body[..], b"from-caller");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn simple_get_with_sends_user_agent() {
        let srv = TestServer::new()
            .route("/ua", RouteConfig::echo_request_header("User-Agent"))
            .start()
            .await;

        let opts = SimpleOptions::default().with_user_agent("MyBrowser/1.0");
        let body = simple_get_with(&srv.url("/ua"), &opts).await.unwrap();
        assert_eq!(&body[..], b"MyBrowser/1.0");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn simple_get_with_sends_cookies() {
        let srv = TestServer::new()
            .route("/c", RouteConfig::echo_cookie_header())
            .start()
            .await;

        let opts = SimpleOptions::default().with_cookies("session=abc; theme=dark");
        let body = simple_get_with(&srv.url("/c"), &opts).await.unwrap();
        assert_eq!(&body[..], b"session=abc; theme=dark");
    }

    /// The plain helpers must keep behaving exactly as before: no cookies, no caller headers.
    #[tokio::test(flavor = "current_thread")]
    async fn simple_get_still_sends_no_cookies() {
        let srv = TestServer::new()
            .route("/c", RouteConfig::echo_cookie_header())
            .start()
            .await;

        let body = simple_get(&srv.url("/c")).await.unwrap();
        assert!(body.is_empty(), "expected no Cookie header, got {body:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn simple_get_with_enforces_the_body_cap() {
        let srv = TestServer::new()
            .route("/big", RouteConfig::ok(vec![b'x'; 4096]))
            .start()
            .await;

        let opts = SimpleOptions::default().with_max_body(1024);
        let err = simple_get_with(&srv.url("/big"), &opts).await.unwrap_err();
        assert!(
            err.to_string().contains("1024"),
            "error should name the cap, got: {err}"
        );

        // The same response is fine under the default cap.
        assert_eq!(simple_get(&srv.url("/big")).await.unwrap().len(), 4096);
    }

    #[test]
    fn sync_get_with_sends_cookies() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let srv = rt.block_on(async {
            TestServer::new()
                .route("/c", RouteConfig::echo_cookie_header())
                .start()
                .await
        });

        let opts = SimpleOptions::default().with_cookies("sid=42");
        let body = sync_get_with(&srv.url("/c"), &opts).unwrap();
        assert_eq!(&body[..], b"sid=42");
    }

    #[test]
    fn sync_fetch_with_sends_headers_and_user_agent() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let srv = rt.block_on(async {
            TestServer::new()
                .route("/ua", RouteConfig::echo_request_header("User-Agent"))
                .route("/h", RouteConfig::echo_request_header("X-Custom"))
                .start()
                .await
        });

        let opts = SimpleOptions::default().with_user_agent("MyBrowser/1.0");
        let resp = sync_fetch_with(&srv.url("/ua"), &opts).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(&resp.body[..], b"MyBrowser/1.0");

        let mut headers = HeaderMap::new();
        headers.insert("X-Custom", "from-caller".parse().unwrap());
        let resp = sync_fetch_with(
            &srv.url("/h"),
            &SimpleOptions::default().with_headers(headers),
        )
        .unwrap();
        assert_eq!(&resp.body[..], b"from-caller");
    }

    /// `sync_fetch` reads `Set-Cookie` off the response; pair it with `with_cookies` and the
    /// caller can carry a session across two one-shot calls by hand.
    #[test]
    fn sync_fetch_with_returns_response_cookies() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let srv = rt.block_on(async {
            TestServer::new()
                .route(
                    "/set",
                    RouteConfig::ok_with_headers(&[("Set-Cookie", "sid=99; Path=/")], b"ok"),
                )
                .start()
                .await
        });

        let resp = sync_fetch_with(&srv.url("/set"), &SimpleOptions::default()).unwrap();
        assert_eq!(resp.cookies.get("sid").map(String::as_str), Some("99"));
    }

    /// The timeout also ends a body that is in already and takes long to decode.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn the_timeout_holds_while_a_body_is_decoded() {
        use std::io::Write;
        let gz = |data: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let member = gz(b"x");
        // 32 MiB of members with a byte each: well within the body limit.
        let body = gz(&gz(&member.repeat((1 << 20) / member.len())).repeat(32));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let srv = rt.block_on(
            TestServer::new()
                .route(
                    "/slow",
                    RouteConfig::ok_with_headers(&[("Content-Encoding", "gzip, gzip, gzip")], body),
                )
                .start(),
        );
        let second = std::time::Duration::from_secs(1);
        let opts = SimpleOptions::default().with_timeouts(second, second / 2);
        let started = std::time::Instant::now();
        let got = sync_get_with(&srv.url("/slow"), &opts);
        let fetched = sync_fetch_with(&srv.url("/slow"), &opts);
        for error in [got.unwrap_err(), fetched.unwrap_err()] {
            assert!(error.to_string().contains("timed out"), "{error}");
        }
        assert!(started.elapsed() < 3 * second, "{:?}", started.elapsed());
    }

    /// Stands in for every `http` host as the proxy they are all reached through. Answers each
    /// request with a redirect to the next of `locations`, and the one after them with a 200.
    /// Returns its address and the head of each request it got, in lowercase.
    #[cfg(not(target_arch = "wasm32"))]
    fn redirecting_proxy(locations: &[&str]) -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let end = "Content-Length: 0\r\nConnection: close\r\n\r\n";
        let mut responses: Vec<String> = locations
            .iter()
            .map(|to| format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\n{end}"))
            .collect();
        responses.push(format!("HTTP/1.1 200 OK\r\n{end}"));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let head: Vec<String> = BufReader::new(&stream)
                    .lines()
                    .map(|line| line.unwrap().to_ascii_lowercase())
                    .take_while(|line| !line.is_empty())
                    .collect();
                let _ = tx.send(head.join("\n"));
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (address, rx)
    }

    /// Options with a cookie, an `Authorization` and a header that is no credential.
    #[cfg(not(target_arch = "wasm32"))]
    fn with_credentials(proxy: ProxyConfig) -> SimpleOptions {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer token".parse().unwrap());
        headers.insert("x-other", "kept".parse().unwrap());
        SimpleOptions::default()
            .with_headers(headers)
            .with_cookies("sid=42")
            .with_proxy(proxy)
    }

    /// Whether a request with this head carries the cookie and the `Authorization` of
    /// [`with_credentials`]: both or neither.
    #[cfg(not(target_arch = "wasm32"))]
    fn carries_credentials(head: &str) -> bool {
        let cookie = head.contains("\ncookie: sid=42");
        assert_eq!(cookie, head.contains("\nauthorization: bearer token"));
        assert!(head.contains("\nx-other: kept"), "{head}");
        cookie
    }

    /// Once a redirect has left the origin the credentials are gone for the rest of the chain:
    /// also for a second request to the new origin, and for one back to the first.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn credentials_are_dropped_for_good_at_a_redirect_to_another_origin() {
        // Where http://a.test/ leads to, and which requests carry the credentials.
        let chains: [(&[&str], &[bool]); 7] = [
            (&["/x", "http://a.test:80/y"], &[true, true, true]),
            (&["http://b.test/x", "/y"], &[true, false, false]),
            (
                &["http://b.test/x", "/y", "/z"],
                &[true, false, false, false],
            ),
            (&["http://sub.a.test/x", "/y"], &[true, false, false]),
            (&["http://a.test:8080/x", "/y"], &[true, false, false]),
            (
                &["/x", "http://b.test/", "http://c.test/", "/y"],
                &[true, true, false, false, false],
            ),
            (
                &["http://b.test/x", "http://a.test/y", "/z"],
                &[true, false, false, false],
            ),
        ];
        type Get = fn(&Url, &SimpleOptions) -> Result<()>;
        let helpers: [(&str, Get); 3] = [
            ("simple_get", |url, opts| {
                let rt = tokio::runtime::Runtime::new().unwrap();
                rt.block_on(simple_get_with(url, opts)).map(drop)
            }),
            ("sync_get", |url, opts| sync_get_with(url, opts).map(drop)),
            ("sync_fetch", |url, opts| {
                sync_fetch_with(url, opts).map(drop)
            }),
        ];
        let from = Url::parse("http://a.test/").unwrap();
        for (name, get) in helpers {
            for (locations, expected) in chains {
                let (proxy, requests) = redirecting_proxy(locations);
                get(&from, &with_credentials(ProxyConfig::single(proxy))).unwrap();
                let sent: Vec<bool> = requests
                    .try_iter()
                    .map(|head| carries_credentials(&head))
                    .collect();
                assert_eq!(sent, expected, "{name} {locations:?}");
            }
        }
    }

    /// `user:password@` in the URL is sent instead of the `Authorization` from the options, and
    /// is dropped like it. One in a `Location` is never sent.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn url_credentials_are_dropped_at_a_redirect_to_another_origin() {
        let (proxy, requests) = redirecting_proxy(&[
            "/x",
            "http://me:too@a.test/y",
            "http://me:too@b.test/",
            "/z",
        ]);
        let url = Url::parse("http://user:pw@a.test/").unwrap();
        let opts = with_credentials(ProxyConfig::single(proxy));
        simple_get_with(&url, &opts).await.unwrap();

        let sent: Vec<Option<String>> = requests
            .try_iter()
            .map(|head| {
                assert!(!head.contains('@'), "{head}");
                head.lines()
                    .find_map(|line| line.strip_prefix("authorization: "))
                    .map(str::to_owned)
            })
            .collect();
        // user:pw, in lowercase as the whole head is.
        let basic = Some("basic dxnlcjpwdw==".to_owned());
        assert_eq!(sent, [basic.clone(), basic.clone(), basic, None, None]);
    }

    /// Every request through a proxy gets the credentials of that proxy, and one that goes
    /// direct never does.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn proxy_credentials_go_to_the_proxy_only() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::redirect_to("/y"))
            .route("/y", RouteConfig::echo_request_headers())
            .start()
            .await;
        let direct = srv.url("/x").to_string();
        let (proxy, requests) = redirecting_proxy(&["http://b.test/", &direct]);
        let rule = ProxyRule::http(format!("http://user:pw@{proxy}")).bypassing("127.0.0.1");
        let opts = with_credentials(ProxyConfig::Rules(vec![rule]));
        let url = Url::parse("http://a.test/").unwrap();
        let last = simple_get_with(&url, &opts).await.unwrap();

        let proxied: Vec<String> = requests.try_iter().collect();
        assert_eq!(proxied.len(), 2);
        for head in proxied {
            assert!(head.contains("\nproxy-authorization: basic "), "{head}");
        }
        let last = String::from_utf8_lossy(&last).to_ascii_lowercase();
        assert!(last.contains("x-other: kept"), "{last}");
        assert!(!last.contains("authorization"), "{last}");
    }

    /// Host and port stay the same, so only the scheme tells the two origins apart. The client
    /// is built here because [`SimpleOptions`] cannot trust the test server's certificate.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn credentials_are_dropped_at_a_redirect_to_another_scheme() {
        let srv = TestServer::new()
            .tls("a.test")
            .route("/x", RouteConfig::redirect_absolute("https://a.test/y"))
            .route("/y", RouteConfig::echo_request_headers())
            .start()
            .await;
        let (proxy, requests) = redirecting_proxy(&["https://a.test/x"]);
        let opts = with_credentials(ProxyConfig::Rules(vec![ProxyRule::http(proxy)]));
        let cert = reqwest::Certificate::from_pem(srv.cert_pem().unwrap()).unwrap();
        let builder = reqwest::Client::builder()
            .tls_certs_only([cert])
            .resolve("a.test", srv.socket_addr());
        let client = configure(&opts, builder).unwrap().build().unwrap();

        let url = Url::parse("http://a.test:443/").unwrap();
        let resp = follow(&client, &url, &opts).await.unwrap();
        assert_eq!(resp.url().as_str(), "https://a.test/y");
        assert!(carries_credentials(&requests.try_recv().unwrap()));
        let last = resp.text().await.unwrap().to_ascii_lowercase();
        assert!(!carries_credentials(&format!("\n{last}")), "{last}");
    }

    /// reqwest leaves a username that is not UTF-8 in the URL. It must not get out from there.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn undecodable_url_credentials_are_not_sent() {
        let (proxy, requests) = redirecting_proxy(&["/x", "http://b.test/"]);
        let opts = SimpleOptions::default().with_proxy(ProxyConfig::single(proxy));
        let url = Url::parse("http://%FF:secret@a.test/").unwrap();
        simple_get_with(&url, &opts).await.unwrap();

        let heads: Vec<String> = requests.try_iter().collect();
        assert_eq!(heads.len(), 3);
        for head in heads {
            assert!(!head.contains("secret"), "{head}");
        }
    }

    /// Of a header that is in the options twice the last one is sent.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn the_last_of_a_repeated_header_is_sent() {
        let srv = TestServer::new()
            .route("/h", RouteConfig::echo_request_header("X-Custom"))
            .start()
            .await;
        let mut headers = HeaderMap::new();
        headers.append("x-custom", "one".parse().unwrap());
        headers.append("x-custom", "two".parse().unwrap());
        let opts = SimpleOptions::default().with_headers(headers);
        let body = simple_get_with(&srv.url("/h"), &opts).await.unwrap();
        assert_eq!(&body[..], b"two");
    }

    /// A redirect that [`allow_redirect`] refuses fails the call, before anything is sent.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_redirect_fails_the_call() {
        for (to, why) in [
            ("http://b.test:25/", "bad port"),
            ("ftp://b.test/", "unsupported scheme"),
            // No `Uri`, so not followed: the redirect is the answer, which is no 2xx.
            ("file:///etc/hostname", "HTTP 302"),
        ] {
            let (proxy, requests) = redirecting_proxy(&[to]);
            let opts = SimpleOptions::default().with_proxy(ProxyConfig::single(proxy));
            let url = Url::parse("http://a.test/").unwrap();
            let err = simple_get_with(&url, &opts).await.unwrap_err();
            assert!(err.to_string().contains(why), "{to}: {err}");
            assert_eq!(requests.try_iter().count(), 1, "{to}");
        }
    }

    /// From `https` a redirect to `http` is refused as well.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirect_from_https_to_http_fails_the_call() {
        let srv = TestServer::new()
            .tls("a.test")
            .route("/x", RouteConfig::redirect_absolute("http://b.test/"))
            .start()
            .await;
        let opts = SimpleOptions::default().with_proxy(ProxyConfig::Disabled);
        let cert = reqwest::Certificate::from_pem(srv.cert_pem().unwrap()).unwrap();
        let builder = reqwest::Client::builder()
            .tls_certs_only([cert])
            .resolve("a.test", srv.socket_addr());
        let client = configure(&opts, builder).unwrap().build().unwrap();
        let url = Url::parse("https://a.test/x").unwrap();
        let err = follow(&client, &url, &opts).await.unwrap_err();
        assert!(err.to_string().contains("https to http"), "{err}");
    }

    /// The `Referer` of each request, in lowercase, when `url` is fetched with `headers` and
    /// redirects to each of `locations` in turn.
    #[cfg(not(target_arch = "wasm32"))]
    async fn referers(url: &str, headers: HeaderMap, locations: &[&str]) -> Vec<Option<String>> {
        let (proxy, requests) = redirecting_proxy(locations);
        let opts = SimpleOptions::default()
            .with_headers(headers)
            .with_proxy(ProxyConfig::single(proxy));
        let url = Url::parse(url).unwrap();
        simple_get_with(&url, &opts).await.unwrap();
        requests
            .try_iter()
            .map(|head| {
                head.lines()
                    .find_map(|line| line.strip_prefix("referer: "))
                    .map(str::to_owned)
            })
            .collect()
    }

    /// A redirected request names the URL it came from, without its credentials and fragment,
    /// and to another origin only the origin of it.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirected_request_has_a_referer() {
        // Where http://user:pw@a.test/s?t=1#top leads to, and the `Referer` of each request
        // after the first.
        let chains: [(&[&str], &[Option<&str>]); 7] = [
            (
                &["/x?q=1#part", "/y"],
                &[Some("http://a.test/s?t=1"), Some("http://a.test/x?q=1")],
            ),
            (&["http://b.test/"], &[Some("http://a.test/")]),
            (&["http://sub.a.test/"], &[Some("http://a.test/")]),
            (&["http://a.test:8080/"], &[Some("http://a.test/")]),
            // Within the new origin it is that origin's own URL.
            (
                &["http://b.test:81/x?q=1", "/y", "http://a.test/"],
                &[
                    Some("http://a.test/"),
                    Some("http://b.test:81/x?q=1"),
                    Some("http://b.test:81/"),
                ],
            ),
            (
                &["http://me:too@b.test/x", "http://c.test/"],
                &[Some("http://a.test/"), Some("http://b.test/")],
            ),
            // Loopback is secure and b.test is not, so nothing goes from the one to the other.
            (
                &["http://localhost/x", "/y", "http://b.test/", "/z"],
                &[
                    Some("http://a.test/"),
                    Some("http://localhost/x"),
                    None,
                    Some("http://b.test/"),
                ],
            ),
        ];
        for (locations, expected) in chains {
            let url = "http://user:pw@a.test/s?t=1#top";
            let sent = referers(url, HeaderMap::new(), locations).await;
            assert_eq!(sent[0], None, "{locations:?}");
            let sent: Vec<_> = sent[1..].iter().map(Option::as_deref).collect();
            assert_eq!(sent, expected, "{locations:?}");
        }
    }

    /// A URL over 4096 bytes is cut down to its origin, also within the origin.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_long_referer_is_only_the_origin() {
        let long = format!("/{}", "l".repeat(5000));
        let sent = referers("http://a.test/s", HeaderMap::new(), &[&long, "/y"]).await;
        let sent: Vec<_> = sent.iter().map(Option::as_deref).collect();
        assert_eq!(
            sent,
            [None, Some("http://a.test/s"), Some("http://a.test/")]
        );
    }

    /// Credentials and a fragment are taken out of the caller's `Referer`, on the first request
    /// too. One without them is sent as it was written.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_referer_of_the_caller_loses_credentials_and_fragment() {
        let cases: [(&[u8], Option<&str>); 16] = [
            (
                b"http://u:p@doc.test/p?q=1#f",
                Some("http://doc.test/p?q=1"),
            ),
            (b"http://u@doc.test/", Some("http://doc.test/")),
            (b"http://doc.test/p#f", Some("http://doc.test/p")),
            (b"ftp://u:p@doc.test/", Some("ftp://doc.test/")),
            (b"//u:p@doc.test/p?q=1#f", Some("http://doc.test/p?q=1")),
            (b"http:\\\\u:p@doc.test/", Some("http://doc.test/")),
            (b"http:u:p@doc.test/", Some("http://doc.test/")),
            (b"/p?q=1#f", Some("http://a.test/p?q=1")),
            (b"#f", Some("http://a.test/s")),
            // No URL, so there is no telling what is in it.
            (b"http://u:p@[doc.test/", None),
            (b"http://u:p@doc.test/caf\xe9#f", None),
            (b"http://doc.test", Some("http://doc.test")),
            (
                b"http://doc.test?to=u@b.test",
                Some("http://doc.test?to=u@b.test"),
            ),
            (b"/p?q=1", Some("/p?q=1")),
            (b"no url", Some("no url")),
            (b"", Some("")),
        ];
        for (own, expected) in cases {
            let mut headers = HeaderMap::new();
            let value = http::HeaderValue::from_bytes(own).unwrap();
            headers.insert(header::REFERER, value);
            let sent = referers("http://a.test/s", headers, &["/x", "http://b.test/"]).await;
            let sent: Vec<_> = sent.iter().map(Option::as_deref).collect();
            let own = String::from_utf8_lossy(own);
            assert_eq!(sent, [expected, expected, None], "{own}");
        }
    }

    /// A `Referer` from the options is not replaced until a redirect leaves the origin. From
    /// there on there is none.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_referer_of_the_caller_stays_within_the_origin() {
        let referer = "http://doc.test/p?q=1";
        let own = Some(referer);
        let chains: [(&[&str], &[Option<&str>]); 3] = [
            (&["/x", "/y"], &[own, own, own]),
            (&["/x", "http://b.test/", "/y"], &[own, own, None, None]),
            (&["http://b.test/", "http://a.test/"], &[own, None, None]),
        ];
        for (locations, expected) in chains {
            let mut headers = HeaderMap::new();
            headers.insert(header::REFERER, referer.parse().unwrap());
            let sent = referers("http://a.test/", headers, locations).await;
            let sent: Vec<_> = sent.iter().map(Option::as_deref).collect();
            assert_eq!(sent, expected, "{locations:?}");
        }
    }

    /// Only a redirect status with a usable `Location` is followed; anything else is the answer.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_redirect_without_a_location_is_the_answer() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let srv = rt.block_on(async {
            TestServer::new()
                .route("/none", RouteConfig::no_location_redirect())
                .route(
                    "/long",
                    RouteConfig::redirect_to(format!("/{}", "a".repeat(70_000))),
                )
                .route("/307", RouteConfig::redirect_307("/end"))
                .route(
                    "/201",
                    RouteConfig::ok_with_headers(&[("Location", "/end")], b"made"),
                )
                .route("/end", RouteConfig::ok(b"end"))
                .start()
                .await
        });
        let resp = sync_fetch(&srv.url("/none")).unwrap();
        assert!((300..400).contains(&resp.status), "{}", resp.status);
        assert_eq!(sync_fetch(&srv.url("/long")).unwrap().status, 302);
        assert_eq!(&sync_fetch(&srv.url("/307")).unwrap().body[..], b"end");
        assert_eq!(&sync_fetch(&srv.url("/201")).unwrap().body[..], b"made");
    }

    /// The timeout is for the whole chain: every hop here is well within it.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn the_timeout_covers_all_redirects() {
        let mut srv = TestServer::new().route("/c0", RouteConfig::ok(b"end"));
        for n in 1..=8 {
            srv = srv.route(
                &format!("/c{n}"),
                RouteConfig::redirect_with_delay(
                    format!("/c{}", n - 1),
                    Duration::from_millis(250),
                ),
            );
        }
        let srv = srv.start().await;
        let opts =
            SimpleOptions::default().with_timeouts(Duration::from_secs(1), Duration::from_secs(1));
        let err = simple_get_with(&srv.url("/c8"), &opts).await.unwrap_err();
        let err = err.downcast::<reqwest::Error>().unwrap();
        assert!(err.is_timeout(), "{err:?}");
    }

    /// The one-shot helpers take response heads as large as the fetcher does: 5000 header lines
    /// over HTTP/1.1 and less than 192 KiB of them over HTTP/2.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_response_head_can_be_as_large_as_in_the_fetcher() {
        use crate::net::test_support::LargeHeadServer;
        for (http2, sizes) in [
            (false, [101, 5000, 5001]),
            (true, [20_000, 192 * 1024 - 1, 192 * 1024]),
        ] {
            let srv = LargeHeadServer::start(http2).await;
            let opts = SimpleOptions::default().with_proxy(ProxyConfig::Disabled);
            let builder = reqwest::Client::builder()
                .tls_certs_only([reqwest::Certificate::from_pem(&srv.cert_pem).unwrap()])
                .resolve("a.test", srv.addr);
            let client = configure(&opts, builder).unwrap().build().unwrap();
            let mut loaded = Vec::new();
            for n in sizes {
                loaded.push(follow(&client, &srv.url(n), &opts).await.is_ok());
            }
            assert_eq!(loaded, [true, true, false], "http2: {http2}");
        }
    }
}
