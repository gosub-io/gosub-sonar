//! Core types for fetch requests, responses, errors, and priorities.

use crate::net::cache::CacheMode;
use crate::net::cors::{self, CorsError, ResponseTainting};
use crate::net::fetch_metadata::{RequestDestination, RequestMode};
use crate::net::mixed_content::{host_and_port, MixedContentPolicy, Requester};
use crate::net::referrer::{self, ReferrerPolicy};
use crate::net::request_ref::RequestReference;
use crate::net::retry::RetryPolicy;
use crate::net::shared_body::SharedBody;
use crate::net::tls::{TlsError, TlsRecord};
use crate::net::transport::TransportError;
use crate::net::utils::{header_value, normalize_url, short_hash, BytesAsyncReader};
use crate::types::{PeekBuf, RequestId};
use bytes::Bytes;
use http::{header, HeaderMap, HeaderName, Method};
use std::fmt::{Debug, Display};
use std::hash::Hash;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, ReadBuf};
use url::{Origin, Position, Url};

#[cfg_attr(not(target_arch = "wasm32"), path = "types/native.rs")]
#[cfg_attr(target_arch = "wasm32", path = "types/wasm.rs")]
mod platform;

/// Priority of the scheduled request. Documents usually have high priority, while images have low.
/// Currently, the scheduler uses a round-robin system to load resources
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub enum Priority {
    /// Fetched before all lower priorities (e.g. primary documents)
    High,
    /// Default priority for most resources
    #[default]
    Normal,
    /// Fetched after normal-priority resources (e.g. images)
    Low,
    /// Only fetched when nothing else is pending (e.g. prefetches)
    Idle,
}

impl Display for Priority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Priority::High => "High",
            Priority::Normal => "Normal",
            Priority::Low => "Low",
            Priority::Idle => "Idle",
        };
        f.write_str(s)
    }
}

/// Broad category of the resource being fetched.
///
/// Callers that need finer-grained classification can extend this at the
/// application layer; the net crate only uses these values for logging and
/// to pass them back through [`crate::net::fetcher_context::FetcherContext::observer_for`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum ResourceKind {
    /// Top-level or primary resource (e.g. a document, feed, or binary download)
    #[default]
    Primary,
    /// Secondary asset loaded on behalf of a primary resource (e.g. image, font, script)
    Asset,
    /// Other or unspecified resource kind
    Other,
}

/// Who or what triggered the fetch.
///
/// Passed back through [`crate::net::fetcher_context::FetcherContext::observer_for`], and
/// [`User`](Initiator::User) marks a navigation request (see
/// [`RequestDestination::is_navigation`]) as user-activated, which sends `Sec-Fetch-User: ?1` —
/// see [`fetch_metadata`](crate::net::fetch_metadata).
/// The net crate does not alter scheduling based on this value.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum Initiator {
    /// Triggered by a user action (e.g. address bar, link click, button)
    #[default]
    User,
    /// Triggered programmatically by the application
    Application,
    /// Other or unspecified initiator
    Other,
}

/// Metadata returned by the FetchResult
///
/// Non-exhaustive: the fetcher constructs these, and gains fields to report as it learns
/// to report more.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct FetchResultMeta {
    /// Final URL after redirects, with the fragment this request asked for unless a redirect
    /// named one of its own. On wasm32 the browser does not tell what a redirect named.
    pub final_url: Url,
    /// HTTP status code
    pub status: u16,
    /// HTTP status reason phrase
    pub status_text: String,
    /// Response headers
    pub headers: HeaderMap,
    /// Length of the content (if known from headers)
    pub content_length: Option<u64>,
    /// Content-Type header (if any)
    pub content_type: Option<String>,
    /// True if the response has a body (e.g. HEAD requests do not)
    pub has_body: bool,
    /// Whether this response came out of the HTTP cache instead of the network. True both for a
    /// stored response used as is and for one a `304` confirmed. See
    /// [`cache`](mod@crate::net::cache).
    pub from_cache: bool,
    /// How much of this response the initiating document's scripts may read. The fetcher
    /// annotates; enforcing the visibility boundary is the embedder's job — see
    /// [`readable_headers`](Self::readable_headers) and [`cors`].
    ///
    /// On wasm32 it is worked out from the first URL and the final one, as the redirects between
    /// them are not seen. The browser has already filtered what its `fetch()` exposes.
    pub tainting: ResponseTainting,
    /// The address the response came from: the peer of the connection the final hop was read
    /// from, or for a cached response, of the one it was stored (or last confirmed by a `304`)
    /// from. Unlike a fresh lookup of the host, this cannot be answered differently by a
    /// rebinding DNS server, so it is what to judge the response's network by - a document
    /// served from a private address may be allowed to reach its neighbours, one served from
    /// a public address may not.
    ///
    /// `None` when there was no connection (a synthetic result), when the request went through
    /// a proxy (the peer is then the proxy, which says nothing about the host), or when the
    /// client does not say (wasm32, where the browser connects).
    pub peer_addr: Option<std::net::SocketAddr>,
    /// The TLS handshake of the connection the final hop was read from: the certificate chain
    /// and what the verifier made of it. For a cached response, that of the connection it was
    /// stored (or last confirmed by a `304`) from. Through a proxy it is the host's all the
    /// same, never that of an `https` proxy.
    ///
    /// `None` for `http`, a synthetic result, and on wasm32, where the browser does TLS. Also
    /// for an `https` response whose record is gone, since a client keeps those of the
    /// connections used last: so `None` on `https` means not known, not insecure.
    pub tls: Option<Arc<TlsRecord>>,
    /// Whether the fragment of `final_url` came from a `Location` and not from the request.
    pub(crate) fragment_from_redirect: bool,
}

impl FetchResultMeta {
    /// Metadata for a result the fetcher did not produce.
    ///
    /// Not everything a browser loads comes off the network: `file://` reads, engine
    /// internal pages and inline documents all need a [`FetchResult`] to hand onward, and
    /// this struct is `#[non_exhaustive]` so an embedder cannot build one with a struct
    /// literal. Start from here and assign the public fields that apply:
    ///
    /// ```
    /// # use gosub_sonar::FetchResultMeta;
    /// # use url::Url;
    /// let url = Url::parse("file:///tmp/page.html").unwrap();
    /// let mut meta = FetchResultMeta::synthetic(url);
    /// meta.content_type = Some("text/html".into());
    /// meta.has_body = true;
    /// ```
    ///
    /// Defaults describe a successful, same-origin, non-cached response with no body and
    /// no headers: status 200 `OK`, [`ResponseTainting::Basic`], `from_cache` false, no
    /// [`peer_addr`](Self::peer_addr) and no [`tls`](Self::tls).
    #[must_use]
    pub fn synthetic(final_url: Url) -> Self {
        Self {
            final_url,
            status: 200,
            status_text: "OK".to_string(),
            headers: HeaderMap::new(),
            content_length: None,
            content_type: None,
            has_body: false,
            from_cache: false,
            tainting: ResponseTainting::default(),
            peer_addr: None,
            tls: None,
            fragment_from_redirect: false,
        }
    }

    /// The header view scripts may read, per this response's [`tainting`](Self::tainting):
    /// everything but `Set-Cookie` for a basic response, the CORS-safelisted set plus
    /// `Access-Control-Expose-Headers` for a CORS response, nothing for an opaque one.
    ///
    /// `credentials_include` is whether the request was made with
    /// [`RequestCredentials::Include`] — it decides whether a `*` in
    /// `Access-Control-Expose-Headers` counts as a wildcard. [`headers`](Self::headers)
    /// itself stays complete either way.
    pub fn readable_headers(&self, credentials_include: bool) -> HeaderMap {
        cors::readable_headers(self.tainting, &self.headers, credentials_include)
    }
}

/// Why a request hop was refused. The refused hop is never sent.
///
/// Carried by [`NetError::Blocked`] and [`NetEvent::Blocked`](crate::net::events::NetEvent::Blocked)
/// so callers can distinguish a deliberate refusal from a transport failure without matching on
/// error strings.
///
/// Non-exhaustive: new policies get their own reason, so a `match` over this needs a catch-all
/// arm.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum BlockReason {
    /// An insecure sub-resource was requested by a secure document.
    /// See [`mixed_content`](crate::net::mixed_content).
    MixedContent,
    /// Rejected by [`FetcherContext::is_url_allowed`](crate::net::fetcher_context::FetcherContext::is_url_allowed).
    UrlPolicy,
    /// The URL scheme is not `http` or `https`.
    UnsupportedScheme,
    /// Refused by CORS — the carried [`CorsError`] says which rule.
    /// See [`cors`].
    Cors(CorsError),
    /// The request required a stored response ([`CacheMode::OnlyIfCached`], or
    /// `Cache-Control: only-if-cached`) and the cache had none.
    NotCached,
    /// The URL's port is one the Fetch standard refuses (SMTP, IRC, FTP, ...).
    /// See [`port_blocking`](crate::net::port_blocking).
    BadPort,
    /// A request with an initiating origin used `CONNECT`, `TRACE` or `TRACK`, which web
    /// content may not send. See [`is_forbidden_method`](crate::net::cors::is_forbidden_method).
    ForbiddenMethod,
    /// The [`DnsResolver`](crate::net::dns::DnsResolver)'s policy refused the host or the
    /// addresses it resolved to: its lookup failed with
    /// [`DnsFailureKind::Refused`](crate::net::transport::DnsFailureKind::Refused). Through a
    /// proxy that is the proxy's host, which the resolver is asked about instead of the target,
    /// and the request is blocked at the target's URL all the same. Native only.
    DnsPolicy,
}

impl Display for BlockReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            BlockReason::MixedContent => "mixed content",
            BlockReason::UrlPolicy => "blocked by URL policy",
            BlockReason::UnsupportedScheme => "unsupported URL scheme",
            BlockReason::NotCached => "not in the cache",
            BlockReason::BadPort => "bad port",
            BlockReason::ForbiddenMethod => "forbidden method",
            BlockReason::DnsPolicy => "refused by DNS policy",
            BlockReason::Cors(err) => return write!(f, "CORS: {err}"),
        };
        f.write_str(s)
    }
}

/// Why a hop was rewritten from `http` to `https` before it was sent.
///
/// Carried by [`NetEvent::SecurityUpgraded`](crate::net::events::NetEvent::SecurityUpgraded).
/// The upgraded request is sent. Compare [`BlockReason`], where it is not.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum UpgradeReason {
    /// The host has a stored HSTS policy (RFC 6797). See [`hsts`](crate::net::hsts).
    Hsts,
    /// An insecure subresource of a secure document was upgraded instead of blocked.
    /// See [`MixedContentPolicy::Upgrade`].
    MixedContent,
}

impl Display for UpgradeReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            UpgradeReason::Hsts => "HSTS",
            UpgradeReason::MixedContent => "mixed content",
        })
    }
}

/// The other end of the connection a hop's response was read from.
///
/// Carried by [`NetEvent::ResponseConnection`](crate::net::events::NetEvent::ResponseConnection).
/// Classified by the same rule as [`FetchResultMeta::peer_addr`], which holds the `Origin`
/// address and is `None` in the other cases.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum ConnectionPeer {
    /// The host itself: the request was not proxied.
    Origin(std::net::SocketAddr),
    /// The proxy (http, https or socks) the request went through. The address is the proxy's
    /// and says nothing about the host's.
    Proxy(std::net::SocketAddr),
    /// The client reported no address, or the policy cannot say whether the request was
    /// proxied ([`ProxyPolicy::proxied`](crate::net::fetch::ProxyPolicy::proxied) unset).
    Unknown,
}

/// One way a hop differs from what the caller asked for, when a policy changed it instead of
/// refusing it.
///
/// Carried by [`NetEvent::RequestModified`](crate::net::events::NetEvent::RequestModified).
/// The request is still sent. Most of these cannot be seen in the response, so the event is
/// the only record of them.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum RequestChange {
    /// A `user:password@` in the URL was removed. The client would otherwise turn it into an
    /// `Authorization` header. Reported for the initial URL and for each `Location`.
    UrlCredentialsRemoved,
    /// The referrer policy trimmed or suppressed the `Referer` for this hop. A referrer longer
    /// than 4096 bytes is also cut to its origin, whatever the policy.
    ReferrerReduced {
        /// The referrer as it would go out with no policy. That is the caller's referrer without its
        /// fragment and credentials.
        from: Url,
        /// What is sent instead. `None` when no `Referer` is sent.
        to: Option<Url>,
        /// The policy in force for this hop. A redirect can change it.
        policy: ReferrerPolicy,
    },
    /// `Origin` is sent as `null` because the redirect chain left the initiating origin and
    /// then moved to another one (the Fetch tainted origin flag). Reported once, on the first
    /// hop it applies to.
    OriginTainted,
    /// `Origin` is sent as `null` because the referrer policy hides the origin from this
    /// target, the same way it hides the `Referer`.
    OriginHidden {
        /// The policy in force for this hop.
        policy: ReferrerPolicy,
    },
    /// Cookies and server credentials were not attached to this hop, because it leaves the
    /// initiating origin and the request's credentials mode is
    /// [`RequestCredentials::SameOrigin`]. Not reported for
    /// [`RequestCredentials::Omit`], which withholds them on every hop by request.
    CredentialsWithheld,
    /// Headers the caller set were removed because a redirect crossed origins
    /// (RFC 9110 section 15.4). Only headers that were present and are not recomputed for the
    /// next hop are listed. Cookies from the jar are fetched again for the new origin and are
    /// not listed.
    SensitiveHeadersStripped {
        /// The removed headers.
        headers: Vec<HeaderName>,
    },
    /// Headers the caller set were not sent. `Content-Length` and `Transfer-Encoding` frame the
    /// message and are worked out from the body (RFC 9112 section 6), so a caller's value is
    /// never sent. On a request with an initiating origin, every forbidden request-header
    /// (Fetch section 2.2.2, see
    /// [`is_forbidden_request_header_value`](crate::net::cors::is_forbidden_request_header_value))
    /// is removed too: those are the user agent's to set, not web content's. Reported once, on
    /// the first hop.
    ///
    /// Reported later for a `Proxy-Authorization` alone, when
    /// [`Fetcher::reload_proxy_settings`](crate::net::fetcher::Fetcher::reload_proxy_settings) has
    /// changed the hop's proxy since the request started.
    HeadersRemoved {
        /// The removed headers.
        headers: Vec<HeaderName>,
    },
    /// A redirect changed the method, and any request body was dropped with it: a `POST` on a
    /// 301 or 302, any method but `GET` and `HEAD` on a 303 (Fetch §4.5).
    MethodDowngraded {
        /// The method of the hop that answered with the redirect.
        from: Method,
        /// The method of the next hop.
        to: Method,
    },
}

impl Display for RequestChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestChange::UrlCredentialsRemoved => f.write_str("removed credentials from the URL"),
            RequestChange::ReferrerReduced {
                from,
                to: Some(to),
                policy,
            } => write!(f, "referrer {from} reduced to {to} by {policy}"),
            RequestChange::ReferrerReduced {
                from,
                to: None,
                policy,
            } => write!(f, "referrer {from} suppressed by {policy}"),
            RequestChange::OriginTainted => f.write_str("origin sent as null after a redirect"),
            RequestChange::OriginHidden { policy } => {
                write!(f, "origin sent as null by {policy}")
            }
            RequestChange::CredentialsWithheld => {
                f.write_str("credentials withheld from a cross-origin hop")
            }
            RequestChange::SensitiveHeadersStripped { headers } => {
                f.write_str("stripped headers on a cross-origin redirect:")?;
                for h in headers {
                    write!(f, " {h}")?;
                }
                Ok(())
            }
            RequestChange::HeadersRemoved { headers } => {
                f.write_str("removed headers the caller set:")?;
                for h in headers {
                    write!(f, " {h}")?;
                }
                Ok(())
            }
            RequestChange::MethodDowngraded { from, to } => {
                write!(f, "method changed from {from} to {to} by a redirect")
            }
        }
    }
}

/// Network-level errors.
///
/// Those of the [`Fetcher`](crate::net::fetcher::Fetcher) leave the path and query of a URL out
/// of their text, `Debug` included: either can hold a token. The `url` fields have all of it.
#[derive(thiserror::Error, Clone)]
pub enum NetError {
    /// Request hop refused by policy. Applies to the initial URL and to every redirect target.
    #[error("net error: blocked: {reason}")]
    Blocked {
        /// Why the request was refused
        reason: BlockReason,
        /// URL that was refused. On a redirect chain this is the hop that was blocked,
        /// not the URL originally requested.
        url: Url,
    },

    /// A proxy wants credentials before it opens a tunnel: it answered the `CONNECT` for an
    /// `https` request with `407` (RFC 9110 §15.5.8). Nothing reached the server.
    ///
    /// The client gives no access to the proxy's `Proxy-Authenticate`, so there is no challenge
    /// to answer; a plain-`http` request through a proxy gets its `407` as a response and goes
    /// to the auth hook instead. An embedder prompts for the proxy's credentials and builds a
    /// fetcher with them ([`ProxyRule::with_basic_auth`](crate::net::proxy::ProxyRule::with_basic_auth)).
    /// Not retried. Native only.
    #[error("net error: proxy {} requires authorization", without_path(.proxy))]
    ProxyAuthRequired {
        /// The proxy that refused, without credentials.
        proxy: Arc<Url>,
        /// URL of the hop the tunnel was for.
        url: Url,
    },

    /// Failure reported by the HTTP transport: nothing connected, the client's own deadline
    /// expired, the body stopped part way. [`TransportError::kind`] says which. A TLS 1.3 server
    /// that refuses a client without a certificate can end up here too: see
    /// [`TransportError::tls`].
    #[error("net error: {0}")]
    Transport(#[from] TransportError),

    /// TLS handshake failed (expired certificate, unknown issuer, wrong host name, ...).
    /// Native only.
    #[error("net error: tls: {0}")]
    Tls(TlsError),

    /// Redirect could not be followed (e.g. too many redirects, invalid target)
    #[error("net error: redirect: {0}")]
    Redirect(Arc<anyhow::Error>),

    /// I/O error while transferring data
    #[error("net error: I/O: {0}")]
    Io(#[from] Arc<std::io::Error>),

    /// Request was cancelled before it completed; the string describes why
    #[error("net error: cancelled: {0}")]
    Cancelled(String),

    /// Error while reading the response body
    #[error(transparent)]
    Read(Arc<anyhow::Error>),

    /// Any other error not covered by the variants above, a fetch that panicked included
    #[error(transparent)]
    Other(Arc<anyhow::Error>),

    /// Request did not complete within the configured time limit
    #[error("net error: timeout: {0}")]
    Timeout(String),

    /// The response body is larger than the cap it was fetched under, the request's
    /// `max_bytes` or, for a buffered fetch without one or one that joined a stream, the
    /// fetcher's `max_body_bytes`: its `Content-Length` says so, or more than that arrived. A
    /// stream that goes over its cap after it was handed over ends with this error too, and so
    /// does a buffered request that joined it. A body of exactly the cap is accepted. Not
    /// retried.
    #[error("body exceeded maximum size of {max} bytes")]
    BodyTooLarge {
        /// The cap the body went over, in bytes.
        max: u64,
    },
}

// By hand for the URLs; the rest is what the derive prints.
impl Debug for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Blocked { reason, url } => f
                .debug_struct("Blocked")
                .field("reason", reason)
                .field("url", &without_path(url))
                .finish(),
            Self::ProxyAuthRequired { proxy, url } => f
                .debug_struct("ProxyAuthRequired")
                .field("proxy", &without_path(proxy))
                .field("url", &without_path(url))
                .finish(),
            Self::Transport(e) => f.debug_tuple("Transport").field(e).finish(),
            Self::Tls(e) => f.debug_tuple("Tls").field(e).finish(),
            Self::Redirect(e) => f.debug_tuple("Redirect").field(e).finish(),
            Self::Io(e) => f.debug_tuple("Io").field(e).finish(),
            Self::Cancelled(why) => f.debug_tuple("Cancelled").field(why).finish(),
            Self::Read(e) => f.debug_tuple("Read").field(e).finish(),
            Self::Other(e) => f.debug_tuple("Other").field(e).finish(),
            Self::Timeout(why) => f.debug_tuple("Timeout").field(why).finish(),
            Self::BodyTooLarge { max } => f.debug_struct("BodyTooLarge").field("max", max).finish(),
        }
    }
}

/// The scheme, host and port of `url`, with `...` for what is left out behind them.
pub(crate) fn without_path(url: &Url) -> String {
    let slashes = if url.has_host() { "//" } else { "" };
    let host = &url[Position::BeforeHost..Position::AfterPort];
    let rest = match &url[Position::AfterPort..] {
        "" | "/" => "",
        _ if url.has_host() => "/...",
        _ => "...",
    };
    format!("{}:{slashes}{host}{rest}", url.scheme())
}

impl From<std::io::Error> for NetError {
    /// An `io::Error` made by [`NetError::to_io`] gives back the `NetError` it carries, so an
    /// error that crossed an `AsyncRead` keeps its variant; any other becomes [`NetError::Io`].
    fn from(e: std::io::Error) -> Self {
        match NetError::carried_by(&e) {
            Some(carried) => carried.clone(),
            None => NetError::Io(Arc::new(e)),
        }
    }
}

impl NetError {
    /// Wrap this error in an `io::Error`, carrying the typed error as the source so the other
    /// side of an `AsyncRead` boundary can recover the original `NetError` (see
    /// `stream_to_bytes`) instead of a stringified copy.
    pub fn to_io(&self) -> std::io::Error {
        std::io::Error::other(self.clone())
    }

    /// The `NetError` that [`NetError::to_io`] put in `e`, if it made it.
    fn carried_by(e: &std::io::Error) -> Option<&Self> {
        e.get_ref()?.downcast_ref()
    }

    /// As `From<io::Error>`, for an error that is only borrowed. One that carries no `NetError`
    /// is copied by its kind and message.
    pub(crate) fn from_io_ref(e: &std::io::Error) -> Self {
        match Self::carried_by(e) {
            Some(carried) => carried.clone(),
            None => NetError::Io(Arc::new(std::io::Error::new(e.kind(), e.to_string()))),
        }
    }

    /// Wraps an [`anyhow::Error`] as a [`NetError::Read`]
    pub fn from_anyhow(e: anyhow::Error) -> Self {
        Self::Read(Arc::new(e))
    }
}

/// Marker for types that must be [`Send`] on native targets. On wasm32 the crate runs
/// single-threaded and its fetch-backed streams wrap `!Send` JS types, so the bound is empty.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send> MaybeSend for T {}
/// Marker for types that must be [`Send`] on native targets. On wasm32 the crate runs
/// single-threaded and its fetch-backed streams wrap `!Send` JS types, so the bound is empty.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T> MaybeSend for T {}

/// Boxed async reader backing [`BodyStream`]: `Send` on native targets, plain on wasm32
/// (see [`MaybeSend`]).
#[cfg(not(target_arch = "wasm32"))]
pub type BoxedAsyncRead = Pin<Box<dyn AsyncRead + Send + 'static>>;
/// Boxed async reader backing [`BodyStream`]: `Send` on native targets, plain on wasm32
/// (see [`MaybeSend`]).
#[cfg(target_arch = "wasm32")]
pub type BoxedAsyncRead = Pin<Box<dyn AsyncRead + 'static>>;

/// A BodyStream is an async reader that can be used to read the body of a response.
pub struct BodyStream {
    /// Inner reader
    inner: BoxedAsyncRead,
    /// Content length (if known)
    pub len: Option<u64>,
    /// True when the stream is seekable (most often not, unless it's backed by a memory buffer)
    pub is_seekable: bool,
    /// Can be cloned to create a new independent stream starting at the beginning
    pub clonable: bool,
}

impl Debug for BodyStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyStream")
            .field("len", &self.len)
            .field("is_seekable", &self.is_seekable)
            .field("clonable", &self.clonable)
            .finish()
    }
}

impl BodyStream {
    /// Creates a non-seekable, non-clonable stream from the given reader and optional length
    pub fn new(inner: BoxedAsyncRead, len: Option<u64>) -> Self {
        Self {
            inner,
            len,
            is_seekable: false,
            clonable: false,
        }
    }

    /// Converts a series of bytes into a body stream
    pub fn from_bytes(bytes: Bytes) -> Self {
        let len = bytes.len() as u64;
        let reader = Box::pin(BytesAsyncReader {
            data: bytes,
            pos: 0,
        });
        Self {
            inner: reader,
            len: Some(len),
            is_seekable: true, // It's a buffer so we can seek it
            clonable: true,    // It's a buffer so we can clone it
        }
    }
}

impl AsyncRead for BodyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_read(cx, buf)
    }
}

/// Opens a fresh reader over the body contents, once per send attempt: a 307/308 redirect
/// replays the body by calling it again, which a one-shot reader could not survive.
#[cfg(not(target_arch = "wasm32"))]
pub type BodyStreamFactory =
    Arc<dyn Fn() -> std::io::Result<BoxedAsyncRead> + Send + Sync + 'static>;

/// Body sent with a non-GET request (POST, PUT, PATCH, …).
///
/// Either buffered bytes or a stream opened at send time (see [`RequestBody::stream`] and
/// [`RequestBody::file`]). The `content_type` field is automatically injected as a
/// `Content-Type` header when the request headers do not already contain one. The caller is
/// responsible for encoding the body correctly (JSON, form-encoding, multipart, etc.).
#[derive(Clone, Default)]
pub struct RequestBody {
    payload: Payload,
    /// Optional `Content-Type` value to inject (e.g. `"application/json"`).
    /// Ignored if the request headers already set `Content-Type`.
    pub content_type: Option<String>,
}

#[derive(Clone)]
enum Payload {
    Bytes(Bytes),
    // Never constructed on wasm32, where `NativePayload` has no values.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    Native(platform::NativePayload),
}

impl Default for Payload {
    fn default() -> Self {
        Payload::Bytes(Bytes::new())
    }
}

impl Debug for RequestBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("RequestBody");
        match &self.payload {
            Payload::Bytes(b) => d.field("bytes", &b.len()),
            Payload::Native(p) => p.debug_field(&mut d),
        };
        d.field("content_type", &self.content_type).finish()
    }
}

impl RequestBody {
    /// Plain byte body with no automatic `Content-Type`.
    pub fn bytes(b: impl Into<Bytes>) -> Self {
        Self {
            payload: Payload::Bytes(b.into()),
            content_type: None,
        }
    }

    /// `application/json` body.
    pub fn json(b: impl Into<Bytes>) -> Self {
        Self {
            content_type: Some("application/json".into()),
            ..Self::bytes(b)
        }
    }

    /// `application/x-www-form-urlencoded` body.
    pub fn form(b: impl Into<Bytes>) -> Self {
        Self {
            content_type: Some("application/x-www-form-urlencoded".into()),
            ..Self::bytes(b)
        }
    }

    /// `text/plain; charset=utf-8` body.
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            content_type: Some("text/plain; charset=utf-8".into()),
            ..Self::bytes(s.into().into_bytes())
        }
    }

    /// Body streamed from a reader opened at send time, without buffering it in memory.
    ///
    /// `open` runs on the task that sends the request, so it must not block. Use
    /// [`file`](Self::file) for a file.
    ///
    /// With `len` set, `Content-Length` is sent; without it the transfer is chunked. The
    /// fetcher's `req_timeout` covers the upload, so large bodies may need a higher value.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn stream(
        open: impl Fn() -> std::io::Result<BoxedAsyncRead> + Send + Sync + 'static,
        len: Option<u64>,
    ) -> Self {
        Self {
            payload: Payload::Native(platform::NativePayload::Stream {
                open: Arc::new(open),
                len,
            }),
            content_type: None,
        }
    }

    /// Body streamed from a regular file on disk, opened at each send (a redirect replays
    /// it). `Content-Length` is the size of the file as opened, so a file that changes
    /// between sends is sent whole each time. Fails now if the path is not a regular file, and
    /// at a send if it no longer is one. The request's timeout bounds the opening too.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn file(path: impl Into<std::path::PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        platform::regular_file(&std::fs::metadata(&path)?)?;
        Ok(Self {
            payload: Payload::Native(platform::NativePayload::File(path)),
            content_type: None,
        })
    }

    /// The buffered bytes, or `None` when the body is streamed.
    pub fn as_bytes(&self) -> Option<&Bytes> {
        match &self.payload {
            Payload::Bytes(b) => Some(b),
            Payload::Native(_) => None,
        }
    }

    /// Number of body bytes, or `None` for a stream without a declared length. For a file,
    /// its size now.
    pub fn len(&self) -> Option<u64> {
        match &self.payload {
            Payload::Bytes(b) => Some(b.len() as u64),
            Payload::Native(p) => p.len(),
        }
    }

    /// Returns true when the body is known to contain no bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == Some(0)
    }

    /// Build the reqwest body for one hop, with the `Content-Length` to send alongside it.
    ///
    /// The length is returned rather than left to the connection so that the header can be set
    /// -- and therefore reported -- by this crate. hyper computes the same value at encode
    /// time and honours an existing one ("if the user already set specific headers, we should
    /// respect them"), so setting it changes what can be observed, not what goes out.
    ///
    /// `None` means send no header: an empty body gets none from hyper either, and a stream
    /// with no declared length is framed as `transfer-encoding: chunked` by the connection.
    pub(crate) async fn to_reqwest_body(&self) -> std::io::Result<(reqwest::Body, Option<u64>)> {
        match &self.payload {
            Payload::Bytes(b) if b.is_empty() => Ok((reqwest::Body::from(b.clone()), None)),
            Payload::Bytes(b) => Ok((reqwest::Body::from(b.clone()), Some(b.len() as u64))),
            Payload::Native(p) => p.to_reqwest_body().await,
        }
    }
}

/// Whether credentials — cookies from the
/// [`FetcherContext`](crate::net::fetcher_context::FetcherContext) jar — ride along with a
/// request
/// ([Fetch §2.2.5], *credentials mode*).
///
/// This gates only what the fetcher itself attaches; headers set by hand in
/// [`FetchRequest::headers`] (e.g. `Authorization`) go out regardless. A hand-set `Cookie` is a
/// forbidden request-header, and is removed from a request with an initiating origin
/// ([`RequestChange::HeadersRemoved`]). Beyond cookies, the mode also drives the CORS rules: a credentialed cross-origin
/// request needs `Access-Control-Allow-Credentials` and cannot be authorized by a wildcard.
///
/// [Fetch §2.2.5]: https://fetch.spec.whatwg.org/#concept-request-credentials-mode
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum RequestCredentials {
    /// Never attach credentials.
    Omit,
    /// Attach credentials only on hops to the initiating origin. Without a
    /// [`FetchRequest::origin`] there is no origin to compare against, so this behaves as
    /// [`Include`](Self::Include).
    SameOrigin,
    /// Always attach credentials. The default, matching how browsers load markup
    /// subresources (the fetcher's default [`RequestMode::NoCors`]); use
    /// [`SameOrigin`](Self::SameOrigin) for `fetch()`-style requests.
    #[default]
    Include,
}

/// A fetch request defines what needs to be fetched, how and where to send the result to
///
/// Non-exhaustive: fields are added as the stack grows. Build one with
/// [`FetchRequest::builder`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FetchRequest {
    /// Reference to what initiated this request (navigation, document, prefetch, background task)
    pub reference: RequestReference,
    /// Unique ID of this request (for logging and tracking)
    pub req_id: RequestId,
    /// Priority of this request
    pub priority: Priority,
    /// Who initiated this request
    pub initiator: Initiator,
    /// What kind of resource is being fetched
    pub kind: ResourceKind,
    /// Whether to stream the response body or buffer it fully before returning
    pub streaming: bool,
    /// Auto decode the request (if for instance, gzipped), or pass directly through to the caller.
    /// On wasm32 the browser always decodes.
    pub auto_decode: bool,
    /// Maximum body bytes for this request, counted after decompression. `None`: a buffered
    /// fetch uses the fetcher's `max_body_bytes`, a stream is uncapped.
    pub max_bytes: Option<usize>,
    /// HTTP Method used
    pub method: Method,
    /// Target Url
    pub url: Url,
    /// The URL the caller asked for, when the fetcher upgraded [`url`](Self::url) for HSTS.
    pub(crate) before_hsts: Option<Url>,
    /// Origin of the document that initiated this request, used for mixed content checks and
    /// to compute the `Origin` and `Sec-Fetch-Site` headers.
    ///
    /// `None` means "no document context": mixed content blocking is disabled for this request
    /// entirely, no `Origin` header is computed, and `Sec-Fetch-Site` reports `none` (a request
    /// not triggered by web content). Set it whenever a request is made on behalf of a page.
    /// See [`mixed_content`](crate::net::mixed_content) and
    /// [`fetch_metadata`](crate::net::fetch_metadata).
    pub origin: Option<Origin>,
    /// Overrides [`FetcherConfig::mixed_content`](crate::net::fetcher::FetcherConfig::mixed_content)
    /// for this one request; `None` uses the fetcher-wide setting. Requires `origin`.
    pub mixed_content: Option<MixedContentPolicy>,
    /// Whether this navigation submits a form. Set it for a form sent with `GET`, which otherwise
    /// looks like a link; a `POST` navigation counts as a form submission without it.
    ///
    /// Only matters for a top-level navigation (destination `document`) under
    /// [`MixedContentPolicy::Upgrade`], which upgrades a form submission to any host and a link
    /// only to the document's own and those in
    /// [`inherited_upgrade_origins`](Self::inherited_upgrade_origins).
    pub form_submission: bool,
    /// The other origins whose host and port a top-level navigation is upgraded to under
    /// [`MixedContentPolicy::Upgrade`], next to `origin` itself. Set it for a navigation a nested
    /// document starts: for each document above it that sent `upgrade-insecure-requests` itself,
    /// the origin of that document's URL, also when the document is sandboxed (Upgrade Insecure
    /// Requests §3.1 and §3.3). A document that only inherited the policy from the one that embeds
    /// it does not count. When `origin` is opaque, add the origin of the requesting document's own
    /// URL too if it sent the directive. Does nothing without a secure `origin` or
    /// [`secure_ancestor`](Self::secure_ancestor).
    ///
    /// Only matters for a link (destination `document`): a form submission is upgraded to any
    /// host. Of an origin only the host and port count, not the scheme.
    pub inherited_upgrade_origins: Vec<Origin>,
    /// Whether a document above the requesting one has a potentially trustworthy origin. Set it for
    /// a request from a nested document, such as a sandboxed or `data:` frame in an `https` page:
    /// what it loads is then checked for mixed content also when its own `origin` is opaque or
    /// insecure (Mixed Content §4.3).
    ///
    /// Every document above it counts, not only the one that embeds it directly. A sandboxed one
    /// has an opaque origin, so it does not count itself. Leave it unset for a request from a
    /// worker, which is judged by its own origin alone.
    ///
    /// Does nothing without an `origin`. Pass the document's own there, not that of the page around
    /// it: the `Origin` header and the CORS check use it. The policy stays the document's own too:
    /// a secure document above it does not turn on [`MixedContentPolicy::Upgrade`].
    pub secure_ancestor: bool,
    /// URL of the document that initiated this request, used to compute the `Referer` header.
    ///
    /// `None` sends no `Referer` at all. Any `Referer` set by hand in `headers` is overwritten
    /// when this is set. See [`referrer`](mod@crate::net::referrer).
    pub referrer: Option<Url>,
    /// How much of `referrer` to reveal. Ignored when `referrer` is `None`.
    pub referrer_policy: ReferrerPolicy,
    /// What the resource will be used as, sent in `Sec-Fetch-Dest`.
    /// See [`fetch_metadata`](crate::net::fetch_metadata).
    pub destination: RequestDestination,
    /// The request's mode, sent in `Sec-Fetch-Mode` and selecting the CORS regime.
    /// See [`fetch_metadata`](crate::net::fetch_metadata) and [`cors`].
    pub mode: RequestMode,
    /// Whether cookies from the context's jar ride along, and how strict the CORS
    /// credentialed rules are. See [`RequestCredentials`].
    pub credentials: RequestCredentials,
    /// How this request uses the HTTP cache: normal caching, a normal reload, a force
    /// reload, or no cache at all. Inert when the fetcher has no
    /// [`cache`](crate::net::fetcher::FetcherConfig::cache). See [`cache`](mod@crate::net::cache).
    pub cache_mode: CacheMode,
    /// Set on a background revalidation the fetcher queues itself, to refresh a stale response
    /// another request was answered with: where it starts. See [`cache`](mod@crate::net::cache).
    pub(crate) background_revalidation: Option<crate::net::fetch::Revalidation>,
    /// Overrides [`FetcherConfig::header_order`](crate::net::fetcher::FetcherConfig::header_order)
    /// for this one request; `None` uses the fetcher-wide setting.
    pub header_order: Option<Vec<HeaderName>>,
    /// Overrides [`FetcherConfig::req_timeout`](crate::net::fetcher::FetcherConfig::req_timeout)
    /// for this one request: the deadline for a hop, headers and body, or for a streamed request
    /// only until its headers arrive. `None` uses the fetcher-wide setting.
    ///
    /// Applies to every hop of a redirect chain separately. When this request is coalesced
    /// onto an identical in-flight one, the timeouts of the request that started the fetch
    /// apply; see [`generate_request_key`](Self::generate_request_key).
    pub req_timeout: Option<Duration>,
    /// Overrides
    /// [`FetcherConfig::read_idle_timeout`](crate::net::fetcher::FetcherConfig::read_idle_timeout)
    /// for this one request: the longest silence tolerated between two body chunks. `None`
    /// uses the fetcher-wide setting.
    pub read_idle_timeout: Option<Duration>,
    /// Overrides
    /// [`FetcherConfig::total_body_timeout`](crate::net::fetcher::FetcherConfig::total_body_timeout)
    /// for this one request: the wall-clock budget for the whole body after the headers.
    ///
    /// `None` uses the fetcher-wide setting. `Some(None)` removes the deadline for this request
    /// alone; `Some(Some(d))` sets it to `d`. A large buffered download also needs a
    /// `req_timeout` long enough, since that one covers a buffered body too.
    pub total_body_timeout: Option<Option<Duration>>,
    /// Overrides [`FetcherConfig::retry`](crate::net::fetcher::FetcherConfig::retry) for this
    /// request. `None` inherits, `Some(None)` disables, `Some(Some(p))` uses `p`.
    pub retry: Option<Option<RetryPolicy>>,
    /// Overrides
    /// [`FetcherConfig::redirect_timeout`](crate::net::fetcher::FetcherConfig::redirect_timeout)
    /// for this one request: the wall-clock budget for following redirects, counted from the
    /// first redirect response. `None` uses the fetcher-wide setting, `Some(None)` removes the
    /// budget for this request, `Some(Some(d))` sets it to `d`.
    pub redirect_timeout: Option<Option<Duration>>,
    /// HTTP Headers (unified).
    ///
    /// `Accept-Language` is not added by the fetcher. Fetch §4.1 leaves "an appropriate value"
    /// to the user agent, and the language preference belongs to the embedder, per profile or
    /// tab, so it sets the header here on every request.
    pub headers: HeaderMap,
    /// Optional request body (for POST, PUT, PATCH, DELETE, etc.).
    /// `None` for GET and HEAD requests.
    pub body: Option<RequestBody>,
}

impl FetchRequest {
    /// Gives a FetchRequestBuilder
    pub fn builder(method: Method, url: Url) -> FetchRequestBuilder {
        FetchRequestBuilder::new(method, url)
    }

    /// Generates a key for coalescing in-flight requests: two requests with the same key may
    /// share one response. Covers the method, URL, every header, the body and the size cap,
    /// plus the request fields that change what a hop sends or accepts, `auto_decode` among
    /// them: a decoded and a raw body are different responses. `None` for a request
    /// that must not be coalesced: a method other than GET/HEAD, or a streamed body.
    ///
    /// While cookies may ride along, requests with different references never share a key:
    /// the fetcher keys on the context's [`FetcherContext::cookie_jar_key`] instead, which lets
    /// references that use one jar share again.
    ///
    /// [`FetcherContext::cookie_jar_key`]: crate::net::fetcher_context::FetcherContext::cookie_jar_key
    pub fn generate_request_key(&self) -> Option<String> {
        self.request_key(&self.reference.to_string(), "")
    }

    /// [`generate_request_key`](Self::generate_request_key) with `jar` naming whose cookies the
    /// request gets: two requests that may carry cookies share a key only on the same `jar`. Two
    /// in different network partitions never share one: their fetches use other connections.
    pub(crate) fn request_key(&self, jar: &str, network_partition: &str) -> Option<String> {
        match self.method {
            Method::GET | Method::HEAD => {}
            _ => return None,
        }
        // The named headers above are the common ones, kept readable; the rest of the map
        // varies the response just as much (an API key, a conditional header), so all of it
        // is hashed, in a fixed order so insertion order does not matter. Sorted by name only,
        // and stably: the values of one name go out in the order they were added, which is
        // part of the request.
        let all_headers = {
            let mut pairs: Vec<(&str, &[u8])> = self
                .headers
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_bytes()))
                .collect();
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            let mut buf = Vec::new();
            for (n, v) in pairs {
                buf.extend_from_slice(n.as_bytes());
                buf.push(b':');
                buf.extend_from_slice(v);
                buf.push(b'\n');
            }
            format!("{:x}", short_hash(&buf))
        };
        let body = match &self.body {
            None => "n".to_string(),
            // A streamed body cannot be compared, so the request goes on its own. The body's
            // `Content-Type` goes out with it (unless a header sets one), so the same bytes as
            // JSON and as a form are different requests.
            Some(b) => format!(
                "{:x}:{:x}",
                short_hash(b.as_bytes()?),
                short_hash(b.content_type.as_deref().unwrap_or("").as_bytes())
            ),
        };
        let max_bytes = self.max_bytes.map_or("n".to_string(), |m| m.to_string());

        let url = normalize_url(&self.url);
        let h = &self.headers;

        let range = h
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let accept = h
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let accept_enc = h
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let accept_lang = h
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        let auth_hash = h
            .get(header::AUTHORIZATION)
            .map(|v| format!("{:x}", short_hash(v.as_bytes())))
            .unwrap_or_default();
        let cookie_hash = h
            .get(header::COOKIE)
            .map(|v| format!("{:x}", short_hash(v.as_bytes())))
            .unwrap_or_default();

        // Requests are only interchangeable if they reach the same mixed content verdict —
        // otherwise a permitted fetch would be handed to a subscriber that should have been
        // blocked.
        //
        // This must NOT be narrowed by inspecting `self.url`: enforcement is per-hop, and a
        // trustworthy https URL can 302 onto plain http. Bucketing an https request as
        // "mixed content cannot apply" would let a leader with no origin follow that redirect
        // and hand the http body to a secure-origin follower that asked to be blocked.
        let mixed_content = if !self.requester().is_protected() {
            // No secure document, nor one above it, so every hop of this request resolves to Allow
            // whatever the policy says. All such requests share one bucket.
            "n".to_string()
        } else {
            // The fetcher-wide default is constant across one fetcher, so the per-request
            // policy is all that can distinguish two verdicts here. The fetcher resolves
            // `None` to the effective policy before keying; it only survives for requests
            // keyed outside the scheduler.
            //
            // Under `Upgrade` a form submission is upgraded where a link is not, and a link where
            // one with other inherited origins is not, so they can end up at different URLs. The
            // other policies treat them alike.
            let navigation = self.destination == RequestDestination::Document;
            let form = self.form_submission && navigation;
            let policy = match self.mixed_content {
                None => "default",
                Some(MixedContentPolicy::Allow) => "allow",
                Some(MixedContentPolicy::Upgrade) => "upgrade",
                Some(MixedContentPolicy::Block) => "block",
            };
            let may_upgrade =
                matches!(self.mixed_content, None | Some(MixedContentPolicy::Upgrade));
            match self.inherited_upgrade_key() {
                _ if may_upgrade && form => format!("{policy}-form"),
                Some(inherited) if may_upgrade && navigation => {
                    format!("{policy}-{:x}", short_hash(inherited.as_bytes()))
                }
                _ => policy.to_string(),
            }
        };

        // Servers vary on `Referer` — hotlink protection is the common case — so requests that
        // would send different values must not share a response.
        //
        // Keyed on the *inputs* rather than the value computed for `self.url`: the header is
        // recomputed at every hop, so two requests that agree on the first hop can still diverge
        // after a redirect.
        let referrer = match self.referrer.as_ref() {
            Some(r) if !referrer::never_sends(r, self.referrer_policy) => {
                // Under an origin-only policy the path can never be revealed on any hop, so
                // every page on one origin sends byte-identical values and can share a bucket.
                // The rest must split on the full URL.
                let source = match self.referrer_policy {
                    ReferrerPolicy::Origin | ReferrerPolicy::StrictOrigin => {
                        r.origin().ascii_serialization()
                    }
                    _ => r.as_str().to_string(),
                };
                // An explicit token rather than `{:?}`, so renaming a variant cannot silently
                // change how requests bucket.
                let policy = match self.referrer_policy {
                    ReferrerPolicy::NoReferrer => "no-referrer",
                    ReferrerPolicy::NoReferrerWhenDowngrade => "no-referrer-when-downgrade",
                    ReferrerPolicy::SameOrigin => "same-origin",
                    ReferrerPolicy::Origin => "origin",
                    ReferrerPolicy::StrictOrigin => "strict-origin",
                    ReferrerPolicy::OriginWhenCrossOrigin => "origin-when-cross-origin",
                    ReferrerPolicy::StrictOriginWhenCrossOrigin => {
                        "strict-origin-when-cross-origin"
                    }
                    ReferrerPolicy::UnsafeUrl => "unsafe-url",
                };
                // An `http` URL HSTS upgraded is keyed as `https`, but its referrer is judged as
                // `http`: it only shares with the `https` URL when both send the same value.
                let asked = if self.hsts_changes_referrer() {
                    ":http"
                } else {
                    ""
                };
                format!("{:x}:{}{}", short_hash(source.as_bytes()), policy, asked)
            }
            // No referrer of our own to send. A hand-set `Referer` still goes out verbatim on the
            // first hop, and it varies the response just as a computed one would, so it has to
            // vary the key too.
            _ => match self.headers.get(header::REFERER) {
                Some(manual) => format!("h{:x}", short_hash(manual.as_bytes())),
                None => "n".to_string(),
            },
        };

        // `Origin` and `Sec-Fetch-*` vary the response (CORS allowlists, resource isolation
        // policies), so requests that would send different values must not share one. Like the
        // referrer, `Sec-Fetch-Site` and `Origin` are recomputed at every hop, so this keys on
        // the initiating origin itself rather than on the values computed for the first hop.
        let fetch_meta = {
            let origin = match self.origin.as_ref() {
                Some(o) => format!("{:x}", short_hash(o.ascii_serialization().as_bytes())),
                // A hand-set `Origin` header goes out verbatim on the first hop, so it has to
                // vary the key just like a computed one — mirroring the referrer above.
                None => match self.headers.get(header::ORIGIN) {
                    Some(manual) => format!("h{:x}", short_hash(manual.as_bytes())),
                    None => "n".to_string(),
                },
            };
            // By the rule `Sec-Fetch-User` is sent by, so requests that send different ones
            // never share a response.
            let user = if self.destination.is_navigation() && self.initiator == Initiator::User {
                "u"
            } else {
                "-"
            };
            format!(
                "{}:{}:{}:{}",
                self.destination.as_str(),
                self.mode.as_str(),
                origin,
                user
            )
        };

        // The credentials mode decides whether the jar's cookies are attached on each hop —
        // after the Cookie hash above is computed — so requests that differ on it must not
        // share a response. It also varies the CORS verdict (wildcard vs credentialed rules).
        // When cookies may ride along, the jar is part of it too: the context's jar is asked on
        // the reference's behalf, so two references can hold different cookies for the same URL,
        // and one must not be handed the response the other's cookies bought.
        let credentials = match self.credentials {
            RequestCredentials::Omit => "omit".to_string(),
            // Hashed: the context names the jar, and a `;` in its name must not read as a field.
            RequestCredentials::SameOrigin => {
                format!("same-origin@{:x}", short_hash(jar.as_bytes()))
            }
            RequestCredentials::Include => format!("include@{:x}", short_hash(jar.as_bytes())),
        };

        // A reload and a normal fetch of the same URL are not interchangeable: one must reach
        // the server, and the other may be answered from the cache. Two requests can only share
        // a response when they would use the cache the same way.
        // A background revalidation asks the server as `no-cache` does, but with other headers,
        // and goes on from where its redirect chain was. It only ever shares a fetch with another
        // revalidation from the same place.
        let revalidation;
        let cache_mode = match self.cache_mode {
            _ if self.background_revalidation.is_some() => {
                let chain = self
                    .background_revalidation
                    .as_ref()
                    .map(|from| from.chain_key())
                    .unwrap_or_default();
                revalidation = format!("revalidate@{:x}", short_hash(chain.as_bytes()));
                revalidation.as_str()
            }
            CacheMode::Default => "default",
            CacheMode::NoStore => "no-store",
            CacheMode::Reload => "reload",
            CacheMode::NoCache => "no-cache",
            CacheMode::ForceCache => "force-cache",
            CacheMode::OnlyIfCached => "only-if-cached",
        };

        // Raw values are length-prefixed: a `;` or `=` inside one must not read as the next
        // field, or two different requests could spell the same key.
        let lp = |s: &str| format!("{}:{}", s.len(), s);
        Some(format!(
            "M={};U={};R={};A={};AL={};AE={};Auth={};C={};MC={};Ref={};FM={};Cred={};Cache={};H={};B={};MB={};D={};NP={}",
            self.method,
            lp(&url),
            lp(range),
            lp(accept),
            lp(accept_lang),
            lp(accept_enc),
            auth_hash,
            cookie_hash,
            mixed_content,
            referrer,
            fetch_meta,
            credentials,
            cache_mode,
            all_headers,
            body,
            max_bytes,
            u8::from(self.auto_decode),
            lp(network_partition)
        ))
    }

    /// The document this comes from, for the mixed content check.
    pub(crate) fn requester(&self) -> Requester<'_> {
        Requester {
            origin: self.origin.as_ref(),
            secure_ancestor: self.secure_ancestor,
            inherited_upgrade_origins: &self.inherited_upgrade_origins,
        }
    }

    /// The hosts and ports of `inherited_upgrade_origins`, as text that is equal for two lists
    /// that upgrade the same navigations. `None` when they add nothing to `origin`.
    fn inherited_upgrade_key(&self) -> Option<String> {
        let own = self.origin.as_ref().and_then(host_and_port);
        let mut hosts: Vec<String> = self
            .inherited_upgrade_origins
            .iter()
            .filter_map(host_and_port)
            .filter(|inherited| Some(*inherited) != own)
            .map(|(host, port)| format!("{host}:{}", port.map_or(String::new(), |p| p.to_string())))
            .collect();
        hosts.sort();
        hosts.dedup();
        (!hosts.is_empty()).then(|| hosts.join(","))
    }

    /// Whether the first hop's referrer, judged against the URL before HSTS, is another one than
    /// the URL after it would get.
    fn hsts_changes_referrer(&self) -> bool {
        let Some(ref before_hsts) = self.before_hsts else {
            return false;
        };
        // A revalidation goes on with the referrer its chain had left.
        let (source, policy) = match self.background_revalidation {
            Some(ref from) => (from.referrer.as_ref(), from.referrer_policy),
            None => (self.referrer.as_ref(), self.referrer_policy),
        };
        source.is_some_and(|source| {
            referrer::determine(source, policy, before_hsts)
                != referrer::determine(source, policy, &self.url)
        })
    }
}

/// Builder for [`FetchRequest`], created via [`FetchRequest::builder`].
///
/// All settings are optional; `build()` produces a buffered, decoding request
/// with [`Priority::Normal`] unless configured otherwise.
pub struct FetchRequestBuilder {
    reference: RequestReference,
    req_id: RequestId,
    priority: Priority,
    initiator: Initiator,
    kind: ResourceKind,
    streaming: bool,
    auto_decode: bool,
    max_bytes: Option<usize>,
    method: Method,
    headers: HeaderMap,
    url: Url,
    origin: Option<Origin>,
    mixed_content: Option<MixedContentPolicy>,
    form_submission: bool,
    inherited_upgrade_origins: Vec<Origin>,
    secure_ancestor: bool,
    referrer: Option<Url>,
    referrer_policy: ReferrerPolicy,
    destination: RequestDestination,
    mode: RequestMode,
    credentials: RequestCredentials,
    cache_mode: CacheMode,
    header_order: Option<Vec<HeaderName>>,
    req_timeout: Option<Duration>,
    read_idle_timeout: Option<Duration>,
    total_body_timeout: Option<Option<Duration>>,
    retry: Option<Option<RetryPolicy>>,
    redirect_timeout: Option<Option<Duration>>,
    body: Option<RequestBody>,
}

impl FetchRequestBuilder {
    /// Create a new FetchRequestBuilder
    pub fn new(method: Method, url: Url) -> Self {
        Self {
            url,
            method,
            headers: HeaderMap::default(),
            reference: RequestReference::default(),
            req_id: RequestId::default(),
            priority: Priority::default(),
            initiator: Initiator::default(),
            kind: ResourceKind::default(),
            streaming: false,
            auto_decode: true,
            max_bytes: None,
            origin: None,
            mixed_content: None,
            form_submission: false,
            inherited_upgrade_origins: Vec::new(),
            secure_ancestor: false,
            referrer: None,
            referrer_policy: ReferrerPolicy::default(),
            destination: RequestDestination::default(),
            mode: RequestMode::default(),
            credentials: RequestCredentials::default(),
            cache_mode: CacheMode::default(),
            header_order: None,
            req_timeout: None,
            read_idle_timeout: None,
            total_body_timeout: None,
            retry: None,
            redirect_timeout: None,
            body: None,
        }
    }

    /// Sets a reference for the request
    pub fn with_reference(mut self, reference: RequestReference) -> Self {
        self.reference = reference;
        self
    }

    /// Sets an ID for the request
    pub fn with_req_id(mut self, req_id: RequestId) -> Self {
        self.req_id = req_id;
        self
    }

    /// Sets the priority of the request
    pub fn with_priority(mut self, priority: Priority) -> Self {
        self.priority = priority;
        self
    }

    /// Sets initiator of the request
    pub fn with_initiator(mut self, initiator: Initiator) -> Self {
        self.initiator = initiator;
        self
    }

    /// Sets the kind property of the request
    pub fn with_kind(mut self, kind: ResourceKind) -> Self {
        self.kind = kind;
        self
    }

    /// Sets whether to stream the response body instead of buffering it (default: buffered)
    pub fn with_streaming(mut self, streaming: bool) -> Self {
        self.streaming = streaming;
        self
    }

    /// Sets whether to decode a body in `gzip`, `br` or `deflate` (default: true). A decoded
    /// body comes without the `Content-Encoding` and `Content-Length` of the coded bytes; one in
    /// a coding that cannot be undone comes as it is, header and all.
    ///
    /// With decoding on, [`with_max_bytes`](Self::with_max_bytes) caps the decompressed
    /// size; set `false` to cap bytes as they arrive on the wire.
    ///
    /// On wasm32 the browser always decodes, whatever is set here.
    pub fn with_auto_decode(mut self, auto_decode: bool) -> Self {
        self.auto_decode = auto_decode;
        self
    }

    /// Sets the maximum number of body bytes, overriding the fetcher's `max_body_bytes`.
    /// `usize::MAX` lifts the cap for this request.
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }

    /// Sets the request body (for POST, PUT, PATCH, etc.)
    pub fn with_body(mut self, body: RequestBody) -> Self {
        self.body = Some(body);
        self
    }

    /// Sets the URL for the request
    pub fn with_url(mut self, url: Url) -> Self {
        self.url = url;
        self
    }

    /// Sets the origin of the document initiating the request, enabling mixed content checks.
    ///
    /// Typically `document_url.origin()`. Leaving this unset disables mixed content blocking
    /// for the request — see [`mixed_content`](crate::net::mixed_content).
    pub fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = Some(origin);
        self
    }

    /// Overrides the fetcher-wide mixed content policy; requires [`with_origin`](Self::with_origin).
    /// The default already upgrades images, audio and video by their destination, as browsers
    /// do; see [`MixedContentPolicy::Block`].
    pub fn with_mixed_content(mut self, policy: MixedContentPolicy) -> Self {
        self.mixed_content = Some(policy);
        self
    }

    /// Sets whether this navigation submits a form (default: false). Only needed for a form sent
    /// with `GET`; see [`FetchRequest::form_submission`].
    pub fn with_form_submission(mut self, form_submission: bool) -> Self {
        self.form_submission = form_submission;
        self
    }

    /// Sets the origins a nested document inherits from those above it (default: none); see
    /// [`FetchRequest::inherited_upgrade_origins`].
    pub fn with_inherited_upgrade_origins(
        mut self,
        origins: impl IntoIterator<Item = Origin>,
    ) -> Self {
        self.inherited_upgrade_origins = origins.into_iter().collect();
        self
    }

    /// Sets whether a document above the requesting one is secure (default: false); see
    /// [`FetchRequest::secure_ancestor`].
    pub fn with_secure_ancestor(mut self, secure_ancestor: bool) -> Self {
        self.secure_ancestor = secure_ancestor;
        self
    }

    /// Sets the URL of the initiating document, enabling the `Referer` header.
    /// Unset sends no referrer. See [`referrer`](mod@crate::net::referrer).
    pub fn with_referrer(mut self, referrer: Url) -> Self {
        self.referrer = Some(referrer);
        self
    }

    /// Sets how much of the referrer to reveal. Requires [`with_referrer`](Self::with_referrer).
    pub fn with_referrer_policy(mut self, policy: ReferrerPolicy) -> Self {
        self.referrer_policy = policy;
        self
    }

    /// Sets what the resource will be used as, sent in `Sec-Fetch-Dest`.
    /// See [`fetch_metadata`](crate::net::fetch_metadata).
    pub fn with_destination(mut self, destination: RequestDestination) -> Self {
        self.destination = destination;
        self
    }

    /// Sets the request's mode, sent in `Sec-Fetch-Mode` and selecting the CORS regime.
    /// See [`fetch_metadata`](crate::net::fetch_metadata) and [`cors`].
    pub fn with_mode(mut self, mode: RequestMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets whether cookies from the context's jar ride along (default:
    /// [`RequestCredentials::Include`]). See [`RequestCredentials`].
    pub fn with_credentials(mut self, credentials: RequestCredentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Sets how this request uses the HTTP cache (default: [`CacheMode::Default`], i.e. normal
    /// HTTP caching). See [`cache`](mod@crate::net::cache).
    pub fn with_cache_mode(mut self, mode: CacheMode) -> Self {
        self.cache_mode = mode;
        self
    }

    /// Overrides the fetcher's request timeout for this request: the deadline for a hop,
    /// headers and body. Default: the fetcher's
    /// [`req_timeout`](crate::net::fetcher::FetcherConfig::req_timeout).
    pub fn with_req_timeout(mut self, timeout: Duration) -> Self {
        self.req_timeout = Some(timeout);
        self
    }

    /// Overrides the fetcher's read idle timeout for this request: the longest silence
    /// tolerated between two body chunks. Default: the fetcher's
    /// [`read_idle_timeout`](crate::net::fetcher::FetcherConfig::read_idle_timeout).
    pub fn with_read_idle_timeout(mut self, timeout: Duration) -> Self {
        self.read_idle_timeout = Some(timeout);
        self
    }

    /// Overrides the fetcher's total body timeout for this request: the wall-clock budget for
    /// the whole body once the headers are in. Default: the fetcher's
    /// [`total_body_timeout`](crate::net::fetcher::FetcherConfig::total_body_timeout). See
    /// [`without_total_body_timeout`](Self::without_total_body_timeout) to lift it instead.
    pub fn with_total_body_timeout(mut self, timeout: Duration) -> Self {
        self.total_body_timeout = Some(Some(timeout));
        self
    }

    /// Removes the total body deadline for this request alone, whatever the fetcher's
    /// [`total_body_timeout`](crate::net::fetcher::FetcherConfig::total_body_timeout) says.
    /// For a large download: streamed, nothing else is needed, since `req_timeout` ends at the
    /// headers; buffered, together with a `with_req_timeout` long enough for the body. The read
    /// idle timeout still catches a server that stalls, but not a streaming caller that stops
    /// reading and keeps its stream: that holds the fetch open.
    pub fn without_total_body_timeout(mut self) -> Self {
        self.total_body_timeout = Some(None);
        self
    }

    /// Sets the retry policy for this request, overriding the fetcher's
    /// [`retry`](crate::net::fetcher::FetcherConfig::retry).
    pub fn with_retry(mut self, policy: RetryPolicy) -> Self {
        self.retry = Some(Some(policy));
        self
    }

    /// Disables retries for this request.
    pub fn without_retry(mut self) -> Self {
        self.retry = Some(None);
        self
    }

    /// Overrides the fetcher's redirect budget for this request: the wall-clock time allowed
    /// for following redirects, counted from the first redirect response. Default: the
    /// fetcher's [`redirect_timeout`](crate::net::fetcher::FetcherConfig::redirect_timeout).
    pub fn with_redirect_timeout(mut self, timeout: Duration) -> Self {
        self.redirect_timeout = Some(Some(timeout));
        self
    }

    /// Removes the redirect budget for this request alone. The hop count is still capped.
    pub fn without_redirect_timeout(mut self) -> Self {
        self.redirect_timeout = Some(None);
        self
    }

    /// Sets the `User-Agent` header for this request, overriding the fetcher's
    /// [`user_agent`](crate::net::fetcher::FetcherConfig::user_agent). A value that is not a
    /// valid header value is ignored. Call it after
    /// [`with_headers`](Self::with_headers), which replaces the whole header map.
    pub fn with_user_agent(mut self, user_agent: &str) -> Self {
        if let Some(value) = header_value(user_agent) {
            self.headers.insert(header::USER_AGENT, value);
        }
        self
    }

    /// Sets the order in which headers are sent, overriding the fetcher's
    /// [`header_order`](crate::net::fetcher::FetcherConfig::header_order).
    pub fn with_header_order(mut self, order: impl IntoIterator<Item = HeaderName>) -> Self {
        self.header_order = Some(order.into_iter().collect());
        self
    }

    /// Sets the HTTP method of the request
    pub fn with_method(mut self, method: Method) -> Self {
        self.method = method;
        self
    }

    /// Sets the headers for the request
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Builds the [`FetchRequest`]
    pub fn build(self) -> FetchRequest {
        FetchRequest {
            reference: self.reference,
            req_id: self.req_id,
            priority: self.priority,
            initiator: self.initiator,
            kind: self.kind,
            streaming: self.streaming,
            auto_decode: self.auto_decode,
            max_bytes: self.max_bytes,
            headers: self.headers,
            method: self.method,
            url: self.url,
            before_hsts: None,
            origin: self.origin,
            mixed_content: self.mixed_content,
            form_submission: self.form_submission,
            inherited_upgrade_origins: self.inherited_upgrade_origins,
            secure_ancestor: self.secure_ancestor,
            referrer: self.referrer,
            referrer_policy: self.referrer_policy,
            destination: self.destination,
            mode: self.mode,
            credentials: self.credentials,
            cache_mode: self.cache_mode,
            background_revalidation: None,
            header_order: self.header_order,
            req_timeout: self.req_timeout,
            read_idle_timeout: self.read_idle_timeout,
            total_body_timeout: self.total_body_timeout,
            retry: self.retry,
            redirect_timeout: self.redirect_timeout,
            body: self.body,
        }
    }
}

/// FetchResult defines the resource response. Either a stream or buffered response are possible
#[derive(Clone)]
pub enum FetchResult {
    /// Streamed response body
    Stream {
        /// Response metadata (status, headers, final URL)
        meta: FetchResultMeta,
        /// First bytes of the body, for content-type sniffing
        peek_buf: PeekBuf,
        /// Shared body that fans the stream out to all subscribers. It belongs to the request:
        /// cancelling that ends every stream made from it, see
        /// [`Fetcher::fetch_with_cancel`](crate::net::fetcher::Fetcher::fetch_with_cancel)
        shared: Arc<SharedBody>,
    },
    /// Buffered response body
    Buffered {
        /// Response metadata (status, headers, final URL)
        meta: FetchResultMeta,
        /// Complete response body
        body: Bytes,
    },
    /// Network error occurred
    Error(NetError),
}

impl FetchResult {
    /// Returns true when the result is an error
    pub fn is_error(&self) -> bool {
        matches!(self, FetchResult::Error(_))
    }

    /// Return the metadata if available
    pub fn meta(&self) -> Option<&FetchResultMeta> {
        match self {
            FetchResult::Stream { meta, .. } => Some(meta),
            FetchResult::Buffered { meta, .. } => Some(meta),
            FetchResult::Error(_) => None,
        }
    }
}

impl Debug for FetchResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchResult::Stream { meta, .. } => f
                .debug_struct("FetchResult::Stream")
                .field("meta", meta)
                .finish(),
            FetchResult::Buffered { meta, body } => f
                .debug_struct("FetchResult::Buffered")
                .field("meta", meta)
                .field("body_len", &body.len())
                .finish(),
            FetchResult::Error(e) => f.debug_tuple("FetchResult::Error").field(e).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cow_utils::CowUtils;
    use tokio::io::AsyncReadExt;

    /// The key splits exactly where `Sec-Fetch-User` does: a user-initiated request to a
    /// navigation destination sends `?1` whatever its mode, so it never shares a response with
    /// one that does not; anywhere else the initiator changes nothing that goes out.
    #[test]
    fn the_key_splits_where_sec_fetch_user_does() {
        let url = Url::parse("https://example.test/").unwrap();
        let key = |destination, mode, initiator| {
            FetchRequest::builder(Method::GET, url.clone())
                .with_destination(destination)
                .with_mode(mode)
                .with_initiator(initiator)
                .build()
                .generate_request_key()
                .unwrap()
        };
        for destination in [RequestDestination::Document, RequestDestination::Embed] {
            for mode in [RequestMode::Navigate, RequestMode::NoCors] {
                assert_ne!(
                    key(destination, mode, Initiator::User),
                    key(destination, mode, Initiator::Other),
                    "{destination:?} {mode:?}"
                );
            }
        }
        assert_eq!(
            key(
                RequestDestination::Image,
                RequestMode::Navigate,
                Initiator::User
            ),
            key(
                RequestDestination::Image,
                RequestMode::Navigate,
                Initiator::Other
            )
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn a_file_body_is_measured_when_sent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("body");
        std::fs::write(&path, b"12345").unwrap();
        let body = RequestBody::file(&path).unwrap();
        assert_eq!(body.len(), Some(5));
        assert_eq!(body.to_reqwest_body().await.unwrap().1, Some(5));

        std::fs::write(&path, b"1234567890").unwrap();
        assert_eq!(
            body.to_reqwest_body().await.unwrap().1,
            Some(10),
            "measured at send"
        );

        assert!(
            RequestBody::file(dir.path()).is_err(),
            "a directory is refused"
        );
    }

    #[test]
    fn builder_leaves_timeouts_to_the_fetcher_by_default() {
        let req = FetchRequest::builder(Method::GET, Url::parse("http://a/").unwrap()).build();
        assert_eq!(req.req_timeout, None);
        assert_eq!(req.read_idle_timeout, None);
        assert_eq!(req.total_body_timeout, None);
        assert!(!req.headers.contains_key(header::USER_AGENT));
    }

    #[test]
    fn builder_sets_per_request_timeouts_and_user_agent() {
        let req = FetchRequest::builder(Method::GET, Url::parse("http://a/").unwrap())
            .with_req_timeout(Duration::from_secs(1))
            .with_read_idle_timeout(Duration::from_secs(2))
            .with_total_body_timeout(Duration::from_secs(3))
            .with_user_agent("custom/1.0")
            .build();
        assert_eq!(req.req_timeout, Some(Duration::from_secs(1)));
        assert_eq!(req.read_idle_timeout, Some(Duration::from_secs(2)));
        assert_eq!(req.total_body_timeout, Some(Some(Duration::from_secs(3))));
        assert_eq!(req.headers[header::USER_AGENT], "custom/1.0");
    }

    #[test]
    fn builder_retry() {
        let url = Url::parse("http://a/").unwrap();
        let req = FetchRequest::builder(Method::GET, url.clone()).build();
        assert_eq!(req.retry, None);

        let policy = RetryPolicy {
            max_retries: 5,
            ..RetryPolicy::default()
        };
        let req = FetchRequest::builder(Method::GET, url.clone())
            .with_retry(policy.clone())
            .build();
        assert_eq!(req.retry, Some(Some(policy)));

        let req = FetchRequest::builder(Method::GET, url)
            .without_retry()
            .build();
        assert_eq!(req.retry, Some(None));
    }

    #[test]
    fn builder_redirect_timeout() {
        let url = Url::parse("http://a/").unwrap();
        let req = FetchRequest::builder(Method::GET, url.clone()).build();
        assert_eq!(req.redirect_timeout, None);

        let req = FetchRequest::builder(Method::GET, url.clone())
            .with_redirect_timeout(Duration::from_secs(3))
            .build();
        assert_eq!(req.redirect_timeout, Some(Some(Duration::from_secs(3))));

        let req = FetchRequest::builder(Method::GET, url)
            .without_redirect_timeout()
            .build();
        assert_eq!(req.redirect_timeout, Some(None));
    }

    #[test]
    fn builder_can_lift_the_total_body_timeout() {
        let req = FetchRequest::builder(Method::GET, Url::parse("http://a/").unwrap())
            .with_total_body_timeout(Duration::from_secs(3))
            .without_total_body_timeout()
            .build();
        assert_eq!(req.total_body_timeout, Some(None));
    }

    #[test]
    fn builder_user_agent_survives_with_headers_when_set_after_it() {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, "text/html".parse().unwrap());
        let req = FetchRequest::builder(Method::GET, Url::parse("http://a/").unwrap())
            .with_headers(headers)
            .with_user_agent("custom/1.0")
            .build();
        assert_eq!(req.headers[header::ACCEPT], "text/html");
        assert_eq!(req.headers[header::USER_AGENT], "custom/1.0");
    }

    #[test]
    fn builder_header_order() {
        let url = Url::parse("http://a/").unwrap();
        let req = FetchRequest::builder(Method::GET, url.clone()).build();
        assert_eq!(req.header_order, None);

        let req = FetchRequest::builder(Method::GET, url)
            .with_header_order([header::HOST, header::ACCEPT])
            .build();
        assert_eq!(req.header_order, Some(vec![header::HOST, header::ACCEPT]));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bodystream_from_bytes_reads_all() {
        let data = Bytes::from_static(b"hello world");
        let mut s = BodyStream::from_bytes(data.clone());
        assert_eq!(s.len, Some(11));
        assert!(s.is_seekable);
        assert!(s.clonable);

        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(&out[..], &data[..]);

        let n = s.read(&mut [0u8; 8]).await.unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn stream_body_reports_len_and_no_bytes() {
        let sized = RequestBody::stream(|| Ok(Box::pin(&b""[..]) as BoxedAsyncRead), Some(3));
        assert_eq!(sized.len(), Some(3));
        assert!(sized.as_bytes().is_none());
        assert!(!sized.is_empty());

        let unsized_body = RequestBody::stream(|| Ok(Box::pin(&b""[..]) as BoxedAsyncRead), None);
        assert_eq!(unsized_body.len(), None);
        assert!(!unsized_body.is_empty());

        let buffered = RequestBody::bytes(&b"abc"[..]);
        assert_eq!(buffered.len(), Some(3));
        assert_eq!(buffered.as_bytes().map(|b| b.len()), Some(3));
    }

    #[test]
    fn builder_decodes_by_default() {
        let fr =
            FetchRequest::builder(Method::GET, Url::parse("https://example.org").unwrap()).build();
        assert!(fr.auto_decode);
    }

    #[test]
    fn fetch_request_generate_get_and_headers() {
        let mut fr = FetchRequest::builder(
            Method::default(),
            Url::parse("https://example.org/a/b#frag").unwrap(),
        )
        .build();
        fr.headers
            .insert(header::RANGE, "bytes=0-99".parse().unwrap());
        fr.headers
            .insert(header::ACCEPT, "text/html".parse().unwrap());
        fr.headers
            .insert(header::ACCEPT_LANGUAGE, "en-US".parse().unwrap());
        fr.headers
            .insert(header::ACCEPT_ENCODING, "gzip".parse().unwrap());
        fr.headers
            .insert(header::AUTHORIZATION, "Bearer abc".parse().unwrap());
        fr.headers
            .insert(header::COOKIE, "a=1; b=2".parse().unwrap());

        let key = fr.generate_request_key().expect("GET should produce a key");

        let url_norm = normalize_url(&fr.url);
        let auth_hash = format!("{:x}", short_hash(b"Bearer abc"));
        let cookie_hash = format!("{:x}", short_hash(b"a=1; b=2"));
        let all_headers = format!(
            "{:x}",
            short_hash(
                b"accept:text/html\naccept-encoding:gzip\naccept-language:en-US\n\
                  authorization:Bearer abc\ncookie:a=1; b=2\nrange:bytes=0-99\n"
            )
        );
        let jar_hash = format!("{:x}", short_hash(b"BG(0)"));
        let expected = format!(
            // MC=n: no secure initiating origin. Ref=n: no referrer set, so none is ever sent.
            // FM: default destination and mode, no initiating origin, no user navigation.
            // Cred and Cache: the default credentials mode, for the default reference, and normal
            // HTTP caching.
            // H: every header, sorted. B=n: no body. MB=n: no size cap. D=1: decoded.
            "M={};U={}:{};R=10:bytes=0-99;A=9:text/html;AL=5:en-US;AE=4:gzip;Auth={};C={};MC=n;Ref=n;FM=empty:no-cors:n:-;Cred=include@{};Cache=default;H={};B=n;MB=n;D=1;NP=0:",
            fr.method,
            url_norm.len(),
            url_norm,
            auth_hash,
            cookie_hash,
            jar_hash,
            all_headers
        );

        assert_eq!(key, expected);
        assert!(key.starts_with("M=GET;U="));
        assert!(key.contains("https://example.org/a/b"));
        assert!(!key.contains("#frag"));
    }

    #[test]
    fn coalescing_key_covers_every_header_body_and_cap() {
        let url = Url::parse("https://example.org/a").unwrap();
        let with = |headers: &[(&str, &str)]| {
            let mut map = HeaderMap::new();
            for (n, v) in headers {
                map.append(
                    http::HeaderName::from_bytes(n.as_bytes()).unwrap(),
                    v.parse().unwrap(),
                );
            }
            FetchRequest::builder(Method::GET, url.clone())
                .with_headers(map)
                .build()
                .generate_request_key()
                .unwrap()
        };
        assert_ne!(
            with(&[("x-api-key", "one")]),
            with(&[("x-api-key", "two")]),
            "an unlisted header varies the key"
        );
        assert_ne!(with(&[]), with(&[("if-none-match", "\"v1\"")]));
        assert_eq!(
            with(&[("x-a", "1"), ("x-b", "2")]),
            with(&[("x-b", "2"), ("x-a", "1")]),
            "insertion order does not"
        );
        assert_ne!(
            with(&[("x-pref", "nl"), ("x-pref", "en")]),
            with(&[("x-pref", "en"), ("x-pref", "nl")]),
            "the order of one name's values does: it is what goes out"
        );

        let key_for = |b: FetchRequestBuilder| b.build().generate_request_key();
        let plain = key_for(FetchRequest::builder(Method::GET, url.clone())).unwrap();
        assert_ne!(
            key_for(
                FetchRequest::builder(Method::GET, url.clone()).with_body(RequestBody::text("q"))
            )
            .unwrap(),
            plain
        );
        assert_ne!(
            key_for(FetchRequest::builder(Method::GET, url.clone()).with_max_bytes(1024)).unwrap(),
            plain
        );
        // A raw and a decoded body are different responses.
        assert_ne!(
            key_for(FetchRequest::builder(Method::GET, url.clone()).with_auto_decode(false))
                .unwrap(),
            plain
        );
        // The same bytes with another `Content-Type` are another request on the wire.
        assert_ne!(
            key_for(
                FetchRequest::builder(Method::GET, url.clone()).with_body(RequestBody::json("{}"))
            )
            .unwrap(),
            key_for(
                FetchRequest::builder(Method::GET, url.clone()).with_body(RequestBody::form("{}"))
            )
            .unwrap()
        );
        #[cfg(not(target_arch = "wasm32"))]
        assert!(
            key_for(
                FetchRequest::builder(Method::GET, url).with_body(RequestBody::stream(
                    || Ok(Box::pin(tokio::io::empty())),
                    None
                ))
            )
            .is_none(),
            "a streamed body is never coalesced"
        );
    }

    /// A `;` or `=` inside a header value must not let two different requests share a key.
    #[test]
    fn coalescing_key_fields_cannot_run_into_each_other() {
        let url = Url::parse("https://example.org/a").unwrap();
        let key_for = |accept: &str, lang: &str, enc: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT, accept.parse().unwrap());
            headers.insert(header::ACCEPT_LANGUAGE, lang.parse().unwrap());
            headers.insert(header::ACCEPT_ENCODING, enc.parse().unwrap());
            FetchRequest::builder(Method::GET, url.clone())
                .with_headers(headers)
                .build()
                .generate_request_key()
                .unwrap()
        };
        assert_ne!(
            key_for("a;AL=b;AE=c", "", ""),
            key_for("a", "b", "c;AL=;AE=")
        );
    }

    /// A reload has to reach the server, so it cannot be answered by joining a fetch that is
    /// allowed to come from the cache.
    #[test]
    fn cache_mode_splits_the_coalescing_key() {
        let url = Url::parse("https://example.org/a").unwrap();
        let key_for = |mode: CacheMode| {
            FetchRequest::builder(Method::GET, url.clone())
                .with_cache_mode(mode)
                .build()
                .generate_request_key()
                .unwrap()
        };

        let default = key_for(CacheMode::Default);
        assert!(default.contains(";Cache=default;"), "{default}");
        assert_ne!(default, key_for(CacheMode::Reload));
        assert_ne!(default, key_for(CacheMode::NoStore));
        assert_ne!(key_for(CacheMode::NoCache), key_for(CacheMode::ForceCache));
        assert_eq!(default, key_for(CacheMode::Default));
    }

    /// Two documents fetching the same insecure URL must not coalesce when only one of them is
    /// a secure context — otherwise the insecure document's allowed fetch would be handed to the
    /// secure one, silently defeating mixed content blocking.
    #[test]
    fn coalescing_key_separates_secure_from_insecure_initiators() {
        let target = Url::parse("http://cdn.example.org/a.js").unwrap();
        let key_for = |origin: Option<&str>| {
            let mut b = FetchRequest::builder(Method::GET, target.clone());
            if let Some(o) = origin {
                b = b.with_origin(Url::parse(o).unwrap().origin());
            }
            b.build().generate_request_key().unwrap()
        };

        let secure = key_for(Some("https://a.example.com"));
        let insecure = key_for(Some("http://b.example.com"));
        let none = key_for(None);

        assert_ne!(secure, insecure);
        // Distinct initiating origins no longer coalesce at all: they send different
        // Sec-Fetch-Site values, if not on the first hop then after a redirect.
        assert_ne!(insecure, none);
        assert_ne!(secure, key_for(Some("https://c.example.com")));
    }

    /// A permitted image and a blocked script can target the same insecure URL from the same
    /// page. They must not coalesce, or the script would inherit the image's fetched body.
    #[test]
    fn coalescing_key_separates_per_request_policy_overrides() {
        let target = Url::parse("http://cdn.example.org/a.js").unwrap();
        let origin = Url::parse("https://example.com").unwrap().origin();
        let key_for = |policy: Option<MixedContentPolicy>| {
            let mut b =
                FetchRequest::builder(Method::GET, target.clone()).with_origin(origin.clone());
            if let Some(p) = policy {
                b = b.with_mixed_content(p);
            }
            b.build().generate_request_key().unwrap()
        };

        let keys = [
            key_for(None),
            key_for(Some(MixedContentPolicy::Allow)),
            key_for(Some(MixedContentPolicy::Upgrade)),
            key_for(Some(MixedContentPolicy::Block)),
        ];
        for (i, a) in keys.iter().enumerate() {
            for b in &keys[i + 1..] {
                assert_ne!(a, b, "each policy reaches a different verdict");
            }
        }
    }

    /// Under `Upgrade` a form submission and a link can be sent to different URLs, so they must
    /// not coalesce. Where the flag changes nothing they still do.
    #[test]
    fn coalescing_key_separates_a_form_submission_from_a_link() {
        let key_for = |policy: Option<MixedContentPolicy>, destination, form_submission| {
            let mut b =
                FetchRequest::builder(Method::GET, Url::parse("https://example.org/a").unwrap())
                    .with_origin(Url::parse("https://example.com").unwrap().origin())
                    .with_destination(destination)
                    .with_form_submission(form_submission);
            if let Some(p) = policy {
                b = b.with_mixed_content(p);
            }
            b.build().generate_request_key().unwrap()
        };
        let document = RequestDestination::Document;
        for policy in [None, Some(MixedContentPolicy::Upgrade)] {
            assert_ne!(
                key_for(policy, document, true),
                key_for(policy, document, false),
                "{policy:?}"
            );
        }
        for (policy, destination) in [
            (Some(MixedContentPolicy::Block), document),
            (Some(MixedContentPolicy::Allow), document),
            (
                Some(MixedContentPolicy::Upgrade),
                RequestDestination::Iframe,
            ),
        ] {
            assert_eq!(
                key_for(policy, destination, true),
                key_for(policy, destination, false),
                "{policy:?} {destination:?}"
            );
        }
    }

    /// Under `Upgrade` two links that inherit other hosts can be sent to different URLs, so they
    /// must not coalesce. Lists that upgrade the same navigations do, and so do requests the list
    /// changes nothing for.
    #[test]
    fn coalescing_key_separates_links_that_inherit_other_hosts() {
        let key_for = |policy: Option<MixedContentPolicy>,
                       destination,
                       form,
                       inherited: &[&str]| {
            let origins = inherited.iter().map(|o| Url::parse(o).unwrap().origin());
            let mut b =
                FetchRequest::builder(Method::GET, Url::parse("https://example.org/a").unwrap())
                    .with_origin(Url::parse("https://widget.test").unwrap().origin())
                    .with_destination(destination)
                    .with_form_submission(form)
                    .with_inherited_upgrade_origins(origins);
            if let Some(p) = policy {
                b = b.with_mixed_content(p);
            }
            b.build().generate_request_key().unwrap()
        };
        let document = RequestDestination::Document;
        let (a, b) = ("https://a.test", "https://b.test");
        for policy in [None, Some(MixedContentPolicy::Upgrade)] {
            let link = |inherited: &[&str]| key_for(policy, document, false, inherited);
            let keys = [
                link(&[]),
                link(&[a]),
                link(&[b]),
                link(&[a, b]),
                link(&["https://a.test:8443"]),
                key_for(policy, document, true, &[]),
            ];
            for (i, one) in keys.iter().enumerate() {
                for other in &keys[i + 1..] {
                    assert_ne!(one, other, "{policy:?}");
                }
            }
            assert_eq!(link(&[a, b]), link(&[b, a, b]), "{policy:?}");
            assert_eq!(link(&[a]), link(&["http://a.test"]), "{policy:?}");
            assert_eq!(link(&[]), link(&["https://widget.test", "data:,x"]));
        }
        for (policy, destination, form) in [
            (Some(MixedContentPolicy::Block), document, false),
            (Some(MixedContentPolicy::Allow), document, false),
            (Some(MixedContentPolicy::Upgrade), document, true),
            (
                Some(MixedContentPolicy::Upgrade),
                RequestDestination::Iframe,
                false,
            ),
        ] {
            assert_eq!(
                key_for(policy, destination, form, &[a]),
                key_for(policy, destination, form, &[]),
                "{policy:?} {destination:?} {form}"
            );
        }
    }

    /// Two frames with an opaque origin can load the same URL, one of them in a secure page. What is
    /// sent for the other must not be handed to it. For a secure document, or without one, the
    /// flag changes nothing.
    #[test]
    fn coalescing_key_separates_documents_under_a_secure_ancestor() {
        // An https URL can redirect to http, so it splits as well.
        for target in ["http://cdn.test/a.js", "https://cdn.test/a.js"] {
            let key_for = |doc: Option<&str>, policy, secure_ancestor| {
                let mut b = FetchRequest::builder(Method::GET, Url::parse(target).unwrap())
                    .with_mixed_content(policy)
                    .with_secure_ancestor(secure_ancestor);
                if let Some(doc) = doc {
                    b = b.with_origin(Url::parse(doc).unwrap().origin());
                }
                b.build().generate_request_key().unwrap()
            };
            for policy in [MixedContentPolicy::Block, MixedContentPolicy::Upgrade] {
                for doc in ["data:,x", "http://frame.test"] {
                    assert_ne!(
                        key_for(Some(doc), policy, true),
                        key_for(Some(doc), policy, false),
                        "{doc} {policy:?}"
                    );
                }
                for doc in [Some("https://example.com"), None] {
                    assert_eq!(
                        key_for(doc, policy, true),
                        key_for(doc, policy, false),
                        "{doc:?} {policy:?}"
                    );
                }
            }
        }
    }

    /// The context's jar is asked per reference, so while cookies ride along two references'
    /// requests for the same URL must not share a response. Without credentials they may.
    #[test]
    fn coalescing_key_separates_references_when_cookies_ride_along() {
        let url = Url::parse("https://example.org/a").unwrap();
        let key_for = |reference: RequestReference, credentials: RequestCredentials| {
            FetchRequest::builder(Method::GET, url.clone())
                .with_reference(reference)
                .with_credentials(credentials)
                .build()
                .generate_request_key()
                .unwrap()
        };
        let (a, b) = (RequestReference::Tagged(1), RequestReference::Tagged(2));

        for credentials in [RequestCredentials::Include, RequestCredentials::SameOrigin] {
            assert_ne!(
                key_for(a, credentials),
                key_for(b, credentials),
                "{credentials:?}"
            );
            assert_eq!(key_for(a, credentials), key_for(a, credentials));
        }
        assert_eq!(
            key_for(a, RequestCredentials::Omit),
            key_for(b, RequestCredentials::Omit),
            "no jar is asked, so the reference changes nothing"
        );

        // Keyed on the jar the context names, two references that share one share again.
        let request = |reference: RequestReference| {
            FetchRequest::builder(Method::GET, url.clone())
                .with_reference(reference)
                .build()
        };
        assert_eq!(
            request(a).request_key("zone-1", ""),
            request(b).request_key("zone-1", "")
        );
        assert_ne!(
            request(a).request_key("zone-1", ""),
            request(a).request_key("zone-2", "")
        );

        // The network partition splits a request that asks no jar as well.
        let omit = FetchRequest::builder(Method::GET, url.clone())
            .with_credentials(RequestCredentials::Omit)
            .build();
        assert_eq!(omit.request_key("", "one"), omit.request_key("", "one"));
        assert_ne!(omit.request_key("", "one"), omit.request_key("", "two"));
    }

    /// Regression: an `https` target must NOT be treated as "mixed content cannot apply".
    ///
    /// Enforcement is per-hop, so an https URL that 302s onto plain http is still a mixed
    /// content decision. Bucketing on the initial URL's scheme let a leader with no origin
    /// follow that redirect and hand the http body to a secure-origin follower that had asked
    /// to be blocked — defeating the feature entirely.
    #[test]
    fn coalescing_key_does_not_trust_an_https_initial_url() {
        let target = Url::parse("https://redirector.example.org/r").unwrap();
        let key = |origin: Option<&str>| {
            let mut b = FetchRequest::builder(Method::GET, target.clone());
            if let Some(o) = origin {
                b = b.with_origin(Url::parse(o).unwrap().origin());
            }
            b.build().generate_request_key().unwrap()
        };

        assert_ne!(
            key(Some("https://example.com")),
            key(None),
            "a secure-origin request must not share a bucket with an unprotected one, \
             however trustworthy the initial URL looks"
        );
    }

    /// Two documents fetching the same URL send different `Referer` values, and servers vary on
    /// it (hotlink protection). They must not share one response.
    #[test]
    fn coalescing_key_separates_different_referrers() {
        let target = Url::parse("https://cdn.example.org/a.js").unwrap();
        let key = |referrer: Option<&str>, policy: ReferrerPolicy| {
            let mut b =
                FetchRequest::builder(Method::GET, target.clone()).with_referrer_policy(policy);
            if let Some(r) = referrer {
                b = b.with_referrer(Url::parse(r).unwrap());
            }
            b.build().generate_request_key().unwrap()
        };
        let default = ReferrerPolicy::default();

        assert_ne!(
            key(Some("https://a.example.com/x"), default),
            key(Some("https://b.example.com/y"), default)
        );
        // Same source, different policy — different amounts of it get revealed.
        assert_ne!(
            key(Some("https://a.example.com/x"), default),
            key(Some("https://a.example.com/x"), ReferrerPolicy::UnsafeUrl)
        );
        // Identical inputs coalesce, which is the common case: one page, many sub-resources.
        assert_eq!(
            key(Some("https://a.example.com/x"), default),
            key(Some("https://a.example.com/x"), default)
        );
        // Anything that never sends a header shares one bucket, whatever the source.
        assert_eq!(key(None, default), key(None, ReferrerPolicy::UnsafeUrl));
        assert_eq!(
            key(None, default),
            key(Some("https://a.example.com/x"), ReferrerPolicy::NoReferrer)
        );
    }

    /// The key must not be derived from the value computed for the request's own URL.
    ///
    /// Two pages on one origin agree on what to send cross-origin (the bare origin), then differ
    /// the moment a redirect lands back home and the full path is revealed. Keying on the hop-0
    /// value would coalesce them and send one page's path on the other's behalf.
    #[test]
    fn coalescing_key_is_not_derived_from_the_first_hop_value() {
        let target = Url::parse("https://other.example.org/r").unwrap();
        let key = |referrer: &str| {
            FetchRequest::builder(Method::GET, target.clone())
                .with_referrer(Url::parse(referrer).unwrap())
                .build()
                .generate_request_key()
                .unwrap()
        };

        let (a, b) = ("https://example.com/page-a", "https://example.com/page-b");
        // Both send the bare origin to this cross-origin target, so hop 0 is identical...
        let policy = ReferrerPolicy::default();
        let hop0 = |r: &str| {
            referrer::determine(&Url::parse(r).unwrap(), policy, &target).map(|u| u.to_string())
        };
        assert_eq!(hop0(a), hop0(b));
        // ...but the keys must still differ, because a redirect home would diverge.
        assert_ne!(key(a), key(b));
    }

    /// A hand-set `Referer` goes out verbatim, so it varies the response just as a computed one
    /// would and must vary the key too.
    #[test]
    fn coalescing_key_accounts_for_a_hand_set_referer_header() {
        let target = Url::parse("https://cdn.example.org/a.js").unwrap();
        let key = |manual: Option<&str>| {
            let mut req = FetchRequest::builder(Method::GET, target.clone()).build();
            if let Some(value) = manual {
                req.headers.insert(header::REFERER, value.parse().unwrap());
            }
            req.generate_request_key().unwrap()
        };

        assert_ne!(key(Some("https://a.example.com/x")), key(None));
        assert_ne!(
            key(Some("https://a.example.com/x")),
            key(Some("https://b.example.com/y"))
        );
        assert_eq!(
            key(Some("https://a.example.com/x")),
            key(Some("https://a.example.com/x"))
        );
    }

    /// `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, and `Sec-Fetch-Site` vary the response (resource
    /// isolation policies), so requests that would send different values must not share one.
    #[test]
    fn coalescing_key_accounts_for_fetch_metadata() {
        let target = Url::parse("https://cdn.example.org/a.js").unwrap();
        let key = |dest: RequestDestination, mode: RequestMode, origin: Option<&str>| {
            let mut b = FetchRequest::builder(Method::GET, target.clone())
                .with_destination(dest)
                .with_mode(mode);
            if let Some(o) = origin {
                b = b.with_origin(Url::parse(o).unwrap().origin());
            }
            b.build().generate_request_key().unwrap()
        };

        let (dest, mode) = (RequestDestination::default(), RequestMode::default());
        // A script and an image request for one URL send different Sec-Fetch-Dest values.
        assert_ne!(
            key(RequestDestination::Script, mode, None),
            key(RequestDestination::Image, mode, None)
        );
        assert_ne!(
            key(dest, RequestMode::NoCors, None),
            key(dest, RequestMode::Cors, None)
        );
        // Different initiating origins diverge on Sec-Fetch-Site — if not on the first hop,
        // then after a redirect — so they must not share a bucket.
        assert_ne!(
            key(dest, mode, Some("https://a.example.com")),
            key(dest, mode, Some("https://b.example.com"))
        );
        assert_ne!(
            key(dest, mode, Some("https://a.example.com")),
            key(dest, mode, None)
        );
        // Identical inputs coalesce.
        assert_eq!(
            key(
                RequestDestination::Script,
                mode,
                Some("https://a.example.com")
            ),
            key(
                RequestDestination::Script,
                mode,
                Some("https://a.example.com")
            )
        );
    }

    /// A hand-set `Origin` goes out verbatim on the first hop, so it varies the key like a
    /// hand-set `Referer` does.
    #[test]
    fn coalescing_key_accounts_for_a_hand_set_origin_header() {
        let target = Url::parse("https://cdn.example.org/a.js").unwrap();
        let key = |manual: Option<&str>| {
            let mut req = FetchRequest::builder(Method::GET, target.clone()).build();
            if let Some(value) = manual {
                req.headers.insert(header::ORIGIN, value.parse().unwrap());
            }
            req.generate_request_key().unwrap()
        };

        assert_ne!(key(Some("https://a.example.com")), key(None));
        assert_ne!(
            key(Some("https://a.example.com")),
            key(Some("https://b.example.com"))
        );
        assert_eq!(
            key(Some("https://a.example.com")),
            key(Some("https://a.example.com"))
        );
    }

    #[test]
    fn fetch_request_generate_post_is_none() {
        let mut fr = FetchRequest::builder(
            Method::default(),
            Url::parse("https://example.org/").unwrap(),
        )
        .build();
        fr.method = Method::POST;
        assert!(fr.generate_request_key().is_none());
    }

    #[test]
    fn priority_display_is_stable() {
        assert_eq!(format!("{}", Priority::High), "High");
        assert_eq!(format!("{}", Priority::Normal), "Normal");
        assert_eq!(format!("{}", Priority::Low), "Low");
        assert_eq!(format!("{}", Priority::Idle), "Idle");
    }

    #[test]
    fn neterror_helpers_work() {
        let io = NetError::Timeout("oops".into()).to_io();
        assert_eq!(io.kind(), std::io::ErrorKind::Other);
        assert!(io.to_string().cow_to_ascii_lowercase().contains("timeout"));

        let ne = NetError::from_anyhow(anyhow::anyhow!("boom"));
        assert!(matches!(ne, NetError::Read(_)));
    }

    #[test]
    fn debug_of_an_error_marks_what_it_leaves_out_of_a_url() {
        for (url, shown) in [
            ("http://a.test:25", "http://a.test:25"),
            ("http://a.test:25/?x", "http://a.test:25/..."),
            ("http://u:p@a.test/x", "http://a.test/..."),
            ("http://[::1]/#x", "http://[::1]/..."),
            ("data:x", "data:..."),
        ] {
            let e = NetError::Blocked {
                reason: BlockReason::UrlPolicy,
                url: Url::parse(url).unwrap(),
            };
            let expected = format!("Blocked {{ reason: UrlPolicy, url: {shown:?} }}");
            assert_eq!(format!("{e:?}"), expected);
        }
    }

    #[test]
    fn net_error_redirect_formats_with_redirect_prefix() {
        let e = NetError::Redirect(Arc::new(anyhow::anyhow!("too many redirects")));
        assert!(e.to_string().contains("redirect"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn body_stream_new_creates_non_seekable_stream() {
        use tokio::io::AsyncReadExt;
        let mut s = BodyStream::new(Box::pin(tokio::io::empty()), Some(0));
        assert_eq!(s.len, Some(0));
        assert!(!s.is_seekable);
        assert!(!s.clonable);
        let n = s.read(&mut [0u8; 4]).await.unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn fetch_result_meta_returns_none_for_error() {
        let e = FetchResult::Error(NetError::Cancelled("x".into()));
        assert!(e.meta().is_none());
        assert!(e.is_error());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetch_result_meta_returns_some_for_stream_and_buffered() {
        use crate::net::shared_body::SharedBody;
        use crate::types::PeekBuf;
        use http::HeaderMap;

        let meta = FetchResultMeta {
            final_url: Url::parse("http://example.com/").unwrap(),
            status: 200,
            status_text: "OK".into(),
            headers: HeaderMap::new(),
            content_length: None,
            content_type: None,
            has_body: false,
            from_cache: false,
            tainting: ResponseTainting::Basic,
            peer_addr: None,
            tls: None,
            fragment_from_redirect: false,
        };

        let buffered = FetchResult::Buffered {
            meta: meta.clone(),
            body: bytes::Bytes::new(),
        };
        assert_eq!(buffered.meta().unwrap().status, 200);
        assert!(!buffered.is_error());
        assert!(format!("{:?}", buffered).contains("Buffered"));

        let stream = FetchResult::Stream {
            meta: meta.clone(),
            peek_buf: PeekBuf::empty(),
            shared: Arc::new(SharedBody::new(1)),
        };
        assert_eq!(stream.meta().unwrap().status, 200);
        assert!(format!("{:?}", stream).contains("Stream"));
    }

    #[test]
    fn fetch_request_builder_builds_correctly() {
        let mut headers = HeaderMap::new();
        headers.insert("ACCEPT", "text/html".parse().unwrap());
        headers.insert("CONTENT_TYPE", "application/json".parse().unwrap());

        let reference = RequestReference::default();
        let req_id = RequestId::new();
        let priority = Priority::High;
        let initiator = Initiator::Application;
        let kind = ResourceKind::Asset;
        let body = RequestBody::json(r#"{"key": "value"}"#);

        let request =
            FetchRequest::builder(Method::POST, Url::parse("https://example.com/api").unwrap())
                .with_reference(reference)
                .with_req_id(req_id)
                .with_priority(priority)
                .with_initiator(initiator)
                .with_kind(kind)
                .with_headers(headers)
                .with_streaming(true)
                .with_auto_decode(true)
                .with_max_bytes(1024)
                .with_body(body)
                .build();

        assert_eq!(request.reference, reference);
        assert_eq!(request.req_id, req_id);
        assert_eq!(request.priority, priority);
        assert_eq!(request.initiator, initiator);
        assert_eq!(request.kind, kind);
        assert!(request.streaming);
        assert!(request.auto_decode);
        assert_eq!(request.max_bytes, Some(1024));
        assert_eq!(
            request.body.as_ref().unwrap().content_type,
            Some("application/json".into())
        );

        assert_eq!(request.url.as_str(), "https://example.com/api");
        assert_eq!(request.method, Method::POST);
        assert!(request.headers.contains_key("ACCEPT"));
        assert!(request.headers.contains_key("CONTENT_TYPE"));
    }
}
