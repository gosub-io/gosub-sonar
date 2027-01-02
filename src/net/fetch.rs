//! Low-level fetch functions used by the [`super::fetcher::Fetcher`].

use crate::net::auth::{
    AuthChallenge, CredentialStore, Credentials, ProtectionSpace, MAX_AUTH_ATTEMPTS,
};
use crate::net::cache::{CacheEntry, CacheMode};
#[cfg(not(target_arch = "wasm32"))]
use crate::net::cache::{CacheKey, HttpCache};
use crate::net::clock::{timer, Instant};
#[cfg(not(target_arch = "wasm32"))]
use crate::net::cors::CorsPreflightCache;
use crate::net::cors::ResponseTainting;
#[cfg(not(target_arch = "wasm32"))]
use crate::net::dns::DnsResolver;
use crate::net::events::NetEvent;
use crate::net::fetch_metadata::{RequestDestination, RequestMode, SecFetchSite};
use crate::net::fetcher_context::{CookieHop, FetcherContext};
#[cfg(not(target_arch = "wasm32"))]
use crate::net::hsts::HstsStore;
use crate::net::mixed_content::{self, MixedContentAction, MixedContentPolicy, Requester};
use crate::net::observer::NetObserver;
use crate::net::port_blocking;
#[cfg(not(target_arch = "wasm32"))]
use crate::net::proxy::ProxyRoutes;
use crate::net::referrer::ReferrerPolicy;
use crate::net::request_ref::RequestReference;
#[cfg(not(target_arch = "wasm32"))]
use crate::net::tls::capture::TlsRecords;
use crate::net::tls::TlsRecord;
#[cfg(not(target_arch = "wasm32"))]
use crate::net::tls::{HostsLetThrough, TlsOverrideStore};
use crate::net::transport::TransportError;
use crate::net::types::{
    BlockReason, FetchResultMeta, NetError, RequestBody, RequestChange, RequestCredentials,
};
use crate::net::utils::{dropped_task_error, task_is_panicking, BytesAsyncReader};
use crate::types::PeekBuf;
use bytes::{Bytes, BytesMut};
use futures_util::{stream, StreamExt, TryStreamExt};
use http::{header, HeaderMap, HeaderName, Method};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::io::StreamReader;
use tokio_util::sync::CancellationToken;
use url::{Origin, Url};

mod chain;
#[cfg_attr(not(target_arch = "wasm32"), path = "fetch/native.rs")]
#[cfg_attr(target_arch = "wasm32", path = "fetch/wasm.rs")]
mod platform;

pub(crate) use platform::ClientSet;
use platform::{origin_peer, CacheCollector, PendingStore};

use chain::get_with_redirects;

tokio::task_local! {
    /// Shutdown token of the fetcher driving the fetch on this task, so a cancel can tell a
    /// fetcher that stopped from callers that all gave up. Task-local, like
    /// [`CURRENT_OBSERVER`](crate::net::observer::CURRENT_OBSERVER), so it reaches the chain
    /// without threading it through every fetch function.
    pub(crate) static FETCHER_SHUTDOWN: CancellationToken;
}

/// Why a fetch's cancel token fired: the fetcher shut down, or every caller cancelled.
fn cancel_reason() -> &'static str {
    if FETCHER_SHUTDOWN
        .try_with(CancellationToken::is_cancelled)
        .unwrap_or(false)
    {
        "fetcher shut down"
    } else {
        "all callers cancelled"
    }
}

/// Headers that must be stripped when following a redirect to a different origin (RFC 9110 §15.4).
///
/// `Referer` and `Origin` are included so hand-set values cannot leak to a third-party host.
/// When the caller supplies a referrer or an initiating origin instead, the values are
/// recomputed for each hop anyway, so removing them here costs nothing. A hand-set
/// `Proxy-Authorization` belongs to the proxy that demanded it (RFC 9110 §11.7.2), and the next
/// host may be reached directly; a configured rule's is recomputed per hop.
const SENSITIVE_REDIRECT_HEADERS: &[header::HeaderName] = &[
    header::AUTHORIZATION,
    header::COOKIE,
    header::REFERER,
    header::ORIGIN,
    header::PROXY_AUTHORIZATION,
];

/// `Referrer-Policy` is not in `http`'s well-known header set, so name it once here rather than
/// repeating a string literal at the use site.
static REFERRER_POLICY: header::HeaderName = header::HeaderName::from_static("referrer-policy");

/// Emit the block event and build the matching error, so the two can never drift apart.
pub(crate) fn blocked(
    observer: &Arc<dyn NetObserver + Send + Sync>,
    url: Url,
    reason: BlockReason,
) -> NetError {
    observer.on_event(NetEvent::Blocked {
        url: url.clone(),
        reason,
    });
    NetError::Blocked { reason, url }
}

/// `headers` with leading and trailing whitespace taken off every value (Fetch, normalize a
/// header value). A field value has none (RFC 9110 §5.5), and over HTTP/2 a value with any is
/// a malformed request (RFC 9113 §8.2.1) that a server resets.
fn trimmed_values(headers: HeaderMap) -> HeaderMap {
    let is_ws = |b: &u8| matches!(b, b' ' | b'\t');
    let mut out = HeaderMap::with_capacity(headers.len());
    let mut name = None;
    for (n, value) in headers {
        if let Some(n) = n {
            name = Some(n);
        }
        let Some(ref name) = name else { continue };
        let bytes = value.as_bytes();
        let start = bytes.iter().position(|b| !is_ws(b)).unwrap_or(bytes.len());
        let end = bytes
            .iter()
            .rposition(|b| !is_ws(b))
            .map_or(start, |i| i + 1);
        let value = if start == 0 && end == bytes.len() {
            value
        } else {
            match header::HeaderValue::from_bytes(&bytes[start..end]) {
                Ok(mut trimmed) => {
                    trimmed.set_sensitive(value.is_sensitive());
                    trimmed
                }
                Err(_) => value,
            }
        };
        out.append(name.clone(), value);
    }
    out
}

/// `method` normalized (Fetch §2.2.1): a byte-case-insensitive `DELETE`, `GET`, `HEAD`,
/// `OPTIONS`, `POST` or `PUT` is uppercased, any other method is left as it is. Every check in
/// this crate that compares against [`Method::GET`] and the rest relies on it.
pub(crate) fn normalize_method(method: Method) -> Method {
    [
        Method::DELETE,
        Method::GET,
        Method::HEAD,
        Method::OPTIONS,
        Method::POST,
        Method::PUT,
    ]
    .into_iter()
    .find(|m| m.as_str().eq_ignore_ascii_case(method.as_str()))
    .unwrap_or(method)
}

/// Remove the `user:password@` from `url`. Returns whether there was one, so the caller can
/// report [`RequestChange::UrlCredentialsRemoved`]. The client would turn embedded credentials
/// into an `Authorization` header, which lets a page or a redirect send credentials of its
/// choosing along with the user's cookies. Browsers do not send them either. Credentials for a
/// server come from the auth hook, after a challenge.
pub(crate) fn strip_url_credentials(url: &mut Url) -> bool {
    if url.username().is_empty() && url.password().is_none() {
        return false;
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    true
}

/// Report one [`RequestChange`] for the hop to `url`.
fn modified(observer: &Arc<dyn NetObserver + Send + Sync>, url: &Url, change: RequestChange) {
    observer.on_event(NetEvent::RequestModified {
        url: url.clone(),
        change,
    });
}

/// Hand a response's `Set-Cookie` values to the policy's jar. Returns whether there were any.
/// A value is read as UTF-8, the way browsers read cookies, not as visible ASCII only: a
/// non-ASCII cookie value is common and valid, and `to_str` would drop it. Bytes that are not
/// UTF-8 at all are left out.
fn report_set_cookie(policy: &NetPolicy, url: &Url, headers: &HeaderMap) -> bool {
    let values: Vec<&str> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| std::str::from_utf8(v.as_bytes()).ok())
        .collect();
    if values.is_empty() {
        return false;
    }
    (policy.cookies.on_cookies)(url, &values);
    true
}

/// The text of a `Location` header. Servers send non-ASCII targets as UTF-8; anything that is
/// not valid UTF-8 is decoded byte for byte, as browsers do. Either way the URL parser then
/// percent-encodes what it has to.
fn location_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

/// What [`hop_checks`] decided about one hop.
pub(crate) enum HopCheck {
    /// Send the request to this URL, which may be an upgraded form of the one checked.
    Proceed(Url),
    /// Refuse the request.
    Reject(BlockReason),
}

/// Apply the pre-dispatch checks to a single hop: scheme allowlist, mixed content, bad ports.
///
/// Both the scheduler's pre-dispatch check and the per-hop redirect loop call this, so the two
/// cannot reach different conclusions about the same URL.
///
/// `url` is the URL before HSTS: Fetch blocks mixed content (main fetch step 7) before it applies
/// HSTS (step 10). Judged after it, whether a page's request is blocked would tell the page
/// whether the user has HSTS state for the host. Only a URL the scheduler has judged this way
/// itself (`Fetcher::admit`) comes in upgraded. The embedder's URL allowlist is not asked here but
/// after HSTS, about the URL that will actually be sent.
pub(crate) fn hop_checks(
    url: &Url,
    mixed_content: MixedContentPolicy,
    requester: Requester<'_>,
    destination: RequestDestination,
    form_submission: bool,
    allowed_bad_ports: &[u16],
) -> HopCheck {
    if !matches!(url.scheme(), "http" | "https") {
        return HopCheck::Reject(BlockReason::UnsupportedScheme);
    }

    let target = match mixed_content::evaluate_request(
        mixed_content,
        requester,
        url,
        destination,
        form_submission,
    ) {
        MixedContentAction::Allow => url.clone(),
        MixedContentAction::Upgrade(upgraded) => upgraded,
        MixedContentAction::Block => return HopCheck::Reject(BlockReason::MixedContent),
    };

    // On the URL the upgrade settled, as main fetch orders it.
    if port_blocking::should_block(&target, allowed_bad_ports) {
        return HopCheck::Reject(BlockReason::BadPort);
    }

    HopCheck::Proceed(target)
}

/// The URL a fetch starts at.
pub(crate) struct StartUrl {
    pub(crate) url: Url,
    /// The URL before HSTS, when the scheduler has upgraded it already.
    pub(crate) before_hsts: Option<Url>,
}

impl From<Url> for StartUrl {
    fn from(url: Url) -> Self {
        StartUrl {
            url,
            before_hsts: None,
        }
    }
}

/// What one party (the origin server or the proxy) has been sent for a hop's authentication.
#[derive(Default)]
struct AuthSlot {
    /// The `Authorization` or `Proxy-Authorization` value to send.
    header: Option<header::HeaderValue>,
    /// How many times this party was answered on this hop.
    attempt: u32,
    /// Credentials sent but not yet accepted: stored once the party lets the request through,
    /// forgotten when it challenges again.
    unproven: Option<(ProtectionSpace, Credentials)>,
    /// The proxy the slot is for, when it is for one.
    proxy: Option<Url>,
}

impl AuthSlot {
    /// The next send goes through `proxy`. What an earlier one was answered is not for another
    /// proxy, nor for the origin server when there is none any more: the slot starts over.
    fn for_proxy(&mut self, proxy: Option<Url>) {
        if self.proxy != proxy {
            *self = AuthSlot {
                proxy,
                ..AuthSlot::default()
            };
        }
    }

    /// The party let the request to `url` through: remember the password it accepted, and
    /// where. Only a password: a `Raw` answer was computed for the challenge it answered (a
    /// Digest nonce, a Negotiate token), and replaying it would only draw another challenge.
    fn accepted(&mut self, policy: &NetPolicy, url: &Url) {
        if let (Some(store), Some((space, credentials))) =
            (policy.auth.credentials.as_ref(), self.unproven.take())
        {
            if matches!(credentials, Credentials::Basic { .. }) {
                store.store(space.clone(), credentials);
                store.accepted_at(&space, url);
            }
        }
    }

    /// Credentials to answer the party's `challenges` with. `None` when none are found, or when
    /// it has been answered `MAX_AUTH_ATTEMPTS` times.
    fn answer(
        &mut self,
        policy: &NetPolicy,
        challenges: &[AuthChallenge],
    ) -> Option<(ProtectionSpace, Credentials, header::HeaderValue)> {
        if self.attempt >= MAX_AUTH_ATTEMPTS {
            return None;
        }
        // What was sent to this party last time has just been rejected: drop it so the store
        // stops handing back a password it no longer takes.
        if let (Some(store), Some((space, _))) =
            (policy.auth.credentials.as_ref(), self.unproven.take())
        {
            store.forget(&space);
        }
        credentials_for_challenges(policy, challenges)
    }
}

/// Callback type for the URL allowlist check.
pub type UrlFilter = Box<dyn Fn(&Url) -> bool + Send + Sync>;

/// Callback type for per-URL cookie jar queries.
pub type CookieJarFn = Box<dyn Fn(&CookieHop<'_>) -> Option<String> + Send + Sync>;

/// Callback type for reporting `Set-Cookie` values received on a response.
pub type CookieSinkFn = Box<dyn Fn(&Url, &[&str]) + Send + Sync>;

/// Callback type for reporting the HTTP version of a response.
pub type ProtocolSinkFn = Box<dyn Fn(&Url, http::Version) + Send + Sync>;

/// Callback type for asking whether a URL's origin is known to speak HTTP/2 or HTTP/3.
pub type ProtocolHintFn = Box<dyn Fn(&Url) -> bool + Send + Sync>;

/// Callback type for answering an authentication challenge.
pub type AuthChallengeFn = Box<dyn Fn(&AuthChallenge) -> Option<Credentials> + Send + Sync>;

/// Callback type for the `Proxy-Authorization` a configured proxy needs for one URL.
#[cfg(not(target_arch = "wasm32"))]
pub type ProxyAuthorizationFn = Box<dyn Fn(&Url) -> Option<http::HeaderValue> + Send + Sync>;

/// Callback type returning the http(s) proxy a plain-`http` request goes through.
#[cfg(not(target_arch = "wasm32"))]
pub type ProxyForFn = Box<dyn Fn(&Url) -> Option<Url> + Send + Sync>;

/// Callback type saying whether a request goes through a proxy of any kind.
#[cfg(not(target_arch = "wasm32"))]
pub type ProxiedFn = Box<dyn Fn(&Url) -> bool + Send + Sync>;

/// Callback type naming the network partition of a hop; see [`FetcherContext::network_partition`].
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type NetworkPartitionFn = Box<dyn Fn(&CookieHop<'_>) -> String + Send + Sync>;

/// Starts the background revalidation of a stale response a hop was answered with. See
/// [`CachePolicy::revalidate_in_background`].
pub type BackgroundRevalidationFn = Box<dyn Fn(Revalidation) + Send + Sync>;

/// Where the background revalidation of a stale response starts: the hop that was answered
/// with it, as its request's redirect chain had left it.
///
/// Fetch revalidates with a clone of the request, so the revalidation goes on from that hop the
/// way the request did: with the URLs before it (the `SameSite` context of its cookies), the
/// referrer and referrer policy the redirects left, the `Sec-Fetch-Site` the chain degraded to, a
/// tainted origin, the response tainting, the redirects already counted, and whether it began as a
/// form submission. Handed to [`CachePolicy::revalidate_in_background`]; send it as a request to
/// [`url`](Self::url) with [`method`](Self::method) and [`headers`](Self::headers), carrying it in
/// [`RequestInit::as_background_revalidation`].
#[derive(Debug, Clone)]
pub struct Revalidation {
    url: Url,
    /// The URL before HSTS, for the referrer, when the scheduler had upgraded this hop.
    // Only the native scheduler starts revalidations.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) before_hsts: Option<Url>,
    method: Method,
    headers: HeaderMap,
    pub(crate) url_list: Vec<Url>,
    pub(crate) referrer: Option<Url>,
    pub(crate) referrer_policy: ReferrerPolicy,
    site: SecFetchSite,
    origin_tainted: bool,
    tainting: ResponseTainting,
    redirects: usize,
    pub(crate) form_submission: bool,
    /// The stored response it refreshes, once a hop was answered with one. The fetcher counts the
    /// revalidation as under way until the last clone of this is gone.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) stored: Option<Arc<StoredVariant>>,
}

/// Which stored response a revalidation refreshes: its key, and what
/// [`HttpCache::put`] tells the variants under one key apart by.
#[cfg(not(target_arch = "wasm32"))]
#[derive(PartialEq)]
pub(crate) struct StoredVariant {
    key: CacheKey,
    vary: Vec<(String, Option<String>)>,
    decoded: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl StoredVariant {
    fn new(key: CacheKey, entry: &CacheEntry) -> Self {
        Self {
            key,
            vary: entry.vary.clone(),
            decoded: entry.decoded,
        }
    }
}

/// Without the `Vary` values: one can be a cookie.
#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Debug for StoredVariant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredVariant")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Revalidation {
    /// The hop at `url` that a form submission was redirected to.
    #[cfg(test)]
    pub(crate) fn of_form_submission(url: Url) -> Self {
        Self {
            url,
            before_hsts: None,
            method: Method::GET,
            headers: HeaderMap::new(),
            url_list: Vec::new(),
            referrer: None,
            referrer_policy: ReferrerPolicy::default(),
            site: SecFetchSite::CrossSite,
            origin_tainted: false,
            tainting: ResponseTainting::Basic,
            redirects: 1,
            form_submission: true,
            #[cfg(not(target_arch = "wasm32"))]
            stored: None,
        }
    }

    /// The hop's URL, before an HSTS or mixed-content upgrade of that hop. For a first hop the
    /// fetcher had upgraded for a known HSTS host, the `https` URL.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The hop's method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The request's headers at that hop, as its redirects left them, without the ones only
    /// the user agent sets (Fetch §2.2.2), which every hop works out again.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The chain state beyond the URL, method and headers, as text that is equal for two
    /// revalidations exactly when they would send the same request.
    pub(crate) fn chain_key(&self) -> String {
        format!(
            "{:?};{:?};{:?};{:?};{};{:?};{};{}",
            self.url_list.iter().map(Url::as_str).collect::<Vec<_>>(),
            self.referrer.as_ref().map(Url::as_str),
            self.referrer_policy,
            self.site,
            self.origin_tainted,
            self.tainting,
            self.redirects,
            self.form_submission
        )
    }
}

/// Network-level request policies threaded through the fetch stack.
///
/// Bundles the URL allowlist check and the cookie-jar query so both can be applied at
/// every redirect hop without passing separate generic parameters. The hooks are grouped by
/// what they govern: [`transport`](Self::transport), [`cookies`](Self::cookies),
/// [`auth`](Self::auth), [`cache`](Self::cache) and [`proxy`](Self::proxy).
///
/// Construct with [`NetPolicy::default`] (no-op, allows everything) or
/// [`NetPolicy::from_context`] to wire up a [`FetcherContext`] implementation.
#[derive(Default)]
pub struct NetPolicy {
    /// Which URLs may be fetched, and how each hop's connection is upgraded and checked.
    pub transport: TransportPolicy,
    /// The cookie jar each hop reads from and writes to.
    pub cookies: CookiePolicy,
    /// How a `401`/`407` challenge is answered.
    pub auth: AuthPolicy,
    /// The response and preflight caches.
    #[cfg(not(target_arch = "wasm32"))]
    pub cache: CachePolicy,
    /// What the client's proxy configuration means for a hop.
    #[cfg(not(target_arch = "wasm32"))]
    pub proxy: ProxyPolicy,
    /// The user agent configured on the HTTP client, purely so that
    /// [`NetEvent::RequestSent`] can report it.
    ///
    /// It exists because the client will not say. A default header set on the client is
    /// merged when a request is *executed*, not when it is built, and is never exposed for
    /// reading -- so a request assembled here carries no user agent even though one is about
    /// to be sent. Telling the policy what was configured is the only way an observer can be
    /// shown the truth.
    ///
    /// `None` reports no user agent rather than inventing one, which is the honest answer
    /// for a client this crate did not build. Set via [`NetPolicy::with_user_agent`].
    pub user_agent: Option<http::HeaderValue>,
}

/// The [`NetPolicy::transport`] group: which URLs may be fetched, and how a hop's connection
/// is upgraded and checked.
pub struct TransportPolicy {
    /// Return `false` to block a URL. Called for the initial URL and each redirect target.
    pub url_allowed: UrlFilter,
    /// Bad ports to fetch from anyway; see
    /// [`FetcherConfig::allowed_bad_ports`](crate::net::fetcher::FetcherConfig::allowed_bad_ports).
    /// Empty (default): every bad port is refused. Set via
    /// [`NetPolicy::with_allowed_bad_ports`].
    pub allowed_bad_ports: Vec<u16>,
    /// HSTS store consulted to upgrade each hop, and updated from each hop's response.
    /// `None` disables HSTS. Set via [`NetPolicy::with_hsts`].
    #[cfg(not(target_arch = "wasm32"))]
    pub hsts: Option<Arc<dyn HstsStore>>,
    /// The client's TLS override store, if any. A response over an accepted override does not
    /// update HSTS (RFC 6797 §8.1). Set via [`NetPolicy::with_tls_overrides`].
    #[cfg(not(target_arch = "wasm32"))]
    pub tls_overrides: Option<Arc<dyn TlsOverrideStore>>,
    /// The hosts the client let through on an override, for a response that comes without its
    /// certificate. `None`: not known, so with a store set every such `https` response counts
    /// as over an accepted override. Set via `NetPolicy::with_hosts_let_through`.
    #[cfg(not(target_arch = "wasm32"))]
    hosts_let_through: Option<Arc<HostsLetThrough>>,
    /// The network partition of a hop, asked once per hop. `None`: every hop is in the partition
    /// `""`. Set via `NetPolicy::with_network_partition`.
    #[cfg(not(target_arch = "wasm32"))]
    network_partition: Option<NetworkPartitionFn>,
    /// The resolver a hop with an IP-literal host is checked against; see
    /// [`dns`](mod@crate::net::dns). `None` skips the check. Set via
    /// [`NetPolicy::with_dns_resolver`].
    #[cfg(not(target_arch = "wasm32"))]
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    /// Called with the URL and HTTP version of every response in the chain, redirects included.
    /// The fetcher uses this to pick the h1 or h2 per-origin connection limit. Not called on
    /// wasm32 (the browser's `fetch()` doesn't expose the version). Set via
    /// [`NetPolicy::with_protocol_sink`].
    pub on_protocol: ProtocolSinkFn,
    /// Whether a URL's origin is known to speak HTTP/2 or HTTP/3. Used when applying a
    /// [`RequestInit::header_order`]: no `host` header is added for such origins, since h2
    /// carries it in `:authority`. Defaults to `false` for every URL. Set via
    /// [`NetPolicy::with_protocol_hint`].
    pub speaks_h2: ProtocolHintFn,
}

impl Default for TransportPolicy {
    fn default() -> Self {
        Self {
            url_allowed: Box::new(|_| true),
            allowed_bad_ports: Vec::new(),
            #[cfg(not(target_arch = "wasm32"))]
            hsts: None,
            #[cfg(not(target_arch = "wasm32"))]
            tls_overrides: None,
            #[cfg(not(target_arch = "wasm32"))]
            hosts_let_through: None,
            #[cfg(not(target_arch = "wasm32"))]
            network_partition: None,
            #[cfg(not(target_arch = "wasm32"))]
            dns_resolver: None,
            on_protocol: Box::new(|_, _| {}),
            speaks_h2: Box::new(|_| false),
        }
    }
}

/// The [`NetPolicy::cookies`] group: the cookie jar each hop reads from and writes to.
pub struct CookiePolicy {
    /// Return cookies for a hop in `"name=value; name2=value2"` format, or `None`. Called on
    /// each hop after cross-origin cookie stripping, so the jar is always consulted for the
    /// correct origin, with the hop's URL, method and the chain before it (see [`CookieHop`]).
    /// Called again before a hop is sent again, after a challenge or a `304` that is not used.
    pub cookies_for: CookieJarFn,
    /// Called with the raw `Set-Cookie` values of every response, redirect hops included, so a
    /// cookie set mid-chain (a session cookie on a login 302) reaches the jar before the next
    /// hop. Not called for a hop the request's credentials mode kept cookies off (Fetch: only
    /// with *includeCredentials*), so a `credentials: omit` request cannot write the jar.
    pub on_cookies: CookieSinkFn,
    /// The cache partition a hop that carries cookies reads and writes: whose jar
    /// [`cookies_for`](Self::cookies_for) answers from, so one jar's responses are never
    /// served to another's requests. Within it, a hop with an `Authorization` or the caller's
    /// own `Cookie` has a partition for those values. A hop with none of these uses the shared,
    /// empty one. CORS preflight grants are kept per jar for every hop, with cookies or without.
    /// Set by [`NetPolicy::from_context`] from
    /// [`FetcherContext::cookie_jar_key`].
    pub cache_partition: String,
}

impl Default for CookiePolicy {
    fn default() -> Self {
        Self {
            cookies_for: Box::new(|_| None),
            on_cookies: Box::new(|_, _| {}),
            cache_partition: String::new(),
        }
    }
}

/// The [`NetPolicy::auth`] group: how a `401`/`407` challenge is answered.
pub struct AuthPolicy {
    /// Called for each challenge of a `401`/`407` response until one yields credentials to retry
    /// the hop with. The default answers no challenge, leaving the response for the caller.
    /// See [`auth`](mod@crate::net::auth).
    pub on_auth_challenge: AuthChallengeFn,
    /// Credentials remembered per protection space, consulted before `on_auth_challenge` and
    /// updated from its answers. `None` still authenticates, asking the hook every time.
    /// Set via [`NetPolicy::with_credential_store`].
    pub credentials: Option<Arc<dyn CredentialStore>>,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            on_auth_challenge: Box::new(|_| None),
            credentials: None,
        }
    }
}

/// The [`NetPolicy::cache`] group: the response and preflight caches.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub struct CachePolicy {
    /// Store of cached responses, consulted before every hop and written to after it.
    /// `None` disables caching. Set via [`NetPolicy::with_cache`].
    /// See [`cache`](mod@crate::net::cache).
    pub store: Option<Arc<dyn HttpCache>>,
    /// Revalidates a stale response in the background, after the hop it answered has moved on.
    /// With it, a request in the default cache mode that has an origin (Fetch: a client) is
    /// answered from a stale entry its `stale-while-revalidate` still covers, and this is called
    /// with where the revalidation starts; without it, such an entry is revalidated first.
    /// [`Fetcher`](crate::net::fetcher::Fetcher) queues a request of its own for it. Set via
    /// [`NetPolicy::with_background_revalidation`]. See [`cache`](mod@crate::net::cache).
    pub revalidate_in_background: Option<BackgroundRevalidationFn>,
    /// Cache of CORS preflight grants. `None` still preflights when the spec requires it,
    /// asking the server every time. Set via [`NetPolicy::with_cors_preflight_cache`].
    pub cors_preflight: Option<Arc<dyn CorsPreflightCache>>,
}

/// The [`NetPolicy::proxy`] group: what the client's proxy configuration means for a hop.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub struct ProxyPolicy {
    /// The `Proxy-Authorization` a configured proxy needs for a given URL, asked per hop.
    ///
    /// Like the user agent, this exists so that a header the client would add on its own is
    /// written -- and therefore reported -- here instead. Unlike the user agent it depends on
    /// the URL, since which proxy applies is a per-request decision.
    ///
    /// `None` leaves the header to the client, which is the honest answer when the proxy in
    /// use was not configured through this crate. Set via
    /// [`NetPolicy::with_proxy_authorization`].
    pub proxy_authorization: Option<ProxyAuthorizationFn>,
    /// The http(s) proxy a request goes through, without credentials. A `407` is only treated
    /// as a proxy challenge on a plain-`http` hop this names; any other `407` is returned as
    /// is. On an `https` hop it names the proxy in
    /// [`NetError::ProxyAuthRequired`].
    /// `None` (default): no hop is proxied. Set via [`NetPolicy::with_proxy_for`].
    pub proxy_for: Option<ProxyForFn>,
    /// Whether a request goes through a proxy (http, https or socks). A proxied response's
    /// connection peer is the proxy, so [`FetchResultMeta::peer_addr`] is `None` for it.
    /// `None` (default): unknown, so no response reports a peer either - a client built with
    /// reqwest's defaults reads proxies from the environment, and its peer may well be one.
    /// The [`Fetcher`](crate::net::fetcher::Fetcher) always sets it. Set via
    /// [`NetPolicy::with_proxied`].
    pub proxied: Option<ProxiedFn>,
}

impl NetPolicy {
    /// Build a policy that delegates to a [`FetcherContext`] implementation, for the request
    /// tagged `reference`: the cookie hooks are asked on its behalf.
    pub fn from_context(ctx: &Arc<dyn FetcherContext>, reference: RequestReference) -> Self {
        let ctx_url = ctx.clone();
        let ctx_cookies = ctx.clone();
        let ctx_sink = ctx.clone();
        let ctx_auth = ctx.clone();
        Self {
            transport: TransportPolicy {
                url_allowed: Box::new(move |url| ctx_url.is_url_allowed(url)),
                ..Default::default()
            },
            cookies: CookiePolicy {
                cookies_for: Box::new(move |hop| ctx_cookies.cookies_for_hop(reference, hop)),
                on_cookies: Box::new(move |url, values| {
                    ctx_sink.on_cookies_received(reference, url, values)
                }),
                cache_partition: ctx.cookie_jar_key(reference),
            },
            auth: AuthPolicy {
                on_auth_challenge: Box::new(move |challenge| ctx_auth.on_auth_challenge(challenge)),
                credentials: None,
            },
            #[cfg(not(target_arch = "wasm32"))]
            cache: CachePolicy::default(),
            // Filled in by the fetcher, which is what knows how its proxies were configured.
            #[cfg(not(target_arch = "wasm32"))]
            proxy: ProxyPolicy::default(),
            // Filled in by the fetcher, which is what knows how its client was built.
            user_agent: None,
        }
    }

    /// Tell the policy which user agent the client was built with, so
    /// [`NetEvent::RequestSent`] can report it. A value that is not a valid header is
    /// dropped rather than reported wrongly.
    pub fn with_user_agent(mut self, user_agent: Option<&str>) -> Self {
        self.user_agent = user_agent.and_then(crate::net::utils::header_value);
        self
    }

    /// Attaches the exceptions for [`TransportPolicy::allowed_bad_ports`].
    pub fn with_allowed_bad_ports(mut self, ports: Vec<u16>) -> Self {
        self.transport.allowed_bad_ports = ports;
        self
    }

    /// Tell the policy how to compute the `Proxy-Authorization` for a URL, so that
    /// [`NetEvent::RequestSent`] reports the header rather than leaving the client to add it
    /// after the report was emitted.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_proxy_authorization(mut self, f: ProxyAuthorizationFn) -> Self {
        self.proxy.proxy_authorization = Some(f);
        self
    }

    /// Attaches the callback for [`ProxyPolicy::proxy_for`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_proxy_for(mut self, f: ProxyForFn) -> Self {
        self.proxy.proxy_for = Some(f);
        self
    }

    /// Attaches the callback for [`ProxyPolicy::proxied`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_proxied(mut self, f: ProxiedFn) -> Self {
        self.proxy.proxied = Some(f);
        self
    }

    /// Attaches the resolver for [`TransportPolicy::dns_resolver`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_dns_resolver(mut self, resolver: Option<Arc<dyn DnsResolver>>) -> Self {
        self.transport.dns_resolver = resolver;
        self
    }

    /// Attaches a callback that receives the URL and HTTP version of every response.
    pub fn with_protocol_sink(mut self, sink: ProtocolSinkFn) -> Self {
        self.transport.on_protocol = sink;
        self
    }

    /// Attaches a callback that says whether a URL's origin is known to speak HTTP/2 or HTTP/3.
    pub fn with_protocol_hint(mut self, hint: ProtocolHintFn) -> Self {
        self.transport.speaks_h2 = hint;
        self
    }

    /// Attaches the HSTS store this policy should consult and update. `None` disables HSTS.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_hsts(mut self, store: Option<Arc<dyn HstsStore>>) -> Self {
        self.transport.hsts = store;
        self
    }

    /// Attaches the store for [`TransportPolicy::tls_overrides`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_tls_overrides(mut self, store: Option<Arc<dyn TlsOverrideStore>>) -> Self {
        self.transport.tls_overrides = store;
        self
    }

    /// Attaches what the client's verifier keeps of the hosts it let through.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn with_hosts_let_through(mut self, hosts: Arc<HostsLetThrough>) -> Self {
        self.transport.hosts_let_through = Some(hosts);
        self
    }

    /// Attaches what names the network partition of a hop.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn with_network_partition(mut self, f: NetworkPartitionFn) -> Self {
        self.transport.network_partition = Some(f);
        self
    }

    /// Attaches the CORS preflight cache this policy should consult and update.
    /// `None` still preflights when required, without caching the grants.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_cors_preflight_cache(mut self, cache: Arc<dyn CorsPreflightCache>) -> Self {
        self.cache.cors_preflight = Some(cache);
        self
    }

    /// Drops the CORS preflight cache: preflights still run when required, but no grant is
    /// remembered between them.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn clear_preflight_cache(mut self) -> Self {
        self.cache.cors_preflight = None;
        self
    }

    /// Attaches the credential store consulted for authentication challenges, and updated when
    /// credentials from [`AuthPolicy::on_auth_challenge`] turn out to work. `None` asks the
    /// hook for every challenge.
    pub fn with_credential_store(mut self, store: Option<Arc<dyn CredentialStore>>) -> Self {
        self.auth.credentials = store;
        self
    }

    /// Replaces the callback answering authentication challenges.
    pub fn with_auth_challenge_fn(mut self, hook: AuthChallengeFn) -> Self {
        self.auth.on_auth_challenge = hook;
        self
    }

    /// Attaches the store of cached responses. `None` disables caching.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_cache(mut self, cache: Option<Arc<dyn HttpCache>>) -> Self {
        self.cache.store = cache;
        self
    }

    /// Attaches what starts the background revalidation of a stale response a hop was
    /// answered with. See [`CachePolicy::revalidate_in_background`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_background_revalidation(mut self, start: BackgroundRevalidationFn) -> Self {
        self.cache.revalidate_in_background = Some(start);
        self
    }
}

/// Bundled HTTP method, headers, and optional body passed through the fetch stack.
///
/// Using a struct instead of three separate parameters keeps function arities stable as
/// the set of per-request properties grows (e.g. adding trailers, priority hints, etc.).
pub struct RequestInit {
    /// HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, …).
    pub method: Method,
    /// Request headers. The policy's cookie jar and any `Content-Type` derived from the body
    /// are injected before the request is sent.
    pub headers: HeaderMap,
    /// Optional body. `None` for GET/HEAD.
    /// Automatically dropped when a 301, 302, or 303 redirect requires a method downgrade.
    pub body: Option<RequestBody>,
    /// Origin of the document that initiated this request. `None` disables mixed content
    /// checks; see [`mixed_content`](mod@crate::net::mixed_content).
    pub origin: Option<Origin>,
    /// How to treat an insecure hop requested by a secure `origin`, or by any other with
    /// [`secure_ancestor`](Self::secure_ancestor) set. Applied to the initial URL and re-applied
    /// to every redirect target.
    pub mixed_content: MixedContentPolicy,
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
    /// URL of the initiating document, used to compute `Referer`. `None` sends no referrer.
    pub referrer: Option<Url>,
    /// How much of `referrer` to reveal. Ignored when `referrer` is `None`.
    pub referrer_policy: ReferrerPolicy,
    /// What the resource will be used as, sent in `Sec-Fetch-Dest`.
    /// See [`fetch_metadata`](mod@crate::net::fetch_metadata).
    pub destination: RequestDestination,
    /// The request's mode, sent in `Sec-Fetch-Mode` and selecting the CORS regime.
    /// See [`cors`](mod@crate::net::cors).
    pub mode: RequestMode,
    /// Whether the request stems from a user action. Sends `Sec-Fetch-User: ?1` when the
    /// destination is a navigation one ([`RequestDestination::is_navigation`]), whatever the
    /// mode, to a potentially trustworthy target, the only kind sent `Sec-Fetch-*` headers at
    /// all; ignored otherwise.
    pub user_activated: bool,
    /// Whether cookies from the policy's jar ride along, and how strict the credentialed CORS
    /// rules are. See [`RequestCredentials`].
    pub credentials: RequestCredentials,
    /// How this request uses the HTTP cache. Inert without [`CachePolicy::store`].
    /// See [`cache`](mod@crate::net::cache).
    pub cache_mode: CacheMode,
    /// Whether the body is decoded from its content codings (`gzip`, `br`, `deflate`). A cache
    /// entry records it, since a decoded body is not the bytes a raw caller asked for.
    pub auto_decode: bool,
    /// Set when this request is the background revalidation of a stale response another
    /// request was answered with: it goes on from the hop that was answered, as that request's
    /// redirect chain had left it. It goes out in [`CacheMode::NoCache`] without the
    /// `Cache-Control: max-age=0` that mode otherwise adds (Fetch, "prevent no-cache
    /// cache-control header modification flag"): it asks this cache to revalidate, not every
    /// cache on the way.
    pub background_revalidation: Option<Revalidation>,
    /// Order in which headers are sent, applied per hop; `None` keeps insertion order. See
    /// [`FetcherConfig::header_order`](crate::net::fetcher::FetcherConfig::header_order).
    pub header_order: Option<Vec<HeaderName>>,
    /// Deadline for each hop, from the moment it starts connecting until its body has been
    /// read. `None` leaves it to the client's own request timeout, which does not end a body
    /// while it is decoded. On wasm32 it aborts the browser's `fetch()`, from when the fetch
    /// starts until its body has been read.
    pub timeout: Option<Duration>,
    /// Deadline for each hop's response headers, from the moment it starts connecting. When
    /// set, it replaces [`timeout`](Self::timeout) and the client's own request timeout, which
    /// would cut off a body still arriving: the body is bounded by the read idle and total body
    /// timeouts instead. Set for a streamed fetch, whose body takes as long as it takes.
    pub headers_timeout: Option<Duration>,
    /// Wall-clock budget for following redirects. Starts when the first redirect response
    /// arrives and must cover every later hop up to the final response headers. `None` sets
    /// no limit; the hop count is still capped.
    pub redirect_timeout: Option<Duration>,
    /// Longest silence allowed while the body arrives: from the response headers to its first
    /// bytes, and between reads after that. `None` sets no limit of its own.
    pub read_idle_timeout: Option<Duration>,
    /// Wall-clock budget for the whole body, counted from when the response headers arrive.
    /// `None` sets no limit.
    pub total_body_timeout: Option<Duration>,
    /// Largest body accepted, in bytes. Checked here only for a body that ends inside the peek
    /// window; the reader of the rest is the caller's to hold to it. `None` sets no limit.
    pub max_bytes: Option<usize>,
}

impl Default for RequestInit {
    fn default() -> Self {
        Self::get(HeaderMap::new())
    }
}

impl RequestInit {
    /// Plain GET request with the given headers and no body.
    pub fn get(headers: HeaderMap) -> Self {
        Self::new(Method::GET, headers, None)
    }

    /// POST request with the given headers and body bytes.
    pub fn post(headers: HeaderMap, body: impl Into<Bytes>) -> Self {
        Self::new(Method::POST, headers, Some(RequestBody::bytes(body.into())))
    }

    /// Request with an explicit method, headers, and optional body.
    ///
    /// Mixed content checks are off until an origin is supplied — see
    /// [`with_mixed_content`](Self::with_mixed_content).
    pub fn new(method: Method, headers: HeaderMap, body: Option<RequestBody>) -> Self {
        Self {
            method,
            headers,
            body,
            origin: None,
            mixed_content: MixedContentPolicy::default(),
            form_submission: false,
            inherited_upgrade_origins: Vec::new(),
            secure_ancestor: false,
            referrer: None,
            referrer_policy: ReferrerPolicy::default(),
            destination: RequestDestination::default(),
            mode: RequestMode::default(),
            user_activated: false,
            credentials: RequestCredentials::default(),
            cache_mode: CacheMode::default(),
            auto_decode: true,
            background_revalidation: None,
            header_order: None,
            timeout: None,
            headers_timeout: None,
            redirect_timeout: None,
            read_idle_timeout: None,
            total_body_timeout: None,
            max_bytes: None,
        }
    }

    /// Attach the initiating document's URL and the policy controlling how much of it is sent
    /// in the `Referer` header. `None` sends no referrer.
    pub fn with_referrer(mut self, referrer: Option<Url>, policy: ReferrerPolicy) -> Self {
        self.referrer = referrer;
        self.referrer_policy = policy;
        self
    }

    /// Attach the request's destination and mode for the `Sec-Fetch-*` headers, and whether it
    /// stems from a user action (`Sec-Fetch-User`, navigations only).
    /// See [`fetch_metadata`](mod@crate::net::fetch_metadata).
    pub fn with_fetch_metadata(
        mut self,
        destination: RequestDestination,
        mode: RequestMode,
        user_activated: bool,
    ) -> Self {
        self.destination = destination;
        self.mode = mode;
        self.user_activated = user_activated;
        self
    }

    /// Attach the initiating document's origin and the policy to apply to insecure hops.
    ///
    /// With `origin` set to `None` the policy has no effect: mixed content is defined relative
    /// to a document, and without one there is nothing to protect.
    pub fn with_mixed_content(
        mut self,
        origin: Option<Origin>,
        policy: MixedContentPolicy,
    ) -> Self {
        self.origin = origin;
        self.mixed_content = policy;
        self
    }

    /// Attach whether this navigation submits a form (default: false). Only needed for a form
    /// sent with `GET`; see [`form_submission`](Self::form_submission).
    pub fn with_form_submission(mut self, form_submission: bool) -> Self {
        self.form_submission = form_submission;
        self
    }

    /// Attach the origins a nested document inherits from those above it (default: none);
    /// see [`inherited_upgrade_origins`](Self::inherited_upgrade_origins).
    pub fn with_inherited_upgrade_origins(mut self, origins: Vec<Origin>) -> Self {
        self.inherited_upgrade_origins = origins;
        self
    }

    /// Attach whether a document above the requesting one is secure (default: false); see
    /// [`secure_ancestor`](Self::secure_ancestor).
    pub fn with_secure_ancestor(mut self, secure_ancestor: bool) -> Self {
        self.secure_ancestor = secure_ancestor;
        self
    }

    /// Attach the request's credentials mode (default: [`RequestCredentials::Include`]).
    pub fn with_credentials(mut self, credentials: RequestCredentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Attach how this request uses the cache, and whether the client decodes the body. The two
    /// together decide which stored responses may answer it.
    /// See [`cache`](mod@crate::net::cache).
    pub fn with_cache(mut self, mode: CacheMode, auto_decode: bool) -> Self {
        self.cache_mode = mode;
        self.auto_decode = auto_decode;
        self
    }

    /// Mark this request as the background revalidation that starts at `from`. See
    /// [`RequestInit::background_revalidation`].
    pub fn as_background_revalidation(mut self, from: Revalidation) -> Self {
        self.background_revalidation = Some(from);
        self
    }

    /// Bounds each hop, from the moment it starts connecting until its body has been read,
    /// overriding the client's request timeout. `None` leaves the client's own timeout in force,
    /// which does not end a body while it is decoded.
    /// On wasm32, where the client has none, it aborts the browser's `fetch()` instead.
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Bounds each hop only until its response headers arrive, leaving the body to the body
    /// timeouts; see [`headers_timeout`](Self::headers_timeout). `None` keeps
    /// [`with_timeout`](Self::with_timeout)'s deadline over headers and body.
    pub fn with_headers_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.headers_timeout = timeout;
        self
    }

    /// Sets the order in which headers are sent. `None` keeps insertion order.
    pub fn with_header_order(mut self, order: Option<Vec<HeaderName>>) -> Self {
        self.header_order = order;
        self
    }

    /// Bounds the time spent following redirects, counted from the first redirect response.
    /// `None` sets no limit.
    pub fn with_redirect_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.redirect_timeout = timeout;
        self
    }

    /// Bounds the body: `idle` is the longest silence allowed while it arrives, `total` the
    /// budget for all of it, counted from when the response headers arrive. `None` sets no limit.
    pub fn with_body_timeouts(mut self, idle: Option<Duration>, total: Option<Duration>) -> Self {
        self.read_idle_timeout = idle;
        self.total_body_timeout = total;
        self
    }

    /// The largest body accepted, in bytes. `None` sets no limit.
    pub fn with_max_bytes(mut self, max_bytes: Option<usize>) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// The document this comes from, for the mixed content check.
    pub(crate) fn requester(&self) -> Requester<'_> {
        Requester {
            origin: self.origin.as_ref(),
            secure_ancestor: self.secure_ancestor,
            inherited_upgrade_origins: &self.inherited_upgrade_origins,
        }
    }
}

/// Peek buffer size (first bytes of body). Used for detecting mime type
const PEEK_MAX: usize = 5 * 1024;
/// Maximum number of redirects allowed
const MAX_REDIRECTS: usize = 20;

/// Ceiling on the body buffer pre-allocation. Content-Length is server-controlled, so we never
/// allocate more than this up front; larger honest bodies grow the buffer as bytes arrive.
const MAX_PREALLOC: usize = 1024 * 1024;

/// The top of a response (HTTP headers + first 5KB of the body, if any), plus a stream
/// for the remainder of the body.
pub struct ResponseTop {
    /// Metadata about the result
    pub meta: FetchResultMeta,
    /// Peek buffer of the first PEEK_MAX of data
    pub peek_buf: PeekBuf,
    /// When the whole body must have arrived, from [`RequestInit::total_body_timeout`] counted
    /// from the response headers. `None` for no limit.
    pub body_deadline: Option<timer::Instant>,
    /// Stream reader to read the REMAINDER of the body (this does NOT include peek buffer read data)
    #[cfg(not(target_arch = "wasm32"))]
    pub reader: Box<dyn AsyncRead + Unpin + Send>,
    /// Stream reader to read the REMAINDER of the body (this does NOT include peek buffer read data).
    /// Not `Send` on wasm32: reqwest's fetch-backed body stream wraps JS types.
    #[cfg(target_arch = "wasm32")]
    pub reader: Box<dyn AsyncRead + Unpin>,
}

/// The clients requests are sent through, shared with the
/// [`Fetcher`](crate::net::fetcher::Fetcher) that owns them. Every send asks for its client anew,
/// so once [`reset_connections`](crate::net::fetcher::Fetcher::reset_connections) or
/// [`reload_proxy_settings`](crate::net::fetcher::Fetcher::reload_proxy_settings) puts in another
/// set, the next send - a redirect hop or a retry of a request that started before included -
/// goes out on a client of that one. A send already made keeps the client it was made with.
#[derive(Clone)]
pub(crate) struct ClientSlot {
    in_use: Arc<parking_lot::RwLock<ClientsInUse>>,
    /// The generation of the clients in use when the request started.
    generation: u64,
    /// Where the clients put in here record their TLS handshakes. One for all of them: a
    /// response of the client before a reset is looked up in it too.
    #[cfg(not(target_arch = "wasm32"))]
    tls_records: Arc<TlsRecords>,
    /// The proxies the last client taken goes by; see [`for_request`](Self::for_request).
    #[cfg(not(target_arch = "wasm32"))]
    sent_by: Arc<parking_lot::Mutex<Arc<ProxyRoutes>>>,
    /// The proxies in use when the request started.
    #[cfg(not(target_arch = "wasm32"))]
    started_with: Arc<ProxyRoutes>,
}

/// The clients sends go through now.
#[derive(Clone)]
struct ClientsInUse {
    clients: Arc<ClientSet>,
    /// How many sets were in use before this one.
    generation: u64,
}

impl ClientSlot {
    pub(crate) fn new(clients: ClientSet) -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            sent_by: Arc::new(parking_lot::Mutex::new(clients.routes().clone())),
            #[cfg(not(target_arch = "wasm32"))]
            started_with: clients.routes().clone(),
            in_use: Arc::new(parking_lot::RwLock::new(ClientsInUse {
                clients: Arc::new(clients),
                generation: 0,
            })),
            generation: 0,
            #[cfg(not(target_arch = "wasm32"))]
            tls_records: Arc::default(),
        }
    }

    /// The same clients, for one request and its policy: [`sent_by`](Self::sent_by) answers for
    /// the sends of that request alone.
    pub(crate) fn for_request(&self) -> Self {
        // In one read, so that both are of the same set.
        let in_use = self.in_use.read().clone();
        #[cfg(not(target_arch = "wasm32"))]
        let routes = in_use.clients.routes().clone();
        Self {
            generation: in_use.generation,
            #[cfg(not(target_arch = "wasm32"))]
            sent_by: Arc::new(parking_lot::Mutex::new(routes.clone())),
            #[cfg(not(target_arch = "wasm32"))]
            started_with: routes,
            ..self.clone()
        }
    }

    /// Differs between two requests when the clients were replaced between their starts.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether the last send to `url` went by another HTTP proxy than the request would have used
    /// when it started, or by one of the two alone.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn proxy_changed(&self, url: &Url) -> bool {
        self.sent_by().http_proxy(url) != self.started_with.http_proxy(url)
    }

    /// The proxies the request's last send went by. They can be others than those of the next
    /// one, once [`reload_proxy_settings`](crate::net::fetcher::Fetcher::reload_proxy_settings)
    /// has put in another set.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn sent_by(&self) -> Arc<ProxyRoutes> {
        self.sent_by.lock().clone()
    }

    /// The proxies the next send goes by.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn routes(&self) -> Arc<ProxyRoutes> {
        self.in_use.read().clients.routes().clone()
    }

    /// A set like the one in use, but for its proxies.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_with_routes(&self, routes: ProxyRoutes) -> anyhow::Result<ClientSet> {
        let clients = self.in_use.read().clients.clone();
        clients.with_routes(Arc::new(routes))
    }

    /// This slot for clients whose [`TlsRecordLayer`](crate::net::tls::capture::TlsRecordLayer)
    /// writes to `records`.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn with_tls_records(mut self, records: Arc<TlsRecords>) -> Self {
        self.tls_records = records;
        self
    }

    /// The TLS handshake with `server` of the connection a request failed on with `err`.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn failed_tls_record(
        &self,
        err: &reqwest::Error,
        server: &Url,
    ) -> Option<Arc<TlsRecord>> {
        self.tls_records.of_failure(err, server)
    }

    /// The TLS handshake of the connection `resp`, the answer to `url`, was read from.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn tls_record(&self, resp: &reqwest::Response, url: &Url) -> Option<Arc<TlsRecord>> {
        self.tls_records.of_response(resp, url)
    }

    /// The client to send a hop of `partition` through now, with or without credentials.
    pub(crate) fn current(
        &self,
        partition: &str,
        credentials: bool,
    ) -> Result<reqwest::Client, NetError> {
        let clients = self.in_use.read().clients.clone();
        #[cfg(not(target_arch = "wasm32"))]
        self.sent_by.lock().clone_from(clients.routes());
        clients
            .client(partition, credentials)
            .map_err(|e| NetError::Other(Arc::new(e)))
    }

    /// Puts in `clients` for every send from now on. Each client it replaces goes, and its pool
    /// with it, once the last send made with it is done.
    pub(crate) fn replace(&self, clients: ClientSet) {
        let old = {
            let mut in_use = self.in_use.write();
            in_use.generation += 1;
            std::mem::replace(&mut in_use.clients, Arc::new(clients))
        };
        // Out of the lock: dropping the clients closes their idle connections, and every send
        // would wait on that.
        drop(old);
    }
}

// For the tests, which call `fetch_response_top` and `fetch_response_complete` with a client
// of their own.
#[cfg(test)]
impl From<Arc<reqwest::Client>> for ClientSlot {
    fn from(client: Arc<reqwest::Client>) -> Self {
        Self::new(ClientSet::of((*client).clone()))
    }
}

/// This function will make a request to a given URL and returns the top of the response. These
/// are most likely the headers and the first 5 KB of body. This can be used to determine mime type
/// of the resource fetched. It will also return a stream reader that is able to read the remainder
/// of the body (minus the peek buffer).
///
/// Crate-private because `client` must not follow redirects itself: reqwest has no per-request
/// redirect policy, and a client that follows them sends each next hop before
/// `get_with_redirects` sees it, so the per-hop checks (bad ports, URL policy, mixed content,
/// HSTS, CORS) never run on it. [`Fetcher`](crate::net::fetcher::Fetcher) builds its clients
/// with redirects off.
pub(crate) async fn fetch_response_top(
    client: impl Into<ClientSlot>,
    start: impl Into<StartUrl>,
    // Method, headers, and optional body for this request.
    init: RequestInit,
    cancel: CancellationToken,
    observer: Arc<dyn NetObserver + Send + Sync>,
    policy: NetPolicy,
) -> Result<ResponseTop, NetError> {
    let StartUrl {
        mut url,
        before_hsts,
    } = start.into();
    // The Fetcher strips on submit; this covers the crate's direct callers.
    let credentials_removed = strip_url_credentials(&mut url);
    let result = fetch_response_top_inner(
        client.into(),
        StartUrl {
            url: url.clone(),
            before_hsts,
        },
        init,
        cancel,
        observer.clone(),
        policy,
        credentials_removed,
    )
    .await;

    // One terminal event per failed request, whatever went wrong and wherever it went
    // wrong. The events that name a specific cause - `Blocked`, `TlsFailed` - are emitted
    // on the way here and stay; without this an observer would see `Started` and then
    // silence, unable to tell a dead request from a slow one.
    //
    // Cancellation is not a failure and already reported itself as `Cancelled`.
    if let Err(ref e) = result {
        if !matches!(e, NetError::Cancelled(_)) {
            observer.on_event(NetEvent::Failed {
                url,
                error: anyhow::Error::new(e.clone()),
            });
        }
    }

    result
}

/// The body of [`fetch_response_top`], split out so every error exit funnels through the
/// one place that reports the failure.
async fn fetch_response_top_inner(
    client: ClientSlot,
    start: StartUrl,
    init: RequestInit,
    cancel: CancellationToken,
    observer: Arc<dyn NetObserver + Send + Sync>,
    policy: NetPolicy,
    url_credentials_removed: bool,
) -> Result<ResponseTop, NetError> {
    let url = start.url.clone();
    let started = Instant::now();
    let (read_idle_timeout, total_body_timeout) = (init.read_idle_timeout, init.total_body_timeout);
    let max_bytes = init.max_bytes;
    // On wasm32 the browser decodes bodies before they get here.
    let auto_decode = init.auto_decode;
    observer.on_event(NetEvent::Started { url: url.clone() });
    if url_credentials_removed {
        modified(&observer, &url, RequestChange::UrlCredentialsRemoved);
    }

    // Bind this request's observer for the duration of the HTTP exchange. Work that
    // happens below the request layer - DNS resolution inside the connection pool - has no
    // other way to reach it.
    let outcome = crate::net::observer::CURRENT_OBSERVER
        .scope(
            observer.clone(),
            get_with_redirects(
                client.clone(),
                start,
                init,
                cancel.clone(),
                observer.clone(),
                policy,
            ),
        )
        .await?;
    let ChainOutcome {
        response,
        url: final_url,
        method,
        tainting,
        peer_addr,
        tls,
        store,
        request_deadline,
        fragment_from_redirect,
    } = outcome;
    // The body's budget starts now that the final response's headers are in.
    let body_deadline = total_body_timeout.map(|total| timer::Instant::now() + total);

    // A stored response has no stream to read: the body is already here, so it is split into the
    // peek window and a reader over the remainder, and handed back in the same shape as a
    // response off the wire.
    let resp = match response {
        HopResponse::Cached(entry) => {
            // The whole body is here, so the cap is checked once, before anything is handed
            // over, as a declared length off the wire is. A stored HEAD has no body to refuse.
            if let Some(max) = max_bytes {
                if entry.body.len() > max {
                    return Err(NetError::BodyTooLarge { max: max as u64 });
                }
            }
            let peek_len = entry.body.len().min(PEEK_MAX);
            let body_len = Some(entry.body.len() as u64);
            let meta = FetchResultMeta {
                tainting,
                final_url: final_url.clone(),
                status: entry.status,
                status_text: http::StatusCode::from_u16(entry.status)
                    .ok()
                    .and_then(|s| s.canonical_reason())
                    .unwrap_or("")
                    .to_string(),
                headers: {
                    // A stored response says how old it is (RFC 9111 §4): the cache's own
                    // `Age`, replacing the one it arrived with.
                    let mut headers = entry.headers.clone();
                    let age = entry
                        .current_age(time::OffsetDateTime::now_utc())
                        .whole_seconds()
                        .max(0);
                    headers.insert(header::AGE, header::HeaderValue::from(age));
                    headers
                },
                // A stored HEAD reports the length its GET would have, as one off the wire does.
                content_length: if method == Method::HEAD {
                    declared_content_length(&entry.headers)
                } else {
                    body_len
                },
                content_type: entry
                    .headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string()),
                has_body: !entry.body.is_empty(),
                from_cache: true,
                peer_addr,
                tls,
                fragment_from_redirect,
            };
            let rest = BytesAsyncReader {
                data: entry.body.slice(peek_len..),
                pos: 0,
            };
            let reader = ProgressReader::new(
                rest,
                cancel.clone(),
                observer.clone(),
                final_url,
                started,
                body_len,
                peek_len as u64,
            );
            // A cache hit reports a preview too. No tee here: the entry is already whole in
            // memory, so it is cut to the budget directly.
            if let Some(limit) = observer.body_capture_limit(&meta.headers, body_len) {
                let take = entry.body.len().min(limit);
                observer.on_event(NetEvent::BodyPreview {
                    url: meta.final_url.clone(),
                    body: entry.body[..take].to_vec(),
                    truncated: take < entry.body.len(),
                });
            }

            return Ok(ResponseTop {
                meta,
                peek_buf: PeekBuf::from_vec(entry.body[..peek_len].to_vec()),
                body_deadline,
                reader: Box::new(reader),
            });
        }
        HopResponse::Network(resp) => resp,
    };

    // The `Content-Length` a HEAD's response or a 304 carries is the length the representation
    // would have had, which is what it reports; the client counts the empty body it actually
    // has. A 204 must not send one (RFC 9110 §8.6) and has no representation.
    let status = resp.status().as_u16();
    let bodiless = is_bodiless(&method, status);
    let content_length = if status == 204 {
        None
    } else if bodiless {
        declared_content_length(resp.headers())
    } else {
        resp.content_length() // More often than not, this is None
    };
    let headers = resp.headers().clone();

    // A body the caller wants decoded is decoded here, not by the client (see
    // [`decode`](crate::net::decode)). Like a client that decodes, this takes away the
    // `Content-Encoding` and `Content-Length` that described the coded bytes: the caller gets
    // the decoded ones, of a length not known until they are read. A body with a coding that
    // cannot be undone keeps both, and its bytes.
    let (codings, headers, content_length) =
        platform::decoding(auto_decode, bodiless, headers, content_length);
    let store = store.map(|store| store.decoded(codings.is_some()));

    // Response is received, setup our meta structure
    let mut meta = FetchResultMeta {
        tainting,
        final_url,
        status,
        status_text: resp.status().canonical_reason().unwrap_or("").to_string(),
        content_length,
        content_type: headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string()),
        headers,
        has_body: true, // Don't know yet
        from_cache: false,
        peer_addr,
        tls,
        fragment_from_redirect,
    };

    // A body already known to be too large for the cache is not collected. Settled before the
    // fetch's own cap, which may refuse the body too: the older response goes either way.
    let too_large = |store: &PendingStore| {
        meta.content_length
            .is_some_and(|len| len > store.max_bytes() as u64)
    };
    let store = match store {
        Some(store) if too_large(&store) => {
            store.refuse();
            None
        }
        store => store,
    };

    // A body that declares more than the cap is refused before any of it is read. The checks
    // on what arrives stay for a body that declares nothing, or less than it sends.
    if let (Some(max), Some(len), false) = (max_bytes, meta.content_length, bodiless) {
        if len > max as u64 {
            return Err(NetError::BodyTooLarge { max: max as u64 });
        }
    }

    // Peek the stream up to PEEK_MAX bytes. A body that stops part way is a transport failure,
    // so it is classified here rather than left as an opaque read error.
    let body_stream = resp
        .bytes_stream()
        .map_err(|e| NetError::Transport(TransportError::from_client(&e)));
    let mut body_stream = platform::decode(body_stream, codings, request_deadline);
    let mut received_net: u64 = 0;
    let mut peek_buf_vec: Vec<u8> = Vec::with_capacity(PEEK_MAX);
    let mut excess: Option<Bytes> = None;
    // Whether the body ended inside the peek window, so all of it is in hand.
    let mut ended = false;

    let observer_clone = observer.clone();

    // We might need more fetches than one. Although it's unlikely unless you set PEEK_MAX to >8KB
    while peek_buf_vec.len() < PEEK_MAX {
        // The body's timeouts hold from its first byte: a body that stalls inside the peek
        // window is cut off as it would be after it.
        let idle = async {
            match read_idle_timeout {
                Some(idle) => timer::sleep(idle).await,
                None => std::future::pending().await,
            }
        };
        let deadline = async {
            match body_deadline {
                Some(deadline) => timer::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let next = tokio::select! {
            // Stream cancelled
            _ = cancel.cancelled() => {
                observer_clone.on_event(NetEvent::Cancelled { url: meta.final_url.clone(), reason: "peek stream cancelled" });
                return Err(NetError::Cancelled("peek stream cancelled".into()));
            }
            // Read bytes from stream
            n = body_stream.next() => n,
            _ = idle => return Err(NetError::Timeout("read idle timeout".into())),
            _ = deadline => return Err(NetError::Timeout("total body timeout".into())),
        };

        match next {
            // We received a chunk of data
            Some(Ok(chunk)) => {
                received_net += chunk.len() as u64;

                let need = PEEK_MAX.saturating_sub(peek_buf_vec.len());
                let fits = chunk.len() <= need;
                if fits {
                    // Entire chunk fits in our peek_buf.
                    peek_buf_vec.extend_from_slice(&chunk);
                } else {
                    // Chunk does not fit. For instance: Peek Buf = 12Kb. We read 8Kb in the first
                    // read, and 8kb in the second. In this case we have read 16kb when we only need
                    // the first 12kb. We fill the peek buf until full, and keep the rest in the
                    // 'excess' buffer
                    peek_buf_vec.extend_from_slice(&chunk[..need]);
                    excess = Some(chunk.slice(need..));
                }

                // Counted as the body goes to the caller: the peek here, the excess when the
                // reader below hands it on, so the count never goes back.
                observer.on_event(NetEvent::Progress {
                    received_bytes: peek_buf_vec.len() as u64,
                    elapsed: started.elapsed(),
                    expected_length: meta.content_length,
                });
                if !fits {
                    break;
                }
            }
            Some(Err(e)) => {
                // Reported by the caller, along with every other failure path. The error
                // is returned as it came rather than flattened into a generic one, so what
                // reaches the observer still names the cause.
                return Err(e);
            }
            None => {
                // Stream ended successfully
                ended = true;
                break;
            }
        }
    }

    // The reader of the rest only checks what it reads itself, so a peek already over the cap
    // is refused here, before the request counts as answered.
    if let Some(max) = max_bytes {
        if peek_buf_vec.len() > max {
            return Err(NetError::BodyTooLarge { max: max as u64 });
        }
    }

    // Save the length before we store the excess into a body stream
    let excess_len = excess.as_ref().map(|b| b.len() as u64).unwrap_or(0);

    // It's possible that we have read too much, and we have an exccess buffer, so we create
    // a new stream that starts at the end of the peek buffer WITH the excess buffer in front.
    //
    //  |--- Peek buffer ---|---- Excess buffer ----| ---- body stream ----|
    //                                              ^ stream starts here
    //                      ^  new body stream "rereads" the excess buffer and starts here
    let body_stream = if let Some(ex) = excess {
        platform::boxed(stream::once(async move { Ok::<Bytes, NetError>(ex) }).chain(body_stream))
    } else {
        platform::boxed(body_stream)
    };

    // Capture only when the observer asked for one, up to the limit it gave. It sees the
    // headers first, so an oversized or unwanted response is refused before anything is
    // copied.
    //
    // The peek window is handed over separately and read first, so it is seeded into the
    // capture as the body's opening bytes; the wrapper copies the remainder as the consumer
    // pulls it.
    let body_stream = match observer.body_capture_limit(&meta.headers, meta.content_length) {
        Some(limit) => platform::boxed(crate::net::body_capture::CapturingBody::new(
            body_stream,
            observer.clone(),
            meta.final_url.clone(),
            limit,
            &peek_buf_vec,
        )),
        None => body_stream,
    };

    // Update last remaining items in meta struct
    let peek_buf = PeekBuf::from_vec(peek_buf_vec);
    let has_body_by_len = meta.content_length.unwrap_or(0) > 0 || !peek_buf.is_empty();
    meta.has_body = !bodiless && has_body_by_len;

    // Wrap our body stream into a progress reader. This way it will emit net events to the observer
    // whenever it is read.
    let stream = body_stream.map_err(|e: NetError| e.to_io());
    let inner_reader = StreamReader::new(stream);

    // The progress count so far: the peek, which is what reached the caller.
    let already_delivered = received_net - excess_len;

    // A body that ended inside the peek window is known whole, whatever the headers said of
    // its length: a chunked or decoded one has no `Content-Length` to go by.
    let expected_length = if ended {
        Some(already_delivered)
    } else {
        meta.content_length
    };
    // The body's end names the URL it came from, the last hop of the chain.
    let progress_reader = ProgressReader::new(
        inner_reader,
        cancel.clone(),
        observer.clone(),
        meta.final_url.clone(),
        started,
        expected_length,
        already_delivered,
    );
    // A response the cache accepted is copied as the caller reads it, and written when the body
    // is complete.
    let progress_reader = progress_reader
        .with_cache(store.map(|store| CacheCollector::new(store, peek_buf.as_slice())));

    Ok(ResponseTop {
        meta,
        peek_buf,
        body_deadline,
        reader: Box::new(progress_reader),
    })
}

/// Progres reader is a simple stream that will wrap another AsyncRead stream, and emit progress
/// events to the observer.
struct ProgressReader<R> {
    /// Actual reader
    inner: R,
    /// Cancellation token
    cancel: CancellationToken,
    // Observer to emit events to
    observer: Arc<dyn NetObserver + Send + Sync>,
    /// Url we are reading from. For event emission
    url: Url,
    /// When we started reading, since we already read the peek buffer from this stream
    started: Instant,
    /// Expected length of the resource, if known
    expected_length: Option<u64>,
    /// Number of bytes already received (from the peek buffer)
    received: u64,
    /// When the body last actually moved. A reader can sit unread for a long time before it
    /// is dropped, and reporting `started.elapsed()` then would describe the wait rather than
    /// the transfer.
    last_activity: Instant,
    /// Whether we already emitted a cancelled event
    cancel_emitted: bool,
    /// Whether we already emitted a finished event (guards against duplicate EOF polls)
    finished_emitted: bool,
    /// Whether we already emitted a failed event (a reader may be polled again after an error)
    failed_emitted: bool,
    /// Copies the body for the HTTP cache, when this response is one that may be stored.
    cache: Option<CacheCollector>,
}

impl<R: AsyncRead + Unpin> ProgressReader<R> {
    fn new(
        inner: R,
        cancel: CancellationToken,
        observer: Arc<dyn NetObserver + Send + Sync>,
        url: Url,
        started: Instant,
        expected_length: Option<u64>,
        already_received: u64,
    ) -> Self {
        Self {
            inner,
            cancel,
            observer,
            url,
            started,
            expected_length,
            received: already_received,
            last_activity: Instant::now(),
            cancel_emitted: false,
            finished_emitted: false,
            failed_emitted: false,
            cache: None,
        }
    }

    /// Collect the body for the HTTP cache as it is read.
    fn with_cache(mut self, collector: Option<CacheCollector>) -> Self {
        self.cache = collector;
        self
    }
}

impl<R> Drop for ProgressReader<R> {
    /// Report the end of a request whose reader is dropped without reaching end-of-stream.
    ///
    /// `Finished` is otherwise only emitted from a read that returns zero bytes, so a
    /// consumer that takes what it needs and drops the reader would end the request with no
    /// terminal event at all -- breaking this module's contract that every request reports
    /// exactly one of `Finished`, `Failed` or `Cancelled`, and leaving an observer with a
    /// request that never comes back.
    ///
    /// Which event depends on whether the body actually arrived. A consumer whose response
    /// fit in the peek window has the whole thing and is genuinely finished; one that
    /// abandoned a partly-read body is not, and saying `Finished` there would report a
    /// transfer that did not happen. Without a declared length there is no way to tell, so
    /// it is treated as abandoned rather than guessed complete. One cut off by a timeout or
    /// its size cap was not abandoned: [`BodyEndView`] makes that a `Failed`. A panic of the
    /// task that unwinds through here is a `Failed` as well, however much had arrived.
    ///
    /// The elapsed time is measured to the last read that moved bytes, not to the drop. A
    /// reader can sit untouched for a long time before its owner lets go -- fifteen seconds
    /// is routine -- and `started.elapsed()` would report that wait as the transfer time,
    /// which is a plausible number and a false one.
    fn drop(&mut self) {
        if self.finished_emitted || self.cancel_emitted || self.failed_emitted {
            return;
        }
        if task_is_panicking() {
            self.observer.on_event(NetEvent::Failed {
                url: self.url.clone(),
                error: anyhow::Error::new(dropped_task_error()),
            });
            return;
        }
        let complete = self
            .expected_length
            .is_some_and(|expected| self.received >= expected);
        if complete {
            self.observer.on_event(NetEvent::Finished {
                received_bytes: self.received,
                elapsed: self.last_activity.saturating_duration_since(self.started),
                url: self.url.clone(),
            });
        } else {
            self.observer.on_event(NetEvent::Cancelled {
                url: self.url.clone(),
                reason: "body reader dropped before end of stream",
            });
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ProgressReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // When cancelled, we are directly done
        if self.cancel.is_cancelled() {
            // Only if the read has not ended already: one end per request.
            if !self.cancel_emitted && !self.finished_emitted && !self.failed_emitted {
                self.observer.on_event(NetEvent::Cancelled {
                    url: self.url.clone(),
                    reason: "progress reader cancelled",
                });
                self.cancel_emitted = true;
            }

            let err = NetError::Cancelled("progress reader cancelled".into());
            return std::task::Poll::Ready(Err(err.to_io()));
        }

        // Pull new bytes from the reader
        let pre_len = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);

        if let std::task::Poll::Ready(Ok(())) = &poll {
            let new_len = buf.filled().len();
            let read_bytes = (new_len - pre_len) as u64;

            // nothing read, then we have reached the end of the stream
            if read_bytes == 0 && !self.finished_emitted {
                // The body is complete, so a response waiting to be cached can be written.
                let observer = self.observer.clone();
                if let Some(collector) = self.cache.as_mut() {
                    collector.commit(&observer);
                }
                // After the write, so that a cache that panics there ends as `Failed`.
                self.finished_emitted = true;
                self.observer.on_event(NetEvent::Finished {
                    received_bytes: self.received,
                    elapsed: self.started.elapsed(),
                    url: self.url.clone(),
                });
            }
            if read_bytes > 0 {
                self.last_activity = Instant::now();
                if let Some(collector) = self.cache.as_mut() {
                    let filled = buf.filled();
                    collector.feed(&filled[pre_len..new_len]);
                }
                self.received += read_bytes;
                self.observer.on_event(NetEvent::Progress {
                    received_bytes: self.received,
                    elapsed: self.started.elapsed(),
                    expected_length: self.expected_length,
                });
            }
        }

        // A body that dies mid-stream is past the point where `fetch_response_top` can
        // report it - the caller already has this reader - so the terminal event is emitted
        // here instead. Errors are reported once: a reader may be polled again afterwards.
        if let std::task::Poll::Ready(Err(e)) = &poll {
            if !self.failed_emitted && !self.cancel.is_cancelled() {
                self.failed_emitted = true;
                self.observer.on_event(NetEvent::Failed {
                    url: self.url.clone(),
                    error: anyhow::Error::new(NetError::from_io_ref(e)),
                });
            }
        }

        poll
    }
}

/// The observer of a fetch whose body is read under limits the body's own reader does not know
/// of: the timeouts and the size cap. Whoever enforces them says why it stops with
/// [`fail`](Self::fail) and then drops the reader, which can only report a body that was given
/// up. That `Cancelled` goes on as the `Failed` it is.
pub(crate) struct BodyEndView {
    inner: Arc<dyn NetObserver + Send + Sync>,
    error: OnceLock<NetError>,
}

impl BodyEndView {
    pub(crate) fn new(inner: Arc<dyn NetObserver + Send + Sync>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            error: OnceLock::new(),
        })
    }

    /// The body ends with `error`. Call it before the reader is dropped. A cancel is left
    /// as it is.
    pub(crate) fn fail(&self, error: &NetError) {
        if !matches!(error, NetError::Cancelled(_)) {
            let _ = self.error.set(error.clone());
        }
    }
}

impl NetObserver for BodyEndView {
    fn on_event(&self, ev: NetEvent) {
        let ev = match (ev, self.error.get()) {
            (NetEvent::Cancelled { url, .. }, Some(error)) => NetEvent::Failed {
                url,
                error: anyhow::Error::new(error.clone()),
            },
            (ev, _) => ev,
        };
        self.inner.on_event(ev);
    }

    fn body_capture_limit(
        &self,
        headers: &HeaderMap,
        content_length: Option<u64>,
    ) -> Option<usize> {
        self.inner.body_capture_limit(headers, content_length)
    }
}

/// Whether a response has no body, whatever its headers say: one to HEAD, a 1xx, a 204 and a 304
/// (RFC 9110 §6.4.1).
fn is_bodiless(method: &Method, status: u16) -> bool {
    *method == Method::HEAD || matches!(status, 100..=199 | 204 | 304)
}

/// The `Content-Length` a response declares, if it gives one valid value.
fn declared_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Spare capacity kept available for each `read_buf` so it never returns 0 for lack of room
/// (which the loop would misread as EOF).
const READ_CHUNK: usize = 16 * 1024;

/// Fetch a complete resource, returning the metadata and the full body as `Bytes`.
///
/// The body is assembled with a single copy per chunk: bytes are read straight from the
/// underlying stream into a pre-sized [`BytesMut`] (sized from `Content-Length` when known) and
/// then `freeze`d into an `Arc`-backed [`Bytes`]. Handing the result to the caller — and the
/// `Bytes::from`/`freeze` at the boundary — is zero-copy, so the only memcpy of the payload is the
/// unavoidable assembly into one contiguous buffer.
///
/// Crate-private for the reason [`fetch_response_top`] is.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_response_complete(
    client: impl Into<ClientSlot>,
    start: impl Into<StartUrl>,
    init: RequestInit,
    cancel: CancellationToken,
    observer: Arc<dyn NetObserver + Send + Sync>,
    // We can cap the amount of bytes we want to read (None for unlimited)
    max_bytes: Option<usize>,
    // Maximum time allowed between reads
    read_idle_timeout: Duration,
    // Total time of read allowed (if any)
    total_body_timeout: Option<Duration>,
    policy: NetPolicy,
) -> Result<(FetchResultMeta, Bytes), NetError> {
    let init = init
        .with_body_timeouts(Some(read_idle_timeout), total_body_timeout)
        .with_max_bytes(max_bytes);
    let observer = BodyEndView::new(observer);
    let ResponseTop {
        meta,
        peek_buf,
        body_deadline,
        mut reader,
    } = fetch_response_top(
        client,
        start,
        init,
        cancel.clone(),
        observer.clone(),
        policy,
    )
    .await?;

    // Pre-size from Content-Length when known to avoid reallocations as the body grows; otherwise
    // start from the peek length. The peek bytes have already been read off the stream, so seed the
    // buffer with them (a one-off copy of the small peek region, not the whole body). Content-Length
    // is untrusted, so the pre-allocation is clamped to MAX_PREALLOC (and max_bytes when set).
    let advertised = meta
        .content_length
        .filter(|_| meta.has_body)
        .map(|n| n as usize)
        .unwrap_or(0);
    let ceiling = max_bytes.unwrap_or(MAX_PREALLOC).min(MAX_PREALLOC);
    let initial_cap = advertised.min(ceiling).max(peek_buf.len());
    let mut body_buf = BytesMut::with_capacity(initial_cap);
    body_buf.extend_from_slice(peek_buf.as_slice());

    let read = loop {
        // Ensure there is spare capacity so `read_buf` reads directly into the buffer (single copy
        // from the stream) rather than returning 0 for lack of room.
        if body_buf.capacity() - body_buf.len() < READ_CHUNK {
            body_buf.reserve(READ_CHUNK);
        }

        // The total budget is a deadline: a read that blocks is cut off when it passes, not
        // only checked between reads.
        let deadline = async {
            match body_deadline {
                Some(deadline) => timer::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        // Biased: a cancel is reported by this arm, not by whichever of it and the progress
        // reader under the read happened to be polled first. The deadline also beats a read
        // that is ready at the same moment.
        let n = tokio::select! {
            biased;
            // Stream cancelled
            _ = cancel.cancelled() => {
                break Err(NetError::Cancelled("body read cancelled".into()));
            }
            _ = deadline => break Err(NetError::Timeout("total body timeout".into())),
            // Read bytes, or timeout when not read something in time. `read_buf` reads directly into
            // the spare capacity of `body_buf`, so there is no intermediate scratch buffer.
            r = timer::timeout(read_idle_timeout, reader.read_buf(&mut body_buf)) => {
                match r {
                    Err(_) => break Err(NetError::Timeout("read idle timeout".into())),
                    Ok(Err(e)) => break Err(e.into()),
                    Ok(Ok(n)) => n,
                }
            }
        };

        if n == 0 {
            // Stream ended normally
            break Ok(());
        }

        if let Some(max) = max_bytes {
            // Too many bytes are read. We throw an error (@TODO: should we do this? not just cap
            // the buffer and return that?
            if body_buf.len() > max {
                break Err(NetError::BodyTooLarge { max: max as u64 });
            }
        }
    };
    if let Err(e) = read {
        observer.fail(&e);
        return Err(e);
    }

    // `freeze` converts the `BytesMut` into an `Arc`-backed `Bytes` without copying.
    Ok((meta, body_buf.freeze()))
}

/// Map a failed `send()` to a `NetError`: TLS handshake failures become `NetError::Tls` (plus a
/// `NetEvent::TlsFailed`), a lookup the resolver's policy refused `NetError::Blocked` (plus a
/// `NetEvent::Blocked`), everything else a classified `NetError::Transport`.
///
/// Classified here rather than left to the caller: a send that never got a connection and one
/// whose body stopped part way read the same from above, and separating them means asking the
/// HTTP client. `handshake` is that of the connection it failed on, when known.
fn send_error(
    e: reqwest::Error,
    url: &Url,
    what: &str,
    observer: &Arc<dyn NetObserver + Send + Sync>,
    policy: &NetPolicy,
    handshake: Option<Arc<TlsRecord>>,
) -> NetError {
    if let Some(err) = platform::classify_send_error(&e, url, observer, policy, handshake.clone()) {
        return err;
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(failure) = crate::net::transport::dns_failure(&e) {
        // The resolver's own words, without `what`.
        let mut err = TransportError::from_client(&e);
        let proxied = policy
            .proxy
            .proxy_for
            .as_ref()
            .and_then(|f| f(url))
            .is_some();
        let name = failure.name.clone();
        err.dns_name = name.map(|name| crate::net::transport::FailedName::of(name, url, proxied));
        return NetError::Transport(err);
    }
    // The query of the URL can hold a token, and the caller has the URL.
    let mut err = TransportError::from_client(&e.without_url());
    err.message = format!("{what}: {}", err.message);
    err.tls = handshake;
    NetError::Transport(err)
}

/// A hop's response: what the server sent, or what the cache had.
///
/// A stored response is not a `reqwest::Response` and cannot be made into one, so the redirect
/// loop and its consumers read both through this.
pub(crate) enum HopResponse {
    /// A response from the network.
    Network(reqwest::Response),
    /// A stored response, used as it was or confirmed by a `304`. Native only: no cache on
    /// wasm32.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    Cached(Arc<CacheEntry>),
}

impl HopResponse {
    /// Status code of the response.
    pub(crate) fn status(&self) -> u16 {
        match self {
            Self::Network(resp) => resp.status().as_u16(),
            Self::Cached(entry) => entry.status,
        }
    }

    /// Response headers. A stored response carries the headers as they were stored: without
    /// `Set-Cookie`, and with the `304`'s updates already merged in.
    pub(crate) fn headers(&self) -> &HeaderMap {
        match self {
            Self::Network(resp) => resp.headers(),
            Self::Cached(entry) => &entry.headers,
        }
    }

    /// Whether this is a redirect the chain should follow: 301, 302, 303, 307 or 308, Fetch's
    /// redirect statuses. Any other 3xx is a response like any other (a 300 is a page listing
    /// the choices, a 304 nobody asked for still goes to the caller), even with a `Location`.
    pub(crate) fn is_redirection(&self) -> bool {
        matches!(self.status(), 301 | 302 | 303 | 307 | 308)
    }
}

/// What a whole redirect chain came to.
pub(crate) struct ChainOutcome {
    /// The first response that was not a redirect.
    pub(crate) response: HopResponse,
    /// URL of the hop that produced it, i.e. the final URL of the chain.
    pub(crate) url: Url,
    /// Method of the request that got it, as the redirects left it.
    pub(crate) method: Method,
    /// Response tainting of the chain — see [`cors`](mod@crate::net::cors).
    pub(crate) tainting: ResponseTainting,
    /// Where that response came from — see [`FetchResultMeta::peer_addr`].
    pub(crate) peer_addr: Option<std::net::SocketAddr>,
    /// The TLS handshake behind it: see [`FetchResultMeta::tls`].
    pub(crate) tls: Option<Arc<TlsRecord>>,
    /// Set when that response may be cached once its body has been read.
    pub(crate) store: Option<PendingStore>,
    /// When the request timeout ends that response's body, if it covers it.
    pub(crate) request_deadline: Option<timer::Instant>,
    /// Whether the fragment of `url` came from a `Location` and not from the request.
    pub(crate) fragment_from_redirect: bool,
}

/// Find credentials for the first challenge that has any: the credential store first, then the
/// embedder's hook, walking the challenges in the order the server listed them.
///
/// Returns the protection space they belong to, so they can be stored or dropped depending on
/// what the server makes of them, the credentials, and the value for the credentials header.
fn credentials_for_challenges(
    policy: &NetPolicy,
    challenges: &[AuthChallenge],
) -> Option<(ProtectionSpace, Credentials, header::HeaderValue)> {
    for challenge in challenges {
        let space = challenge.protection_space();
        let known = policy
            .auth
            .credentials
            .as_ref()
            .and_then(|store| store.credentials_for(&space));
        let credentials = match known.or_else(|| (policy.auth.on_auth_challenge)(challenge)) {
            Some(credentials) => credentials,
            None => continue,
        };
        // Credentials that cannot be expressed as a header value are not an answer; try the next
        // challenge instead of re-sending the request unchanged.
        if let Some(value) = credentials.header_value() {
            return Some((space, credentials, value));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::net::auth::{AuthScheme, AuthTarget, InMemoryCredentialStore};
    use crate::net::cache::CacheOutcome;
    use crate::net::referrer::ReferrerPolicy;
    use crate::net::test_support::{CacheRouteOptions, RecordingObserver, RouteConfig, TestServer};
    use crate::net::types::{ConnectionPeer, UpgradeReason};
    use cow_utils::CowUtils;
    use http::HeaderMap;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio_util::sync::CancellationToken;

    fn names(headers: &HeaderMap) -> Vec<String> {
        headers
            .iter()
            .map(|(n, _)| n.as_str().to_string())
            .collect()
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn apply_header_order_named_first_rest_in_place() {
        let mut headers = HeaderMap::new();
        headers.insert("x-a", "1".parse().unwrap());
        headers.insert(header::ACCEPT, "*/*".parse().unwrap());
        headers.insert("x-b", "2".parse().unwrap());
        headers.insert(header::HOST, "example.org".parse().unwrap());
        headers.insert("x-c", "3".parse().unwrap());

        super::platform::apply_header_order(&mut headers, &[header::HOST, header::ACCEPT]);

        assert_eq!(names(&headers), ["host", "accept", "x-a", "x-b", "x-c"]);
        assert_eq!(headers[header::HOST], "example.org");
        assert_eq!(headers["x-c"], "3");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn apply_header_order_keeps_repeated_values_together() {
        let mut headers = HeaderMap::new();
        headers.append("x-a", "1".parse().unwrap());
        headers.append(header::COOKIE, "a=1".parse().unwrap());
        headers.append("x-b", "2".parse().unwrap());
        headers.append(header::COOKIE, "b=2".parse().unwrap());

        super::platform::apply_header_order(&mut headers, &[header::COOKIE]);

        let cookies: Vec<_> = headers
            .get_all(header::COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, ["a=1", "b=2"]);
        assert_eq!(names(&headers), ["cookie", "cookie", "x-a", "x-b"]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn apply_header_order_skips_absent_and_duplicate_names() {
        let mut headers = HeaderMap::new();
        headers.insert("x-a", "1".parse().unwrap());
        headers.insert("x-b", "2".parse().unwrap());

        super::platform::apply_header_order(
            &mut headers,
            &[
                header::HOST,
                HeaderName::from_static("x-b"),
                HeaderName::from_static("x-b"),
            ],
        );

        assert_eq!(names(&headers), ["x-b", "x-a"]);
        assert_eq!(headers.len(), 2);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn apply_header_order_empty_is_noop() {
        let mut headers = HeaderMap::new();
        headers.insert("x-b", "2".parse().unwrap());
        headers.insert("x-a", "1".parse().unwrap());
        super::platform::apply_header_order(&mut headers, &[]);
        assert_eq!(names(&headers), ["x-b", "x-a"]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn hop_request() -> reqwest::Request {
        let mut headers = HeaderMap::new();
        headers.insert("x-a", "1".parse().unwrap());
        headers.insert(header::ACCEPT, "*/*".parse().unwrap());
        reqwest::Client::new()
            .get("http://example.org:8080/")
            .headers(headers)
            .build()
            .unwrap()
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn order_hop_headers_adds_host_and_user_agent() {
        let ua = http::HeaderValue::from_static("ua/1");
        let order = [header::HOST, header::USER_AGENT, header::ACCEPT];
        let request =
            super::platform::order_hop_headers(hop_request(), Some(&order), Some(&ua), true);
        assert_eq!(
            names(request.headers()),
            ["host", "user-agent", "accept", "x-a"]
        );
        assert_eq!(request.headers()[header::HOST], "example.org:8080");
        assert_eq!(request.headers()[header::USER_AGENT], "ua/1");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn order_hop_headers_no_host_for_h2_origin() {
        let ua = http::HeaderValue::from_static("ua/1");
        let order = [header::HOST, header::USER_AGENT, header::ACCEPT];
        let request =
            super::platform::order_hop_headers(hop_request(), Some(&order), Some(&ua), false);
        assert_eq!(names(request.headers()), ["user-agent", "accept", "x-a"]);
        assert!(!request.headers().contains_key(header::HOST));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn order_hop_headers_keeps_caller_host_and_user_agent() {
        let ua = http::HeaderValue::from_static("default/1");
        let mut request = hop_request();
        request
            .headers_mut()
            .insert(header::USER_AGENT, "mine/2".parse().unwrap());
        request
            .headers_mut()
            .insert(header::HOST, "other.example".parse().unwrap());
        let order = [header::HOST, header::USER_AGENT];
        let request = super::platform::order_hop_headers(request, Some(&order), Some(&ua), true);
        assert_eq!(
            names(request.headers()),
            ["host", "user-agent", "x-a", "accept"]
        );
        assert_eq!(request.headers()[header::USER_AGENT], "mine/2");
        assert_eq!(request.headers()[header::HOST], "other.example");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn order_hop_headers_none_is_noop() {
        let ua = http::HeaderValue::from_static("ua/1");
        let request = super::platform::order_hop_headers(hop_request(), None, Some(&ua), true);
        assert_eq!(names(request.headers()), ["x-a", "accept"]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn host_header_value_port_handling() {
        let host = |u: &str| {
            super::platform::host_header_value(&Url::parse(u).unwrap())
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert_eq!(host("https://example.org/").as_deref(), Some("example.org"));
        assert_eq!(
            host("https://example.org:443/").as_deref(),
            Some("example.org")
        );
        assert_eq!(
            host("http://example.org:8080/").as_deref(),
            Some("example.org:8080")
        );
        assert_eq!(host("http://[::1]:8080/").as_deref(), Some("[::1]:8080"));
        assert_eq!(host("data:text/plain,hi"), None);
    }

    struct TestObserver;
    impl NetObserver for TestObserver {
        fn on_event(&self, _: NetEvent) {}
    }

    fn observer() -> Arc<dyn NetObserver + Send + Sync> {
        Arc::new(TestObserver)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_request_line_is_reported_with_the_headers_that_were_sent() {
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(b"hi".to_vec()))
            .start()
            .await;

        let mut headers = HeaderMap::new();
        headers.insert("x-marker", "present".parse().unwrap());
        let rec = Arc::new(RecordingObserver::new());

        fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(headers),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await
        .expect("fetch");

        let sent = rec.requests_sent();
        assert_eq!(sent.len(), 1, "one hop, one request line");
        let (method, url, headers) = &sent[0];
        assert_eq!(method, http::Method::GET);
        assert_eq!(url, &srv.url("/"));
        // The caller's headers are included in the report.
        assert_eq!(headers.get("x-marker").unwrap(), "present");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_body_shorter_than_the_budget_is_captured_whole() {
        let body = pattern(64);
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(body.clone()))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());

        let top = fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await
        .expect("fetch");
        drain(top).await;

        let previews = rec.body_previews();
        assert_eq!(previews.len(), 1);
        assert_eq!(
            previews[0].0, body,
            "the capture is the body, byte for byte"
        );
        assert!(!previews[0].1, "a body that fits is not truncated");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_body_larger_than_the_peek_window_is_captured_past_it() {
        // Well past the peek window, so the capture cannot be just the buffered peek.
        let body = pattern(PEEK_MAX * 4);
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(body.clone()))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());

        let top = fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await
        .expect("fetch");
        // The tee fills as the consumer pulls, so the body has to be read.
        drain(top).await;

        let previews = rec.body_previews();
        assert_eq!(previews.len(), 1);
        assert!(
            previews[0].0.len() > PEEK_MAX,
            "the capture reaches past the peek window (got {})",
            previews[0].0.len()
        );
        assert_eq!(
            previews[0].0, body,
            "and it is the whole body, byte for byte"
        );
        assert!(!previews[0].1, "and not truncated");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_body_over_the_budget_stops_at_it_and_says_so() {
        let body = pattern(PEEK_MAX * 3);
        let limit = PEEK_MAX + 512; // deliberately not a window multiple
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(body.clone()))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());

        // The recorder has no limit of its own; this wrapper imposes the budget and passes
        // the events through.
        struct Capped(Arc<RecordingObserver>, usize);
        impl NetObserver for Capped {
            fn on_event(&self, ev: NetEvent) {
                self.0.on_event(ev);
            }
            fn body_capture_limit(&self, _: &HeaderMap, _: Option<u64>) -> Option<usize> {
                Some(self.1)
            }
        }

        let top = fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            Arc::new(Capped(rec.clone(), limit)),
            NetPolicy::default(),
        )
        .await
        .expect("fetch");
        drain(top).await;

        let previews = rec.body_previews();
        assert_eq!(previews.len(), 1);
        assert_eq!(previews[0].0.len(), limit, "stops exactly at the budget");
        assert_eq!(
            previews[0].0,
            body[..limit],
            "and it is the start of the body"
        );
        assert!(
            previews[0].1,
            "a body that continued is reported as truncated"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn refusing_a_capture_leaves_the_body_intact() {
        // The default `body_capture_limit` is None, which keeps the tee off the path.
        let body = pattern(PEEK_MAX * 2);
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(body.clone()))
            .start()
            .await;

        let top = fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await
        .expect("fetch");

        assert_eq!(drain(top).await, body, "the body arrives whole");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_reported_headers_include_the_client_s_user_agent() {
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(b"hi".to_vec()))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());

        // Set on the *client*, where reqwest merges it at execute time and never exposes it
        // for reading. The policy is told separately, which is the only route to reporting it.
        let client = Arc::new(
            reqwest::Client::builder()
                .user_agent("probe-agent/1.0")
                .build()
                .unwrap(),
        );

        fetch_response_top(
            client,
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default().with_user_agent(Some("probe-agent/1.0")),
        )
        .await
        .expect("fetch");

        let sent = rec.requests_sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0]
                .2
                .get(http::header::USER_AGENT)
                .map(|v| v.to_str().unwrap()),
            Some("probe-agent/1.0")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn headers_this_crate_adds_are_reported_too() {
        // The question a network panel exists to answer: not "what did the caller ask for"
        // but "what went out". Cookies, Referer, Origin and the Sec-Fetch-* set are all
        // computed here, after the caller's map is handed over, and must show up.
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(b"hi".to_vec()))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());
        let target = srv.url("/");

        let policy = NetPolicy {
            cookies: CookiePolicy {
                cookies_for: Box::new(|_| Some("session=abc123".to_string())),
                ..CookiePolicy::default()
            },
            ..NetPolicy::default()
        };

        fetch_response_top(
            client(),
            target.clone(),
            RequestInit::get(HeaderMap::new())
                .with_referrer(Some(target.clone()), ReferrerPolicy::UnsafeUrl)
                .with_fetch_metadata(RequestDestination::Image, RequestMode::NoCors, false),
            CancellationToken::new(),
            rec.clone(),
            policy,
        )
        .await
        .expect("fetch");

        let sent = rec.requests_sent();
        assert_eq!(sent.len(), 1);
        let headers = &sent[0].2;

        // The caller set none of these.
        assert_eq!(
            headers.get(header::COOKIE).map(|v| v.to_str().unwrap()),
            Some("session=abc123"),
            "a cookie from the jar is reported"
        );
        assert!(
            headers.contains_key(header::REFERER),
            "a computed Referer is reported"
        );
        assert!(
            headers.contains_key("sec-fetch-dest") && headers.contains_key("sec-fetch-mode"),
            "computed fetch metadata is reported"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_user_agent_is_invented_when_the_policy_was_not_told_one() {
        // A client this crate did not build. Reporting a guess would be worse than reporting
        // nothing, so the header is simply absent.
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(b"hi".to_vec()))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());

        fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await
        .expect("fetch");

        assert!(!rec.requests_sent()[0]
            .2
            .contains_key(http::header::USER_AGENT));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_per_request_user_agent_wins_over_the_client_default() {
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(b"hi".to_vec()))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());

        let mut headers = HeaderMap::new();
        headers.insert(http::header::USER_AGENT, "per-request/2.0".parse().unwrap());

        fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(headers),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default().with_user_agent(Some("client-default/1.0")),
        )
        .await
        .expect("fetch");

        assert_eq!(
            rec.requests_sent()[0]
                .2
                .get(http::header::USER_AGENT)
                .map(|v| v.to_str().unwrap()),
            Some("per-request/2.0"),
            "the header on the request is what is sent, so it is what is reported"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn abandoning_a_partly_read_body_reports_a_cancellation() {
        // Not "finished": the transfer did not happen, and reporting a completion with the
        // handful of bytes that did arrive would describe a request nobody made.
        let body = pattern(PEEK_MAX * 2);
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(body))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());

        let top = fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await
        .expect("fetch");

        let ResponseTop { mut reader, .. } = top;
        let mut sip = [0u8; 128];
        let _ = reader.read(&mut sip).await.unwrap();
        drop(reader);

        assert_eq!(
            rec.finished().len(),
            0,
            "an abandoned body is not a completed one"
        );
        assert_eq!(
            rec.cancellations(),
            vec!["body reader dropped before end of stream"]
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_body_that_arrived_whole_reports_finished_when_dropped_unread() {
        // The common case behind this: a response small enough to fit the peek window. Its
        // consumer has the entire body without ever touching the reader, so dropping it is
        // not an abandonment -- and the time reported must be the transfer, not however long
        // the owner sat on the reader afterwards.
        let body = pattern(64);
        let srv = TestServer::new()
            .route("/", RouteConfig::ok(body.clone()))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());

        let top = fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await
        .expect("fetch");

        let ResponseTop { reader, .. } = top;
        let idle = Duration::from_millis(300);
        tokio::time::sleep(idle).await;
        drop(reader);

        let finished = rec.finished();
        assert_eq!(finished.len(), 1);
        assert_eq!(
            finished[0].0,
            body.len() as u64,
            "the whole body is accounted for"
        );
        assert!(
            finished[0].1 < idle,
            "the idle wait before the drop is not reported as transfer time (got {:?})",
            finished[0].1
        );
        assert!(rec.cancellations().is_empty());
    }

    /// The same for a body with no `Content-Length` to go by, chunked or decoded: it ended
    /// inside the peek window, so it is whole, and dropping its reader is not giving up on it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_without_a_length_that_arrived_whole_reports_finished_when_dropped() {
        let body = pattern(64);
        let srv = TestServer::new()
            .route(
                "/chunked",
                RouteConfig::chunked(vec![&body[..32], &body[32..]]),
            )
            .route("/gzip", RouteConfig::gzip_ok(body.clone()))
            .start()
            .await;
        let decoding = client();
        for path in ["/chunked", "/gzip"] {
            let rec = Arc::new(RecordingObserver::new());
            let top = fetch_response_top(
                decoding.clone(),
                srv.url(path),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                rec.clone(),
                NetPolicy::default(),
            )
            .await
            .expect("fetch");
            assert_eq!(top.meta.content_length, None, "{path}");
            assert_eq!(top.peek_buf.as_slice(), &body[..], "{path}");
            drop(top);

            assert!(
                rec.cancellations().is_empty(),
                "{path}: {:?}",
                rec.cancellations()
            );
            let finished = rec.finished();
            assert_eq!(finished.len(), 1, "{path}");
            assert_eq!(finished[0].0, body.len() as u64, "{path}");
        }
    }

    /// A read error with no `NetError` inside is reported as `NetError::Io`, with its kind and
    /// message, and once however often the reader is polled after it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_plain_read_error_is_reported_as_io() {
        struct Broken;
        impl AsyncRead for Broken {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "peer went away",
                )))
            }
        }
        let rec = Arc::new(RecordingObserver::new());
        let mut reader = super::ProgressReader::new(
            Broken,
            CancellationToken::new(),
            rec.clone(),
            Url::parse("http://a.test/").unwrap(),
            Instant::now(),
            None,
            0,
        );
        for _ in 0..2 {
            let e = reader.read(&mut [0u8; 8]).await.unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
        }
        let errors = rec.failed_errors();
        let [NetError::Io(e)] = &errors[..] else {
            panic!("{errors:?}");
        };
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(e.to_string(), "peer went away");
    }

    /// A body refused for its size before the result is handed over is a failed request: the
    /// observer hears `Failed`, not the `Finished` of a body that arrived whole.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_refused_inside_the_peek_window_reports_failed() {
        let srv = TestServer::new()
            .route("/", RouteConfig::chunked(vec![&[b'x'; 1000][..]]))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());
        let res = super::fetch_response_complete(
            client(),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            Some(100),
            Duration::from_secs(2),
            None,
            NetPolicy::default(),
        )
        .await;
        assert!(
            matches!(res, Err(NetError::BodyTooLarge { max: 100 })),
            "{res:?}"
        );
        let events = rec.event_names();
        assert!(events.contains(&"Failed".to_string()), "{events:?}");
        assert!(!events.contains(&"Finished".to_string()), "{events:?}");
    }

    /// A stored body over `max_bytes` is refused as one off the wire is: `BodyTooLarge` and
    /// `Failed`, whether it fits in the peek window or not, buffered or streamed. A stored body
    /// of exactly the cap is served.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stored_body_over_max_bytes_is_body_too_large() {
        // (body length, cap): inside the peek window, past it.
        for (len, max) in [(1000, 100), (8000, 6000)] {
            let srv = TestServer::new()
                .route(
                    "/",
                    RouteConfig::Cacheable(CacheRouteOptions::max_age(600, vec![b'x'; len])),
                )
                .start()
                .await;
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            let policy = || NetPolicy::default().with_cache(Some(cache.clone()));
            let fill = super::fetch_response_complete(
                client(),
                srv.url("/"),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(2),
                None,
                policy(),
            )
            .await
            .expect("fill the cache");
            assert!(!fill.0.from_cache);

            // Buffered.
            let rec = Arc::new(RecordingObserver::new());
            let res = super::fetch_response_complete(
                client(),
                srv.url("/"),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                rec.clone(),
                Some(max),
                Duration::from_secs(2),
                None,
                policy(),
            )
            .await;
            assert!(
                matches!(res, Err(NetError::BodyTooLarge { max: m }) if m == max as u64),
                "buffered {len}/{max}: {res:?}"
            );
            let events = rec.event_names();
            assert!(
                events.contains(&"Failed".to_string()),
                "{len}/{max}: {events:?}"
            );
            assert!(
                !events.contains(&"Finished".to_string()),
                "{len}/{max}: {events:?}"
            );

            // Streamed: the head is refused, so there is no reader whose drop says `Finished`.
            let rec = Arc::new(RecordingObserver::new());
            let res = super::fetch_response_top(
                client(),
                srv.url("/"),
                RequestInit::get(HeaderMap::new()).with_max_bytes(Some(max)),
                CancellationToken::new(),
                rec.clone(),
                policy(),
            )
            .await;
            assert!(
                matches!(res, Err(NetError::BodyTooLarge { max: m }) if m == max as u64),
                "streamed {len}/{max}: {:?}",
                res.map(|top| top.meta)
            );
            let events = rec.event_names();
            assert!(
                events.contains(&"Failed".to_string()),
                "{len}/{max}: {events:?}"
            );
            assert!(
                !events.contains(&"Finished".to_string()),
                "{len}/{max}: {events:?}"
            );

            // Exactly the cap.
            let (meta, body) = super::fetch_response_complete(
                client(),
                srv.url("/"),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                observer(),
                Some(len),
                Duration::from_secs(2),
                None,
                policy(),
            )
            .await
            .expect("a stored body of exactly the cap");
            assert!(meta.from_cache);
            assert_eq!(body.len(), len);
        }
    }

    /// A response to HEAD, and a 304, report the `Content-Length` they declare, the length the
    /// representation would have had, but have no body: a cap below that length does not
    /// refuse them, and dropping the reader is not giving up on a body.
    #[tokio::test(flavor = "current_thread")]
    async fn a_response_without_a_body_reports_its_declared_length() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = Url::parse(&format!(
            "http://127.0.0.1:{}/",
            listener.local_addr().unwrap().port()
        ))
        .unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let status = if buf[..n].starts_with(b"HEAD") {
                    "200 OK"
                } else {
                    "304 Not Modified"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });

        for method in [Method::HEAD, Method::GET] {
            let (meta, body) = super::fetch_response_complete(
                client(),
                base.clone(),
                RequestInit::new(method.clone(), HeaderMap::new(), None),
                CancellationToken::new(),
                observer(),
                Some(1000),
                Duration::from_secs(2),
                Some(Duration::from_secs(5)),
                NetPolicy::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("{method}: {e:?}"));
            assert_eq!(meta.content_length, Some(5000), "{method}");
            assert!(!meta.has_body, "{method}");
            assert!(body.is_empty(), "{method}");

            let rec = Arc::new(RecordingObserver::new());
            let top = fetch_response_top(
                client(),
                base.clone(),
                RequestInit::new(method.clone(), HeaderMap::new(), None),
                CancellationToken::new(),
                rec.clone(),
                NetPolicy::default(),
            )
            .await
            .unwrap();
            drop(top);
            assert!(
                rec.cancellations().is_empty(),
                "{method}: {:?}",
                rec.cancellations()
            );
            assert_eq!(rec.finished().len(), 1, "{method}");
        }
    }

    /// Read a response to the end and return the whole body, peek window included. The
    /// capture only fills as the consumer pulls.
    async fn drain(top: ResponseTop) -> Vec<u8> {
        let ResponseTop {
            peek_buf,
            mut reader,
            ..
        } = top;
        let mut body = peek_buf.into_bytes().to_vec();
        reader.read_to_end(&mut body).await.unwrap();
        body
    }

    /// Deterministic, position-dependent byte pattern. Any truncation or mis-ordering during body
    /// assembly changes the bytes, so an exact compare catches it.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }
    fn client() -> Arc<reqwest::Client> {
        Arc::new(
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        )
    }

    /// A TLS `TestServer` plus a client that trusts its certificate and resolves its domain to
    /// the loopback listener. No DNS or public CA involved.
    async fn tls_server_and_client(
        routes: Vec<(&str, RouteConfig)>,
    ) -> (
        crate::net::test_support::TestServerHandle,
        Arc<reqwest::Client>,
    ) {
        let mut srv = TestServer::new().tls("hsts.test");
        for (path, cfg) in routes {
            srv = srv.route(path, cfg);
        }
        let srv = srv.start().await;

        let cert = reqwest::Certificate::from_pem(srv.cert_pem().unwrap()).unwrap();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            // Not `add_root_certificate`: that leaves reqwest on the platform verifier and
            // passes this CA as an *extra* root, which on Windows and macOS still defers to
            // the OS trust store and rejects a CA generated in-process. `tls_certs_only`
            // replaces the roots outright, so verification is pure rustls WebPKI.
            .tls_certs_only([cert])
            .resolve(srv.tls_domain().unwrap(), srv.socket_addr())
            .build()
            .unwrap();
        (srv, Arc::new(client))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn untrusted_certificate_is_a_tls_error() {
        let srv = TestServer::new()
            .tls("tls.test")
            .route("/", RouteConfig::ok(b"x".to_vec()))
            .start()
            .await;
        // client that doesn't trust the self-signed cert
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .resolve(srv.tls_domain().unwrap(), srv.socket_addr())
            .build()
            .unwrap();
        let rec = Arc::new(RecordingObserver::new());

        let err = fetch_response_top(
            Arc::new(client),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await;

        let tls = match err {
            Ok(_) => panic!("expected an error"),
            Err(NetError::Tls(tls)) => tls,
            Err(other) => panic!("expected NetError::Tls, got {other:?}"),
        };
        assert_eq!(tls.kind, crate::net::tls::TlsErrorKind::UnknownIssuer);
        assert_eq!(tls.host, "tls.test");
        assert!(tls.certificate.is_none());
        assert_eq!(rec.tls_errors(), vec![tls]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn certificate_for_another_host_is_a_tls_error() {
        let srv = TestServer::new()
            .tls("tls.test")
            .route("/", RouteConfig::ok(b"x".to_vec()))
            .start()
            .await;
        // trust the cert, but connect with a name it wasn't issued for
        let cert = reqwest::Certificate::from_pem(srv.cert_pem().unwrap()).unwrap();
        let client = reqwest::Client::builder()
            .tls_certs_only([cert])
            .resolve("other.test", srv.socket_addr())
            .build()
            .unwrap();
        let url = Url::parse(&format!("https://other.test:{}/", srv.socket_addr().port())).unwrap();

        let err = fetch_response_top(
            Arc::new(client),
            url,
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await;

        match err {
            Err(NetError::Tls(tls)) => {
                assert_eq!(tls.kind, crate::net::tls::TlsErrorKind::HostnameMismatch);
                assert_eq!(tls.host, "other.test");
            }
            Err(other) => panic!("expected NetError::Tls, got {other:?}"),
            Ok(_) => panic!("expected an error"),
        }
    }

    // Fetch from a TLS server with a certificate that is valid between the given dates. The
    // cert is trusted, so validity is the only thing that can fail.
    async fn tls_error_for_validity(
        not_before: crate::net::test_support::Ymd,
        not_after: crate::net::test_support::Ymd,
    ) -> crate::net::tls::TlsError {
        let srv = TestServer::new()
            .tls("tls.test")
            .tls_validity(not_before, not_after)
            .route("/", RouteConfig::ok(b"x".to_vec()))
            .start()
            .await;
        let cert = reqwest::Certificate::from_pem(srv.cert_pem().unwrap()).unwrap();
        let client = reqwest::Client::builder()
            .tls_certs_only([cert])
            .resolve(srv.tls_domain().unwrap(), srv.socket_addr())
            .build()
            .unwrap();
        match fetch_response_top(
            Arc::new(client),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await
        {
            Err(NetError::Tls(tls)) => tls,
            Err(other) => panic!("expected NetError::Tls, got {other:?}"),
            Ok(_) => panic!("expected an error"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn expired_certificate_is_a_tls_error() {
        let tls = tls_error_for_validity((2000, 1, 1), (2001, 1, 1)).await;
        assert_eq!(tls.kind, crate::net::tls::TlsErrorKind::Expired, "{tls}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn not_yet_valid_certificate_is_a_tls_error() {
        let tls = tls_error_for_validity((3000, 1, 1), (3001, 1, 1)).await;
        assert_eq!(
            tls.kind,
            crate::net::tls::TlsErrorKind::NotYetValid,
            "{tls}"
        );
    }

    /// The plain mock server cannot cover this: HSTS ignores plaintext responses and IP-literal
    /// hosts, so only a TLS server with a domain name can arm a store.
    #[tokio::test(flavor = "current_thread")]
    async fn hsts_is_recorded_from_a_real_https_response() {
        let (srv, client) = tls_server_and_client(vec![(
            "/",
            RouteConfig::ok_with_headers(
                &[(
                    "Strict-Transport-Security",
                    "max-age=31536000; includeSubDomains",
                )],
                b"hello".to_vec(),
            ),
        )])
        .await;

        let store = Arc::new(crate::net::hsts::InMemoryHstsStore::new());
        let res = fetch_response_top(
            client,
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default().with_hsts(Some(store.clone())),
        )
        .await;
        assert!(res.is_ok(), "tls fetch failed: {:?}", res.err());

        let entry = crate::net::hsts::HstsStore::load(store.as_ref(), "hsts.test")
            .expect("an https response carrying the header must arm the store");
        assert!(entry.include_subdomains);
        assert!(!entry.is_expired(time::OffsetDateTime::now_utc()));
    }

    /// The same header over plain HTTP must arm nothing (§8.1).
    #[tokio::test(flavor = "current_thread")]
    async fn hsts_is_not_recorded_over_plaintext() {
        let srv = TestServer::new()
            .route(
                "/",
                RouteConfig::ok_with_headers(
                    &[("Strict-Transport-Security", "max-age=31536000")],
                    b"hello".to_vec(),
                ),
            )
            .start()
            .await;

        let store = Arc::new(crate::net::hsts::InMemoryHstsStore::new());
        let res = fetch_response_top(
            client(),
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default().with_hsts(Some(store.clone())),
        )
        .await;
        assert!(res.is_ok());
        assert!(store.is_empty(), "plaintext must never arm HSTS");
    }

    /// max-age=0 disarms a previously armed host (§6.1.1).
    #[tokio::test(flavor = "current_thread")]
    async fn hsts_max_age_zero_disarms_over_tls() {
        let (srv, client) = tls_server_and_client(vec![(
            "/",
            RouteConfig::ok_with_headers(
                &[("Strict-Transport-Security", "max-age=0")],
                b"bye".to_vec(),
            ),
        )])
        .await;

        let store = Arc::new(crate::net::hsts::InMemoryHstsStore::new());
        crate::net::hsts::HstsStore::store(
            store.as_ref(),
            "hsts.test",
            crate::net::hsts::HstsEntry {
                expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(30),
                include_subdomains: false,
            },
        );

        let res = fetch_response_top(
            client,
            srv.url("/"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default().with_hsts(Some(store.clone())),
        )
        .await;
        assert!(res.is_ok(), "tls fetch failed: {:?}", res.err());
        assert!(store.is_empty(), "max-age=0 must remove the entry");
    }

    async fn server() -> crate::net::test_support::TestServerHandle {
        // 64 KiB pattern, chunked so the body arrives in many pieces with no Content-Length.
        let big = pattern(64 * 1024);
        let big_chunks: Vec<&[u8]> = big.chunks(5_000).collect();
        // Exactly one READ_CHUNK worth of body, chunked (no Content-Length).
        let exact = vec![b'Y'; super::READ_CHUNK];
        TestServer::new()
            .route("/big", RouteConfig::ok(vec![b'X'; 12 * 1024]))
            .route("/big-chunked", RouteConfig::chunked(big_chunks))
            .route("/exact-chunk", RouteConfig::chunked(vec![exact.as_slice()]))
            .route("/large-cl", RouteConfig::ok(pattern(64 * 1024)))
            .route("/redirect", RouteConfig::redirect_to("/big"))
            .route(
                "/slow",
                RouteConfig::stall_mid_body(super::PEEK_MAX, Duration::from_millis(2_000)),
            )
            .route("/drop", RouteConfig::drop_mid_body(100, 10_000))
            // Declares an absurd Content-Length, sends exactly the peek window, then drops. The
            // peek loop stops at PEEK_MAX without another read, so the fetch reaches the body
            // phase with the hostile Content-Length intact.
            .route(
                "/huge-cl",
                RouteConfig::drop_mid_body(super::PEEK_MAX, 1 << 45),
            )
            .route("/xl-cl", RouteConfig::ok(pattern(2 * 1024 * 1024)))
            .route(
                "/login",
                RouteConfig::redirect_with_cookie("/whoami", "session=abc123; Path=/"),
            )
            .route("/whoami", RouteConfig::echo_cookie_header())
            .route("/empty", RouteConfig::ok(b""))
            .route("/nohead", RouteConfig::no_location_redirect())
            .route("/loop", RouteConfig::redirect_self())
            .route("/hop1", RouteConfig::redirect_to("/hop2"))
            .route("/hop2", RouteConfig::redirect_to("/hop3"))
            .route("/hop3", RouteConfig::ok(b"final"))
            // 3xx answers that are not redirects, one of them with a Location to tempt it.
            .route(
                "/multiple-choices",
                RouteConfig::StatusThenOk {
                    code: 300,
                    headers: vec![("Location".into(), "/hop3".into())],
                    failures: usize::MAX,
                    body: b"never".to_vec(),
                },
            )
            .route("/not-modified", RouteConfig::status(304, b""))
            .route(
                "/slow-hop1",
                RouteConfig::redirect_with_delay("/slow-hop2", Duration::from_millis(150)),
            )
            .route(
                "/slow-hop2",
                RouteConfig::redirect_with_delay("/hop3", Duration::from_millis(150)),
            )
            .route(
                "/late-redirect",
                RouteConfig::redirect_with_delay("/hop3", Duration::from_millis(300)),
            )
            .route(
                "/chunked",
                RouteConfig::chunked(vec![b"hel", b"lo ", b"wor", b"ld"]),
            )
            .start()
            .await
    }

    #[tokio::test(flavor = "current_thread")]
    async fn top_returns_peek_and_reader_rest() {
        let srv = server().await;
        let ResponseTop {
            meta,
            peek_buf,
            mut reader,
            ..
        } = super::fetch_response_top(
            client(),
            srv.url("/big"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(peek_buf.len(), super::PEEK_MAX);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(peek_buf.len() + rest.len(), 12 * 1024);
        assert!(meta.has_body);
        assert_eq!(meta.status, 200);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn redirects_are_followed() {
        let srv = server().await;
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/redirect"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(body.len(), 12 * 1024);
        assert!(meta.has_body);
    }

    /// The open-count proves a 307 replays the body by opening a fresh reader.
    #[tokio::test(flavor = "current_thread")]
    async fn stream_body_is_uploaded_and_replayed_on_307() {
        use crate::net::types::BoxedAsyncRead;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let srv = TestServer::new()
            .route("/hop", RouteConfig::redirect_307("/echo"))
            .route("/echo", RouteConfig::echo_body())
            .start()
            .await;

        const PAYLOAD: &[u8] = b"streamed payload";
        let opened = Arc::new(AtomicUsize::new(0));
        let counter = opened.clone();
        let body = RequestBody::stream(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(Box::pin(PAYLOAD) as BoxedAsyncRead)
            },
            Some(PAYLOAD.len() as u64),
        );

        let (meta, echoed) = super::fetch_response_complete(
            client(),
            srv.url("/hop"),
            RequestInit::new(Method::POST, HeaderMap::new(), Some(body)),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(&echoed[..], PAYLOAD);
        assert_eq!(
            opened.load(Ordering::SeqCst),
            2,
            "307 must replay the body by opening a fresh reader"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn file_body_streams_from_disk() {
        let srv = TestServer::new()
            .route("/echo", RouteConfig::echo_body())
            .start()
            .await;

        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"file payload").unwrap();
        let body = RequestBody::file(tmp.path()).unwrap();

        let (meta, echoed) = super::fetch_response_complete(
            client(),
            srv.url("/echo"),
            RequestInit::new(Method::POST, HeaderMap::new(), Some(body)),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(&echoed[..], b"file payload");
    }

    /// A path that is no longer a regular file fails the request. A FIFO in its place is not
    /// opened, which would wait for a writer.
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn a_file_body_swapped_for_a_fifo_fails_the_request() {
        let srv = TestServer::new()
            .route("/echo", RouteConfig::echo_body())
            .start()
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("body");
        std::fs::write(&path, b"file payload").unwrap();
        let body = RequestBody::file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(made.unwrap().success());

        let res = super::fetch_response_complete(
            client(),
            srv.url("/echo"),
            RequestInit::new(Method::POST, HeaderMap::new(), Some(body)),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await;
        assert!(
            matches!(&res, Err(NetError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput),
            "{res:?}"
        );
        assert_eq!(srv.hit_count("/echo"), 0);
    }

    /// A file that takes too long to open is given up on, at the request timeout or when the
    /// caller cancels, and does not hold up the runtime meanwhile.
    #[test]
    fn a_file_body_that_is_slow_to_open_is_given_up_on() {
        // One blocking thread, kept busy, so the open has to wait.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let srv = TestServer::new()
                .route("/echo", RouteConfig::echo_body())
                .start()
                .await;
            let tmp = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(tmp.path(), b"file payload").unwrap();
            let (release, held) = std::sync::mpsc::channel::<()>();
            tokio::task::spawn_blocking(move || held.recv());

            let limit = Duration::from_millis(100);
            let init = || {
                let body = RequestBody::file(tmp.path()).unwrap();
                RequestInit::new(Method::PUT, HeaderMap::new(), Some(body))
            };
            // Whole request, headers only, and a cancel.
            for (case, init) in [
                ("timeout", init().with_timeout(Some(limit))),
                ("headers", init().with_headers_timeout(Some(limit))),
                ("cancel", init()),
            ] {
                let cancel = CancellationToken::new();
                let canceller = cancel.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(limit).await;
                    if case == "cancel" {
                        canceller.cancel();
                    }
                });
                let fetch = super::fetch_response_top(
                    client(),
                    srv.url("/echo"),
                    init,
                    cancel,
                    observer(),
                    NetPolicy::default(),
                );
                let error = tokio::time::timeout(Duration::from_secs(5), fetch)
                    .await
                    .unwrap_or_else(|_| panic!("{case}: not given up on"))
                    .err()
                    .unwrap();
                match (case, &error) {
                    ("cancel", NetError::Cancelled(_)) => {}
                    ("timeout" | "headers", NetError::Transport(e)) => {
                        assert!(e.to_string().starts_with("timed out"), "{case}: {e}");
                        assert_eq!(e.message, "request body not opened within 100ms", "{case}");
                    }
                    _ => panic!("{case}: {error:?}"),
                }
            }
            drop(release);
        });
    }

    /// The redirect budget covers opening the file again for the next hop.
    #[test]
    fn a_file_body_that_is_slow_to_open_uses_up_the_redirect_budget() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let srv = TestServer::new()
                .route(
                    "/hop",
                    RouteConfig::redirect_with_delay("/echo", Duration::from_millis(300)),
                )
                .route("/echo", RouteConfig::echo_body())
                .start()
                .await;
            let tmp = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(tmp.path(), b"file payload").unwrap();
            // Takes the one blocking thread once the first hop has its body.
            let (release, held) = std::sync::mpsc::channel::<()>();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                tokio::task::spawn_blocking(move || held.recv());
            });

            let body = RequestBody::file(tmp.path()).unwrap();
            let init = RequestInit::new(Method::PUT, HeaderMap::new(), Some(body))
                .with_redirect_timeout(Some(Duration::from_millis(200)));
            let fetch = super::fetch_response_top(
                client(),
                srv.url("/hop"),
                init,
                CancellationToken::new(),
                observer(),
                NetPolicy::default(),
            );
            let error = tokio::time::timeout(Duration::from_secs(5), fetch)
                .await
                .expect("given up on")
                .err()
                .unwrap();
            assert!(
                error.to_string().contains("redirect chain exceeded 200ms"),
                "{error}"
            );
            assert_eq!((srv.hit_count("/hop"), srv.hit_count("/echo")), (1, 0));
            drop(release);
        });
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stream_body_open_failure_fails_the_request() {
        let srv = TestServer::new()
            .route("/echo", RouteConfig::echo_body())
            .start()
            .await;

        let body = RequestBody::stream(|| Err(std::io::Error::other("source is gone")), None);

        let res = super::fetch_response_complete(
            client(),
            srv.url("/echo"),
            RequestInit::new(Method::POST, HeaderMap::new(), Some(body)),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await;

        assert!(
            matches!(res, Err(NetError::Io(_))),
            "factory failure must surface as NetError::Io, got {res:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn idle_timeout_triggers_on_slow_body() {
        let srv = server().await;
        let res = super::fetch_response_complete(
            client(),
            srv.url("/slow"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_millis(100),
            Some(Duration::from_secs(2)),
            NetPolicy::default(),
        )
        .await;

        // `/slow` stalls after the peek, so this is the buffered loop's timeout. It reads the
        // same as the streaming path's, without naming an internal function.
        match res {
            Err(NetError::Timeout(msg)) => assert_eq!(msg, "read idle timeout"),
            other => panic!("expected a read idle timeout, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancel_during_peek_is_honored() {
        let srv = server().await;
        let cancel = CancellationToken::new();
        let fut = super::fetch_response_top(
            client(),
            srv.url("/slow"),
            RequestInit::get(HeaderMap::new()),
            cancel.clone(),
            observer(),
            NetPolicy::default(),
        );
        cancel.cancel();
        let res = fut.await;
        assert!(res.is_err());
        assert!(res
            .err()
            .unwrap()
            .to_string()
            .cow_to_ascii_lowercase()
            .contains("cancel"));
    }

    /// Uses a chunked route (no Content-Length) so the in-loop size check is what fires; responses
    /// that declare an oversized Content-Length up front are rejected earlier, see
    /// `huge_content_length_rejected_before_body_read`. The cap is above the peek window, or the
    /// check right after the peek fires instead.
    #[tokio::test(flavor = "current_thread")]
    async fn fetch_complete_max_bytes_exceeded() {
        let srv = server().await;
        let max = 2 * super::PEEK_MAX;
        let res = super::fetch_response_complete(
            client(),
            srv.url("/big-chunked"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            Some(max),
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await;
        let err = res.expect_err("body is over the cap");
        assert!(
            matches!(err, NetError::BodyTooLarge { max: m } if m == max as u64),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!("body exceeded maximum size of {max} bytes")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetch_complete_cancel_mid_body() {
        let srv = server().await;
        let cancel = CancellationToken::new();
        let rec = Arc::new(RecordingObserver::new());
        let fut = super::fetch_response_complete(
            client(),
            srv.url("/slow"),
            RequestInit::get(HeaderMap::new()),
            cancel.clone(),
            rec.clone(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        );
        // `/slow` sends the peek and then stalls, so a cancel after a moment lands in the
        // buffered loop, not in the peek.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            cancel.cancel();
        });
        match fut.await {
            Err(NetError::Cancelled(msg)) => assert_eq!(msg, "body read cancelled"),
            other => panic!("expected a cancelled body read, got {other:?}"),
        }
        // One end for the request: the reader, dropped with the loop, reports it.
        assert_eq!(
            rec.cancellations(),
            vec!["body reader dropped before end of stream"]
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn progress_reader_cancel_returns_error() {
        let srv = server().await;
        let cancel = CancellationToken::new();
        let ResponseTop { mut reader, .. } = super::fetch_response_top(
            client(),
            srv.url("/big"),
            RequestInit::get(HeaderMap::new()),
            cancel.clone(),
            observer(),
            NetPolicy::default(),
        )
        .await
        .unwrap();
        cancel.cancel();
        assert!(reader.read(&mut vec![0u8; 1024]).await.is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn drop_mid_body_produces_error() {
        let srv = server().await;
        let res = super::fetch_response_complete(
            client(),
            srv.url("/drop"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await;
        assert!(res.is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn empty_body_has_no_body_flag_and_empty_peek() {
        let srv = server().await;
        let ResponseTop { meta, peek_buf, .. } = super::fetch_response_top(
            client(),
            srv.url("/empty"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert!(peek_buf.is_empty());
        assert!(!meta.has_body);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn multi_hop_redirects_are_followed() {
        let srv = server().await;
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/hop1"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"final");
    }

    /// `user:password@` in a URL would become an `Authorization` header in the client.
    #[tokio::test(flavor = "current_thread")]
    async fn credentials_in_the_initial_url_are_dropped() {
        let srv = TestServer::new()
            .route("/echo-headers", RouteConfig::echo_request_headers())
            .start()
            .await;
        let mut url = srv.url("/echo-headers");
        url.set_username("user").unwrap();
        url.set_password(Some("pw")).unwrap();

        let rec = Arc::new(RecordingObserver::new());
        let (meta, body) = super::fetch_response_complete(
            client(),
            url,
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert!(
            !String::from_utf8_lossy(&body)
                .to_ascii_lowercase()
                .contains("authorization:"),
            "{body:?}"
        );
        assert_eq!(meta.final_url.username(), "");
        assert_eq!(meta.final_url.password(), None);
        let sent = rec.requests_sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1.username(), "", "reported without credentials");
    }

    /// Same-origin, so not refused like a cross-origin one, but still not sent.
    #[tokio::test(flavor = "current_thread")]
    async fn credentials_in_a_same_origin_location_are_dropped() {
        let srv = TestServer::new()
            .route("/echo-headers", RouteConfig::echo_request_headers())
            .route(
                "/hop",
                RouteConfig::redirect_to_with_credentials("user:pw", "/echo-headers"),
            )
            .start()
            .await;

        let rec = Arc::new(RecordingObserver::new());
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/hop"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert!(
            !String::from_utf8_lossy(&body)
                .to_ascii_lowercase()
                .contains("authorization:"),
            "{body:?}"
        );
        assert_eq!(meta.final_url.username(), "");
        assert_eq!(meta.final_url.password(), None);
        assert!(rec
            .requests_sent()
            .iter()
            .all(|(_, url, _)| url.username().is_empty()));
    }

    /// A `Location` refused for its credentials is reported without them.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_credentialed_location_is_reported_without_credentials() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_to_with_credentials("user:pw", "/end"),
            )
            .route("/end", RouteConfig::ok(b"x"))
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());
        let init = RequestInit {
            origin: Some(srv.url("/").origin()),
            mode: RequestMode::Cors,
            ..RequestInit::get(HeaderMap::new())
        };
        let err = super::fetch_response_complete(
            client(),
            srv.url("/hop"),
            init,
            CancellationToken::new(),
            rec.clone(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await
        .unwrap_err();
        let NetError::Blocked { reason, url } = err else {
            panic!("{err:?}");
        };
        assert_eq!(
            reason,
            BlockReason::Cors(crate::net::cors::CorsError::CredentialedRedirect)
        );
        assert_eq!(url, srv.url("/end"));
        assert_eq!(
            rec.blocked_reason(),
            Some(BlockReason::Cors(
                crate::net::cors::CorsError::CredentialedRedirect
            ))
        );
    }

    #[test]
    fn location_text_decodes_utf8_then_bytes() {
        assert_eq!(location_text(b"/plain"), "/plain");
        assert_eq!(location_text("/caf\u{e9}".as_bytes()), "/caf\u{e9}");
        assert_eq!(location_text(b"/caf\xe9"), "/caf\u{e9}", "latin-1 byte");
    }

    /// A `Location` with non-ASCII characters is followed, percent-encoded.
    #[tokio::test(flavor = "current_thread")]
    async fn a_non_ascii_location_is_followed() {
        let srv = TestServer::new()
            .route("/hop", RouteConfig::redirect_to("/caf\u{e9}"))
            .route("/caf%C3%A9", RouteConfig::ok(b"bonjour"))
            .start()
            .await;
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/hop"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"bonjour");
        assert_eq!(meta.final_url.path(), "/caf%C3%A9");
    }

    /// GET `path` with `redirect_timeout`, returning the result and how long it took.
    async fn get_with_redirect_timeout(
        srv: &crate::net::test_support::TestServerHandle,
        path: &str,
        redirect_timeout: Option<Duration>,
    ) -> (Result<(FetchResultMeta, Bytes), NetError>, Duration) {
        let started = Instant::now();
        let res = super::fetch_response_complete(
            client(),
            srv.url(path),
            RequestInit::get(HeaderMap::new()).with_redirect_timeout(redirect_timeout),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await;
        (res, started.elapsed())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn redirect_timeout_ends_a_slow_chain() {
        let srv = server().await;
        // The first redirect arms the budget; the next hop takes 150 ms, the budget is 100 ms.
        let (res, elapsed) =
            get_with_redirect_timeout(&srv, "/slow-hop1", Some(Duration::from_millis(100))).await;
        assert!(
            matches!(res, Err(NetError::Timeout(_))),
            "expected a timeout, got {res:?}"
        );
        assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn redirect_timeout_starts_at_the_first_redirect() {
        let srv = server().await;
        // The first hop takes 300 ms to answer with its redirect; that wait is the request
        // timeout's business, not the redirect budget's.
        let (res, _) =
            get_with_redirect_timeout(&srv, "/late-redirect", Some(Duration::from_millis(100)))
                .await;
        let (meta, body) = res.unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"final");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_redirect_timeout_by_default() {
        let srv = server().await;
        let (res, _) = get_with_redirect_timeout(&srv, "/slow-hop1", None).await;
        assert_eq!(res.unwrap().0.status, 200);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancel_during_redirect_chain() {
        let srv = server().await;
        let cancel = CancellationToken::new();
        let fut = super::fetch_response_top(
            client(),
            srv.url("/hop1"),
            RequestInit::get(HeaderMap::new()),
            cancel.clone(),
            observer(),
            NetPolicy::default(),
        );
        cancel.cancel();
        assert!(fut.await.is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn chunked_body_is_assembled_correctly() {
        let srv = server().await;
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/chunked"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            NetPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"hello world");
    }

    /// Fetch §4.5 step 4: a redirect status without a `Location` is the response.
    #[tokio::test(flavor = "current_thread")]
    async fn redirect_without_location_header_is_returned() {
        let srv = server().await;
        let ResponseTop { meta, .. } = super::fetch_response_top(
            client(),
            srv.url("/nohead"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await
        .expect("returned, not an error");
        assert_eq!(meta.status, 302);
    }

    /// Only 301/302/303/307/308 are redirects. A 300 is returned even with a `Location`, and a
    /// 304 that is not an answer to sonar's own revalidation goes to the caller as it is.
    #[tokio::test(flavor = "current_thread")]
    async fn a_3xx_that_is_not_a_redirect_is_returned() {
        let srv = server().await;
        for (path, status) in [("/multiple-choices", 300), ("/not-modified", 304)] {
            let ResponseTop { meta, .. } = super::fetch_response_top(
                client(),
                srv.url(path),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                observer(),
                NetPolicy::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(meta.status, status, "{path}");
        }
        assert_eq!(
            srv.hit_count("/hop3"),
            0,
            "the 300's Location is not followed"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn redirect_loop_exceeds_max_redirects() {
        let srv = server().await;
        let res = super::fetch_response_top(
            client(),
            srv.url("/loop"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await;
        assert!(res.is_err());
        assert!(res
            .err()
            .unwrap()
            .to_string()
            .cow_to_ascii_lowercase()
            .contains("redirect"));
        // The first request and MAX_REDIRECTS redirects; the redirect after those is refused.
        assert_eq!(srv.hit_count("/loop"), super::MAX_REDIRECTS + 1);
    }

    /// Exactly MAX_REDIRECTS redirects are followed; one more is an error.
    #[tokio::test(flavor = "current_thread")]
    async fn the_redirect_limit_is_the_number_of_redirects_followed() {
        let max = super::MAX_REDIRECTS;
        // /c{n} redirects to /c{n-1}, so /c{n} is a chain of exactly n redirects.
        let mut srv = TestServer::new().route("/c0", RouteConfig::ok(b"end"));
        for n in 1..=max + 1 {
            srv = srv.route(
                &format!("/c{n}"),
                RouteConfig::redirect_to(format!("/c{}", n - 1)),
            );
        }
        let srv = srv.start().await;
        let fetch = |n: usize| {
            super::fetch_response_top(
                client(),
                srv.url(&format!("/c{n}")),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                observer(),
                NetPolicy::default(),
            )
        };

        let ResponseTop { meta, .. } = fetch(max).await.expect("a chain at the limit");
        assert_eq!(meta.status, 200);
        assert!(fetch(max + 1).await.is_err(), "one redirect over the limit");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn url_filter_blocks_request() {
        let srv = server().await;
        let res = super::fetch_response_top(
            client(),
            srv.url("/big"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            NetPolicy {
                transport: TransportPolicy {
                    url_allowed: Box::new(|_| false),
                    ..TransportPolicy::default()
                },
                ..NetPolicy::default()
            },
        )
        .await;
        assert!(matches!(
            res.err(),
            Some(NetError::Blocked {
                reason: BlockReason::UrlPolicy,
                ..
            })
        ));
    }

    /// A secure document must not reach a plain-http sub-resource. No server is needed — the
    /// block happens before any connection is attempted.
    #[tokio::test(flavor = "current_thread")]
    async fn mixed_content_blocks_insecure_subresource() {
        let res = super::fetch_response_top(
            client(),
            Url::parse("http://insecure.example.com/a.js").unwrap(),
            RequestInit::get(HeaderMap::new()).with_mixed_content(
                Some(Url::parse("https://example.com").unwrap().origin()),
                MixedContentPolicy::Block,
            ),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await;
        assert!(matches!(
            res.err(),
            Some(NetError::Blocked {
                reason: BlockReason::MixedContent,
                ..
            })
        ));
    }

    /// The test server binds to loopback, which is potentially trustworthy — the same request
    /// must go through. Guards against over-blocking, not under-blocking.
    #[tokio::test(flavor = "current_thread")]
    async fn mixed_content_allows_loopback_subresource() {
        let srv = server().await;
        assert!(srv.url("/big").host_str().unwrap().contains("127.0.0.1"));
        let ResponseTop { meta, .. } = super::fetch_response_top(
            client(),
            srv.url("/big"),
            RequestInit::get(HeaderMap::new()).with_mixed_content(
                Some(Url::parse("https://example.com").unwrap().origin()),
                MixedContentPolicy::Block,
            ),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
    }

    /// An insecure document has nothing to downgrade, so the check must not fire for it.
    #[tokio::test(flavor = "current_thread")]
    async fn mixed_content_ignores_insecure_initiator() {
        let srv = server().await;
        let ResponseTop { meta, .. } = super::fetch_response_top(
            client(),
            srv.url("/big"),
            RequestInit::get(HeaderMap::new()).with_mixed_content(
                Some(Url::parse("http://example.com").unwrap().origin()),
                MixedContentPolicy::Block,
            ),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
    }

    /// The case an embedder cannot check for itself: the initial URL is fine, and the *redirect
    /// target* is the insecure hop. Enforcement has to live inside the redirect loop to catch it.
    #[tokio::test(flavor = "current_thread")]
    async fn mixed_content_blocks_insecure_redirect_target() {
        // Loopback is trustworthy, so redirect off-box to get a genuinely insecure hop.
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute("http://insecure.example.com/a.js"),
            )
            .start()
            .await;

        let res = super::fetch_response_top(
            client(),
            srv.url("/hop"),
            RequestInit::get(HeaderMap::new()).with_mixed_content(
                Some(Url::parse("https://example.com").unwrap().origin()),
                MixedContentPolicy::Block,
            ),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await;

        match res.err() {
            Some(NetError::Blocked { reason, url }) => {
                assert_eq!(reason, BlockReason::MixedContent);
                // The blocked hop is reported, not the URL originally requested.
                assert_eq!(url.as_str(), "http://insecure.example.com/a.js");
            }
            other => panic!("expected a mixed content block, got {other:?}"),
        }
    }

    /// Under `Upgrade` the same redirect is rewritten to https instead of blocked.
    ///
    /// Asserting only "did not block" would be worthless here: an `Upgrade` silently degraded to
    /// `Allow` would send plain http to a host that does not resolve and fail identically. The
    /// emitted `SecurityUpgraded` event is the only evidence the rewrite actually happened.
    #[tokio::test(flavor = "current_thread")]
    async fn mixed_content_upgrades_insecure_redirect_target() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute("http://insecure.invalid/a.js"),
            )
            .start()
            .await;

        let rec = Arc::new(RecordingObserver::new());
        let res = super::fetch_response_top(
            client(),
            srv.url("/hop"),
            RequestInit::get(HeaderMap::new()).with_mixed_content(
                Some(Url::parse("https://example.com").unwrap().origin()),
                MixedContentPolicy::Upgrade,
            ),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await;

        assert_eq!(
            rec.upgrades(),
            vec![(
                "http://insecure.invalid/a.js".to_string(),
                "https://insecure.invalid/a.js".to_string(),
                crate::net::types::UpgradeReason::MixedContent
            )],
            "the hop must be rewritten to https"
        );
        assert!(
            !matches!(res.as_ref().err(), Some(NetError::Blocked { .. })),
            "upgrade must rewrite the hop, not block it"
        );
        assert_eq!(rec.blocked_reason(), None);
    }

    /// Fetch `path` on `srv` with the given referrer and return the `Referer` the server saw.
    async fn referer_seen_by_server(
        srv: &crate::net::test_support::TestServerHandle,
        path: &str,
        referrer: Option<&str>,
        policy: ReferrerPolicy,
    ) -> String {
        let (_, body) = super::fetch_response_complete(
            client(),
            srv.url(path),
            RequestInit::get(HeaderMap::new())
                .with_referrer(referrer.map(|r| Url::parse(r).unwrap()), policy),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            None,
            NetPolicy::default(),
        )
        .await
        .unwrap();
        String::from_utf8_lossy(&body).to_string()
    }

    /// The default policy sends the bare origin to a cross-origin target.
    #[tokio::test(flavor = "current_thread")]
    async fn referer_header_is_sent() {
        let srv = TestServer::new()
            .route("/echo", RouteConfig::echo_referer_header())
            .start()
            .await;

        // The server is on loopback (trustworthy), so this is not a downgrade; cross-origin
        // under the default policy means the bare origin.
        assert_eq!(
            referer_seen_by_server(
                &srv,
                "/echo",
                Some("https://example.com/page?q=1#frag"),
                ReferrerPolicy::default(),
            )
            .await,
            "https://example.com/"
        );
    }

    /// No referrer configured must mean no header at all, not an empty one — the echo route
    /// reports `<absent>` only when the header is genuinely missing.
    #[tokio::test(flavor = "current_thread")]
    async fn no_referrer_sends_no_header() {
        let srv = TestServer::new()
            .route("/echo", RouteConfig::echo_referer_header())
            .start()
            .await;

        assert_eq!(
            referer_seen_by_server(&srv, "/echo", None, ReferrerPolicy::default()).await,
            "<absent>"
        );
        assert_eq!(
            referer_seen_by_server(
                &srv,
                "/echo",
                Some("https://example.com/page"),
                ReferrerPolicy::NoReferrer,
            )
            .await,
            "<absent>"
        );
    }

    /// Fetch, main fetch step 9: each hop determines its referrer from the one the previous hop
    /// sent. Leaving the referrer's origin reveals only that origin, and a redirect landing back
    /// home does not bring the path back: the request's referrer is the origin by then.
    ///
    /// Two servers are required. One server cannot express "cross-origin then same-origin".
    #[tokio::test(flavor = "current_thread")]
    async fn a_reduced_referrer_stays_reduced_after_a_redirect() {
        let home = TestServer::new()
            .route("/echo", RouteConfig::echo_referer_header())
            .start()
            .await;
        // A different port is a different origin, and loopback keeps it out of downgrade rules.
        let away = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute(home.url("/echo").as_str()),
            )
            .route("/echo", RouteConfig::echo_referer_header())
            .start()
            .await;

        let doc = format!("{}page?q=1", home.base_url());
        let policy = ReferrerPolicy::default();

        // Leaving home is cross-origin, so only the bare origin is revealed.
        assert_eq!(
            referer_seen_by_server(&away, "/echo", Some(&doc), policy).await,
            home.base_url().as_str()
        );

        // Redirected back home: same-origin again, but the request's referrer is the bare
        // origin now, and that is all that comes back.
        assert_eq!(
            referer_seen_by_server(&away, "/hop", Some(&doc), policy).await,
            home.base_url().as_str()
        );
    }

    /// Fetch, main fetch step 9, and Referrer Policy §8.2: a redirect may change the policy for
    /// the hops after it, but the policy applies to the referrer as the chain has left it. A
    /// server answering with `Referrer-Policy: unsafe-url` cannot recover the full URL an
    /// origin-only policy cut away.
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirect_policy_cannot_widen_the_referrer_again() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_with_referrer_policy("/echo", "unsafe-url"),
            )
            .route("/echo", RouteConfig::echo_referer_header())
            .start()
            .await;
        let doc = "https://example.com/secret?tok=1";
        for policy in [
            ReferrerPolicy::Origin,
            ReferrerPolicy::StrictOriginWhenCrossOrigin,
        ] {
            assert_eq!(
                referer_seen_by_server(&srv, "/hop", Some(doc), policy).await,
                "https://example.com/",
                "{policy}"
            );
        }
    }

    /// Mixed Content §4.4: a top-level navigation from an `https` document to an `http` URL is
    /// not mixed content; the same URL as a script is. Nothing listens at the target, so the
    /// navigation fails to connect, but it is not blocked.
    #[tokio::test(flavor = "current_thread")]
    async fn a_top_level_navigation_is_not_blocked_as_mixed_content() {
        let reason = |destination, mode| async move {
            let rec = Arc::new(RecordingObserver::new());
            let init = RequestInit::get(HeaderMap::new())
                .with_mixed_content(
                    Some(Url::parse("https://example.com/").unwrap().origin()),
                    MixedContentPolicy::Block,
                )
                .with_fetch_metadata(destination, mode, true);
            let _ = super::fetch_response_top(
                client(),
                Url::parse("http://insecure.invalid/").unwrap(),
                init,
                CancellationToken::new(),
                rec.clone(),
                NetPolicy::default(),
            )
            .await;
            rec.blocked_reason()
        };
        assert_eq!(
            reason(RequestDestination::Document, RequestMode::Navigate).await,
            None
        );
        assert_eq!(
            reason(RequestDestination::Script, RequestMode::NoCors).await,
            Some(BlockReason::MixedContent)
        );
    }

    /// Upgrade Insecure Requests §4.1: under `Upgrade`, each hop of a navigation is compared
    /// with the document it comes from, not with the hop before it. A form submission is upgraded
    /// to any host, whether sent with `GET` or turned into one by the redirect, and so is an
    /// `iframe`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirected_navigation_is_upgraded_only_to_the_documents_host() {
        let sent_after_redirect = |doc: &'static str, init: RequestInit, destination| async move {
            let srv = TestServer::new()
                .route(
                    "/hop",
                    RouteConfig::redirect_absolute("http://insecure.invalid/"),
                )
                .start()
                .await;
            let rec = Arc::new(RecordingObserver::new());
            let init = init
                .with_mixed_content(
                    Some(Url::parse(doc).unwrap().origin()),
                    MixedContentPolicy::Upgrade,
                )
                .with_fetch_metadata(destination, RequestMode::Navigate, true);
            // Nothing listens at the target; the URL is settled before the send fails.
            let _ = super::fetch_response_top(
                client(),
                srv.url("/hop"),
                init,
                CancellationToken::new(),
                rec.clone(),
                NetPolicy::default(),
            )
            .await;
            assert_eq!(rec.blocked_reason(), None);
            let (method, url, _) = rec.requests_sent().pop().unwrap();
            (method, url.to_string(), rec.upgrades().len())
        };
        let link = || RequestInit::get(HeaderMap::new());
        let form = || RequestInit::post(HeaderMap::new(), b"q=1".to_vec());
        let plain = (Method::GET, "http://insecure.invalid/".to_string(), 0);
        let upgraded = (Method::GET, "https://insecure.invalid/".to_string(), 1);

        let document = RequestDestination::Document;
        assert_eq!(
            sent_after_redirect("https://example.com", link(), document).await,
            plain
        );
        assert_eq!(
            sent_after_redirect("https://insecure.invalid", link(), document).await,
            upgraded
        );
        assert_eq!(
            sent_after_redirect("https://example.com", form(), document).await,
            upgraded
        );
        let get_form = link().with_form_submission(true);
        assert_eq!(
            sent_after_redirect("https://example.com", get_form, document).await,
            upgraded
        );
        assert_eq!(
            sent_after_redirect("https://example.com", link(), RequestDestination::Iframe).await,
            upgraded
        );
    }

    /// A form sent with `GET` is upgraded to any host under `Upgrade`, and only there: `Block` and
    /// `Allow` send it as they send a link.
    #[tokio::test(flavor = "current_thread")]
    async fn a_form_sent_with_get_is_upgraded_only_under_upgrade() {
        let sent = |policy, form_submission| async move {
            let init = RequestInit::get(HeaderMap::new())
                .with_mixed_content(
                    Some(Url::parse("https://example.com").unwrap().origin()),
                    policy,
                )
                .with_fetch_metadata(RequestDestination::Document, RequestMode::Navigate, true)
                .with_form_submission(form_submission);
            let rec = Arc::new(RecordingObserver::new());
            let _ = super::fetch_response_top(
                client(),
                Url::parse("http://insecure.invalid/?q=1").unwrap(),
                init,
                CancellationToken::new(),
                rec.clone(),
                NetPolicy::default(),
            )
            .await;
            let (_, url, _) = rec.requests_sent().pop().unwrap();
            url.to_string()
        };
        let plain = "http://insecure.invalid/?q=1";
        assert_eq!(
            sent(MixedContentPolicy::Upgrade, true).await,
            "https://insecure.invalid/?q=1"
        );
        assert_eq!(sent(MixedContentPolicy::Upgrade, false).await, plain);
        for policy in [MixedContentPolicy::Block, MixedContentPolicy::Allow] {
            assert_eq!(sent(policy, true).await, plain, "{policy:?}");
        }
    }

    /// A frame with an opaque origin in a secure page: a redirect to `http` is mixed content, also
    /// in a background revalidation.
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirect_is_mixed_content_under_a_secure_ancestor() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute("http://insecure.invalid/"),
            )
            .start()
            .await;
        // The URL the target hop was sent to, `None` when it was blocked.
        let sent = |start: Url, policy, secure_ancestor, from: Option<Revalidation>| {
            let mut init = RequestInit::get(HeaderMap::new())
                .with_mixed_content(Some(Url::parse("data:,x").unwrap().origin()), policy)
                .with_secure_ancestor(secure_ancestor)
                .with_fetch_metadata(RequestDestination::Script, RequestMode::NoCors, false);
            if let Some(from) = from {
                init = init.as_background_revalidation(from);
            }
            async move {
                let rec = Arc::new(RecordingObserver::new());
                // Nothing listens at the target; the URL is settled before the send fails.
                let err = super::fetch_response_top(
                    client(),
                    start,
                    init,
                    CancellationToken::new(),
                    rec.clone(),
                    NetPolicy::default(),
                )
                .await
                .err()
                .expect("the target cannot be reached");
                if matches!(
                    err,
                    NetError::Blocked {
                        reason: BlockReason::MixedContent,
                        ..
                    }
                ) {
                    return None;
                }
                let (_, url, _) = rec.requests_sent().pop().unwrap();
                Some(url.to_string())
            }
        };
        let plain = Url::parse("http://insecure.invalid/").unwrap();
        let revalidation = || Revalidation {
            form_submission: false,
            ..Revalidation::of_form_submission(plain.clone())
        };
        for (start, from) in [
            (srv.url("/hop"), None),
            (plain.clone(), Some(revalidation())),
        ] {
            let sent = |policy, secure| sent(start.clone(), policy, secure, from.clone());
            assert_eq!(sent(MixedContentPolicy::Block, true).await, None);
            assert_eq!(
                sent(MixedContentPolicy::Upgrade, true).await.as_deref(),
                Some("https://insecure.invalid/")
            );
            for (policy, secure) in [
                (MixedContentPolicy::Allow, true),
                (MixedContentPolicy::Block, false),
                (MixedContentPolicy::Upgrade, false),
            ] {
                assert_eq!(
                    sent(policy, secure).await.as_deref(),
                    Some(plain.as_str()),
                    "{policy:?}, secure ancestor {secure}"
                );
            }
        }
    }

    /// Upgrade Insecure Requests §3.3: a redirect to `http` on a host the nested document inherits
    /// is upgraded, also in a background revalidation.
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirected_navigation_is_upgraded_to_an_inherited_origin() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute("http://insecure.invalid/"),
            )
            .start()
            .await;
        let sent = |start: Url, inherited: &[&str], from: Option<Revalidation>| {
            let origins = inherited.iter().map(|o| Url::parse(o).unwrap().origin());
            let mut init = RequestInit::get(HeaderMap::new())
                .with_mixed_content(
                    Some(Url::parse("https://widget.test").unwrap().origin()),
                    MixedContentPolicy::Upgrade,
                )
                .with_inherited_upgrade_origins(origins.collect())
                .with_fetch_metadata(RequestDestination::Document, RequestMode::Navigate, true);
            if let Some(from) = from {
                init = init.as_background_revalidation(from);
            }
            async move {
                let rec = Arc::new(RecordingObserver::new());
                // Nothing listens at the target; the URL is settled before the send fails.
                let _ = super::fetch_response_top(
                    client(),
                    start,
                    init,
                    CancellationToken::new(),
                    rec.clone(),
                    NetPolicy::default(),
                )
                .await;
                let (_, url, _) = rec.requests_sent().pop().unwrap();
                url.to_string()
            }
        };
        let (plain, upgraded) = ("http://insecure.invalid/", "https://insecure.invalid/");
        let embedder = ["https://insecure.invalid"];
        assert_eq!(sent(srv.url("/hop"), &embedder, None).await, upgraded);
        assert_eq!(sent(srv.url("/hop"), &[], None).await, plain);
        let other = ["https://example.com"];
        assert_eq!(sent(srv.url("/hop"), &other, None).await, plain);

        let url = Url::parse(plain).unwrap();
        let from = Revalidation {
            form_submission: false,
            ..Revalidation::of_form_submission(url.clone())
        };
        assert_eq!(sent(url, &embedder, Some(from)).await, upgraded);
    }

    /// A background revalidation of a hop that a form submission was redirected to is still part
    /// of that submission.
    #[tokio::test(flavor = "current_thread")]
    async fn a_revalidation_of_a_form_submission_is_upgraded() {
        let upgrades = |form_submission| async move {
            let url = Url::parse("http://insecure.invalid/").unwrap();
            let from = Revalidation {
                form_submission,
                ..Revalidation::of_form_submission(url.clone())
            };
            let init = RequestInit::get(HeaderMap::new())
                .with_mixed_content(
                    Some(Url::parse("https://example.com").unwrap().origin()),
                    MixedContentPolicy::Upgrade,
                )
                .with_fetch_metadata(RequestDestination::Document, RequestMode::Navigate, true)
                .as_background_revalidation(from);
            let rec = Arc::new(RecordingObserver::new());
            let _ = super::fetch_response_top(
                client(),
                url,
                init,
                CancellationToken::new(),
                rec.clone(),
                NetPolicy::default(),
            )
            .await;
            rec.upgrades().len()
        };
        assert_eq!(upgrades(true).await, 1);
        assert_eq!(upgrades(false).await, 0);
    }

    /// Mixed Content §4.1: under the default policy, an `http` image on a secure page is fetched
    /// over `https` instead of being blocked; a script at the same URL is blocked.
    #[tokio::test(flavor = "current_thread")]
    async fn an_insecure_image_is_upgraded_by_default() {
        let outcome = |destination| async move {
            let rec = Arc::new(RecordingObserver::new());
            let init = RequestInit::get(HeaderMap::new())
                .with_mixed_content(
                    Some(Url::parse("https://example.com/").unwrap().origin()),
                    MixedContentPolicy::default(),
                )
                .with_fetch_metadata(destination, RequestMode::NoCors, false);
            // Nothing listens there; what matters is what was decided before the send.
            let _ = super::fetch_response_top(
                client(),
                Url::parse("http://cdn.invalid/cat.png").unwrap(),
                init,
                CancellationToken::new(),
                rec.clone(),
                NetPolicy::default(),
            )
            .await;
            (rec.blocked_reason(), rec.upgrades())
        };
        let (blocked, upgrades) = outcome(RequestDestination::Image).await;
        assert_eq!(blocked, None);
        assert_eq!(
            upgrades,
            vec![(
                "http://cdn.invalid/cat.png".to_string(),
                "https://cdn.invalid/cat.png".to_string(),
                UpgradeReason::MixedContent
            )]
        );
        let (blocked, _) = outcome(RequestDestination::Script).await;
        assert_eq!(blocked, Some(BlockReason::MixedContent));
    }

    /// Fetch, main fetch: the referrer is determined (step 9) before HSTS rewrites the URL
    /// (step 10). An `https` document requesting `http://` on an HSTS host is a downgrade for the
    /// referrer, so `strict-origin-when-cross-origin` sends none, though the request itself goes
    /// out over TLS. With the URL already `https`, the origin is sent as usual.
    #[tokio::test(flavor = "current_thread")]
    async fn the_referrer_is_judged_before_the_hsts_upgrade() {
        let store = Arc::new(crate::net::hsts::InMemoryHstsStore::new());
        crate::net::hsts::HstsStore::store(
            store.as_ref(),
            "hsts.test",
            crate::net::hsts::HstsEntry {
                expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(30),
                include_subdomains: false,
            },
        );
        let sent = |target: &'static str| {
            let store = store.clone();
            async move {
                let rec = Arc::new(RecordingObserver::new());
                let init = RequestInit::get(HeaderMap::new()).with_referrer(
                    Some(Url::parse("https://example.com/page").unwrap()),
                    ReferrerPolicy::StrictOriginWhenCrossOrigin,
                );
                // Nothing listens there; the referrer is decided before the send fails.
                let _ = super::fetch_response_top(
                    client(),
                    Url::parse(target).unwrap(),
                    init,
                    CancellationToken::new(),
                    rec.clone(),
                    NetPolicy::default().with_hsts(Some(store)),
                )
                .await;
                rec.modifications()
                    .into_iter()
                    .find_map(|(_, change)| match change {
                        RequestChange::ReferrerReduced { to, .. } => {
                            Some(to.map(|u| u.to_string()))
                        }
                        _ => None,
                    })
            }
        };
        assert_eq!(sent("http://hsts.test/x").await, Some(None));
        assert_eq!(
            sent("https://hsts.test/x").await,
            Some(Some("https://example.com/".to_string()))
        );
    }

    /// Under `Upgrade`, the referrer of a navigation to an HSTS host is judged against the URL the
    /// mixed content check would leave: `http` for another host, so a downgrade, and `https` for a
    /// form submission.
    #[tokio::test(flavor = "current_thread")]
    async fn the_referrer_of_a_navigation_follows_its_upgrade() {
        let sent = |init: RequestInit| async move {
            let store = Arc::new(crate::net::hsts::InMemoryHstsStore::new());
            crate::net::hsts::HstsStore::store(
                store.as_ref(),
                "hsts.test",
                crate::net::hsts::HstsEntry {
                    expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(30),
                    include_subdomains: false,
                },
            );
            let rec = Arc::new(RecordingObserver::new());
            let init = init
                .with_mixed_content(
                    Some(Url::parse("https://example.com").unwrap().origin()),
                    MixedContentPolicy::Upgrade,
                )
                .with_fetch_metadata(RequestDestination::Document, RequestMode::Navigate, true)
                .with_referrer(
                    Some(Url::parse("https://example.com/page").unwrap()),
                    ReferrerPolicy::StrictOriginWhenCrossOrigin,
                );
            let _ = super::fetch_response_top(
                client(),
                Url::parse("http://hsts.test/x").unwrap(),
                init,
                CancellationToken::new(),
                rec.clone(),
                NetPolicy::default().with_hsts(Some(store)),
            )
            .await;
            let (_, _, headers) = rec.requests_sent().pop().unwrap();
            headers
                .get(header::REFERER)
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert_eq!(sent(RequestInit::get(HeaderMap::new())).await, None);
        assert_eq!(
            sent(RequestInit::post(HeaderMap::new(), b"q=1".to_vec())).await,
            Some("https://example.com/".to_string())
        );
    }

    /// Fetch, main fetch step 9: once a hop determines no referrer, the request's referrer is
    /// `no-referrer`, and the hops after it send none either, even back on the document's own
    /// origin under `same-origin`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_withheld_referrer_stays_withheld_after_a_redirect() {
        let home = TestServer::new()
            .route("/echo", RouteConfig::echo_referer_header())
            .start()
            .await;
        let away = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute(home.url("/echo").as_str()),
            )
            .start()
            .await;
        let doc = format!("{}page?q=1", home.base_url());
        assert_eq!(
            referer_seen_by_server(&away, "/hop", Some(&doc), ReferrerPolicy::SameOrigin).await,
            "<absent>"
        );
    }

    /// A `Referrer-Policy` header on a redirect replaces the policy for the remaining hops.
    #[tokio::test(flavor = "current_thread")]
    async fn redirect_referrer_policy_header_applies_to_later_hops() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_with_referrer_policy("/echo", "no-referrer"),
            )
            .route("/echo", RouteConfig::echo_referer_header())
            .start()
            .await;

        // Same-origin with the server, so without the header the full URL would be sent.
        let doc = format!("{}page?q=1", srv.base_url());
        let seen =
            referer_seen_by_server(&srv, "/hop", Some(&doc), ReferrerPolicy::default()).await;

        assert_eq!(
            seen, "<absent>",
            "the redirect's no-referrer policy must suppress the header on the next hop"
        );
    }

    /// The field lines of `Referrer-Policy` make one list: a bad element on the second line fails
    /// the header, and the looser policy on the first is not adopted.
    #[tokio::test(flavor = "current_thread")]
    async fn a_bad_referrer_policy_line_fails_the_whole_header() {
        let srv = TestServer::new()
            .route("/echo", RouteConfig::echo_referer_header())
            .start()
            .await;
        let hop = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute_with_headers(
                    &[
                        ("referrer-policy", "unsafe-url"),
                        ("referrer-policy", "\"x\""),
                    ],
                    srv.url("/echo").as_str(),
                ),
            )
            .start()
            .await;
        // Same-origin with the first hop, so it gets the full URL and the next, cross-origin
        // one only the origin, unless the redirect's `unsafe-url` were adopted.
        let doc = format!("{}page?q=1", hop.base_url());
        assert_eq!(
            referer_seen_by_server(&hop, "/hop", Some(&doc), ReferrerPolicy::default()).await,
            hop.base_url().as_str()
        );
    }

    /// Fetch `path` on `srv` with `init` and return the response body as text. Pair with
    /// [`RouteConfig::echo_request_header`] to see a header exactly as the server received it.
    async fn header_seen_by_server(
        srv: &crate::net::test_support::TestServerHandle,
        path: &str,
        init: RequestInit,
    ) -> String {
        let (_, body) = super::fetch_response_complete(
            client(),
            srv.url(path),
            init,
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            None,
            NetPolicy::default(),
        )
        .await
        .unwrap();
        String::from_utf8_lossy(&body).to_string()
    }

    /// Even a bare request carries fetch metadata: empty destination, no-cors mode, and a
    /// site of `none` when no initiating origin is set. `Sec-Fetch-User` must be absent,
    /// not `?0`.
    #[tokio::test(flavor = "current_thread")]
    async fn sec_fetch_headers_are_sent_by_default() {
        let srv = TestServer::new()
            .route("/dest", RouteConfig::echo_request_header("sec-fetch-dest"))
            .route("/mode", RouteConfig::echo_request_header("sec-fetch-mode"))
            .route("/site", RouteConfig::echo_request_header("sec-fetch-site"))
            .route("/user", RouteConfig::echo_request_header("sec-fetch-user"))
            .start()
            .await;

        let cases = [
            ("/dest", "empty"),
            ("/mode", "no-cors"),
            ("/site", "none"),
            ("/user", "<absent>"),
        ];
        for (path, expected) in cases {
            assert_eq!(
                header_seen_by_server(&srv, path, RequestInit::get(HeaderMap::new())).await,
                expected,
                "{path}"
            );
        }
    }

    /// `Sec-Fetch-Site` reports the target's relation to the initiating origin. The server is
    /// on loopback, so its own origin is same-origin, the same host on another port is
    /// same-site, and a foreign host is cross-site.
    #[tokio::test(flavor = "current_thread")]
    async fn sec_fetch_site_reflects_the_initiating_origin() {
        let srv = TestServer::new()
            .route("/site", RouteConfig::echo_request_header("sec-fetch-site"))
            .start()
            .await;

        let mut other_port = srv.base_url();
        other_port.set_port(Some(1)).unwrap();

        let cases = [
            (srv.base_url(), "same-origin"),
            (other_port, "same-site"),
            (Url::parse("https://example.com").unwrap(), "cross-site"),
        ];
        for (initiator, expected) in cases {
            let init = RequestInit::get(HeaderMap::new())
                .with_mixed_content(Some(initiator.origin()), MixedContentPolicy::default());
            assert_eq!(
                header_seen_by_server(&srv, "/site", init).await,
                expected,
                "{initiator}"
            );
        }
    }

    /// The site relation covers the whole redirect chain: a detour through a foreign origin
    /// degrades the value for good, even when the chain lands back on the initiator's own
    /// origin.
    #[tokio::test(flavor = "current_thread")]
    async fn sec_fetch_site_degrades_across_redirects() {
        let home = TestServer::new()
            .route("/site", RouteConfig::echo_request_header("sec-fetch-site"))
            .start()
            .await;
        // Both servers are on 127.0.0.1, so the detour through `away` (another port) is a
        // same-site hop; loopback cannot express a cross-site one.
        let away = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute(home.url("/site").as_str()),
            )
            .start()
            .await;

        let init = RequestInit::get(HeaderMap::new()).with_mixed_content(
            Some(home.base_url().origin()),
            MixedContentPolicy::default(),
        );
        assert_eq!(
            header_seen_by_server(&away, "/hop", init).await,
            "same-site",
            "the foreign hop must cap the value even though the final hop is same-origin"
        );
    }

    /// `Sec-Fetch-User: ?1` is only sent on user-activated navigation requests, which Fetch
    /// defines by destination; everything else omits the header.
    #[tokio::test(flavor = "current_thread")]
    async fn sec_fetch_user_marks_user_navigations() {
        let srv = TestServer::new()
            .route("/user", RouteConfig::echo_request_header("sec-fetch-user"))
            .start()
            .await;

        let cases = [
            (
                RequestDestination::Document,
                RequestMode::Navigate,
                true,
                "?1",
            ),
            (
                RequestDestination::Document,
                RequestMode::Navigate,
                false,
                "<absent>",
            ),
            (RequestDestination::Embed, RequestMode::NoCors, true, "?1"),
            (
                RequestDestination::Image,
                RequestMode::NoCors,
                true,
                "<absent>",
            ),
        ];
        for (destination, mode, activated, expected) in cases {
            let init = RequestInit::get(HeaderMap::new()).with_fetch_metadata(
                destination,
                mode,
                activated,
            );
            assert_eq!(
                header_seen_by_server(&srv, "/user", init).await,
                expected,
                "{destination:?} {mode:?} activated={activated}"
            );
        }
    }

    /// A POST carries an `Origin` header; a plain no-cors GET does not, even with an
    /// initiating origin configured.
    #[tokio::test(flavor = "current_thread")]
    async fn origin_header_is_sent_for_post_but_not_plain_get() {
        let srv = TestServer::new()
            .route("/origin", RouteConfig::echo_request_header("origin"))
            .start()
            .await;
        let initiator = srv.base_url().origin();

        let post = RequestInit::post(HeaderMap::new(), b"x".to_vec())
            .with_mixed_content(Some(initiator.clone()), MixedContentPolicy::default());
        assert_eq!(
            header_seen_by_server(&srv, "/origin", post).await,
            initiator.ascii_serialization()
        );

        let get = RequestInit::get(HeaderMap::new())
            .with_mixed_content(Some(initiator), MixedContentPolicy::default());
        assert_eq!(
            header_seen_by_server(&srv, "/origin", get).await,
            "<absent>"
        );
    }

    /// After a tainting cross-origin redirect the final server sees the literal `null`,
    /// not the initiator and not a missing header.
    #[tokio::test(flavor = "current_thread")]
    async fn origin_header_becomes_null_after_a_cross_origin_redirect() {
        let home = TestServer::new()
            .route("/origin", RouteConfig::echo_request_header("origin"))
            .start()
            .await;
        let away = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute(home.url("/origin").as_str()),
            )
            .start()
            .await;

        // Websocket mode: cors-like, so the cross-origin GET carries an Origin header at all,
        // but exempt from CORS response checks — the mock routes here grant nothing, and this
        // test is about the Origin *value*, not enforcement. The chain is home → away → home:
        // away redirecting elsewhere is the tainting hop.
        let init = RequestInit::get(HeaderMap::new())
            .with_fetch_metadata(RequestDestination::Empty, RequestMode::Websocket, false)
            .with_mixed_content(
                Some(home.base_url().origin()),
                MixedContentPolicy::default(),
            );
        assert_eq!(header_seen_by_server(&away, "/hop", init).await, "null");
    }

    /// The other side of the rule: hops that stay on the origin the chain crossed into do not
    /// taint, so `Origin` keeps its real value (Fetch, redirect-taint).
    #[tokio::test(flavor = "current_thread")]
    async fn origin_header_survives_same_origin_hops_after_a_cross_origin_redirect() {
        let home = TestServer::new()
            .route("/", RouteConfig::ok(b""))
            .start()
            .await;
        let away = TestServer::new()
            .route("/hop1", RouteConfig::redirect_to("/hop2"))
            .route("/hop2", RouteConfig::redirect_to("/origin"))
            .route("/origin", RouteConfig::echo_request_header("origin"))
            .start()
            .await;
        let init = RequestInit::get(HeaderMap::new())
            .with_fetch_metadata(RequestDestination::Empty, RequestMode::Websocket, false)
            .with_mixed_content(
                Some(home.base_url().origin()),
                MixedContentPolicy::default(),
            );
        assert_eq!(
            header_seen_by_server(&away, "/hop1", init).await,
            home.base_url().origin().ascii_serialization()
        );
    }

    /// A block must be observable, not just returned. Devtools has no other way to report why a
    /// resource never loaded, and nothing else in the test suite asserts the event is emitted.
    #[tokio::test(flavor = "current_thread")]
    async fn blocking_emits_a_blocked_event() {
        let rec = Arc::new(RecordingObserver::new());
        let res = super::fetch_response_top(
            client(),
            Url::parse("http://insecure.example.com/a.js").unwrap(),
            RequestInit::get(HeaderMap::new()).with_mixed_content(
                Some(Url::parse("https://example.com").unwrap().origin()),
                MixedContentPolicy::Block,
            ),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await;

        assert!(res.is_err());
        assert_eq!(rec.blocked_reason(), Some(BlockReason::MixedContent));
    }

    /// The URL allowlist rejection must be observable too — same helper, same guarantee.
    #[tokio::test(flavor = "current_thread")]
    async fn url_filter_block_emits_a_blocked_event() {
        let srv = server().await;
        let rec = Arc::new(RecordingObserver::new());
        let res = super::fetch_response_top(
            client(),
            srv.url("/big"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy {
                transport: TransportPolicy {
                    url_allowed: Box::new(|_| false),
                    ..TransportPolicy::default()
                },
                ..NetPolicy::default()
            },
        )
        .await;

        assert!(res.is_err());
        assert_eq!(rec.blocked_reason(), Some(BlockReason::UrlPolicy));
    }

    /// A bad port is refused before anything is sent, on the first hop and on a redirect, and
    /// the refusal is reported like any other block.
    #[tokio::test(flavor = "current_thread")]
    async fn a_bad_port_is_blocked_on_every_hop() {
        let rec = Arc::new(RecordingObserver::new());
        let res = super::fetch_response_top(
            client(),
            Url::parse("http://127.0.0.1:25/").unwrap(),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(rec.blocked_reason(), Some(BlockReason::BadPort));

        let srv = TestServer::new()
            .route(
                "/to-smtp",
                RouteConfig::redirect_absolute("http://127.0.0.1:25/"),
            )
            .start()
            .await;
        let rec = Arc::new(RecordingObserver::new());
        let res = super::fetch_response_top(
            client(),
            srv.url("/to-smtp"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            rec.clone(),
            NetPolicy::default(),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(rec.blocked_reason(), Some(BlockReason::BadPort));
        assert_eq!(srv.hit_count("/to-smtp"), 1, "the first hop was fetched");
    }

    /// A bad port the policy allows is fetched like any other; the block is what an
    /// allowance lifts, not the request. Uses an unprivileged bad port a test can listen on.
    #[tokio::test(flavor = "current_thread")]
    async fn an_allowed_bad_port_is_fetched() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let unprivileged = [
            6665u16, 6666, 6667, 6668, 6669, 6679, 6697, 10080, 4190, 6566,
        ];
        let mut listener = None;
        for port in unprivileged {
            if let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                listener = Some((l, port));
                break;
            }
        }
        let Some((listener, port)) = listener else {
            eprintln!("skipping: no unprivileged bad port is free");
            return;
        };
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let fetch = |policy: NetPolicy| {
            super::fetch_response_top(
                client(),
                url.clone(),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                Arc::new(RecordingObserver::new()),
                policy,
            )
        };

        assert!(
            fetch(NetPolicy::default()).await.is_err(),
            "blocked by default"
        );
        let top = fetch(NetPolicy::default().with_allowed_bad_ports(vec![port]))
            .await
            .expect("an allowed port is fetched");
        assert_eq!(top.meta.status, 200);
    }

    /// Regression: `url_allowed` must see the post-upgrade URL. An embedder that rejects plain
    /// http would otherwise kill a request the upgrade would have made https — and the two check
    /// sites (scheduler pre-flight and redirect loop) must agree on that.
    #[tokio::test(flavor = "current_thread")]
    async fn url_allowlist_vets_the_upgraded_url() {
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_cb = seen.clone();

        let _ = super::fetch_response_top(
            client(),
            Url::parse("http://insecure.invalid/a.js").unwrap(),
            RequestInit::get(HeaderMap::new()).with_mixed_content(
                Some(Url::parse("https://example.com").unwrap().origin()),
                MixedContentPolicy::Upgrade,
            ),
            CancellationToken::new(),
            observer(),
            NetPolicy {
                transport: TransportPolicy {
                    url_allowed: Box::new(move |u| {
                        seen_cb.lock().unwrap().push(u.to_string());
                        true
                    }),
                    ..TransportPolicy::default()
                },
                ..NetPolicy::default()
            },
        )
        .await;

        assert_eq!(
            *seen.lock().unwrap(),
            vec!["https://insecure.invalid/a.js"],
            "the allowlist must be shown the upgraded URL, never the http original"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn request_headers_are_sent() {
        let srv = server().await;
        let mut headers = HeaderMap::new();
        headers.insert(http::header::ACCEPT, "text/html".parse().unwrap());
        // Just verify the request completes successfully with custom headers
        let ResponseTop { meta, .. } = super::fetch_response_top(
            client(),
            srv.url("/big"),
            RequestInit::get(headers),
            CancellationToken::new(),
            observer(),
            NetPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
    }

    // Body assembly / READ_CHUNK reservation path.

    /// A large body with no Content-Length (chunked) forces `initial_cap == 0`, so every byte of
    /// growth goes through the `reserve(READ_CHUNK)` guard across many loop iterations. Verifies
    /// the loop never mistakes a full buffer for EOF and assembles all 64 KiB in order.
    #[tokio::test(flavor = "current_thread")]
    async fn large_chunked_body_without_content_length_is_assembled() {
        let srv = server().await;
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/big-chunked"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(body.len(), 64 * 1024);
        assert_eq!(&body[..], pattern(64 * 1024).as_slice());
    }

    /// A chunked body of exactly `READ_CHUNK` bytes lands on the reservation boundary: after the
    /// data is read the spare capacity is fully consumed, and the next `read_buf` must reserve more
    /// before it can observe the real EOF. Guards against an off-by-one false EOF at the boundary.
    #[tokio::test(flavor = "current_thread")]
    async fn chunked_body_exactly_read_chunk_size_is_assembled() {
        let srv = server().await;
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/exact-chunk"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(body.len(), super::READ_CHUNK);
        assert!(body.iter().all(|&b| b == b'Y'));
    }

    /// A body larger than READ_CHUNK *with* Content-Length exercises the pre-sized path (buffer
    /// seeded to the full length up front). The reservation guard should rarely fire, and the body
    /// must still come back byte-for-byte.
    #[tokio::test(flavor = "current_thread")]
    async fn large_body_with_content_length_is_assembled() {
        let srv = server().await;
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/large-cl"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(meta.content_length, Some(64 * 1024));
        assert_eq!(&body[..], pattern(64 * 1024).as_slice());
    }

    /// `max_bytes` is checked with a strict `>`, so a body whose length equals the cap exactly must
    /// succeed. Boundary partner to `fetch_complete_max_bytes_exceeded`.
    #[tokio::test(flavor = "current_thread")]
    async fn max_bytes_equal_to_body_size_succeeds() {
        let srv = server().await;
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/big"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            Some(12 * 1024),
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(body.len(), 12 * 1024);
    }

    /// A response whose Content-Length already exceeds `max_bytes` is rejected right after the
    /// header/peek phase, before any body bytes beyond the peek are read.
    #[tokio::test(flavor = "current_thread")]
    async fn huge_content_length_rejected_before_body_read() {
        let srv = server().await;
        let res = super::fetch_response_complete(
            client(),
            srv.url("/huge-cl"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            Some(1024),
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await;
        assert!(
            matches!(res, Err(NetError::BodyTooLarge { max: 1024 })),
            "{res:?}"
        );
    }

    /// With no `max_bytes`, a hostile Content-Length must not drive the buffer pre-allocation
    /// (it is clamped to MAX_PREALLOC). The connection then drops, so the fetch surfaces a read
    /// error instead of attempting a multi-terabyte allocation.
    #[tokio::test(flavor = "current_thread")]
    async fn huge_content_length_does_not_preallocate() {
        let srv = server().await;
        let res = super::fetch_response_complete(
            client(),
            srv.url("/huge-cl"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await;
        assert!(res.is_err());
    }

    /// A body larger than MAX_PREALLOC still assembles correctly: the pre-allocation is clamped,
    /// and the read loop grows the buffer as real bytes arrive.
    #[tokio::test(flavor = "current_thread")]
    async fn body_larger_than_prealloc_cap_is_assembled() {
        let srv = server().await;
        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/xl-cl"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(meta.content_length, Some(2 * 1024 * 1024));
        assert_eq!(&body[..], pattern(2 * 1024 * 1024).as_slice());
    }

    /// The jar is handed a UTF-8 cookie value as it is; only bytes that are not UTF-8 at all
    /// are left out.
    #[test]
    fn a_utf8_set_cookie_reaches_the_jar() {
        let received: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = received.clone();
        let policy = NetPolicy {
            cookies: CookiePolicy {
                on_cookies: Box::new(move |_, values| {
                    sink.lock()
                        .unwrap()
                        .extend(values.iter().map(|v| v.to_string()));
                }),
                ..CookiePolicy::default()
            },
            ..NetPolicy::default()
        };
        let mut headers = HeaderMap::new();
        headers.append(header::SET_COOKIE, "a=1".parse().unwrap());
        headers.append(
            header::SET_COOKIE,
            http::HeaderValue::from_bytes("b=h\u{e9}llo".as_bytes()).unwrap(),
        );
        headers.append(
            header::SET_COOKIE,
            http::HeaderValue::from_bytes(b"c=\xff\xfe").unwrap(),
        );

        let url = Url::parse("https://site.test/").unwrap();
        assert!(report_set_cookie(&policy, &url, &headers));
        assert_eq!(
            *received.lock().unwrap(),
            vec!["a=1".to_string(), "b=h\u{e9}llo".to_string()]
        );
    }

    /// A cookie set on an intermediate 302 must be reported via `on_cookies` before the next hop,
    /// and the next hop must carry the updated jar contents instead of a stale Cookie header.
    #[tokio::test(flavor = "current_thread")]
    async fn redirect_set_cookie_reaches_jar_and_next_hop() {
        let srv = server().await;

        type ReceivedCookies = Vec<(Url, Vec<String>)>;
        let jar: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
        let received: Arc<std::sync::Mutex<ReceivedCookies>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));

        let jar_read = jar.clone();
        let jar_write = jar.clone();
        let received_sink = received.clone();
        let policy = NetPolicy {
            cookies: CookiePolicy {
                cookies_for: Box::new(move |_| jar_read.lock().unwrap().clone()),
                on_cookies: Box::new(move |url, values| {
                    received_sink
                        .lock()
                        .unwrap()
                        .push((url.clone(), values.iter().map(|v| v.to_string()).collect()));
                    // Store only the name=value part, as a real jar would.
                    if let Some(v) = values.first() {
                        let nv = v.split(';').next().unwrap_or(v).trim().to_string();
                        *jar_write.lock().unwrap() = Some(nv);
                    }
                }),
                ..CookiePolicy::default()
            },
            ..NetPolicy::default()
        };

        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/login"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        // The /whoami route echoes back the Cookie header the follow-up request carried.
        assert_eq!(&body[..], b"session=abc123");

        let received = received.lock().unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].0.path(), "/login");
        assert_eq!(received[0].1, vec!["session=abc123; Path=/".to_string()]);
    }

    /// `on_protocol` is called for every hop (the 302 and the final 200), with that hop's URL.
    #[tokio::test(flavor = "current_thread")]
    async fn redirect_reports_protocol_of_every_hop() {
        let srv = server().await;
        let seen: Arc<std::sync::Mutex<Vec<(String, http::Version)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let policy = NetPolicy::default().with_protocol_sink(Box::new(move |url, version| {
            sink.lock().unwrap().push((url.path().to_string(), version));
        }));

        let (meta, _) = super::fetch_response_complete(
            client(),
            srv.url("/login"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);

        let seen = seen.lock().unwrap();
        // test server is plain http, so 1.1 on both hops
        assert_eq!(
            *seen,
            vec![
                ("/login".to_string(), http::Version::HTTP_11),
                ("/whoami".to_string(), http::Version::HTTP_11),
            ]
        );
    }

    /// When a redirect hop sets cookies but no jar is wired up, the pre-existing Cookie header is
    /// dropped for subsequent hops rather than resending a value the server just replaced.
    type SeenCookies = Arc<std::sync::Mutex<Vec<(Url, String)>>>;

    /// Records every `Set-Cookie` handed to the jar, keyed by the URL it came from.
    fn recording_jar() -> (NetPolicy, SeenCookies) {
        let seen: SeenCookies = Default::default();
        let sink = seen.clone();
        let policy = NetPolicy {
            cookies: CookiePolicy {
                on_cookies: Box::new(move |url, values| {
                    let mut seen = sink.lock().unwrap();
                    for v in values {
                        seen.push((url.clone(), v.to_string()));
                    }
                }),
                ..CookiePolicy::default()
            },
            ..NetPolicy::default()
        };
        (policy, seen)
    }

    fn set_cookie_server() -> crate::net::test_support::TestServer {
        TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_with_cookie("/final", "mid=1; Path=/"),
            )
            .route(
                "/final",
                RouteConfig::ok_with_headers(&[("Set-Cookie", "end=1; Path=/")], b"ok"),
            )
    }

    #[tokio::test(flavor = "current_thread")]
    async fn set_cookie_reaches_the_jar_with_credentials() {
        let srv = set_cookie_server().start().await;
        let (policy, seen) = recording_jar();
        let (meta, _) = super::fetch_response_complete(
            client(),
            srv.url("/hop"),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            policy,
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0], (srv.url("/hop"), "mid=1; Path=/".to_string()));
        assert_eq!(seen[1], (srv.url("/final"), "end=1; Path=/".to_string()));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn set_cookie_is_ignored_without_credentials() {
        let srv = set_cookie_server().start().await;
        let (policy, seen) = recording_jar();
        let (meta, _) = super::fetch_response_complete(
            client(),
            srv.url("/hop"),
            RequestInit::get(HeaderMap::new()).with_credentials(RequestCredentials::Omit),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(3),
            Some(Duration::from_secs(5)),
            policy,
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert!(
            seen.lock().unwrap().is_empty(),
            "{:?}",
            seen.lock().unwrap()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn redirect_set_cookie_drops_stale_cookie_header() {
        let srv = server().await;
        let mut headers = HeaderMap::new();
        headers.insert(http::header::COOKIE, "stale=1".parse().unwrap());

        let (meta, body) = super::fetch_response_complete(
            client(),
            srv.url("/login"),
            RequestInit::get(headers),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"");
    }

    /// base64("user:pass"), the credentials the auth routes below accept.
    const GOOD_AUTH: &str = "Basic dXNlcjpwYXNz";

    async fn auth_server() -> crate::net::test_support::TestServerHandle {
        TestServer::new()
            .route(
                "/protected",
                RouteConfig::require_auth(
                    r#"Basic realm="Secure Area""#,
                    GOOD_AUTH,
                    b"secret".to_vec(),
                ),
            )
            .route(
                "/via-proxy",
                RouteConfig::require_proxy_auth(r#"Basic realm="corp""#, GOOD_AUTH, b"ok".to_vec()),
            )
            .start()
            .await
    }

    /// Run one fetch against the auth server with the given request and policy.
    async fn auth_fetch(
        srv: &crate::net::test_support::TestServerHandle,
        path: &str,
        init: RequestInit,
        policy: NetPolicy,
        observer: Arc<dyn NetObserver + Send + Sync>,
    ) -> Result<(FetchResultMeta, Bytes), NetError> {
        super::fetch_response_complete(
            client(),
            srv.url(path),
            init,
            CancellationToken::new(),
            observer,
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await
    }

    /// A policy whose hook answers every challenge with the given credentials, counting calls.
    fn answering_policy(credentials: Credentials) -> (NetPolicy, Arc<Mutex<Vec<AuthChallenge>>>) {
        let seen: Arc<Mutex<Vec<AuthChallenge>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let policy = NetPolicy::default().with_auth_challenge_fn(Box::new(move |challenge| {
            sink.lock().unwrap().push(challenge.clone());
            Some(credentials.clone())
        }));
        (policy, seen)
    }

    /// RFC 9110 §11.6-11.7: a hop through an authenticating proxy to a protected server needs
    /// `Proxy-Authorization` and `Authorization` on one send. Answering the server's 401 keeps
    /// the proxy's credentials on the request, each party gets its own attempts, and the proxy
    /// password, accepted when the 401 came through the proxy, stays in the store.
    #[tokio::test(flavor = "current_thread")]
    async fn a_proxy_and_a_server_challenge_are_answered_together() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = Url::parse(&format!(
            "http://127.0.0.1:{}/",
            listener.local_addr().unwrap().port()
        ))
        .unwrap();
        let sends = Arc::new(Mutex::new(Vec::<(bool, bool)>::new()));
        let log = sends.clone();
        // Plays both parts: a proxy wanting `Proxy-Authorization`, and behind it a server
        // wanting `Authorization`. The hook answers both with user:pass.
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let carries = |name: &str| {
                    head.lines().any(|l| {
                        l.split_once(':').is_some_and(|(n, v)| {
                            n.eq_ignore_ascii_case(name) && v.trim() == GOOD_AUTH
                        })
                    })
                };
                let (proxy_ok, server_ok) =
                    (carries("proxy-authorization"), carries("authorization"));
                log.lock().unwrap().push((proxy_ok, server_ok));
                let response = if !proxy_ok {
                    "HTTP/1.1 407 Proxy Authentication Required\r\n\
                     Proxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                } else if !server_ok {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"site\"\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        let store = Arc::new(InMemoryCredentialStore::new());
        let (policy, _) = answering_policy(Credentials::basic("user", "pass"));
        let proxy = base.clone();
        let policy = policy
            .with_credential_store(Some(store.clone()))
            .with_proxy_for(Box::new(move |_| Some(proxy.clone())));

        let (meta, _) = super::fetch_response_complete(
            client(),
            base.join("x").unwrap(),
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(
            *sends.lock().unwrap(),
            vec![(false, false), (true, false), (true, true)],
            "(proxy credentials, server credentials) per send"
        );
        let space = |target, realm: &str| ProtectionSpace {
            target,
            scheme: AuthScheme::Basic,
            origin: Some(base.origin().ascii_serialization()),
            realm: realm.into(),
        };
        assert!(store
            .credentials_for(&space(AuthTarget::Proxy, "corp"))
            .is_some());
        assert!(store
            .credentials_for(&space(AuthTarget::Server, "site"))
            .is_some());
    }

    /// RFC 7617 §2.2 and Fetch's authentication entry: once a `Basic` password was accepted at
    /// `/area/page`, a request below `/area/` sends it with the first send, so it costs one
    /// request instead of two. A path outside that directory still has to be challenged first.
    #[tokio::test(flavor = "current_thread")]
    async fn stored_basic_credentials_are_sent_upfront() {
        let protected = |body: &'static [u8]| {
            RouteConfig::require_auth(r#"Basic realm="Secure Area""#, GOOD_AUTH, body.to_vec())
        };
        let srv = TestServer::new()
            .route("/area/page", protected(b"page"))
            .route("/area/other", protected(b"other"))
            .route("/outside", protected(b"outside"))
            .start()
            .await;
        let store = Arc::new(InMemoryCredentialStore::new());
        let (policy, _) = answering_policy(Credentials::basic("user", "pass"));
        let policy = policy.with_credential_store(Some(store.clone()));
        let (meta, _) = auth_fetch(
            &srv,
            "/area/page",
            RequestInit::get(HeaderMap::new()),
            policy,
            observer(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(srv.hit_count("/area/page"), 2, "challenged, then answered");

        // No hook this time: only the store can answer.
        let stored = || NetPolicy::default().with_credential_store(Some(store.clone()));
        let (meta, _) = auth_fetch(
            &srv,
            "/area/other",
            RequestInit::get(HeaderMap::new()),
            stored(),
            observer(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(srv.hit_count("/area/other"), 1, "sent upfront");

        // Outside `/area/`: challenged first, then answered from the store as before.
        let (meta, _) = auth_fetch(
            &srv,
            "/outside",
            RequestInit::get(HeaderMap::new()),
            stored(),
            observer(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(srv.hit_count("/outside"), 2, "not sent upfront");

        // Credentials withheld by the request's mode are not sent upfront either.
        let omit = RequestInit::get(HeaderMap::new()).with_credentials(RequestCredentials::Omit);
        let (meta, _) = auth_fetch(&srv, "/area/other", omit, stored(), observer())
            .await
            .unwrap();
        assert_eq!(meta.status, 401);
    }

    /// Credentials sent upfront that draw a `401` are forgotten like any rejected answer: the
    /// retry asks the hook instead of re-sending the same stale pair from the store.
    #[tokio::test(flavor = "current_thread")]
    async fn rejected_upfront_credentials_are_forgotten() {
        let srv = TestServer::new()
            .route(
                "/area/other",
                RouteConfig::require_auth(
                    r#"Basic realm="Secure Area""#,
                    GOOD_AUTH,
                    b"other".to_vec(),
                ),
            )
            .start()
            .await;
        let space = ProtectionSpace {
            target: AuthTarget::Server,
            scheme: AuthScheme::Basic,
            origin: Some(srv.url("/").origin().ascii_serialization()),
            realm: "Secure Area".into(),
        };
        let store = Arc::new(InMemoryCredentialStore::new());
        store.store(space.clone(), Credentials::basic("user", "stale"));
        store.accepted_at(&space, &srv.url("/area/page"));
        let (policy, seen) = answering_policy(Credentials::basic("user", "pass"));
        let policy = policy.with_credential_store(Some(store.clone()));

        let (meta, _) = auth_fetch(
            &srv,
            "/area/other",
            RequestInit::get(HeaderMap::new()),
            policy,
            observer(),
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(
            srv.hit_count("/area/other"),
            2,
            "upfront, then the hook's answer"
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(
            store.credentials_for(&space),
            Some(Credentials::basic("user", "pass"))
        );
    }

    /// A `Set-Cookie` on a `401` that is answered and retried reaches the jar, as it does on a
    /// `401` that is returned.
    #[tokio::test(flavor = "current_thread")]
    async fn set_cookie_on_a_retried_challenge_reaches_the_jar() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = Url::parse(&format!("http://{}/r", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let response = if head.contains(GOOD_AUTH) {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\n\
                     Set-Cookie: sid=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        let cookies = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = cookies.clone();
        let (policy, _) = answering_policy(Credentials::basic("user", "pass"));
        let policy = NetPolicy {
            cookies: CookiePolicy {
                on_cookies: Box::new(move |_, values| {
                    sink.lock()
                        .unwrap()
                        .extend(values.iter().map(|v| v.to_string()));
                }),
                ..CookiePolicy::default()
            },
            ..policy
        };
        let (meta, _) = super::fetch_response_complete(
            client(),
            base,
            RequestInit::get(HeaderMap::new()),
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await
        .unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(*cookies.lock().unwrap(), vec!["sid=1".to_string()]);
    }
    /// `Vary: Authorization` is selected on the `Authorization` the send added, not on the
    /// caller's headers: an anonymous request does not get the variant stored for a login.
    #[tokio::test(flavor = "current_thread")]
    async fn vary_authorization_records_the_credentials_sent() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = Url::parse(&format!("http://{}/r", listener.local_addr().unwrap())).unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let response = if head.contains(GOOD_AUTH) {
                    "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nVary: Authorization\r\n\
                     Content-Length: 6\r\nConnection: close\r\n\r\nsecret"
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let send = |policy: NetPolicy| {
            super::fetch_response_complete(
                client(),
                base.clone(),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(5),
                Some(Duration::from_secs(10)),
                policy.with_cache(Some(cache.clone())),
            )
        };
        let (policy, _) = answering_policy(Credentials::basic("user", "pass"));
        let (meta, _) = send(policy).await.unwrap();
        assert_eq!(meta.status, 200);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        let (meta, _) = send(NetPolicy::default()).await.unwrap();
        assert_eq!(meta.status, 401);
        assert!(!meta.from_cache);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    /// A server that answers `/r` to `GOOD_AUTH` only, with an `ETag` and the `Cache-Control` and
    /// `Vary` in `ok`, and a conditional request with a `304` with those in `not_modified`.
    /// The first `open` requests need no login. Counts the requests it got.
    async fn varying_auth_server(
        open: usize,
        ok: (&'static str, &'static str),
        not_modified: (&'static str, &'static str),
    ) -> (Url, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = Url::parse(&format!("http://{}/r", listener.local_addr().unwrap())).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let before = counter.fetch_add(1, Ordering::SeqCst);
                let response = if before >= open && !head.contains(GOOD_AUTH) {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if head.to_ascii_lowercase().contains("if-none-match") {
                    let (cache_control, vary) = not_modified;
                    format!(
                        "HTTP/1.1 304 Not Modified\r\nETag: \"1\"\r\n\
                         Cache-Control: {cache_control}\r\nVary: {vary}\r\n\
                         Connection: close\r\n\r\n"
                    )
                } else {
                    let (cache_control, vary) = ok;
                    format!(
                        "HTTP/1.1 200 OK\r\nETag: \"1\"\r\nCache-Control: {cache_control}\r\n\
                         Vary: {vary}\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret"
                    )
                };
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (url, hits)
    }

    /// A store that sends `user` and `password` upfront to `/r` of [`varying_auth_server`] at
    /// `url`, which takes `pass`.
    fn upfront_store(url: &Url, password: &str) -> Arc<InMemoryCredentialStore> {
        let store = Arc::new(InMemoryCredentialStore::new());
        let space = ProtectionSpace {
            target: AuthTarget::Server,
            scheme: AuthScheme::Basic,
            origin: Some(url.origin().ascii_serialization()),
            realm: "r".into(),
        };
        store.store(space.clone(), Credentials::basic("user", password));
        store.accepted_at(&space, url);
        store
    }

    /// Who sends the `Authorization`.
    #[derive(Debug, Clone, Copy)]
    enum Sender {
        Caller,
        Upfront,
        Challenged,
        Nobody,
        /// The fetcher upfront, with a password the server refuses.
        WrongUpfront,
        /// The caller, with a value the server refuses.
        WrongCaller,
        /// As `WrongCaller`, and the fetcher answers the `401`.
        Replaced,
    }

    async fn fetch_as(
        sender: Sender,
        url: &Url,
        cache: &Arc<crate::net::cache::InMemoryHttpCache>,
        cache_mode: CacheMode,
    ) -> FetchResultMeta {
        let (challenged, _) = answering_policy(Credentials::basic("user", "pass"));
        let policy = match sender {
            Sender::Upfront => {
                NetPolicy::default().with_credential_store(Some(upfront_store(url, "pass")))
            }
            Sender::WrongUpfront => {
                NetPolicy::default().with_credential_store(Some(upfront_store(url, "wrong")))
            }
            Sender::Challenged | Sender::Replaced => challenged,
            Sender::Caller | Sender::Nobody | Sender::WrongCaller => NetPolicy::default(),
        };
        let authorization = match sender {
            Sender::Caller => Some(GOOD_AUTH),
            Sender::WrongCaller | Sender::Replaced => Some("Basic YmFkOmJhZA=="),
            _ => None,
        };
        let mut headers = HeaderMap::new();
        if let Some(value) = authorization {
            headers.insert(header::AUTHORIZATION, value.parse().unwrap());
        }
        super::fetch_response_complete(
            client(),
            url.clone(),
            RequestInit {
                cache_mode,
                ..RequestInit::get(headers)
            },
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy.with_cache(Some(cache.clone())),
        )
        .await
        .unwrap()
        .0
    }

    /// The cache compares `Vary: Authorization` with the credentials the fetcher sends upfront,
    /// not with the caller's headers alone.
    #[tokio::test(flavor = "current_thread")]
    async fn a_response_varying_on_authorization_is_reused_for_upfront_credentials() {
        use std::sync::atomic::Ordering;
        let varying = ("max-age=60", "Authorization");
        for first in [Sender::Caller, Sender::Upfront, Sender::Challenged] {
            let (url, hits) = varying_auth_server(0, varying, varying).await;
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            let meta = fetch_as(first, &url, &cache, CacheMode::Default).await;
            assert_eq!((meta.status, meta.from_cache), (200, false), "{first:?}");
            let sent = hits.load(Ordering::SeqCst);
            for then in [Sender::Caller, Sender::Upfront] {
                for mode in [CacheMode::Default, CacheMode::OnlyIfCached] {
                    let meta = fetch_as(then, &url, &cache, mode).await;
                    assert_eq!(meta.status, 200);
                    assert!(meta.from_cache, "{first:?}, then {then:?} {mode:?}");
                }
            }
            assert_eq!(hits.load(Ordering::SeqCst), sent, "{first:?}");
            for then in [Sender::Nobody, Sender::WrongUpfront] {
                for mode in [CacheMode::Default, CacheMode::ForceCache] {
                    // The 401 of the one before is not stored, and dropped it.
                    fetch_as(first, &url, &cache, CacheMode::Default).await;
                    assert_eq!(cache.len(), 1);
                    let meta = fetch_as(then, &url, &cache, mode).await;
                    let got = (meta.status, meta.from_cache);
                    assert_eq!(got, (401, false), "{first:?}, then {then:?} {mode:?}");
                }
            }
        }
    }

    /// A response that varies on `Authorization` is stored for upfront credentials and for none
    /// apart, and each request gets its own back.
    #[tokio::test(flavor = "current_thread")]
    async fn responses_with_and_without_upfront_credentials_are_each_reused() {
        let options = CacheRouteOptions::max_age(60, b"v1".to_vec()).with_vary("authorization");
        let srv = TestServer::new()
            .route("/r", RouteConfig::Cacheable(options))
            .start()
            .await;
        let url = srv.url("/r");
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        for from_cache in [false, true] {
            for sender in [Sender::Nobody, Sender::Upfront] {
                let meta = fetch_as(sender, &url, &cache, CacheMode::Default).await;
                assert_eq!(meta.from_cache, from_cache, "{sender:?}");
            }
        }
        assert_eq!(srv.hit_count("/r"), 2);
    }

    /// A stale response that varies on `Authorization` is revalidated with upfront credentials,
    /// not fetched again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stale_response_varying_on_authorization_is_revalidated_with_upfront_credentials() {
        let varying = ("max-age=0", "Authorization");
        let (url, _) = varying_auth_server(0, varying, varying).await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        for expected in [false, true, true] {
            let meta = fetch_as(Sender::Upfront, &url, &cache, CacheMode::Default).await;
            assert_eq!((meta.status, meta.from_cache), (200, expected));
        }
    }

    /// A cache with a response that a `304` to `sender` gave its `Vary: Authorization`, and the
    /// server it came from.
    async fn refreshed_by_304(
        sender: Sender,
    ) -> (
        Url,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<crate::net::cache::InMemoryHttpCache>,
    ) {
        let (url, hits) =
            varying_auth_server(0, ("max-age=0", "Accept"), ("max-age=60", "Authorization")).await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        if matches!(sender, Sender::Challenged) {
            // Stored before the server asked for a login: the `401` answers its revalidation.
            let mut headers = HeaderMap::new();
            headers.insert(header::ETAG, "\"1\"".parse().unwrap());
            headers.insert(header::CACHE_CONTROL, "max-age=0".parse().unwrap());
            let now = time::OffsetDateTime::now_utc();
            let entry = crate::net::cache::entry_from_response(
                200,
                &headers,
                &HeaderMap::new(),
                Bytes::from_static(b"secret"),
                false,
                now,
                now,
            );
            let key = crate::net::cache::CacheKey::new(&Method::GET, &url);
            cache.put(key, Arc::new(entry));
        } else {
            fetch_as(sender, &url, &cache, CacheMode::Default).await;
        }
        let meta = fetch_as(sender, &url, &cache, CacheMode::Default).await;
        assert_eq!((meta.status, meta.from_cache), (200, true), "{sender:?}");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        (url, hits, cache)
    }

    /// Credentials that replaced the caller's own after a `401` are the ones a `304` records.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_records_the_credentials_that_replaced_the_callers() {
        // Stored for the caller's value before the server refuses it.
        let (url, hits) =
            varying_auth_server(1, ("max-age=0", "Accept"), ("max-age=60", "Authorization")).await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        for (sender, from_cache, sent) in [
            (Sender::WrongCaller, false, 1),
            (Sender::Replaced, true, 3),
            (Sender::Caller, true, 3),
        ] {
            let meta = fetch_as(sender, &url, &cache, CacheMode::Default).await;
            assert_eq!(
                (meta.status, meta.from_cache),
                (200, from_cache),
                "{sender:?}"
            );
            let hits = hits.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(hits, sent, "{sender:?}");
        }
        let meta = fetch_as(Sender::WrongCaller, &url, &cache, CacheMode::Default).await;
        assert_eq!((meta.status, meta.from_cache), (401, false));
    }

    /// A response a `304` gave `Vary: Authorization` is served to the credentials it was sent
    /// for, whether the caller or the fetcher adds them.
    #[tokio::test(flavor = "current_thread")]
    async fn a_response_a_304_made_vary_is_reused_for_the_same_credentials() {
        for first in [Sender::Caller, Sender::Upfront, Sender::Challenged] {
            let (url, hits, cache) = refreshed_by_304(first).await;
            for then in [Sender::Upfront, Sender::Caller] {
                let meta = fetch_as(then, &url, &cache, CacheMode::Default).await;
                assert_eq!((meta.status, meta.from_cache), (200, true));
                let sent = hits.load(std::sync::atomic::Ordering::SeqCst);
                assert_eq!(sent, 2, "{first:?}, then {then:?}");
            }
            for then in [Sender::Nobody, Sender::WrongUpfront] {
                let meta = fetch_as(then, &url, &cache, CacheMode::Default).await;
                let got = (meta.status, meta.from_cache);
                assert_eq!(got, (401, false), "{first:?}, then {then:?}");
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_basic_challenge_is_answered_and_the_hop_retried() {
        let srv = auth_server().await;
        let rec = Arc::new(RecordingObserver::new());
        let (policy, seen) = answering_policy(Credentials::basic("user", "pass"));

        let (meta, body) = auth_fetch(
            &srv,
            "/protected",
            RequestInit::get(HeaderMap::new()),
            policy,
            rec.clone(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"secret");
        // The 401 and the authenticated retry.
        assert_eq!(srv.hit_count("/protected"), 2);

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].scheme, AuthScheme::Basic);
        assert_eq!(seen[0].realm.as_deref(), Some("Secure Area"));
        assert_eq!(seen[0].target, AuthTarget::Server);
        assert_eq!(seen[0].attempt, 0);

        let events = rec.auth_required();
        assert_eq!(events.len(), 1);
        assert!(events[0].1, "the challenge was answered");
        assert_eq!(events[0].0.len(), 1);
    }

    /// Without credentials the 401 itself is the response.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unanswered_challenge_is_returned_to_the_caller() {
        let srv = auth_server().await;
        let rec = Arc::new(RecordingObserver::new());

        let (meta, _) = auth_fetch(
            &srv,
            "/protected",
            RequestInit::get(HeaderMap::new()),
            NetPolicy::default(),
            rec.clone(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 401);
        assert_eq!(srv.hit_count("/protected"), 1);

        // The challenge still reaches the observer, so an embedder that can only answer
        // asynchronously can prompt and re-submit.
        let events = rec.auth_required();
        assert_eq!(events.len(), 1);
        assert!(!events[0].1);
        assert_eq!(events[0].0[0].realm.as_deref(), Some("Secure Area"));
    }

    /// Credentials the hook supplied are remembered once they work, so the second request answers
    /// the challenge without asking again.
    #[tokio::test(flavor = "current_thread")]
    async fn accepted_credentials_are_remembered_in_the_store() {
        let srv = auth_server().await;
        let store = Arc::new(InMemoryCredentialStore::new());

        for expected_calls in [1, 1] {
            let (policy, seen) = answering_policy(Credentials::basic("user", "pass"));
            let policy = policy.with_credential_store(Some(store.clone()));
            let (meta, _) = auth_fetch(
                &srv,
                "/protected",
                RequestInit::get(HeaderMap::new()),
                policy,
                observer(),
            )
            .await
            .unwrap();
            assert_eq!(meta.status, 200);
            // The hook answers the first request; the second is served from the store, which is
            // why each fresh hook here sees at most one call.
            assert!(seen.lock().unwrap().len() <= expected_calls);
        }

        assert_eq!(store.len(), 1);
        let space = ProtectionSpace {
            target: AuthTarget::Server,
            scheme: AuthScheme::Basic,
            origin: Some(srv.url("/protected").origin().ascii_serialization()),
            realm: "Secure Area".into(),
        };
        assert_eq!(
            store.credentials_for(&space),
            Some(Credentials::basic("user", "pass"))
        );
    }

    /// Stored credentials the server rejects are dropped, and the hook is asked for better ones.
    #[tokio::test(flavor = "current_thread")]
    async fn rejected_stored_credentials_are_forgotten_and_replaced() {
        let srv = auth_server().await;
        let space = ProtectionSpace {
            target: AuthTarget::Server,
            scheme: AuthScheme::Basic,
            origin: Some(srv.url("/protected").origin().ascii_serialization()),
            realm: "Secure Area".into(),
        };
        let store = Arc::new(InMemoryCredentialStore::new());
        store.store(space.clone(), Credentials::basic("user", "stale"));

        let (policy, seen) = answering_policy(Credentials::basic("user", "pass"));
        let policy = policy.with_credential_store(Some(store.clone()));

        let (meta, body) = auth_fetch(
            &srv,
            "/protected",
            RequestInit::get(HeaderMap::new()),
            policy,
            observer(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"secret");
        // Unauthenticated, stale password, good password.
        assert_eq!(srv.hit_count("/protected"), 3);

        // The hook was only consulted after the stored password had been rejected.
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].attempt, 1);
        assert_eq!(
            store.credentials_for(&space),
            Some(Credentials::basic("user", "pass"))
        );
    }

    /// An embedder that keeps handing back credentials the server refuses must not loop forever.
    #[tokio::test(flavor = "current_thread")]
    async fn the_retry_gives_up_after_max_attempts() {
        let srv = auth_server().await;
        let rec = Arc::new(RecordingObserver::new());
        let (policy, seen) = answering_policy(Credentials::basic("user", "wrong"));

        let (meta, _) = auth_fetch(
            &srv,
            "/protected",
            RequestInit::get(HeaderMap::new()),
            policy,
            rec.clone(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 401);
        // The unauthenticated request plus MAX_AUTH_ATTEMPTS answers to it.
        assert_eq!(srv.hit_count("/protected"), 1 + MAX_AUTH_ATTEMPTS as usize);
        assert_eq!(seen.lock().unwrap().len(), MAX_AUTH_ATTEMPTS as usize);

        let events = rec.auth_required();
        assert_eq!(events.len(), 1 + MAX_AUTH_ATTEMPTS as usize);
        assert!(
            !events.last().unwrap().1,
            "the last challenge was given up on"
        );
    }

    /// A `407` from the hop's proxy is answered with `Proxy-Authorization`; the protection
    /// space is the proxy's, not the target origin's.
    #[tokio::test(flavor = "current_thread")]
    async fn a_proxy_challenge_is_answered_with_proxy_authorization() {
        let srv = auth_server().await;
        let store = Arc::new(InMemoryCredentialStore::new());
        let (policy, seen) = answering_policy(Credentials::basic("user", "pass"));
        // the test server plays the proxy
        let proxy_url = srv.base_url();
        let proxy_origin = proxy_url.origin().ascii_serialization();
        let policy = policy
            .with_credential_store(Some(store.clone()))
            .with_proxy_for(Box::new(move |_| Some(proxy_url.clone())));

        let (meta, body) = auth_fetch(
            &srv,
            "/via-proxy",
            RequestInit::get(HeaderMap::new()),
            policy,
            observer(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"ok");
        assert_eq!(srv.hit_count("/via-proxy"), 2);
        assert_eq!(seen.lock().unwrap()[0].target, AuthTarget::Proxy);
        assert_eq!(
            store.credentials_for(&ProtectionSpace {
                target: AuthTarget::Proxy,
                scheme: AuthScheme::Basic,
                origin: Some(proxy_origin),
                realm: "corp".into(),
            }),
            Some(Credentials::basic("user", "pass"))
        );
    }

    /// A `407` on an unproxied hop comes from the origin server: returned as is, no stored
    /// credentials or hook involved.
    #[tokio::test(flavor = "current_thread")]
    async fn a_407_from_an_unproxied_hop_is_not_answered() {
        let srv = auth_server().await;
        let store = Arc::new(InMemoryCredentialStore::new());
        store.store(
            ProtectionSpace {
                target: AuthTarget::Proxy,
                scheme: AuthScheme::Basic,
                origin: None,
                realm: "corp".into(),
            },
            Credentials::basic("user", "pass"),
        );
        let (policy, seen) = answering_policy(Credentials::basic("user", "pass"));
        let policy = policy.with_credential_store(Some(store));

        let (meta, _) = auth_fetch(
            &srv,
            "/via-proxy",
            RequestInit::get(HeaderMap::new()),
            policy,
            observer(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 407);
        assert_eq!(srv.hit_count("/via-proxy"), 1, "never re-sent");
        assert!(seen.lock().unwrap().is_empty(), "the hook was not asked");
    }

    /// `RequestCredentials::Omit` means no credentials of any kind, so the challenge is not even
    /// offered to the embedder.
    #[tokio::test(flavor = "current_thread")]
    async fn a_credential_less_request_is_never_authenticated() {
        let srv = auth_server().await;
        let rec = Arc::new(RecordingObserver::new());
        let (policy, seen) = answering_policy(Credentials::basic("user", "pass"));

        let (meta, _) = auth_fetch(
            &srv,
            "/protected",
            RequestInit::get(HeaderMap::new()).with_credentials(RequestCredentials::Omit),
            policy,
            rec.clone(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 401);
        assert_eq!(srv.hit_count("/protected"), 1);
        assert!(seen.lock().unwrap().is_empty());
        // Still reported, so the caller can see why the request came back a 401.
        assert_eq!(rec.auth_required().len(), 1);
    }

    /// A preflight runs under the request's timeout and headers deadline: a server that never
    /// answers the `OPTIONS` times the request out instead of holding it forever.
    #[tokio::test(flavor = "current_thread")]
    async fn a_preflight_that_never_answers_times_out() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = Url::parse(&format!("http://{}/r", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let short = Some(Duration::from_millis(200));
        for init in [
            RequestInit::get(HeaderMap::new()).with_timeout(short),
            RequestInit::get(HeaderMap::new()).with_headers_timeout(short),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("x-custom", header::HeaderValue::from_static("1"));
            let init = RequestInit {
                headers,
                origin: Some(Url::parse("https://example.com/").unwrap().origin()),
                mode: RequestMode::Cors,
                ..init
            };
            let rec = Arc::new(RecordingObserver::new());
            let fetch = super::fetch_response_complete(
                client(),
                url.clone(),
                init,
                CancellationToken::new(),
                rec.clone(),
                None,
                Duration::from_secs(5),
                Some(Duration::from_secs(10)),
                NetPolicy::default(),
            );
            let err = tokio::time::timeout(Duration::from_secs(5), fetch)
                .await
                .expect("the preflight is not held past its deadline")
                .unwrap_err();
            assert!(
                matches!(err, NetError::Transport(ref t) if t.kind == crate::net::transport::TransportErrorKind::Timeout),
                "{err:?}"
            );
            assert_eq!(rec.cors_preflights().len(), 1);
        }
    }

    /// `Authorization` is not CORS-safelisted, so a cors-tainted chain is left alone instead of
    /// getting credentials added behind the preflight's back.
    #[tokio::test(flavor = "current_thread")]
    async fn a_cors_request_is_not_authenticated() {
        let srv = auth_server().await;
        let (policy, seen) = answering_policy(Credentials::basic("user", "pass"));

        let init = RequestInit::get(HeaderMap::new())
            .with_mixed_content(
                Some(Url::parse("http://other.test/").unwrap().origin()),
                MixedContentPolicy::Allow,
            )
            .with_fetch_metadata(RequestDestination::Empty, RequestMode::NoCors, false);

        let (meta, _) = auth_fetch(&srv, "/protected", init, policy, observer())
            .await
            .unwrap();

        assert_eq!(meta.status, 401);
        assert_eq!(srv.hit_count("/protected"), 1);
        assert!(seen.lock().unwrap().is_empty());
    }

    /// The retry rebuilds the request, body included.
    #[tokio::test(flavor = "current_thread")]
    async fn a_challenged_post_is_replayed_with_its_body() {
        let srv = auth_server().await;
        let (policy, _) = answering_policy(Credentials::basic("user", "pass"));

        let (meta, body) = auth_fetch(
            &srv,
            "/protected",
            RequestInit::post(HeaderMap::new(), Bytes::from_static(b"payload")),
            policy,
            observer(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"secret");
        assert_eq!(srv.hit_count("/protected"), 2);
    }

    /// A `Raw` answer is used but not remembered; the hook recomputes it for the next challenge.
    #[tokio::test(flavor = "current_thread")]
    async fn a_computed_answer_is_used_but_not_stored() {
        let srv = auth_server().await;
        let store = Arc::new(InMemoryCredentialStore::new());
        let (policy, seen) = answering_policy(Credentials::Raw(GOOD_AUTH.into()));
        let policy = policy.with_credential_store(Some(store.clone()));

        let (meta, body) = auth_fetch(
            &srv,
            "/protected",
            RequestInit::get(HeaderMap::new()),
            policy,
            observer(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"secret");
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(store.is_empty(), "a computed answer is not replayable");
    }

    /// A non-ASCII `Raw` answer is sent as UTF-8, to a server and to a proxy.
    #[tokio::test(flavor = "current_thread")]
    async fn a_non_ascii_raw_answer_is_sent() {
        const TOKEN: &str = "Bearer t\u{f6}ken";
        let srv = TestServer::new()
            .route("/s", RouteConfig::require_auth("Bearer", TOKEN, "ok"))
            .route("/p", RouteConfig::require_proxy_auth("Bearer", TOKEN, "ok"))
            .start()
            .await;
        for path in ["/s", "/p"] {
            let (mut policy, seen) = answering_policy(Credentials::Raw(TOKEN.into()));
            if path == "/p" {
                let proxy = srv.base_url();
                policy = policy.with_proxy_for(Box::new(move |_| Some(proxy.clone())));
            }
            let rec = Arc::new(crate::net::test_support::RecordingObserver::new());
            let init = RequestInit::get(HeaderMap::new());
            let (meta, _) = auth_fetch(&srv, path, init, policy, rec.clone())
                .await
                .unwrap();
            assert_eq!(meta.status, 200, "{path}");
            assert_eq!(seen.lock().unwrap().len(), 1, "{path}");
            let events = rec.debug_events().concat();
            assert!(events.contains("Sensitive"), "{path}: {events}");
            assert!(!events.contains("Bearer t"), "{path}: {events}");
        }
    }

    /// Credentials that cannot become a header value are not an answer, so the next challenge
    /// gets a turn: here the `Basic` one the server also offered.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unusable_answer_falls_through_to_the_next_challenge() {
        let srv = TestServer::new()
            .route(
                "/protected",
                RouteConfig::require_auth(
                    r#"Digest realm="d", nonce="n", Basic realm="Secure Area""#,
                    GOOD_AUTH,
                    b"secret".to_vec(),
                ),
            )
            .start()
            .await;

        let seen: Arc<Mutex<Vec<AuthChallenge>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let policy = NetPolicy::default().with_auth_challenge_fn(Box::new(move |challenge| {
            sink.lock().unwrap().push(challenge.clone());
            match challenge.scheme {
                // A colon in the user-id makes these unrepresentable.
                AuthScheme::Digest => Some(Credentials::basic("bad:name", "x")),
                _ => Some(Credentials::basic("user", "pass")),
            }
        }));

        let (meta, body) = auth_fetch(
            &srv,
            "/protected",
            RequestInit::get(HeaderMap::new()),
            policy,
            observer(),
        )
        .await
        .unwrap();

        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"secret");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "both challenges were offered");
        assert_eq!(seen[0].scheme, AuthScheme::Digest);
        assert_eq!(seen[1].scheme, AuthScheme::Basic);
    }

    /// A policy with a fresh in-memory cache, plus the cache itself.
    fn caching_policy() -> (NetPolicy, Arc<crate::net::cache::InMemoryHttpCache>) {
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        (NetPolicy::default().with_cache(Some(cache.clone())), cache)
    }

    /// A policy that knows the test client connects straight to the host.
    fn direct() -> NetPolicy {
        NetPolicy::default().with_proxied(Box::new(|_| false))
    }

    /// A response from the cache carries an `Age` the cache generated (RFC 9111 §4): here the
    /// fifty seconds its `Date` already put on it, not the `Age: 7` it arrived with.
    #[tokio::test(flavor = "current_thread")]
    async fn a_cache_hit_carries_a_generated_age() {
        let date = (time::OffsetDateTime::now_utc() - time::Duration::seconds(50))
            .format(time::macros::format_description!(
                "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
            ))
            .unwrap();
        let srv = TestServer::new()
            .route(
                "/aged",
                RouteConfig::Cacheable(CacheRouteOptions {
                    extra_headers: vec![("date".into(), date), ("age".into(), "7".into())],
                    ..CacheRouteOptions::max_age(600, b"x".to_vec())
                }),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();
        let _ = cache_fetch(&srv, "/aged", RequestInit::default(), policy, observer()).await;
        let (meta, _) = cache_fetch(
            &srv,
            "/aged",
            RequestInit::default(),
            NetPolicy::default().with_cache(Some(cache)),
            observer(),
        )
        .await;
        assert!(meta.from_cache);
        let age: i64 = meta.headers[header::AGE].to_str().unwrap().parse().unwrap();
        assert!((50..60).contains(&age), "Age: {age}");
        assert_eq!(meta.headers.get_all(header::AGE).iter().count(), 1);
    }

    /// A stored `HEAD` response reports the `Content-Length` it declared, as it did when it came
    /// off the wire, not the length of the body it never had.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stored_head_reports_its_declared_length() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = Url::parse(&format!("http://{}/r", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let response = "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\n\
                                Content-Length: 5000\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let send = || {
            let init = RequestInit {
                auto_decode: false,
                ..RequestInit::new(Method::HEAD, HeaderMap::new(), None)
            };
            super::fetch_response_complete(
                client(),
                base.clone(),
                init,
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(5),
                Some(Duration::from_secs(10)),
                NetPolicy::default().with_cache(Some(cache.clone())),
            )
        };
        let (network, _) = send().await.unwrap();
        let (stored, body) = send().await.unwrap();
        assert!(!network.from_cache && stored.from_cache);
        assert_eq!(stored.content_length, Some(5000));
        assert_eq!(stored.content_length, network.content_length);
        assert!(!stored.has_body);
        assert!(body.is_empty());
    }

    /// A `HEAD` whose `ETag` is not the stored `GET`'s drops the stored `GET` (RFC 9111 §4.3.5),
    /// so the next `GET` goes to the server.
    #[tokio::test(flavor = "current_thread")]
    async fn a_head_with_another_etag_drops_the_stored_get() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = Url::parse(&format!("http://{}/r", listener.local_addr().unwrap())).unwrap();
        let gets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = gets.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let counted = counted.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let response = if head.starts_with("HEAD ") {
                        "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Length: 4\r\n\
                         Connection: close\r\n\r\n"
                    } else {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nCache-Control: max-age=600\r\n\
                         Content-Length: 4\r\nConnection: close\r\n\r\nbody"
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let send = |method: Method| {
            super::fetch_response_complete(
                client(),
                base.clone(),
                RequestInit::new(method, HeaderMap::new(), None),
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(5),
                Some(Duration::from_secs(10)),
                NetPolicy::default().with_cache(Some(cache.clone())),
            )
        };
        send(Method::GET).await.unwrap();
        send(Method::GET).await.unwrap();
        assert_eq!(
            gets.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the second GET is a hit"
        );
        send(Method::HEAD).await.unwrap();
        send(Method::GET).await.unwrap();
        assert_eq!(
            gets.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the HEAD dropped it"
        );
    }

    /// A `Set-Cookie` on the `304` that confirms a stored response reaches the jar
    /// (RFC 6265 §3), like one on any other response.
    #[tokio::test(flavor = "current_thread")]
    async fn set_cookie_on_a_revalidation_304_reaches_the_jar() {
        let srv = TestServer::new()
            .route(
                "/session",
                RouteConfig::Cacheable(CacheRouteOptions {
                    cache_control: Some("max-age=0".into()),
                    extra_headers: vec![("set-cookie".into(), "sid=rotated".into())],
                    ..CacheRouteOptions::default().with_etag("\"v1\"")
                }),
            )
            .start()
            .await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let seen = Arc::new(std::sync::Mutex::new(0usize));
        let policy = || {
            let seen = seen.clone();
            NetPolicy {
                cookies: CookiePolicy {
                    on_cookies: Box::new(move |_, values| {
                        *seen.lock().unwrap() += values.len();
                    }),
                    ..CookiePolicy::default()
                },
                ..NetPolicy::default()
            }
            .with_cache(Some(cache.clone()))
        };
        let obs = Arc::new(RecordingObserver::new());
        let _ = cache_fetch(
            &srv,
            "/session",
            RequestInit::default(),
            policy(),
            obs.clone(),
        )
        .await;
        let (meta, _) = cache_fetch(
            &srv,
            "/session",
            RequestInit::default(),
            policy(),
            obs.clone(),
        )
        .await;
        assert!(meta.from_cache, "the second fetch is a revalidation");
        assert_eq!(*seen.lock().unwrap(), 2, "the 304's cookie reached the jar");
    }

    /// Fetch `path` through the policy, returning the metadata and body.
    async fn cache_fetch(
        srv: &crate::net::test_support::TestServerHandle,
        path: &str,
        init: RequestInit,
        policy: NetPolicy,
        observer: Arc<dyn NetObserver + Send + Sync>,
    ) -> (FetchResultMeta, Bytes) {
        super::fetch_response_complete(
            client(),
            srv.url(path),
            init,
            CancellationToken::new(),
            observer,
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await
        .unwrap()
    }

    /// Where a test's background revalidations were asked to start.
    type Revalidations = Arc<std::sync::Mutex<Vec<Revalidation>>>;

    /// A policy with `cache` and a background revalidation that records what it was asked to
    /// revalidate.
    fn swr_policy(cache: Arc<crate::net::cache::InMemoryHttpCache>) -> (NetPolicy, Revalidations) {
        let started = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = started.clone();
        let policy = NetPolicy::default()
            .with_cache(Some(cache))
            .with_background_revalidation(Box::new(move |from| {
                record.lock().unwrap().push(from);
            }));
        (policy, started)
    }

    /// A response that is stale at once and may be used stale for ten minutes.
    async fn swr_server() -> crate::net::test_support::TestServerHandle {
        TestServer::new()
            .route(
                "/swr",
                RouteConfig::Cacheable(
                    CacheRouteOptions {
                        cache_control: Some("max-age=0, stale-while-revalidate=600".into()),
                        ..CacheRouteOptions::default()
                    }
                    .counting(),
                ),
            )
            .start()
            .await
    }

    /// RFC 5861 §3, Fetch HTTP-network-or-cache fetch: a request with a client is answered from
    /// a stale entry its `stale-while-revalidate` covers, without waiting for the server, and
    /// the revalidation is started behind it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stale_response_is_served_while_it_is_revalidated() {
        let srv = swr_server().await;
        let (policy, cache) = caching_policy();
        let _ = cache_fetch(&srv, "/swr", RequestInit::default(), policy, observer()).await;

        let (policy, started) = swr_policy(cache);
        let rec = Arc::new(RecordingObserver::new());
        let init = RequestInit::default()
            .with_mixed_content(Some(srv.url("/").origin()), MixedContentPolicy::default());
        let (meta, body) = cache_fetch(&srv, "/swr", init, policy, rec.clone()).await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"hit-1");
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Stale]);
        {
            let started = started.lock().unwrap();
            assert_eq!(started.len(), 1);
            assert_eq!(started[0].url(), &srv.url("/swr"));
            assert_eq!(started[0].method(), Method::GET);
            assert_eq!(started[0].redirects, 0);
        }
        assert_eq!(
            srv.hit_count("/swr"),
            1,
            "nothing was sent for the request itself"
        );
    }

    /// Without a client (no origin), or with nothing to revalidate in the background, the
    /// stale entry is revalidated before it could be used: here it has no validators, so the
    /// response is fetched again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stale_response_is_revalidated_first_without_a_background() {
        let srv = swr_server().await;
        let (policy, cache) = caching_policy();
        let _ = cache_fetch(&srv, "/swr", RequestInit::default(), policy, observer()).await;

        let (policy, started) = swr_policy(cache.clone());
        let (meta, body) =
            cache_fetch(&srv, "/swr", RequestInit::default(), policy, observer()).await;
        assert!(!meta.from_cache, "a request without an origin");
        assert_eq!(&body[..], b"hit-2");
        assert!(started.lock().unwrap().is_empty());

        let init = RequestInit::default()
            .with_mixed_content(Some(srv.url("/").origin()), MixedContentPolicy::default());
        let policy = NetPolicy::default().with_cache(Some(cache));
        let (meta, body) = cache_fetch(&srv, "/swr", init, policy, observer()).await;
        assert!(
            !meta.from_cache,
            "a policy without a background revalidation"
        );
        assert_eq!(&body[..], b"hit-3");
    }

    /// Two revalidations share a key only from the same place in the same chain.
    #[test]
    fn a_revalidation_is_keyed_by_its_chain() {
        let at = |url_list: Vec<Url>, site| Revalidation {
            url: Url::parse("https://a.test/r").unwrap(),
            before_hsts: None,
            method: Method::GET,
            headers: HeaderMap::new(),
            url_list,
            referrer: None,
            referrer_policy: ReferrerPolicy::default(),
            site,
            origin_tainted: false,
            tainting: ResponseTainting::Basic,
            redirects: 0,
            form_submission: false,
            stored: None,
        };
        let detour = vec![Url::parse("https://b.test/").unwrap()];
        let first = at(Vec::new(), SecFetchSite::SameOrigin);
        assert_eq!(first.chain_key(), first.clone().chain_key());
        assert_ne!(
            first.chain_key(),
            at(detour.clone(), SecFetchSite::SameOrigin).chain_key()
        );
        assert_ne!(
            first.chain_key(),
            at(Vec::new(), SecFetchSite::CrossSite).chain_key()
        );
        let mut form = first.clone();
        form.form_submission = true;
        assert_ne!(first.chain_key(), form.chain_key());
    }

    /// A redirect hop's stale entry is used and revalidated behind it too, and the revalidation
    /// goes on from where the chain was (Fetch revalidates with a clone of the request): here a
    /// redirect said `Referrer-Policy: no-referrer`, so the revalidation sends no `Referer`
    /// either, as the hop would have.
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirect_hop_is_revalidated_from_where_the_chain_left_it() {
        let srv = TestServer::new()
            .route(
                "/swr",
                RouteConfig::Cacheable(
                    CacheRouteOptions {
                        cache_control: Some("max-age=0, stale-while-revalidate=600".into()),
                        ..CacheRouteOptions::default()
                    }
                    .counting(),
                ),
            )
            .route(
                "/start",
                RouteConfig::RedirectWithReferrerPolicy {
                    target: "/swr".into(),
                    policy: "no-referrer".into(),
                },
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();
        let _ = cache_fetch(&srv, "/swr", RequestInit::default(), policy, observer()).await;

        let origin = srv.url("/").origin();
        let page = srv.url("/page?secret");
        let (policy, started) = swr_policy(cache.clone());
        let init = RequestInit::default()
            .with_mixed_content(Some(origin.clone()), MixedContentPolicy::default())
            .with_referrer(Some(page.clone()), ReferrerPolicy::default());
        let (meta, body) = cache_fetch(&srv, "/start", init, policy, observer()).await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"hit-1");
        let from = started
            .lock()
            .unwrap()
            .pop()
            .expect("a revalidation was started");
        assert_eq!(from.url(), &srv.url("/swr"));
        assert_eq!(from.url_list, vec![srv.url("/start")]);
        assert_eq!(from.redirects, 1);

        let rec = Arc::new(RecordingObserver::new());
        let init = RequestInit::new(from.method().clone(), from.headers().clone(), None)
            .with_mixed_content(Some(origin), MixedContentPolicy::default())
            .with_referrer(Some(page), ReferrerPolicy::default())
            .with_cache(CacheMode::NoCache, true)
            .as_background_revalidation(from);
        // The jar is asked with the URLs before the hop, which decide `SameSite`.
        let asked = Arc::new(Mutex::new(Vec::new()));
        let record = asked.clone();
        let mut policy = NetPolicy::default().with_cache(Some(cache));
        policy.cookies.cookies_for = Box::new(move |hop| {
            record.lock().unwrap().push(hop.url_list.to_vec());
            None
        });
        let (meta, body) = cache_fetch(&srv, "/swr", init, policy, rec.clone()).await;
        assert!(!meta.from_cache);
        assert_eq!(&body[..], b"hit-2");
        let sent = rec.requests_sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, srv.url("/swr"));
        assert_eq!(sent[0].2.get(header::REFERER), None);
        assert_eq!(*asked.lock().unwrap(), vec![vec![srv.url("/start")]]);
    }

    /// The background revalidation of a hop knows whether the request began as a form submission,
    /// though the hop itself is a `GET` either way.
    #[tokio::test(flavor = "current_thread")]
    async fn a_revalidation_knows_whether_its_request_was_a_form_submission() {
        let target = swr_server().await;
        let (policy, cache) = caching_policy();
        let _ = cache_fetch(&target, "/swr", RequestInit::default(), policy, observer()).await;
        // Another origin: a `POST` invalidates what its own origin has stored at the `Location`.
        let srv = TestServer::new()
            .route(
                "/start",
                RouteConfig::redirect_absolute(target.url("/swr").as_str()),
            )
            .start()
            .await;

        for (init, form_submission) in [
            (RequestInit::get(HeaderMap::new()), false),
            (
                RequestInit::get(HeaderMap::new()).with_form_submission(true),
                true,
            ),
            (RequestInit::post(HeaderMap::new(), b"q=1".to_vec()), true),
        ] {
            let (policy, started) = swr_policy(cache.clone());
            let init = init
                .with_mixed_content(Some(srv.url("/").origin()), MixedContentPolicy::default())
                .with_fetch_metadata(RequestDestination::Document, RequestMode::Navigate, true);
            let _ = cache_fetch(&srv, "/start", init, policy, observer()).await;
            let from = started
                .lock()
                .unwrap()
                .pop()
                .expect("a revalidation was started");
            assert_eq!(from.method(), Method::GET);
            assert_eq!(from.form_submission, form_submission);
        }
    }

    /// A revalidation printed with `{:?}` does not show the values its stored response varies on.
    #[test]
    fn debug_of_a_stored_response_leaves_out_the_vary_values() {
        let mut request = HeaderMap::new();
        request.insert("cookie", "sid=secret".parse().unwrap());
        let mut response = HeaderMap::new();
        response.insert("vary", "Cookie".parse().unwrap());
        let now = time::OffsetDateTime::now_utc();
        let body = Bytes::new();
        let entry =
            crate::net::cache::entry_from_response(200, &response, &request, body, false, now, now);
        assert_eq!(entry.vary[0].1.as_deref(), Some("sid=secret"));
        let url = Url::parse("http://a.test/page").unwrap();
        let stored = StoredVariant::new(CacheKey::new(&Method::GET, &url), &entry);
        let printed = format!("{stored:?}");
        assert!(printed.contains("/page"), "{printed}");
        assert!(!printed.contains("secret"), "{printed}");
    }

    /// The background revalidation asks this cache to revalidate, not the caches on the way: no
    /// `Cache-Control: max-age=0` of the mode's own (Fetch, "prevent no-cache cache-control
    /// header modification flag"). A forced revalidation from a caller still sends it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_background_revalidation_sends_no_cache_control_of_its_own() {
        let srv = swr_server().await;
        let (policy, cache) = caching_policy();
        let _ = cache_fetch(&srv, "/swr", RequestInit::default(), policy, observer()).await;

        let sent_cache_control = |init: RequestInit| {
            let (srv, cache) = (&srv, cache.clone());
            async move {
                let rec = Arc::new(RecordingObserver::new());
                let policy = NetPolicy::default().with_cache(Some(cache));
                let _ = cache_fetch(srv, "/swr", init, policy, rec.clone()).await;
                let sent = rec.requests_sent();
                assert_eq!(sent.len(), 1);
                sent[0].2.get(header::CACHE_CONTROL).cloned()
            }
        };
        let forced = RequestInit::default().with_cache(CacheMode::NoCache, true);
        let from = Revalidation {
            url: srv.url("/swr"),
            before_hsts: None,
            method: Method::GET,
            headers: HeaderMap::new(),
            url_list: Vec::new(),
            referrer: None,
            referrer_policy: ReferrerPolicy::default(),
            site: SecFetchSite::SameOrigin,
            origin_tainted: false,
            tainting: ResponseTainting::Basic,
            redirects: 0,
            form_submission: false,
            stored: None,
        };
        assert_eq!(
            sent_cache_control(forced.as_background_revalidation(from)).await,
            None
        );
        let forced = RequestInit::default().with_cache(CacheMode::NoCache, true);
        assert_eq!(sent_cache_control(forced).await.unwrap(), "max-age=0");
    }

    /// A `304` sonar did not ask for (no revalidation of its own) goes to the caller and is not
    /// stored, even with freshness: the next fetch asks the server again instead of being
    /// answered with an empty `304` from the cache.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unsolicited_304_is_not_stored() {
        let srv = TestServer::new()
            .route(
                "/not-modified",
                RouteConfig::StatusThenOk {
                    code: 304,
                    headers: vec![("Cache-Control".into(), "max-age=60".into())],
                    failures: usize::MAX,
                    body: Vec::new(),
                },
            )
            .start()
            .await;
        let (_, cache) = caching_policy();
        for round in 1..=2 {
            let policy = NetPolicy::default().with_cache(Some(cache.clone()));
            let (meta, _) = cache_fetch(
                &srv,
                "/not-modified",
                RequestInit::default(),
                policy,
                observer(),
            )
            .await;
            assert_eq!(meta.status, 304);
            assert!(!meta.from_cache, "round {round}");
        }
        assert!(cache.is_empty());
        assert_eq!(srv.hit_count("/not-modified"), 2);
    }

    /// Fetch, HTTP-network-or-cache fetch: the cache mode tells the caches on the way too.
    /// `no-cache` sends `Cache-Control: max-age=0`; `reload` and `no-store` send
    /// `Pragma: no-cache` and `Cache-Control: no-cache`; each only when the caller set none.
    /// With or without a cache of sonar's own, since a proxy's cache is the one this is for.
    #[tokio::test(flavor = "current_thread")]
    async fn the_cache_mode_is_sent_for_the_caches_on_the_way() {
        let srv = TestServer::new()
            .route("/echo", RouteConfig::echo_request_headers())
            .start()
            .await;
        let sent = |mode: CacheMode, own: Option<(&'static str, &'static str)>| {
            let srv = &srv;
            async move {
                let mut headers = HeaderMap::new();
                if let Some((name, value)) = own {
                    headers.insert(name, header::HeaderValue::from_static(value));
                }
                let init = RequestInit::get(headers).with_cache(mode, true);
                let (_, body) =
                    cache_fetch(srv, "/echo", init, NetPolicy::default(), observer()).await;
                let lines = String::from_utf8(body.to_vec()).unwrap();
                let get = |name: &str| {
                    lines.lines().find_map(|l| {
                        let (n, v) = l.split_once(':')?;
                        n.trim()
                            .eq_ignore_ascii_case(name)
                            .then(|| v.trim().to_string())
                    })
                };
                (get("cache-control"), get("pragma"))
            }
        };
        let some = |v: &str| Some(v.to_string());

        assert_eq!(sent(CacheMode::Default, None).await, (None, None));
        assert_eq!(sent(CacheMode::ForceCache, None).await, (None, None));
        assert_eq!(
            sent(CacheMode::NoCache, None).await,
            (some("max-age=0"), None)
        );
        assert_eq!(
            sent(CacheMode::Reload, None).await,
            (some("no-cache"), some("no-cache"))
        );
        assert_eq!(
            sent(CacheMode::NoStore, None).await,
            (some("no-cache"), some("no-cache"))
        );
        // The caller's own value stands.
        assert_eq!(
            sent(CacheMode::Reload, Some(("cache-control", "max-age=5"))).await,
            (some("max-age=5"), some("no-cache"))
        );
        assert_eq!(
            sent(CacheMode::NoCache, Some(("cache-control", "no-cache"))).await,
            (some("no-cache"), None)
        );
        // A caller's own condition makes a default request a no-store one, which says so too.
        assert_eq!(
            sent(CacheMode::Default, Some(("if-none-match", "\"v1\""))).await,
            (some("no-cache"), some("no-cache"))
        );
        // A range is not a condition.
        assert_eq!(
            sent(CacheMode::Default, Some(("range", "bytes=0-9"))).await,
            (None, None)
        );
    }

    /// RFC 9111 §4.3.4: a `304` naming another strong `ETag` than the stored one does not
    /// confirm it. The stored body is not served under the new tag; the hop is asked again
    /// without conditions, and that response is the one used and stored.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_naming_another_version_refetches() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // A server that contradicts itself: its responses carry `"v1"`, but a matching
        // `If-None-Match` is answered with a `304` that names `"v2"`. Bodies count requests.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let served = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hit = served.fetch_add(1, Ordering::SeqCst) + 1;
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let response = if request.contains("\r\nif-none-match: \"v1\"") {
                    "HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nCache-Control: max-age=0\r\n\
                     Connection: close\r\n\r\n"
                        .to_string()
                } else {
                    let body = format!("hit-{hit}");
                    format!(
                        "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nCache-Control: max-age=0\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}/flip")).unwrap();
        let (_, cache) = caching_policy();
        let fetch = || {
            super::fetch_response_complete(
                client(),
                url.clone(),
                RequestInit::default(),
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(5),
                Some(Duration::from_secs(10)),
                NetPolicy::default().with_cache(Some(cache.clone())),
            )
        };

        let (_, body) = fetch().await.unwrap();
        assert_eq!(&body[..], b"hit-1");
        // Stale at once: revalidated, answered 304 with "v2", asked again without conditions.
        let (meta, body) = fetch().await.unwrap();
        assert_eq!(meta.status, 200);
        assert!(!meta.from_cache);
        assert_eq!(
            &body[..],
            b"hit-3",
            "the refetched body, not the stored one"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        assert_eq!(cache.len(), 1, "the refetched response replaced the entry");
    }

    /// A server whose responses are `body-<n>`, `n` counting requests from 1, with `"v1"` and
    /// `max-age=0`. A conditional request gets a `304` with the header lines `confirmed` gives for
    /// `n`. Returns the URL and what counts the requests.
    async fn confirming_server(
        confirmed: impl Fn(usize) -> String + Send + 'static,
    ) -> (Url, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let served = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hit = served.fetch_add(1, Ordering::SeqCst) + 1;
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let common = "ETag: \"v1\"\r\nConnection: close\r\n";
                let response = if request.contains("\r\nif-none-match:") {
                    format!(
                        "HTTP/1.1 304 Not Modified\r\n{common}{}\r\n",
                        confirmed(hit)
                    )
                } else {
                    let body = format!("body-{hit}");
                    format!(
                        "HTTP/1.1 200 OK\r\n{common}Cache-Control: max-age=0\r\n\
                         Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (url, hits)
    }

    /// Puts a response with `count` headers `x-<i>` of `len` bytes, and `"v1"`, in the cache.
    fn store_large(
        cache: &crate::net::cache::InMemoryHttpCache,
        url: &Url,
        partition: &str,
        count: usize,
        len: usize,
    ) {
        let mut headers = HeaderMap::new();
        headers.insert(header::ETAG, "\"v1\"".parse().unwrap());
        headers.insert(header::CACHE_CONTROL, "max-age=0".parse().unwrap());
        for i in 0..count {
            let name = http::HeaderName::try_from(format!("x-{i}")).unwrap();
            headers.insert(name, "v".repeat(len).parse().unwrap());
        }
        let now = time::OffsetDateTime::now_utc();
        let entry = crate::net::cache::entry_from_response(
            200,
            &headers,
            &HeaderMap::new(),
            Bytes::from_static(b"stored"),
            false,
            now,
            now,
        );
        let key = crate::net::cache::CacheKey::new(&Method::GET, url).in_partition(partition);
        cache.put(key, Arc::new(entry));
    }

    /// `count` header lines `x-<from>` and up, each with a value of `len` bytes.
    fn header_lines(from: usize, count: usize, len: usize) -> String {
        (from..from + count)
            .map(|i| format!("x-{i}: {}\r\n", "n".repeat(len)))
            .collect()
    }

    /// Each `304` adds headers of its own to the stored response, by count or by size. Once they
    /// would make it larger than an update may, the entry is dropped and the response fetched
    /// again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_cannot_grow_an_entry_without_limit() {
        // The headers stored and their size, and those each `304` brings.
        for (stored, stored_len, count, len) in [(5900, 1, 90, 1), (100, 4_400, 15, 4_000)] {
            let (url, hits) =
                confirming_server(move |hit| header_lines(hit * 10_000, count, len)).await;
            let (_, cache) = caching_policy();
            store_large(&cache, &url, "", stored, stored_len);
            let fetch = || {
                let policy = NetPolicy::default().with_cache(Some(cache.clone()));
                fetch_at(&url, RequestInit::default(), policy)
            };

            let (meta, body) = fetch().await;
            assert!(meta.from_cache);
            assert_eq!(&body[..], b"stored");
            assert!(meta.headers.len() >= stored + count);
            let grown = cache.byte_len();

            // Request 2 gets the `304` that is too much, request 3 the response again.
            let (meta, body) = fetch().await;
            assert_eq!((meta.status, meta.from_cache), (200, false));
            assert_eq!(&body[..], b"body-3");
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
            assert_eq!(cache.len(), 1);
            assert!(cache.byte_len() < grown / 10, "the charge follows");

            // The new entry is confirmed like any other.
            let (meta, body) = fetch().await;
            assert!(meta.from_cache);
            assert_eq!(&body[..], b"body-3");
        }
    }

    /// A `304` may replace all the headers of an entry as large as an updated one may be, any
    /// number of times: that does not make it larger.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_that_replaces_headers_does_not_outgrow_the_entry() {
        let (url, hits) = confirming_server(|_| header_lines(0, 90, 1)).await;
        let (_, cache) = caching_policy();
        // With `ETag`, `Cache-Control` and `Date`, 6000.
        store_large(&cache, &url, "", 5997, 1);
        let charged = cache.byte_len();
        for _ in 0..3 {
            let policy = NetPolicy::default().with_cache(Some(cache.clone()));
            let (meta, body) = fetch_at(&url, RequestInit::default(), policy).await;
            assert!(meta.from_cache);
            assert_eq!(&body[..], b"stored");
            assert_eq!(meta.headers.get("x-89").unwrap(), "n");
            assert_eq!(meta.headers.get("x-90").unwrap(), "v");
            assert_eq!(cache.byte_len(), charged);
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    /// After a `304` that brings too many headers, a request in another partition is answered too.
    /// Dropping an entry takes the URL's others along. The `304`'s cookies still reach the jar.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_that_outgrows_an_entry_leaves_every_partition_answered() {
        let (url, _) = confirming_server(|hit| {
            format!("Set-Cookie: seen={hit}\r\n{}", header_lines(10_000, 90, 1))
        })
        .await;
        let (_, cache) = caching_policy();
        store_large(&cache, &url, "a", 5990, 1);
        store_large(&cache, &url, "b", 10, 1);
        assert_eq!(cache.len(), 2);
        let cookies = Arc::new(Mutex::new(Vec::<String>::new()));
        let fetch = |jar| {
            let mut policy = jar_policy(&cache, jar, None);
            let record = cookies.clone();
            policy.cookies.on_cookies = Box::new(move |_, values| {
                record
                    .lock()
                    .unwrap()
                    .extend(values.iter().map(|v| v.to_string()))
            });
            fetch_at(&url, RequestInit::default(), policy)
        };
        let (meta, body) = fetch("a").await;
        assert!(!meta.from_cache);
        assert_eq!(&body[..], b"body-2");
        assert_eq!(*cookies.lock().unwrap(), ["seen=1"]);
        assert_eq!(cache.len(), 1);
        let (meta, body) = fetch("b").await;
        assert!(!meta.from_cache);
        assert_eq!(&body[..], b"body-3");
        assert_eq!(cache.len(), 2);
    }

    /// An entry that a `304` makes larger than the cache stores goes. The old one would answer
    /// requests without what the `304` changed. The caller gets the updated response.
    #[tokio::test(flavor = "current_thread")]
    async fn an_updated_entry_over_the_caches_limit_leaves_no_old_one() {
        let (url, _) = confirming_server(|_| header_lines(0, 1, 5000)).await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::with_limits(
            1024 * 1024,
            4096,
        ));
        store_large(&cache, &url, "", 2, 1);
        let fetch = || {
            let policy = NetPolicy::default().with_cache(Some(cache.clone()));
            fetch_at(&url, RequestInit::default(), policy)
        };
        let (meta, body) = fetch().await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"stored");
        assert_eq!(meta.headers.get("x-0").unwrap().len(), 5000);
        assert!(cache.is_empty());
        assert_eq!(cache.byte_len(), 0);
        let (meta, body) = fetch().await;
        assert!(!meta.from_cache);
        assert_eq!(&body[..], b"body-2");
    }

    /// A `304` that changes `Vary` replaces the entry it updates: a request that the new `Vary`
    /// tells apart goes to the server. With the same `Vary`, the other variants stay.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_that_changes_vary_replaces_the_entry() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // The `Vary` of the `200`, that of the `304`, what is stored after it, and whether a
        // request in another language is then answered from the cache.
        let cases = [
            ("", "Vary: Accept-Language\r\n", 1, false),
            (
                "Vary: Accept\r\n",
                "Vary: Accept, Accept-Language\r\n",
                1,
                false,
            ),
            (
                "Vary: Accept-Language\r\n",
                "Vary: Accept-Language\r\n",
                2,
                true,
            ),
            ("Vary: Accept-Language\r\n", "", 2, true),
            ("", "", 1, true),
        ];
        for (first, confirmed, stored, from_cache) in cases {
            for last_mode in [
                CacheMode::Default,
                CacheMode::ForceCache,
                CacheMode::OnlyIfCached,
            ] {
                let case = format!("{first:?} then {confirmed:?}, {last_mode:?}");
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                    .await
                    .unwrap();
                let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap()));
                let url = url.unwrap();
                tokio::spawn(async move {
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                        let common = "ETag: \"v1\"\r\nCache-Control: max-age=600\r\n\
                                      Connection: close\r\n";
                        let response = if request.contains("\r\nif-none-match:") {
                            format!("HTTP/1.1 304 Not Modified\r\n{common}{confirmed}\r\n")
                        } else {
                            format!(
                                "HTTP/1.1 200 OK\r\n{common}{first}Content-Length: 4\r\n\r\nbody"
                            )
                        };
                        let _ = stream.write_all(response.as_bytes()).await;
                    }
                });
                let (_, cache) = caching_policy();
                let fetch = |language: &'static str, mode| {
                    let mut headers = HeaderMap::new();
                    headers.insert(header::ACCEPT_LANGUAGE, language.parse().unwrap());
                    super::fetch_response_complete(
                        client(),
                        url.clone(),
                        RequestInit {
                            cache_mode: mode,
                            ..RequestInit::get(headers)
                        },
                        CancellationToken::new(),
                        observer(),
                        None,
                        Duration::from_secs(5),
                        Some(Duration::from_secs(10)),
                        NetPolicy::default().with_cache(Some(cache.clone())),
                    )
                };

                fetch("en", CacheMode::Default).await.unwrap();
                fetch("nl", CacheMode::Default).await.unwrap();
                // Asks the server, which answers with the `304`.
                fetch("nl", CacheMode::NoCache).await.unwrap();
                assert_eq!(cache.len(), stored, "{case}");
                let (meta, _) = fetch("nl", last_mode).await.unwrap();
                assert!(meta.from_cache, "{case}: the updated entry is used");
                let other = fetch("en", last_mode).await;
                if last_mode == CacheMode::OnlyIfCached && !from_cache {
                    assert!(
                        matches!(
                            &other,
                            Err(NetError::Blocked {
                                reason: BlockReason::NotCached,
                                ..
                            })
                        ),
                        "{case}: {other:?}"
                    );
                } else {
                    assert_eq!(other.unwrap().0.from_cache, from_cache, "{case}");
                }
            }
        }
    }

    /// A `304` with a `Vary` no request can match drops the entry it updates: the caller gets the
    /// confirmed response, the next request goes to the server.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_with_a_vary_nothing_matches_drops_the_entry() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for confirmed in varies_nothing_matches() {
            for first in ["", "Vary: Accept-Language\r\n"] {
                let case = format!("{first:?} then {confirmed:?}");
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                    .await
                    .unwrap();
                let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap()));
                let url = url.unwrap();
                let vary = confirmed.clone();
                tokio::spawn(async move {
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                        let common = "ETag: \"v1\"\r\nCache-Control: max-age=600\r\n\
                                      Connection: close\r\n";
                        let response = if request.contains("\r\nif-none-match:") {
                            format!("HTTP/1.1 304 Not Modified\r\n{common}Vary: {vary}\r\n\r\n")
                        } else {
                            format!(
                                "HTTP/1.1 200 OK\r\n{common}{first}Content-Length: 4\r\n\r\nbody"
                            )
                        };
                        let _ = stream.write_all(response.as_bytes()).await;
                    }
                });
                let (_, cache) = caching_policy();
                let fetch = |mode| {
                    super::fetch_response_complete(
                        client(),
                        url.clone(),
                        RequestInit {
                            cache_mode: mode,
                            ..RequestInit::get(HeaderMap::new())
                        },
                        CancellationToken::new(),
                        observer(),
                        None,
                        Duration::from_secs(5),
                        Some(Duration::from_secs(10)),
                        NetPolicy::default().with_cache(Some(cache.clone())),
                    )
                };

                fetch(CacheMode::Default).await.unwrap();
                assert_eq!(cache.len(), 1, "{case}");
                let (meta, body) = fetch(CacheMode::NoCache).await.unwrap();
                assert_eq!((meta.status, meta.from_cache), (200, true), "{case}");
                assert_eq!(&body[..], b"body", "{case}");
                assert!(cache.is_empty(), "{case}");
                let (meta, _) = fetch(CacheMode::ForceCache).await.unwrap();
                assert!(!meta.from_cache, "{case}");
            }
        }
    }

    /// A server whose first `plain` responses are `first` and later ones `then`, each a status
    /// line's end and header lines. The body is `hit-<n>`, whatever the request asks.
    async fn changing_server(plain: usize, first: &str, then: &str) -> Url {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let (first, then) = (first.to_string(), then.to_string());
        tokio::spawn(async move {
            let mut hits = 0;
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                hits += 1;
                let head = if hits <= plain { &first } else { &then };
                let body = format!("hit-{hits}");
                let response = format!(
                    "HTTP/1.1 {head}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        url
    }

    /// `*`, a name that is not a header name, and one name more than are kept.
    fn varies_nothing_matches() -> [String; 3] {
        let names: Vec<String> = (0..65).map(|i| format!("x-{i}")).collect();
        ["*".to_string(), "x@y".to_string(), names.join(",")]
    }

    /// Fetches `url` buffered, or as a stream read to its end: whether the cache answered, and
    /// the body.
    async fn fetch_either_way(
        url: &Url,
        headers: HeaderMap,
        mode: CacheMode,
        cache: &Arc<crate::net::cache::InMemoryHttpCache>,
        streamed: bool,
    ) -> (bool, String) {
        let init = RequestInit {
            cache_mode: mode,
            ..RequestInit::get(headers)
        };
        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        let (meta, body) = if streamed {
            let mut top = super::fetch_response_top(
                client(),
                url.clone(),
                init,
                CancellationToken::new(),
                observer(),
                policy,
            )
            .await
            .unwrap();
            let mut body = top.peek_buf.as_slice().to_vec();
            top.reader.read_to_end(&mut body).await.unwrap();
            (top.meta, body)
        } else {
            let (meta, body) = super::fetch_response_complete(
                client(),
                url.clone(),
                init,
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(5),
                Some(Duration::from_secs(10)),
                policy,
            )
            .await
            .unwrap();
            (meta, body.to_vec())
        };
        (meta.from_cache, String::from_utf8(body).unwrap())
    }

    /// A response that only its `Vary` keeps out of the cache takes the older entry with it: the
    /// next request goes to the server instead of getting the response from before.
    #[tokio::test(flavor = "current_thread")]
    async fn a_response_refused_for_its_vary_drops_the_older_entry() {
        let fresh = "ETag: \"v1\"\r\nCache-Control: max-age=600\r\n";
        for vary in varies_nothing_matches() {
            for status in ["200 OK", "404 Not Found"] {
                for mode in [CacheMode::NoCache, CacheMode::Reload] {
                    for streamed in [false, true] {
                        let case = format!("{status} {vary:?}, {mode:?}, streamed: {streamed}");
                        let url = changing_server(
                            1,
                            &format!("200 OK\r\n{fresh}"),
                            &format!("{status}\r\n{fresh}Vary: {vary}\r\n"),
                        )
                        .await;
                        let (_, cache) = caching_policy();
                        let fetch =
                            |mode| fetch_either_way(&url, HeaderMap::new(), mode, &cache, streamed);
                        assert_eq!(fetch(CacheMode::Default).await, (false, "hit-1".into()));
                        assert_eq!(cache.len(), 1, "{case}");
                        assert_eq!(fetch(mode).await, (false, "hit-2".into()), "{case}");
                        assert!(cache.is_empty(), "{case}");
                        let last = fetch(CacheMode::Default).await;
                        assert_eq!(last, (false, "hit-3".into()), "{case}");
                    }
                }
            }
        }
    }

    /// The older entries go for every jar and variant, as for a `304` that changes `Vary`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_response_refused_for_its_vary_drops_every_partition_and_variant() {
        let fresh = "Cache-Control: max-age=600\r\n";
        for vary in varies_nothing_matches() {
            let url = changing_server(
                3,
                &format!("200 OK\r\n{fresh}Vary: Accept-Language\r\n"),
                &format!("200 OK\r\n{fresh}Vary: {vary}\r\n"),
            )
            .await;
            let (_, cache) = caching_policy();
            let fetch = |name: header::HeaderName, value: &str, mode| {
                let headers = HeaderMap::from_iter([(name, value.parse().unwrap())]);
                fetch_either_way(&url, headers, mode, &cache, false)
            };
            fetch(header::ACCEPT_LANGUAGE, "en", CacheMode::Default).await;
            fetch(header::ACCEPT_LANGUAGE, "nl", CacheMode::Default).await;
            fetch(header::COOKIE, "sid=1", CacheMode::Default).await;
            assert_eq!(cache.len(), 3, "{vary:?}");

            fetch(header::ACCEPT_LANGUAGE, "nl", CacheMode::Reload).await;
            assert!(cache.is_empty(), "{vary:?}");
            for (name, value) in [(header::ACCEPT_LANGUAGE, "en"), (header::COOKIE, "sid=1")] {
                let (from_cache, _) = fetch(name, value, CacheMode::Default).await;
                assert!(!from_cache, "{vary:?}");
            }
        }
    }

    /// A stored redirect goes too when the one that follows it is refused for its `Vary`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirect_refused_for_its_vary_drops_the_older_one() {
        for vary in varies_nothing_matches() {
            let end = changing_server(0, "", "200 OK\r\nCache-Control: no-store\r\n").await;
            let head = format!(
                "301 Moved Permanently\r\nLocation: {end}\r\nCache-Control: max-age=600\r\n"
            );
            let url = changing_server(1, &head, &format!("{head}Vary: {vary}\r\n")).await;
            let (_, cache) = caching_policy();
            let fetch = |mode| fetch_either_way(&url, HeaderMap::new(), mode, &cache, false);
            fetch(CacheMode::Default).await;
            assert_eq!(cache.len(), 1, "{vary:?}");
            fetch(CacheMode::Reload).await;
            assert!(cache.is_empty(), "{vary:?}");
        }
    }

    /// A `NoStore` request writes nothing to the cache, so its response drops nothing either.
    #[tokio::test(flavor = "current_thread")]
    async fn a_no_store_request_keeps_the_entry_whatever_the_vary() {
        let fresh = "200 OK\r\nCache-Control: max-age=600\r\n";
        for vary in varies_nothing_matches() {
            let url = changing_server(1, fresh, &format!("{fresh}Vary: {vary}\r\n")).await;
            let (_, cache) = caching_policy();
            let fetch = |mode| fetch_either_way(&url, HeaderMap::new(), mode, &cache, false);
            fetch(CacheMode::Default).await;
            let unstored = fetch(CacheMode::NoStore).await;
            assert_eq!(unstored, (false, "hit-2".into()));
            let last = fetch(CacheMode::Default).await;
            assert_eq!(last, (true, "hit-1".into()), "{vary:?}");
        }
    }

    /// A fresh stored response answers the next fetch without a request going out.
    #[tokio::test(flavor = "current_thread")]
    async fn a_fresh_response_is_served_from_the_cache() {
        let srv = TestServer::new()
            .route(
                "/fresh",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(60, b"v1".to_vec()).counting()),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();

        let (meta, body) =
            cache_fetch(&srv, "/fresh", RequestInit::default(), policy, observer()).await;
        assert_eq!(meta.status, 200);
        assert!(!meta.from_cache);
        assert_eq!(&body[..], b"hit-1");
        assert_eq!(cache.len(), 1);

        let (policy, _) = (NetPolicy::default().with_cache(Some(cache.clone())), ());
        let rec = Arc::new(RecordingObserver::new());
        let (meta, body) =
            cache_fetch(&srv, "/fresh", RequestInit::default(), policy, rec.clone()).await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"hit-1", "the stored body, not a second request");
        assert_eq!(srv.hit_count("/fresh"), 1, "the server was not asked again");
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Hit]);
    }

    /// What one jar's cookies fetched is cached for that jar: another jar's request goes to the
    /// network, and so does one that carries no cookies at all.
    #[tokio::test(flavor = "current_thread")]
    async fn a_jars_cached_response_is_not_served_to_another_jar() {
        let srv = TestServer::new()
            .route(
                "/mine",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(60, b"v1".to_vec()).counting()),
            )
            .start()
            .await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let jar = |partition: &str| NetPolicy {
            cookies: CookiePolicy {
                cache_partition: partition.to_string(),
                ..CookiePolicy::default()
            },
            ..NetPolicy::default().with_cache(Some(cache.clone()))
        };

        let (_, body) =
            cache_fetch(&srv, "/mine", RequestInit::default(), jar("a"), observer()).await;
        assert_eq!(&body[..], b"hit-1");
        let (meta, body) =
            cache_fetch(&srv, "/mine", RequestInit::default(), jar("a"), observer()).await;
        assert!(meta.from_cache, "the same jar is served from its cache");
        assert_eq!(&body[..], b"hit-1");

        let (meta, body) =
            cache_fetch(&srv, "/mine", RequestInit::default(), jar("b"), observer()).await;
        assert!(!meta.from_cache, "another jar's response is not served");
        assert_eq!(&body[..], b"hit-2");

        let omit = RequestInit::default().with_credentials(RequestCredentials::Omit);
        let (meta, _) = cache_fetch(&srv, "/mine", omit, jar("a"), observer()).await;
        assert!(
            !meta.from_cache,
            "a request without cookies does not read a jar's entry"
        );
        assert_eq!(srv.hit_count("/mine"), 3);
    }

    /// The cookies of a jar with an empty key have a partition of their own, whatever another jar
    /// is called.
    #[tokio::test(flavor = "current_thread")]
    async fn no_jar_key_names_the_partition_of_the_empty_one() {
        for key in ["jar:", "jar:jar:", "jar"] {
            let srv = TestServer::new()
                .route(
                    "/mine",
                    RouteConfig::Cacheable(
                        CacheRouteOptions::max_age(60, b"v1".to_vec()).counting(),
                    ),
                )
                .start()
                .await;
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            for (partition, cookie, from_cache) in [
                ("", "sid=a", false),
                (key, "sid=b", false),
                ("", "sid=a", true),
                (key, "sid=b", true),
            ] {
                let policy = jar_policy(&cache, partition, Some(cookie));
                let (meta, _) =
                    cache_fetch(&srv, "/mine", RequestInit::default(), policy, observer()).await;
                assert_eq!(meta.from_cache, from_cache, "{key:?}: jar {partition:?}");
            }
        }
    }

    /// Without the jar's cookies, a hop that carries the caller's own `Authorization` or
    /// `Cookie` is cached for those values: another jar's request without them, or with
    /// others, goes to the network. The same values share the entry, and so do requests
    /// with neither.
    #[tokio::test(flavor = "current_thread")]
    async fn a_callers_credentials_partition_the_cache_without_the_jar() {
        let srv = TestServer::new()
            .route(
                "/me",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(60, b"v1".to_vec()).counting()),
            )
            .route(
                "/anon",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(60, b"v1".to_vec()).counting()),
            )
            .start()
            .await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let jar = |partition: &str| NetPolicy {
            cookies: CookiePolicy {
                cache_partition: partition.to_string(),
                ..CookiePolicy::default()
            },
            ..NetPolicy::default().with_cache(Some(cache.clone()))
        };
        let omit = |name: Option<(header::HeaderName, &str)>| {
            let mut headers = HeaderMap::new();
            if let Some((name, value)) = name {
                headers.insert(name, value.parse().unwrap());
            }
            RequestInit::get(headers).with_credentials(RequestCredentials::Omit)
        };
        let bearer = |token: &'static str| Some((header::AUTHORIZATION, token));

        let (meta, body) =
            cache_fetch(&srv, "/me", omit(bearer("Bearer a")), jar("a"), observer()).await;
        assert!(!meta.from_cache);
        assert_eq!(&body[..], b"hit-1");

        let (meta, _) = cache_fetch(&srv, "/me", omit(None), jar("b"), observer()).await;
        assert!(
            !meta.from_cache,
            "not served to a request without the token"
        );
        let (meta, _) =
            cache_fetch(&srv, "/me", omit(bearer("Bearer b")), jar("b"), observer()).await;
        assert!(
            !meta.from_cache,
            "not served to a request with another token"
        );
        let (meta, _) = cache_fetch(
            &srv,
            "/me",
            omit(Some((header::COOKIE, "sid=a"))),
            jar("b"),
            observer(),
        )
        .await;
        assert!(
            !meta.from_cache,
            "not served to a request with a cookie instead"
        );
        assert_eq!(srv.hit_count("/me"), 4);

        let (meta, body) =
            cache_fetch(&srv, "/me", omit(bearer("Bearer a")), jar("b"), observer()).await;
        assert!(meta.from_cache, "the same token is served from the cache");
        assert_eq!(&body[..], b"hit-1");
        let (meta, body) =
            cache_fetch(&srv, "/me", omit(bearer("Bearer b")), jar("a"), observer()).await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"hit-3");
        assert_eq!(srv.hit_count("/me"), 4);

        cache_fetch(&srv, "/anon", omit(None), jar("a"), observer()).await;
        let (meta, _) = cache_fetch(&srv, "/anon", omit(None), jar("b"), observer()).await;
        assert!(
            meta.from_cache,
            "a request without credentials still shares the entry"
        );
        assert_eq!(srv.hit_count("/anon"), 1);
    }

    fn auth_init(authorization: Option<&str>, credentials: RequestCredentials) -> RequestInit {
        let mut headers = HeaderMap::new();
        if let Some(value) = authorization {
            headers.insert(header::AUTHORIZATION, value.parse().unwrap());
        }
        RequestInit::get(headers).with_credentials(credentials)
    }

    /// A policy on `cache` for the jar `partition`, which holds `cookie`.
    fn jar_policy(
        cache: &Arc<crate::net::cache::InMemoryHttpCache>,
        partition: &str,
        cookie: Option<&'static str>,
    ) -> NetPolicy {
        NetPolicy {
            cookies: CookiePolicy {
                cache_partition: partition.to_string(),
                cookies_for: Box::new(move |_| cookie.map(str::to_string)),
                ..CookiePolicy::default()
            },
            ..NetPolicy::default().with_cache(Some(cache.clone()))
        }
    }

    /// The caller's own `Authorization` partitions the cache when the jar's cookies ride along
    /// as well, for a jar with a name and for one without.
    #[tokio::test(flavor = "current_thread")]
    async fn a_callers_authorization_partitions_the_cache_within_a_jar() {
        use RequestCredentials::{Include, Omit, SameOrigin};
        for jar in ["", "jar"] {
            for mode in [Include, SameOrigin] {
                let srv = TestServer::new()
                    .route(
                        "/me",
                        RouteConfig::Cacheable(
                            CacheRouteOptions::max_age(60, b"v1".to_vec()).counting(),
                        ),
                    )
                    .start()
                    .await;
                let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
                let fetch = |init| {
                    let policy = jar_policy(&cache, jar, None);
                    cache_fetch(&srv, "/me", init, policy, observer())
                };
                let (_, body) = fetch(auth_init(Some("Bearer a"), mode)).await;
                assert_eq!(&body[..], b"hit-1");
                let (meta, _) = fetch(auth_init(None, Omit)).await;
                assert!(!meta.from_cache, "{jar:?} {mode:?}: omit, no token");
                let (meta, _) = fetch(auth_init(Some("Bearer b"), mode)).await;
                assert!(!meta.from_cache, "{jar:?} {mode:?}: another token");
                let (_, body) = fetch(auth_init(None, mode)).await;
                assert_ne!(&body[..], b"hit-1", "{jar:?} {mode:?}: no token");
                assert_ne!(&body[..], b"hit-3", "{jar:?} {mode:?}: no token");
                let (meta, body) = fetch(auth_init(Some("Bearer a"), mode)).await;
                assert!(meta.from_cache, "{jar:?} {mode:?}: the same token");
                assert_eq!(&body[..], b"hit-1");
            }
        }
    }

    /// Cookies from a jar without a name do not end up in the partition of requests without
    /// credentials, and a changed cookie does not lose the jar its entries.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unnamed_jars_cached_response_is_not_served_without_its_cookies() {
        use RequestCredentials::{Include, Omit};
        let srv = TestServer::new()
            .route(
                "/me",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(60, b"v1".to_vec()).counting()),
            )
            .start()
            .await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let fetch = |mode, cookie| {
            let policy = jar_policy(&cache, "", cookie);
            cache_fetch(&srv, "/me", auth_init(None, mode), policy, observer())
        };
        fetch(Include, Some("sid=a")).await;
        let (meta, _) = fetch(Omit, Some("sid=a")).await;
        assert!(!meta.from_cache);
        let (meta, body) = fetch(Include, Some("sid=b")).await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"hit-1");

        // With an `Authorization` next to the jar's cookies, both count.
        let fetch = |mode, cookie| {
            let policy = jar_policy(&cache, "", cookie);
            let init = auth_init(Some("Bearer a"), mode);
            cache_fetch(&srv, "/me", init, policy, observer())
        };
        let (meta, body) = fetch(Include, Some("sid=a")).await;
        assert!(!meta.from_cache, "not the entry without the token");
        assert_eq!(&body[..], b"hit-3");
        let (meta, _) = fetch(Omit, Some("sid=a")).await;
        assert!(!meta.from_cache, "the token without the cookies");
        let (meta, body) = fetch(Include, Some("sid=b")).await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"hit-3");
    }

    /// A caller's own `Cookie` partitions the cache within a jar too.
    #[tokio::test(flavor = "current_thread")]
    async fn a_callers_cookie_partitions_the_cache_within_a_jar() {
        let srv = TestServer::new()
            .route(
                "/me",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(60, b"v1".to_vec()).counting()),
            )
            .start()
            .await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let fetch = |cookie: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, cookie.parse().unwrap());
            let policy = jar_policy(&cache, "jar", None);
            cache_fetch(&srv, "/me", RequestInit::get(headers), policy, observer())
        };
        fetch("sid=a").await;
        assert!(!fetch("sid=b").await.0.from_cache);
        assert!(fetch("sid=a").await.0.from_cache);
    }

    /// A server that answers `/r` to `GOOD_AUTH` only, with `cache_control` and an `ETag`, and
    /// a matching conditional request with a `304`. Counts the requests it got.
    async fn cacheable_auth_server(
        cache_control: &'static str,
    ) -> (Url, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = Url::parse(&format!("http://{}/r", listener.local_addr().unwrap())).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                counter.fetch_add(1, Ordering::SeqCst);
                let response = if !head.contains(GOOD_AUTH) {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if head.to_ascii_lowercase().contains("if-none-match") {
                    format!(
                        "HTTP/1.1 304 Not Modified\r\nETag: \"1\"\r\n\
                         Cache-Control: {cache_control}\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nETag: \"1\"\r\nCache-Control: {cache_control}\r\n\
                         Content-Length: 6\r\nConnection: close\r\n\r\nsecret"
                    )
                };
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (url, hits)
    }

    async fn fetch_at(url: &Url, init: RequestInit, policy: NetPolicy) -> (FetchResultMeta, Bytes) {
        super::fetch_response_complete(
            client(),
            url.clone(),
            init,
            CancellationToken::new(),
            observer(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await
        .unwrap()
    }

    /// A response the fetcher's own credentials bought, after a `401` or sent upfront, is not
    /// served to a request without them. One that sends them again reads it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_response_to_stored_credentials_is_cached_for_them_alone() {
        use std::sync::atomic::Ordering;
        use RequestCredentials::{Include, Omit};
        for jar in ["", "jar"] {
            let (url, hits) = cacheable_auth_server("max-age=60").await;
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            let store = Arc::new(InMemoryCredentialStore::new());
            let (answering, _) = answering_policy(Credentials::basic("user", "pass"));
            let policy = NetPolicy {
                auth: answering.auth,
                ..jar_policy(&cache, jar, None)
            }
            .with_credential_store(Some(store.clone()));
            let (meta, _) = fetch_at(&url, auth_init(None, Include), policy).await;
            assert_eq!(meta.status, 200);
            assert_eq!(hits.load(Ordering::SeqCst), 2, "challenged, then answered");

            let policy = jar_policy(&cache, jar, None).with_credential_store(Some(store.clone()));
            let (meta, body) = fetch_at(&url, auth_init(None, Include), policy).await;
            assert!(meta.from_cache, "{jar:?}: the same credentials, upfront");
            assert_eq!(&body[..], b"secret");
            assert_eq!(hits.load(Ordering::SeqCst), 2);

            for mode in [Omit, Include] {
                // The 401 of the mode before is not stored, and dropped it.
                let policy =
                    jar_policy(&cache, jar, None).with_credential_store(Some(store.clone()));
                fetch_at(&url, auth_init(None, Include), policy).await;
                assert_eq!(cache.len(), 1, "{jar:?} {mode:?}");
                let policy = jar_policy(&cache, jar, None);
                let (meta, body) = fetch_at(&url, auth_init(None, mode), policy).await;
                assert_eq!(meta.status, 401, "{jar:?} {mode:?}");
                assert!(body.is_empty());
            }

            // Stored by a request that sent them upfront.
            cache.clear();
            let store = Arc::new(InMemoryCredentialStore::new());
            let space = ProtectionSpace {
                target: AuthTarget::Server,
                scheme: AuthScheme::Basic,
                origin: Some(url.origin().ascii_serialization()),
                realm: "r".into(),
            };
            store.store(space.clone(), Credentials::basic("user", "pass"));
            store.accepted_at(&space, &url);
            let policy = jar_policy(&cache, jar, None).with_credential_store(Some(store));
            let (meta, _) = fetch_at(&url, auth_init(None, Include), policy).await;
            assert_eq!((meta.status, meta.from_cache), (200, false));
            let policy = jar_policy(&cache, jar, None);
            let (meta, _) = fetch_at(&url, auth_init(None, Omit), policy).await;
            assert_eq!(meta.status, 401, "{jar:?}: after an upfront send");
        }
    }

    /// A `304` to a request with credentials refreshes the entry for those credentials alone.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_to_credentials_refreshes_their_entry_alone() {
        use RequestCredentials::{Include, Omit};
        let (url, _) = cacheable_auth_server("max-age=0").await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        for expected in [false, true] {
            let init = auth_init(Some(GOOD_AUTH), Include);
            let (meta, body) = fetch_at(&url, init, jar_policy(&cache, "", None)).await;
            assert_eq!((meta.status, meta.from_cache), (200, expected));
            assert_eq!(&body[..], b"secret");
        }
        let init = RequestInit {
            cache_mode: CacheMode::ForceCache,
            ..auth_init(None, Omit)
        };
        let (meta, _) = fetch_at(&url, init, jar_policy(&cache, "", None)).await;
        assert_eq!(meta.status, 401);
    }

    /// A stored response is CORS-checked like a fresh one: an entry stored by a same-origin
    /// fetch carries no `Access-Control-Allow-Origin`, and a cross-origin caller must not
    /// read it from the cache when it could not read it from the network.
    #[tokio::test(flavor = "current_thread")]
    async fn a_cache_hit_is_cors_checked() {
        let srv = TestServer::new()
            .route(
                "/private",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(60, b"secret".to_vec())),
            )
            .route(
                "/public",
                RouteConfig::Cacheable(CacheRouteOptions {
                    extra_headers: vec![("Access-Control-Allow-Origin".into(), "*".into())],
                    ..CacheRouteOptions::max_age(60, b"open".to_vec())
                }),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();
        cache_fetch(&srv, "/private", RequestInit::default(), policy, observer()).await;
        let (policy, _) = (NetPolicy::default().with_cache(Some(cache.clone())), ());
        cache_fetch(&srv, "/public", RequestInit::default(), policy, observer()).await;
        assert_eq!(cache.len(), 2);

        let cors_from_other = || {
            RequestInit::get(HeaderMap::new())
                .with_mixed_content(
                    Some(Url::parse("http://other.test/").unwrap().origin()),
                    MixedContentPolicy::Allow,
                )
                .with_fetch_metadata(RequestDestination::Empty, RequestMode::Cors, false)
                .with_credentials(RequestCredentials::Omit)
        };

        let rec = Arc::new(RecordingObserver::new());
        let res = super::fetch_response_complete(
            client(),
            srv.url("/private"),
            cors_from_other(),
            CancellationToken::new(),
            rec.clone(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            NetPolicy::default().with_cache(Some(cache.clone())),
        )
        .await;
        assert!(
            matches!(
                res,
                Err(NetError::Blocked {
                    reason: BlockReason::Cors(_),
                    ..
                })
            ),
            "{res:?}"
        );
        assert_eq!(srv.hit_count("/private"), 1, "blocked, not re-fetched");

        // An entry that does allow the origin is served from the cache.
        let (meta, body) = cache_fetch(
            &srv,
            "/public",
            cors_from_other(),
            NetPolicy::default().with_cache(Some(cache.clone())),
            observer(),
        )
        .await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"open");
        assert_eq!(srv.hit_count("/public"), 1);
    }

    /// A server for revalidations at `/r`. A request without its `ETag` gets a `200` that is stale
    /// at once and has the header lines `stored`, a `301` when these have a `Location`. One with it
    /// gets a `304` that is fresh for a minute and has the lines `confirmed`, whose `ETag`, if any,
    /// takes the place of its own. A preflight allows `x-custom`, and `/to` allows every origin.
    /// Records the request heads it got.
    async fn revalidating_server(
        stored: &'static str,
        confirmed: &'static str,
    ) -> (Url, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = Url::parse(&format!("http://{}/r", listener.local_addr().unwrap())).unwrap();
        let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = heads.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let response = if head.starts_with("options") {
                    "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\n\
                     Access-Control-Allow-Headers: x-custom\r\nAccess-Control-Max-Age: 600\r\n\
                     Connection: close\r\n\r\n"
                        .to_string()
                } else if head.contains("if-none-match: \"1\"") {
                    let etag = if confirmed.contains("ETag") {
                        ""
                    } else {
                        "ETag: \"1\"\r\n"
                    };
                    format!(
                        "HTTP/1.1 304 Not Modified\r\n{etag}Cache-Control: max-age=60\r\n\
                         {confirmed}Connection: close\r\n\r\n"
                    )
                } else if head.starts_with("get /to ") {
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\
                     Content-Length: 2\r\nConnection: close\r\n\r\nto"
                        .to_string()
                } else {
                    let status = if stored.contains("Location") {
                        "301 Moved Permanently"
                    } else {
                        "200 OK"
                    };
                    format!(
                        "HTTP/1.1 {status}\r\nETag: \"1\"\r\nCache-Control: max-age=0\r\n{stored}\
                         Content-Length: 4\r\nConnection: close\r\n\r\nbody"
                    )
                };
                // Another test may look for a server that had this port before.
                if head.contains(" /r http") || head.contains(" /to http") {
                    seen.lock().unwrap().push(head);
                }
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (url, heads)
    }

    /// A `cors` request from `http://other.test` with `headers`.
    fn cors_init(headers: HeaderMap, credentials: RequestCredentials) -> RequestInit {
        RequestInit::get(headers)
            .with_mixed_content(
                Some(Url::parse("http://other.test/").unwrap().origin()),
                MixedContentPolicy::Allow,
            )
            .with_fetch_metadata(RequestDestination::Empty, RequestMode::Cors, false)
            .with_credentials(credentials)
    }

    async fn try_fetch_at(
        url: &Url,
        init: RequestInit,
        policy: NetPolicy,
        observer: Arc<RecordingObserver>,
    ) -> Result<(FetchResultMeta, Bytes), NetError> {
        super::fetch_response_complete(
            client(),
            url.clone(),
            init,
            CancellationToken::new(),
            observer,
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await
    }

    /// Fetch, HTTP-network-or-cache fetch: a `304` to a revalidation updates the stored response,
    /// and the CORS check judges that one. The `304` need not repeat the CORS headers, and the
    /// ones it has replace the stored ones. The entry is refreshed whatever the check says.
    #[tokio::test(flavor = "current_thread")]
    async fn the_cors_check_of_a_304_is_that_of_the_updated_response() {
        use crate::net::cors::CorsError::*;
        use RequestCredentials::{Include, Omit};
        const ANY: &str = "Access-Control-Allow-Origin: *\r\n";
        const THIRD: &str = "Access-Control-Allow-Origin: http://third.test\r\n";
        const OTHER: &str = "Access-Control-Allow-Origin: http://other.test\r\n";
        const WITH_CREDENTIALS: &str = "Access-Control-Allow-Origin: http://other.test\r\n\
                                        Access-Control-Allow-Credentials: true\r\n";
        for (stored, confirmed, credentials, refused) in [
            (ANY, "", Omit, None),
            (ANY, ANY, Omit, None),
            ("", ANY, Omit, None),
            (THIRD, OTHER, Omit, None),
            (WITH_CREDENTIALS, "", Include, None),
            (WITH_CREDENTIALS, OTHER, Include, None),
            ("", "", Omit, Some(MissingAllowOrigin)),
            (THIRD, "", Omit, Some(OriginMismatch)),
            (ANY, THIRD, Omit, Some(OriginMismatch)),
            (ANY, "", Include, Some(WildcardWithCredentials)),
            (
                WITH_CREDENTIALS,
                ANY,
                Include,
                Some(WildcardWithCredentials),
            ),
        ] {
            let case = format!("{stored:?} then {confirmed:?}, {credentials:?}");
            let (url, heads) = revalidating_server(stored, confirmed).await;
            let (policy, cache) = caching_policy();
            // Stored by a request without an origin, which has no CORS check.
            fetch_at(&url, RequestInit::default(), policy).await;

            // Revalidated, and then answered from the refreshed entry.
            for outcome in [CacheOutcome::Validated, CacheOutcome::Hit] {
                let rec = Arc::new(RecordingObserver::new());
                let policy = NetPolicy::default().with_cache(Some(cache.clone()));
                let result = try_fetch_at(
                    &url,
                    cors_init(HeaderMap::new(), credentials),
                    policy,
                    rec.clone(),
                )
                .await;
                match refused {
                    None => {
                        let (meta, body) = result.unwrap_or_else(|e| panic!("{case}: {e}"));
                        assert_eq!((meta.status, meta.from_cache), (200, true), "{case}");
                        assert_eq!(&body[..], b"body", "{case}");
                        assert_eq!(rec.cache_outcomes(), vec![outcome], "{case}");
                    }
                    Some(refused) => {
                        assert!(result.is_err(), "{case}: {result:?}");
                        let reason = Some(BlockReason::Cors(refused));
                        assert_eq!(rec.blocked_reason(), reason, "{case}");
                        assert!(rec.cache_outcomes().is_empty(), "{case}");
                    }
                }
            }
            let heads = heads.lock().unwrap();
            assert_eq!(heads.len(), 2, "{case}: not refreshed, {heads:?}");
        }
    }

    /// A `304` without CORS headers that names another version than the stored one is no answer:
    /// the hop is asked again, and that response is checked.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_for_another_version_is_not_cors_checked() {
        for (stored, allowed) in [("Access-Control-Allow-Origin: *\r\n", true), ("", false)] {
            let (url, heads) = revalidating_server(stored, "ETag: \"2\"\r\n").await;
            let (policy, cache) = caching_policy();
            fetch_at(&url, RequestInit::default(), policy).await;
            let result = try_fetch_at(
                &url,
                cors_init(HeaderMap::new(), RequestCredentials::Omit),
                NetPolicy::default().with_cache(Some(cache)),
                Arc::new(RecordingObserver::new()),
            )
            .await;
            assert_eq!(result.is_ok(), allowed, "{stored:?}: {result:?}");
            assert_eq!(heads.lock().unwrap().len(), 3, "{stored:?}: asked again");
        }
    }

    /// A `304` that answers no revalidation is the response itself, and is checked as one.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unsolicited_304_is_cors_checked() {
        let srv = TestServer::new()
            .route("/r", RouteConfig::status(304, b""))
            .start()
            .await;
        let result = try_fetch_at(
            &srv.url("/r"),
            cors_init(HeaderMap::new(), RequestCredentials::Omit),
            caching_policy().0,
            Arc::new(RecordingObserver::new()),
        )
        .await;
        let blocked = matches!(
            result,
            Err(NetError::Blocked {
                reason: BlockReason::Cors(_),
                ..
            })
        );
        assert!(blocked, "{result:?}");
    }

    /// The same for a stored redirect: its `304` needs no CORS headers, and it is followed.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stored_redirect_confirmed_without_cors_headers_is_followed() {
        let (url, _) =
            revalidating_server("Location: /to\r\nAccess-Control-Allow-Origin: *\r\n", "").await;
        let (policy, cache) = caching_policy();
        fetch_at(&url, RequestInit::default(), policy).await;
        let (meta, body) = try_fetch_at(
            &url,
            cors_init(HeaderMap::new(), RequestCredentials::Omit),
            NetPolicy::default().with_cache(Some(cache)),
            Arc::new(RecordingObserver::new()),
        )
        .await
        .unwrap();
        assert_eq!(meta.final_url.path(), "/to");
        assert_eq!(&body[..], b"to");
    }

    /// A background revalidation of a `cors` request refreshes the entry too, so the next request
    /// is not answered stale again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_background_revalidation_needs_no_cors_headers_on_the_304() {
        let stored = "Cache-Control: stale-while-revalidate=600\r\n\
                      Access-Control-Allow-Origin: *\r\n";
        let (url, heads) = revalidating_server(stored, "").await;
        let (policy, cache) = caching_policy();
        fetch_at(&url, RequestInit::default(), policy).await;

        let init = || cors_init(HeaderMap::new(), RequestCredentials::Omit);
        let (policy, started) = swr_policy(cache.clone());
        let rec = Arc::new(RecordingObserver::new());
        let result = try_fetch_at(&url, init(), policy, rec.clone()).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Stale]);
        let from = started.lock().unwrap().pop().expect("a revalidation");

        let revalidation = init()
            .with_cache(CacheMode::NoCache, true)
            .as_background_revalidation(from);
        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        let rec = Arc::new(RecordingObserver::new());
        let result = try_fetch_at(&url, revalidation, policy, rec.clone()).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Validated]);

        let (policy, started) = swr_policy(cache);
        let rec = Arc::new(RecordingObserver::new());
        let result = try_fetch_at(&url, init(), policy, rec.clone()).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Hit]);
        assert!(started.lock().unwrap().is_empty());
        assert_eq!(heads.lock().unwrap().len(), 2);
    }

    /// A preflight's grant is kept when the response a `304` confirmed passes the CORS check, and
    /// not when it fails.
    #[tokio::test(flavor = "current_thread")]
    async fn a_304_keeps_the_preflight_grant_if_the_updated_response_passes() {
        for (stored, preflights) in [("Access-Control-Allow-Origin: *\r\n", 1), ("", 2)] {
            let (url, heads) = revalidating_server(stored, "").await;
            let (policy, cache) = caching_policy();
            fetch_at(&url, RequestInit::default(), policy).await;
            let grants = Arc::new(crate::net::cors::InMemoryPreflightCache::new());
            for _ in 0..2 {
                let mut headers = HeaderMap::new();
                headers.insert("x-custom", "1".parse().unwrap());
                let policy = NetPolicy::default()
                    .with_cache(Some(cache.clone()))
                    .with_cors_preflight_cache(grants.clone());
                let _ = try_fetch_at(
                    &url,
                    cors_init(headers, RequestCredentials::Omit),
                    policy,
                    Arc::new(RecordingObserver::new()),
                )
                .await;
            }
            let heads = heads.lock().unwrap();
            let sent = heads.iter().filter(|h| h.starts_with("options")).count();
            assert_eq!(sent, preflights, "{stored:?}");
        }
    }

    /// A stale entry is revalidated, and a `304` reuses the stored body.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stale_response_is_revalidated_and_a_304_reuses_the_body() {
        let srv = TestServer::new()
            .route(
                "/stale",
                RouteConfig::Cacheable(
                    CacheRouteOptions::max_age(0, b"original".to_vec()).with_etag("\"v1\""),
                ),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();

        let (_, body) =
            cache_fetch(&srv, "/stale", RequestInit::default(), policy, observer()).await;
        assert_eq!(&body[..], b"original");
        assert_eq!(cache.len(), 1);

        let rec = Arc::new(RecordingObserver::new());
        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        let (meta, body) =
            cache_fetch(&srv, "/stale", RequestInit::default(), policy, rec.clone()).await;

        // The server was asked, answered 304, and the stored body came back.
        assert_eq!(srv.hit_count("/stale"), 2);
        assert_eq!(meta.status, 200, "the 304 is not what the caller sees");
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"original");
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Validated]);
    }

    /// A response reports the peer it was read from, and a cache hit the peer its entry was
    /// stored from, so the address cannot be answered afresh by DNS when the entry is used.
    #[tokio::test(flavor = "current_thread")]
    async fn the_peer_address_is_reported_and_kept_with_the_cache_entry() {
        let srv = TestServer::new()
            .route(
                "/fresh",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(60, b"v1".to_vec())),
            )
            .route(
                "/stale",
                RouteConfig::Cacheable(
                    CacheRouteOptions::max_age(0, b"original".to_vec()).with_etag("\"v1\""),
                ),
            )
            .start()
            .await;
        let peer = Some(srv.socket_addr());
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());

        let policy = direct().with_cache(Some(cache.clone()));
        let (meta, _) =
            cache_fetch(&srv, "/fresh", RequestInit::default(), policy, observer()).await;
        assert!(!meta.from_cache);
        assert_eq!(meta.peer_addr, peer);

        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        let (meta, _) =
            cache_fetch(&srv, "/fresh", RequestInit::default(), policy, observer()).await;
        assert!(meta.from_cache);
        assert_eq!(meta.peer_addr, peer);

        // Stored, then confirmed by a 304: the confirming connection's peer.
        for _ in 0..2 {
            let policy = direct().with_cache(Some(cache.clone()));
            let (meta, _) =
                cache_fetch(&srv, "/stale", RequestInit::default(), policy, observer()).await;
            assert_eq!(meta.peer_addr, peer);
        }
        assert_eq!(srv.hit_count("/stale"), 2);

        assert_eq!(FetchResultMeta::synthetic(srv.url("/x")).peer_addr, None);

        // Through a proxy the peer is the proxy, not the host: no address at all.
        let proxied = NetPolicy::default().with_proxied(Box::new(|_| true));
        let (meta, _) =
            cache_fetch(&srv, "/fresh", RequestInit::default(), proxied, observer()).await;
        assert!(!meta.from_cache);
        assert_eq!(meta.peer_addr, None);

        // A policy that cannot say whether the client was proxied reports no address either.
        let (meta, _) = cache_fetch(
            &srv,
            "/fresh",
            RequestInit::default(),
            NetPolicy::default(),
            observer(),
        )
        .await;
        assert_eq!(meta.peer_addr, None);
    }

    /// Fetches `url` with `client` through `policy`, recording every event.
    async fn connection_fetch(
        client: Arc<reqwest::Client>,
        url: Url,
        policy: NetPolicy,
    ) -> Arc<RecordingObserver> {
        let rec = Arc::new(RecordingObserver::new());
        super::fetch_response_complete(
            client,
            url,
            RequestInit::default(),
            CancellationToken::new(),
            rec.clone(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await
        .unwrap();
        rec
    }

    /// Each hop of a redirect chain reports the connection it came over, right after its
    /// headers.
    #[tokio::test(flavor = "current_thread")]
    async fn every_hop_reports_its_connection_after_its_headers() {
        let srv = TestServer::new()
            .route("/hop", RouteConfig::redirect_to("/end"))
            .route("/end", RouteConfig::ok(b"x".to_vec()))
            .start()
            .await;
        let rec = connection_fetch(client(), srv.url("/hop"), direct()).await;

        let peer = ConnectionPeer::Origin(srv.socket_addr());
        assert_eq!(
            rec.connections(),
            vec![
                (srv.url("/hop").to_string(), http::Version::HTTP_11, peer),
                (srv.url("/end").to_string(), http::Version::HTTP_11, peer),
            ]
        );
        let names = rec.event_names();
        let after_headers: Vec<&str> = names
            .iter()
            .zip(names.iter().skip(1))
            .filter(|(a, _)| *a == "ResponseHeaders")
            .map(|(_, b)| b.as_str())
            .collect();
        assert_eq!(after_headers, ["ResponseConnection", "ResponseConnection"]);
    }

    /// An HTTP/2 response reports HTTP/2, and so does a second one over the pooled connection.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn an_h2_response_reports_http2() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(socket).await else {
                        return;
                    };
                    while let Some(Ok((_, mut respond))) = conn.accept().await {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let _ = respond.send_response(resp, true);
                    }
                });
            }
        });
        let client = Arc::new(
            reqwest::Client::builder()
                .http2_prior_knowledge()
                .build()
                .unwrap(),
        );
        let url = Url::parse(&format!("http://{addr}/")).unwrap();
        let expected = vec![(
            url.to_string(),
            http::Version::HTTP_2,
            ConnectionPeer::Origin(addr),
        )];

        let rec = connection_fetch(client.clone(), url.clone(), direct()).await;
        assert_eq!(rec.connections(), expected);
        let rec = connection_fetch(client, url.clone(), direct()).await;
        assert_eq!(rec.connections(), expected);
    }

    /// Over HTTP/2 a reset leaves the requests on the old connection alone: one waiting for
    /// its response and one in the middle of its body both complete, and the next request
    /// opens a connection of its own.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test(flavor = "current_thread")]
    async fn h2_requests_on_the_old_connection_complete_after_a_reset() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel::<String>();
        let release = Arc::new(tokio::sync::watch::channel(false).0);
        let (count, rel) = (accepted.clone(), release.clone());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let (arrived_tx, release) = (arrived_tx.clone(), rel.clone());
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(socket).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let path = req.uri().path().to_string();
                        let _ = arrived_tx.send(path.clone());
                        let release = release.clone();
                        tokio::spawn(async move {
                            let released = || async {
                                let _ = release.subscribe().wait_for(|r| *r).await;
                            };
                            let resp = http::Response::builder().status(200).body(()).unwrap();
                            match path.as_str() {
                                // The head waits for the release.
                                "/head" => {
                                    released().await;
                                    let Ok(mut body) = respond.send_response(resp, false) else {
                                        return;
                                    };
                                    let _ = body.send_data(Bytes::from_static(b"ok"), true);
                                }
                                // Half the body now, the rest after the release.
                                "/body" => {
                                    let Ok(mut body) = respond.send_response(resp, false) else {
                                        return;
                                    };
                                    let _ = body.send_data(Bytes::from(vec![b'a'; 8_000]), false);
                                    released().await;
                                    let _ = body.send_data(Bytes::from(vec![b'b'; 8_000]), true);
                                }
                                _ => {
                                    let Ok(mut body) = respond.send_response(resp, false) else {
                                        return;
                                    };
                                    let _ = body.send_data(Bytes::from_static(b"ok"), true);
                                }
                            }
                        });
                    }
                });
            }
        });
        let h2_client = || {
            reqwest::Client::builder()
                .http2_prior_knowledge()
                .no_proxy()
                .build()
                .unwrap()
        };
        let slot = ClientSlot::new(ClientSet::of(h2_client()));
        let fetch = |slot: ClientSlot, path: &str, rec: Arc<RecordingObserver>| {
            let url = Url::parse(&format!("http://{addr}{path}")).unwrap();
            tokio::spawn(async move {
                super::fetch_response_complete(
                    slot,
                    url,
                    RequestInit::default(),
                    CancellationToken::new(),
                    rec,
                    None,
                    Duration::from_secs(5),
                    Some(Duration::from_secs(10)),
                    direct(),
                )
                .await
            })
        };
        let (head_rec, body_rec) = (
            Arc::new(RecordingObserver::new()),
            Arc::new(RecordingObserver::new()),
        );
        let waiting = fetch(slot.clone(), "/head", head_rec.clone());
        let reading = fetch(slot.clone(), "/body", body_rec.clone());
        let mut seen = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while seen.len() < 2 {
                match arrived.recv().await {
                    Some(path) => seen.push(path),
                    None => return,
                }
            }
        })
        .await;
        seen.sort();
        assert_eq!(seen, ["/body", "/head"]);
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        // The client has the head of `/body` and is reading its body, while `/head` still
        // waits for its head.
        let has_head = |rec: &RecordingObserver| {
            rec.event_names()
                .iter()
                .any(|name| name == "ResponseHeaders")
        };
        let reading_body = tokio::time::timeout(Duration::from_secs(3), async {
            while !has_head(&body_rec) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(reading_body.is_ok(), "{:?}", body_rec.event_names());
        assert!(!has_head(&head_rec), "{:?}", head_rec.event_names());

        slot.replace(ClientSet::of(h2_client()));
        release.send_replace(true);
        let (_, body) = waiting.await.unwrap().unwrap();
        assert_eq!(&body[..], b"ok");
        let (_, body) = reading.await.unwrap().unwrap();
        assert_eq!(body.len(), 16_000);
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        let (_, body) = fetch(slot, "/ok", Arc::new(RecordingObserver::new()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&body[..], b"ok");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    /// Through a proxy the peer is the proxy, and says so; a policy that cannot tell whether
    /// the request was proxied reports no peer.
    #[tokio::test(flavor = "current_thread")]
    async fn a_proxied_hop_reports_the_proxy() {
        // The test server plays the proxy, answering the absolute-form request itself.
        let proxy = TestServer::new()
            .default_route(RouteConfig::ok(b"x".to_vec()))
            .start()
            .await;
        let client = || {
            Arc::new(
                reqwest::Client::builder()
                    .proxy(reqwest::Proxy::http(proxy.base_url().as_str()).unwrap())
                    .build()
                    .unwrap(),
            )
        };
        let url = Url::parse("http://origin.test/page").unwrap();

        let proxied = NetPolicy::default().with_proxied(Box::new(|_| true));
        let rec = connection_fetch(client(), url.clone(), proxied).await;
        assert_eq!(
            rec.connections(),
            vec![(
                url.to_string(),
                http::Version::HTTP_11,
                ConnectionPeer::Proxy(proxy.socket_addr())
            )]
        );

        let rec = connection_fetch(client(), url.clone(), NetPolicy::default()).await;
        assert_eq!(
            rec.connections(),
            vec![(
                url.to_string(),
                http::Version::HTTP_11,
                ConnectionPeer::Unknown
            )]
        );
    }

    /// A cache hit made no connection and reports none; a `304` that confirms a stored
    /// response came over one and does.
    #[tokio::test(flavor = "current_thread")]
    async fn a_cache_hit_reports_no_connection_and_a_304_does() {
        let srv = TestServer::new()
            .route(
                "/fresh",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(60, b"v1".to_vec())),
            )
            .route(
                "/stale",
                RouteConfig::Cacheable(
                    CacheRouteOptions::max_age(0, b"original".to_vec()).with_etag("\"v1\""),
                ),
            )
            .start()
            .await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let peer = ConnectionPeer::Origin(srv.socket_addr());
        let fetch = |path: &str| {
            connection_fetch(
                client(),
                srv.url(path),
                direct().with_cache(Some(cache.clone())),
            )
        };

        assert_eq!(fetch("/fresh").await.connections().len(), 1);
        let rec = fetch("/fresh").await;
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Hit]);
        assert_eq!(rec.connections(), vec![]);

        fetch("/stale").await;
        let rec = fetch("/stale").await;
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Validated]);
        assert_eq!(
            rec.connections(),
            vec![(srv.url("/stale").to_string(), http::Version::HTTP_11, peer)]
        );
    }

    /// An https response reports its connection like a plain one.
    #[tokio::test(flavor = "current_thread")]
    async fn an_https_hop_reports_its_connection() {
        let (srv, client) =
            tls_server_and_client(vec![("/", RouteConfig::ok(b"x".to_vec()))]).await;
        let rec = connection_fetch(client, srv.url("/"), direct()).await;
        assert_eq!(
            rec.connections(),
            vec![(
                srv.url("/").to_string(),
                http::Version::HTTP_11,
                ConnectionPeer::Origin(srv.socket_addr())
            )]
        );
    }

    /// A stale entry the server cannot confirm is refetched, and the fresh response takes its
    /// place instead of piling up beside it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stale_entry_without_a_validator_is_refetched_and_replaced() {
        let srv = TestServer::new()
            .route(
                "/changing",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(0, Vec::new()).counting()),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();
        let (_, body) = cache_fetch(
            &srv,
            "/changing",
            RequestInit::default(),
            policy,
            observer(),
        )
        .await;
        assert_eq!(&body[..], b"hit-1");
        assert_eq!(cache.len(), 1);

        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        let (meta, body) = cache_fetch(
            &srv,
            "/changing",
            RequestInit::default(),
            policy,
            observer(),
        )
        .await;
        assert!(!meta.from_cache);
        assert_eq!(&body[..], b"hit-2");
        assert_eq!(srv.hit_count("/changing"), 2);
        assert_eq!(cache.len(), 1, "replaced, not piled up");
    }

    /// `no-store` keeps a response out of the cache; `Cache-Control` with nothing to go on keeps
    /// it out too.
    #[tokio::test(flavor = "current_thread")]
    async fn responses_that_may_not_be_stored_are_not_stored() {
        let srv = TestServer::new()
            .route(
                "/no-store",
                RouteConfig::Cacheable(
                    CacheRouteOptions::max_age(60, b"x".to_vec()).with_cache_control("no-store"),
                ),
            )
            .route("/plain", RouteConfig::ok(b"x"))
            .start()
            .await;
        let (policy, cache) = caching_policy();
        cache_fetch(
            &srv,
            "/no-store",
            RequestInit::default(),
            policy,
            observer(),
        )
        .await;
        assert!(cache.is_empty());

        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        cache_fetch(&srv, "/plain", RequestInit::default(), policy, observer()).await;
        assert!(
            cache.is_empty(),
            "no directives and no validator: nothing to store"
        );
    }

    /// A cacheable redirect is stored, so the next fetch skips the hop entirely.
    #[tokio::test(flavor = "current_thread")]
    async fn a_cacheable_redirect_is_stored_and_reused() {
        let target = TestServer::new()
            .route("/target", RouteConfig::ok(b"arrived"))
            .start()
            .await;
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::RedirectAbsoluteWithHeaders {
                    headers: vec![("Cache-Control".into(), "max-age=600".into())],
                    target: target.url("/target").to_string(),
                },
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();

        let (_, body) = cache_fetch(&srv, "/hop", RequestInit::default(), policy, observer()).await;
        assert_eq!(&body[..], b"arrived");
        assert_eq!(srv.hit_count("/hop"), 1);
        assert_eq!(cache.len(), 1, "the redirect itself is the entry");

        let rec = Arc::new(RecordingObserver::new());
        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        let (_, body) =
            cache_fetch(&srv, "/hop", RequestInit::default(), policy, rec.clone()).await;

        assert_eq!(&body[..], b"arrived");
        assert_eq!(srv.hit_count("/hop"), 1, "the redirect came from the cache");
        assert_eq!(
            target.hit_count("/target"),
            2,
            "the target itself is not cacheable"
        );
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Hit]);
    }

    /// An unsafe method drops what is stored for the URL it changed.
    #[tokio::test(flavor = "current_thread")]
    async fn a_post_invalidates_the_stored_response() {
        let srv = TestServer::new()
            .route(
                "/resource",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(600, b"v1".to_vec())),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();
        cache_fetch(
            &srv,
            "/resource",
            RequestInit::default(),
            policy,
            observer(),
        )
        .await;
        assert_eq!(cache.len(), 1);

        let rec = Arc::new(RecordingObserver::new());
        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        cache_fetch(
            &srv,
            "/resource",
            RequestInit::post(HeaderMap::new(), Bytes::from_static(b"update")),
            policy,
            rec.clone(),
        )
        .await;

        assert!(cache.is_empty(), "the stored response is now wrong");
        assert_eq!(rec.cache_outcomes(), vec![CacheOutcome::Invalidated]);
    }

    /// The cache modes reach past the normal rules in both directions.
    #[tokio::test(flavor = "current_thread")]
    async fn cache_modes_bypass_and_force() {
        let srv = TestServer::new()
            .route(
                "/mode",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(600, Vec::new()).counting()),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();
        let (_, body) =
            cache_fetch(&srv, "/mode", RequestInit::default(), policy, observer()).await;
        assert_eq!(&body[..], b"hit-1");

        // Reload ignores the fresh entry and stores what comes back.
        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        let (meta, body) = cache_fetch(
            &srv,
            "/mode",
            RequestInit::default().with_cache(CacheMode::Reload, true),
            policy,
            observer(),
        )
        .await;
        assert!(!meta.from_cache);
        assert_eq!(&body[..], b"hit-2");
        assert_eq!(srv.hit_count("/mode"), 2);

        // Force-cache uses the stored response even when the request would normally revalidate.
        let policy = NetPolicy::default().with_cache(Some(cache.clone()));
        let (meta, body) = cache_fetch(
            &srv,
            "/mode",
            RequestInit::default().with_cache(CacheMode::ForceCache, true),
            policy,
            observer(),
        )
        .await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"hit-2");
        assert_eq!(srv.hit_count("/mode"), 2);
    }

    /// `only-if-cached` fails rather than reaching the network.
    #[tokio::test(flavor = "current_thread")]
    async fn only_if_cached_without_an_entry_is_refused() {
        let srv = TestServer::new()
            .route("/nothing", RouteConfig::ok(b"x"))
            .start()
            .await;
        let (policy, _cache) = caching_policy();
        let rec = Arc::new(RecordingObserver::new());

        let err = super::fetch_response_complete(
            client(),
            srv.url("/nothing"),
            RequestInit::default().with_cache(CacheMode::OnlyIfCached, true),
            CancellationToken::new(),
            rec.clone(),
            None,
            Duration::from_secs(5),
            Some(Duration::from_secs(10)),
            policy,
        )
        .await;

        match err {
            Err(NetError::Blocked { reason, .. }) => assert_eq!(reason, BlockReason::NotCached),
            other => panic!("expected a NotCached block, got {other:?}"),
        }
        assert_eq!(srv.hit_count("/nothing"), 0, "nothing went out");
        assert_eq!(rec.blocked_reason(), Some(BlockReason::NotCached));
    }

    /// `Vary` keeps one entry per set of request headers the response depends on.
    #[tokio::test(flavor = "current_thread")]
    async fn vary_stores_one_entry_per_variant() {
        let srv = TestServer::new()
            .route(
                "/varies",
                RouteConfig::Cacheable(
                    CacheRouteOptions::max_age(600, Vec::new())
                        .counting()
                        .with_vary("accept-language"),
                ),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();

        let fetch = |policy: NetPolicy, language: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT_LANGUAGE, language.parse().unwrap());
            (policy, RequestInit::get(headers))
        };

        let (policy, init) = fetch(policy, "nl");
        let (_, body) = cache_fetch(&srv, "/varies", init, policy, observer()).await;
        assert_eq!(&body[..], b"hit-1");

        // A different language is a different variant, so it goes to the server.
        let (policy, init) = fetch(NetPolicy::default().with_cache(Some(cache.clone())), "en");
        let (_, body) = cache_fetch(&srv, "/varies", init, policy, observer()).await;
        assert_eq!(&body[..], b"hit-2");
        assert_eq!(cache.len(), 2);

        // The first variant is still there.
        let (policy, init) = fetch(NetPolicy::default().with_cache(Some(cache.clone())), "nl");
        let (meta, body) = cache_fetch(&srv, "/varies", init, policy, observer()).await;
        assert!(meta.from_cache);
        assert_eq!(&body[..], b"hit-1");
        assert_eq!(srv.hit_count("/varies"), 2);
    }

    /// A body past the cache's ceiling is delivered as usual, and not stored.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_over_the_ceiling_is_not_stored() {
        let big = pattern(64 * 1024);
        let srv = TestServer::new()
            .route(
                "/big",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(600, big.clone())),
            )
            .start()
            .await;
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::with_limits(
            1024 * 1024,
            1024,
        ));
        let policy = NetPolicy::default().with_cache(Some(cache.clone()));

        let (_, body) = cache_fetch(&srv, "/big", RequestInit::default(), policy, observer()).await;
        assert_eq!(&body[..], big.as_slice(), "the caller still gets it all");
        assert!(cache.is_empty());
    }

    /// The streaming path fills the cache too: the body is collected as the caller reads it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_streamed_body_is_stored_once_it_is_read_to_the_end() {
        let body = pattern(32 * 1024);
        let srv = TestServer::new()
            .route(
                "/stream",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(600, body.clone())),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();

        let ResponseTop {
            peek_buf,
            mut reader,
            ..
        } = super::fetch_response_top(
            client(),
            srv.url("/stream"),
            RequestInit::default(),
            CancellationToken::new(),
            observer(),
            policy,
        )
        .await
        .unwrap();

        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        let mut received = peek_buf.as_slice().to_vec();
        received.extend_from_slice(&rest);
        assert_eq!(received, body);

        // Stored complete, peek window included.
        let stored = cache.get(&crate::net::cache::CacheKey::new(
            &Method::GET,
            &srv.url("/stream"),
        ));
        assert_eq!(stored.len(), 1);
        assert_eq!(&stored[0].body[..], body.as_slice());
    }

    /// A stream the caller abandons mid-body leaves nothing behind.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unfinished_body_is_not_stored() {
        let body = pattern(32 * 1024);
        let srv = TestServer::new()
            .route(
                "/partial",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(600, body.clone())),
            )
            .start()
            .await;
        let (policy, cache) = caching_policy();

        let ResponseTop { mut reader, .. } = super::fetch_response_top(
            client(),
            srv.url("/partial"),
            RequestInit::default(),
            CancellationToken::new(),
            observer(),
            policy,
        )
        .await
        .unwrap();

        // Read a little and drop the reader.
        let mut scratch = vec![0u8; 128];
        let _ = reader.read(&mut scratch).await.unwrap();
        drop(reader);

        assert!(cache.is_empty(), "an incomplete body is not a cache entry");
    }

    /// `NetEvent::SecurityUpgraded` and `NetEvent::RequestModified`: one event per change, in
    /// the right place in the stream, and nothing when nothing changed.
    /// Content codings (RFC 9110 §8.4), undone by the fetch rather than the client.
    mod content_codings {
        use super::*;
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        use tokio::io::AsyncWriteExt;

        fn gz(data: &[u8]) -> Vec<u8> {
            let mut e = GzEncoder::new(Vec::new(), Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        }

        /// A server that answers every request with `200`, the header lines in `head` (each
        /// ending in `\r\n`) and `body`.
        async fn server(head: String, body: Vec<u8>) -> Url {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let url = Url::parse(&format!(
                "http://127.0.0.1:{}/",
                listener.local_addr().unwrap().port()
            ))
            .unwrap();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let mut response = format!(
                        "HTTP/1.1 200 OK\r\n{head}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    response.extend_from_slice(&body);
                    let _ = stream.write_all(&response).await;
                }
            });
            url
        }

        async fn fetch(url: Url, auto_decode: bool) -> (FetchResultMeta, Bytes) {
            let mut init = RequestInit::get(HeaderMap::new());
            init.auto_decode = auto_decode;
            super::super::fetch_response_complete(
                client(),
                url,
                init,
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(5),
                None,
                NetPolicy::default(),
            )
            .await
            .expect("fetch")
        }

        /// RFC 9110 §5.3, §8.4: codings on two field lines are one list, in the order applied.
        /// Both layers are undone, and the headers that described the coded bytes go.
        #[tokio::test(flavor = "current_thread")]
        async fn codings_on_two_lines_are_both_undone() {
            let plain = b"gzipped twice".to_vec();
            let url = server(
                "Content-Encoding: gzip\r\nContent-Encoding: gzip\r\n".into(),
                gz(&gz(&plain)),
            )
            .await;
            let (meta, body) = fetch(url, true).await;
            assert_eq!(&body[..], &plain[..]);
            assert!(!meta.headers.contains_key(header::CONTENT_ENCODING));
            assert!(!meta.headers.contains_key(header::CONTENT_LENGTH));
            assert_eq!(meta.content_length, None);
        }

        /// A few KB that expand to megabytes of empty gzip members end in an error, in the peek
        /// window and after it.
        #[tokio::test(flavor = "current_thread")]
        async fn a_body_that_decodes_to_nothing_fails() {
            let members = gz(&gz(b"").repeat((1 << 20) / 20)).repeat(4);
            for start in [0, PEEK_MAX + 1] {
                let start = gz(&gz(&vec![b'x'; start]));
                let body = gz(&[start, members.clone()].concat());
                let url = server("Content-Encoding: gzip, gzip, gzip\r\n".into(), body).await;
                let mut init = RequestInit::new(Method::GET, HeaderMap::new(), None);
                init.auto_decode = true;
                let result = super::super::fetch_response_complete(
                    client(),
                    url,
                    init,
                    CancellationToken::new(),
                    observer(),
                    None,
                    Duration::from_secs(5),
                    None,
                    NetPolicy::default(),
                )
                .await;
                assert!(
                    matches!(&result, Err(NetError::Transport(t))
                        if t.kind == crate::net::transport::TransportErrorKind::Decode),
                    "{result:?}"
                );
            }
        }

        /// The timeouts and a cancellation end a body that is in already and takes long to
        /// decode.
        #[tokio::test(flavor = "current_thread")]
        async fn a_long_decode_is_ended_by_the_timeouts_and_a_cancel() {
            let short = Duration::from_millis(200);
            let member = gz(b"x");
            // 32 MiB of members with a byte each: well within what a body may take in.
            let members = gz(&member.repeat((1 << 20) / member.len())).repeat(32);
            let url = server(
                "Content-Encoding: gzip, gzip, gzip\r\n".into(),
                gz(&members),
            )
            .await;
            for case in ["request timeout", "total body timeout", "cancel"] {
                let mut init = RequestInit::get(HeaderMap::new());
                init.auto_decode = true;
                init.timeout = (case == "request timeout").then_some(short);
                let cancel = CancellationToken::new();
                if case == "cancel" {
                    let cancel = cancel.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(short).await;
                        cancel.cancel();
                    });
                }
                let started = Instant::now();
                let result = super::super::fetch_response_complete(
                    client(),
                    url.clone(),
                    init,
                    cancel,
                    observer(),
                    None,
                    Duration::from_secs(60),
                    (case == "total body timeout").then_some(short),
                    NetPolicy::default(),
                )
                .await;
                let error = result.err();
                let expected = match case {
                    "request timeout" => matches!(&error, Some(NetError::Transport(t))
                        if t.kind == crate::net::transport::TransportErrorKind::Timeout),
                    "total body timeout" => matches!(&error, Some(NetError::Timeout(_))),
                    _ => matches!(&error, Some(NetError::Cancelled(_))),
                };
                assert!(expected, "{case}: {error:?}");
                let elapsed = started.elapsed();
                assert!(elapsed < Duration::from_secs(4), "{case}: {elapsed:?}");
            }
        }

        /// RFC 9110 §8.4.1: "All content codings are case-insensitive".
        #[tokio::test(flavor = "current_thread")]
        async fn a_coding_in_capitals_is_undone() {
            let plain = b"shouted".to_vec();
            let url = server("Content-Encoding: GZIP\r\n".into(), gz(&plain)).await;
            assert_eq!(&fetch(url, true).await.1[..], &plain[..]);
        }

        /// A caller that asked for the raw bytes gets them, with the headers describing them.
        #[tokio::test(flavor = "current_thread")]
        async fn a_raw_request_is_not_decoded() {
            let coded = gz(b"left alone");
            let url = server("Content-Encoding: gzip\r\n".into(), coded.clone()).await;
            let (meta, body) = fetch(url, false).await;
            assert_eq!(&body[..], &coded[..]);
            assert_eq!(meta.headers.get(header::CONTENT_ENCODING).unwrap(), "gzip");
            assert_eq!(meta.content_length, Some(coded.len() as u64));
        }

        async fn cached(
            url: Url,
            method: Method,
            auto_decode: bool,
            cache: &Arc<crate::net::cache::InMemoryHttpCache>,
        ) -> (FetchResultMeta, Bytes) {
            let mut init = RequestInit::new(method, HeaderMap::new(), None);
            init.auto_decode = auto_decode;
            super::super::fetch_response_complete(
                client(),
                url,
                init,
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(5),
                None,
                NetPolicy::default().with_cache(Some(cache.clone())),
            )
            .await
            .expect("fetch")
        }

        /// A coding that cannot be undone is stored as it came, header and length included, and
        /// served that way.
        #[tokio::test(flavor = "current_thread")]
        async fn a_body_left_coded_is_cached_with_its_coding() {
            let coded = b"not really zstd".to_vec();
            let url = server(
                "Cache-Control: max-age=600\r\nContent-Encoding: zstd\r\n".into(),
                coded.clone(),
            )
            .await;
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            let _ = cached(url.clone(), Method::GET, true, &cache).await;
            let (meta, body) = cached(url, Method::GET, true, &cache).await;
            assert!(meta.from_cache);
            assert_eq!(&body[..], &coded[..]);
            assert_eq!(meta.headers.get(header::CONTENT_ENCODING).unwrap(), "zstd");
            let length = coded.len().to_string();
            assert_eq!(meta.headers.get(header::CONTENT_LENGTH).unwrap(), &length);
            assert_eq!(meta.content_length, Some(coded.len() as u64));
        }

        /// A decoded body is stored and served decoded, and answers no raw request.
        #[tokio::test(flavor = "current_thread")]
        async fn a_decoded_body_is_cached_decoded() {
            let plain = b"gzipped".to_vec();
            let url = server(
                "Cache-Control: max-age=600\r\nContent-Encoding: gzip\r\n".into(),
                gz(&plain),
            )
            .await;
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            let _ = cached(url.clone(), Method::GET, true, &cache).await;
            let (meta, body) = cached(url.clone(), Method::GET, true, &cache).await;
            assert!(meta.from_cache);
            assert_eq!(&body[..], &plain[..]);
            assert!(!meta.headers.contains_key(header::CONTENT_ENCODING));
            assert!(!meta.headers.contains_key(header::CONTENT_LENGTH));
            assert!(!cached(url, Method::GET, false, &cache).await.0.from_cache);
        }

        /// A raw gzip body answers no request that wants it decoded.
        #[tokio::test(flavor = "current_thread")]
        async fn a_raw_coded_body_answers_no_decoding_request() {
            let url = server(
                "Cache-Control: max-age=600\r\nContent-Encoding: gzip\r\n".into(),
                gz(b"raw"),
            )
            .await;
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            let _ = cached(url.clone(), Method::GET, false, &cache).await;
            assert!(
                cached(url.clone(), Method::GET, false, &cache)
                    .await
                    .0
                    .from_cache
            );
            let (meta, body) = cached(url, Method::GET, true, &cache).await;
            assert!(!meta.from_cache);
            assert_eq!(&body[..], b"raw");
        }

        /// A body in no coding is the same either way, and answers both kinds of request.
        #[tokio::test(flavor = "current_thread")]
        async fn an_uncoded_body_answers_raw_and_decoding_requests() {
            let url = server("Cache-Control: max-age=600\r\n".into(), b"plain".to_vec()).await;
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            let _ = cached(url.clone(), Method::GET, true, &cache).await;
            let (meta, body) = cached(url.clone(), Method::GET, false, &cache).await;
            assert!(meta.from_cache);
            assert_eq!(&body[..], b"plain");
            assert!(cached(url, Method::GET, true, &cache).await.0.from_cache);
        }

        /// A `HEAD` has no body to decode: its response is stored with the coding it names.
        #[tokio::test(flavor = "current_thread")]
        async fn a_head_is_cached_with_its_coding() {
            let url = server(
                "Cache-Control: max-age=600\r\nContent-Encoding: gzip\r\n".into(),
                gz(b"head"),
            )
            .await;
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            let _ = cached(url.clone(), Method::HEAD, true, &cache).await;
            let (meta, _) = cached(url.clone(), Method::HEAD, true, &cache).await;
            assert!(meta.from_cache);
            assert_eq!(meta.headers.get(header::CONTENT_ENCODING).unwrap(), "gzip");
            assert!(cached(url, Method::HEAD, false, &cache).await.0.from_cache);
        }
    }

    /// Fetch's HTTP-redirect fetch, against a server that answers `/start` with any status.
    mod redirect_rules {
        use super::*;
        use tokio::io::AsyncWriteExt;

        /// One request as the server saw it.
        #[derive(Debug, Clone)]
        struct Seen {
            method: String,
            path: String,
            headers: Vec<(String, String)>,
            body: Vec<u8>,
        }

        impl Seen {
            fn header(&self, name: &str) -> Option<&str> {
                self.headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_str())
            }
        }

        /// A server that answers `/start` with `status` and the header lines in `head` (each
        /// ending in `\r\n`), and anything else with `200 ok`. It records every request.
        async fn server(status: u16, head: &'static str) -> (Url, Arc<Mutex<Vec<Seen>>>) {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let base = Url::parse(&format!(
                "http://127.0.0.1:{}/",
                listener.local_addr().unwrap().port()
            ))
            .unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let log = seen.clone();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let end = loop {
                        let n = stream.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break None;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(p + 4);
                        }
                    };
                    let Some(end) = end else { continue };
                    let text = String::from_utf8_lossy(&buf[..end]).to_string();
                    let mut lines = text.split("\r\n");
                    let mut first = lines.next().unwrap_or("").split(' ');
                    let method = first.next().unwrap_or("").to_string();
                    let path = first.next().unwrap_or("").to_string();
                    let headers: Vec<(String, String)> = lines
                        .filter_map(|l| l.split_once(':'))
                        .map(|(n, v)| (n.to_string(), v.trim().to_string()))
                        .collect();
                    let length = headers
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    let mut body = buf[end..].to_vec();
                    while body.len() < length {
                        let n = stream.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }
                    let response = if path == "/start" {
                        format!(
                            "HTTP/1.1 {status} Redirect\r\n{head}Content-Length: 0\r\n\
                             Connection: close\r\n\r\n"
                        )
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            .to_string()
                    };
                    log.lock().unwrap().push(Seen {
                        method,
                        path,
                        headers,
                        body,
                    });
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            });
            (base, seen)
        }

        /// Fetch `/start` on `base` with `method`, `headers` and `body`, and return the request
        /// that reached `/end`, with what the observer saw.
        async fn follow(
            status: u16,
            method: Method,
            headers: HeaderMap,
            body: Option<&'static [u8]>,
        ) -> (Seen, Arc<RecordingObserver>) {
            follow_with(status, method, headers, body, NetPolicy::default()).await
        }

        /// [`follow`] under `policy`.
        async fn follow_with(
            status: u16,
            method: Method,
            headers: HeaderMap,
            body: Option<&'static [u8]>,
            policy: NetPolicy,
        ) -> (Seen, Arc<RecordingObserver>) {
            let (base, seen) = server(status, "Location: /end\r\n").await;
            let rec = Arc::new(RecordingObserver::new());
            super::super::fetch_response_complete(
                client(),
                base.join("/start").unwrap(),
                RequestInit::new(method, headers, body.map(RequestBody::bytes)),
                CancellationToken::new(),
                rec.clone(),
                None,
                Duration::from_secs(5),
                None,
                policy,
            )
            .await
            .expect("fetch");
            let end = seen
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.path == "/end")
                .cloned()
                .expect("the redirect was followed");
            (end, rec)
        }

        /// Fetch §4.5 step 12: a 301 or 302 turns a `POST` into a `GET` and nothing else. Any
        /// other method goes on with its body and the body's type, and nothing is reported as
        /// changed.
        #[tokio::test(flavor = "current_thread")]
        async fn a_301_or_302_changes_only_a_post() {
            for status in [301, 302] {
                let (end, rec) = follow(status, Method::POST, HeaderMap::new(), Some(b"a=1")).await;
                assert_eq!(
                    (end.method.as_str(), end.body.as_slice()),
                    ("GET", &b""[..])
                );
                assert_eq!(rec.modifications().len(), 1, "{status} POST");
                for method in [Method::PUT, Method::DELETE, Method::PATCH] {
                    let mut headers = HeaderMap::new();
                    headers.insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
                    let (end, rec) = follow(status, method.clone(), headers, Some(b"a=1")).await;
                    assert_eq!(
                        (end.method.as_str(), end.body.as_slice()),
                        (method.as_str(), &b"a=1"[..]),
                        "{status} {method}"
                    );
                    assert_eq!(
                        end.header("content-type"),
                        Some("text/plain"),
                        "{status} {method}"
                    );
                    assert!(
                        rec.modifications().is_empty(),
                        "{status} {method}: {:?}",
                        rec.modifications()
                    );
                }
            }
        }

        /// Fetch §4.5 step 12: a method changed to `GET` loses its body and every
        /// request-body-header (§2.2.2). One that is kept keeps them all.
        #[tokio::test(flavor = "current_thread")]
        async fn the_body_headers_go_with_the_body() {
            let names = [
                "content-encoding",
                "content-language",
                "content-location",
                "content-type",
            ];
            let headers = || {
                let mut h = HeaderMap::new();
                for (name, value) in names.iter().zip(["gzip", "nl", "/form", "text/plain"]) {
                    h.insert(*name, value.parse().unwrap());
                }
                h
            };
            let (end, _) = follow(302, Method::POST, headers(), Some(b"a=1")).await;
            let kept: Vec<_> = names.iter().filter(|n| end.header(n).is_some()).collect();
            assert!(kept.is_empty(), "302 POST to GET still sends {kept:?}");
            let (end, _) = follow(307, Method::POST, headers(), Some(b"a=1")).await;
            let lost: Vec<_> = names.iter().filter(|n| end.header(n).is_none()).collect();
            assert!(lost.is_empty(), "307 POST lost {lost:?}");
        }

        /// The jar is asked for every hop, with the hop's URL and method: a same-origin redirect
        /// to another path gets that path's cookies, and a `POST` turned into a `GET` is asked
        /// about as a `GET` (Fetch appends `Cookie` per request). No `Set-Cookie` needed.
        #[tokio::test(flavor = "current_thread")]
        async fn the_jar_answers_for_every_hop() {
            let jar = || NetPolicy {
                cookies: CookiePolicy {
                    cookies_for: Box::new(|hop| {
                        Some(format!("at={}&m={}", hop.url.path(), hop.method))
                    }),
                    ..CookiePolicy::default()
                },
                ..NetPolicy::default()
            };
            let (end, _) = follow_with(302, Method::GET, HeaderMap::new(), None, jar()).await;
            assert_eq!(end.header("cookie"), Some("at=/end&m=GET"));
            let (end, _) =
                follow_with(303, Method::POST, HeaderMap::new(), Some(b"a=1"), jar()).await;
            assert_eq!(end.header("cookie"), Some("at=/end&m=GET"));
        }

        /// A caller's own `Cookie` is not the jar's: it goes on to the same origin, until a hop
        /// sets cookies (see `redirect_set_cookie_drops_stale_cookie_header`).
        #[tokio::test(flavor = "current_thread")]
        async fn a_callers_cookie_stays_on_the_origin() {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, "mine=1".parse().unwrap());
            let (end, _) = follow(302, Method::GET, headers, None).await;
            assert_eq!(end.header("cookie"), Some("mine=1"));
        }

        /// Fetch §2.2.6: a `Location` without a fragment keeps the request's, and one with a
        /// fragment of its own replaces it. `Redirected` and the final URL say so.
        #[tokio::test(flavor = "current_thread")]
        async fn a_location_without_a_fragment_keeps_the_requests() {
            for (location, expected) in [
                ("Location: /end\r\n", "frag"),
                ("Location: /end#own\r\n", "own"),
            ] {
                let (base, _) = server(302, location).await;
                let rec = Arc::new(RecordingObserver::new());
                let (meta, _) = super::super::fetch_response_complete(
                    client(),
                    base.join("/start#frag").unwrap(),
                    RequestInit::get(HeaderMap::new()),
                    CancellationToken::new(),
                    rec.clone(),
                    None,
                    Duration::from_secs(5),
                    None,
                    NetPolicy::default(),
                )
                .await
                .expect("fetch");
                assert_eq!(meta.final_url.fragment(), Some(expected), "{location}");
                assert!(
                    rec.event_names().iter().any(|n| n == "Redirected"),
                    "{:?}",
                    rec.event_names()
                );
            }
        }

        /// Fetch §2.2.6 location URL: a redirect with two `Location` field lines has no one
        /// target, and is a network error rather than a guess at one of them.
        #[tokio::test(flavor = "current_thread")]
        async fn two_locations_are_a_network_error() {
            let (base, seen) = server(302, "Location: /a\r\nLocation: /b\r\n").await;
            let result = super::super::fetch_response_complete(
                client(),
                base.join("/start").unwrap(),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                Arc::new(RecordingObserver::new()),
                None,
                Duration::from_secs(5),
                None,
                NetPolicy::default(),
            )
            .await;
            assert!(
                matches!(result, Err(NetError::Redirect(_))),
                "{:?}",
                result.map(|(meta, _)| meta.status)
            );
            assert_eq!(seen.lock().unwrap().len(), 1, "no hop after the redirect");
        }

        /// Fetch §4.5 step 12: a 303 turns every method into a `GET` but `GET` and `HEAD`.
        #[tokio::test(flavor = "current_thread")]
        async fn a_303_keeps_a_head() {
            let (end, rec) = follow(303, Method::HEAD, HeaderMap::new(), None).await;
            assert_eq!(end.method, "HEAD");
            assert!(rec.modifications().is_empty(), "{:?}", rec.modifications());
            let (end, _) = follow(303, Method::PUT, HeaderMap::new(), Some(b"a=1")).await;
            assert_eq!(
                (end.method.as_str(), end.body.as_slice()),
                ("GET", &b""[..])
            );
        }
    }

    mod security_events {
        use super::*;
        use crate::net::types::{RequestChange, UpgradeReason};

        /// Fetch `url` to the end with a recording observer and return it. The result is not
        /// checked. Some chains here end at a host that does not resolve.
        async fn recorded(
            client: Arc<reqwest::Client>,
            url: Url,
            init: RequestInit,
            policy: NetPolicy,
        ) -> Arc<RecordingObserver> {
            let rec = Arc::new(RecordingObserver::new());
            let _ = super::super::fetch_response_complete(
                client,
                url,
                init,
                CancellationToken::new(),
                rec.clone(),
                None,
                Duration::from_secs(5),
                None,
                policy,
            )
            .await;
            rec
        }

        /// A body read to its end has ended: a cancel that comes after adds no second end.
        #[tokio::test(flavor = "current_thread")]
        async fn a_cancel_after_the_end_adds_no_second_end() {
            let srv = TestServer::new()
                .route("/", RouteConfig::ok(vec![b'y'; 20 * 1024]))
                .start()
                .await;
            let rec = Arc::new(RecordingObserver::new());
            let cancel = CancellationToken::new();
            let mut top = super::super::fetch_response_top(
                client(),
                srv.url("/"),
                RequestInit::default(),
                cancel.clone(),
                rec.clone(),
                NetPolicy::default(),
            )
            .await
            .unwrap();
            let mut sink = Vec::new();
            top.reader.read_to_end(&mut sink).await.unwrap();
            cancel.cancel();
            let _ = top.reader.read(&mut [0u8; 16]).await;
            drop(top);
            let ends: Vec<_> = rec
                .event_names()
                .into_iter()
                .filter(|n| matches!(n.as_str(), "Finished" | "Failed" | "Cancelled"))
                .collect();
            assert_eq!(ends, ["Finished"]);
        }

        /// `Progress` counts what reached the caller and never goes back, also where the
        /// first bytes, read to sniff the body, end and the rest of it begins.
        #[tokio::test(flavor = "current_thread")]
        async fn progress_never_goes_back() {
            let body = vec![b'x'; 64 * 1024];
            let srv = TestServer::new()
                .route("/big", RouteConfig::ok(body.clone()))
                .start()
                .await;
            let rec = Arc::new(RecordingObserver::new());
            let mut top = super::super::fetch_response_top(
                client(),
                srv.url("/big"),
                RequestInit::default(),
                CancellationToken::new(),
                rec.clone(),
                NetPolicy::default(),
            )
            .await
            .unwrap();
            // Small reads, so the bytes read past the sniffed ones are counted in steps.
            let mut small = [0u8; 256];
            while top.reader.read(&mut small).await.unwrap() > 0 {}
            let progress = rec.progress();
            assert!(progress.len() > 1, "{progress:?}");
            assert!(progress.windows(2).all(|w| w[0] <= w[1]), "{progress:?}");
            assert_eq!(progress.last(), Some(&(body.len() as u64)));
        }

        /// `Finished` names the URL that finished loading: after a redirect, the last hop.
        #[tokio::test(flavor = "current_thread")]
        async fn finished_names_the_final_url() {
            let srv = TestServer::new()
                .route("/a", RouteConfig::redirect_to("/c"))
                .route("/c", RouteConfig::ok(b"x"))
                .start()
                .await;
            let rec = recorded(
                client(),
                srv.url("/a"),
                RequestInit::default(),
                NetPolicy::default(),
            )
            .await;
            assert_eq!(rec.finished_urls(), [srv.url("/c")]);
        }

        fn changes(rec: &RecordingObserver) -> Vec<RequestChange> {
            rec.modifications().into_iter().map(|(_, c)| c).collect()
        }

        /// Leading and trailing whitespace is taken off every header value (Fetch, normalize);
        /// whitespace inside a value stays, and so does every value of a repeated header.
        #[tokio::test(flavor = "current_thread")]
        async fn header_values_are_trimmed() {
            let srv = TestServer::new()
                .default_route(RouteConfig::ok(b"x"))
                .start()
                .await;
            let mut headers = HeaderMap::new();
            headers.insert("x-a", "\t v w \t".parse().unwrap());
            headers.append("x-b", " one".parse().unwrap());
            headers.append("x-b", "two ".parse().unwrap());
            let rec = recorded(
                client(),
                srv.url("/"),
                RequestInit::get(headers),
                NetPolicy::default(),
            )
            .await;
            let sent = rec.requests_sent().pop().unwrap().2;
            assert_eq!(sent.get("x-a").unwrap(), "v w");
            let b: Vec<_> = sent.get_all("x-b").iter().collect();
            assert_eq!(b, ["one", "two"]);
        }

        /// The header a hop sent under `name`, as a string.
        fn sent_header(rec: &RecordingObserver, name: &str) -> Option<String> {
            rec.requests_sent()
                .pop()
                .unwrap()
                .2
                .get(name)
                .map(|v| v.to_str().unwrap().to_string())
        }

        /// `Accept-Encoding` is the fetcher's: what a decoding client can decode, `identity`
        /// for a caller that wants the bytes as they come, and a caller's own value left alone
        /// when the request is not web content.
        #[tokio::test(flavor = "current_thread")]
        async fn accept_encoding_is_set_by_the_fetcher() {
            let srv = TestServer::new()
                .default_route(RouteConfig::ok(b"x"))
                .start()
                .await;
            let rec = recorded(
                client(),
                srv.url("/"),
                RequestInit::get(HeaderMap::new()),
                NetPolicy::default(),
            )
            .await;
            assert_eq!(
                sent_header(&rec, "accept-encoding").as_deref(),
                Some("gzip, br, deflate")
            );

            let raw = RequestInit::get(HeaderMap::new()).with_cache(CacheMode::Default, false);
            let rec = recorded(client(), srv.url("/"), raw, NetPolicy::default()).await;
            assert_eq!(
                sent_header(&rec, "accept-encoding").as_deref(),
                Some("identity")
            );

            let mut own = HeaderMap::new();
            own.insert(header::ACCEPT_ENCODING, "zstd".parse().unwrap());
            let rec = recorded(
                client(),
                srv.url("/"),
                RequestInit::get(own),
                NetPolicy::default(),
            )
            .await;
            assert_eq!(
                sent_header(&rec, "accept-encoding").as_deref(),
                Some("zstd")
            );
        }

        /// A `101` nobody asked for is a network error, not the response (Fetch §4.7).
        #[tokio::test(flavor = "current_thread")]
        async fn an_unsolicited_101_is_a_network_error() {
            let srv = TestServer::new()
                .route("/switch", RouteConfig::status(101, b""))
                .start()
                .await;
            let res = super::super::fetch_response_complete(
                client(),
                srv.url("/switch"),
                RequestInit::get(HeaderMap::new()),
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(3),
                Some(Duration::from_secs(5)),
                NetPolicy::default(),
            )
            .await;
            assert!(matches!(res, Err(NetError::Other(_))), "{res:?}");
        }

        /// A request with `Range` asks for the representation unencoded (Fetch §4.6), and a
        /// caller's own `Accept-Encoding` gets `identity` appended.
        #[tokio::test(flavor = "current_thread")]
        async fn a_range_request_asks_for_identity() {
            let srv = TestServer::new()
                .default_route(RouteConfig::ok(b"x"))
                .start()
                .await;
            let mut ranged = HeaderMap::new();
            ranged.insert(header::RANGE, "bytes=0-9".parse().unwrap());
            let rec = recorded(
                client(),
                srv.url("/"),
                RequestInit::get(ranged.clone()),
                NetPolicy::default(),
            )
            .await;
            let sent = rec.requests_sent().pop().unwrap().2;
            let values: Vec<_> = sent.get_all(header::ACCEPT_ENCODING).iter().collect();
            assert_eq!(values, ["identity"]);

            ranged.insert(header::ACCEPT_ENCODING, "zstd".parse().unwrap());
            let rec = recorded(
                client(),
                srv.url("/"),
                RequestInit::get(ranged),
                NetPolicy::default(),
            )
            .await;
            let sent = rec.requests_sent().pop().unwrap().2;
            let values: Vec<_> = sent.get_all(header::ACCEPT_ENCODING).iter().collect();
            assert_eq!(values, ["zstd", "identity"]);
        }

        /// Web content may not set a forbidden request-header (Fetch §2.2.2): on a request with
        /// an initiating origin they are removed and reported, a method override naming a
        /// forbidden method included. Other headers stay. Without an origin the request is the
        /// embedder's, and its headers go out.
        #[tokio::test(flavor = "current_thread")]
        async fn forbidden_headers_are_removed_from_web_content() {
            let srv = TestServer::new()
                .route("/headers", RouteConfig::echo_request_headers())
                .start()
                .await;
            let headers = |override_method: &str| {
                let mut h = HeaderMap::new();
                h.insert(header::COOKIE, "session=stolen".parse().unwrap());
                h.insert(header::HOST, "evil.example".parse().unwrap());
                h.insert(header::ACCEPT_ENCODING, "zstd".parse().unwrap());
                h.insert("sec-purpose", "prefetch".parse().unwrap());
                h.insert("proxy-x", "1".parse().unwrap());
                h.insert("x-http-method-override", override_method.parse().unwrap());
                h.insert(header::AUTHORIZATION, "Bearer t".parse().unwrap());
                h
            };
            let origin = Some(srv.url("/").origin());

            let init = RequestInit::get(headers("GET, trace"))
                .with_mixed_content(origin.clone(), MixedContentPolicy::default());
            let rec = Arc::new(RecordingObserver::new());
            let (_, echoed) = super::super::fetch_response_complete(
                client(),
                srv.url("/headers"),
                init,
                CancellationToken::new(),
                rec.clone(),
                None,
                Duration::from_secs(3),
                Some(Duration::from_secs(5)),
                NetPolicy::default(),
            )
            .await
            .unwrap();
            let mut removed = match changes(&rec).as_slice() {
                [RequestChange::HeadersRemoved { headers }] => headers.clone(),
                other => panic!("{other:?}"),
            };
            removed.sort_by(|a, b| a.as_str().cmp(b.as_str()));
            assert_eq!(
                removed,
                vec![
                    header::ACCEPT_ENCODING,
                    header::COOKIE,
                    header::HOST,
                    header::HeaderName::from_static("proxy-x"),
                    header::HeaderName::from_static("sec-purpose"),
                    header::HeaderName::from_static("x-http-method-override"),
                ]
            );
            let echoed = String::from_utf8_lossy(&echoed).to_ascii_lowercase();
            for gone in [
                "session=stolen",
                "evil.example",
                "zstd",
                "sec-purpose",
                "proxy-x",
                "x-http-method-override",
            ] {
                assert!(!echoed.contains(gone), "{gone} was sent: {echoed}");
            }
            assert!(echoed.contains("authorization: bearer t"), "{echoed}");
            assert!(
                echoed.contains("accept-encoding: gzip, br, deflate"),
                "{echoed}"
            );

            // An override naming an allowed method is not forbidden.
            let init = RequestInit::get(headers("PATCH"))
                .with_mixed_content(origin, MixedContentPolicy::default());
            let rec = recorded(client(), srv.url("/headers"), init, NetPolicy::default()).await;
            assert_eq!(
                sent_header(&rec, "x-http-method-override").as_deref(),
                Some("PATCH")
            );

            // No origin: the embedder's own request, sent as set.
            let rec = recorded(
                client(),
                srv.url("/headers"),
                RequestInit::get(headers("TRACE")),
                NetPolicy::default(),
            )
            .await;
            assert!(changes(&rec).is_empty(), "{:?}", changes(&rec));
            assert_eq!(
                sent_header(&rec, "cookie").as_deref(),
                Some("session=stolen")
            );
        }

        /// `CONNECT`, `TRACE` and `TRACK`, in any case, are refused for a request with an
        /// initiating origin before anything is sent (Fetch §2.2.1). Without an origin the
        /// request is the embedder's and goes out.
        #[tokio::test(flavor = "current_thread")]
        async fn forbidden_methods_are_refused_for_web_content() {
            let srv = TestServer::new()
                .default_route(RouteConfig::ok(b"x"))
                .start()
                .await;
            let origin = Some(srv.url("/").origin());
            for written in ["TRACE", "track", "Connect"] {
                let method = Method::from_bytes(written.as_bytes()).unwrap();
                let init = RequestInit::new(method, HeaderMap::new(), None)
                    .with_mixed_content(origin.clone(), MixedContentPolicy::default());
                let res = super::super::fetch_response_complete(
                    client(),
                    srv.url("/x"),
                    init,
                    CancellationToken::new(),
                    observer(),
                    None,
                    Duration::from_secs(3),
                    Some(Duration::from_secs(5)),
                    NetPolicy::default(),
                )
                .await;
                assert!(
                    matches!(
                        res,
                        Err(NetError::Blocked {
                            reason: BlockReason::ForbiddenMethod,
                            ..
                        })
                    ),
                    "{written}: {res:?}"
                );
            }
            assert_eq!(srv.hit_count("/x"), 0);

            let rec = recorded(
                client(),
                srv.url("/y"),
                RequestInit::new(Method::TRACE, HeaderMap::new(), None),
                NetPolicy::default(),
            )
            .await;
            assert_eq!(rec.requests_sent().len(), 1);
            assert_eq!(srv.hit_count("/y"), 1);
        }

        /// The six methods Fetch normalizes go out uppercased, whatever case the caller wrote
        /// them in (Fetch §2.2.1); any other method is left alone.
        #[tokio::test(flavor = "current_thread")]
        async fn methods_are_normalized() {
            let srv = TestServer::new()
                .default_route(RouteConfig::ok(b"x"))
                .start()
                .await;
            for (written, sent) in [
                ("get", "GET"),
                ("pOsT", "POST"),
                ("Delete", "DELETE"),
                ("patch", "patch"),
            ] {
                let method = Method::from_bytes(written.as_bytes()).unwrap();
                let rec = recorded(
                    client(),
                    srv.url("/"),
                    RequestInit::new(method, HeaderMap::new(), None),
                    NetPolicy::default(),
                )
                .await;
                assert_eq!(rec.requests_sent().pop().unwrap().0.as_str(), sent);
            }
        }

        /// POST and PUT without a body send `Content-Length: 0` (Fetch §4.6); GET sends none.
        #[tokio::test(flavor = "current_thread")]
        async fn a_post_or_put_without_a_body_sends_content_length_zero() {
            let srv = TestServer::new()
                .route("/headers", RouteConfig::echo_request_headers())
                .start()
                .await;
            for (method, expected) in [
                (Method::POST, Some("0")),
                (Method::PUT, Some("0")),
                (Method::GET, None),
            ] {
                let rec = recorded(
                    client(),
                    srv.url("/headers"),
                    RequestInit::new(method.clone(), HeaderMap::new(), None),
                    NetPolicy::default(),
                )
                .await;
                let sent = rec.requests_sent().pop().unwrap().2;
                assert_eq!(
                    sent.get(header::CONTENT_LENGTH)
                        .map(|v| v.to_str().unwrap().to_string())
                        .as_deref(),
                    expected,
                    "{method}"
                );
            }
        }

        /// A caller's `Content-Length` and `Transfer-Encoding` are not sent: the body frames
        /// the message (RFC 9112 §6). A shorter `Content-Length` would cut the body, so the
        /// server echoing what it read gets all of it.
        #[tokio::test(flavor = "current_thread")]
        async fn framing_headers_come_from_the_body() {
            let srv = TestServer::new()
                .route("/echo", RouteConfig::echo_body())
                .route("/headers", RouteConfig::echo_request_headers())
                .start()
                .await;
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_LENGTH, "3".parse().unwrap());
            let rec = Arc::new(RecordingObserver::new());
            let (_, echoed) = super::super::fetch_response_complete(
                client(),
                srv.url("/echo"),
                RequestInit::post(headers, b"0123456789".to_vec()),
                CancellationToken::new(),
                rec.clone(),
                None,
                Duration::from_secs(3),
                Some(Duration::from_secs(5)),
                NetPolicy::default(),
            )
            .await
            .unwrap();
            assert_eq!(&echoed[..], b"0123456789");
            assert_eq!(
                changes(&rec),
                vec![RequestChange::HeadersRemoved {
                    headers: vec![header::CONTENT_LENGTH],
                }]
            );

            let mut headers = HeaderMap::new();
            headers.insert(header::TRANSFER_ENCODING, "chunked".parse().unwrap());
            let (_, echoed) = super::super::fetch_response_complete(
                client(),
                srv.url("/headers"),
                RequestInit::post(headers, b"0123456789".to_vec()),
                CancellationToken::new(),
                observer(),
                None,
                Duration::from_secs(3),
                Some(Duration::from_secs(5)),
                NetPolicy::default(),
            )
            .await
            .unwrap();
            let echoed = String::from_utf8_lossy(&echoed).to_ascii_lowercase();
            assert!(!echoed.contains("transfer-encoding"), "{echoed}");
            assert!(echoed.contains("content-length: 10"), "{echoed}");
        }

        /// The names of the events from `first` on, with the ones no test here is about
        /// (`DnsResolved`, `Connected`, `BodyPreview`, `Progress`) left out.
        fn stream(rec: &RecordingObserver) -> Vec<String> {
            rec.event_names()
                .into_iter()
                .filter(|n| {
                    !matches!(
                        n.as_str(),
                        "DnsResolved"
                            | "Connected"
                            | "ResponseConnection"
                            | "Progress"
                            | "BodyPreview"
                    )
                })
                .collect()
        }

        /// A request with every input set that nothing has to change. It has a same-origin
        /// referrer (its fragment is not a change), a same-origin initiator, same-origin
        /// credentials and a same-origin 307, which keeps the POST. No event.
        #[tokio::test(flavor = "current_thread")]
        async fn nothing_changed_reports_nothing() {
            let srv = TestServer::new()
                .route("/hop", RouteConfig::redirect_307("/end"))
                .route("/end", RouteConfig::ok(b"x"))
                .start()
                .await;
            let mut referrer = srv.url("/page");
            referrer.set_fragment(Some("frag"));
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, "Bearer t".parse().unwrap());
            let init = RequestInit::post(headers, b"x".to_vec())
                .with_referrer(Some(referrer), ReferrerPolicy::default())
                .with_mixed_content(Some(srv.base_url().origin()), MixedContentPolicy::Upgrade)
                .with_credentials(RequestCredentials::SameOrigin);
            let rec = recorded(client(), srv.url("/hop"), init, NetPolicy::default()).await;

            assert!(rec.upgrades().is_empty(), "{:?}", rec.upgrades());
            assert!(rec.modifications().is_empty(), "{:?}", rec.modifications());
            assert_eq!(rec.requests_sent().len(), 2);
        }

        /// A host with a stored HSTS policy is fetched over https, and the upgrade is reported
        /// before the request goes out.
        #[tokio::test(flavor = "current_thread")]
        async fn hsts_upgrade_is_reported_before_the_request() {
            let (srv, client) = tls_server_and_client(vec![("/", RouteConfig::ok(b"x"))]).await;
            let store = Arc::new(crate::net::hsts::InMemoryHstsStore::new());
            crate::net::hsts::HstsStore::store(
                store.as_ref(),
                "hsts.test",
                crate::net::hsts::HstsEntry {
                    expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
                    include_subdomains: false,
                },
            );
            let secure = srv.url("/");
            let mut insecure = secure.clone();
            insecure.set_scheme("http").unwrap();

            let rec = recorded(
                client,
                insecure.clone(),
                RequestInit::get(HeaderMap::new()),
                NetPolicy::default().with_hsts(Some(store)),
            )
            .await;

            assert_eq!(
                rec.upgrades(),
                vec![(
                    insecure.to_string(),
                    secure.to_string(),
                    UpgradeReason::Hsts
                )]
            );
            assert_eq!(rec.requests_sent()[0].1, secure);
            assert_eq!(
                stream(&rec)[..4],
                [
                    "Started",
                    "SecurityUpgraded",
                    "RequestSent",
                    "ResponseHeaders"
                ]
            );
        }

        /// A mixed content upgrade on a redirect hop comes after the `Redirected` for it, and
        /// is not also reported as a warning any more.
        #[tokio::test(flavor = "current_thread")]
        async fn mixed_content_upgrade_follows_the_redirect() {
            let srv = TestServer::new()
                .route(
                    "/hop",
                    RouteConfig::redirect_absolute("http://insecure.invalid/a.js"),
                )
                .start()
                .await;
            let init = RequestInit::get(HeaderMap::new()).with_mixed_content(
                Some(Url::parse("https://example.com").unwrap().origin()),
                MixedContentPolicy::Upgrade,
            );
            let rec = recorded(client(), srv.url("/hop"), init, NetPolicy::default()).await;

            assert_eq!(
                rec.upgrades(),
                vec![(
                    "http://insecure.invalid/a.js".to_string(),
                    "https://insecure.invalid/a.js".to_string(),
                    UpgradeReason::MixedContent
                )]
            );
            assert!(rec.warnings().is_empty(), "{:?}", rec.warnings());
            let names = stream(&rec);
            let redirected = names.iter().position(|n| n == "Redirected").unwrap();
            assert_eq!(names[redirected + 1], "SecurityUpgraded", "{names:?}");
        }

        /// Credentials in the initial URL: reported once, right after `Started`, against the
        /// URL without them. No warning.
        #[tokio::test(flavor = "current_thread")]
        async fn url_credentials_on_the_initial_url() {
            let srv = TestServer::new()
                .route("/", RouteConfig::ok(b"x"))
                .start()
                .await;
            let mut url = srv.url("/");
            url.set_username("user").unwrap();
            url.set_password(Some("pw")).unwrap();
            let rec = recorded(
                client(),
                url,
                RequestInit::get(HeaderMap::new()),
                NetPolicy::default(),
            )
            .await;

            assert_eq!(
                rec.modifications(),
                vec![(
                    srv.url("/").to_string(),
                    RequestChange::UrlCredentialsRemoved
                )]
            );
            assert!(rec.warnings().is_empty(), "{:?}", rec.warnings());
            assert_eq!(
                stream(&rec)[..3],
                ["Started", "RequestModified", "RequestSent"]
            );
        }

        /// Credentials in a same-origin `Location`: reported after the `Redirected`, against
        /// the target.
        #[tokio::test(flavor = "current_thread")]
        async fn url_credentials_on_a_location() {
            let srv = TestServer::new()
                .route(
                    "/hop",
                    RouteConfig::redirect_to_with_credentials("user:pw", "/end"),
                )
                .route("/end", RouteConfig::ok(b"x"))
                .start()
                .await;
            let rec = recorded(
                client(),
                srv.url("/hop"),
                RequestInit::get(HeaderMap::new()),
                NetPolicy::default(),
            )
            .await;

            assert_eq!(
                rec.modifications(),
                vec![(
                    srv.url("/end").to_string(),
                    RequestChange::UrlCredentialsRemoved
                )]
            );
            let names = stream(&rec);
            let redirected = names.iter().position(|n| n == "Redirected").unwrap();
            assert_eq!(names[redirected + 1], "RequestModified", "{names:?}");
        }

        /// The default policy sends a cross-origin target the bare origin. Reported for each
        /// hop, before that hop's request.
        #[tokio::test(flavor = "current_thread")]
        async fn referrer_reduced_on_each_hop() {
            let srv = TestServer::new()
                .route("/hop", RouteConfig::redirect_to("/end"))
                .route("/end", RouteConfig::ok(b"x"))
                .start()
                .await;
            let init = RequestInit::get(HeaderMap::new()).with_referrer(
                Some(Url::parse("https://example.com/page?q=1#frag").unwrap()),
                ReferrerPolicy::default(),
            );
            let rec = recorded(client(), srv.url("/hop"), init, NetPolicy::default()).await;

            let change = RequestChange::ReferrerReduced {
                from: Url::parse("https://example.com/page?q=1").unwrap(),
                to: Some(Url::parse("https://example.com/").unwrap()),
                policy: ReferrerPolicy::StrictOriginWhenCrossOrigin,
            };
            assert_eq!(
                rec.modifications(),
                vec![
                    (srv.url("/hop").to_string(), change.clone()),
                    (srv.url("/end").to_string(), change)
                ]
            );
            assert_eq!(
                stream(&rec),
                [
                    "Started",
                    "RequestModified",
                    "RequestSent",
                    "ResponseHeaders",
                    "Redirected",
                    "RequestModified",
                    "RequestSent",
                    "ResponseHeaders",
                    "Finished"
                ]
            );
        }

        /// `no-referrer` sends nothing, reported as `to: None`.
        #[tokio::test(flavor = "current_thread")]
        async fn referrer_suppressed() {
            let srv = TestServer::new()
                .route("/", RouteConfig::ok(b"x"))
                .start()
                .await;
            let referrer = srv.url("/page");
            let init = RequestInit::get(HeaderMap::new())
                .with_referrer(Some(referrer.clone()), ReferrerPolicy::NoReferrer);
            let rec = recorded(client(), srv.url("/"), init, NetPolicy::default()).await;

            assert_eq!(
                changes(&rec),
                vec![RequestChange::ReferrerReduced {
                    from: referrer,
                    to: None,
                    policy: ReferrerPolicy::NoReferrer,
                }]
            );
        }

        /// The chain goes home, away, home, home. The second hop taints the chain, and `Origin` is
        /// `null` from there on. Reported once, on the first hop that sends the `null`.
        #[tokio::test(flavor = "current_thread")]
        async fn origin_tainted_once_per_chain() {
            let home = TestServer::new()
                .route("/again", RouteConfig::redirect_to("/end"))
                .route("/end", RouteConfig::ok(b"x"))
                .start()
                .await;
            let away = TestServer::new()
                .route(
                    "/hop",
                    RouteConfig::redirect_absolute(home.url("/again").as_str()),
                )
                .start()
                .await;
            let init = RequestInit::get(HeaderMap::new())
                .with_fetch_metadata(RequestDestination::Empty, RequestMode::Websocket, false)
                .with_mixed_content(
                    Some(home.base_url().origin()),
                    MixedContentPolicy::default(),
                );
            let rec = recorded(client(), away.url("/hop"), init, NetPolicy::default()).await;

            assert_eq!(
                rec.modifications(),
                vec![(home.url("/again").to_string(), RequestChange::OriginTainted)]
            );
            let origins: Vec<_> = rec
                .requests_sent()
                .iter()
                .map(|(_, _, h)| h.get(header::ORIGIN).cloned())
                .collect();
            assert_eq!(origins.len(), 3);
            assert_eq!(origins[1].as_ref().unwrap(), "null");
            assert_eq!(origins[2].as_ref().unwrap(), "null");
        }

        /// A POST under `no-referrer` sends `Origin: null`. Reported with the policy.
        #[tokio::test(flavor = "current_thread")]
        async fn origin_hidden_by_the_referrer_policy() {
            let srv = TestServer::new()
                .route("/", RouteConfig::ok(b"x"))
                .start()
                .await;
            let init = RequestInit::post(HeaderMap::new(), b"x".to_vec())
                .with_referrer(None, ReferrerPolicy::NoReferrer)
                .with_mixed_content(Some(srv.base_url().origin()), MixedContentPolicy::default());
            let rec = recorded(client(), srv.url("/"), init, NetPolicy::default()).await;

            assert_eq!(
                changes(&rec),
                vec![RequestChange::OriginHidden {
                    policy: ReferrerPolicy::NoReferrer
                }]
            );
        }

        /// An opaque initiator has no serialisation other than `null`. Nothing is hidden.
        #[tokio::test(flavor = "current_thread")]
        async fn an_opaque_origin_is_not_reported() {
            let srv = TestServer::new()
                .route("/", RouteConfig::ok(b"x"))
                .start()
                .await;
            let opaque = Url::parse("data:text/html,x").unwrap().origin();
            let init = RequestInit::post(HeaderMap::new(), b"x".to_vec())
                .with_mixed_content(Some(opaque), MixedContentPolicy::default());
            let rec = recorded(client(), srv.url("/"), init, NetPolicy::default()).await;
            assert!(rec.modifications().is_empty(), "{:?}", rec.modifications());
        }

        /// `same-origin` credentials on a cross-origin hop. The jar is not asked, and the
        /// hop reports it. `omit` asked for that on every hop and reports nothing.
        #[tokio::test(flavor = "current_thread")]
        async fn credentials_withheld_from_a_cross_origin_hop() {
            let srv = TestServer::new()
                .route("/", RouteConfig::echo_cookie_header())
                .start()
                .await;
            let jar = || NetPolicy {
                cookies: CookiePolicy {
                    cookies_for: Box::new(|_| Some("session=1".into())),
                    ..CookiePolicy::default()
                },
                ..NetPolicy::default()
            };
            let other = Some(Url::parse("http://other.example/").unwrap().origin());

            let init = RequestInit::get(HeaderMap::new())
                .with_mixed_content(other.clone(), MixedContentPolicy::default())
                .with_credentials(RequestCredentials::SameOrigin);
            let rec = recorded(client(), srv.url("/"), init, jar()).await;
            assert_eq!(
                rec.modifications(),
                vec![(srv.url("/").to_string(), RequestChange::CredentialsWithheld)]
            );
            assert_eq!(rec.requests_sent()[0].2.get(header::COOKIE), None);

            let init = RequestInit::get(HeaderMap::new())
                .with_mixed_content(other, MixedContentPolicy::default())
                .with_credentials(RequestCredentials::Omit);
            let rec = recorded(client(), srv.url("/"), init, jar()).await;
            assert!(rec.modifications().is_empty(), "{:?}", rec.modifications());
        }

        /// A cross-origin redirect drops the caller's `Authorization`, `Cookie`, `Referer` and
        /// `Proxy-Authorization`. Reported once, after the `Redirected`, listing only what was
        /// there.
        #[tokio::test(flavor = "current_thread")]
        async fn sensitive_headers_stripped_on_a_cross_origin_redirect() {
            let away = TestServer::new()
                .route("/end", RouteConfig::ok(b"x"))
                .start()
                .await;
            let home = TestServer::new()
                .route(
                    "/cross",
                    RouteConfig::redirect_absolute(away.url("/end").as_str()),
                )
                .route("/same", RouteConfig::redirect_to("/end"))
                .route("/end", RouteConfig::ok(b"x"))
                .start()
                .await;
            let headers = || {
                let mut h = HeaderMap::new();
                h.insert(header::AUTHORIZATION, "Bearer t".parse().unwrap());
                h.insert(header::COOKIE, "a=1".parse().unwrap());
                h.insert(header::REFERER, "http://example.com/".parse().unwrap());
                h.insert(
                    header::PROXY_AUTHORIZATION,
                    "Basic Ym9iOnMz".parse().unwrap(),
                );
                h
            };

            let rec = recorded(
                client(),
                home.url("/cross"),
                RequestInit::get(headers()),
                NetPolicy::default(),
            )
            .await;
            assert_eq!(
                rec.modifications(),
                vec![(
                    away.url("/end").to_string(),
                    RequestChange::SensitiveHeadersStripped {
                        headers: vec![
                            header::AUTHORIZATION,
                            header::COOKIE,
                            header::REFERER,
                            header::PROXY_AUTHORIZATION,
                        ],
                    }
                )]
            );
            let last = rec.requests_sent().pop().unwrap();
            assert_eq!(last.2.get(header::PROXY_AUTHORIZATION), None);
            let names = stream(&rec);
            let redirected = names.iter().position(|n| n == "Redirected").unwrap();
            assert_eq!(names[redirected + 1], "RequestModified", "{names:?}");

            let rec = recorded(
                client(),
                home.url("/same"),
                RequestInit::get(headers()),
                NetPolicy::default(),
            )
            .await;
            assert!(rec.modifications().is_empty(), "{:?}", rec.modifications());
        }

        /// Cookies from the jar and a computed `Referer` are put back for the next hop, so
        /// stripping them changes nothing the caller asked for.
        #[tokio::test(flavor = "current_thread")]
        async fn recomputed_headers_are_not_reported_as_stripped() {
            let away = TestServer::new()
                .route("/end", RouteConfig::ok(b"x"))
                .start()
                .await;
            let home = TestServer::new()
                .route(
                    "/cross",
                    RouteConfig::redirect_absolute(away.url("/end").as_str()),
                )
                .start()
                .await;
            let policy = NetPolicy {
                cookies: CookiePolicy {
                    cookies_for: Box::new(|_| Some("session=1".into())),
                    ..CookiePolicy::default()
                },
                ..NetPolicy::default()
            };
            let init = RequestInit::get(HeaderMap::new())
                .with_referrer(Some(home.url("/page")), ReferrerPolicy::UnsafeUrl);
            let rec = recorded(client(), home.url("/cross"), init, policy).await;
            assert!(rec.modifications().is_empty(), "{:?}", rec.modifications());
            let sent = rec.requests_sent();
            assert_eq!(sent[1].2.get(header::COOKIE).unwrap(), "session=1");
        }

        /// A 302 turns a POST into a GET and drops the body. A 307 keeps both.
        #[tokio::test(flavor = "current_thread")]
        async fn method_downgraded_by_a_redirect() {
            let srv = TestServer::new()
                .route("/302", RouteConfig::redirect_to("/end"))
                .route("/307", RouteConfig::redirect_307("/end"))
                .route("/end", RouteConfig::ok(b"x"))
                .start()
                .await;

            let rec = recorded(
                client(),
                srv.url("/302"),
                RequestInit::post(HeaderMap::new(), b"a=1".to_vec()),
                NetPolicy::default(),
            )
            .await;
            assert_eq!(
                rec.modifications(),
                vec![(
                    srv.url("/end").to_string(),
                    RequestChange::MethodDowngraded {
                        from: Method::POST,
                        to: Method::GET,
                    }
                )]
            );

            let rec = recorded(
                client(),
                srv.url("/307"),
                RequestInit::post(HeaderMap::new(), b"a=1".to_vec()),
                NetPolicy::default(),
            )
            .await;
            assert!(rec.modifications().is_empty(), "{:?}", rec.modifications());
        }

        /// The cookie hook sees each hop's method as the hop sends it, and the chain before it:
        /// a 307 keeps the POST, the 302 after it turns it into a GET.
        #[tokio::test(flavor = "current_thread")]
        async fn the_cookie_hook_sees_each_hops_method_and_chain() {
            let srv = TestServer::new()
                .route("/307", RouteConfig::redirect_307("/302"))
                .route("/302", RouteConfig::redirect_to("/end"))
                .route("/end", RouteConfig::ok(b"x"))
                .start()
                .await;

            type Seen = Vec<(Method, String, Vec<String>)>;
            let seen: Arc<std::sync::Mutex<Seen>> = Arc::default();
            let record = seen.clone();
            let policy = NetPolicy {
                cookies: CookiePolicy {
                    cookies_for: Box::new(move |hop| {
                        let paths = hop.url_list.iter().map(|u| u.path().to_string()).collect();
                        record.lock().unwrap().push((
                            hop.method.clone(),
                            hop.url.path().to_string(),
                            paths,
                        ));
                        None
                    }),
                    ..CookiePolicy::default()
                },
                ..NetPolicy::default()
            };
            recorded(
                client(),
                srv.url("/307"),
                RequestInit::post(HeaderMap::new(), b"a=1".to_vec()),
                policy,
            )
            .await;

            let path = |p: &str| p.to_string();
            assert_eq!(
                *seen.lock().unwrap(),
                vec![
                    (Method::POST, path("/307"), vec![]),
                    (Method::POST, path("/302"), vec![path("/307")]),
                    (Method::GET, path("/end"), vec![path("/307"), path("/302")]),
                ]
            );
        }

        /// One non-ASCII cookie does not cost the request the others: the jar's value goes out
        /// as UTF-8 on every hop, and stays out of the debug output.
        #[tokio::test(flavor = "current_thread")]
        async fn a_non_ascii_jar_value_reaches_the_server() {
            for value in [
                "sid=1; name=h\u{e9}llo",
                "\u{65e5}\u{672c}=1; sid=1",
                "sid=1; c=\u{1f36a}",
            ] {
                let srv = TestServer::new()
                    .route("/start", RouteConfig::redirect_to("/end"))
                    .route("/end", RouteConfig::echo_cookie_header())
                    .start()
                    .await;
                let policy = NetPolicy {
                    cookies: CookiePolicy {
                        cookies_for: Box::new(move |_| Some(value.to_string())),
                        ..CookiePolicy::default()
                    },
                    ..NetPolicy::default()
                };
                let rec = Arc::new(RecordingObserver::new());
                let (_, body) = super::super::fetch_response_complete(
                    client(),
                    srv.url("/start"),
                    RequestInit::get(HeaderMap::new()),
                    CancellationToken::new(),
                    rec.clone(),
                    None,
                    Duration::from_secs(5),
                    None,
                    policy,
                )
                .await
                .unwrap();
                assert_eq!(std::str::from_utf8(&body).unwrap(), value);

                let sent = rec.requests_sent();
                assert_eq!(sent.len(), 2);
                for (_, url, headers) in &sent {
                    let cookie = &headers[header::COOKIE];
                    assert_eq!(cookie.as_bytes(), value.as_bytes(), "{url}");
                    assert!(cookie.is_sensitive(), "{url}");
                }
                let events = rec.debug_events().concat();
                assert!(!events.contains("Warning"), "{events}");
                assert!(!events.contains("sid=1"), "{events}");
            }
        }

        /// A jar's value that is no header value is not sent, and a warning names the hop
        /// without repeating the value. Asked per hop, so only the hop it happened on reports.
        #[tokio::test(flavor = "current_thread")]
        async fn a_jar_value_that_is_no_header_value_is_reported() {
            for (bad_hop, value) in [
                ("/start", "sid=s3cret\n"),
                ("/end", "sid=s3cret\n"),
                ("/end", "a=1; sid=s3cret\u{0}x"),
            ] {
                let srv = TestServer::new()
                    .route("/start", RouteConfig::redirect_to("/end"))
                    .route("/end", RouteConfig::ok(b"x"))
                    .start()
                    .await;
                let policy = NetPolicy {
                    cookies: CookiePolicy {
                        cookies_for: Box::new(move |hop| {
                            let bad = hop.url.path() == bad_hop;
                            Some(if bad { value } else { "ok=1" }.to_string())
                        }),
                        ..CookiePolicy::default()
                    },
                    ..NetPolicy::default()
                };
                let rec = recorded(
                    client(),
                    srv.url("/start"),
                    RequestInit::get(HeaderMap::new()),
                    policy,
                )
                .await;

                let sent: Vec<_> = rec
                    .requests_sent()
                    .into_iter()
                    .map(|(_, url, headers)| {
                        (url.path().to_string(), headers.contains_key(header::COOKIE))
                    })
                    .collect();
                let expected = ["/start", "/end"].map(|p| (p.to_string(), p != bad_hop));
                assert_eq!(sent, expected, "{bad_hop}");

                let events = rec.debug_events();
                let warned: Vec<_> = events.iter().filter(|e| e.starts_with("Warning")).collect();
                assert_eq!(warned.len(), 1, "{events:?}");
                assert!(warned[0].contains(bad_hop), "{warned:?}");
                assert!(!events.concat().contains("s3cret"), "{events:?}");
            }
        }

        /// A refused hop is a `Blocked`, not an upgrade or a change.
        #[tokio::test(flavor = "current_thread")]
        async fn a_blocked_hop_is_not_a_change() {
            let init = RequestInit::get(HeaderMap::new()).with_mixed_content(
                Some(Url::parse("https://example.com").unwrap().origin()),
                MixedContentPolicy::Block,
            );
            let rec = recorded(
                client(),
                Url::parse("http://insecure.example.com/a.js").unwrap(),
                init,
                NetPolicy::default(),
            )
            .await;
            assert_eq!(rec.blocked_reason(), Some(BlockReason::MixedContent));
            assert!(rec.upgrades().is_empty());
            assert!(rec.modifications().is_empty());
        }

        #[test]
        fn display() {
            assert_eq!(UpgradeReason::Hsts.to_string(), "HSTS");
            assert_eq!(UpgradeReason::MixedContent.to_string(), "mixed content");
            let u = |s: &str| Url::parse(s).unwrap();
            let cases = [
                (
                    RequestChange::UrlCredentialsRemoved,
                    "removed credentials from the URL",
                ),
                (
                    RequestChange::ReferrerReduced {
                        from: u("https://a.example/p"),
                        to: Some(u("https://a.example/")),
                        policy: ReferrerPolicy::StrictOrigin,
                    },
                    "referrer https://a.example/p reduced to https://a.example/ by strict-origin",
                ),
                (
                    RequestChange::ReferrerReduced {
                        from: u("https://a.example/p"),
                        to: None,
                        policy: ReferrerPolicy::NoReferrer,
                    },
                    "referrer https://a.example/p suppressed by no-referrer",
                ),
                (
                    RequestChange::OriginTainted,
                    "origin sent as null after a redirect",
                ),
                (
                    RequestChange::OriginHidden {
                        policy: ReferrerPolicy::SameOrigin,
                    },
                    "origin sent as null by same-origin",
                ),
                (
                    RequestChange::CredentialsWithheld,
                    "credentials withheld from a cross-origin hop",
                ),
                (
                    RequestChange::SensitiveHeadersStripped {
                        headers: vec![header::AUTHORIZATION, header::COOKIE],
                    },
                    "stripped headers on a cross-origin redirect: authorization cookie",
                ),
                (
                    RequestChange::MethodDowngraded {
                        from: Method::POST,
                        to: Method::GET,
                    },
                    "method changed from POST to GET by a redirect",
                ),
            ];
            for (change, text) in cases {
                assert_eq!(change.to_string(), text);
            }
        }
    }
}
