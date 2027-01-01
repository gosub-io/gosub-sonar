//! Priority-scheduled fetcher with request coalescing and per-origin concurrency limits.

use crate::net::auth::{CredentialStore, InMemoryCredentialStore};
#[cfg(not(target_arch = "wasm32"))]
use crate::net::cache::{HttpCache, InMemoryHttpCache};
use crate::net::clock::timer;
#[cfg(not(target_arch = "wasm32"))]
use crate::net::cors::{CorsPreflightCache, InMemoryPreflightCache};
#[cfg(not(target_arch = "wasm32"))]
use crate::net::dns::DnsResolver;
use crate::net::events::NetEvent;
use crate::net::fetch::{
    blocked, fetch_response_complete, fetch_response_top, hop_checks, BodyEndView, ClientSlot,
    HopCheck, NetPolicy, RequestInit, ResponseTop, StartUrl, FETCHER_SHUTDOWN,
};
use crate::net::fetch_metadata::RequestDestination;
use crate::net::fetcher_context::FetcherContext;
#[cfg(not(target_arch = "wasm32"))]
use crate::net::hsts::{HstsStore, InMemoryHstsStore};
use crate::net::lifecycle::{Lifecycle, RequestEnd, Shared, CANCELLED_BY_CALLER};
use crate::net::mixed_content::{is_form_submission, MixedContentPolicy};
use crate::net::observer::NetObserver;
#[cfg(not(target_arch = "wasm32"))]
use crate::net::proxy::ProxyConfig;
use crate::net::retry::{self, RetryPolicy};
use crate::net::shared_body::{ReaderOptions, SharedBody, DEFAULT_REPLAY_LIMIT};
use crate::net::slots::{SlotPool, Slots};
#[cfg(not(target_arch = "wasm32"))]
use crate::net::tls::TlsOverrideStore;
use crate::net::types::{
    BlockReason, FetchRequest, FetchResult, Initiator, NetError, Priority, UpgradeReason,
};
use crate::net::utils::{dropped_task_error, short_url, spawn_named, Waiter, TASK_DROPPED};
use dashmap::{DashMap, Entry};
use http::{header, HeaderName};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::{collections::VecDeque, sync::Arc, time::Duration};
use tokio::sync::{oneshot, Notify};
use tokio_util::sync::CancellationToken;
use url::Url;

#[cfg_attr(not(target_arch = "wasm32"), path = "fetcher/native.rs")]
#[cfg_attr(target_arch = "wasm32", path = "fetcher/wasm.rs")]
mod platform;

use platform::{client_slot, network_partition, reloaded_clients, reset_clients, ClientsBuilt};

const SHARED_MAX_CAPACITY: usize = 32;

/// `User-Agent` value sent by default: `gosub-sonar/<crate version>`.
///
/// The version comes from `Cargo.toml` at compile time, so it tracks releases automatically.
pub const DEFAULT_USER_AGENT: &str =
    concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// Configuration for the priority-scheduled [`Fetcher`].
///
/// All timeouts apply per individual request, not to the fetcher as a whole.
/// The default values are conservative browser-like settings suitable for
/// general-purpose use; tune them for your environment.
#[derive(Clone)]
pub struct FetcherConfig {
    /// Maximum number of concurrent HTTP connections across all origins.
    pub global_slots: usize,
    /// Maximum concurrent connections **per origin** for HTTP/1.x.
    /// HTTP/1 pipelines poorly, so browsers cap this at 6.
    ///
    /// Every origin starts at this limit, whatever the scheme, since the protocol is only known
    /// after the first response. Once an HTTP/2 or HTTP/3 response arrives from an origin,
    /// `h2_per_origin` applies to it.
    ///
    /// Counted for each [network partition](FetcherContext::network_partition) apart, and so is
    /// what is known of an origin's protocol. One partition cannot tell from its waiting what
    /// another has open, and an origin can have more connections in all.
    pub h1_per_origin: usize,
    /// Maximum concurrent streams **per origin** for HTTP/2 and HTTP/3 (multiplexed), counted
    /// for each network partition apart as `h1_per_origin` is.
    pub h2_per_origin: usize,
    /// Budget for opening a connection: name resolution, the TCP connect and, for https, the
    /// TLS handshake, all within this one deadline. Applies before any bytes are sent.
    ///
    /// When a name has several addresses, those of the first address's family are tried one
    /// after another, each with an equal share of this budget, and the other family starts
    /// 300 ms after the first attempt (hyper-util's connector). An address that refuses
    /// fails over at once; one that never answers holds the next back for its whole share.
    /// That is a known deviation from RFC 8305 (Happy Eyeballs), which starts the next
    /// attempt after 250 ms and races them.
    ///
    /// Native-only: on wasm32 the browser opens the connections, and this is not applied.
    pub connect_timeout: Duration,
    /// Deadline for one hop, from the moment it starts connecting until its body has been
    /// read. For a buffered fetch it covers the body as well as the wait for headers, so a
    /// download longer than this fails whatever `total_body_timeout` says. For a streamed
    /// fetch it ends when the response headers arrive: the body is bounded by
    /// `read_idle_timeout` and `total_body_timeout`.
    ///
    /// Native-only: on wasm32 the browser's `fetch()` takes no client-wide deadline, and this
    /// is not applied. A per-request timeout ([`FetchRequestBuilder::with_req_timeout`]) is.
    ///
    /// [`FetchRequestBuilder::with_req_timeout`]: crate::net::types::FetchRequestBuilder::with_req_timeout
    pub req_timeout: Duration,
    /// Maximum silence between consecutive body chunks before the read is aborted.
    pub read_idle_timeout: Duration,
    /// Wall-clock deadline for receiving the entire response body after headers.
    /// `None` disables the deadline; for a very large download raise `req_timeout` too.
    ///
    /// Also the only timeout for a streamed body whose reader stops reading but keeps its
    /// stream: it holds up the fetch, and every caller that shares it. With `None` it does so
    /// until the stream is dropped, its request is cancelled or the fetcher is shut down.
    pub total_body_timeout: Option<Duration>,
    /// Largest body a buffered fetch holds in memory, counted after decompression, for a
    /// request that sets no [`FetchRequest::max_bytes`] of its own, whether it is fetched on
    /// its own or joined onto a streamed fetch. Default 64 MiB; `None` removes the cap. A
    /// streamed fetch is only capped by the request's own `max_bytes`.
    pub max_body_bytes: Option<usize>,
    /// How many bytes from the start of a streamed body its [`SharedBody`] keeps for
    /// subscribers that attach after the body started flowing, such as a second consumer or
    /// a coalesced caller. Such a subscriber gets the whole body if it fits, and an error if
    /// not. The first subscriber always gets the whole body, because reading waits for it.
    /// Default [`DEFAULT_REPLAY_LIMIT`] (4 MiB); `0` keeps nothing. See
    /// [`SharedBody::with_replay_limit`].
    pub stream_replay_limit: usize,
    /// Wall-clock budget for following redirects. Starts when the first redirect response
    /// arrives and must cover every later hop up to the final response headers, so a chain
    /// of slow hops cannot take up to `MAX_REDIRECTS` times `req_timeout`. A request that is
    /// not redirected is unaffected. `None` disables the budget; the hop count is still
    /// capped. Overridable per request via [`FetchRequest::redirect_timeout`].
    pub redirect_timeout: Option<Duration>,

    /// Maximum idle connections kept in the pool **per host**. Requests with and without
    /// credentials, and those of each [network partition](FetcherContext::network_partition),
    /// have a pool of their own.
    /// Without a cap, reqwest keeps every connection ever opened until it idles out.
    pub pool_max_idle_per_host: usize,
    /// How long an idle connection stays in the pool before being closed.
    /// `None` keeps idle connections around indefinitely.
    pub pool_idle_timeout: Option<Duration>,
    /// Interval for TCP keepalive probes on pooled connections, so dead peers
    /// (e.g. behind a NAT that dropped the mapping) are detected instead of
    /// failing the next request. `None` disables keepalive.
    pub tcp_keepalive: Option<Duration>,

    /// `User-Agent` header sent with every request made by this fetcher.
    ///
    /// Defaults to [`DEFAULT_USER_AGENT`] (`gosub-sonar/<crate version>`); override it to
    /// identify your application to servers and CDNs. `None` sends no `User-Agent` header.
    /// For a browser engine use something like `"Mozilla/5.0 (compatible; MyBrowser/1.0)"`.
    ///
    /// Non-ASCII characters are sent as UTF-8. On wasm32 a value that has any is not used, and
    /// the browser sends its own.
    pub user_agent: Option<String>,

    /// Order in which request headers are sent. `None` sends them in insertion order: the
    /// caller's headers, then the ones this crate adds, then `user-agent` and `host` from the
    /// client. Some servers fingerprint clients on this order, so a browser engine will want
    /// to match the browser it imitates.
    ///
    /// Named headers go first, in this order; unnamed ones follow in insertion order. Names
    /// without a header are skipped. `host` and `user-agent` can be named too. Not applied to
    /// `transfer-encoding: chunked` or the HTTP/2 pseudo-headers, which the connection writes.
    ///
    /// No `host` is sent to an origin known to speak HTTP/2 (`:authority` carries it). Since
    /// the protocol is only known after the first response, the first request to an h2 origin
    /// still carries a `host` matching `:authority`.
    ///
    /// Overridable per request with [`FetchRequest::header_order`]. Not part of the coalescing
    /// key. Native-only: on wasm32 the browser orders headers.
    pub header_order: Option<Vec<HeaderName>>,

    /// Store backing HTTP Strict Transport Security.
    ///
    /// Defaults to an [`InMemoryHstsStore`], so HSTS is enforced without any setup; supply your
    /// own [`HstsStore`] to persist policies across restarts. `None` disables HSTS — appropriate
    /// for a private-browsing session, which must not consult or add to a persistent store.
    #[cfg(not(target_arch = "wasm32"))]
    pub hsts: Option<Arc<dyn HstsStore>>,

    /// Store of certificates the user accepted despite a verification error. Setting this
    /// enables "proceed anyway": failures consult the store and
    /// [`FetcherContext::tls_override`]. A revoked certificate is always refused. See
    /// [`tls`](mod@crate::net::tls).
    ///
    /// `None` (the default) means no overrides: a certificate the platform refuses is refused.
    #[cfg(not(target_arch = "wasm32"))]
    pub tls_overrides: Option<Arc<dyn TlsOverrideStore>>,

    /// What to do when a request carrying a secure [`FetchRequest::origin`], or any other with
    /// [`FetchRequest::secure_ancestor`] set, targets an insecure URL. Defaults to
    /// [`MixedContentPolicy::Block`], and is overridable per request via
    /// [`FetchRequest::mixed_content`]. See [`mixed_content`](mod@crate::net::mixed_content).
    pub mixed_content: MixedContentPolicy,

    /// Bad ports (see [`port_blocking`](mod@crate::net::port_blocking)) to fetch from anyway.
    /// Empty by default: every bad port is refused. For an embedder that lets its user reach
    /// a named service, as browsers do; a list rather than a switch, so allowing one port
    /// never opens the rest.
    ///
    /// On wasm32 the browser still refuses the port.
    pub allowed_bad_ports: Vec<u16>,

    /// Cache of CORS preflight grants, consulted before sending a preflight `OPTIONS` and
    /// updated from its response. Grants are kept per cookie jar and network partition, see
    /// [`FetcherContext::cookie_jar_key`] and [`FetcherContext::network_partition`].
    ///
    /// Defaults to an [`InMemoryPreflightCache`]; supply your own [`CorsPreflightCache`] to
    /// share or inspect grants. `None` keeps CORS fully enforced but preflights every time.
    /// See [`cors`](mod@crate::net::cors).
    ///
    /// Native-only: on wasm32 the browser preflights (and caches) itself.
    #[cfg(not(target_arch = "wasm32"))]
    pub cors_preflight_cache: Option<Arc<dyn CorsPreflightCache>>,

    /// Credentials remembered per authentication protection space (target + origin + realm),
    /// consulted before [`FetcherContext::on_auth_challenge`] and updated with whatever it
    /// returns once the server accepts it.
    ///
    /// Defaults to an [`InMemoryCredentialStore`], so a realm is only asked about once per
    /// fetcher; supply your own [`CredentialStore`] to back it with a keychain. `None` keeps
    /// authentication working but asks the hook for every challenge; use it for a
    /// private-browsing session. See [`auth`](mod@crate::net::auth).
    ///
    /// Nothing is stored unless a hook supplies credentials, so the default is inert for a
    /// fetcher that does not authenticate.
    pub credentials: Option<Arc<dyn CredentialStore>>,

    /// Store of cached responses, consulted before every hop and written to after it. Each
    /// [network partition](FetcherContext::network_partition) has entries of its own.
    ///
    /// Defaults to an [`InMemoryHttpCache`] with a 16 MiB budget, and 4 MiB more for pages only a
    /// request that accepts a stale response can use, so a fetcher caches like a browser does;
    /// supply your own [`HttpCache`] to persist entries or bound them differently.
    /// `None` disables caching entirely, which is also what
    /// [`CacheMode::NoStore`](crate::net::cache::CacheMode::NoStore) does per request.
    /// See [`cache`](mod@crate::net::cache).
    ///
    /// Native-only: on wasm32 the browser's `fetch()` has its own HTTP cache.
    #[cfg(not(target_arch = "wasm32"))]
    pub cache: Option<Arc<dyn HttpCache>>,

    /// Which proxy outgoing requests go through.
    ///
    /// Defaults to [`ProxyConfig::System`], which reads `HTTP_PROXY` and friends from the
    /// environment. Set [`ProxyConfig::Rules`] to configure proxies programmatically, or
    /// [`ProxyConfig::Disabled`] to connect directly and ignore the environment. See
    /// [`proxy`](mod@crate::net::proxy).
    ///
    /// Native-only: on wasm32 the browser's `fetch()` uses the user's own proxy settings.
    #[cfg(not(target_arch = "wasm32"))]
    pub proxy: ProxyConfig,

    /// Resolver for hostname lookups on outgoing connections.
    ///
    /// Defaults to `None`, which uses the system resolver. When set, it is the *only*
    /// resolver the underlying client consults — every lookup, including each redirect hop,
    /// passes through it, and connections go to exactly the addresses it returns. This makes
    /// it the enforcement point for SSRF policies (reject internal or link-local ranges by
    /// returning an error) and for address pinning against DNS rebinding. See
    /// [`dns`](mod@crate::net::dns).
    ///
    /// Through an HTTP proxy, or a `socks4a`/`socks5h` one, the proxy resolves the target name
    /// and this resolver only sees the proxy's host. An IP-literal target is still put to it.
    /// A policy on names has to go in [`FetcherContext::is_url_allowed`] as well when a proxy
    /// may be configured.
    ///
    /// [`FetcherContext::is_url_allowed`]: crate::net::fetcher_context::FetcherContext::is_url_allowed
    ///
    /// Native-only: on wasm32 the browser's `fetch()` owns name resolution.
    #[cfg(not(target_arch = "wasm32"))]
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,

    /// Retry of transient failures (connect errors, broken transfers, 502/503/504) for
    /// idempotent requests. Defaults to two retries with backoff; `None` disables.
    /// Overridable per request via [`FetchRequest::retry`]. See [`retry`](mod@crate::net::retry).
    pub retry: Option<RetryPolicy>,
}

impl Default for FetcherConfig {
    fn default() -> Self {
        Self {
            global_slots: 32,
            h1_per_origin: 6,
            h2_per_origin: 16,
            connect_timeout: Duration::from_secs(5),
            req_timeout: Duration::from_secs(60),
            read_idle_timeout: Duration::from_secs(15),
            total_body_timeout: Some(Duration::from_secs(180)),
            max_body_bytes: Some(64 * 1024 * 1024),
            stream_replay_limit: DEFAULT_REPLAY_LIMIT,
            redirect_timeout: Some(Duration::from_secs(30)),
            pool_max_idle_per_host: 6,
            pool_idle_timeout: Some(Duration::from_secs(90)),
            tcp_keepalive: Some(Duration::from_secs(60)),
            user_agent: Some(DEFAULT_USER_AGENT.to_string()),
            header_order: None,
            #[cfg(not(target_arch = "wasm32"))]
            hsts: Some(Arc::new(InMemoryHstsStore::new())),
            #[cfg(not(target_arch = "wasm32"))]
            tls_overrides: None,
            mixed_content: MixedContentPolicy::default(),
            allowed_bad_ports: Vec::new(),
            #[cfg(not(target_arch = "wasm32"))]
            cors_preflight_cache: Some(Arc::new(InMemoryPreflightCache::new())),
            credentials: Some(Arc::new(InMemoryCredentialStore::new())),
            #[cfg(not(target_arch = "wasm32"))]
            cache: Some(Arc::new(InMemoryHttpCache::new())),
            #[cfg(not(target_arch = "wasm32"))]
            proxy: ProxyConfig::default(),
            #[cfg(not(target_arch = "wasm32"))]
            dns_resolver: None,
            retry: Some(RetryPolicy::default()),
        }
    }
}

/// Shared state for a single in-flight unique fetch (one URL × method × headers × decode-flag).
///
/// Every coalesced subscriber holds an `Arc` to the same entry.  The entry lives in
/// `Fetcher::inflight_map` for the duration of the fetch and is removed when the fetch
/// completes (or is cancelled by all subscribers).
///
/// # Lifecycle
///
/// 1. **Leader** — the first request for a key creates the entry and starts the real HTTP fetch.
/// 2. **Followers** — subsequent requests with the same key join via `waiter.register()` without
///    starting a second fetch.  They receive the same result when the leader finishes, but for
///    the fragment of the final URL, which is each request's own unless a redirect named one.
///    A request that finds an entry every subscriber has cancelled does not join it: it replaces
///    the entry and leads a fresh fetch.
/// 3. **Cancellation** — each subscriber brings its own `CancellationToken`.  When one fires,
///    the subscriber's listener is taken out of the waiter and answered with
///    `NetError::Cancelled` at once (`Waiter::cancel`), and `dec_sub_and_maybe_cancel`
///    decrements `subs`.  One that has its stream already is cut off from the body instead
///    (`RequestEnd`).  If the count reaches zero (all subscribers cancelled),
///    `parent_cancel` is fired, which in turn cancels the in-progress HTTP request. It is a
///    child of the fetcher's shutdown token, so stopping the fetcher cancels it too.
/// 4. **Completion** — the leader removes the entry from the map (so new requests start a fresh
///    fetch instead of joining a waiter that is about to be drained), then calls
///    `waiter.finish(result)`, which fans the result out to all registered receivers.  `done` is
///    then cancelled to unblock any lingering child-cancel tasks.  A leader that panics does the
///    same with an error (`EndsFetch`).
pub struct FetchInflightEntry {
    /// Fires when *all* subscribers have cancelled or the fetcher shuts down, aborting the
    /// underlying HTTP request.
    parent_cancel: CancellationToken,
    /// Fan-out dispatcher: registers per-subscriber oneshot senders, delivers the result to all.
    waiter: Arc<Waiter>,
    /// Set to `true` if *any* subscriber requested streaming; the leader uses this to decide
    /// whether to call `perform_streaming` or `perform_buffered`.
    wants_streaming: AtomicBool,
    /// Count of currently active subscribers.  Decremented on cancellation; triggers
    /// `parent_cancel` when it reaches zero.
    subs: AtomicUsize,
    /// Cancelled by the leader after `waiter.finish()`: the fetch is over.
    done: CancellationToken,
    /// What the fetch reports to: every request waiting on it. Set by the leader before any
    /// other request can join.
    shared: std::sync::OnceLock<Arc<Shared>>,
    /// The request that started the fetch, which a request that joins reports in `Accepted`.
    leader: crate::types::RequestId,
}

impl FetchInflightEntry {
    /// Counts one more subscriber in, unless every subscriber has already cancelled or the
    /// fetcher shut down: either way the fetch is being torn down, and joining it would only
    /// hand the newcomer that cancellation. Returns whether the subscriber was counted in.
    #[inline]
    fn try_inc_sub(&self) -> bool {
        // Shutdown cancels `parent_cancel` without touching the count; a run restarted before
        // the old fetch left the map would otherwise join it.
        if self.parent_cancel.is_cancelled() {
            return false;
        }
        let mut n = self.subs.load(Ordering::Acquire);
        while n > 0 {
            match self
                .subs
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(now) => n = now,
            }
        }
        false
    }

    /// Decrements the subscriber count and, if this was the last subscriber, cancels the
    /// parent token to abort the in-progress HTTP request.
    #[inline]
    fn dec_sub_and_maybe_cancel(&self) {
        if self.subs.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.parent_cancel.cancel();
        }
    }
}

/// One pending fetch sitting in a priority lane of the [`Fetcher`] scheduler.
///
/// Items are enqueued by [`Fetcher::submit`] and dequeued by the [`Fetcher::run`] loop, which
/// picks the next item via weighted round-robin across the four priority queues.
struct QueueItem {
    /// What to fetch and how (URL, method, headers, body, priority, …).
    req: FetchRequest,
    /// `submit` removed a `user:password@` from `req.url`, to be reported once it is accepted.
    url_credentials_removed: bool,
    /// Per-request handle carrying the cancellation token for this specific subscriber.
    /// Distinct from `FetchInflightEntry::parent_cancel`, which fires only when *all*
    /// subscribers cancel; this token fires when just this one caller cancels.
    cancel: CancellationToken,
    /// One-shot channel back to the caller.  The run loop hands this to the
    /// [`FetchInflightEntry`] waiter; the result is sent when the fetch completes.
    reply: oneshot::Sender<FetchResult>,
    /// The clients, with the proxies in use at `submit`, which a proxy header the caller set is
    /// for, and the generation it may share a fetch in.
    client: ClientSlot,
}

/// Priority-scheduled fetcher with request coalescing, per-origin concurrency limits,
/// and fan-out to multiple subscribers.
///
/// Construct with [`Fetcher::new`], spawn [`Fetcher::run`] on a Tokio runtime, then
/// submit requests with [`Fetcher::fetch`], [`Fetcher::fetch_with_cancel`], or
/// [`Fetcher::submit`]. See the crate-level docs for a complete example.
pub struct Fetcher {
    /// The HTTP clients, one per network partition and credentials flag. They decode no bodies:
    /// a request that wants its body decoded has it decoded by `net::decode`, so raw and decoded
    /// requests share a client and its pool. Replaced by
    /// [`reset_connections`](Self::reset_connections) and
    /// [`reload_proxy_settings`](Self::reload_proxy_settings); every send asks for its client anew.
    client: ClientSlot,
    /// Held while the clients are replaced. A reset takes over the routes in use, so one that
    /// ends after a reload it began before would bring the old ones back.
    replacing: parking_lot::Mutex<()>,
    cfg: FetcherConfig,

    // The global and per-origin connection slots, handed out by priority. Shared with the
    // spawned fetch tasks, which wait on it and give slots back to it.
    slots: Arc<SlotPool>,

    q_high: tokio::sync::Mutex<VecDeque<QueueItem>>,
    q_norm: tokio::sync::Mutex<VecDeque<QueueItem>>,
    q_low: tokio::sync::Mutex<VecDeque<QueueItem>>,
    q_idle: tokio::sync::Mutex<VecDeque<QueueItem>>,

    inflight_map: Arc<DashMap<String, Arc<FetchInflightEntry>>>,

    wake: Notify,

    /// Set when [`run`](Self::run) has stopped, under all four lane locks, so a request
    /// submitted after that is answered at once instead of waiting for a loop that is gone.
    stopped: std::sync::atomic::AtomicBool,

    /// Numbers the requests that may not be coalesced, so each gets a key of its own.
    unshared: std::sync::atomic::AtomicU64,

    ctx: Arc<dyn FetcherContext>,

    built: Arc<ClientsBuilt>,
}

impl Fetcher {
    /// Creates a fetcher with the given configuration and lifecycle context.
    ///
    /// Use [`NullContext`](crate::NullContext) as the context if you don't need lifecycle
    /// callbacks. Fails if the configured concurrency limits are zero, or (native only) if the
    /// environment names a proxy that cannot be used; see `ProxyConfig::System`.
    pub fn new(config: FetcherConfig, ctx: Arc<dyn FetcherContext>) -> anyhow::Result<Self> {
        anyhow::ensure!(
            config.global_slots > 0,
            "FetcherConfig.global_slots must be >= 1"
        );
        anyhow::ensure!(
            config.h1_per_origin > 0,
            "FetcherConfig.h1_per_origin must be >= 1"
        );
        anyhow::ensure!(
            config.h2_per_origin > 0,
            "FetcherConfig.h2_per_origin must be >= 1"
        );

        let built = Arc::default();
        let client = client_slot(&config, &ctx, &built)?;

        Ok(Self {
            client,
            replacing: parking_lot::Mutex::new(()),
            cfg: config.clone(),
            slots: SlotPool::new(&config),
            q_high: tokio::sync::Mutex::new(VecDeque::new()),
            q_norm: tokio::sync::Mutex::new(VecDeque::new()),
            q_low: tokio::sync::Mutex::new(VecDeque::new()),
            q_idle: tokio::sync::Mutex::new(VecDeque::new()),
            inflight_map: Arc::new(DashMap::new()),
            wake: Notify::new(),
            stopped: std::sync::atomic::AtomicBool::new(false),
            unshared: std::sync::atomic::AtomicU64::new(0),
            ctx,
            built,
        })
    }

    /// Stops using the connections this fetcher has open, in every network partition: each send
    /// from now on goes through a new HTTP client, with an empty pool. Call it when where a name
    /// points has changed (a new DNS resolver, an override), or a pooled connection would keep
    /// going to the old address until it idles out.
    ///
    /// The new clients are built as the first ones were, from the same configuration, context and
    /// proxy routes. The platform's trust store is read again. The system's proxy settings are not
    /// read again: requests keep the routes read at `new`, or by the last
    /// [`reload_proxy_settings`](Self::reload_proxy_settings).
    ///
    /// Which client a request uses is decided at each send, not when it is submitted: a
    /// request still waiting for its slots, and the next redirect hop, retry or
    /// authentication re-send of one already under way, go out on a new client. What has
    /// been sent finishes where it is, on its connection, body included, and so does a retry
    /// the HTTP client makes on its own within that send. The old pool's idle
    /// connections are closed once no request sent through the old client is still waiting
    /// for its response headers.
    ///
    /// A request submitted from now on does not join a fetch of one submitted before, though they
    /// are the same request: it gets a fetch of its own.
    ///
    /// On wasm32 the browser owns the connections, and this changes nothing for them.
    ///
    /// It runs on the caller's thread and costs what the TLS setup in `new` cost, which is mostly
    /// reading the trust store. It fails if a client cannot be built, for instance when what
    /// `new` read from the platform has since become unusable; the old clients then stay in use.
    pub fn reset_connections(&self) -> anyhow::Result<()> {
        let _replacing = self.replacing.lock();
        let clients = reset_clients(&self.cfg, &self.ctx, &self.built, &self.client)?;
        self.client.replace(clients);
        Ok(())
    }

    /// Reads the system's proxy settings again, for a fetcher that goes by them
    /// (`ProxyConfig::System`, the default), and sends by them from now on. Call it when the
    /// network has changed: another Wi-Fi, a VPN that sets a proxy. The fetcher does not look for
    /// changes itself.
    ///
    /// They are read as [`new`](Self::new) reads them: from the environment of this process, and
    /// on macOS and Windows from the operating system when no variable names a proxy.
    ///
    /// With `ProxyConfig::Rules` or `ProxyConfig::Disabled` there is nothing to read, nor on
    /// wasm32, where the browser applies the user's settings: it returns `Ok` and changes nothing.
    ///
    /// Fails if a variable names a proxy that cannot be used. Then nothing changes either:
    /// requests keep their route and their connections.
    ///
    /// The HTTP clients are replaced with the settings, also when those turn out to be the same,
    /// so connections are opened anew, as after [`reset_connections`](Self::reset_connections).
    /// What has been sent finishes on the route it was sent by, and is reported by it. The next
    /// redirect hop, retry or authentication re-send of a request under way takes the new route.
    /// What a proxy was answered to its challenge is not sent to one that takes its place, nor is a
    /// `Proxy-Authorization` the caller set on a request submitted before the call. A request
    /// submitted after it does not join the fetch of one submitted before, as after a reset.
    ///
    /// A challenge that comes after the call from a proxy no longer used still goes to
    /// `FetcherContext::on_auth_challenge`.
    ///
    /// The platform's trust store is not read again. If the change can have brought other
    /// certificates, call `reset_connections` as well.
    ///
    /// It runs on the caller's thread, and waits there for a `reset_connections` or another
    /// reload that is still running.
    pub fn reload_proxy_settings(&self) -> anyhow::Result<()> {
        let _replacing = self.replacing.lock();
        if let Some(clients) = reloaded_clients(&self.cfg, &self.client)? {
            self.client.replace(clients);
        }
        Ok(())
    }

    // Weighted round-robin dequeue across the four priority lanes.
    // The 15-slot cycle gives approximate weights: High=8, Normal=4, Low=2, Idle=1.
    // When the preferred lane is empty the nearest non-empty lane is tried, then outward
    // (on a Low turn: Normal, High, Idle). This only orders a backlog the run loop finds: requests then
    // wait for slots in the `SlotPool`, which applies the same weights where the waiting is.
    fn pick_lane<'a>(
        &'a self,
        high: &'a mut VecDeque<QueueItem>,
        norm: &'a mut VecDeque<QueueItem>,
        low: &'a mut VecDeque<QueueItem>,
        idle: &'a mut VecDeque<QueueItem>,
        counter: &mut u8,
    ) -> Option<QueueItem> {
        let slot = *counter as usize;
        *counter = (*counter + 1) % 15;

        let try_pop = |q: &mut VecDeque<QueueItem>| q.pop_front();

        match slot {
            0..=7 => try_pop(high)
                .or_else(|| try_pop(norm))
                .or_else(|| try_pop(low))
                .or_else(|| try_pop(idle)),
            8..=11 => try_pop(norm)
                .or_else(|| try_pop(high))
                .or_else(|| try_pop(low))
                .or_else(|| try_pop(idle)),
            12..=13 => try_pop(low)
                .or_else(|| try_pop(norm))
                .or_else(|| try_pop(high))
                .or_else(|| try_pop(idle)),
            _ => try_pop(idle)
                .or_else(|| try_pop(low))
                .or_else(|| try_pop(norm))
                .or_else(|| try_pop(high)),
        }
    }

    /// Mark the fetcher stopped and answer everything still queued: under all four lane locks,
    /// so no `submit` can slip a request in between.
    async fn stop_queue(&self) {
        let mut high = self.q_high.lock().await;
        let mut norm = self.q_norm.lock().await;
        let mut low = self.q_low.lock().await;
        let mut idle = self.q_idle.lock().await;
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        for lane in [&mut *high, &mut *norm, &mut *low, &mut *idle] {
            for item in lane.drain(..) {
                let _ = item.reply.send(FetchResult::Error(NetError::Cancelled(
                    "fetcher shut down before the request was sent".into(),
                )));
            }
        }
    }

    /// Submit a request and await its result.
    ///
    /// Convenience over [`submit`](Self::submit): Reply channel internally
    /// so a fetch is a single call on a built [`FetchRequest`]. The request cannot
    /// be cancelled individually; use [`fetch_with_cancel`](Self::fetch_with_cancel) for that.
    ///
    /// Requires the [`run`](Self::run) loop to be running; if the fetcher stops before
    /// delivering, this resolves to a [`FetchResult::Error`].
    pub async fn fetch(&self, req: FetchRequest) -> FetchResult {
        self.fetch_with_cancel(req, CancellationToken::new()).await
    }

    /// Like [`fetch`](Self::fetch), with a caller-supplied cancellation token for this
    /// subscriber. Cancelling the token makes this call return at once with
    /// [`NetError::Cancelled`], unless the result had already been handed to it; the
    /// underlying HTTP request is aborted once all subscribers have cancelled.
    ///
    /// The token also ends a stream this call returned, until its body has arrived whole. Every
    /// reader made from the result, a clone of it included, gets [`NetError::Cancelled`] at its
    /// next read. Other callers of a shared fetch read on, and the download stops when nobody
    /// else can read it. One that has yet to subscribe still gets the whole body: the download
    /// waits for it at the replay limit, for as long as the read idle timeout allows. Once the
    /// request has ended the token does nothing: what is left of the body can still be read.
    pub async fn fetch_with_cancel(
        &self,
        req: FetchRequest,
        cancel: CancellationToken,
    ) -> FetchResult {
        let (tx, rx) = oneshot::channel();
        self.submit(req, cancel, tx).await;
        rx.await.unwrap_or_else(|_| {
            FetchResult::Error(NetError::Cancelled(
                "fetcher stopped before delivering a result".into(),
            ))
        })
    }

    /// Enqueues a request with a caller-supplied handle and reply channel.
    ///
    /// This is the lowest-level entry point: the caller controls the [`CancellationToken`]
    /// and receives the [`FetchResult`] on `reply_tx`. The token also ends a stream it receives,
    /// as [`fetch_with_cancel`](Self::fetch_with_cancel) describes.
    /// Most callers want [`fetch`](Self::fetch) or [`fetch_with_cancel`](Self::fetch_with_cancel).
    pub async fn submit(
        &self,
        req: FetchRequest,
        cancel: CancellationToken,
        reply_tx: oneshot::Sender<FetchResult>,
    ) {
        let client = self.client.for_request();
        let mut req = req;
        // Before anything keys on the method: the coalescing key, the cache and every policy
        // compare against the uppercase methods.
        req.method = crate::net::fetch::normalize_method(req.method);
        // So a `{:?}` of the request anywhere prints credentials redacted.
        crate::net::utils::mark_sensitive(&mut req.headers);
        // Here, not in the chain: every event, span and policy call below sees `req.url`.
        let url_credentials_removed = crate::net::fetch::strip_url_credentials(&mut req.url);
        log::debug!(
            "Submitting fetch request {} {} {}",
            req.req_id,
            req.method,
            short_url(&req.url, 200)
        );

        let mut lane = match req.priority {
            Priority::High => self.q_high.lock().await,
            Priority::Normal => self.q_norm.lock().await,
            Priority::Low => self.q_low.lock().await,
            Priority::Idle => self.q_idle.lock().await,
        };
        // Read under the lane lock, which `run` holds while it sets the flag and empties the
        // lanes: a request is either drained and answered by it, or sees the flag here.
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            drop(lane);
            let _ = reply_tx.send(FetchResult::Error(NetError::Cancelled(
                "fetcher shut down".into(),
            )));
            return;
        }
        lane.push_back(QueueItem {
            req,
            url_credentials_removed,
            cancel,
            reply: reply_tx,
            client,
        });
        self.wake.notify_one();
    }

    /// Runs the scheduler loop until `shutdown` is cancelled.
    ///
    /// Dequeues requests via weighted round-robin across the four priority lanes and
    /// spawns fetch tasks subject to the global and per-origin concurrency limits. A task
    /// waiting for its slots keeps its priority: a freed slot goes to the highest lane that
    /// can use it, first come first served within a lane.
    /// Spawn this on a Tokio runtime before calling [`fetch`](Self::fetch).
    ///
    /// When it stops, every request still waiting in a lane is answered with
    /// [`NetError::Cancelled`], and so is any submitted afterwards, until `run` is called again.
    /// Fetches already under way are cancelled too, streamed bodies included.
    ///
    /// Calling `run` reopens the queue there and then, not when the loop is first polled: a
    /// request submitted between a restart and the spawned loop's first turn waits for it
    /// instead of being cancelled as if the fetcher were still stopped. That holds when `run`
    /// is called before the loop is handed to the runtime, `tokio::spawn(fetcher.clone().run(t))`;
    /// called inside a spawned block, `async move { f.run(t).await }`, it reopens only once
    /// that block runs.
    pub fn run(
        self: Arc<Self>,
        shutdown: CancellationToken,
    ) -> impl std::future::Future<Output = ()> {
        self.stopped
            .store(false, std::sync::atomic::Ordering::Release);
        async move { self.run_loop(shutdown).await }
    }

    /// The scheduler loop [`run`](Self::run) returns, with the queue already reopened.
    async fn run_loop(&self, shutdown: CancellationToken) {
        let mut lane_counter: u8 = 0;

        loop {
            if shutdown.is_cancelled() {
                self.stop_queue().await;
                break;
            }
            self.queue_revalidations().await;

            let Some(QueueItem {
                mut req,
                url_credentials_removed,
                cancel,
                reply: reply_tx,
                client,
            }) = self.next_item(&mut lane_counter).await
            else {
                self.wait_for_work(&shutdown).await;
                continue;
            };
            // What the caller asked for, before anything below rewrites it.
            let requested = req.url.clone();
            let upgraded = self.admit(&mut req);

            let partition = network_partition(&self.ctx, &req);
            let key_str = self.coalescing_key(&req, &partition, client.generation());
            let end = Arc::new(RequestEnd::default());
            let (inflight_entry, is_leader, listener) =
                self.join_inflight(&key_str, &req, reply_tx, &end, &shutdown);
            let (lifecycle, shared) = self.accept(
                end,
                &req,
                &requested,
                url_credentials_removed,
                upgraded,
                is_leader,
                &inflight_entry,
            );
            watch_caller(&inflight_entry, listener, cancel, lifecycle);

            if req.streaming {
                inflight_entry
                    .wants_streaming
                    .store(true, Ordering::Relaxed);
            }

            let Some(shared) = shared else {
                continue;
            };
            // The fetch reports to every request waiting on it.
            let observer: Arc<dyn NetObserver + Send + Sync> = shared;

            if self
                .refuse(&req, &observer, &key_str, &inflight_entry)
                .await
            {
                continue;
            }

            self.spawn_fetch(
                req,
                client,
                &partition,
                observer,
                key_str,
                inflight_entry,
                &shutdown,
            );
        }
    }

    /// The next request to start, picked across the lanes by weighted round-robin.
    async fn next_item(&self, lane_counter: &mut u8) -> Option<QueueItem> {
        let mut high = self.q_high.lock().await;
        let mut norm = self.q_norm.lock().await;
        let mut low = self.q_low.lock().await;
        let mut idle = self.q_idle.lock().await;
        self.pick_lane(&mut high, &mut norm, &mut low, &mut idle, lane_counter)
    }

    /// Settles `req` before it is keyed: the mixed-content policy and the upgrade of an HSTS
    /// host's URL. Returns why the URL was upgraded, if it was.
    fn admit(&self, req: &mut FetchRequest) -> Option<UpgradeReason> {
        // Pin the mixed-content policy to its resolved value before keying, so a request that
        // inherits the fetcher default and one that names the same policy explicitly land in
        // the same coalescing bucket instead of needlessly splitting.
        let policy = effective_mixed_content(req, &self.cfg);
        req.mixed_content = Some(policy);

        // Upgrade before the key is derived, or an http:// and an https:// request for the
        // same HSTS host hash to different keys and run as two fetches instead of coalescing
        // onto one. Also fixes the origin used for the per-origin limit below.
        let upgraded = self.hsts_upgrade(&req.url)?;
        // Fetch judges mixed content first (main fetch steps 6 and 7), on the URL as requested,
        // and applies HSTS (step 10) to what is still `http` after that.
        let reason = match hop_checks(
            &req.url,
            policy,
            req.requester(),
            req.destination,
            submits_form(req),
            &self.cfg.allowed_bad_ports,
        ) {
            // Left as it is, for `refuse` to block.
            HopCheck::Reject(_) => return None,
            HopCheck::Proceed(target) if target != req.url => UpgradeReason::MixedContent,
            HopCheck::Proceed(_) => {
                req.before_hsts = Some(req.url.clone());
                UpgradeReason::Hsts
            }
        };
        req.url = upgraded;
        // Reported to the request once it is accepted, below: the redirect loop only sees
        // the `https` URL and has nothing left to report.
        Some(reason)
    }

    /// The key requests coalesce on: the same key, the same fetch. With the `generation` of the
    /// request's clients in it, a request made after
    /// [`reset_connections`](Self::reset_connections) or
    /// [`reload_proxy_settings`](Self::reload_proxy_settings) joins no fetch from before.
    fn coalescing_key(&self, req: &FetchRequest, partition: &str, generation: u64) -> String {
        let key_opt = req.request_key(&self.ctx.cookie_jar_key(req.reference), partition);
        match key_opt {
            Some(k) => format!("{generation} {k}"),
            // A request that may not share a fetch (a POST, a streamed body) gets a key
            // no other request has. A counter, not the clock: two identical POSTs on
            // one clock tick would otherwise share a key, and the second body would
            // never be sent.
            None => format!(
                "{} {} #{}",
                req.method,
                req.url,
                self.unshared
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ),
        }
    }

    /// Joins the fetch in flight under `key_str`, or starts a new one with this request as its
    /// leader. Returns the entry, whether this request leads it, and its listener there.
    fn join_inflight(
        &self,
        key_str: &str,
        req: &FetchRequest,
        reply_tx: oneshot::Sender<FetchResult>,
        end: &Arc<RequestEnd>,
        shutdown: &CancellationToken,
    ) -> (Arc<FetchInflightEntry>, bool, u64) {
        // Register the reply channel while still holding the DashMap entry guard.
        // `register` is synchronous (no await), so holding the shard lock here is safe. The
        // leader removes the entry from the map *before* draining the waiter, and entry() and
        // remove() serialize on the shard lock — so a follower that finds the entry here is
        // guaranteed to register before the drain; otherwise it finds the map vacant and
        // becomes the leader of a fresh fetch. Registering after releasing the guard would
        // leave a window where the result is lost and the subscriber gets a RecvError.
        //
        // An entry whose subscribers have all cancelled stays in the map until its leader
        // has wound down. A request that finds one (a caller retrying right after it
        // cancelled, say) takes its place and leads a fresh fetch; the old leader only ever
        // removes its own entry, so it leaves the new one alone.
        let new_entry = |req: &FetchRequest| {
            Arc::new(FetchInflightEntry {
                parent_cancel: shutdown.child_token(),
                waiter: Arc::new(Waiter::new()),
                wants_streaming: AtomicBool::new(req.streaming),
                done: CancellationToken::new(),
                subs: AtomicUsize::new(1),
                shared: std::sync::OnceLock::new(),
                leader: req.req_id,
            })
        };
        match self.inflight_map.entry(key_str.to_string()) {
            Entry::Occupied(entry) if entry.get().try_inc_sub() => {
                let arc = entry.get().clone();
                let listener =
                    arc.waiter
                        .register(reply_tx, req.streaming, req.url.fragment(), end.clone());
                (arc, false, listener)
            }
            Entry::Occupied(mut entry) => {
                let arc = new_entry(req);
                let listener =
                    arc.waiter
                        .register(reply_tx, req.streaming, req.url.fragment(), end.clone());
                entry.insert(arc.clone());
                (arc, true, listener)
            }
            Entry::Vacant(v) => {
                let arc = new_entry(req);
                let listener =
                    arc.waiter
                        .register(reply_tx, req.streaming, req.url.fragment(), end.clone());
                v.insert(arc.clone());
                (arc, true, listener)
            }
        }
    }

    /// Starts the request's lifecycle, reports the credentials `submit` removed from its URL and
    /// an upgrade by [`admit`](Self::admit), and ties it to the fetch: a leader returns the
    /// fetch's [`Shared`] observer, a follower attaches to it.
    #[allow(clippy::too_many_arguments)]
    fn accept(
        &self,
        end: Arc<RequestEnd>,
        req: &FetchRequest,
        requested: &Url,
        url_credentials_removed: bool,
        upgraded: Option<UpgradeReason>,
        is_leader: bool,
        inflight_entry: &FetchInflightEntry,
    ) -> (Arc<Lifecycle>, Option<Arc<Shared>>) {
        // Every request has its own lifecycle, a follower's included: it reports from
        // `Accepted` to its own end (see `lifecycle`), and is its reference's outstanding
        // work for as long. A background revalidation is no work of the reference's: the
        // request it refreshes a response for has already been answered.
        let observer = if req.background_revalidation.is_some() {
            self.ctx
                .background_observer_for(req.reference, req.req_id, req.kind, req.initiator)
        } else {
            self.ctx
                .observer_for(req.reference, req.req_id, req.kind, req.initiator)
        };
        let lifecycle = Lifecycle::accept(
            end,
            observer,
            requested.clone(),
            (!is_leader).then_some(inflight_entry.leader),
            req.background_revalidation
                .is_none()
                .then(|| (self.ctx.clone(), req.reference)),
        );
        if url_credentials_removed {
            lifecycle.on_event(NetEvent::RequestModified {
                url: requested.clone(),
                change: crate::net::types::RequestChange::UrlCredentialsRemoved,
            });
        }
        if let Some(reason) = upgraded {
            lifecycle.on_event(NetEvent::SecurityUpgraded {
                from: requested.clone(),
                to: req.url.clone(),
                reason,
            });
        }
        let shared = if is_leader {
            let shared = Shared::new(lifecycle.clone());
            let _ = inflight_entry.shared.set(shared.clone());
            Some(shared)
        } else {
            // The leader set it in this same loop, before any request could join.
            if let Some(shared) = inflight_entry.shared.get() {
                shared.attach(lifecycle.clone());
            }
            None
        };
        (lifecycle, shared)
    }

    /// The pre-flight checks for a leader's request. Returns whether it was refused, in which
    /// case every request waiting on it has been answered.
    async fn refuse(
        &self,
        req: &FetchRequest,
        observer: &Arc<dyn NetObserver + Send + Sync>,
        key_str: &str,
        inflight_entry: &Arc<FetchInflightEntry>,
    ) -> bool {
        // Pre-flight checks. Only the leader ever sends bytes, so only the leader evaluates
        // them; rejecting here avoids waiting on a connection slot for a request that will
        // never go out. The same `hop_checks` runs per hop inside `get_with_redirects`, which
        // is what catches redirect targets — so this cannot reject anything the enforcement
        // path would have allowed. The upgraded URL is discarded here; the redirect loop
        // recomputes and applies it.
        let reject = match hop_checks(
            &req.url,
            effective_mixed_content(req, &self.cfg),
            req.requester(),
            req.destination,
            submits_form(req),
            &self.cfg.allowed_bad_ports,
        ) {
            HopCheck::Reject(reason) => Some(reason),
            HopCheck::Proceed(target) => {
                (!self.ctx.is_url_allowed(&target)).then_some(BlockReason::UrlPolicy)
            }
        };

        let Some(reason) = reject else {
            return false;
        };
        // `Blocked` names the cause; `Failed` ends the request, as on any other path
        // (see `NetEvent::Blocked`).
        let error = blocked(observer, req.url.clone(), reason);
        observer.on_event(NetEvent::Failed {
            url: req.url.clone(),
            error: anyhow::Error::new(error.clone()),
        });
        let err = FetchResult::Error(error);
        // Remove before finish — see the registration comment in `join_inflight` for the
        // ordering.
        self.inflight_map
            .remove_if(key_str, |_, e| Arc::ptr_eq(e, inflight_entry));
        inflight_entry.waiter.finish(err, None).await;
        inflight_entry.done.cancel();
        true
    }

    /// Queues the leader's request for its slots and spawns the task that performs it and
    /// hands the result to every request waiting on it.
    #[allow(clippy::too_many_arguments)]
    fn spawn_fetch(
        &self,
        req: FetchRequest,
        client: ClientSlot,
        partition: &str,
        observer: Arc<dyn NetObserver + Send + Sync>,
        key_str: String,
        inflight_entry: Arc<FetchInflightEntry>,
        shutdown: &CancellationToken,
    ) {
        let pool = self.slots.clone();
        // Join the line for slots here, in dequeue order, rather than in the spawned task:
        // tasks start in no particular order, which would shuffle requests of one lane.
        let ticket = self.slots.enqueue(partition, &req.url, req.priority);
        let built = self.built.clone();
        let cfg = self.cfg.clone();
        let ends = EndsFetch {
            inflight: self.inflight_map.clone(),
            key: key_str,
            entry: inflight_entry.clone(),
            observer: observer.clone(),
            url: req.url.clone(),
        };
        let inflight_entry2 = inflight_entry.clone();
        let shutdown_child = shutdown.clone();
        let req_for_task = req.clone();
        let cancel_parent = inflight_entry2.parent_cancel.clone();
        let ctx_clone = self.ctx.clone();

        let title = format!("Fetcher: {}", short_url(&req.url, 80));
        let task_shutdown = shutdown.clone();
        let task = async move {
            // Priority is applied here, where fetches wait: the pool hands a freed slot to
            // the highest lane that can use it (see `slots`). Waiting ends early on
            // shutdown, or once every subscriber has cancelled. Either way the entry below
            // is still cleaned up like a finished fetch, so nothing stays in the in-flight
            // map and every listener hears.
            let acquire = async {
                tokio::select! {
                    s = ticket.wait() => s,
                    _ = shutdown_child.cancelled() => None,
                    _ = cancel_parent.cancelled() => None,
                }
            };
            // Held here until the task ends, or by the body of a streamed fetch.
            let mut held = acquire.await;

            let should_stream =
                req.streaming || inflight_entry2.wants_streaming.load(Ordering::Relaxed);

            let result = if held.is_none() {
                let why = if shutdown_child.is_cancelled() {
                    "fetcher shut down before the request was sent"
                } else {
                    "cancelled before the request was sent"
                };
                // The request ends here, so it says so, as a cancel anywhere later does.
                observer.on_event(NetEvent::Cancelled {
                    url: req_for_task.url.clone(),
                    reason: why,
                });
                Err(NetError::Cancelled(why.into()))
            } else if let (true, Some(slot_guards)) = (should_stream, held.take()) {
                perform_streaming(
                    &client,
                    observer.clone(),
                    &req_for_task,
                    &cfg,
                    cancel_parent.clone(),
                    ctx_clone.clone(),
                    pool.clone(),
                    built.clone(),
                    slot_guards,
                )
                .await
            } else {
                perform_buffered(
                    &client,
                    observer.clone(),
                    &req_for_task,
                    &cfg,
                    cancel_parent.clone(),
                    ctx_clone.clone(),
                    pool.clone(),
                    built.clone(),
                )
                .await
            };

            let fr = match &result {
                Ok(fetch_result) => fetch_result.clone(),
                Err(e) => FetchResult::Error(e.clone()),
            };

            // Remove from the map before draining the waiter: entry() and remove() serialize
            // on the shard lock, so any follower that found this entry has already registered,
            // and later arrivals find the map vacant and start a fresh fetch instead. Only
            // this fetch's own entry: one that replaced it after every subscriber here
            // cancelled belongs to another leader.
            ends.leave_map();

            // A buffered caller of a streamed fetch gets the cap it has on its own. `max_bytes`
            // is part of the coalescing key, so the leader's is every caller's.
            let buffered_cap = req_for_task.max_bytes.or(cfg.max_body_bytes);
            inflight_entry2.waiter.finish(fr, buffered_cap).await;

            inflight_entry2.done.cancel();

            drop(held);
        };
        spawn_named(&title, FETCHER_SHUTDOWN.scope(task_shutdown, task));
    }
}

/// Held by the task of a fetch. Ends the fetch when that task is dropped before it did: it
/// panicked, or its runtime shut down. Nobody else would take the entry out of the in-flight
/// map, and every later request like it would join and wait as well.
struct EndsFetch {
    inflight: Arc<DashMap<String, Arc<FetchInflightEntry>>>,
    key: String,
    entry: Arc<FetchInflightEntry>,
    observer: Arc<dyn NetObserver + Send + Sync>,
    url: Url,
}

impl EndsFetch {
    /// Takes this fetch's entry out of the map, unless another has replaced it.
    fn leave_map(&self) {
        self.inflight
            .remove_if(&self.key, |_, e| Arc::ptr_eq(e, &self.entry));
    }
}

impl Drop for EndsFetch {
    fn drop(&mut self) {
        if self.entry.done.is_cancelled() {
            return;
        }
        let error = dropped_task_error();
        let url = self.url.clone();
        self.observer.on_event(match &error {
            NetError::Cancelled(_) => NetEvent::Cancelled {
                url,
                reason: TASK_DROPPED,
            },
            _ => NetEvent::Failed {
                url,
                error: anyhow::Error::new(error.clone()),
            },
        });
        // Remove before answering, as in `spawn_fetch`.
        self.leave_map();
        self.entry.waiter.fail(error);
        self.entry.done.cancel();
    }
}

/// Watches this caller until its request has ended; see the comment inside.
fn watch_caller(
    inflight_entry: &Arc<FetchInflightEntry>,
    listener: u64,
    cancel: CancellationToken,
    lifecycle: Arc<Lifecycle>,
) {
    // Watches this caller until its request has ended. A caller that cancels ends its own
    // request there and then, even while others still want the result. If it has its stream
    // already, that ends too; what it has of a body that arrived whole is not taken back.
    let child_cancel = cancel.clone();
    let entry_for_cancel = inflight_entry.clone();
    let ended = lifecycle.ended();
    let caller = lifecycle.clone();
    platform::spawn(async move {
        tokio::select! {
            _ = child_cancel.cancelled() => {
                caller.cancel(|| {
                    // Only a caller still waiting counts out of the fetch: the body of one
                    // that has its stream stops by itself once nobody can read it.
                    if entry_for_cancel.waiter.cancel(
                        listener,
                        NetError::Cancelled(CANCELLED_BY_CALLER.into()),
                    ) {
                        entry_for_cancel.dec_sub_and_maybe_cancel();
                    }
                    if let Some(shared) = entry_for_cancel.shared.get() {
                        shared.detach(&caller);
                    }
                });
            }
            _ = ended.cancelled() => {}
        }
    });
    drop(lifecycle);
}

/// The mixed content policy in force for `req`: its own override if it set one, otherwise the
/// fetcher-wide default.
///
/// Must stay consistent with the discriminator built into
/// [`FetchRequest::generate_request_key`] — two requests that resolve to different policies have
/// to land in different coalescing buckets, or one could inherit the other's verdict.
fn effective_mixed_content(req: &FetchRequest, cfg: &FetcherConfig) -> MixedContentPolicy {
    req.mixed_content.unwrap_or(cfg.mixed_content)
}

/// Whether `req` counts as a form submission for the mixed content check. A revalidation asks its
/// chain: a `POST` may have been redirected to the `GET` it sends.
fn submits_form(req: &FetchRequest) -> bool {
    match req.background_revalidation {
        Some(ref from) => from.form_submission,
        None => req.form_submission || is_form_submission(&req.method),
    }
}

/// Where the fetch of `req` starts.
fn start_url(req: &FetchRequest) -> StartUrl {
    StartUrl {
        url: req.url.clone(),
        before_hsts: req.before_hsts.clone(),
    }
}

/// The `Accept` value sent for a destination when the caller did not set one: the values
/// [Fetch §4.1] gives, `*/*` for every destination it does not name. Servers negotiate on it,
/// so a URL that can answer with either HTML or JSON is told which one is wanted, and an image
/// URL is not told about a format the engine may not decode. A caller that wants another value
/// sets its own `Accept`.
///
/// Every value here is CORS-safelisted ([Fetch] §4.6), so setting one never turns a simple
/// cross-origin request into a preflighted one.
///
/// [Fetch §4.1]: https://fetch.spec.whatwg.org/#fetching
/// [Fetch]: https://fetch.spec.whatwg.org/#cors-safelisted-request-header
fn default_accept(destination: RequestDestination) -> &'static str {
    use RequestDestination as D;
    match destination {
        D::Document | D::Iframe | D::Frame => {
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        }
        D::Image => "image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5",
        D::Json => "application/json,*/*;q=0.5",
        D::Style => "text/css,*/*;q=0.1",
        _ => "*/*",
    }
}

/// Build a [`RequestInit`] from a [`FetchRequest`], injecting a `Content-Type` header from
/// the body descriptor when the headers don't already contain one, and carrying the request's
/// initiating origin plus the fetcher's mixed content policy down to the redirect loop.
/// `streaming` is how the fetch is performed, which a streaming caller that joined a buffered
/// request changes: not the leading request's own `streaming`.
fn make_request_init(req: &FetchRequest, cfg: &FetcherConfig, streaming: bool) -> RequestInit {
    let mut headers = req.headers.clone();

    // `accept` and `accept-encoding` are set here rather than left to the HTTP client.
    //
    // The client would otherwise add both itself -- `accept: */*` from the default header map
    // it is constructed with, `accept-encoding` from the codecs it was compiled with -- and it
    // merges those defaults when the request executes, after the point anything can read them
    // (reqwest `Client::execute_request`, not `RequestBuilder::build`). That left them as the
    // headers this stack genuinely sent and could not report, and an inspector that shows every
    // header except two is worse than useless, because nothing tells you which two are missing.
    //
    // Writing them here makes them true by construction instead of by guesswork: these are the
    // values that go on the wire, and `NetEvent::RequestSent` carries them like any other
    // header. Both are inserted only when the caller did not set one, which is also how the
    // client would have treated them.
    if !headers.contains_key(header::ACCEPT) {
        // What the client would send is a bare `*/*` for everything. A destination-shaped
        // value is what a browser sends and what content negotiation expects, so a server
        // choosing between an HTML and a JSON representation gets told which one is wanted.
        if let Ok(value) = default_accept(req.destination).parse() {
            headers.insert(header::ACCEPT, value);
        }
    }
    // `accept-encoding` is set with the other headers the fetcher owns, once a caller's
    // forbidden headers are gone (`get_with_redirects`).

    let body = req.body.as_ref().map(|b| {
        if let Some(ref ct) = b.content_type {
            if !headers.contains_key(header::CONTENT_TYPE) {
                if let Some(val) = crate::net::utils::header_value(ct) {
                    headers.insert(header::CONTENT_TYPE, val);
                }
            }
        }
        b.clone()
    });
    let init = RequestInit::new(req.method.clone(), headers, body)
        .with_mixed_content(req.origin.clone(), effective_mixed_content(req, cfg))
        .with_form_submission(req.form_submission)
        .with_inherited_upgrade_origins(req.inherited_upgrade_origins.clone())
        .with_secure_ancestor(req.secure_ancestor)
        .with_referrer(req.referrer.clone(), req.referrer_policy)
        .with_fetch_metadata(req.destination, req.mode, req.initiator == Initiator::User)
        .with_credentials(req.credentials)
        .with_cache(req.cache_mode, req.auto_decode)
        .with_header_order(
            req.header_order
                .clone()
                .or_else(|| cfg.header_order.clone()),
        )
        // The client has the fetcher's timeout as well, but does not hold a body to it while that
        // is decoded. On wasm32 it is not applied, and passing it on would.
        .with_timeout(
            req.req_timeout
                .or(platform::HEADERS_DEADLINE.then_some(cfg.req_timeout)),
        )
        .with_headers_timeout(headers_timeout(req, cfg, streaming))
        .with_redirect_timeout(req.redirect_timeout.unwrap_or(cfg.redirect_timeout))
        .with_body_timeouts(
            Some(effective_read_idle_timeout(req, cfg)),
            effective_total_body_timeout(req, cfg),
        )
        .with_max_bytes(req.max_bytes);
    match req.background_revalidation.clone() {
        Some(from) => init.as_background_revalidation(from),
        None => init,
    }
}

/// For a streamed fetch, the request timeout as a deadline for the response headers only.
/// A streamed body takes as long as it takes -- a large download outlasts any request timeout --
/// and is bounded by the read idle and total body timeouts instead. A buffered request keeps
/// the request timeout over headers and body. On wasm32 the browser's `fetch()` has no
/// separate deadline for headers, so nothing changes there.
fn headers_timeout(req: &FetchRequest, cfg: &FetcherConfig, streaming: bool) -> Option<Duration> {
    if !platform::HEADERS_DEADLINE || !streaming {
        return None;
    }
    Some(req.req_timeout.unwrap_or(cfg.req_timeout))
}

/// The read idle timeout in force for `req`: its own override, else the fetcher's.
fn effective_read_idle_timeout(req: &FetchRequest, cfg: &FetcherConfig) -> Duration {
    req.read_idle_timeout.unwrap_or(cfg.read_idle_timeout)
}

/// The total body timeout in force for `req`: its own override, else the fetcher's. The
/// override can lift the deadline as well as set one.
fn effective_total_body_timeout(req: &FetchRequest, cfg: &FetcherConfig) -> Option<Duration> {
    req.total_body_timeout.unwrap_or(cfg.total_body_timeout)
}

/// A body reader that keeps the fetch's slots until it is dropped: when the stream has been
/// read to its end, failed, or been given up.
struct HoldsSlots<R> {
    inner: R,
    _slots: Slots,
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for HoldsSlots<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

/// Build the `NetPolicy` for a fetcher request: context hooks, HSTS, CORS preflight cache and
/// the protocol sink that updates the per-origin limits. The cookie hooks are asked on behalf of
/// `req`'s reference. On wasm32 the sink is never called
/// (reqwest's wasm Response has no version), so origins stay at the h1 limit there; the browser
/// does the actual connection management anyway.
fn build_policy(
    req: &FetchRequest,
    cfg: &FetcherConfig,
    ctx: &Arc<dyn FetcherContext>,
    origins: Arc<SlotPool>,
    built: &Arc<ClientsBuilt>,
    client: &ClientSlot,
) -> NetPolicy {
    let hint_origins = origins.clone();
    // The partition of the hop under way, for the two hooks that only get its URL.
    let partition = Arc::new(parking_lot::Mutex::new(String::new()));
    let (seen_in, known_in) = (partition.clone(), partition.clone());
    let policy = NetPolicy::from_context(ctx, req.reference)
        .with_protocol_sink(Box::new(move |url, version| {
            origins.observe(&seen_in.lock(), url, version)
        }))
        .with_protocol_hint(Box::new(move |url| {
            hint_origins.speaks_h2(&known_in.lock(), url)
        }))
        .with_credential_store(cfg.credentials.clone())
        .with_allowed_bad_ports(cfg.allowed_bad_ports.clone())
        // The same user agent `build_client` puts on the clients. Passed along only so
        // `NetEvent::RequestSent` can report it: reqwest merges a client default when the
        // request is executed and never exposes it for reading, so without this an observer
        // sees a request with no user agent on it at all.
        .with_user_agent(cfg.user_agent.as_deref());
    platform::native_policy(policy, req, cfg, ctx, built, client, partition)
}

/// Request override if set, else the fetcher's.
fn effective_retry<'a>(req: &'a FetchRequest, cfg: &'a FetcherConfig) -> Option<&'a RetryPolicy> {
    match &req.retry {
        Some(own) => own.as_ref(),
        None => cfg.retry.as_ref(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn perform_streaming(
    client: &ClientSlot,
    observer: Arc<dyn NetObserver + Send + Sync>,
    req: &FetchRequest,
    cfg: &FetcherConfig,
    cancel: CancellationToken,
    ctx: Arc<dyn FetcherContext>,
    origins: Arc<SlotPool>,
    built: Arc<ClientsBuilt>,
    slots: Slots,
) -> Result<FetchResult, NetError> {
    let end = BodyEndView::new(observer);
    let observer: Arc<dyn NetObserver + Send + Sync> = end.clone();
    // Only the header phase is retried; the body goes straight to the caller.
    let ResponseTop {
        meta,
        peek_buf,
        body_deadline,
        reader,
    } = retry::with_retries(
        effective_retry(req, cfg),
        &req.method,
        &req.url,
        &cancel,
        &observer,
        |observer| {
            fetch_response_top(
                client.clone(),
                start_url(req),
                make_request_init(req, cfg, true),
                cancel.clone(),
                observer,
                build_policy(req, cfg, &ctx, origins.clone(), &built, client),
            )
        },
        |top| (top.meta.status, &top.meta.headers),
    )
    .await?;

    let opts = ReaderOptions {
        capacity: SHARED_MAX_CAPACITY,
        buf_size: 16 * 1024,
        cancel: Some(cancel.clone()),
        idle_timeout: Some(effective_read_idle_timeout(req, cfg)),
        // What is left of the body's budget: the peek window already spent some of it.
        total_timeout: body_deadline
            .map(|deadline| deadline.saturating_duration_since(timer::Instant::now())),
        // The peek was already read off the stream; it counts towards the cap. A body of
        // exactly max_bytes is delivered in full.
        max_size: req.max_bytes.map(|max| max as u64),
        already_read: peek_buf.len() as u64,
        replay_limit: cfg.stream_replay_limit,
    };

    let reader = HoldsSlots {
        inner: reader,
        _slots: slots,
    };
    Ok(FetchResult::Stream {
        meta,
        peek_buf,
        shared: SharedBody::from_reader_with(reader, opts, move |e| end.fail(e)),
    })
}

#[allow(clippy::too_many_arguments)]
async fn perform_buffered(
    client: &ClientSlot,
    observer: Arc<dyn NetObserver + Send + Sync>,
    req: &FetchRequest,
    cfg: &FetcherConfig,
    cancel: CancellationToken,
    ctx: Arc<dyn FetcherContext>,
    origins: Arc<SlotPool>,
    built: Arc<ClientsBuilt>,
) -> Result<FetchResult, NetError> {
    let (meta, body) = retry::with_retries(
        effective_retry(req, cfg),
        &req.method,
        &req.url,
        &cancel,
        &observer,
        |observer| {
            fetch_response_complete(
                client.clone(),
                start_url(req),
                make_request_init(req, cfg, false),
                cancel.clone(),
                observer,
                req.max_bytes.or(cfg.max_body_bytes),
                effective_read_idle_timeout(req, cfg),
                effective_total_body_timeout(req, cfg),
                build_policy(req, cfg, &ctx, origins.clone(), &built, client),
            )
        },
        |(meta, _)| (meta.status, &meta.headers),
    )
    .await?;

    // `body` is already an `Arc`-backed `Bytes`; moving it into the result is zero-copy.
    Ok(FetchResult::Buffered { meta, body })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::fetcher_context::NullContext;
    use crate::net::proxy::{ProxyRoutes, ProxyRule};
    use crate::net::request_ref::RequestReference;
    use crate::net::test_support::{
        tunnel, CacheRouteOptions, RecordingObserver, RouteConfig, TestServer, TunnelKind,
    };
    use crate::net::tls::TlsVerdict;
    use crate::net::transport::TransportErrorKind;
    use crate::net::types::{
        BlockReason, ConnectionPeer, FetchRequest, FetchRequestBuilder, Initiator, ResourceKind,
    };
    use crate::types::RequestId;
    use http::{HeaderMap, Method};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::oneshot;
    use tokio_util::sync::CancellationToken;
    use url::Url;

    fn test_config() -> FetcherConfig {
        FetcherConfig {
            connect_timeout: Duration::from_secs(2),
            req_timeout: Duration::from_secs(5),
            read_idle_timeout: Duration::from_secs(2),
            total_body_timeout: Some(Duration::from_secs(10)),
            // Tests expecting errors want them immediately. Retry tests opt in.
            retry: None,
            ..FetcherConfig::default()
        }
    }

    async fn start_server() -> crate::net::test_support::TestServerHandle {
        TestServer::new()
            .route(
                "/slow",
                RouteConfig::stall_mid_body(0, Duration::from_secs(30)),
            )
            .route(
                "/coalesce",
                RouteConfig::delay(Duration::from_millis(50), b"coalesced".to_vec()),
            )
            .route("/hang", RouteConfig::hang_after_connect())
            .route(
                "/slow-hop1",
                RouteConfig::redirect_with_delay("/slow-hop2", Duration::from_millis(150)),
            )
            .route(
                "/slow-hop2",
                RouteConfig::redirect_with_delay("/fast", Duration::from_millis(150)),
            )
            .route("/fast", RouteConfig::ok(b"x"))
            // 12 KiB dribbled in 1 KiB chunks: headers arrive immediately, the body takes
            // ~360 ms, so tests can watch a stream while it is still in progress.
            .route(
                "/dribble-big",
                RouteConfig::chunked_with_delay(
                    vec![&[b'X'; 1024][..]; 12],
                    Duration::from_millis(30),
                ),
            )
            // 6 KiB at once, then 20 KiB dribbled in 1 KiB chunks: the stream is handed over
            // after ~30 ms and the body takes ~630 ms.
            .route(
                "/dribble-late",
                RouteConfig::chunked_with_delay(
                    std::iter::once(&[b'Y'; 6 * 1024][..])
                        .chain(std::iter::repeat_n(&[b'Y'; 1024][..], 20))
                        .collect(),
                    Duration::from_millis(30),
                ),
            )
            .route(
                "/timed",
                RouteConfig::delay(Duration::from_millis(60), b"ok".to_vec()),
            )
            .route(
                "/slow-headers",
                RouteConfig::delay(Duration::from_millis(300), b"ok".to_vec()),
            )
            .route(
                "/stall-early",
                RouteConfig::stall_mid_body(100, Duration::from_secs(30)),
            )
            .route(
                "/stall-late",
                RouteConfig::stall_mid_body(8 * 1024, Duration::from_secs(30)),
            )
            // 1000 bytes, chunked: no Content-Length to refuse it by up front.
            .route("/chunked-1k", RouteConfig::chunked(vec![&[b'x'; 1000][..]]))
            .route("/ok-1k", RouteConfig::ok(vec![b'x'; 1000]))
            .route(
                "/chunked-20k",
                RouteConfig::chunked(vec![&[b'x'; 20_000][..]]),
            )
            // 6000 of an announced 10 000 bytes, so the body breaks off after the peek window.
            .route("/drop-late", RouteConfig::drop_mid_body(6000, 10_000))
            .route("/not-found", RouteConfig::status(404, b"not found"))
            .route("/drop", RouteConfig::drop_mid_body(100, 10_000))
            .route("/flaky", RouteConfig::status_then_ok(503, 2, b"recovered"))
            .route("/down", RouteConfig::status_then_ok(503, 100, b"never"))
            .route(
                "/flaky-retry-after",
                RouteConfig::StatusThenOk {
                    code: 503,
                    headers: vec![("Retry-After".into(), "0".into())],
                    failures: 1,
                    body: b"recovered".to_vec(),
                },
            )
            .route(
                "/down-retry-after",
                RouteConfig::StatusThenOk {
                    code: 503,
                    headers: vec![("Retry-After".into(), "3600".into())],
                    failures: 100,
                    body: b"never".to_vec(),
                },
            )
            .route("/error", RouteConfig::status(500, b"server error"))
            .start()
            .await
    }

    fn make_req(url: Url, priority: Priority) -> (FetchRequest, CancellationToken) {
        let req_id = RequestId::new();
        let req = FetchRequest {
            reference: RequestReference::Background(0),
            req_id,
            url,
            before_hsts: None,
            method: Method::GET,
            headers: HeaderMap::new(),
            priority,
            initiator: Initiator::Other,
            kind: ResourceKind::Primary,
            origin: None,
            mixed_content: None,
            form_submission: false,
            inherited_upgrade_origins: Vec::new(),
            secure_ancestor: false,
            referrer: None,
            referrer_policy: Default::default(),
            destination: Default::default(),
            mode: Default::default(),
            credentials: Default::default(),
            cache_mode: Default::default(),
            background_revalidation: None,
            header_order: None,
            req_timeout: None,
            read_idle_timeout: None,
            total_body_timeout: None,
            retry: None,
            redirect_timeout: None,
            streaming: false,
            auto_decode: true,
            max_bytes: None,
            body: None,
        };

        (req, CancellationToken::new())
    }

    fn dummy_item(priority: Priority) -> QueueItem {
        let url = Url::parse("http://example.com/").unwrap();
        let req_id = RequestId::new();
        let (tx, _rx) = oneshot::channel();
        QueueItem {
            req: FetchRequest {
                reference: RequestReference::Background(0),
                req_id,
                url,
                before_hsts: None,
                method: Method::GET,
                headers: HeaderMap::new(),
                priority,
                initiator: Initiator::Other,
                kind: ResourceKind::Primary,
                origin: None,
                mixed_content: None,
                form_submission: false,
                inherited_upgrade_origins: Vec::new(),
                secure_ancestor: false,
                referrer: None,
                referrer_policy: Default::default(),
                destination: Default::default(),
                mode: Default::default(),
                credentials: Default::default(),
                cache_mode: Default::default(),
                background_revalidation: None,
                header_order: None,
                req_timeout: None,
                read_idle_timeout: None,
                total_body_timeout: None,
                retry: None,
                redirect_timeout: None,
                streaming: false,
                auto_decode: true,
                max_bytes: None,
                body: None,
            },
            url_credentials_removed: false,
            cancel: CancellationToken::new(),
            reply: tx,
            client: Arc::new(reqwest::Client::new()).into(),
        }
    }

    // ── pick_lane ─────────────────────────────────────────────────────────────

    #[test]
    fn pick_lane_empty_queues_returns_none() {
        let f = Fetcher::new(FetcherConfig::default(), Arc::new(NullContext)).unwrap();
        let mut counter = 0u8;
        assert!(f
            .pick_lane(
                &mut VecDeque::new(),
                &mut VecDeque::new(),
                &mut VecDeque::new(),
                &mut VecDeque::new(),
                &mut counter
            )
            .is_none());
        assert_eq!(counter, 1);
    }

    #[test]
    fn pick_lane_counter_wraps_at_15() {
        let f = Fetcher::new(FetcherConfig::default(), Arc::new(NullContext)).unwrap();
        let mut counter = 14u8;
        f.pick_lane(
            &mut VecDeque::new(),
            &mut VecDeque::new(),
            &mut VecDeque::new(),
            &mut VecDeque::new(),
            &mut counter,
        );
        assert_eq!(counter, 0);
    }

    #[test]
    fn pick_lane_high_preferred_at_slots_0_to_7() {
        let f = Fetcher::new(FetcherConfig::default(), Arc::new(NullContext)).unwrap();
        for slot in 0u8..8 {
            let mut h = VecDeque::from([dummy_item(Priority::High)]);
            let mut n = VecDeque::from([dummy_item(Priority::Normal)]);
            let mut counter = slot;
            let item = f
                .pick_lane(
                    &mut h,
                    &mut n,
                    &mut VecDeque::new(),
                    &mut VecDeque::new(),
                    &mut counter,
                )
                .unwrap();
            assert_eq!(item.req.priority, Priority::High, "slot {slot}");
        }
    }

    #[test]
    fn pick_lane_norm_preferred_at_slots_8_to_11() {
        let f = Fetcher::new(FetcherConfig::default(), Arc::new(NullContext)).unwrap();
        for slot in 8u8..12 {
            let mut h = VecDeque::from([dummy_item(Priority::High)]);
            let mut n = VecDeque::from([dummy_item(Priority::Normal)]);
            let mut counter = slot;
            let item = f
                .pick_lane(
                    &mut h,
                    &mut n,
                    &mut VecDeque::new(),
                    &mut VecDeque::new(),
                    &mut counter,
                )
                .unwrap();
            assert_eq!(item.req.priority, Priority::Normal, "slot {slot}");
        }
    }

    #[test]
    fn pick_lane_low_preferred_at_slots_12_to_13() {
        let f = Fetcher::new(FetcherConfig::default(), Arc::new(NullContext)).unwrap();
        for slot in 12u8..14 {
            let mut l = VecDeque::from([dummy_item(Priority::Low)]);
            let mut i = VecDeque::from([dummy_item(Priority::Idle)]);
            let mut counter = slot;
            let item = f
                .pick_lane(
                    &mut VecDeque::new(),
                    &mut VecDeque::new(),
                    &mut l,
                    &mut i,
                    &mut counter,
                )
                .unwrap();
            assert_eq!(item.req.priority, Priority::Low, "slot {slot}");
        }
    }

    #[test]
    fn pick_lane_idle_preferred_at_slot_14() {
        let f = Fetcher::new(FetcherConfig::default(), Arc::new(NullContext)).unwrap();
        let mut i = VecDeque::from([dummy_item(Priority::Idle)]);
        let mut counter = 14u8;
        let item = f
            .pick_lane(
                &mut VecDeque::new(),
                &mut VecDeque::new(),
                &mut VecDeque::new(),
                &mut i,
                &mut counter,
            )
            .unwrap();
        assert_eq!(item.req.priority, Priority::Idle);
    }

    #[test]
    fn pick_lane_falls_back_when_preferred_lane_empty() {
        let f = Fetcher::new(FetcherConfig::default(), Arc::new(NullContext)).unwrap();
        // slot 0 prefers high, but high is empty → falls back to normal
        let mut n = VecDeque::from([dummy_item(Priority::Normal)]);
        let mut counter = 0u8;
        let item = f
            .pick_lane(
                &mut VecDeque::new(),
                &mut n,
                &mut VecDeque::new(),
                &mut VecDeque::new(),
                &mut counter,
            )
            .unwrap();
        assert_eq!(item.req.priority, Priority::Normal);
    }

    // ── FetchInflightEntry ─────────────────────────────────────────────────────

    #[test]
    fn inflight_entry_cancel_fires_when_last_sub_removed() {
        let entry = FetchInflightEntry {
            parent_cancel: CancellationToken::new(),
            waiter: Arc::new(Waiter::new()),
            wants_streaming: AtomicBool::new(false),
            subs: AtomicUsize::new(1),
            done: CancellationToken::new(),
            shared: std::sync::OnceLock::new(),
            leader: RequestId::new(),
        };
        assert!(entry.try_inc_sub());
        assert!(!entry.parent_cancel.is_cancelled());
        entry.dec_sub_and_maybe_cancel();
        assert!(!entry.parent_cancel.is_cancelled());
        entry.dec_sub_and_maybe_cancel();
        assert!(entry.parent_cancel.is_cancelled());
        assert!(
            !entry.try_inc_sub(),
            "nobody joins a fetch every caller left"
        );
    }

    /// A run restarted before a shut-down fetch left the map must not join it.
    #[test]
    fn inflight_entry_cancelled_by_shutdown_takes_no_one() {
        let shutdown = CancellationToken::new();
        let entry = FetchInflightEntry {
            parent_cancel: shutdown.child_token(),
            waiter: Arc::new(Waiter::new()),
            wants_streaming: AtomicBool::new(false),
            subs: AtomicUsize::new(1),
            done: CancellationToken::new(),
            shared: std::sync::OnceLock::new(),
            leader: RequestId::new(),
        };
        shutdown.cancel();
        assert!(!entry.try_inc_sub());
        assert_eq!(entry.subs.load(Ordering::Acquire), 1);
    }

    // ── Integration (requires mock server)────────────────────────────────────

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_buffers_response() {
        let srv = start_server().await;
        let base = srv.base_url();
        let shutdown = CancellationToken::new();
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let f = fetcher.clone();
        tokio::spawn(f.run(shutdown.clone()));

        let (req, handle) = make_req(base, Priority::Normal);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;

        match rx.await.unwrap() {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                assert_eq!(&body[..], b"hello");
            }
            other => panic!("expected Buffered, got {:?}", other),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_connection_refused_gives_error() {
        let shutdown = CancellationToken::new();
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let f = fetcher.clone();
        tokio::spawn(f.run(shutdown.clone()));

        let (req, handle) = make_req(
            Url::parse(&format!(
                "http://127.0.0.1:{}/",
                crate::net::test_support::closed_port()
            ))
            .unwrap(),
            Priority::Normal,
        );
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;

        assert!(rx.await.unwrap().is_error());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_cancellation_yields_error() {
        let srv = start_server().await;
        let base = srv.base_url();
        let shutdown = CancellationToken::new();
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let f = fetcher.clone();
        tokio::spawn(f.run(shutdown.clone()));

        let cancel = CancellationToken::new();
        let req_id = RequestId::new();
        let req = FetchRequest {
            reference: RequestReference::Background(0),
            req_id,
            url: base.join("slow").unwrap(),
            before_hsts: None,
            headers: HeaderMap::new(),
            method: Method::GET,
            priority: Priority::Normal,
            initiator: Initiator::Other,
            kind: ResourceKind::Primary,
            origin: None,
            mixed_content: None,
            form_submission: false,
            inherited_upgrade_origins: Vec::new(),
            secure_ancestor: false,
            referrer: None,
            referrer_policy: Default::default(),
            destination: Default::default(),
            mode: Default::default(),
            credentials: Default::default(),
            cache_mode: Default::default(),
            background_revalidation: None,
            header_order: None,
            req_timeout: None,
            read_idle_timeout: None,
            total_body_timeout: None,
            retry: None,
            redirect_timeout: None,
            streaming: false,
            auto_decode: true,
            max_bytes: None,
            body: None,
        };

        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, cancel.clone(), tx).await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();

        let result = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_error());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_priority_high_runs_first_with_single_slot() {
        let srv = start_server().await;
        let base = srv.base_url();
        let fetcher = Arc::new(
            Fetcher::new(
                FetcherConfig {
                    global_slots: 1,
                    ..test_config()
                },
                Arc::new(NullContext),
            )
            .unwrap(),
        );

        let order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let mut join_handles = Vec::new();

        // Submit all requests before starting the run loop so all are queued
        for (prio, label) in [
            (Priority::Idle, "idle"),
            (Priority::Low, "low"),
            (Priority::Normal, "normal"),
            (Priority::High, "high"),
        ] {
            let (req, handle) = make_req(base.clone(), prio);
            let (tx, rx) = oneshot::channel();
            fetcher.submit(req, handle, tx).await;
            let order_clone = order.clone();
            join_handles.push(tokio::spawn(async move {
                let _ = rx.await;
                order_clone.lock().unwrap().push(label);
            }));
        }

        let f = fetcher.clone();
        let shutdown = CancellationToken::new();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        for jh in join_handles {
            let _ = tokio::time::timeout(Duration::from_secs(5), jh).await;
        }

        assert_eq!(order.lock().unwrap()[0], "high");
        shutdown.cancel();
    }

    /// Priority has to hold where fetches actually wait: for a slot. The run loop hands every
    /// request on as soon as it has coalesced it, so here all six are already waiting for the
    /// one slot when it frees, and they must get it by lane, first come first served within one. On a multi-threaded runtime the
    /// tasks reach the slots in no particular order, which is what a lane order applied only
    /// at dequeue used to lose.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fetcher_waiting_requests_get_the_slot_by_priority() {
        let mut srv = TestServer::new().route(
            "/blocker",
            RouteConfig::delay(Duration::from_millis(300), b"b".to_vec()),
        );
        let labels = ["low1", "low2", "normal1", "normal2", "high1", "high2"];
        for label in labels {
            srv = srv.route(
                &format!("/{label}"),
                RouteConfig::delay(Duration::from_millis(20), label.as_bytes().to_vec()),
            );
        }
        let srv = srv.start().await;
        let fetcher = Arc::new(
            Fetcher::new(
                FetcherConfig {
                    global_slots: 1,
                    cache: None,
                    ..test_config()
                },
                Arc::new(NullContext),
            )
            .unwrap(),
        );
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));

        // The slot is taken before anything else arrives.
        let (req, handle) = make_req(srv.url("/blocker"), Priority::Low);
        let (tx, blocker) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let mut joins = Vec::new();
        for (label, prio) in [
            ("low1", Priority::Low),
            ("low2", Priority::Low),
            ("normal1", Priority::Normal),
            ("normal2", Priority::Normal),
            ("high1", Priority::High),
            ("high2", Priority::High),
        ] {
            let (req, handle) = make_req(srv.url(&format!("/{label}")), prio);
            let (tx, rx) = oneshot::channel();
            fetcher.submit(req, handle, tx).await;
            let order = order.clone();
            joins.push(tokio::spawn(async move {
                let _ = rx.await;
                order.lock().unwrap().push(label);
            }));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let _ = tokio::time::timeout(Duration::from_secs(5), blocker).await;
        for j in joins {
            let _ = tokio::time::timeout(Duration::from_secs(5), j).await;
        }
        // By lane, and within a lane in the order they arrived.
        assert_eq!(
            *order.lock().unwrap(),
            ["high1", "high2", "normal1", "normal2", "low1", "low2"]
        );
        shutdown.cancel();
    }

    /// A caller that cancels stops waiting at once, even while other callers keep the shared
    /// fetch alive; the others still get the result, and the server is asked once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetcher_a_caller_that_cancels_alone_is_released_at_once() {
        let srv = TestServer::new()
            .route(
                "/slow",
                RouteConfig::delay(Duration::from_millis(800), b"body".to_vec()),
            )
            .start()
            .await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));

        let quitter = CancellationToken::new();
        let quitting = tokio::spawn({
            let (f, url, token) = (fetcher.clone(), srv.url("/slow"), quitter.clone());
            async move {
                let started = std::time::Instant::now();
                let result = f
                    .fetch_with_cancel(FetchRequest::builder(Method::GET, url).build(), token)
                    .await;
                (result, started.elapsed())
            }
        });
        let staying = tokio::spawn({
            let (f, url) = (fetcher.clone(), srv.url("/slow"));
            async move {
                f.fetch(FetchRequest::builder(Method::GET, url).build())
                    .await
            }
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        quitter.cancel();

        let (result, waited) = quitting.await.unwrap();
        assert!(
            matches!(result, FetchResult::Error(NetError::Cancelled(_))),
            "{result:?}"
        );
        assert!(
            waited < Duration::from_millis(500),
            "released after {waited:?}"
        );
        assert!(matches!(
            staying.await.unwrap(),
            FetchResult::Buffered { .. }
        ));
        assert_eq!(srv.hit_count("/slow"), 1);
        shutdown.cancel();
    }

    /// A caller that cancels and asks again straight away gets a fresh fetch, not the one it
    /// just left: that one is being torn down, and joining it would hand the retry its
    /// cancellation. Each round races the retry against the old fetch winding down.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetcher_a_retry_after_cancelling_does_not_join_the_cancelled_fetch() {
        let srv = TestServer::new()
            .route(
                "/slow",
                RouteConfig::delay(Duration::from_millis(100), b"body".to_vec()),
            )
            .start()
            .await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));

        for round in 0..20 {
            let token = CancellationToken::new();
            let first = tokio::spawn({
                let (f, url, token) = (fetcher.clone(), srv.url("/slow"), token.clone());
                async move {
                    f.fetch_with_cancel(FetchRequest::builder(Method::GET, url).build(), token)
                        .await
                }
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            token.cancel();
            let result = first.await.unwrap();
            assert!(
                matches!(result, FetchResult::Error(NetError::Cancelled(_))),
                "{result:?}"
            );

            let retry = fetcher
                .fetch(FetchRequest::builder(Method::GET, srv.url("/slow")).build())
                .await;
            assert!(
                matches!(retry, FetchResult::Buffered { .. }),
                "round {round}: {retry:?}"
            );
        }
        assert_eq!(fetcher.inflight_map.len(), 0, "nothing left in flight");
        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_streaming_returns_stream_result() {
        let srv = start_server().await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let url = srv.base_url();
        let req_id = RequestId::new();
        let req = FetchRequest {
            reference: RequestReference::Background(0),
            req_id,
            url,
            before_hsts: None,
            method: Method::GET,
            headers: HeaderMap::new(),
            priority: Priority::Normal,
            initiator: Initiator::Other,
            kind: ResourceKind::Primary,
            origin: None,
            mixed_content: None,
            form_submission: false,
            inherited_upgrade_origins: Vec::new(),
            secure_ancestor: false,
            referrer: None,
            referrer_policy: Default::default(),
            destination: Default::default(),
            mode: Default::default(),
            credentials: Default::default(),
            cache_mode: Default::default(),
            background_revalidation: None,
            header_order: None,
            req_timeout: None,
            read_idle_timeout: None,
            total_body_timeout: None,
            retry: None,
            redirect_timeout: None,
            streaming: true,
            auto_decode: true,
            max_bytes: None,
            body: None,
        };
        let cancel = CancellationToken::new();
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, cancel, tx).await;

        let result = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap();
        match result {
            FetchResult::Stream {
                meta,
                peek_buf,
                shared,
            } => {
                assert_eq!(meta.status, 200);
                let mut reader =
                    crate::net::shared_body::SharedBody::combined_reader(peek_buf, shared);
                let mut body = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut body)
                    .await
                    .unwrap();
                assert_eq!(&body[..], b"hello");
            }
            other => panic!("expected Stream, got {:?}", other),
        }
        shutdown.cancel();
    }

    /// A streamed body must arrive complete even when the subscriber attaches a while after
    /// `fetch()` returned. The first server chunk is larger than the peek buffer, so the reader
    /// already holds bytes when the result is delivered; before the pump waited for a
    /// subscriber those were pushed to nobody and lost.
    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_streaming_keeps_bytes_read_before_subscribe() {
        let chunk = vec![b'x'; 8 * 1024];
        let srv = TestServer::new()
            .route(
                "/big",
                RouteConfig::chunked(vec![&chunk, &chunk, &chunk, &chunk]),
            )
            .start()
            .await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let req = FetchRequest::builder(Method::GET, srv.url("/big"))
            .with_streaming(true)
            .build();
        let result = tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
            .await
            .unwrap();
        let (peek_buf, shared) = match result {
            FetchResult::Stream {
                peek_buf, shared, ..
            } => (peek_buf, shared),
            other => panic!("expected Stream, got {other:?}"),
        };
        assert!(
            peek_buf.len() < 8 * 1024,
            "peek should be smaller than a chunk"
        );

        // late subscriber
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut reader = crate::net::shared_body::SharedBody::combined_reader(peek_buf, shared);
        let mut body = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut body)
            .await
            .unwrap();
        assert_eq!(body.len(), 4 * 8 * 1024);
        shutdown.cancel();
    }

    /// Streaming fetches must honor `max_bytes`: a subscriber sees an error when the body
    /// exceeds the cap, and a body of exactly `max_bytes` streams in full (boundary case).
    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_streaming_respects_max_bytes() {
        use futures_util::StreamExt;

        let srv = start_server().await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        // Over the cap: /dribble-big is 12 KiB, cap at 6 KiB (peek is 5 KiB).
        let (mut req, _) = make_req(srv.url("/dribble-big"), Priority::Normal);
        req.streaming = true;
        req.max_bytes = Some(6 * 1024);
        let result = tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
            .await
            .unwrap();
        match result {
            FetchResult::Stream { shared, .. } => {
                let mut sub = shared.subscribe_stream();
                let mut saw_error = false;
                while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), sub.next())
                    .await
                    .unwrap()
                {
                    if let Err(e) = chunk {
                        assert!(matches!(e, NetError::BodyTooLarge { max: 6144 }), "{e:?}");
                        saw_error = true;
                        break;
                    }
                }
                assert!(saw_error, "stream exceeded max_bytes without an error");
            }
            other => panic!("expected Stream, got {:?}", other),
        }

        // Exactly the cap: the full body must stream through, including the boundary byte.
        let (mut req, _) = make_req(srv.url("/dribble-big"), Priority::Normal);
        req.streaming = true;
        req.max_bytes = Some(12 * 1024);
        let result = tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
            .await
            .unwrap();
        match result {
            FetchResult::Stream {
                peek_buf, shared, ..
            } => {
                let mut reader =
                    crate::net::shared_body::SharedBody::combined_reader(peek_buf, shared);
                let mut body = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut body)
                    .await
                    .unwrap();
                assert_eq!(body.len(), 12 * 1024);
            }
            other => panic!("expected Stream, got {:?}", other),
        }
        shutdown.cancel();
    }

    /// A streaming caller that starts reading late still gets a body that is longer than its
    /// queue: the download waits for it.
    #[tokio::test]
    async fn a_slow_streaming_caller_gets_the_whole_body() {
        let body: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        let srv = TestServer::new()
            .route("/big", RouteConfig::ok(body.clone()))
            .start()
            .await;
        let req = FetchRequest::builder(Method::GET, srv.url("/big")).with_streaming(true);
        let (result, _) = fetch_one(test_config(), req.build()).await;
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = result
        else {
            panic!("expected a stream, got {result:?}");
        };
        let mut reader = SharedBody::combined_reader(peek_buf, shared);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut got)
            .await
            .unwrap();
        assert!(got == body, "{} bytes", got.len());
    }

    /// One streamed result read by three consumers: one from the start, one that attaches
    /// mid-stream and one that attaches after the end. Each gets the whole body. With
    /// `stream_replay_limit` below the body size, the two late ones get an error and the
    /// first is unaffected.
    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_stream_late_subscribers_get_the_whole_body_or_an_error() {
        use futures_util::StreamExt;

        async fn read_all(
            peek_buf: crate::types::PeekBuf,
            shared: Arc<crate::net::shared_body::SharedBody>,
        ) -> std::io::Result<Vec<u8>> {
            let mut reader = crate::net::shared_body::SharedBody::combined_reader(peek_buf, shared);
            let mut body = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut body).await?;
            Ok(body)
        }

        let srv = start_server().await;
        for (limit, late_ok) in [(DEFAULT_REPLAY_LIMIT, true), (2 * 1024, false)] {
            let cfg = FetcherConfig {
                stream_replay_limit: limit,
                ..test_config()
            };
            let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
            let shutdown = CancellationToken::new();
            let f = fetcher.clone();
            let s = shutdown.clone();
            tokio::spawn(f.run(s));

            let (mut req, _) = make_req(srv.url("/dribble-big"), Priority::Normal);
            req.streaming = true;
            let result = tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
                .await
                .unwrap();
            let FetchResult::Stream {
                peek_buf, shared, ..
            } = result
            else {
                panic!("expected Stream");
            };

            // First consumer: read past the replay limit before the second one attaches.
            let mut first = shared.subscribe_stream();
            let mut first_len = 0;
            while first_len <= 3 * 1024 {
                first_len += first.next().await.unwrap().unwrap().len();
            }
            let second = tokio::spawn(read_all(peek_buf.clone(), shared.clone()));
            while let Some(chunk) = first.next().await {
                first_len += chunk.unwrap().len();
            }
            assert_eq!(peek_buf.len() + first_len, 12 * 1024);

            let second = second.await.unwrap();
            let third = read_all(peek_buf.clone(), shared.clone()).await;
            if late_ok {
                assert_eq!(second.unwrap(), vec![b'X'; 12 * 1024]);
                assert_eq!(third.unwrap(), vec![b'X'; 12 * 1024]);
            } else {
                for late in [second, third] {
                    let err = late.unwrap_err();
                    assert!(err.to_string().contains("replay limit"), "got: {err}");
                }
            }
            shutdown.cancel();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_non_200_status_returned_as_buffered_not_error() {
        let srv = start_server().await;
        let shutdown = CancellationToken::new();
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let f = fetcher.clone();
        tokio::spawn(f.run(shutdown.clone()));

        for (path, expected_status, expected_body) in [
            ("/not-found", 404u16, &b"not found"[..]),
            ("/error", 500u16, &b"server error"[..]),
        ] {
            let (req, handle) = make_req(srv.url(path), Priority::Normal);
            let (tx, rx) = oneshot::channel();
            fetcher.submit(req, handle, tx).await;
            match tokio::time::timeout(Duration::from_secs(3), rx)
                .await
                .unwrap()
                .unwrap()
            {
                FetchResult::Buffered { meta, body } => {
                    assert_eq!(meta.status, expected_status, "path={path}");
                    assert_eq!(&body[..], expected_body, "path={path}");
                }
                other => panic!("expected Buffered for {path}, got {:?}", other),
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_per_origin_limit_serializes_excess_requests() {
        // Test server uses plain http://, so h1_per_origin applies (not h2_per_origin)
        let srv = start_server().await;
        let fetcher = Arc::new(
            Fetcher::new(
                FetcherConfig {
                    h1_per_origin: 1,
                    global_slots: 10,
                    ..test_config()
                },
                Arc::new(NullContext),
            )
            .unwrap(),
        );

        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let start = std::time::Instant::now();
        let mut receivers = Vec::new();
        // Use distinct query params to prevent coalescing while hitting the same route.
        for i in 0..3usize {
            let url = Url::parse(&format!("{}timed?i={}", srv.base_url(), i)).unwrap();
            let (req, handle) = make_req(url, Priority::Normal);
            let (tx, rx) = oneshot::channel();
            fetcher.submit(req, handle, tx).await;
            receivers.push(rx);
        }
        for rx in receivers {
            let _ = tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap()
                .unwrap();
        }
        // With h1_per_origin=1 and 3x60ms requests the minimum wall-clock time is ~120ms
        // (two serial batches). Allow generous headroom for slow CI.
        assert!(
            start.elapsed() >= Duration::from_millis(100),
            "requests should be serialized, elapsed: {:?}",
            start.elapsed()
        );
        shutdown.cancel();
    }

    struct Loopback(std::net::SocketAddr);
    impl DnsResolver for Loopback {
        fn resolve(&self, _host: &str) -> crate::net::dns::Resolving {
            let addr = self.0;
            Box::pin(async move { Ok(vec![addr]) })
        }
    }

    /// TLS test server (self-signed, so verification fails) plus a fetcher pointed at it.
    async fn tls_server_and_fetcher(
        cfg: FetcherConfig,
        ctx: Arc<dyn FetcherContext>,
    ) -> (
        crate::net::test_support::TestServerHandle,
        Arc<Fetcher>,
        CancellationToken,
    ) {
        let srv = TestServer::new()
            .tls("tls.test")
            .route("/", RouteConfig::ok(b"x".to_vec()))
            .start()
            .await;
        let cfg = FetcherConfig {
            dns_resolver: Some(Arc::new(Loopback(srv.socket_addr()))),
            ..cfg
        };
        let fetcher = Arc::new(Fetcher::new(cfg, ctx).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));
        (srv, fetcher, shutdown)
    }

    async fn fetch_root(
        fetcher: &Fetcher,
        srv: &crate::net::test_support::TestServerHandle,
    ) -> FetchResult {
        let (req, _) = make_req(srv.url("/"), Priority::Normal);
        tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
            .await
            .unwrap()
    }

    fn expect_tls_error(result: FetchResult) -> crate::net::tls::TlsError {
        match result {
            FetchResult::Error(NetError::Tls(tls)) => tls,
            other => panic!("expected NetError::Tls, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_reports_untrusted_certificate_as_tls_error() {
        let (srv, fetcher, shutdown) =
            tls_server_and_fetcher(test_config(), Arc::new(NullContext)).await;
        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        assert_eq!(tls.kind, crate::net::tls::TlsErrorKind::UnknownIssuer);
        assert_eq!(tls.host, "tls.test");
        assert_eq!(tls.certificate.as_deref(), srv.cert_der());
        let record = tls.record.unwrap();
        assert_eq!(record.leaf(), srv.cert_der());
        assert_eq!(record.verdict, TlsVerdict::Rejected(tls.kind));
        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_tls_override_via_store() {
        let store = Arc::new(crate::net::tls::InMemoryTlsOverrideStore::new());
        let cfg = FetcherConfig {
            tls_overrides: Some(store.clone()),
            ..test_config()
        };
        let (srv, fetcher, shutdown) = tls_server_and_fetcher(cfg, Arc::new(NullContext)).await;

        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        assert_eq!(tls.kind, crate::net::tls::TlsErrorKind::UnknownIssuer);
        assert_eq!(tls.host, "tls.test");
        assert_eq!(tls.certificate.as_deref(), srv.cert_der());
        let fp = tls.fingerprint.unwrap();
        assert_eq!(fp, crate::net::tls::fingerprint(srv.cert_der().unwrap()));

        // wrong host / wrong cert: still refused
        store.accept("other.test", fp);
        store.accept("tls.test", crate::net::tls::fingerprint(b"not this one"));
        expect_tls_error(fetch_root(&fetcher, &srv).await);

        store.accept("tls.test", fp);
        match fetch_root(&fetcher, &srv).await {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                assert_eq!(&body[..], b"x");
                let record = meta.tls.unwrap();
                assert_eq!(record.leaf(), srv.cert_der());
                assert_eq!(record.server_name, "tls.test");
                assert_eq!(record.verdict, TlsVerdict::Overridden(tls.kind));
            }
            other => panic!("expected success after override, got {other:?}"),
        }
        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_tls_override_via_context_hook() {
        struct AcceptSelfSigned {
            seen: parking_lot::Mutex<Vec<crate::net::tls::TlsError>>,
        }
        impl FetcherContext for AcceptSelfSigned {
            fn observer_for(
                &self,
                _: RequestReference,
                _: RequestId,
                _: ResourceKind,
                _: Initiator,
            ) -> Arc<dyn NetObserver + Send + Sync> {
                Arc::new(crate::net::null_emitter::NullEmitter)
            }
            fn on_ref_active(&self, _: RequestReference) {}
            fn on_ref_done(&self, _: RequestReference) {}
            fn tls_override(&self, error: &crate::net::tls::TlsError) -> bool {
                self.seen.lock().push(error.clone());
                error.kind == crate::net::tls::TlsErrorKind::UnknownIssuer
            }
        }

        let store = Arc::new(crate::net::tls::InMemoryTlsOverrideStore::new());
        let ctx = Arc::new(AcceptSelfSigned {
            seen: parking_lot::Mutex::new(Vec::new()),
        });
        let cfg = FetcherConfig {
            tls_overrides: Some(store.clone()),
            ..test_config()
        };
        let (srv, fetcher, shutdown) = tls_server_and_fetcher(cfg, ctx.clone()).await;

        match fetch_root(&fetcher, &srv).await {
            FetchResult::Buffered { meta, .. } => assert_eq!(meta.status, 200),
            other => panic!("expected success, got {other:?}"),
        }
        let seen = ctx.seen.lock();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].host, "tls.test");
        assert_eq!(seen[0].certificate.as_deref(), srv.cert_der());
        assert!(store.is_accepted("tls.test", &seen[0].fingerprint.unwrap()));
        shutdown.cancel();
    }

    /// RFC 6797 §8.3: an HSTS host's `http` URL goes out as `https`, and the request says so
    /// with `SecurityUpgraded` right after `Accepted`, which carries the URL as asked for.
    #[tokio::test(flavor = "current_thread")]
    async fn an_hsts_upgrade_of_the_first_hop_is_reported() {
        let hsts = Arc::new(InMemoryHstsStore::new());
        hsts.store(
            "hsts-upgrade.invalid",
            crate::net::hsts::HstsEntry {
                expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
                include_subdomains: false,
            },
        );
        let cfg = FetcherConfig {
            hsts: Some(hsts),
            ..test_config()
        };
        let req = FetchRequest::builder(
            Method::GET,
            Url::parse("http://hsts-upgrade.invalid/").unwrap(),
        )
        .build();
        let (_, log) = fetch_recorded(cfg, req).await;
        let names = log.event_names();
        assert_eq!(names[..2], ["Accepted", "SecurityUpgraded"], "{names:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_tls_override_is_refused_for_hsts_hosts() {
        let store = Arc::new(crate::net::tls::InMemoryTlsOverrideStore::new());
        let hsts = Arc::new(InMemoryHstsStore::new());
        hsts.store(
            "tls.test",
            crate::net::hsts::HstsEntry {
                expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
                include_subdomains: false,
            },
        );
        let cfg = FetcherConfig {
            tls_overrides: Some(store.clone()),
            hsts: Some(hsts),
            ..test_config()
        };
        let (srv, fetcher, shutdown) = tls_server_and_fetcher(cfg, Arc::new(NullContext)).await;

        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        store.accept("tls.test", tls.fingerprint.unwrap());
        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        assert_eq!(tls.kind, crate::net::tls::TlsErrorKind::UnknownIssuer);
        shutdown.cancel();
    }

    /// A revoked override must not live on through TLS session resumption: rustls does not
    /// re-verify a resumed session, so the config must not resume.
    #[tokio::test(flavor = "current_thread")]
    async fn a_revoked_override_is_not_resumed() {
        let store = Arc::new(crate::net::tls::InMemoryTlsOverrideStore::new());
        let cfg = FetcherConfig {
            tls_overrides: Some(store.clone()),
            ..test_config()
        };
        let (srv, fetcher, shutdown) = tls_server_and_fetcher(cfg, Arc::new(NullContext)).await;

        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        store.accept("tls.test", tls.fingerprint.unwrap());
        assert!(!fetch_root(&fetcher, &srv).await.is_error());

        store.revoke("tls.test");
        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        assert_eq!(tls.kind, crate::net::tls::TlsErrorKind::UnknownIssuer);
        shutdown.cancel();
    }

    /// A response over a clicked-through certificate must not arm HSTS (RFC 6797 §8.1).
    #[tokio::test(flavor = "current_thread")]
    async fn hsts_is_not_recorded_over_an_overridden_connection() {
        let store = Arc::new(crate::net::tls::InMemoryTlsOverrideStore::new());
        let hsts = Arc::new(InMemoryHstsStore::new());
        let srv = TestServer::new()
            .tls("tls.test")
            .route(
                "/",
                RouteConfig::ok_with_headers(
                    &[("Strict-Transport-Security", "max-age=31536000")],
                    b"x",
                ),
            )
            .start()
            .await;
        let cfg = FetcherConfig {
            tls_overrides: Some(store.clone()),
            hsts: Some(hsts.clone()),
            dns_resolver: Some(Arc::new(Loopback(srv.socket_addr()))),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        store.accept("tls.test", tls.fingerprint.unwrap());
        match fetch_root(&fetcher, &srv).await {
            FetchResult::Buffered { meta, .. } => assert_eq!(meta.status, 200),
            other => panic!("expected success after override, got {other:?}"),
        }
        assert!(
            hsts.load("tls.test").is_none(),
            "HSTS armed over an override"
        );
        shutdown.cancel();
    }

    /// A response over a clicked-through certificate is not cached: a hit makes no connection,
    /// so it would go on answering after the override is revoked.
    #[tokio::test(flavor = "current_thread")]
    async fn a_response_over_an_overridden_connection_is_not_cached() {
        let store = Arc::new(crate::net::tls::InMemoryTlsOverrideStore::new());
        let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
        let srv = TestServer::new()
            .tls("tls.test")
            .route(
                "/",
                RouteConfig::ok_with_headers(&[("Cache-Control", "max-age=600")], b"x"),
            )
            .start()
            .await;
        let cfg = FetcherConfig {
            tls_overrides: Some(store.clone()),
            cache: Some(cache.clone()),
            dns_resolver: Some(Arc::new(Loopback(srv.socket_addr()))),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        store.accept("tls.test", tls.fingerprint.unwrap());
        for _ in 0..2 {
            match fetch_root(&fetcher, &srv).await {
                FetchResult::Buffered { meta, .. } => {
                    assert_eq!(meta.status, 200);
                    assert!(!meta.from_cache);
                }
                other => panic!("expected success after override, got {other:?}"),
            }
        }
        assert_eq!(srv.hit_count("/"), 2);
        assert!(cache
            .get(&crate::net::cache::CacheKey::new(
                &Method::GET,
                &srv.url("/")
            ))
            .is_empty());

        store.revoke("tls.test");
        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        assert_eq!(tls.kind, crate::net::tls::TlsErrorKind::UnknownIssuer);
        shutdown.cancel();
    }

    /// Nor does it drop what is stored, whatever its `Vary`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_response_over_an_overridden_connection_drops_nothing() {
        use crate::net::cache::{entry_from_response, CacheKey, CacheMode, InMemoryHttpCache};
        let store = Arc::new(crate::net::tls::InMemoryTlsOverrideStore::new());
        let cache = Arc::new(InMemoryHttpCache::new());
        let headers = [("Cache-Control", "max-age=600"), ("Vary", "*")];
        let srv = TestServer::new()
            .tls("tls.test")
            .route("/", RouteConfig::ok_with_headers(&headers, b"new"))
            .start()
            .await;
        let cfg = FetcherConfig {
            tls_overrides: Some(store.clone()),
            cache: Some(cache.clone()),
            dns_resolver: Some(Arc::new(Loopback(srv.socket_addr()))),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        let tls = expect_tls_error(fetch_root(&fetcher, &srv).await);
        store.accept("tls.test", tls.fingerprint.unwrap());
        let now = time::OffsetDateTime::now_utc();
        let none = HeaderMap::new();
        let old = entry_from_response(200, &none, &none, "old".into(), false, now, now);
        cache.put(CacheKey::new(&Method::GET, &srv.url("/")), Arc::new(old));

        let mut req = FetchRequest::builder(Method::GET, srv.url("/")).build();
        req.cache_mode = CacheMode::Reload;
        assert_eq!(body_of(fetcher.fetch(req).await), (false, "new".into()));
        assert_eq!(cache.len(), 1);
        shutdown.cancel();
    }

    /// A fetcher with an override store, HSTS and a cache, for a host reached through `via`.
    struct Overridden {
        url: Url,
        /// The host as the verifier names it.
        host: &'static str,
        store: Arc<crate::net::tls::InMemoryTlsOverrideStore>,
        hsts: Arc<InMemoryHstsStore>,
        cache: Arc<crate::net::cache::InMemoryHttpCache>,
        cfg: FetcherConfig,
        fetcher: Arc<Fetcher>,
        shutdown: CancellationToken,
    }

    impl Overridden {
        async fn new(server: std::net::SocketAddr, via: TunnelKind, host: &'static str) -> Self {
            let bind = match (via, host) {
                (TunnelKind::Plain, "::1") => "[::1]:0",
                _ => "127.0.0.1:0",
            };
            let addr = tunnel(via, bind, server).await;
            let proxy = match via {
                TunnelKind::Plain => ProxyConfig::Disabled,
                TunnelKind::HttpConnect => ProxyConfig::single(format!("http://{addr}")),
                #[cfg(feature = "socks")]
                TunnelKind::Socks5 => ProxyConfig::single(format!("socks5h://{addr}")),
            };
            let url = match host {
                "::1" => format!("https://[::1]:{}/", addr.port()),
                _ => format!("https://{host}:{}/", addr.port()),
            };
            let store = Arc::new(crate::net::tls::InMemoryTlsOverrideStore::new());
            let hsts = Arc::new(InMemoryHstsStore::new());
            let cache = Arc::new(crate::net::cache::InMemoryHttpCache::new());
            let cfg = FetcherConfig {
                tls_overrides: Some(store.clone()),
                hsts: Some(hsts.clone()),
                cache: Some(cache.clone()),
                proxy,
                dns_resolver: Some(Arc::new(Loopback(addr))),
                ..test_config()
            };
            let shutdown = CancellationToken::new();
            Self {
                url: Url::parse(&url).unwrap(),
                host,
                store,
                hsts,
                cache,
                fetcher: Self::start(&cfg, &shutdown),
                cfg,
                shutdown,
            }
        }

        fn start(cfg: &FetcherConfig, shutdown: &CancellationToken) -> Arc<Fetcher> {
            let fetcher = Fetcher::new(cfg.clone(), Arc::new(NullContext)).unwrap();
            let fetcher = Arc::new(fetcher);
            tokio::spawn(fetcher.clone().run(shutdown.clone()));
            fetcher
        }

        /// The same with a fetcher of its own; the stores and the cache are shared.
        fn with_another_fetcher(&self) -> Self {
            let shutdown = CancellationToken::new();
            Self {
                url: self.url.clone(),
                host: self.host,
                store: self.store.clone(),
                hsts: self.hsts.clone(),
                cache: self.cache.clone(),
                fetcher: Self::start(&self.cfg, &shutdown),
                cfg: self.cfg.clone(),
                shutdown,
            }
        }

        async fn fetch(&self) -> FetchResult {
            let (req, _) = make_req(self.url.clone(), Priority::Normal);
            tokio::time::timeout(Duration::from_secs(5), self.fetcher.fetch(req))
                .await
                .unwrap()
        }

        /// Fetches until the certificate is refused, and accepts it for the host.
        async fn accept(&self) {
            let tls = expect_tls_error(self.fetch().await);
            assert_eq!(tls.host, self.host);
            self.store.accept(self.host, tls.fingerprint.unwrap());
        }

        fn key(&self) -> crate::net::cache::CacheKey {
            crate::net::cache::CacheKey::new(&Method::GET, &self.url)
        }
    }

    impl Drop for Overridden {
        fn drop(&mut self) {
            self.shutdown.cancel();
        }
    }

    async fn tls_server(route: RouteConfig) -> crate::net::test_support::TestServerHandle {
        TestServer::new()
            .tls("tls.test")
            .route("/", route)
            .start()
            .await
    }

    /// A self-signed server that keeps its connections open, unlike [`TestServer`], and what
    /// it counts: the connections that got past the handshake. Every response is cacheable and
    /// arms HSTS.
    async fn keep_alive_tls_server() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        holding_tls_server(None).await
    }

    /// Tells when a request is in, and holds its response back until it is released.
    #[derive(Default)]
    struct Hold {
        arrived: Notify,
        released: Notify,
    }

    /// [`keep_alive_tls_server`] that holds each response back when it gets a [`Hold`].
    async fn holding_tls_server(
        hold: Option<Arc<Hold>>,
    ) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let certified = rcgen::generate_simple_self_signed(vec!["tls.test".to_string()]).unwrap();
        let key = certified.signing_key.serialize_der();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(key).unwrap(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let (acceptor, count, hold) = (acceptor.clone(), count.clone(), hold.clone());
                tokio::spawn(async move {
                    let Ok(mut client) = acceptor.accept(client).await else {
                        return;
                    };
                    count.fetch_add(1, Ordering::SeqCst);
                    let mut head = Vec::new();
                    while let Ok(byte) = client.read_u8().await {
                        head.push(byte);
                        if head.ends_with(b"\r\n\r\n") {
                            head.clear();
                            if let Some(hold) = &hold {
                                hold.arrived.notify_one();
                                hold.released.notified().await;
                            }
                            let response = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\
                                Cache-Control: max-age=600\r\n\
                                Strict-Transport-Security: max-age=600\r\n\r\nx";
                            client.write_all(response).await.unwrap();
                            client.flush().await.unwrap();
                        }
                    }
                });
            }
        });
        (addr, connections)
    }

    /// The ways to a host over a clicked-through certificate. reqwest refuses `https` to an
    /// IPv6 address through a proxy ("Invalid Server Name"), so that one is direct only.
    const OVERRIDDEN: &[(TunnelKind, &str)] = &[
        (TunnelKind::Plain, "tls.test"),
        (TunnelKind::Plain, "127.0.0.1"),
        (TunnelKind::Plain, "::1"),
        (TunnelKind::HttpConnect, "tls.test"),
        (TunnelKind::HttpConnect, "127.0.0.1"),
        #[cfg(feature = "socks")]
        (TunnelKind::Socks5, "tls.test"),
        #[cfg(feature = "socks")]
        (TunnelKind::Socks5, "127.0.0.1"),
    ];

    fn status_and_cached(result: FetchResult) -> (u16, bool) {
        match result {
            FetchResult::Buffered { meta, .. } => (meta.status, meta.from_cache),
            other => panic!("expected a response, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_way_to_an_overridden_host_fills_the_cache() {
        for &(via, host) in OVERRIDDEN {
            let route = RouteConfig::ok_with_headers(&[("Cache-Control", "max-age=600")], b"x");
            let srv = tls_server(route).await;
            let t = Overridden::new(srv.socket_addr(), via, host).await;
            t.accept().await;
            for _ in 0..2 {
                let got = status_and_cached(t.fetch().await);
                assert_eq!(got, (200, false), "{via:?} {host}");
            }
            assert_eq!(srv.hit_count("/"), 2, "{via:?} {host}");
            assert!(t.cache.get(&t.key()).is_empty(), "{via:?} {host}");

            t.store.revoke(host);
            t.fetcher.reset_connections().unwrap();
            expect_tls_error(t.fetch().await);
        }
    }

    /// A stored response that a `304` over a clicked-through certificate confirms stays as
    /// stale as it was.
    #[tokio::test(flavor = "current_thread")]
    async fn no_way_to_an_overridden_host_refreshes_the_cache() {
        for &(via, host) in OVERRIDDEN {
            let route = CacheRouteOptions::max_age(600, b"x").with_etag("\"v1\"");
            let srv = tls_server(RouteConfig::Cacheable(route)).await;
            let t = Overridden::new(srv.socket_addr(), via, host).await;
            let mut stored = HeaderMap::new();
            stored.insert("etag", "\"v1\"".parse().unwrap());
            stored.insert("cache-control", "max-age=0".parse().unwrap());
            let long_ago = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
            let entry = crate::net::cache::entry_from_response(
                200,
                &stored,
                &HeaderMap::new(),
                "x".into(),
                false,
                long_ago,
                long_ago,
            );
            t.cache.put(t.key(), Arc::new(entry));
            t.accept().await;
            for hits in 1..=2 {
                let got = status_and_cached(t.fetch().await);
                assert_eq!(got, (200, true), "{via:?} {host}");
                assert_eq!(srv.hit_count("/"), hits, "{via:?} {host}");
            }
            let entries = t.cache.get(&t.key());
            assert_eq!(entries.len(), 1, "{via:?} {host}");
            assert_eq!(entries[0].headers["cache-control"], "max-age=0");
        }
    }

    /// Names only: HSTS never applies to an IP address.
    #[tokio::test(flavor = "current_thread")]
    async fn no_way_to_an_overridden_host_arms_hsts() {
        for &(via, host) in OVERRIDDEN.iter().filter(|(_, host)| *host == "tls.test") {
            let route = RouteConfig::ok_with_headers(
                &[("Strict-Transport-Security", "max-age=31536000")],
                b"x",
            );
            let srv = tls_server(route).await;
            let t = Overridden::new(srv.socket_addr(), via, host).await;
            t.accept().await;
            assert_eq!(status_and_cached(t.fetch().await).0, 200);
            assert!(t.hsts.load(host).is_none(), "{via:?}");
        }
    }

    /// A connection through a proxy that was open when the override was revoked goes on being
    /// used, and what it brings still does not count.
    #[tokio::test(flavor = "current_thread")]
    async fn a_proxied_connection_that_outlives_its_override_stays_out_of_cache_and_hsts() {
        for &(via, host) in OVERRIDDEN
            .iter()
            .filter(|(via, host)| *via != TunnelKind::Plain && *host == "tls.test")
        {
            let (server, connections) = keep_alive_tls_server().await;
            let t = Overridden::new(server, via, host).await;
            t.accept().await;
            assert_eq!(status_and_cached(t.fetch().await), (200, false), "{via:?}");
            t.store.revoke(host);
            for _ in 0..2 {
                assert_eq!(status_and_cached(t.fetch().await), (200, false), "{via:?}");
            }
            assert_eq!(connections.load(Ordering::SeqCst), 1, "{via:?}");
            assert!(t.cache.get(&t.key()).is_empty(), "{via:?}");
            assert!(t.hsts.load(host).is_none(), "{via:?}");
        }
    }

    /// A certificate accepted once is let through by every fetcher with the store, and none of
    /// them brings what is behind it into the cache and the HSTS store they share, also not over
    /// a connection that outlives the override.
    #[tokio::test(flavor = "current_thread")]
    async fn fetchers_that_share_an_override_store_all_keep_its_hosts_out() {
        for &(via, host) in OVERRIDDEN
            .iter()
            .filter(|(via, host)| *via != TunnelKind::Plain && *host == "tls.test")
        {
            let (server, connections) = keep_alive_tls_server().await;
            let one = Overridden::new(server, via, host).await;
            let other = one.with_another_fetcher();
            one.accept().await;
            for t in [&one, &other] {
                assert_eq!(status_and_cached(t.fetch().await), (200, false), "{via:?}");
            }
            one.store.revoke(host);
            for t in [&one, &other] {
                assert_eq!(status_and_cached(t.fetch().await), (200, false), "{via:?}");
            }
            assert_eq!(connections.load(Ordering::SeqCst), 2, "{via:?}");
            assert!(one.cache.get(&one.key()).is_empty(), "{via:?}");
            assert!(one.hsts.load(host).is_none(), "{via:?}");
        }
    }

    /// A response that is under way through a proxy when the override is revoked and the
    /// connections are reset still counts as over the override.
    #[tokio::test(flavor = "current_thread")]
    async fn a_proxied_response_under_way_at_a_reset_stays_out_of_the_cache() {
        for &(via, host) in OVERRIDDEN
            .iter()
            .filter(|(via, _)| *via != TunnelKind::Plain)
        {
            let hold = Arc::new(Hold::default());
            let (server, _) = holding_tls_server(Some(hold.clone())).await;
            let t = Overridden::new(server, via, host).await;
            t.accept().await;
            let (result, ()) = tokio::join!(t.fetch(), async {
                tokio::time::timeout(Duration::from_secs(5), hold.arrived.notified())
                    .await
                    .expect("the request reaches the server");
                t.store.revoke(host);
                t.fetcher.reset_connections().unwrap();
                hold.released.notify_one();
            });
            assert_eq!(status_and_cached(result), (200, false), "{via:?} {host}");
            assert!(t.cache.get(&t.key()).is_empty(), "{via:?} {host}");
            expect_tls_error(t.fetch().await);
        }
    }

    /// The `fetch` convenience must deliver the same result as the manual
    /// submit/handle/oneshot ritual, and a stopped fetcher must resolve to an error
    /// rather than hanging.
    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_fetch_convenience_delivers_result() {
        let srv = start_server().await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());

        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, _) = make_req(srv.url("/fast"), Priority::Normal);
        let result = tokio::time::timeout(Duration::from_secs(3), fetcher.fetch(req))
            .await
            .unwrap();
        match result {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                assert_eq!(&body[..], b"x");
            }
            _ => panic!("expected buffered result"),
        }
        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_coalesces_duplicate_requests() {
        let srv = start_server().await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());

        // Queue all requests before starting the run loop to maximise the coalescing window.
        let mut receivers = Vec::new();
        for _ in 0..5 {
            let (req, handle) = make_req(srv.url("/coalesce"), Priority::Normal);
            let (tx, rx) = oneshot::channel();
            fetcher.submit(req, handle, tx).await;
            receivers.push(rx);
        }

        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        for rx in receivers {
            let result = tokio::time::timeout(Duration::from_secs(3), rx)
                .await
                .unwrap()
                .unwrap();
            assert!(
                !result.is_error(),
                "every subscriber should receive a result"
            );
        }

        assert_eq!(
            srv.hit_count("/coalesce"),
            1,
            "coalescing must deduplicate to a single HTTP request"
        );
        shutdown.cancel();
    }

    /// Requests that differ only in their fragment share a fetch, and each gets its own fragment
    /// in the final URL, unless a redirect names one.
    #[tokio::test(flavor = "current_thread")]
    async fn a_coalesced_request_keeps_its_own_fragment() {
        let srv = TestServer::new()
            .route("/doc", RouteConfig::ok(b"x"))
            .route("/moved", RouteConfig::redirect_to("/doc"))
            .route("/named", RouteConfig::redirect_to("/doc#there"))
            .route("/same", RouteConfig::redirect_to("/doc#a"))
            .route("/emptied", RouteConfig::redirect_to("/doc#"))
            .route("/twice", RouteConfig::redirect_to("/moved#there"))
            .start()
            .await;
        // The fragments asked for, the leader's first.
        let asked = [Some("a"), Some("b"), None, Some(""), Some("c%20d")];
        for (path, named) in [
            ("/doc", None),
            ("/moved", None),
            ("/named", Some("there")),
            ("/same", Some("a")),
            ("/emptied", Some("")),
            ("/twice", Some("there")),
        ] {
            // Whether each request streams: all buffered, all streamed, and mixed both ways.
            for streaming in [[false; 5], [true; 5], [false, true, true, false, false]] {
                let config = FetcherConfig {
                    cache: None,
                    ..test_config()
                };
                let fetcher = Arc::new(Fetcher::new(config, Arc::new(NullContext)).unwrap());
                let hits = srv.hit_count(path);
                let mut receivers = Vec::new();
                for (fragment, streaming) in asked.into_iter().zip(streaming) {
                    let mut url = srv.url(path);
                    url.set_fragment(fragment);
                    let (mut req, cancel) = make_req(url, Priority::Normal);
                    req.streaming = streaming;
                    let (tx, rx) = oneshot::channel();
                    fetcher.submit(req, cancel, tx).await;
                    receivers.push((fragment, rx));
                }
                let shutdown = CancellationToken::new();
                tokio::spawn(fetcher.clone().run(shutdown.clone()));
                for (fragment, rx) in receivers {
                    let case = format!("{path}, {fragment:?}, {streaming:?}");
                    let meta = match rx.await.unwrap() {
                        FetchResult::Buffered { meta, .. } | FetchResult::Stream { meta, .. } => {
                            meta
                        }
                        FetchResult::Error(e) => panic!("{case}: {e}"),
                    };
                    let mut expected = srv.url("/doc");
                    expected.set_fragment(named.or(fragment));
                    assert_eq!(meta.final_url, expected, "{case}");
                }
                assert_eq!(srv.hit_count(path), hits + 1, "{path}: one fetch for all");
                shutdown.cancel();
            }
        }
    }

    /// As above for a fetch answered from the cache.
    #[tokio::test(flavor = "current_thread")]
    async fn a_coalesced_request_keeps_its_own_fragment_on_a_cache_hit() {
        use crate::net::test_support::CacheRouteOptions;
        let route = CacheRouteOptions::default().with_cache_control("max-age=600");
        let srv = TestServer::new()
            .route("/doc", RouteConfig::Cacheable(route))
            .route("/named", RouteConfig::redirect_to("/doc#there"))
            .start()
            .await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        for (path, named, from_cache) in [
            ("/doc", None, false),
            ("/doc", None, true),
            ("/named", Some("there"), true),
        ] {
            // Queued before the loop is polled, so the second joins the first.
            let shutdown = CancellationToken::new();
            let run = fetcher.clone().run(shutdown.clone());
            let mut receivers = Vec::new();
            for fragment in ["a", "b"] {
                let mut url = srv.url(path);
                url.set_fragment(Some(fragment));
                let mut expected = srv.url("/doc");
                expected.set_fragment(named.or(Some(fragment)));
                let (req, cancel) = make_req(url, Priority::Normal);
                let (tx, rx) = oneshot::channel();
                fetcher.submit(req, cancel, tx).await;
                receivers.push((expected, rx));
            }
            let run = tokio::spawn(run);
            for (expected, rx) in receivers {
                let FetchResult::Buffered { meta, .. } = rx.await.unwrap() else {
                    panic!("expected a buffered result");
                };
                assert_eq!(meta.from_cache, from_cache, "{path}");
                assert_eq!(meta.final_url, expected);
            }
            shutdown.cancel();
            run.await.unwrap();
        }
        assert_eq!(srv.hit_count("/doc"), 1);
    }

    /// Regression test for the follower-registration vs leader-finish race: a subscriber that
    /// joins an in-flight entry must never lose the result (RecvError) because the leader
    /// drained the waiter between the map lookup and the registration. A fast route plus many
    /// rounds of live submissions makes joins race with completions constantly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fetcher_coalescing_join_never_loses_result_under_races() {
        let srv = start_server().await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());

        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        for _round in 0..20 {
            let mut receivers = Vec::new();
            for _ in 0..30 {
                let (req, handle) = make_req(srv.url("/fast"), Priority::Normal);
                let (tx, rx) = oneshot::channel();
                fetcher.submit(req, handle, tx).await;
                receivers.push(rx);
            }
            for rx in receivers {
                let result = tokio::time::timeout(Duration::from_secs(5), rx)
                    .await
                    .expect("subscriber timed out waiting for result")
                    .expect("subscriber lost the result (waiter drained before registration)");
                assert!(!result.is_error());
            }
        }

        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_request_timeout_fires() {
        let srv = start_server().await;
        let fetcher = Arc::new(
            Fetcher::new(
                FetcherConfig {
                    req_timeout: Duration::from_millis(200),
                    ..test_config()
                },
                Arc::new(NullContext),
            )
            .unwrap(),
        );

        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, handle) = make_req(srv.url("/hang"), Priority::Normal);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;

        let result = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            result.is_error(),
            "request should fail with a timeout error"
        );
        shutdown.cancel();
    }

    /// GET `/echo-headers` (which echoes the raw request headers) through a fetcher built
    /// from `cfg`, with `custom` applied to the request. Returns the echoed header lines.
    async fn echo_headers(
        cfg: FetcherConfig,
        custom: impl FnOnce(FetchRequestBuilder) -> FetchRequestBuilder,
    ) -> String {
        let srv = TestServer::new()
            .route("/echo-headers", RouteConfig::echo_request_headers())
            .start()
            .await;
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let mut headers = HeaderMap::new();
        headers.insert("x-first", "1".parse().unwrap());
        headers.insert("x-second", "2".parse().unwrap());
        let req = custom(
            FetchRequest::builder(Method::GET, srv.url("/echo-headers")).with_headers(headers),
        )
        .build();
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, CancellationToken::new(), tx).await;
        let result = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap();
        shutdown.cancel();
        match result {
            FetchResult::Buffered { body, .. } => String::from_utf8_lossy(&body).into_owned(),
            other => panic!("expected a buffered echo, got {other:?}"),
        }
    }

    /// Header names from echoed header lines, in wire order.
    fn header_names(echo: &str) -> Vec<String> {
        echo.lines()
            .filter_map(|l| l.split(':').next())
            .map(|n| n.trim().to_ascii_lowercase())
            .collect()
    }

    fn position(names: &[String], name: &str) -> usize {
        names
            .iter()
            .position(|n| n == name)
            .unwrap_or_else(|| panic!("{name} not in {names:?}"))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn header_order_defaults_to_insertion_order() {
        let names = header_names(&echo_headers(test_config(), |b| b).await);
        // caller's headers, then ours, then the client's user-agent and host
        assert!(position(&names, "x-first") < position(&names, "x-second"));
        assert!(position(&names, "x-second") < position(&names, "accept"));
        assert!(position(&names, "accept") < position(&names, "user-agent"));
        assert!(position(&names, "user-agent") < position(&names, "host"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_header_order_is_sent() {
        let cfg = FetcherConfig {
            header_order: Some(vec![
                header::HOST,
                header::USER_AGENT,
                header::ACCEPT,
                HeaderName::from_static("x-second"),
            ]),
            ..test_config()
        };
        let names = header_names(&echo_headers(cfg, |b| b).await);
        assert_eq!(&names[..4], ["host", "user-agent", "accept", "x-second"]);
        // unnamed headers keep their relative order after the named ones
        assert!(position(&names, "x-first") > 3);
        assert!(position(&names, "x-first") < position(&names, "accept-encoding"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn request_header_order_overrides_fetcher_order() {
        let cfg = FetcherConfig {
            header_order: Some(vec![header::HOST, header::USER_AGENT]),
            ..test_config()
        };
        let echo = echo_headers(cfg, |b| {
            b.with_header_order([
                HeaderName::from_static("x-second"),
                header::ACCEPT,
                header::HOST,
            ])
        })
        .await;
        assert_eq!(&header_names(&echo)[..3], ["x-second", "accept", "host"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn header_order_keeps_caller_user_agent() {
        let cfg = FetcherConfig {
            header_order: Some(vec![header::USER_AGENT, header::HOST]),
            ..test_config()
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::USER_AGENT, "custom/1.0".parse().unwrap());
        let echo = echo_headers(cfg, |b| b.with_headers(headers)).await;
        let lower = echo.to_ascii_lowercase();
        assert!(lower.starts_with("user-agent: custom/1.0"), "{echo}");
        assert_eq!(lower.matches("user-agent:").count(), 1, "{echo}");
    }

    /// A non-ASCII user agent is sent as UTF-8, with and without a `header_order`, which writes
    /// it into the request itself.
    #[tokio::test(flavor = "current_thread")]
    async fn a_non_ascii_user_agent_is_sent() {
        for header_order in [None, Some(vec![header::USER_AGENT])] {
            let cfg = FetcherConfig {
                user_agent: Some("Br\u{f6}wser/1.0".into()),
                header_order,
                ..test_config()
            };
            let echo = echo_headers(cfg, |b| b).await.to_ascii_lowercase();
            assert!(echo.contains("user-agent: br\u{f6}wser/1.0"), "{echo}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_requests_non_ascii_user_agent_and_content_type_are_sent() {
        let mut body = crate::RequestBody::text("x");
        body.content_type = Some("text/x; name=\u{e9}".into());
        let echo = echo_headers(test_config(), |b| {
            b.with_user_agent("\u{65e5}\u{672c}/2").with_body(body)
        })
        .await
        .to_ascii_lowercase();
        let sent = (
            echo.contains("user-agent: \u{65e5}\u{672c}/2"),
            echo.contains("content-type: text/x; name=\u{e9}"),
        );
        assert_eq!(sent, (true, true), "{echo}");
    }

    /// Drive one request through a fresh fetcher built from `cfg`, returning its result and
    /// how long it took. The fetcher runs until the test's runtime ends: a streamed result is
    /// still read after this returns, and a shutdown would cut its body off.
    async fn fetch_one(cfg: FetcherConfig, req: FetchRequest) -> (FetchResult, Duration) {
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        tokio::spawn(fetcher.clone().run(CancellationToken::new()));

        let started = std::time::Instant::now();
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, CancellationToken::new(), tx).await;
        let result = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("fetch must finish within the test budget")
            .unwrap();
        (result, started.elapsed())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_request_req_timeout_shortens_the_fetcher_timeout() {
        let srv = start_server().await;
        // The fetcher allows 5 s for headers; the request allows 200 ms.
        let req = FetchRequest::builder(Method::GET, srv.url("/hang"))
            .with_req_timeout(Duration::from_millis(200))
            .build();
        let (result, elapsed) = fetch_one(test_config(), req).await;
        assert!(result.is_error(), "the per-request timeout should fire");
        assert!(
            elapsed < Duration::from_secs(2),
            "the request's own 200 ms timeout should have fired, not the fetcher's 5 s one \
             (took {elapsed:?})"
        );
    }

    /// A streamed body is read for as long as it takes: the request timeout ends at the
    /// headers, and the body is bounded by the idle and total body timeouts. The same body
    /// fetched buffered still has to fit in the request timeout.
    #[tokio::test(flavor = "current_thread")]
    async fn a_streamed_body_outlasts_the_request_timeout() {
        let chunks: Vec<&[u8]> = vec![b"one ", b"two ", b"three ", b"four ", b"five ", b"six"];
        let srv = TestServer::new()
            .route(
                "/slow-body",
                RouteConfig::chunked_with_delay(chunks, Duration::from_millis(150)),
            )
            .start()
            .await;
        let cfg = FetcherConfig {
            req_timeout: Duration::from_millis(300),
            ..test_config()
        };

        let req = FetchRequest::builder(Method::GET, srv.url("/slow-body"))
            .with_streaming(true)
            .build();
        let (result, _) = fetch_one(cfg.clone(), req).await;
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = result
        else {
            panic!("expected a stream, got {result:?}");
        };
        let body = crate::net::utils::stream_to_bytes(peek_buf, shared, None)
            .await
            .expect("a streamed body is not held to the request timeout");
        assert_eq!(&body[..], b"one two three four five six");

        let (result, _) = fetch_one(cfg, make_req(srv.url("/slow-body"), Priority::Normal).0).await;
        assert!(
            result.is_error(),
            "a buffered body still has to arrive within the request timeout"
        );
    }

    /// A decoded body is held to the fetcher's request timeout as any other: buffered it has to be
    /// decoded in time, streamed the timeout ends at the headers.
    #[tokio::test(flavor = "current_thread")]
    async fn a_long_decode_is_held_to_the_request_timeout_unless_streamed() {
        use std::io::Write;
        use tokio::io::AsyncReadExt;
        let gz = |data: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let member = gz(b"x");
        let per_mib = (1 << 20) / member.len();
        let route = |mib| {
            let body = gz(&gz(&member.repeat(per_mib)).repeat(mib));
            RouteConfig::ok_with_headers(&[("Content-Encoding", "gzip, gzip, gzip")], body)
        };
        let srv = TestServer::new()
            .route("/slow", route(8))
            .route("/shorter", route(2))
            .start()
            .await;
        let cfg = FetcherConfig {
            req_timeout: Duration::from_millis(200),
            read_idle_timeout: Duration::from_secs(60),
            total_body_timeout: None,
            ..test_config()
        };

        let req = FetchRequest::builder(Method::GET, srv.url("/slow"));
        let (result, elapsed) = fetch_one(cfg.clone(), req.build()).await;
        assert!(
            matches!(&result, FetchResult::Error(NetError::Transport(e))
                if e.kind == TransportErrorKind::Timeout
                    && e.message.contains("before the body was decoded")),
            "{result:?}"
        );

        // The fetch is a task of its own, which must not keep the timers waiting.
        assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");

        let req = FetchRequest::builder(Method::GET, srv.url("/shorter")).with_streaming(true);
        let (result, _) = fetch_one(cfg, req.build()).await;
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = result
        else {
            panic!("expected a stream, got {result:?}");
        };
        let mut reader = SharedBody::combined_reader_lossless(peek_buf, shared);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out.len(), 2 * per_mib);
    }

    /// A buffered request that a streaming caller joins before it is sent is performed
    /// streamed, and its body is then not held to the request timeout either: what decides
    /// is how the fetch is performed, not the leading request's own `streaming`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_buffered_request_joined_by_a_stream_outlasts_the_request_timeout() {
        let chunks: Vec<&[u8]> = vec![b"one ", b"two ", b"three ", b"four ", b"five ", b"six"];
        let srv = TestServer::new()
            .route("/hang", RouteConfig::hang_after_connect())
            .route(
                "/slow-body",
                RouteConfig::chunked_with_delay(chunks, Duration::from_millis(150)),
            )
            .start()
            .await;
        // One slot: the leading request waits for it while the stream joins.
        let cfg = FetcherConfig {
            global_slots: 1,
            h1_per_origin: 1,
            req_timeout: Duration::from_millis(300),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        // Holds the slot until it times out waiting for headers.
        let (hang_tx, _hang_rx) = oneshot::channel();
        fetcher
            .submit(
                FetchRequest::builder(Method::GET, srv.url("/hang"))
                    .with_streaming(true)
                    .build(),
                CancellationToken::new(),
                hang_tx,
            )
            .await;
        let (buffered_tx, _buffered_rx) = oneshot::channel();
        fetcher
            .submit(
                FetchRequest::builder(Method::GET, srv.url("/slow-body")).build(),
                CancellationToken::new(),
                buffered_tx,
            )
            .await;
        let (stream_tx, stream_rx) = oneshot::channel();
        fetcher
            .submit(
                FetchRequest::builder(Method::GET, srv.url("/slow-body"))
                    .with_streaming(true)
                    .build(),
                CancellationToken::new(),
                stream_tx,
            )
            .await;

        let result = tokio::time::timeout(Duration::from_secs(5), stream_rx)
            .await
            .expect("the joined stream must get a result")
            .unwrap();
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = result
        else {
            panic!("expected a stream, got {result:?}");
        };
        let body = crate::net::utils::stream_to_bytes(peek_buf, shared, None)
            .await
            .expect("the shared stream is not held to the request timeout");
        assert_eq!(&body[..], b"one two three four five six");
        shutdown.cancel();
    }

    /// The request timeout still bounds a streamed request's wait for its headers.
    #[tokio::test(flavor = "current_thread")]
    async fn a_streamed_request_times_out_waiting_for_headers() {
        let srv = start_server().await;
        let req = FetchRequest::builder(Method::GET, srv.url("/hang"))
            .with_streaming(true)
            .with_req_timeout(Duration::from_millis(200))
            .build();
        let (result, elapsed) = fetch_one(test_config(), req).await;
        let FetchResult::Error(err) = &result else {
            panic!("expected a timeout, got {result:?}");
        };
        assert!(err.to_string().contains("no response headers"), "got {err}");
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_request_req_timeout_extends_the_fetcher_timeout() {
        let srv = TestServer::new()
            .route(
                "/late",
                RouteConfig::delay(Duration::from_millis(300), b"ok".to_vec()),
            )
            .start()
            .await;
        let cfg = FetcherConfig {
            req_timeout: Duration::from_millis(50),
            ..test_config()
        };

        // Under the fetcher's own timeout the server is too slow.
        let (result, _) =
            fetch_one(cfg.clone(), make_req(srv.url("/late"), Priority::Normal).0).await;
        assert!(result.is_error(), "50 ms is not enough for a 300 ms server");

        // The same request with its own, longer budget goes through.
        let req = FetchRequest::builder(Method::GET, srv.url("/late"))
            .with_req_timeout(Duration::from_secs(3))
            .build();
        let (result, _) = fetch_one(cfg, req).await;
        match result {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                assert_eq!(&body[..], b"ok");
            }
            other => panic!("expected a buffered 200, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_request_read_idle_timeout_overrides_the_fetcher_timeout() {
        // Sends headers and 8 KiB of body, more than the peek window, and then goes silent: the
        // stall lands in the body read loop, which is what the idle timeout governs. The
        // fetcher tolerates 2 s of silence; the request tolerates 100 ms.
        let srv = TestServer::new()
            .route(
                "/stall",
                RouteConfig::stall_mid_body(8 * 1024, Duration::from_secs(30)),
            )
            .start()
            .await;
        let req = FetchRequest::builder(Method::GET, srv.url("/stall"))
            .with_read_idle_timeout(Duration::from_millis(100))
            .build();
        let (result, elapsed) = fetch_one(test_config(), req).await;
        assert!(
            result.is_error(),
            "the per-request idle timeout should fire"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "the request's own 100 ms idle timeout should have fired (took {elapsed:?})"
        );
    }

    /// A body that goes silent inside its first 5 KiB, the part read before the result is
    /// handed over, is cut off by the idle timeout like one that stalls later; it does not
    /// wait for the request timeout.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_that_stalls_inside_the_peek_window_hits_the_idle_timeout() {
        let srv = start_server().await;
        // `/stall-early` sends 100 bytes of an announced 8 KiB and goes silent.
        for streaming in [false, true] {
            let req = FetchRequest::builder(Method::GET, srv.url("/stall-early"))
                .with_streaming(streaming)
                .with_read_idle_timeout(Duration::from_millis(100))
                .build();
            let (result, elapsed) = fetch_one(test_config(), req).await;
            assert!(
                matches!(result, FetchResult::Error(NetError::Timeout(_))),
                "streaming {streaming}: {result:?}"
            );
            assert!(
                elapsed < Duration::from_secs(1),
                "streaming {streaming}: the 100 ms idle timeout should have fired (took {elapsed:?})"
            );
        }
    }

    /// `total_body_timeout` budgets the body only: headers that are slow to come do not use
    /// it up.
    #[tokio::test(flavor = "current_thread")]
    async fn the_total_body_timeout_starts_after_the_headers() {
        let srv = start_server().await;
        // `/slow-headers` takes 300 ms to answer, then sends its body at once.
        let req = FetchRequest::builder(Method::GET, srv.url("/slow-headers"))
            .with_total_body_timeout(Duration::from_millis(100))
            .build();
        let (result, _) = fetch_one(test_config(), req).await;
        match result {
            FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b"ok"),
            other => panic!("expected the buffered body, got {other:?}"),
        }

        let req = FetchRequest::builder(Method::GET, srv.url("/slow-headers"))
            .with_streaming(true)
            .with_total_body_timeout(Duration::from_millis(100))
            .build();
        let (result, _) = fetch_one(test_config(), req).await;
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = result
        else {
            panic!("expected a stream, got {result:?}");
        };
        let body = crate::net::utils::stream_to_bytes(peek_buf, shared, None)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ok");
    }

    /// `total_body_timeout` is a deadline: a buffered read that is blocked when it passes is
    /// cut off then, not when the idle timeout ends the read.
    #[tokio::test(flavor = "current_thread")]
    async fn the_total_body_timeout_cuts_off_a_blocked_read() {
        let srv = start_server().await;
        // `/stall-late` sends 8 KiB and goes silent; 3 s of silence is allowed.
        let req = FetchRequest::builder(Method::GET, srv.url("/stall-late"))
            .with_read_idle_timeout(Duration::from_secs(3))
            .with_total_body_timeout(Duration::from_millis(300))
            .build();
        let (result, elapsed) = fetch_one(test_config(), req).await;
        assert!(
            matches!(result, FetchResult::Error(NetError::Timeout(_))),
            "{result:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "the 300 ms deadline should have fired (took {elapsed:?})"
        );
    }

    /// `max_bytes` holds for a body short enough to fit in the first 5 KiB, the part read
    /// before the result is handed over, buffered or streamed; one of exactly the cap passes.
    #[tokio::test(flavor = "current_thread")]
    async fn max_bytes_holds_for_a_body_inside_the_peek_window() {
        let srv = start_server().await;
        for streaming in [false, true] {
            let req = FetchRequest::builder(Method::GET, srv.url("/chunked-1k"))
                .with_streaming(streaming)
                .with_max_bytes(100)
                .build();
            let (result, _) = fetch_one(test_config(), req).await;
            assert!(
                matches!(
                    result,
                    FetchResult::Error(NetError::BodyTooLarge { max: 100 })
                ),
                "streaming {streaming}: a 1000-byte body passed a 100-byte cap: {result:?}"
            );

            let req = FetchRequest::builder(Method::GET, srv.url("/chunked-1k"))
                .with_streaming(streaming)
                .with_max_bytes(1000)
                .build();
            let (result, _) = fetch_one(test_config(), req).await;
            assert!(!result.is_error(), "streaming {streaming}: {result:?}");
        }
    }

    /// A body that breaks off is a `Transport` error of kind `Body` wherever it breaks off:
    /// inside the first 5 KiB or after them, buffered or streamed. After the first 5 KiB it
    /// used to come back as `Io`, with the transport error buried in it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_that_breaks_off_is_a_transport_body_error() {
        let srv = start_server().await;
        for path in ["/drop", "/drop-late"] {
            let (result, _) = fetch_one(
                test_config(),
                FetchRequest::builder(Method::GET, srv.url(path)).build(),
            )
            .await;
            match result {
                FetchResult::Error(NetError::Transport(t)) => {
                    assert_eq!(t.kind, TransportErrorKind::Body, "{path}: {t:?}")
                }
                other => panic!("{path}: expected Transport(Body), got {other:?}"),
            }
        }

        let req = FetchRequest::builder(Method::GET, srv.url("/drop-late"))
            .with_streaming(true)
            .build();
        let (result, _) = fetch_one(test_config(), req).await;
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = result
        else {
            panic!("expected a stream, got {result:?}");
        };
        match crate::net::utils::stream_to_bytes(peek_buf, shared, None).await {
            Err(NetError::Transport(t)) => assert_eq!(t.kind, TransportErrorKind::Body, "{t:?}"),
            other => panic!("expected Transport(Body), got {other:?}"),
        }
    }

    /// A response that declares a `Content-Length` over `max_bytes` is refused with
    /// `BodyTooLarge`, buffered or streamed.
    #[tokio::test(flavor = "current_thread")]
    async fn a_declared_length_over_max_bytes_is_body_too_large() {
        let srv = start_server().await;
        for streaming in [false, true] {
            let req = FetchRequest::builder(Method::GET, srv.url("/ok-1k"))
                .with_streaming(streaming)
                .with_max_bytes(100)
                .build();
            let (result, _) = fetch_one(test_config(), req).await;
            assert!(
                matches!(
                    result,
                    FetchResult::Error(NetError::BodyTooLarge { max: 100 })
                ),
                "streaming {streaming}: {result:?}"
            );
        }
    }

    /// A stored body over `max_bytes` is refused with `BodyTooLarge`, buffered or streamed, as
    /// it was when it came off the wire.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stored_body_over_max_bytes_is_body_too_large() {
        use crate::net::test_support::CacheRouteOptions;
        let srv = TestServer::new()
            .route(
                "/stored",
                RouteConfig::Cacheable(CacheRouteOptions::max_age(600, vec![b'x'; 1000])),
            )
            .start()
            .await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        let send = |req: FetchRequest| {
            let fetcher = fetcher.clone();
            async move {
                let (tx, rx) = oneshot::channel();
                fetcher.submit(req, CancellationToken::new(), tx).await;
                tokio::time::timeout(Duration::from_secs(5), rx)
                    .await
                    .expect("fetch must finish within the test budget")
                    .unwrap()
            }
        };

        let fill = send(FetchRequest::builder(Method::GET, srv.url("/stored")).build()).await;
        assert!(matches!(fill, FetchResult::Buffered { .. }), "{fill:?}");
        for streaming in [false, true] {
            let result = send(
                FetchRequest::builder(Method::GET, srv.url("/stored"))
                    .with_streaming(streaming)
                    .with_max_bytes(100)
                    .build(),
            )
            .await;
            assert!(
                matches!(
                    result,
                    FetchResult::Error(NetError::BodyTooLarge { max: 100 })
                ),
                "streaming {streaming}: {result:?}"
            );
        }
        assert_eq!(
            srv.hit_count("/stored"),
            1,
            "the refusals come from the cache"
        );
        shutdown.cancel();
    }

    /// A buffered request that joins a streamed fetch is held to the fetcher's
    /// `max_body_bytes`, and refused with `BodyTooLarge` naming it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_buffered_caller_joined_onto_a_stream_is_body_too_large() {
        let srv = start_server().await;
        // /dribble-big is 12 KiB and takes ~360 ms, so the second request joins the first.
        let cfg = FetcherConfig {
            max_body_bytes: Some(6 * 1024),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        let (stream_tx, stream_rx) = oneshot::channel();
        fetcher
            .submit(
                FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
                    .with_streaming(true)
                    .build(),
                CancellationToken::new(),
                stream_tx,
            )
            .await;
        let (buffered_tx, buffered_rx) = oneshot::channel();
        fetcher
            .submit(
                FetchRequest::builder(Method::GET, srv.url("/dribble-big")).build(),
                CancellationToken::new(),
                buffered_tx,
            )
            .await;

        let result = tokio::time::timeout(Duration::from_secs(5), buffered_rx)
            .await
            .expect("the buffered caller must get a result")
            .unwrap();
        assert!(
            matches!(
                result,
                FetchResult::Error(NetError::BodyTooLarge { max: 6144 })
            ),
            "{result:?}"
        );
        assert_eq!(
            srv.hit_count("/dribble-big"),
            1,
            "the two requests coalesce"
        );
        drop(stream_rx);
        shutdown.cancel();
    }

    /// A stream over `max_bytes` ends with `BodyTooLarge` naming the cap, whether the cap lies
    /// inside the first 5 KiB (refused before the stream is handed over) or after them (the
    /// stream ends with it).
    #[tokio::test(flavor = "current_thread")]
    async fn a_stream_over_max_bytes_is_body_too_large_wherever_the_cap_lies() {
        let srv = start_server().await;
        let req = FetchRequest::builder(Method::GET, srv.url("/chunked-20k"))
            .with_streaming(true)
            .with_max_bytes(5 * 1024 - 1)
            .build();
        let (result, _) = fetch_one(test_config(), req).await;
        assert!(
            matches!(
                result,
                FetchResult::Error(NetError::BodyTooLarge { max: 5119 })
            ),
            "{result:?}"
        );

        for max in [5 * 1024, 5 * 1024 + 1, 10_000] {
            let req = FetchRequest::builder(Method::GET, srv.url("/chunked-20k"))
                .with_streaming(true)
                .with_max_bytes(max)
                .build();
            let (result, _) = fetch_one(test_config(), req).await;
            let FetchResult::Stream {
                peek_buf, shared, ..
            } = result
            else {
                panic!("max {max}: expected a stream, got {result:?}");
            };
            let res = crate::net::utils::stream_to_bytes(peek_buf, shared, None).await;
            assert!(
                matches!(res, Err(NetError::BodyTooLarge { max: m }) if m == max as u64),
                "max {max}: {res:?}"
            );
        }
    }

    /// A buffered request with its own `max_bytes` that joins a streamed fetch with the same
    /// cap gets the stream's `BodyTooLarge` when the body goes over it after the first 5 KiB.
    #[tokio::test(flavor = "current_thread")]
    async fn a_buffered_caller_joined_onto_a_stream_over_its_cap_is_body_too_large() {
        let srv = start_server().await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        // /dribble-big is 12 KiB and takes ~360 ms, so the second request joins the first.
        let (stream_tx, stream_rx) = oneshot::channel();
        fetcher
            .submit(
                FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
                    .with_streaming(true)
                    .with_max_bytes(6 * 1024)
                    .build(),
                CancellationToken::new(),
                stream_tx,
            )
            .await;
        let (buffered_tx, buffered_rx) = oneshot::channel();
        fetcher
            .submit(
                FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
                    .with_max_bytes(6 * 1024)
                    .build(),
                CancellationToken::new(),
                buffered_tx,
            )
            .await;

        let result = tokio::time::timeout(Duration::from_secs(5), buffered_rx)
            .await
            .expect("the buffered caller must get a result")
            .unwrap();
        assert!(
            matches!(
                result,
                FetchResult::Error(NetError::BodyTooLarge { max: 6144 })
            ),
            "{result:?}"
        );
        assert_eq!(
            srv.hit_count("/dribble-big"),
            1,
            "the two requests coalesce"
        );
        drop(stream_rx);
        shutdown.cancel();
    }

    /// Fetches `req` and reads its body to the end or, with `read` false, leaves a stream unread
    /// until it ends by itself. Returns the caller's error and the request's events.
    async fn fetch_to_the_end(
        cfg: FetcherConfig,
        req: FetchRequest,
        read: bool,
    ) -> (Option<NetError>, Arc<RecordingObserver>) {
        let log = Arc::new(RecordingObserver::new());
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(Recording(log.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        let error = match fetcher.fetch(req).await {
            FetchResult::Buffered { .. } => None,
            FetchResult::Error(e) => Some(e),
            FetchResult::Stream {
                peek_buf, shared, ..
            } => {
                if !read {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                crate::net::utils::stream_to_bytes(peek_buf, shared, None)
                    .await
                    .err()
            }
        };
        // The reader is dropped just after the caller has its error.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !log.event_names().iter().any(|name| is_end(name)) {
            assert!(tokio::time::Instant::now() < deadline, "no end reported");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        shutdown.cancel();
        (error, log)
    }

    fn is_end(name: &str) -> bool {
        matches!(name, "Finished" | "Failed" | "Cancelled")
    }

    /// A body cut off after the peek window, by a timeout or its size cap, is a failed request:
    /// the observer hears `Failed` with the caller's error, once, and not `Cancelled`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_cut_off_by_a_limit_is_reported_as_failed() {
        let srv = start_server().await;
        let short = Duration::from_millis(150);
        type Build = fn(FetchRequestBuilder, Duration) -> FetchRequestBuilder;
        let idle: Build = |b, short| b.with_read_idle_timeout(short);
        let total: Build = |b, short| b.with_total_body_timeout(short);
        let cap: Build = |b, _| b.with_max_bytes(10_000);
        for (limit, path, build) in [
            ("idle", "/stall-late", idle),
            ("total, silent", "/stall-late", total),
            ("total, flowing", "/dribble-late", total),
            ("max_bytes", "/chunked-20k", cap),
        ] {
            for streaming in [false, true] {
                let case = format!("{limit}, streaming {streaming}");
                let req =
                    FetchRequest::builder(Method::GET, srv.url(path)).with_streaming(streaming);
                let (error, log) =
                    fetch_to_the_end(test_config(), build(req, short).build(), true).await;
                let error = error.unwrap_or_else(|| panic!("{case}: no error"));
                assert_eq!(
                    matches!(error, NetError::BodyTooLarge { max: 10_000 }),
                    limit == "max_bytes",
                    "{case}: {error:?}"
                );
                assert_eq!(log.failures(), [error.to_string()], "{case}");
                let mut ends = log.event_names();
                ends.retain(|name| is_end(name));
                assert_eq!(ends, ["Failed"], "{case}");
            }
        }

        // The fetcher's own cap, for a buffered request without one.
        let cfg = FetcherConfig {
            max_body_bytes: Some(10_000),
            ..test_config()
        };
        let req = FetchRequest::builder(Method::GET, srv.url("/chunked-20k")).build();
        let (error, log) = fetch_to_the_end(cfg, req, true).await;
        assert_eq!(log.failures(), [error.unwrap().to_string()]);
    }

    /// A stream nobody reads ends with the idle timeout. The request failed when some of the
    /// body was still to come, and is finished when all of it was in the peek window.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stream_nobody_reads_ends_by_what_had_arrived() {
        let srv = start_server().await;
        for (path, end) in [("/chunked-20k", "Failed"), ("/ok-1k", "Finished")] {
            let req = FetchRequest::builder(Method::GET, srv.url(path))
                .with_streaming(true)
                .with_read_idle_timeout(Duration::from_millis(100))
                .build();
            let (error, log) = fetch_to_the_end(test_config(), req, false).await;
            assert!(matches!(error, Some(NetError::Timeout(_))), "{path}");
            assert_eq!(log.event_names().last().unwrap(), end, "{path}");
        }
    }

    /// A reader that is too slow for the total body timeout: the deadline passes while the
    /// stream waits for room in the reader's queue.
    #[tokio::test(flavor = "current_thread")]
    async fn a_deadline_that_passes_while_the_reader_lags_is_reported_as_failed() {
        // More than the queue of a reader holds.
        let srv = TestServer::new()
            .route("/long", RouteConfig::ok(vec![b'x'; 8 * 1024 * 1024]))
            .start()
            .await;
        let log = Arc::new(RecordingObserver::new());
        let ctx = Arc::new(Recording(log.clone()));
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        let req = FetchRequest::builder(Method::GET, srv.url("/long"))
            .with_streaming(true)
            .with_total_body_timeout(Duration::from_millis(200))
            .build();
        let FetchResult::Stream { shared, .. } = fetcher.fetch(req).await else {
            panic!("expected a stream");
        };
        let _unread = shared.subscribe_lossless();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            log.failures(),
            [NetError::Timeout("total read timeout".into()).to_string()]
        );
        shutdown.cancel();
    }

    /// An observer that asks for a preview gets it through the fetcher, buffered and streamed.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_preview_reaches_the_observer_of_a_request() {
        let srv = start_server().await;
        for streaming in [false, true] {
            let req = FetchRequest::builder(Method::GET, srv.url("/chunked-20k"))
                .with_streaming(streaming)
                .build();
            let (error, log) = fetch_to_the_end(test_config(), req, true).await;
            assert!(error.is_none(), "streaming {streaming}: {error:?}");
            let names = log.event_names();
            assert!(
                names.iter().any(|name| *name == "BodyPreview"),
                "streaming {streaming}: {names:?}"
            );
        }
    }

    /// Giving up on a body is still a cancel: by the token, by dropping the stream, or by shutting
    /// the fetcher down.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_the_caller_gives_up_on_is_still_cancelled() {
        let srv = start_server().await;
        for case in ["token", "dropped", "shutdown"] {
            let streaming = case == "dropped";
            let log = Arc::new(RecordingObserver::new());
            let ctx = Arc::new(Recording(log.clone()));
            let fetcher = Arc::new(Fetcher::new(test_config(), ctx).unwrap());
            let shutdown = CancellationToken::new();
            tokio::spawn(fetcher.clone().run(shutdown.clone()));
            let cancel = CancellationToken::new();
            let (tx, rx) = oneshot::channel();
            let req = FetchRequest::builder(Method::GET, srv.url("/stall-late"))
                .with_streaming(streaming)
                .build();
            fetcher.submit(req, cancel.clone(), tx).await;
            if streaming {
                drop(rx.await.unwrap());
            } else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if case == "token" {
                    cancel.cancel();
                } else {
                    shutdown.cancel();
                }
                assert!(rx.await.unwrap().is_error());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(log.cancellations().len(), 1, "{case}");
            assert!(log.failures().is_empty(), "{case}");
            shutdown.cancel();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_request_total_body_timeout_overrides_the_fetcher_timeout() {
        let srv = start_server().await;
        // `/dribble-big` takes ~360 ms to deliver; the fetcher allows 10 s for the body, the
        // request 50 ms. Chunks keep arriving, so only the total deadline can end it.
        let req = FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
            .with_total_body_timeout(Duration::from_millis(50))
            .build();
        let (result, elapsed) = fetch_one(test_config(), req).await;
        assert!(
            result.is_error(),
            "the per-request total body timeout should fire"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "the request's own 50 ms budget should have fired (took {elapsed:?})"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_request_total_body_timeout_can_be_lifted() {
        let srv = start_server().await;
        let cfg = FetcherConfig {
            total_body_timeout: Some(Duration::from_millis(50)),
            ..test_config()
        };

        // Under the fetcher's own 50 ms budget the ~360 ms body does not make it.
        let (result, _) = fetch_one(
            cfg.clone(),
            make_req(srv.url("/dribble-big"), Priority::Normal).0,
        )
        .await;
        assert!(result.is_error(), "50 ms is not enough for a 360 ms body");

        // With the deadline lifted for this request the whole body arrives.
        let req = FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
            .without_total_body_timeout()
            .build();
        let (result, _) = fetch_one(cfg, req).await;
        match result {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                assert_eq!(body.len(), 12 * 1024);
            }
            other => panic!("expected the full buffered body, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_request_total_body_timeout_applies_to_a_stream() {
        let srv = start_server().await;
        // `/dribble-late` hands the stream over after ~30 ms and ends at ~630 ms, so a 200 ms
        // budget runs out while the stream is being read.
        let req = FetchRequest::builder(Method::GET, srv.url("/dribble-late"))
            .with_streaming(true)
            .with_total_body_timeout(Duration::from_millis(200))
            .build();
        let (result, _) = fetch_one(test_config(), req).await;
        let FetchResult::Stream {
            shared, peek_buf, ..
        } = result
        else {
            panic!("expected a stream, got {result:?}");
        };
        let mut reader = crate::net::shared_body::SharedBody::combined_reader(peek_buf, shared);
        let mut sink = Vec::new();
        use tokio::io::AsyncReadExt;
        let read = tokio::time::timeout(Duration::from_secs(2), reader.read_to_end(&mut sink))
            .await
            .expect("the stream must end within the test budget");
        assert!(
            read.is_err(),
            "the body should end with the per-request total timeout error"
        );
    }

    fn quick_retry() -> RetryPolicy {
        RetryPolicy {
            max_retries: 2,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
            ..RetryPolicy::default()
        }
    }

    fn retrying_config() -> FetcherConfig {
        FetcherConfig {
            retry: Some(quick_retry()),
            ..test_config()
        }
    }

    /// Context handing out one shared `RecordingObserver`.
    struct Recording(Arc<RecordingObserver>);
    impl FetcherContext for Recording {
        fn observer_for(
            &self,
            _: RequestReference,
            _: RequestId,
            _: ResourceKind,
            _: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            self.0.clone()
        }
        fn on_ref_active(&self, _: RequestReference) {}
        fn on_ref_done(&self, _: RequestReference) {}
    }

    /// `fetch_one` with a recording observer.
    async fn fetch_recorded(
        cfg: FetcherConfig,
        req: FetchRequest,
    ) -> (FetchResult, Arc<RecordingObserver>) {
        fetch_recorded_within(cfg, req, Duration::from_secs(5)).await
    }

    async fn fetch_recorded_within(
        cfg: FetcherConfig,
        req: FetchRequest,
        budget: Duration,
    ) -> (FetchResult, Arc<RecordingObserver>) {
        let log = Arc::new(RecordingObserver::new());
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(Recording(log.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, CancellationToken::new(), tx).await;
        let result = tokio::time::timeout(budget, rx).await.unwrap().unwrap();
        shutdown.cancel();
        (result, log)
    }

    fn status_of(result: &FetchResult) -> u16 {
        match result {
            FetchResult::Buffered { meta, .. } | FetchResult::Stream { meta, .. } => meta.status,
            FetchResult::Error(e) => panic!("expected a response, got {e}"),
        }
    }

    /// Security events reach the fetcher's observer. Coalesced requests share one fetch, but
    /// URL credentials are removed on submit, so each request reports its own.
    #[tokio::test(flavor = "current_thread")]
    async fn url_credentials_are_reported_per_request_through_the_fetcher() {
        let srv = start_server().await;
        let log = Arc::new(RecordingObserver::new());
        let fetcher =
            Arc::new(Fetcher::new(test_config(), Arc::new(Recording(log.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let mut url = srv.url("/coalesce");
        url.set_username("user").unwrap();
        url.set_password(Some("pw")).unwrap();
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        fetcher
            .submit(
                make_req(url.clone(), Priority::Normal).0,
                CancellationToken::new(),
                tx1,
            )
            .await;
        fetcher
            .submit(
                make_req(url, Priority::Normal).0,
                CancellationToken::new(),
                tx2,
            )
            .await;
        for rx in [rx1, rx2] {
            let result = tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(status_of(&result), 200);
        }
        shutdown.cancel();

        assert_eq!(
            srv.hit_count("/coalesce"),
            1,
            "the two requests must coalesce"
        );
        let removed = (
            srv.url("/coalesce").to_string(),
            crate::net::types::RequestChange::UrlCredentialsRemoved,
        );
        assert_eq!(log.modifications(), vec![removed.clone(), removed]);
    }

    /// No event of a request carries the `user:password@` it was submitted with, retried or
    /// not, and the removal is reported once, not once per attempt.
    #[tokio::test(flavor = "current_thread")]
    async fn url_credentials_reach_no_event() {
        let srv = start_server().await;
        let mut url = srv.url("/flaky");
        url.set_username("u").unwrap();
        url.set_password(Some("p")).unwrap();
        let (result, log) =
            fetch_recorded(retrying_config(), make_req(url, Priority::Normal).0).await;
        assert_eq!(status_of(&result), 200);
        assert!(log.event_names().contains(&"Retrying".to_string()));
        let events = log.debug_events();
        assert!(events.iter().all(|e| !e.contains("u:p")), "{events:?}");
        assert_eq!(
            log.modifications(),
            vec![(
                srv.url("/flaky").to_string(),
                crate::net::types::RequestChange::UrlCredentialsRemoved
            )]
        );
    }

    /// A request refused before it is sent reports `Blocked` and `Failed` without the URL's
    /// credentials, and the removal once.
    #[tokio::test(flavor = "current_thread")]
    async fn url_credentials_reach_no_refusal() {
        let url = Url::parse("http://u:p@127.0.0.1:6000/").unwrap();
        let (result, log) = fetch_recorded(test_config(), make_req(url, Priority::Normal).0).await;
        assert!(matches!(result, FetchResult::Error(_)));
        let names = log.event_names();
        assert!(names.contains(&"Blocked".to_string()), "{names:?}");
        assert!(names.contains(&"Failed".to_string()), "{names:?}");
        let events = log.debug_events();
        assert!(events.iter().all(|e| !e.contains("u:p")), "{events:?}");
        assert_eq!(
            log.modifications(),
            vec![(
                "http://127.0.0.1:6000/".to_string(),
                crate::net::types::RequestChange::UrlCredentialsRemoved
            )]
        );
    }

    /// Two requests that differ only in URL credentials send the same bytes, so they coalesce.
    #[tokio::test(flavor = "current_thread")]
    async fn requests_differing_only_in_url_credentials_coalesce() {
        let srv = start_server().await;
        let log = Arc::new(RecordingObserver::new());
        let fetcher =
            Arc::new(Fetcher::new(test_config(), Arc::new(Recording(log.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        let plain = srv.url("/coalesce");
        let mut with_credentials = plain.clone();
        with_credentials.set_username("u").unwrap();
        with_credentials.set_password(Some("p")).unwrap();
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        fetcher
            .submit(
                make_req(with_credentials, Priority::Normal).0,
                CancellationToken::new(),
                tx1,
            )
            .await;
        fetcher
            .submit(
                make_req(plain, Priority::Normal).0,
                CancellationToken::new(),
                tx2,
            )
            .await;
        for rx in [rx1, rx2] {
            let result = tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(status_of(&result), 200);
        }
        shutdown.cancel();
        assert_eq!(srv.hit_count("/coalesce"), 1);
    }

    /// A retried request reports one end, the last attempt's, after every attempt's `Started`
    /// and the `Retrying` between them.
    #[tokio::test(flavor = "current_thread")]
    async fn a_retried_request_ends_once() {
        let srv = start_server().await;
        let (result, log) = fetch_recorded(
            retrying_config(),
            make_req(srv.url("/flaky"), Priority::Normal).0,
        )
        .await;
        assert_eq!(status_of(&result), 200);
        let names = log.event_names();
        let ends: Vec<_> = names
            .iter()
            .filter(|n| matches!(n.as_str(), "Finished" | "Failed" | "Cancelled"))
            .collect();
        assert_eq!(ends, ["Finished"], "{names:?}");
        assert_eq!(
            names.last().map(String::as_str),
            Some("Finished"),
            "{names:?}"
        );
        assert_eq!(
            names.iter().filter(|n| *n == "Started").count(),
            3,
            "{names:?}"
        );
        assert_eq!(
            names.iter().filter(|n| *n == "Retrying").count(),
            2,
            "{names:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retry_recovers_from_transient_5xx() {
        let srv = start_server().await;
        let (result, log) = fetch_recorded(
            retrying_config(),
            make_req(srv.url("/flaky"), Priority::Normal).0,
        )
        .await;
        match result {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                assert_eq!(&body[..], b"recovered");
            }
            other => panic!("expected the recovered body, got {other:?}"),
        }
        assert_eq!(srv.hit_count("/flaky"), 3);
        let retries = log.retries();
        assert_eq!(retries.len(), 2, "{retries:?}");
        assert_eq!(retries[0].0, 1);
        assert_eq!(retries[1].0, 2);
        assert!(retries[0].1.contains("503"), "{retries:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retry_recovers_a_stream() {
        let srv = start_server().await;
        let req = FetchRequest::builder(Method::GET, srv.url("/flaky"))
            .with_streaming(true)
            .build();
        let (result, _) = fetch_recorded(retrying_config(), req).await;
        assert!(matches!(result, FetchResult::Stream { .. }), "{result:?}");
        assert_eq!(status_of(&result), 200);
        assert_eq!(srv.hit_count("/flaky"), 3);
    }

    /// The `retry` module docs: a stream is retried while its peek is read, since nothing has
    /// reached the caller then, with a `Retrying` between the attempts; a stream that breaks
    /// after the peek is the caller's and is not re-sent.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stream_is_retried_until_its_peek_is_in() {
        let srv = TestServer::new()
            .route("/early", RouteConfig::drop_mid_body(100, 10_000))
            .route("/late", RouteConfig::drop_mid_body(8_000, 10_000))
            .start()
            .await;
        let stream = |path| {
            FetchRequest::builder(Method::GET, srv.url(path))
                .with_streaming(true)
                .build()
        };

        let (result, log) = fetch_recorded(retrying_config(), stream("/early")).await;
        assert!(result.is_error(), "{result:?}");
        assert_eq!(srv.hit_count("/early"), 3);
        assert_eq!(log.retries().len(), 2, "{:?}", log.retries());

        let (result, log) = fetch_recorded(retrying_config(), stream("/late")).await;
        assert!(matches!(result, FetchResult::Stream { .. }), "{result:?}");
        assert_eq!(srv.hit_count("/late"), 1);
        assert!(log.retries().is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retry_gives_up_after_max_retries() {
        let srv = start_server().await;
        let (result, _) = fetch_recorded(
            retrying_config(),
            make_req(srv.url("/down"), Priority::Normal).0,
        )
        .await;
        assert_eq!(status_of(&result), 503);
        assert_eq!(srv.hit_count("/down"), 3);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retry_skips_non_idempotent_methods() {
        let srv = start_server().await;
        let req = FetchRequest::builder(Method::POST, srv.url("/flaky"))
            .with_body(crate::net::types::RequestBody::text("x"))
            .build();
        let (result, log) = fetch_recorded(retrying_config(), req).await;
        assert_eq!(status_of(&result), 503);
        assert_eq!(srv.hit_count("/flaky"), 1);
        assert!(log.retries().is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retry_honours_retry_after() {
        let srv = start_server().await;
        let (result, _) = fetch_recorded(
            retrying_config(),
            make_req(srv.url("/flaky-retry-after"), Priority::Normal).0,
        )
        .await;
        assert_eq!(status_of(&result), 200);
        assert_eq!(srv.hit_count("/flaky-retry-after"), 2);

        // Retry-After: 3600 exceeds the 20 ms cap, so no retry.
        let (result, log) = fetch_recorded(
            retrying_config(),
            make_req(srv.url("/down-retry-after"), Priority::Normal).0,
        )
        .await;
        assert_eq!(status_of(&result), 503);
        assert_eq!(srv.hit_count("/down-retry-after"), 1);
        assert!(log.retries().is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retry_retries_a_refused_connection() {
        // Windows takes seconds to refuse a closed loopback port, so give the connect plenty
        // of room; a timeout is not retried and would end the sequence early.
        let cfg = FetcherConfig {
            connect_timeout: Duration::from_secs(20),
            ..retrying_config()
        };
        let (result, log) = fetch_recorded_within(
            cfg,
            make_req(
                Url::parse(&format!(
                    "http://127.0.0.1:{}/",
                    crate::net::test_support::closed_port()
                ))
                .unwrap(),
                Priority::Normal,
            )
            .0,
            Duration::from_secs(90),
        )
        .await;
        let retries = log.retries();
        match &result {
            FetchResult::Error(NetError::Transport(t)) => match t.kind {
                TransportErrorKind::Connect => assert_eq!(retries.len(), 2, "{retries:?}"),
                TransportErrorKind::Timeout => assert!(retries.len() <= 2, "{retries:?}"),
                _ => panic!("unexpected error kind: {t:?}"),
            },
            other => panic!("expected a transport error, got {other:?}"),
        }
        for (_, reason) in &retries {
            assert!(reason.contains("connect"), "{reason}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retry_retries_a_broken_transfer() {
        let srv = start_server().await;
        let (result, log) = fetch_recorded(
            retrying_config(),
            make_req(srv.url("/drop"), Priority::Normal).0,
        )
        .await;
        assert!(result.is_error(), "{result:?}");
        assert_eq!(srv.hit_count("/drop"), 3);
        assert_eq!(log.retries().len(), 2, "{:?}", log.retries());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_request_retry_overrides_fetcher_retry() {
        let srv = start_server().await;
        // fetcher retries, request opts out
        let req = FetchRequest::builder(Method::GET, srv.url("/flaky"))
            .without_retry()
            .build();
        let (result, _) = fetch_recorded(retrying_config(), req).await;
        assert_eq!(status_of(&result), 503);
        assert_eq!(srv.hit_count("/flaky"), 1);

        // fetcher does not retry, request opts in (/flaky has failed once by now)
        let req = FetchRequest::builder(Method::GET, srv.url("/flaky"))
            .with_retry(quick_retry())
            .build();
        let (result, _) = fetch_recorded(test_config(), req).await;
        assert_eq!(status_of(&result), 200);
        assert_eq!(srv.hit_count("/flaky"), 3);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn default_body_cap_applies_to_buffered_fetches() {
        let srv = start_server().await;
        // /dribble-big is 12 KiB
        let cfg = FetcherConfig {
            max_body_bytes: Some(6 * 1024),
            ..test_config()
        };
        let (result, _) = fetch_one(
            cfg.clone(),
            make_req(srv.url("/dribble-big"), Priority::Normal).0,
        )
        .await;
        assert!(
            matches!(
                result,
                FetchResult::Error(NetError::BodyTooLarge { max: 6144 })
            ),
            "{result:?}"
        );

        // the request's own cap wins
        let req = FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
            .with_max_bytes(20 * 1024)
            .build();
        let (result, _) = fetch_one(cfg.clone(), req).await;
        assert_eq!(status_of(&result), 200);

        // a stream is not capped by the default
        let req = FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
            .with_streaming(true)
            .build();
        let (result, _) = fetch_one(cfg, req).await;
        assert!(matches!(result, FetchResult::Stream { .. }), "{result:?}");
    }

    /// Submits a streamed and a buffered request for /dribble-big (12 KiB, ~360 ms) with the
    /// same `max_bytes`, so they share one fetch. With `buffered_first` the buffered request
    /// leads, and is performed streamed because the stream joins it before it gets a slot.
    /// Returns the buffered caller's result and the length of the body the stream read.
    async fn buffered_joined_onto_a_stream(
        cfg: FetcherConfig,
        max_bytes: Option<usize>,
        buffered_first: bool,
    ) -> (FetchResult, Result<usize, NetError>) {
        let srv = start_server().await;
        let cfg = FetcherConfig {
            global_slots: 1,
            h1_per_origin: 1,
            ..cfg
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        // An unread stream holds the only slot until it is dropped, so both requests below
        // are in flight before either is sent.
        let blocker = fetcher
            .fetch(
                FetchRequest::builder(Method::GET, srv.url("/dribble-late"))
                    .with_streaming(true)
                    .build(),
            )
            .await;
        assert!(matches!(blocker, FetchResult::Stream { .. }), "{blocker:?}");

        let request = |streaming: bool| {
            let b = FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
                .with_streaming(streaming);
            match max_bytes {
                Some(max) => b.with_max_bytes(max).build(),
                None => b.build(),
            }
        };
        let (stream_tx, stream_rx) = oneshot::channel();
        let (buffered_tx, buffered_rx) = oneshot::channel();
        let order = if buffered_first {
            [(false, buffered_tx), (true, stream_tx)]
        } else {
            [(true, stream_tx), (false, buffered_tx)]
        };
        for (streaming, tx) in order {
            fetcher
                .submit(request(streaming), CancellationToken::new(), tx)
                .await;
        }
        drop(blocker);

        let streamed = tokio::time::timeout(Duration::from_secs(5), stream_rx)
            .await
            .expect("the streaming caller must get a result")
            .unwrap();
        let streamed = match streamed {
            FetchResult::Stream {
                peek_buf, shared, ..
            } => crate::net::utils::stream_to_bytes(peek_buf, shared, None)
                .await
                .map(|b| b.len()),
            other => panic!("expected a stream, got {other:?}"),
        };
        let buffered = tokio::time::timeout(Duration::from_secs(5), buffered_rx)
            .await
            .expect("the buffered caller must get a result")
            .unwrap();
        assert_eq!(
            srv.hit_count("/dribble-big"),
            1,
            "the two requests coalesce"
        );
        shutdown.cancel();
        (buffered, streamed)
    }

    /// A buffered request that joins a streamed fetch is held to its own `max_bytes`, as it is
    /// on its own; the fetcher's `max_body_bytes` only applies when it sets none. Whichever of
    /// the two requests leads.
    #[tokio::test(flavor = "current_thread")]
    async fn a_buffered_request_joined_onto_a_stream_keeps_its_own_max_bytes() {
        let cap = |max| FetcherConfig {
            max_body_bytes: max,
            ..test_config()
        };
        for buffered_first in [false, true] {
            // Over the fetcher's cap and inside its own, exactly its own, or with the cap
            // lifted (`usize::MAX`).
            for own in [20 * 1024, 12 * 1024, usize::MAX] {
                let (buffered, streamed) =
                    buffered_joined_onto_a_stream(cap(Some(6 * 1024)), Some(own), buffered_first)
                        .await;
                match buffered {
                    FetchResult::Buffered { body, .. } => assert_eq!(body.len(), 12 * 1024),
                    other => panic!(
                        "own {own}, buffered first {buffered_first}: expected the body, got {other:?}"
                    ),
                }
                assert_eq!(streamed.unwrap(), 12 * 1024);
            }

            // Under the fetcher's cap: the stream already stops at the shared `max_bytes`.
            let (buffered, streamed) =
                buffered_joined_onto_a_stream(cap(Some(10 * 1024)), Some(8 * 1024), buffered_first)
                    .await;
            match buffered {
                FetchResult::Error(e) => assert!(
                    e.to_string().contains("exceeded"),
                    "buffered first {buffered_first}: {e}"
                ),
                other => {
                    panic!("buffered first {buffered_first}: expected an error, got {other:?}")
                }
            }
            assert!(streamed.is_err(), "{streamed:?}");

            // None of its own: the fetcher's cap, or none.
            let (buffered, streamed) =
                buffered_joined_onto_a_stream(cap(Some(6 * 1024)), None, buffered_first).await;
            match buffered {
                FetchResult::Error(e) => assert!(
                    e.to_string().contains("6144"),
                    "buffered first {buffered_first}: {e}"
                ),
                other => {
                    panic!("buffered first {buffered_first}: expected an error, got {other:?}")
                }
            }
            assert_eq!(streamed.unwrap(), 12 * 1024);
            let (buffered, _) =
                buffered_joined_onto_a_stream(cap(None), None, buffered_first).await;
            assert_eq!(status_of(&buffered), 200, "buffered first {buffered_first}");
        }
    }

    /// A streamed body keeps its connection slots until it is read, so the connection it
    /// still occupies counts against the limits.
    #[tokio::test(flavor = "current_thread")]
    async fn a_streamed_body_holds_its_connection_slot() {
        use tokio::io::AsyncReadExt;
        let srv = start_server().await;
        let cfg = FetcherConfig {
            global_slots: 1,
            h1_per_origin: 1,
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let req = FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
            .with_streaming(true)
            .build();
        let FetchResult::Stream {
            shared, peek_buf, ..
        } = fetcher.fetch(req).await
        else {
            panic!("expected a stream");
        };

        // unread body: the only slot is taken
        let blocked = tokio::time::timeout(
            Duration::from_millis(200),
            fetcher.fetch(make_req(srv.url("/fast"), Priority::Normal).0),
        )
        .await;
        assert!(
            blocked.is_err(),
            "a second fetch got a slot while a body was open"
        );

        let mut out = Vec::new();
        SharedBody::combined_reader(peek_buf, shared)
            .read_to_end(&mut out)
            .await
            .unwrap();
        assert_eq!(out.len(), 12 * 1024);

        // body done: the slot is back
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            fetcher.fetch(make_req(srv.url("/fast"), Priority::Normal).0),
        )
        .await
        .expect("slot released once the body was read");
        assert_eq!(status_of(&result), 200);
        shutdown.cancel();
    }

    /// A request still waiting for a slot at shutdown is answered and cleaned up like any
    /// other, rather than left in the in-flight map with its listeners hanging.
    /// `fetch` docs: "if the fetcher stops before delivering, this resolves to a
    /// `FetchResult::Error`". A request still queued when `run` stops is answered, and so is one
    /// submitted after it stopped, instead of waiting forever.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stopped_fetcher_answers_every_caller() {
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let url = Url::parse("http://127.0.0.1:9/never").unwrap();

        // Queued before the loop runs; the loop then starts already told to stop.
        let (req, cancel) = make_req(url.clone(), Priority::Normal);
        let (tx, queued) = oneshot::channel();
        fetcher.submit(req, cancel, tx).await;
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        fetcher.clone().run(shutdown).await;
        let result = tokio::time::timeout(Duration::from_secs(1), queued)
            .await
            .expect("a queued request is answered")
            .unwrap();
        assert!(
            matches!(result, FetchResult::Error(NetError::Cancelled(_))),
            "{result:?}"
        );

        // After the loop is gone.
        let late = tokio::time::timeout(
            Duration::from_secs(1),
            fetcher.fetch(FetchRequest::builder(Method::GET, url).build()),
        )
        .await
        .expect("a request after shutdown is answered");
        assert!(
            matches!(late, FetchResult::Error(NetError::Cancelled(_))),
            "{late:?}"
        );
    }

    /// A restart reopens the queue when `run` is called: a request submitted before the new
    /// loop's first turn waits for it, rather than being cancelled as if the fetcher were still
    /// stopped.
    #[tokio::test(flavor = "current_thread")]
    async fn a_request_between_restart_and_first_poll_is_served() {
        let srv = start_server().await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let stopped = CancellationToken::new();
        stopped.cancel();
        fetcher.clone().run(stopped).await;

        let shutdown = CancellationToken::new();
        let restarted = fetcher.clone().run(shutdown.clone());
        let (req, cancel) = make_req(srv.base_url().join("/fast").unwrap(), Priority::Normal);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, cancel, tx).await;
        tokio::spawn(restarted);

        let result = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("the request is answered")
            .unwrap();
        match result {
            FetchResult::Buffered { meta, .. } => assert_eq!(meta.status, 200),
            other => panic!("expected the restarted loop to serve it, got {other:?}"),
        }
        shutdown.cancel();
    }

    /// `NetEvent::Blocked`: "A request hop was refused by policy and never sent.
    /// `NetEvent::Failed` follows as the terminal event." Also when the scheduler refuses the
    /// request before it is sent at all: it was accepted, never started, and ends.
    #[tokio::test(flavor = "current_thread")]
    async fn a_request_blocked_before_sending_ends_with_failed() {
        // Port 25 is on the bad-port list: refused by the scheduler's pre-flight check.
        let req =
            FetchRequest::builder(Method::GET, Url::parse("http://127.0.0.1:25/").unwrap()).build();
        let (result, log) = fetch_recorded(test_config(), req).await;
        assert!(result.is_error(), "{result:?}");
        assert_eq!(log.event_names(), vec!["Accepted", "Blocked", "Failed"]);
        let errors = log.failed_errors();
        assert!(
            matches!(
                errors[..],
                [NetError::Blocked {
                    reason: BlockReason::BadPort,
                    ..
                }]
            ),
            "{errors:?}"
        );
    }

    /// `NetEvent::Failed` carries the `NetError` the caller gets, wherever the body broke off:
    /// inside the peek window, where the fetch itself fails, or after it, where the reader does.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_that_breaks_off_fails_with_the_callers_error() {
        // Random bytes do not compress, so the cut falls after the peek window.
        let mut state = 1u32;
        let plain: Vec<u8> = std::iter::repeat_with(|| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .take(40_000)
        .collect();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &plain).unwrap();
        let mut cut = gz.finish().unwrap();
        cut.truncate(30_000);
        let srv = TestServer::new()
            .route("/early", RouteConfig::drop_mid_body(100, 10_000))
            .route("/late", RouteConfig::drop_mid_body(8_000, 10_000))
            .route(
                "/cut-gzip",
                RouteConfig::ok_with_headers(&[("Content-Encoding", "gzip")], cut),
            )
            .start()
            .await;

        for (path, kind) in [
            ("/early", TransportErrorKind::Body),
            ("/late", TransportErrorKind::Body),
            ("/cut-gzip", TransportErrorKind::Decode),
        ] {
            for streaming in [false, true] {
                let req = FetchRequest::builder(Method::GET, srv.url(path))
                    .with_streaming(streaming)
                    .build();
                // Not `fetch_recorded`: its shutdown would cancel the stream being read.
                let log = Arc::new(RecordingObserver::new());
                let ctx = Arc::new(Recording(log.clone()));
                let fetcher = Arc::new(Fetcher::new(test_config(), ctx).unwrap());
                let shutdown = CancellationToken::new();
                tokio::spawn(fetcher.clone().run(shutdown.clone()));
                let (tx, rx) = oneshot::channel();
                fetcher.submit(req, CancellationToken::new(), tx).await;
                let returned = match rx.await.unwrap() {
                    FetchResult::Error(e) => e,
                    FetchResult::Stream {
                        peek_buf, shared, ..
                    } => crate::net::utils::stream_to_bytes(peek_buf, shared, None)
                        .await
                        .unwrap_err(),
                    other => panic!("{path}: expected a failure, got {other:?}"),
                };
                shutdown.cancel();
                let errors = log.failed_errors();
                let [NetError::Transport(failed)] = &errors[..] else {
                    panic!("{path} streaming={streaming}: {errors:?}");
                };
                assert_eq!(failed.kind, kind, "{path} streaming={streaming}");
                assert_eq!(
                    errors[0].to_string(),
                    returned.to_string(),
                    "{path} streaming={streaming}"
                );
            }
        }
    }

    /// Both requests of a shared fetch get the `NetError` of a body that breaks off after the
    /// peek window.
    #[tokio::test(flavor = "current_thread")]
    async fn a_coalesced_request_gets_the_error_of_a_body_that_breaks_off() {
        let srv = start_server().await;
        let ctx = Arc::new(PerRequest::default());
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx.clone()).unwrap());
        let (a, ca) = make_req(srv.url("/drop-late"), Priority::Normal);
        let (b, cb) = make_req(srv.url("/drop-late"), Priority::Normal);
        let ids = [a.req_id, b.req_id];
        let (ta, ra) = oneshot::channel();
        let (tb, rb) = oneshot::channel();
        // Both are queued before the fetcher runs, so the second joins the first.
        fetcher.submit(a, ca, ta).await;
        fetcher.submit(b, cb, tb).await;
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        assert!(ra.await.unwrap().is_error());
        assert!(rb.await.unwrap().is_error());
        assert_eq!(srv.hit_count("/drop-late"), 1, "one fetch for both");
        shutdown.cancel();
        for id in ids {
            let errors = ctx.0.lock().get(&id).unwrap().failed_errors();
            assert!(
                matches!(&errors[..], [NetError::Transport(e)] if e.kind == TransportErrorKind::Body),
                "{errors:?}"
            );
        }
    }

    /// A context that records each request's events apart, by request id, and how much work
    /// its references were given.
    #[derive(Default)]
    struct Revalidating {
        observers: parking_lot::Mutex<Vec<(RequestId, Arc<RecordingObserver>)>>,
        active: AtomicUsize,
        done: AtomicUsize,
    }

    impl FetcherContext for Revalidating {
        fn observer_for(
            &self,
            _: RequestReference,
            id: RequestId,
            _: ResourceKind,
            _: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            let rec = Arc::new(RecordingObserver::new());
            self.observers.lock().push((id, rec.clone()));
            rec
        }
        fn on_ref_active(&self, _: RequestReference) {
            self.active.fetch_add(1, Ordering::SeqCst);
        }
        fn on_ref_done(&self, _: RequestReference) {
            self.done.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A [`Revalidating`] that also takes the fetcher's own revalidations through
    /// `background_observer_for`, and notes which request ids came that way.
    #[derive(Default)]
    struct BackgroundApart {
        inner: Revalidating,
        background: parking_lot::Mutex<Vec<RequestId>>,
    }

    impl FetcherContext for BackgroundApart {
        fn observer_for(
            &self,
            reference: RequestReference,
            id: RequestId,
            kind: ResourceKind,
            initiator: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            self.inner.observer_for(reference, id, kind, initiator)
        }
        fn background_observer_for(
            &self,
            reference: RequestReference,
            id: RequestId,
            kind: ResourceKind,
            initiator: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            self.background.lock().push(id);
            self.inner.observer_for(reference, id, kind, initiator)
        }
        fn on_ref_active(&self, reference: RequestReference) {
            self.inner.on_ref_active(reference);
        }
        fn on_ref_done(&self, reference: RequestReference) {
            self.inner.on_ref_done(reference);
        }
    }

    /// A route that is stale at once and may be used stale for ten minutes, a fetcher with a
    /// cache on `ctx`, and a request for it from a page on the server's origin.
    async fn swr_fetcher(
        ctx: Arc<dyn FetcherContext>,
        delay: Duration,
    ) -> (
        crate::net::test_support::TestServerHandle,
        Arc<Fetcher>,
        CancellationToken,
        impl Fn() -> FetchRequest,
    ) {
        use crate::net::test_support::CacheRouteOptions;
        let srv = TestServer::new()
            .route(
                "/swr",
                RouteConfig::Cacheable(
                    CacheRouteOptions::default()
                        .with_cache_control("max-age=0, stale-while-revalidate=600")
                        .counting()
                        .delayed(delay),
                ),
            )
            .start()
            .await;
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));
        let url = srv.url("/swr");
        let request = move || {
            FetchRequest::builder(Method::GET, url.clone())
                .with_origin(url.origin())
                .build()
        };
        (srv, fetcher, shutdown, request)
    }

    fn body_of(result: FetchResult) -> (bool, bytes::Bytes) {
        match result {
            FetchResult::Buffered { meta, body } => (meta.from_cache, body),
            other => panic!("expected a buffered result, got {other:?}"),
        }
    }

    /// RFC 5861 §3 through the fetcher: the stale response answers at once, and the fetcher's
    /// own revalidation brings the next one in. That revalidation reports as a request of its
    /// own, asks without a `Cache-Control` of its own, and is no work of the page's.
    #[tokio::test]
    async fn a_stale_response_is_refreshed_in_the_background() {
        let ctx = Arc::new(Revalidating::default());
        let (srv, fetcher, shutdown, request) = swr_fetcher(ctx.clone(), Duration::ZERO).await;
        let mut ours = Vec::new();
        let mut fetch = || {
            let req = request();
            ours.push(req.req_id);
            fetcher.fetch(req)
        };
        assert_eq!(body_of(fetch().await), (false, "hit-1".into()));
        assert_eq!(body_of(fetch().await), (true, "hit-1".into()));

        // Answered stale until the revalidation has stored what it brought back.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let (from_cache, body) = body_of(fetch().await);
            assert!(from_cache);
            if body == "hit-2" {
                break;
            }
            assert_eq!(body, "hit-1");
            assert!(tokio::time::Instant::now() < deadline, "never refreshed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        shutdown.cancel();

        // Every request the page made, and nothing else, was its work.
        assert_eq!(ctx.active.load(Ordering::SeqCst), ours.len());
        let observers = ctx.observers.lock();
        let (_, revalidation) = observers
            .iter()
            .find(|(id, _)| !ours.contains(id))
            .expect("the revalidation reported as a request of its own");
        assert_eq!(
            revalidation.cache_outcomes(),
            vec![crate::net::cache::CacheOutcome::Stored]
        );
        assert_eq!(revalidation.finished_urls(), vec![srv.url("/swr")]);
        let sent = revalidation.requests_sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].2.get(header::CACHE_CONTROL), None);
    }

    /// `FetcherContext::background_observer_for`: the fetcher's own revalidation asks it for
    /// its observer, and the requests the page made never do.
    #[tokio::test]
    async fn a_background_revalidation_reports_through_its_own_observer() {
        let ctx = Arc::new(BackgroundApart::default());
        let (_srv, fetcher, shutdown, request) = swr_fetcher(ctx.clone(), Duration::ZERO).await;
        let mut ours = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let req = request();
            ours.push(req.req_id);
            if body_of(fetcher.fetch(req).await).1 == "hit-2" {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "never refreshed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        shutdown.cancel();

        // Each stale answer may start one, the last included, so count what came, not a number.
        let background = ctx.background.lock();
        assert!(!background.is_empty());
        assert!(
            background.iter().all(|id| !ours.contains(id)),
            "{background:?}"
        );
        let observers = ctx.inner.observers.lock();
        assert_eq!(observers.len(), ours.len() + background.len());
    }

    /// Through the fetcher, a redirect hop's revalidation goes on from that hop: it asks for the
    /// hop's URL, not the request's, and sends what the chain would have, here no `Referer`
    /// after a redirect said `Referrer-Policy: no-referrer`.
    #[tokio::test]
    async fn a_redirect_hop_is_revalidated_from_that_hop() {
        use crate::net::test_support::CacheRouteOptions;
        let srv = TestServer::new()
            .route(
                "/swr",
                RouteConfig::Cacheable(
                    CacheRouteOptions::default()
                        .with_cache_control("max-age=0, stale-while-revalidate=600")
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
        let ctx = Arc::new(Revalidating::default());
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));
        let mut ours = Vec::new();
        let mut fetch = || {
            let req = FetchRequest::builder(Method::GET, srv.url("/start"))
                .with_origin(srv.url("/").origin())
                .with_referrer(srv.url("/page?secret"))
                .build();
            ours.push(req.req_id);
            fetcher.fetch(req)
        };
        assert_eq!(body_of(fetch().await), (false, "hit-1".into()));
        assert_eq!(body_of(fetch().await), (true, "hit-1".into()));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while srv.hit_count("/swr") < 2 {
            assert!(tokio::time::Instant::now() < deadline, "never revalidated");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The revalidation has ended once its observer saw the end.
        let revalidation = loop {
            let found = ctx
                .observers
                .lock()
                .iter()
                .find(|(id, _)| !ours.contains(id))
                .map(|(_, rec)| rec.clone());
            if let Some(rec) = found.filter(|rec| rec.len_finished() == 1) {
                break rec;
            }
            assert!(tokio::time::Instant::now() < deadline, "never finished");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        shutdown.cancel();
        let sent = revalidation.requests_sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, srv.url("/swr"));
        assert_eq!(sent[0].2.get(header::REFERER), None);
        assert_eq!(srv.hit_count("/start"), 2);
    }

    /// A stored response is revalidated once at a time, however many requests it answers
    /// while that runs.
    #[tokio::test]
    async fn a_stale_response_is_revalidated_once_at_a_time() {
        let ctx = Arc::new(Revalidating::default());
        let (srv, fetcher, shutdown, request) = swr_fetcher(ctx, Duration::from_millis(300)).await;
        assert_eq!(
            body_of(fetcher.fetch(request()).await),
            (false, "hit-1".into())
        );
        for _ in 0..5 {
            assert_eq!(
                body_of(fetcher.fetch(request()).await),
                (true, "hit-1".into())
            );
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(srv.hit_count("/swr"), 2);
        shutdown.cancel();
    }

    /// Counts the background revalidations, and with `panics` ends each with a panic in its fetch
    /// once the response is there. Every reference has a jar of its own.
    #[derive(Default)]
    struct CountsRevalidations {
        started: AtomicUsize,
        panics: AtomicBool,
    }

    impl FetcherContext for CountsRevalidations {
        fn observer_for(
            &self,
            _: RequestReference,
            _: RequestId,
            _: ResourceKind,
            _: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            Arc::new(crate::net::null_emitter::NullEmitter)
        }
        fn background_observer_for(
            &self,
            reference: RequestReference,
            id: RequestId,
            kind: ResourceKind,
            initiator: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            struct Panics;
            impl NetObserver for Panics {
                fn on_event(&self, event: NetEvent) {
                    if matches!(event, NetEvent::ResponseHeaders { .. }) {
                        panic!("an observer that panics");
                    }
                }
            }
            self.started.fetch_add(1, Ordering::SeqCst);
            if self.panics.load(Ordering::SeqCst) {
                return Arc::new(Panics);
            }
            self.observer_for(reference, id, kind, initiator)
        }
        fn on_ref_active(&self, _: RequestReference) {}
        fn on_ref_done(&self, _: RequestReference) {}
        fn cookie_jar_key(&self, reference: RequestReference) -> String {
            reference.to_string()
        }
    }

    /// A server whose responses may be used stale at once, and a fetcher with a cache on it.
    struct StaleSetup {
        url: Url,
        /// Every background revalidation takes a permit before it is answered.
        gate: Arc<tokio::sync::Semaphore>,
        /// Close the connection of a revalidation instead of answering it.
        fails: Arc<AtomicBool>,
        ctx: Arc<CountsRevalidations>,
        fetcher: Arc<Fetcher>,
        shutdown: CancellationToken,
        run: tokio::task::JoinHandle<()>,
    }

    impl StaleSetup {
        async fn new() -> Self {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let fails = Arc::new(AtomicBool::new(false));
            let (g, f) = (gate.clone(), fails.clone());
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let (gate, fails) = (g.clone(), f.clone());
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                        if head.starts_with("get /hop") {
                            let response = "HTTP/1.1 302 Found\r\nLocation: /\r\n\
                                            Connection: close\r\nContent-Length: 0\r\n\r\n";
                            let _ = stream.write_all(response.as_bytes()).await;
                            return;
                        }
                        // Only a reload says so: a background revalidation sends none.
                        if !head.contains("\r\ncache-control: no-cache") {
                            gate.acquire().await.unwrap().forget();
                            if fails.load(Ordering::SeqCst) {
                                return;
                            }
                        }
                        let (coding, body) = if head.starts_with("get /zip") {
                            ("Content-Encoding: gzip\r\n", gzip(b"x"))
                        } else {
                            ("", b"x".to_vec())
                        };
                        let mut response = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nVary: X-Lang\r\n{coding}\
                             Cache-Control: max-age=0, stale-while-revalidate=600\r\n\
                             Content-Length: {}\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        response.extend(body);
                        let _ = stream.write_all(&response).await;
                    });
                }
            });
            // Slots for every revalidation at once and the requests beside them.
            let config = FetcherConfig {
                global_slots: 100,
                h1_per_origin: 100,
                ..test_config()
            };
            let ctx = Arc::new(CountsRevalidations::default());
            let fetcher = Arc::new(Fetcher::new(config, ctx.clone()).unwrap());
            let shutdown = CancellationToken::new();
            let run = tokio::spawn(fetcher.clone().run(shutdown.clone()));
            Self {
                url,
                gate,
                fails,
                ctx,
                fetcher,
                shutdown,
                run,
            }
        }

        fn request(&self, path: &str, headers: &[(&'static str, &str)]) -> FetchRequest {
            let mut req = FetchRequest::builder(Method::GET, self.url.join(path).unwrap())
                .with_origin(self.url.origin())
                .build();
            for (name, value) in headers {
                req.headers.insert(*name, value.parse().unwrap());
            }
            req
        }

        /// Stores the response to `req`, from the network.
        async fn store(&self, req: &FetchRequest) {
            let mut req = req.clone();
            req.cache_mode = crate::net::cache::CacheMode::Reload;
            assert!(!body_of(self.fetcher.fetch(req).await).0);
        }

        async fn answered_stale(&self, req: FetchRequest) {
            assert!(body_of(self.fetcher.fetch(req).await).0);
        }

        /// How many revalidations were started, once those asked for have had time to be.
        async fn started(&self) -> usize {
            tokio::time::sleep(Duration::from_millis(100)).await;
            self.ctx.started.load(Ordering::SeqCst)
        }

        /// Asks for `path`, with another header value each time, until a revalidation is started.
        async fn until_revalidated_again(&self, path: &str, case: &str) {
            let before = self.ctx.started.load(Ordering::SeqCst);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            for n in 100.. {
                self.answered_stale(self.request(path, &[("x-n", &n.to_string())]))
                    .await;
                if self.started().await > before {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "never again: {case}"
                );
            }
        }
    }

    fn gzip(body: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(body).unwrap();
        encoder.finish().unwrap()
    }

    /// Requests that differ in what the stored response does not depend on share its one
    /// revalidation. Two variants of a URL, two jars, and a decoded and a raw copy are stored
    /// responses of their own.
    #[tokio::test]
    async fn a_stored_response_has_one_revalidation_whatever_the_requests_send() {
        for (case, expected) in [
            ("headers", 1),
            ("referrers", 1),
            ("redirects", 1),
            ("variants", 2),
            ("jars", 2),
            ("codings", 2),
        ] {
            let setup = StaleSetup::new().await;
            let mut requests = Vec::new();
            for n in ["1", "2"] {
                for second in [false, true] {
                    let mut req = setup.request("/", &[("x-n", n)]);
                    match case {
                        "headers" => {
                            let own = if second { "a" } else { "b" };
                            req.headers.insert("x-own", own.parse().unwrap());
                        }
                        "referrers" => {
                            let page = setup.url.join(if second { "/a" } else { "/b" });
                            req.referrer = Some(page.unwrap());
                        }
                        "redirects" if second => req.url = setup.url.join("/hop").unwrap(),
                        "variants" => {
                            let lang = if second { "nl" } else { "en" };
                            req.headers.insert("x-lang", lang.parse().unwrap());
                        }
                        "jars" => req.reference = RequestReference::Background(second.into()),
                        "codings" => {
                            req.url = setup.url.join("/zip").unwrap();
                            req.auto_decode = second;
                        }
                        _ => {}
                    }
                    requests.push(req);
                }
            }
            for req in &requests {
                setup.store(req).await;
            }
            for req in requests {
                setup.answered_stale(req).await;
            }
            assert_eq!(setup.started().await, expected, "{case}");
            setup.shutdown.cancel();
        }
    }

    /// At most 16 revalidations wait or run at once. A response left out is revalidated at a
    /// later stale answer, once there is room.
    #[tokio::test]
    async fn at_most_16_revalidations_are_under_way() {
        let setup = StaleSetup::new().await;
        let requests: Vec<_> = (0..40)
            .map(|n| setup.request(&format!("/{n}"), &[]))
            .collect();
        for req in &requests {
            setup.store(req).await;
        }
        for req in requests {
            setup.answered_stale(req).await;
        }
        assert_eq!(setup.started().await, 16);

        setup.gate.add_permits(1);
        setup.until_revalidated_again("/39", "one has ended").await;
        // Its place is taken again.
        setup.answered_stale(setup.request("/38", &[])).await;
        assert_eq!(setup.started().await, 17);
        setup.shutdown.cancel();
    }

    /// However a revalidation ends, the stored response can be revalidated again.
    #[tokio::test]
    async fn a_revalidation_that_has_ended_makes_room_for_the_next() {
        for end in ["done", "failed", "panicked", "shut down"] {
            let mut setup = StaleSetup::new().await;
            setup.fails.store(end == "failed", Ordering::SeqCst);
            setup.ctx.panics.store(end == "panicked", Ordering::SeqCst);
            setup.store(&setup.request("/", &[])).await;
            for n in ["1", "2", "3"] {
                setup
                    .answered_stale(setup.request("/", &[("x-n", n)]))
                    .await;
            }
            assert_eq!(setup.started().await, 1, "{end}");

            if end == "shut down" {
                setup.shutdown.cancel();
                (&mut setup.run).await.unwrap();
                setup.shutdown = CancellationToken::new();
                tokio::spawn(setup.fetcher.clone().run(setup.shutdown.clone()));
            } else {
                setup.gate.add_permits(1);
            }
            setup.until_revalidated_again("/", end).await;
            setup.shutdown.cancel();
        }
    }

    /// A background revalidation that brings a `Vary` no request can match, on a `200` or on a
    /// `304`, removes the stale entry it was started for.
    #[tokio::test]
    async fn a_background_revalidation_with_a_vary_nothing_matches_drops_the_entry() {
        use crate::net::cache::InMemoryHttpCache;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let names: Vec<String> = (0..65).map(|i| format!("x-{i}")).collect();
        for vary in ["*".to_string(), "x@y".to_string(), names.join(",")] {
            for confirms in [false, true] {
                let case = format!("{vary:?}, 304: {confirms}");
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                    .await
                    .unwrap();
                let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap()));
                let url = url.unwrap();
                let vary = vary.clone();
                tokio::spawn(async move {
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                        let common = "ETag: \"v1\"\r\nConnection: close\r\n\
                                      Cache-Control: max-age=0, stale-while-revalidate=600\r\n";
                        let response = match (request.contains("\r\nif-none-match:"), confirms) {
                            (false, _) => {
                                format!("HTTP/1.1 200 OK\r\n{common}Content-Length: 3\r\n\r\nold")
                            }
                            (true, false) => format!(
                                "HTTP/1.1 200 OK\r\n{common}Vary: {vary}\r\nContent-Length: 3\r\n\r\nnew"
                            ),
                            (true, true) => {
                                format!("HTTP/1.1 304 Not Modified\r\n{common}Vary: {vary}\r\n\r\n")
                            }
                        };
                        let _ = stream.write_all(response.as_bytes()).await;
                    }
                });
                let cache = Arc::new(InMemoryHttpCache::new());
                let config = FetcherConfig {
                    cache: Some(cache.clone()),
                    ..test_config()
                };
                let ctx = Arc::new(Revalidating::default());
                let fetcher = Arc::new(Fetcher::new(config, ctx).unwrap());
                let shutdown = CancellationToken::new();
                tokio::spawn(fetcher.clone().run(shutdown.clone()));
                let request = || {
                    FetchRequest::builder(Method::GET, url.clone())
                        .with_origin(url.origin())
                        .build()
                };
                let first = body_of(fetcher.fetch(request()).await);
                assert_eq!(first, (false, "old".into()), "{case}");
                let stale = body_of(fetcher.fetch(request()).await);
                assert_eq!(stale, (true, "old".into()), "{case}");

                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                while !cache.is_empty() {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "never dropped: {case}"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                shutdown.cancel();
            }
        }
    }

    /// A forced revalidation from a caller does not share the fetch of a background one: it
    /// tells every cache on the way to revalidate (`Cache-Control: max-age=0`), and the
    /// background one does not.
    #[tokio::test]
    async fn a_forced_revalidation_does_not_join_a_background_one() {
        let ctx = Arc::new(Revalidating::default());
        let (srv, fetcher, shutdown, request) = swr_fetcher(ctx, Duration::from_millis(300)).await;
        assert_eq!(
            body_of(fetcher.fetch(request()).await),
            (false, "hit-1".into())
        );
        assert_eq!(
            body_of(fetcher.fetch(request()).await),
            (true, "hit-1".into())
        );
        // The background revalidation is under way, waiting on the server.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut forced = request();
        forced.cache_mode = crate::net::cache::CacheMode::NoCache;
        let (from_cache, _) = body_of(fetcher.fetch(forced).await);
        assert!(!from_cache);
        assert_eq!(srv.hit_count("/swr"), 3);
        shutdown.cancel();
    }

    /// A server that confirms `"v1"` with a `304` of 90 headers no response of its had before, and
    /// answers another request with `body`, and a fetcher whose cache has an entry for it that 90
    /// more headers make larger than an update may. Returns what counts the requests too.
    async fn outgrown_fetcher() -> (
        Arc<Fetcher>,
        CancellationToken,
        Url,
        Arc<crate::net::cache::InMemoryHttpCache>,
        Arc<AtomicUsize>,
    ) {
        use crate::net::cache::{entry_from_response, CacheKey, HttpCache, InMemoryHttpCache};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let served = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hit = served.fetch_add(1, Ordering::SeqCst) + 1;
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                // Long enough for the callers of a test to share the fetch.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let common = "ETag: \"v1\"\r\nCache-Control: max-age=0, \
                              stale-while-revalidate=600\r\nConnection: close\r\n";
                let response = if request.contains("\r\nif-none-match:") {
                    let added: String = (0..90).map(|i| format!("y-{hit}-{i}: v\r\n")).collect();
                    format!("HTTP/1.1 304 Not Modified\r\n{common}{added}\r\n")
                } else {
                    format!("HTTP/1.1 200 OK\r\n{common}Content-Length: 4\r\n\r\nbody")
                };
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });

        let mut headers = HeaderMap::new();
        headers.insert(header::ETAG, "\"v1\"".parse().unwrap());
        headers.insert(
            header::CACHE_CONTROL,
            "max-age=0, stale-while-revalidate=600".parse().unwrap(),
        );
        for i in 0..5950 {
            let name = http::HeaderName::try_from(format!("x-{i}")).unwrap();
            headers.insert(name, "v".parse().unwrap());
        }
        let now = time::OffsetDateTime::now_utc();
        let none = HeaderMap::new();
        let stored = entry_from_response(200, &headers, &none, "stored".into(), false, now, now);
        let cache = Arc::new(InMemoryHttpCache::new());
        cache.put(CacheKey::new(&Method::GET, &url), Arc::new(stored));

        let cfg = FetcherConfig {
            cache: Some(cache.clone()),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        (fetcher, shutdown, url, cache, hits)
    }

    /// Callers that share the revalidation of an entry its `304` outgrows are all answered, with
    /// the response fetched again.
    #[tokio::test]
    async fn callers_sharing_a_revalidation_that_outgrows_the_entry_are_answered() {
        let (fetcher, shutdown, url, _, hits) = outgrown_fetcher().await;
        let fetches = (0..5).map(|_| fetcher.fetch(make_req(url.clone(), Priority::Normal).0));
        let results = tokio::time::timeout(
            Duration::from_secs(10),
            futures_util::future::join_all(fetches),
        );
        for result in results.await.expect("every caller is answered") {
            assert_eq!(body_of(result), (false, "body".into()));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2, "one `304`, one response");
        shutdown.cancel();
    }

    /// A background revalidation whose `304` outgrows the entry fetches the response again too,
    /// and the requests after it get that one.
    #[tokio::test]
    async fn a_background_revalidation_that_outgrows_the_entry_replaces_it() {
        use crate::net::cache::{CacheKey, HttpCache};
        let (fetcher, shutdown, url, cache, hits) = outgrown_fetcher().await;
        let fetch = || {
            let req = FetchRequest::builder(Method::GET, url.clone()).with_origin(url.origin());
            fetcher.fetch(req.build())
        };
        assert_eq!(body_of(fetch().await), (true, "stored".into()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        // No request but the revalidation's own two brings the new response in.
        let key = CacheKey::new(&Method::GET, &url);
        while !cache.get(&key).iter().any(|e| e.body == "body") {
            assert!(tokio::time::Instant::now() < deadline, "never replaced");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(body_of(fetch().await), (true, "body".into()));
        shutdown.cancel();
    }

    /// A context that records each request's events apart, by request id.
    #[derive(Default)]
    struct PerRequest(
        parking_lot::Mutex<std::collections::HashMap<RequestId, Arc<RecordingObserver>>>,
    );

    impl PerRequest {
        /// The request's event names, a `Cancelled` with its reason (`Cancelled: why`).
        fn names(&self, id: RequestId) -> Vec<String> {
            let Some(rec) = self.0.lock().get(&id).cloned() else {
                return Vec::new();
            };
            let mut reasons = rec.cancellations().into_iter();
            rec.event_names()
                .into_iter()
                .map(|name| match name.as_str() {
                    "Cancelled" => format!("Cancelled: {}", reasons.next().unwrap_or_default()),
                    _ => name,
                })
                .collect()
        }
    }

    impl FetcherContext for PerRequest {
        fn observer_for(
            &self,
            _: RequestReference,
            id: RequestId,
            _: ResourceKind,
            _: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            self.0
                .lock()
                .entry(id)
                .or_insert_with(|| Arc::new(RecordingObserver::new()))
                .clone()
        }
        fn on_ref_active(&self, _: RequestReference) {}
        fn on_ref_done(&self, _: RequestReference) {}
    }

    /// Two callers of one fetch, `a` first: submits both, cancels `cancel_first` or
    /// `cancel_second` part-way, and returns each request's events once both are answered.
    async fn two_callers(cancel_first: bool, cancel_second: bool) -> (Vec<String>, Vec<String>) {
        let srv = TestServer::new()
            .route(
                "/co",
                RouteConfig::delay(Duration::from_millis(300), b"shared".to_vec()),
            )
            .start()
            .await;
        let ctx = Arc::new(PerRequest::default());
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));
        let (a, ca) = make_req(srv.url("/co"), Priority::Normal);
        let (b, cb) = make_req(srv.url("/co"), Priority::Normal);
        let (ida, idb) = (a.req_id, b.req_id);
        let (ta, ra) = oneshot::channel();
        let (tb, rb) = oneshot::channel();
        fetcher.submit(a, ca.clone(), ta).await;
        fetcher.submit(b, cb.clone(), tb).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        if cancel_first {
            ca.cancel();
        }
        if cancel_second {
            cb.cancel();
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), ra).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), rb).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(srv.hit_count("/co"), 1, "one fetch for both");
        shutdown.cancel();
        (ctx.names(ida), ctx.names(idb))
    }

    /// A request that joins another's fetch has its own lifecycle: `Accepted`, the shared
    /// progress, and its own end. The one that started the fetch reports the fetch.
    #[tokio::test(flavor = "current_thread")]
    async fn a_coalesced_request_has_its_own_lifecycle() {
        let (leader, follower) = two_callers(false, false).await;
        assert_eq!(
            leader.first().map(String::as_str),
            Some("Accepted"),
            "{leader:?}"
        );
        assert!(leader.contains(&"Started".to_string()), "{leader:?}");
        assert_eq!(
            leader.last().map(String::as_str),
            Some("Finished"),
            "{leader:?}"
        );
        assert_eq!(
            follower.first().map(String::as_str),
            Some("Accepted"),
            "{follower:?}"
        );
        assert!(!follower.contains(&"Started".to_string()), "{follower:?}");
        assert_eq!(
            follower.last().map(String::as_str),
            Some("Finished"),
            "{follower:?}"
        );
    }

    /// A caller that cancels ends its own request with `Cancelled`, whichever of the two it
    /// is, while the fetch goes on for the other, which finishes.
    #[tokio::test(flavor = "current_thread")]
    async fn a_cancelled_caller_ends_its_own_request() {
        let (leader, follower) = two_callers(true, false).await;
        assert_eq!(
            leader.last().map(String::as_str),
            Some("Cancelled: cancelled by the caller"),
            "{leader:?}"
        );
        assert_eq!(
            follower.last().map(String::as_str),
            Some("Finished"),
            "{follower:?}"
        );

        let (leader, follower) = two_callers(false, true).await;
        assert_eq!(
            leader.last().map(String::as_str),
            Some("Finished"),
            "{leader:?}"
        );
        assert_eq!(follower, ["Accepted", "Cancelled: cancelled by the caller"]);
    }

    /// Two callers of one fetch from an https page, for a `destination` that the slow first
    /// hop redirects to plain http. Returns each request's events once both are answered.
    async fn two_callers_redirected_to_http(
        destination: RequestDestination,
    ) -> (Arc<RecordingObserver>, Arc<RecordingObserver>, RequestId) {
        let srv = TestServer::new()
            .route(
                "/co",
                RouteConfig::redirect_with_delay("/hop", Duration::from_millis(300)),
            )
            .route(
                "/hop",
                RouteConfig::redirect_absolute("http://mixed.invalid/b.png"),
            )
            .start()
            .await;
        let ctx = Arc::new(PerRequest::default());
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));
        let request = || {
            let (mut req, cancel) = make_req(srv.url("/co"), Priority::Normal);
            req.origin = Some(Url::parse("https://example.com").unwrap().origin());
            req.destination = destination;
            (req, cancel)
        };
        let ((a, ca), (b, cb)) = (request(), request());
        let (ida, idb) = (a.req_id, b.req_id);
        let (ta, ra) = oneshot::channel();
        let (tb, rb) = oneshot::channel();
        fetcher.submit(a, ca, ta).await;
        fetcher.submit(b, cb, tb).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), ra).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), rb).await;
        assert_eq!(srv.hit_count("/co"), 1, "one fetch for both");
        shutdown.cancel();
        let recorder = |id| {
            ctx.0
                .lock()
                .get(&id)
                .cloned()
                .expect("an observer per request")
        };
        (recorder(ida), recorder(idb), ida)
    }

    /// Mixed content: an image redirected to http is upgraded, and the request that joined the
    /// fetch is told so as well as the one that started it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_coalesced_request_is_told_of_a_mixed_content_upgrade() {
        let (leader, follower, _) = two_callers_redirected_to_http(RequestDestination::Image).await;
        let upgrade = [(
            "http://mixed.invalid/b.png".to_string(),
            "https://mixed.invalid/b.png".to_string(),
            crate::net::types::UpgradeReason::MixedContent,
        )];
        assert_eq!(leader.upgrades(), upgrade, "{:?}", leader.event_names());
        assert_eq!(follower.upgrades(), upgrade, "{:?}", follower.event_names());
    }

    /// Mixed content: a script redirected to http is blocked, and the request that joined the
    /// fetch reports `Blocked` before its `Failed`, as `NetEvent::Failed` promises.
    #[tokio::test(flavor = "current_thread")]
    async fn a_coalesced_request_is_told_of_a_mixed_content_block() {
        let (leader, follower, _) =
            two_callers_redirected_to_http(RequestDestination::Script).await;
        assert_eq!(leader.blocked_reason(), Some(BlockReason::MixedContent));
        assert_eq!(follower.event_names(), ["Accepted", "Blocked", "Failed"]);
        assert_eq!(follower.blocked_reason(), Some(BlockReason::MixedContent));
    }

    /// A link and a form sent with `GET` to one URL that redirects to `http` on another host.
    /// Under `Upgrade` they part there, so they do not share a fetch; under `Block` they do.
    #[tokio::test(flavor = "current_thread")]
    async fn a_form_submission_shares_a_links_fetch_only_where_it_goes_the_same_way() {
        let fetches_and_upgrades = |policy| async move {
            let srv = TestServer::new()
                .route(
                    "/co",
                    RouteConfig::redirect_with_delay("/hop", Duration::from_millis(300)),
                )
                .route(
                    "/hop",
                    RouteConfig::redirect_absolute("http://insecure.invalid/"),
                )
                .start()
                .await;
            let ctx = Arc::new(PerRequest::default());
            let cfg = FetcherConfig {
                mixed_content: policy,
                ..test_config()
            };
            let fetcher = Arc::new(Fetcher::new(cfg, ctx.clone()).unwrap());
            let shutdown = CancellationToken::new();
            tokio::spawn(fetcher.clone().run(shutdown.clone()));
            let mut answers = Vec::new();
            for form_submission in [false, true] {
                let (mut req, cancel) = make_req(srv.url("/co"), Priority::Normal);
                req.origin = Some(Url::parse("https://example.com").unwrap().origin());
                req.destination = RequestDestination::Document;
                req.mode = crate::net::fetch_metadata::RequestMode::Navigate;
                req.form_submission = form_submission;
                let id = req.req_id;
                let (tx, rx) = oneshot::channel();
                fetcher.submit(req, cancel, tx).await;
                answers.push((id, rx));
            }
            let mut upgrades = Vec::new();
            for (id, rx) in answers {
                let _ = tokio::time::timeout(Duration::from_secs(5), rx).await;
                upgrades.push(ctx.0.lock().get(&id).unwrap().upgrades().len());
            }
            shutdown.cancel();
            (srv.hit_count("/co"), upgrades)
        };
        assert_eq!(
            fetches_and_upgrades(MixedContentPolicy::Upgrade).await,
            (2, vec![0, 1])
        );
        assert_eq!(
            fetches_and_upgrades(MixedContentPolicy::Block).await,
            (1, vec![0, 0])
        );
    }

    /// A request that joins another's fetch names that request in its `Accepted`; the one that
    /// started the fetch names none.
    #[tokio::test(flavor = "current_thread")]
    async fn a_coalesced_request_names_the_request_it_joined() {
        let (leader, follower, leader_id) =
            two_callers_redirected_to_http(RequestDestination::Image).await;
        assert_eq!(leader.joined(), Some(None));
        assert_eq!(follower.joined(), Some(Some(leader_id)));
    }

    /// Outstanding work is counted per caller: a reference whose request joins another's
    /// fetch is active until its own request ends, and each reference gets one
    /// `on_ref_active` and one `on_ref_done`.
    #[tokio::test(flavor = "current_thread")]
    async fn every_caller_counts_as_its_references_work() {
        #[derive(Default)]
        struct Work(parking_lot::Mutex<Vec<(RequestReference, &'static str)>>);
        impl FetcherContext for Work {
            fn observer_for(
                &self,
                _: RequestReference,
                _: RequestId,
                _: ResourceKind,
                _: Initiator,
            ) -> Arc<dyn NetObserver + Send + Sync> {
                Arc::new(crate::net::null_emitter::NullEmitter)
            }
            fn on_ref_active(&self, r: RequestReference) {
                self.0.lock().push((r, "active"));
            }
            fn on_ref_done(&self, r: RequestReference) {
                self.0.lock().push((r, "done"));
            }
            // One jar for every reference, so the two requests below share a fetch.
            fn cookie_jar_key(&self, _: RequestReference) -> String {
                String::new()
            }
        }
        let srv = TestServer::new()
            .route(
                "/co",
                RouteConfig::delay(Duration::from_millis(200), b"shared".to_vec()),
            )
            .start()
            .await;
        let work = Arc::new(Work::default());
        let fetcher = Arc::new(Fetcher::new(test_config(), work.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));
        let (a, _) = make_req(srv.url("/co"), Priority::Normal);
        let (mut b, _) = make_req(srv.url("/co"), Priority::Normal);
        b.reference = RequestReference::Background(7);
        let (ra, rb) = tokio::join!(fetcher.fetch(a), fetcher.fetch(b));
        assert!(!ra.is_error() && !rb.is_error());
        assert_eq!(srv.hit_count("/co"), 1, "one fetch for both");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let calls = work.0.lock().clone();
        for reference in [
            RequestReference::Background(0),
            RequestReference::Background(7),
        ] {
            let mine: Vec<_> = calls
                .iter()
                .filter(|(r, _)| *r == reference)
                .map(|(_, c)| *c)
                .collect();
            assert_eq!(mine, ["active", "done"], "{reference:?}: {calls:?}");
        }
        shutdown.cancel();
    }

    /// Every request opens with `Accepted`, before its attempt's `Started`, and ends once.
    #[tokio::test(flavor = "current_thread")]
    async fn a_request_opens_with_accepted() {
        let srv = start_server().await;
        let (result, log) = fetch_recorded(
            test_config(),
            make_req(srv.url("/fast"), Priority::Normal).0,
        )
        .await;
        assert!(!result.is_error(), "{result:?}");
        let names = log.event_names();
        assert_eq!(
            names.first().map(String::as_str),
            Some("Accepted"),
            "{names:?}"
        );
        assert_eq!(
            names.get(1).map(String::as_str),
            Some("Started"),
            "{names:?}"
        );
        assert_eq!(
            names.last().map(String::as_str),
            Some("Finished"),
            "{names:?}"
        );
    }

    /// Every request ends in exactly one of `Finished`, `Failed` or `Cancelled`: also one
    /// whose callers all cancel, or whose fetcher shuts down, while it waits for a slot.
    #[tokio::test(flavor = "current_thread")]
    async fn a_request_ended_while_waiting_for_a_slot_reports_cancelled() {
        let srv = start_server().await;
        let log = Arc::new(RecordingObserver::new());
        let cfg = FetcherConfig {
            global_slots: 1,
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(Recording(log.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));

        // The first holds the only slot; the other two wait for it.
        let (hold, _) = oneshot::channel();
        let (req, token) = make_req(srv.url("/hang"), Priority::Normal);
        fetcher.submit(req, token, hold).await;
        let (cancelled, cancelled_rx) = oneshot::channel();
        let (req, token) = make_req(srv.url("/fast"), Priority::Normal);
        fetcher.submit(req, token.clone(), cancelled).await;
        let (stopped, stopped_rx) = oneshot::channel();
        let (req, stop_token) = make_req(srv.url("/timed"), Priority::Normal);
        fetcher.submit(req, stop_token, stopped).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        token.cancel();
        let _ = cancelled_rx.await;
        shutdown.cancel();
        let _ = stopped_rx.await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        // The caller that cancelled ends with its own cancel, at once.
        let ended = log.cancellations();
        assert!(ended.contains(&"cancelled by the caller"), "{ended:?}");
        assert!(
            ended.contains(&"fetcher shut down before the request was sent"),
            "{ended:?}"
        );
    }

    /// Shutdown also ends a fetch that holds its slot: it does not run on until a timeout.
    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_cancels_a_fetch_under_way() {
        let srv = start_server().await;
        let log = Arc::new(RecordingObserver::new());
        let fetcher =
            Arc::new(Fetcher::new(test_config(), Arc::new(Recording(log.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        let (tx, rx) = oneshot::channel();
        let (req, token) = make_req(srv.url("/hang"), Priority::Normal);
        fetcher.submit(req, token, tx).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(log.cancellations().is_empty());

        shutdown.cancel();
        // Well inside req_timeout (5s): the shutdown ended it, not the clock.
        let result = tokio::time::timeout(Duration::from_secs(1), rx)
            .await
            .expect("fetch still running after shutdown")
            .unwrap();
        assert!(
            matches!(&result, FetchResult::Error(NetError::Cancelled(m)) if m == "fetcher shut down"),
            "{result:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(log.cancellations(), ["fetcher shut down"]);
    }

    /// A streamed body the caller is still reading ends with an error on shutdown.
    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_ends_a_streamed_body() {
        use futures_util::StreamExt;
        let srv = start_server().await;
        let log = Arc::new(RecordingObserver::new());
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(Recording(log))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        // 8 KiB, then a 30s stall.
        let (mut req, _) = make_req(srv.url("/stall-late"), Priority::Normal);
        req.streaming = true;
        let result = tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
            .await
            .unwrap();
        let FetchResult::Stream { shared, .. } = result else {
            panic!("expected Stream, got {result:?}");
        };
        let mut sub = shared.subscribe_stream();
        tokio::time::sleep(Duration::from_millis(100)).await;

        shutdown.cancel();
        let ended = tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(chunk) = sub.next().await {
                if chunk.is_err() {
                    return true;
                }
            }
            false
        })
        .await
        .expect("body still open after shutdown");
        assert!(ended, "body ended cleanly instead of with an error");
    }

    /// `FetcherContext::on_ref_done`: "Called once when all subscribers for a fetch are done",
    /// the outstanding-work signal. A stream is outstanding work until its body ends: not when
    /// its headers arrive, which is when the caller gets it.
    #[tokio::test(flavor = "current_thread")]
    async fn on_ref_done_waits_for_a_stream_to_end() {
        use tokio::io::AsyncReadExt;
        struct Counting(std::sync::atomic::AtomicUsize);
        impl FetcherContext for Counting {
            fn observer_for(
                &self,
                _: RequestReference,
                _: RequestId,
                _: ResourceKind,
                _: Initiator,
            ) -> Arc<dyn NetObserver + Send + Sync> {
                Arc::new(crate::net::null_emitter::NullEmitter)
            }
            fn on_ref_active(&self, _: RequestReference) {}
            fn on_ref_done(&self, _: RequestReference) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let srv = start_server().await;
        let ctx = Arc::new(Counting(Default::default()));
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));

        // 12 KiB dribbled over ~360 ms: headers at once, the body still coming.
        let req = FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
            .with_streaming(true)
            .build();
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = fetcher.fetch(req).await
        else {
            panic!("expected a stream");
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(ctx.0.load(Ordering::SeqCst), 0, "the body is still coming");

        let mut body = Vec::new();
        crate::net::shared_body::SharedBody::combined_reader(peek_buf, shared)
            .read_to_end(&mut body)
            .await
            .unwrap();
        assert_eq!(body.len(), 12 * 1024);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(ctx.0.load(Ordering::SeqCst), 1, "once, when the body ended");
        shutdown.cancel();
    }

    /// A stream its caller gives up on is no longer outstanding work: `on_ref_done` comes when
    /// the last reader is dropped, not when the body would have ended.
    #[tokio::test(flavor = "current_thread")]
    async fn on_ref_done_comes_when_the_last_reader_gives_up() {
        use tokio::io::AsyncReadExt;
        struct Counting(std::sync::atomic::AtomicUsize);
        impl FetcherContext for Counting {
            fn observer_for(
                &self,
                _: RequestReference,
                _: RequestId,
                _: ResourceKind,
                _: Initiator,
            ) -> Arc<dyn NetObserver + Send + Sync> {
                Arc::new(crate::net::null_emitter::NullEmitter)
            }
            fn on_ref_active(&self, _: RequestReference) {}
            fn on_ref_done(&self, _: RequestReference) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let srv = start_server().await;
        let ctx = Arc::new(Counting(Default::default()));
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));

        // 12 KiB dribbled over ~360 ms: read a little of it, then give up.
        let req = FetchRequest::builder(Method::GET, srv.url("/dribble-big"))
            .with_streaming(true)
            .build();
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = fetcher.fetch(req).await
        else {
            panic!("expected a stream");
        };
        let mut reader = crate::net::shared_body::SharedBody::combined_reader(peek_buf, shared);
        let mut first = [0u8; 16];
        reader.read_exact(&mut first).await.unwrap();
        assert_eq!(
            ctx.0.load(Ordering::SeqCst),
            0,
            "the body is still being read"
        );

        drop(reader);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            ctx.0.load(Ordering::SeqCst),
            1,
            "once, when the reader was dropped"
        );
        shutdown.cancel();
    }

    /// `ProxyRule::no_proxy`'s `*` bypasses the proxy for an IP host too, in the client that
    /// sends the request. The test server plays both parts: a request it gets as a proxy (an
    /// absolute URL) falls through to its default route.
    #[tokio::test(flavor = "current_thread")]
    async fn no_proxy_star_sends_an_ip_host_directly() {
        let srv = TestServer::new()
            .route("/direct", RouteConfig::ok(b"served directly"))
            .default_route(RouteConfig::ok(b"served by the proxy"))
            .start()
            .await;
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![ProxyRule::all(srv.base_url().as_str()).bypassing("*")]),
            ..test_config()
        };
        let req = FetchRequest::builder(Method::GET, srv.url("/direct")).build();
        let (result, _) = fetch_recorded(cfg, req).await;
        match result {
            FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b"served directly"),
            other => panic!("{other:?}"),
        }
    }

    /// The fetcher knows which requests it proxies, so a hop reports the host's address when it
    /// goes direct and the proxy's when it does not, never an unknown peer.
    #[tokio::test(flavor = "current_thread")]
    async fn the_fetcher_reports_the_peer_of_each_hop() {
        let srv = TestServer::new()
            .route("/direct", RouteConfig::ok(b"served directly"))
            .default_route(RouteConfig::ok(b"served by the proxy"))
            .start()
            .await;
        let peer_with = |proxy: ProxyConfig, url: Url| async move {
            let cfg = FetcherConfig {
                proxy,
                ..test_config()
            };
            let (_, log) =
                fetch_recorded(cfg, FetchRequest::builder(Method::GET, url).build()).await;
            log.connections()
                .into_iter()
                .map(|(_, _, peer)| peer)
                .collect::<Vec<_>>()
        };

        assert_eq!(
            peer_with(ProxyConfig::Disabled, srv.url("/direct")).await,
            vec![ConnectionPeer::Origin(srv.socket_addr())]
        );
        let via_srv = ProxyConfig::Rules(vec![ProxyRule::all(srv.base_url().as_str())]);
        assert_eq!(
            peer_with(via_srv, Url::parse("http://origin.test/page").unwrap()).await,
            vec![ConnectionPeer::Proxy(srv.socket_addr())]
        );
    }

    /// A bypass entry with a port takes that port only, in the client that sends the request:
    /// the server's own port goes direct, any other leaves it going through the proxy.
    #[tokio::test(flavor = "current_thread")]
    async fn a_bypass_entry_with_a_port_takes_that_port_only() {
        let srv = TestServer::new()
            .route("/direct", RouteConfig::ok(b"served directly"))
            .default_route(RouteConfig::ok(b"served by the proxy"))
            .start()
            .await;
        let port = srv.base_url().port().unwrap();
        let body_with = |list: String| {
            let cfg = FetcherConfig {
                proxy: ProxyConfig::Rules(vec![
                    ProxyRule::all(srv.base_url().as_str()).bypassing(list)
                ]),
                ..test_config()
            };
            let req = FetchRequest::builder(Method::GET, srv.url("/direct")).build();
            async move {
                match fetch_recorded(cfg, req).await.0 {
                    FetchResult::Buffered { body, .. } => body,
                    other => panic!("{other:?}"),
                }
            }
        };
        assert_eq!(
            &body_with(format!("127.0.0.1:{port}")).await[..],
            b"served directly"
        );
        assert_eq!(
            &body_with(format!("127.0.0.1:{}", port.wrapping_add(1))).await[..],
            b"served by the proxy"
        );
    }

    /// Identical POSTs are never coalesced: each is sent, however close together they come.
    #[tokio::test(flavor = "current_thread")]
    async fn identical_posts_are_each_sent() {
        let srv = TestServer::new()
            .route("/submit", RouteConfig::echo_body())
            .start()
            .await;
        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        // Queued before the loop runs, so they are dequeued back to back.
        let mut replies = Vec::new();
        for _ in 0..8 {
            let req = FetchRequest::builder(Method::POST, srv.url("/submit"))
                .with_body(crate::net::types::RequestBody::text("same"))
                .build();
            let (tx, rx) = oneshot::channel();
            fetcher.submit(req, CancellationToken::new(), tx).await;
            replies.push(rx);
        }
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));
        for rx in replies {
            assert!(!rx.await.unwrap().is_error());
        }
        assert_eq!(srv.hit_count("/submit"), 8);
        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_while_waiting_for_a_slot_cleans_up() {
        struct Counting(std::sync::atomic::AtomicUsize);
        impl FetcherContext for Counting {
            fn observer_for(
                &self,
                _: RequestReference,
                _: RequestId,
                _: ResourceKind,
                _: Initiator,
            ) -> Arc<dyn NetObserver + Send + Sync> {
                Arc::new(crate::net::null_emitter::NullEmitter)
            }
            fn on_ref_active(&self, _: RequestReference) {}
            fn on_ref_done(&self, _: RequestReference) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let srv = start_server().await;
        let ctx = Arc::new(Counting(Default::default()));
        let cfg = FetcherConfig {
            global_slots: 1,
            req_timeout: Duration::from_millis(500),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        // A holds the only slot until its timeout; B waits for it.
        let (tx_a, rx_a) = oneshot::channel();
        fetcher
            .submit(
                make_req(srv.url("/hang"), Priority::Normal).0,
                CancellationToken::new(),
                tx_a,
            )
            .await;
        let (tx_b, rx_b) = oneshot::channel();
        fetcher
            .submit(
                make_req(srv.url("/fast"), Priority::Normal).0,
                CancellationToken::new(),
                tx_b,
            )
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(fetcher.inflight_map.len(), 2);

        shutdown.cancel();
        let b = tokio::time::timeout(Duration::from_millis(300), rx_b)
            .await
            .expect("B answered at shutdown")
            .unwrap();
        assert!(
            matches!(b, FetchResult::Error(NetError::Cancelled(_))),
            "{b:?}"
        );

        let _ = tokio::time::timeout(Duration::from_secs(3), rx_a).await;
        assert_eq!(fetcher.inflight_map.len(), 0, "nothing left in flight");
        assert_eq!(ctx.0.load(Ordering::Relaxed), 2, "on_ref_done for both");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_request_redirect_timeout_overrides_fetcher_timeout() {
        let srv = start_server().await;
        // ~300 ms of redirect hops. The fetcher allows 5 s; the request allows 100 ms.
        let cfg = FetcherConfig {
            redirect_timeout: Some(Duration::from_secs(5)),
            ..test_config()
        };
        let req = FetchRequest::builder(Method::GET, srv.url("/slow-hop1"))
            .with_redirect_timeout(Duration::from_millis(100))
            .build();
        let (result, elapsed) = fetch_one(cfg, req).await;
        assert!(result.is_error(), "expected a timeout, got {result:?}");
        assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn per_request_redirect_timeout_can_be_lifted() {
        let srv = start_server().await;
        let cfg = FetcherConfig {
            redirect_timeout: Some(Duration::from_millis(100)),
            ..test_config()
        };
        let (result, _) = fetch_one(
            cfg.clone(),
            make_req(srv.url("/slow-hop1"), Priority::Normal).0,
        )
        .await;
        assert!(result.is_error(), "100 ms is not enough for 300 ms of hops");

        let req = FetchRequest::builder(Method::GET, srv.url("/slow-hop1"))
            .without_redirect_timeout()
            .build();
        let (result, _) = fetch_one(cfg, req).await;
        match result {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                assert_eq!(&body[..], b"x");
            }
            other => panic!("expected a buffered 200, got {other:?}"),
        }
    }

    /// Drive one request through a fetcher configured with `cfg_policy`, where the request
    /// itself carries `req_policy`, and report whether it was blocked.
    async fn mixed_content_blocked(
        cfg_policy: MixedContentPolicy,
        req_policy: Option<MixedContentPolicy>,
    ) -> bool {
        let fetcher = Arc::new(
            Fetcher::new(
                FetcherConfig {
                    mixed_content: cfg_policy,
                    ..test_config()
                },
                Arc::new(NullContext),
            )
            .unwrap(),
        );
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        // `.invalid` is reserved and never resolves, so an unblocked request fails in the
        // transport instead — distinguishable from a block. Blocked cases short-circuit before
        // any I/O; unblocked ones do issue a DNS query.
        let (mut req, handle) = make_req(
            Url::parse("http://insecure.invalid/a.js").unwrap(),
            Priority::Normal,
        );
        req.origin = Some(Url::parse("https://example.com").unwrap().origin());
        req.mixed_content = req_policy;

        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;
        let result = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap();
        shutdown.cancel();

        matches!(
            result,
            FetchResult::Error(NetError::Blocked {
                reason: BlockReason::MixedContent,
                ..
            })
        )
    }

    /// A request override must win over the fetcher-wide default in both directions — that is
    /// what lets an embedder permit an image while still blocking a script on the same page.
    #[tokio::test(flavor = "current_thread")]
    async fn mixed_content_request_override_beats_config() {
        assert!(
            mixed_content_blocked(MixedContentPolicy::Block, None).await,
            "no override should fall back to the fetcher-wide Block"
        );
        assert!(
            !mixed_content_blocked(MixedContentPolicy::Block, Some(MixedContentPolicy::Allow))
                .await,
            "a per-request Allow must override a Block config"
        );
        assert!(
            mixed_content_blocked(MixedContentPolicy::Allow, Some(MixedContentPolicy::Block)).await,
            "a per-request Block must override an Allow config"
        );
        assert!(
            !mixed_content_blocked(MixedContentPolicy::Allow, None).await,
            "no override should fall back to the fetcher-wide Allow"
        );
    }

    /// End-to-end through the real `Fetcher`, not `fetch_response_top` directly: an https page
    /// requests a loopback URL that 302s onto plain http. The per-hop check must catch it.
    ///
    /// This is the headline guarantee of the feature — an embedder cannot see redirect targets —
    /// and every other redirect test builds its own client, so only this one exercises the
    /// client the fetcher actually ships.
    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_blocks_mixed_content_on_redirect_target() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute("http://insecure.example.com/a.js"),
            )
            .start()
            .await;

        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (mut req, handle) = make_req(srv.url("/hop"), Priority::Normal);
        req.origin = Some(Url::parse("https://example.com").unwrap().origin());

        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;
        let result = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap();
        shutdown.cancel();

        assert!(
            matches!(
                result,
                FetchResult::Error(NetError::Blocked {
                    reason: BlockReason::MixedContent,
                    ..
                })
            ),
            "insecure redirect target must be blocked, got {result:?}"
        );
    }

    fn make_post_req(
        url: Url,
        body: crate::net::types::RequestBody,
    ) -> (FetchRequest, CancellationToken) {
        use http::Method;
        let req_id = RequestId::new();
        let req = FetchRequest {
            reference: RequestReference::Background(0),
            req_id,
            url,
            before_hsts: None,
            method: Method::POST,
            headers: HeaderMap::new(),
            priority: Priority::Normal,
            initiator: Initiator::Other,
            kind: ResourceKind::Primary,
            origin: None,
            mixed_content: None,
            form_submission: false,
            inherited_upgrade_origins: Vec::new(),
            secure_ancestor: false,
            referrer: None,
            referrer_policy: Default::default(),
            destination: Default::default(),
            mode: Default::default(),
            credentials: Default::default(),
            cache_mode: Default::default(),
            background_revalidation: None,
            header_order: None,
            req_timeout: None,
            read_idle_timeout: None,
            total_body_timeout: None,
            retry: None,
            redirect_timeout: None,
            streaming: false,
            auto_decode: true,
            max_bytes: None,
            body: Some(body),
        };
        (req, CancellationToken::new())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_post_body_is_sent_and_echoed() {
        let srv = TestServer::new()
            .route("/echo", RouteConfig::echo_body())
            .start()
            .await;

        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, handle) = make_post_req(
            srv.url("/echo"),
            crate::net::types::RequestBody::text("{\"x\":1}"),
        );
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;

        match tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap()
        {
            FetchResult::Buffered { body, meta } => {
                assert_eq!(meta.status, 200);
                assert_eq!(
                    &body[..],
                    b"{\"x\":1}",
                    "echoed body must match the POST payload"
                );
            }
            other => panic!("expected Buffered, got {:?}", other),
        }
        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_301_downgrades_post_to_get_and_drops_body() {
        // A 301 on POST must follow as GET with no body (browser-compat behaviour, RFC 7231 §6.4.2).
        let srv = TestServer::new()
            .route("/post-redirect", RouteConfig::redirect_to("/landing"))
            .route("/landing", RouteConfig::echo_body())
            .start()
            .await;

        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, handle) = make_post_req(
            srv.url("/post-redirect"),
            crate::net::types::RequestBody::text("original body"),
        );
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;

        match tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap()
        {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                // /landing echoes the request body; GET after 301 carries no body → empty echo
                assert!(
                    body.is_empty(),
                    "body must be dropped on 301 POST→GET redirect"
                );
            }
            other => panic!("expected Buffered, got {:?}", other),
        }
        shutdown.cancel();
    }

    /// Records every URL passed to `is_url_allowed` and blocks any whose path contains `/blocked`.
    struct RecordingUrlPolicy {
        seen: parking_lot::Mutex<Vec<String>>,
    }

    impl FetcherContext for RecordingUrlPolicy {
        fn observer_for(
            &self,
            _: RequestReference,
            _: RequestId,
            _: ResourceKind,
            _: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            Arc::new(crate::net::null_emitter::NullEmitter)
        }
        fn on_ref_active(&self, _: RequestReference) {}
        fn on_ref_done(&self, _: RequestReference) {}
        fn is_url_allowed(&self, url: &Url) -> bool {
            self.seen.lock().push(url.path().to_string());
            !url.path().contains("/blocked")
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_url_policy_is_applied_to_redirect_targets() {
        // The URL policy must be consulted for every redirect target, not just the initial URL —
        // otherwise a redirect to an internal address walks straight past an embedder's SSRF
        // guard. This requires reqwest's own redirect following to stay disabled so that
        // `get_with_redirects` sees each 3xx itself; if it is ever re-enabled, reqwest follows
        // the hop internally and the policy check below never runs.
        let srv = TestServer::new()
            .route("/start", RouteConfig::redirect_to("/blocked"))
            .route("/blocked", RouteConfig::ok(b"SHOULD NEVER BE FETCHED"))
            .start()
            .await;

        let ctx = Arc::new(RecordingUrlPolicy {
            seen: parking_lot::Mutex::new(Vec::new()),
        });
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, handle) = make_req(srv.url("/start"), Priority::Normal);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;

        let result = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap();

        assert!(
            ctx.seen.lock().iter().any(|p| p == "/blocked"),
            "redirect target must be passed to is_url_allowed, saw: {:?}",
            ctx.seen.lock()
        );
        assert_eq!(
            srv.hit_count("/blocked"),
            0,
            "a blocked redirect target must never be requested"
        );
        assert!(
            matches!(
                result,
                FetchResult::Error(NetError::Blocked {
                    reason: crate::net::types::BlockReason::UrlPolicy,
                    ..
                })
            ),
            "blocked redirect must surface as NetError::Blocked(UrlPolicy), got {:?}",
            result
        );

        shutdown.cancel();
    }

    /// Records every URL the policy is shown. With `allow: false` nothing is connected to, so a
    /// test can read back the URL the fetcher settled on without touching the network.
    struct RecordingPolicy {
        seen: parking_lot::Mutex<Vec<String>>,
        allow: bool,
    }

    impl RecordingPolicy {
        fn new(allow: bool) -> Self {
            Self {
                seen: parking_lot::Mutex::new(Vec::new()),
                allow,
            }
        }
    }

    impl FetcherContext for RecordingPolicy {
        fn observer_for(
            &self,
            _: RequestReference,
            _: RequestId,
            _: ResourceKind,
            _: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            Arc::new(crate::net::null_emitter::NullEmitter)
        }
        fn on_ref_active(&self, _: RequestReference) {}
        fn on_ref_done(&self, _: RequestReference) {}
        fn is_url_allowed(&self, url: &Url) -> bool {
            self.seen.lock().push(url.as_str().to_string());
            self.allow
        }
    }

    async fn urls_seen_for(hsts: Option<Arc<dyn HstsStore>>, request: &str) -> Vec<String> {
        let ctx = Arc::new(RecordingPolicy::new(false));
        let cfg = FetcherConfig {
            hsts,
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, handle) = make_req(Url::parse(request).unwrap(), Priority::Normal);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap();

        shutdown.cancel();
        let seen = ctx.seen.lock().clone();
        seen
    }

    /// Under `Upgrade`, the check before queueing and the one in the redirect loop show
    /// `is_url_allowed` the same URL for a navigation to another host: `http` for a link, `https`
    /// for a form submission, for the background revalidation of one, and for a link to a host the
    /// document inherits. So they do for a frame with an opaque origin in a secure page.
    #[tokio::test(flavor = "current_thread")]
    async fn the_url_policy_sees_a_navigation_as_it_is_sent() {
        let seen = |set: fn(&mut FetchRequest)| async move {
            let ctx = Arc::new(RecordingPolicy::new(true));
            let cfg = FetcherConfig {
                mixed_content: MixedContentPolicy::Upgrade,
                ..test_config()
            };
            let fetcher = Arc::new(Fetcher::new(cfg, ctx.clone()).unwrap());
            let shutdown = CancellationToken::new();
            tokio::spawn(fetcher.clone().run(shutdown.clone()));

            let (mut req, handle) = make_req(
                Url::parse("http://insecure.invalid/").unwrap(),
                Priority::Normal,
            );
            req.origin = Some(Url::parse("https://example.com").unwrap().origin());
            req.destination = RequestDestination::Document;
            req.mode = crate::net::fetch_metadata::RequestMode::Navigate;
            set(&mut req);
            let (tx, rx) = oneshot::channel();
            fetcher.submit(req, handle, tx).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap();
            shutdown.cancel();
            let mut seen = ctx.seen.lock().clone();
            assert!(seen.len() >= 2, "both checks ran: {seen:?}");
            seen.dedup();
            seen
        };
        assert_eq!(seen(|_| {}).await, ["http://insecure.invalid/"]);
        let embedded: fn(&mut FetchRequest) = |req| {
            req.inherited_upgrade_origins =
                vec![Url::parse("https://insecure.invalid").unwrap().origin()]
        };
        assert_eq!(seen(embedded).await, ["https://insecure.invalid/"]);
        let framed: fn(&mut FetchRequest) = |req| {
            opaque_frame_in_a_secure_page(req);
            req.destination = RequestDestination::Iframe;
        };
        assert_eq!(seen(framed).await, ["https://insecure.invalid/"]);
        let forms: [fn(&mut FetchRequest); 4] = [
            |req| req.form_submission = true,
            |req| req.method = Method::POST,
            |req| req.method = Method::from_bytes(b"post").unwrap(),
            |req| {
                req.background_revalidation = Some(
                    crate::net::fetch::Revalidation::of_form_submission(req.url.clone()),
                )
            },
        ];
        for (i, form) in forms.into_iter().enumerate() {
            assert_eq!(seen(form).await, ["https://insecure.invalid/"], "form {i}");
        }
    }

    /// Makes `req` one from a `data:` or sandboxed frame in an `https` page.
    fn opaque_frame_in_a_secure_page(req: &mut FetchRequest) {
        req.origin = Some(Url::parse("data:,x").unwrap().origin());
        req.secure_ancestor = true;
    }

    fn armed_store(host: &str, include_subdomains: bool) -> Arc<InMemoryHstsStore> {
        let store = Arc::new(InMemoryHstsStore::new());
        store.store(
            host,
            crate::net::hsts::HstsEntry {
                expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
                include_subdomains,
            },
        );
        store
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hsts_upgrades_url_before_key_and_policy_check() {
        // The policy runs after the key is derived and before any connection, so https here means
        // the upgrade landed early enough to key on and no plaintext request was made.
        let seen = urls_seen_for(
            Some(armed_store("hsts.example", false)),
            "http://hsts.example/p",
        )
        .await;
        assert_eq!(seen, vec!["https://hsts.example/p".to_string()]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hsts_upgrades_subdomain_of_armed_host() {
        let seen = urls_seen_for(
            Some(armed_store("hsts.example", true)),
            "http://sub.hsts.example/p",
        )
        .await;
        assert_eq!(seen, vec!["https://sub.hsts.example/p".to_string()]);

        // Longer than a DNS name, which a proxy would still be sent.
        let long = format!("{}hsts.example/p", "a.".repeat(200));
        let store = armed_store("hsts.example", true);
        let seen = urls_seen_for(Some(store), &format!("http://{long}")).await;
        assert_eq!(seen, vec![format!("https://{long}")]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hsts_leaves_unarmed_host_alone() {
        let seen = urls_seen_for(
            Some(armed_store("other.example", true)),
            "http://hsts.example/p",
        )
        .await;
        assert_eq!(seen, vec!["http://hsts.example/p".to_string()]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hsts_none_disables_upgrading() {
        // A private-browsing fetcher passes None and must not upgrade even for an armed host.
        let seen = urls_seen_for(None, "http://hsts.example/p").await;
        assert_eq!(seen, vec!["http://hsts.example/p".to_string()]);
    }

    /// Records what a request's observer is told and which URLs the URL policy is asked about.
    #[derive(Default)]
    struct Observed {
        log: Arc<RecordingObserver>,
        seen: parking_lot::Mutex<Vec<String>>,
    }

    impl FetcherContext for Observed {
        fn observer_for(
            &self,
            _: RequestReference,
            _: RequestId,
            _: ResourceKind,
            _: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            self.log.clone()
        }
        fn on_ref_active(&self, _: RequestReference) {}
        fn on_ref_done(&self, _: RequestReference) {}
        fn is_url_allowed(&self, url: &Url) -> bool {
            self.seen.lock().push(url.as_str().to_string());
            true
        }
    }

    /// Fetches `url` for `https://example.com`, as `set` changes the request, with `hsts.test` in
    /// the HSTS store. Nothing answers there; what is checked comes before the connection.
    async fn fetch_with_hsts_host(url: Url, set: impl FnOnce(&mut FetchRequest)) -> Arc<Observed> {
        let ctx = Arc::new(Observed::default());
        let closed = ([127, 0, 0, 1], crate::net::test_support::closed_port()).into();
        let cfg = FetcherConfig {
            hsts: Some(armed_store("hsts.test", false)),
            dns_resolver: Some(Arc::new(Loopback(closed))),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        let (mut req, _) = make_req(url, Priority::Normal);
        req.origin = Some(Url::parse("https://example.com").unwrap().origin());
        set(&mut req);
        let result = tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
            .await
            .unwrap();
        assert!(result.is_error(), "{result:?}");
        shutdown.cancel();
        ctx
    }

    fn navigation(req: &mut FetchRequest) {
        req.destination = RequestDestination::Document;
        req.mode = crate::net::fetch_metadata::RequestMode::Navigate;
    }

    /// Fetch, main fetch: mixed content is blocked (step 7) before HSTS is applied (step 10), so
    /// a page cannot tell from a blocked request whether the user has HSTS state for the host.
    /// On the first hop and on a redirect target.
    #[tokio::test(flavor = "current_thread")]
    async fn mixed_content_to_an_hsts_host_is_blocked() {
        use crate::net::fetch_metadata::RequestMode;
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute("http://hsts.test/x.js"),
            )
            .start()
            .await;
        let direct = Url::parse("http://hsts.test/x.js").unwrap();
        for (destination, mode) in [
            (RequestDestination::Script, RequestMode::NoCors),
            (RequestDestination::Style, RequestMode::NoCors),
            (RequestDestination::Iframe, RequestMode::Navigate),
            (RequestDestination::Empty, RequestMode::NoCors),
            (RequestDestination::Empty, RequestMode::Websocket),
        ] {
            for url in [direct.clone(), srv.url("/hop")] {
                for in_frame in [false, true] {
                    let ctx = fetch_with_hsts_host(url.clone(), |req| {
                        req.destination = destination;
                        req.mode = mode;
                        if in_frame {
                            opaque_frame_in_a_secure_page(req);
                        }
                    })
                    .await;
                    let what = format!("{destination:?} {mode:?} {url}, in a frame: {in_frame}");
                    let reason = ctx.log.blocked_reason();
                    assert_eq!(reason, Some(BlockReason::MixedContent), "{what}");
                    assert_eq!(ctx.log.upgrades(), [], "{what}");
                    // Neither the refused URL nor an upgraded one gets as far as the URL policy.
                    let seen = ctx.seen.lock();
                    assert!(!seen.iter().any(|u| u.contains("hsts.test")), "{seen:?}");
                }
            }
        }
    }

    /// Bad ports are blocked before HSTS too (main fetch step 7).
    #[tokio::test(flavor = "current_thread")]
    async fn a_bad_port_on_an_hsts_host_is_blocked_before_the_upgrade() {
        let url = Url::parse("http://hsts.test:6667/x").unwrap();
        let ctx = fetch_with_hsts_host(url, navigation).await;
        assert_eq!(ctx.log.event_names(), ["Accepted", "Blocked", "Failed"]);
        assert_eq!(ctx.log.blocked_reason(), Some(BlockReason::BadPort));
    }

    /// What the mixed content check upgrades is reported as that, HSTS host or not, and what it
    /// lets through is upgraded by HSTS. Either way only the `https` URL is asked about and sent.
    #[tokio::test(flavor = "current_thread")]
    async fn hsts_upgrades_what_mixed_content_lets_through() {
        use crate::net::types::UpgradeReason::{Hsts, MixedContent};
        let srv = TestServer::new()
            .route("/hop", RouteConfig::redirect_absolute("http://hsts.test/x"))
            .start()
            .await;
        type Set = fn(&mut FetchRequest);
        let cases: [(&str, Set, crate::net::types::UpgradeReason); 11] = [
            (
                "image",
                |req| req.destination = RequestDestination::Image,
                MixedContent,
            ),
            (
                "image in a frame with an opaque origin in a secure page",
                |req| {
                    opaque_frame_in_a_secure_page(req);
                    req.destination = RequestDestination::Image;
                },
                MixedContent,
            ),
            (
                "video",
                |req| req.destination = RequestDestination::Video,
                MixedContent,
            ),
            (
                "script, Upgrade",
                |req| req.mixed_content = Some(MixedContentPolicy::Upgrade),
                MixedContent,
            ),
            (
                "form, Upgrade",
                |req| {
                    navigation(req);
                    req.form_submission = true;
                    req.mixed_content = Some(MixedContentPolicy::Upgrade);
                },
                MixedContent,
            ),
            (
                "navigation to an inherited host, Upgrade",
                |req| {
                    navigation(req);
                    req.mixed_content = Some(MixedContentPolicy::Upgrade);
                    req.inherited_upgrade_origins =
                        vec![Url::parse("https://hsts.test").unwrap().origin()];
                },
                MixedContent,
            ),
            (
                "script, Allow",
                |req| req.mixed_content = Some(MixedContentPolicy::Allow),
                Hsts,
            ),
            ("script, no origin", |req| req.origin = None, Hsts),
            (
                "script, http page",
                |req| req.origin = Some(Url::parse("http://example.com").unwrap().origin()),
                Hsts,
            ),
            ("navigation", navigation, Hsts),
            (
                "navigation, Upgrade",
                |req| {
                    navigation(req);
                    req.mixed_content = Some(MixedContentPolicy::Upgrade);
                },
                Hsts,
            ),
        ];
        for (what, set, reason) in cases {
            for url in [Url::parse("http://hsts.test/x").unwrap(), srv.url("/hop")] {
                let ctx = fetch_with_hsts_host(url, |req| {
                    req.mode = crate::net::fetch_metadata::RequestMode::NoCors;
                    set(req);
                })
                .await;
                assert_eq!(
                    ctx.log.upgrades(),
                    [(
                        "http://hsts.test/x".to_string(),
                        "https://hsts.test/x".to_string(),
                        reason
                    )],
                    "{what}"
                );
                let mut seen = ctx.seen.lock().clone();
                seen.retain(|u| u.contains("hsts.test"));
                seen.dedup();
                assert_eq!(seen, ["https://hsts.test/x"], "{what}");
                let (_, sent, _) = ctx.log.requests_sent().pop().unwrap();
                assert_eq!(sent.as_str(), "https://hsts.test/x", "{what}");
            }
        }
    }

    /// Fetch, main fetch: the referrer is determined (step 9) before HSTS is applied (step 10),
    /// also when the scheduler applies it.
    #[tokio::test(flavor = "current_thread")]
    async fn the_first_hops_referrer_is_judged_before_the_hsts_upgrade() {
        use crate::net::referrer::ReferrerPolicy as P;
        let referer = |target: &'static str, source: &'static str, policy| async move {
            let ctx = fetch_with_hsts_host(Url::parse(target).unwrap(), |req| {
                navigation(req);
                req.referrer = Some(Url::parse(source).unwrap());
                req.referrer_policy = policy;
            })
            .await;
            let (_, _, headers) = ctx.log.requests_sent().pop().unwrap();
            headers
                .get(header::REFERER)
                .map(|v| v.to_str().unwrap().to_string())
        };
        const PAGE: &str = "https://example.com/page?token=x";
        for (target, source, policy, expected) in [
            ("http://hsts.test/", PAGE, P::NoReferrerWhenDowngrade, None),
            (
                "http://hsts.test/",
                PAGE,
                P::StrictOriginWhenCrossOrigin,
                None,
            ),
            ("http://hsts.test/", PAGE, P::UnsafeUrl, Some(PAGE)),
            (
                "https://hsts.test/",
                PAGE,
                P::NoReferrerWhenDowngrade,
                Some(PAGE),
            ),
            // One origin until HSTS makes it two, and the other way around.
            (
                "http://hsts.test/",
                "http://hsts.test/page",
                P::SameOrigin,
                Some("http://hsts.test/page"),
            ),
            (
                "http://hsts.test/",
                "https://hsts.test/page",
                P::SameOrigin,
                None,
            ),
        ] {
            assert_eq!(
                referer(target, source, policy).await.as_deref(),
                expected,
                "{target} from {source}, {policy}"
            );
        }
    }

    /// An `http` and an `https` request for one HSTS host share a fetch, unless the `Referer` of
    /// the first is judged a downgrade that the second is not.
    #[tokio::test(flavor = "current_thread")]
    async fn an_hsts_upgraded_request_shares_a_fetch_that_sends_its_referrer() {
        use crate::net::referrer::ReferrerPolicy as P;
        let shared = |policy, urls: [&'static str; 2]| async move {
            let srv = TestServer::new()
                .route("/", RouteConfig::hang_after_connect())
                .start()
                .await;
            let ctx = Arc::new(PerRequest::default());
            let cfg = FetcherConfig {
                hsts: Some(armed_store("hsts.test", false)),
                dns_resolver: Some(Arc::new(Loopback(srv.socket_addr()))),
                ..test_config()
            };
            let fetcher = Arc::new(Fetcher::new(cfg, ctx.clone()).unwrap());
            let shutdown = CancellationToken::new();
            let mut ids = Vec::new();
            let run = fetcher.clone().run(shutdown.clone());
            for url in urls {
                let (mut req, cancel) = make_req(Url::parse(url).unwrap(), Priority::Normal);
                navigation(&mut req);
                req.referrer = Some(Url::parse("https://example.com/page").unwrap());
                req.referrer_policy = policy;
                ids.push(req.req_id);
                fetcher.submit(req, cancel, oneshot::channel().0).await;
            }
            // Both are queued, so the second is taken up while the first is still under way.
            tokio::spawn(run);
            let joined = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(joined) = ctx.0.lock().get(&ids[1]).and_then(|rec| rec.joined()) {
                        return joined;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the second request is accepted");
            shutdown.cancel();
            joined == Some(ids[0])
        };
        let (http, https) = ("http://hsts.test/", "https://hsts.test/");
        assert!(shared(P::UnsafeUrl, [http, https]).await);
        assert!(!shared(P::NoReferrerWhenDowngrade, [http, https]).await);
        assert!(!shared(P::NoReferrerWhenDowngrade, [https, http]).await);
        assert!(shared(P::NoReferrerWhenDowngrade, [http, http]).await);
    }

    /// An HSTS store that knows `hsts.test` the first time it is asked, and nothing after that.
    struct KnownOnce(AtomicBool);

    impl HstsStore for KnownOnce {
        fn load(&self, host: &str) -> Option<crate::net::hsts::HstsEntry> {
            let known = host == "hsts.test" && !self.0.swap(true, Ordering::SeqCst);
            known.then(|| armed_store(host, false).load(host)).flatten()
        }
        fn store(&self, _: &str, _: crate::net::hsts::HstsEntry) {}
        fn remove(&self, _: &str) {}
    }

    /// The background revalidation of a first hop that HSTS upgraded is a clone of its request:
    /// its referrer is judged against the same URL, and it goes out over `https` even when the
    /// host's HSTS entry is gone by then.
    #[tokio::test]
    async fn a_revalidation_of_an_hsts_upgraded_hop_sends_the_same_referrer() {
        use crate::net::test_support::CacheRouteOptions;
        let srv = TestServer::new()
            .tls("hsts.test")
            .route(
                "/swr",
                RouteConfig::Cacheable(
                    CacheRouteOptions::default()
                        .with_cache_control("max-age=0, stale-while-revalidate=600"),
                ),
            )
            .start()
            .await;
        let ctx = Arc::new(BackgroundApart::default());
        let cache = Arc::new(InMemoryHttpCache::new());
        let cfg = FetcherConfig {
            hsts: Some(Arc::new(KnownOnce(AtomicBool::new(false)))),
            cache: Some(cache.clone()),
            dns_resolver: Some(Arc::new(Loopback(srv.socket_addr()))),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        // The fetcher does not trust the server's certificate, so another client fills the cache.
        let client = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(srv.cert_pem().unwrap()).unwrap()])
            .resolve("hsts.test", srv.socket_addr())
            .build()
            .unwrap();
        fetch_response_complete(
            Arc::new(client),
            srv.url("/swr"),
            RequestInit::get(HeaderMap::new())
                .with_credentials(crate::net::types::RequestCredentials::Omit),
            CancellationToken::new(),
            Arc::new(crate::net::null_emitter::NullEmitter),
            None,
            Duration::from_secs(5),
            None,
            NetPolicy::default().with_cache(Some(cache)),
        )
        .await
        .unwrap();

        let mut plain = srv.url("/swr");
        plain.set_scheme("http").unwrap();
        let mut req = make_req(plain, Priority::Normal).0;
        navigation(&mut req);
        req.origin = Some(Url::parse("https://example.com").unwrap().origin());
        req.credentials = crate::net::types::RequestCredentials::Omit;
        req.referrer = Some(Url::parse("https://example.com/page").unwrap());
        req.referrer_policy = crate::net::referrer::ReferrerPolicy::NoReferrerWhenDowngrade;
        assert!(
            body_of(fetcher.fetch(req).await).0,
            "answered from the cache"
        );

        let sent = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let id = ctx.background.lock().first().copied();
                let sent = ctx
                    .inner
                    .observers
                    .lock()
                    .iter()
                    .find(|(i, _)| Some(*i) == id)
                    .and_then(|(_, rec)| rec.requests_sent().pop());
                if let Some(sent) = sent {
                    return sent;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the revalidation is sent");
        shutdown.cancel();
        assert_eq!(sent.1.scheme(), "https");
        assert_eq!(sent.2.get(header::REFERER), None);
    }

    /// Live round trip against hsts.badssl.com, the one check against a real header and a real CA
    /// chain. Ignored by default: it needs the network and trusts a third party to keep serving
    /// the header.
    ///
    ///     cargo test --features test-support -- --ignored hsts_live
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires network access to hsts.badssl.com"]
    async fn hsts_live_round_trip_against_badssl() {
        let store = Arc::new(InMemoryHstsStore::new());
        let ctx = Arc::new(RecordingPolicy::new(true));
        let cfg = FetcherConfig {
            hsts: Some(store.clone()),
            ..FetcherConfig::default()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        assert!(store.load("hsts.badssl.com").is_none());

        // Harvest: a real HTTPS response must arm the store.
        let req =
            FetchRequest::builder(Method::GET, Url::parse("https://hsts.badssl.com/").unwrap())
                .build();
        let res = fetcher.fetch(req).await;
        assert!(
            !matches!(res, FetchResult::Error(_)),
            "live fetch failed: {res:?}"
        );
        let entry = store
            .load("hsts.badssl.com")
            .expect("a live HSTS response must arm the store");
        assert!(entry.include_subdomains);
        assert!(!entry.is_expired(time::OffsetDateTime::now_utc()));

        // Upgrade: a plaintext request for the now-armed host must go out over https.
        ctx.seen.lock().clear();
        let req =
            FetchRequest::builder(Method::GET, Url::parse("http://hsts.badssl.com/").unwrap())
                .build();
        let _ = fetcher.fetch(req).await;
        let seen = ctx.seen.lock().clone();
        assert!(!seen.is_empty(), "policy should have seen the request");
        assert!(
            seen.iter().all(|u| u.starts_with("https://")),
            "plaintext must never be requested for an armed host, saw: {seen:?}"
        );

        // The live entry asserts includeSubDomains, so a subdomain inherits it.
        ctx.seen.lock().clear();
        let req = FetchRequest::builder(
            Method::GET,
            Url::parse("http://sub.hsts.badssl.com/").unwrap(),
        )
        .build();
        let _ = fetcher.fetch(req).await;
        let seen = ctx.seen.lock().clone();
        assert!(
            seen.iter().all(|u| u.starts_with("https://")),
            "subdomain of an includeSubDomains host must upgrade, saw: {seen:?}"
        );

        shutdown.cancel();
    }

    fn make_req_with_decode(
        url: Url,
        priority: Priority,
        auto_decode: bool,
    ) -> (FetchRequest, CancellationToken) {
        let req_id = RequestId::new();
        let req = FetchRequest {
            reference: RequestReference::Background(0),
            req_id,
            url,
            before_hsts: None,
            method: Method::GET,
            headers: HeaderMap::new(),
            priority,
            initiator: Initiator::Other,
            kind: ResourceKind::Primary,
            origin: None,
            mixed_content: None,
            form_submission: false,
            inherited_upgrade_origins: Vec::new(),
            secure_ancestor: false,
            referrer: None,
            referrer_policy: Default::default(),
            destination: Default::default(),
            mode: Default::default(),
            credentials: Default::default(),
            cache_mode: Default::default(),
            background_revalidation: None,
            header_order: None,
            req_timeout: None,
            read_idle_timeout: None,
            total_body_timeout: None,
            retry: None,
            redirect_timeout: None,
            streaming: false,
            auto_decode,
            max_bytes: None,
            body: None,
        };
        (req, CancellationToken::new())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_auto_decode_true_decompresses_gzip() {
        let srv = TestServer::new()
            .route("/gz", RouteConfig::gzip_ok(b"hello compressed world"))
            .start()
            .await;

        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, cancel) = make_req_with_decode(srv.url("/gz"), Priority::Normal, true);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, cancel, tx).await;

        match tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap()
        {
            FetchResult::Buffered { body, .. } => {
                assert_eq!(
                    &body[..],
                    b"hello compressed world",
                    "auto_decode=true must yield decompressed content"
                );
            }
            other => panic!("expected Buffered, got {:?}", other),
        }
        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_auto_decode_false_returns_raw_bytes() {
        let srv = TestServer::new()
            .route("/gz", RouteConfig::gzip_ok(b"hello compressed world"))
            .start()
            .await;

        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, handle) = make_req_with_decode(srv.url("/gz"), Priority::Normal, false);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, handle, tx).await;

        match tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap()
        {
            FetchResult::Buffered { body, .. } => {
                assert_ne!(
                    &body[..],
                    b"hello compressed world",
                    "auto_decode=false must return raw compressed bytes"
                );
                // Gzip magic bytes: 0x1f 0x8b
                assert_eq!(
                    &body[..2],
                    &[0x1f, 0x8b],
                    "raw bytes should start with gzip magic"
                );
            }
            other => panic!("expected Buffered, got {:?}", other),
        }
        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_decode_and_raw_requests_are_not_coalesced() {
        let srv = TestServer::new()
            .route("/gz", RouteConfig::gzip_ok(b"data"))
            .start()
            .await;

        let fetcher = Arc::new(Fetcher::new(test_config(), Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        // Submit both before the run loop processes them to maximise coalescing opportunity.
        let (req_dec, handle_dec) = make_req_with_decode(srv.url("/gz"), Priority::Normal, true);
        let (req_raw, handle_raw) = make_req_with_decode(srv.url("/gz"), Priority::Normal, false);
        let (tx_dec, rx_dec) = oneshot::channel();
        let (tx_raw, rx_raw) = oneshot::channel();
        fetcher.submit(req_dec, handle_dec, tx_dec).await;
        fetcher.submit(req_raw, handle_raw, tx_raw).await;

        let res_dec = tokio::time::timeout(Duration::from_secs(3), rx_dec)
            .await
            .unwrap()
            .unwrap();
        let res_raw = tokio::time::timeout(Duration::from_secs(3), rx_raw)
            .await
            .unwrap()
            .unwrap();

        let body_dec = match res_dec {
            FetchResult::Buffered { body, .. } => body,
            o => panic!("{o:?}"),
        };
        let body_raw = match res_raw {
            FetchResult::Buffered { body, .. } => body,
            o => panic!("{o:?}"),
        };

        assert_eq!(&body_dec[..], b"data");
        assert_eq!(&body_raw[..2], &[0x1f, 0x8b]);
        // Two separate requests must have been made.
        assert_eq!(
            srv.hit_count("/gz"),
            2,
            "decode and raw must not be coalesced"
        );
        shutdown.cancel();
    }

    /// The mock server routes on the verbatim request-target, and a proxied request carries the
    /// absolute URI there rather than a path — so registering the whole `http://host/path` as a
    /// route makes the mock server stand in for a forward proxy. A hit on that route proves the
    /// request was sent to the proxy instead of resolved against `unroutable.invalid`, which has
    /// no DNS entry and would fail outright.
    const PROXIED_URL: &str = "http://unroutable.invalid/resource";

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_routes_requests_through_configured_proxy() {
        let srv = TestServer::new()
            .route(PROXIED_URL, RouteConfig::ok(b"served by proxy"))
            .start()
            .await;

        let cfg = FetcherConfig {
            proxy: ProxyConfig::single(srv.base_url().as_str()),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, cancel) = make_req(Url::parse(PROXIED_URL).unwrap(), Priority::Normal);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, cancel, tx).await;

        match tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap()
        {
            FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b"served by proxy"),
            other => panic!("expected Buffered, got {:?}", other),
        }
        assert_eq!(srv.hit_count(PROXIED_URL), 1, "proxy should have seen it");
        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetcher_proxy_bypass_list_is_honoured() {
        let srv = TestServer::new()
            .route(PROXIED_URL, RouteConfig::ok(b"served by proxy"))
            .route("/direct", RouteConfig::ok(b"served directly"))
            .start()
            .await;

        // Everything goes through the proxy except the server's own host, which is reached
        // directly — the same connection, but with an origin-form request-target.
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![ProxyRule::all(srv.base_url().as_str())
                .bypassing(srv.socket_addr().ip().to_string())]),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let (req, cancel) = make_req(srv.url("/direct"), Priority::Normal);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, cancel, tx).await;

        match tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap()
        {
            FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b"served directly"),
            other => panic!("expected Buffered, got {:?}", other),
        }
        assert_eq!(
            srv.hit_count("/direct"),
            1,
            "bypassed host should be requested in origin-form, not as an absolute URI"
        );
        shutdown.cancel();
    }

    /// The head of the first request a raw listener receives, answered with a `403` so an
    /// https request stops at its `CONNECT`.
    async fn first_proxy_request_head() -> (std::net::SocketAddr, oneshot::Receiver<String>) {
        proxy_answering(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await
    }

    /// A raw listener that answers its first request with `response`, and the head of that
    /// request.
    async fn proxy_answering(
        response: &'static [u8],
    ) -> (std::net::SocketAddr, oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&chunk[..n]);
            }
            let _ = stream.write_all(response).await;
            let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
        });
        (addr, rx)
    }

    /// The tunnel's credentials are the ones given to `with_basic_auth`, a `%` included: the
    /// client encodes these itself, apart from the header this crate reports for plain http.
    #[tokio::test(flavor = "current_thread")]
    async fn connect_carries_basic_credentials_verbatim() {
        let (addr, head) = first_proxy_request_head().await;
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![
                ProxyRule::all(format!("http://{addr}")).with_basic_auth("al%40ice", "p%41ss: x")
            ]),
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));

        let (req, cancel) = make_req(
            Url::parse("https://unroutable.invalid/").unwrap(),
            Priority::Normal,
        );
        let (tx, _rx) = oneshot::channel();
        fetcher.submit(req, cancel, tx).await;
        let head = tokio::time::timeout(Duration::from_secs(3), head)
            .await
            .unwrap()
            .unwrap();
        assert!(
            head.starts_with("CONNECT unroutable.invalid:443 "),
            "{head}"
        );
        // base64("al%40ice:p%41ss: x")
        let sent = head.lines().find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("proxy-authorization")
                .then(|| value.trim().to_string())
        });
        assert_eq!(
            sent.as_deref(),
            Some("Basic YWwlNDBpY2U6cCU0MXNzOiB4"),
            "{head}"
        );
        shutdown.cancel();
    }

    /// What fetching `url` through a proxy at `addr` ends in.
    async fn fetch_through(addr: std::net::SocketAddr, url: &str) -> FetchResult {
        let cfg = FetcherConfig {
            proxy: ProxyConfig::single(format!("http://{addr}")),
            retry: None,
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let (f, s) = (fetcher.clone(), shutdown.clone());
        tokio::spawn(f.run(s));
        let (req, cancel) = make_req(Url::parse(url).unwrap(), Priority::Normal);
        let (tx, rx) = oneshot::channel();
        fetcher.submit(req, cancel, tx).await;
        let result = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap();
        shutdown.cancel();
        result
    }

    /// A proxy answering the `CONNECT` with `407` (RFC 9110 §15.5.8) is told apart from a
    /// failed connection, with the proxy named, so an embedder can ask for its credentials.
    /// Also pins the message hyper-util reports it with, which is how it is recognised.
    #[tokio::test(flavor = "current_thread")]
    async fn a_407_on_connect_is_proxy_auth_required() {
        let (addr, _head) = proxy_answering(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        match fetch_through(addr, "https://unroutable.invalid/page").await {
            FetchResult::Error(NetError::ProxyAuthRequired { proxy, url }) => {
                assert_eq!(proxy.as_str(), format!("http://{addr}/"));
                assert_eq!(url.as_str(), "https://unroutable.invalid/page");
            }
            other => panic!("expected ProxyAuthRequired, got {other:?}"),
        }
    }

    /// Any other refusal of the tunnel is a connection that failed.
    #[tokio::test(flavor = "current_thread")]
    async fn another_refused_connect_is_a_connect_failure() {
        let (addr, _head) = first_proxy_request_head().await;
        match fetch_through(addr, "https://unroutable.invalid/").await {
            FetchResult::Error(NetError::Transport(t)) => {
                assert_eq!(t.kind, TransportErrorKind::Connect)
            }
            other => panic!("expected a connect failure, got {other:?}"),
        }
    }

    #[test]
    fn accept_is_set_here_so_it_can_be_reported() {
        let cfg = FetcherConfig::default();
        let accept = |destination| {
            let req =
                FetchRequest::builder(Method::GET, Url::parse("https://example.test/").unwrap())
                    .with_destination(destination)
                    .build();
            make_request_init(&req, &cfg, req.streaming)
                .headers
                .get(header::ACCEPT)
                .map(|v| v.to_str().unwrap().to_string())
        };

        assert_eq!(
            accept(RequestDestination::Document).as_deref(),
            Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        );
        assert_eq!(
            accept(RequestDestination::Style).as_deref(),
            Some("text/css,*/*;q=0.1")
        );
        // Fetch §4.1, exactly. `object` and `embed` are not among the destinations that get the
        // document value.
        assert_eq!(
            accept(RequestDestination::Image).as_deref(),
            Some("image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5")
        );
        assert_eq!(
            accept(RequestDestination::Json).as_deref(),
            Some("application/json,*/*;q=0.5")
        );
        for destination in [RequestDestination::Object, RequestDestination::Embed] {
            assert_eq!(
                accept(destination).as_deref(),
                Some("*/*"),
                "{destination:?}"
            );
        }
        // A destination with no format preference still gets a value, because the client
        // would otherwise supply this one itself after the request was reported.
        assert_eq!(accept(RequestDestination::Script).as_deref(), Some("*/*"));
    }

    #[test]
    fn a_caller_s_own_accept_is_left_alone() {
        let cfg = FetcherConfig::default();
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, "application/json".parse().unwrap());
        let req = FetchRequest::builder(Method::GET, Url::parse("https://example.test/").unwrap())
            .with_headers(headers)
            .with_destination(RequestDestination::Document)
            .build();
        assert_eq!(
            make_request_init(&req, &cfg, req.streaming)
                .headers
                .get(header::ACCEPT)
                .map(|v| v.to_str().unwrap()),
            Some("application/json")
        );
    }

    /// Nothing this crate sets by default may turn a simple cross-origin request into a
    /// preflighted one -- an added header that is not CORS-safelisted would do exactly that.
    #[test]
    fn the_default_accept_values_stay_cors_safelisted() {
        for destination in [
            RequestDestination::Document,
            RequestDestination::Image,
            RequestDestination::Style,
            RequestDestination::Script,
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT, default_accept(destination).parse().unwrap());
            assert!(
                crate::net::cors::unsafe_request_header_names(&headers).is_empty(),
                "{destination:?} accept value forces a preflight"
            );
        }
    }

    #[test]
    fn fetcher_new_rejects_an_unusable_proxy_url() {
        let cfg = FetcherConfig {
            proxy: ProxyConfig::single("not a url"),
            ..test_config()
        };
        let err = match Fetcher::new(cfg, Arc::new(NullContext)) {
            Err(e) => e,
            Ok(_) => panic!("an unparseable proxy URL must not build a fetcher"),
        };
        assert!(
            err.to_string().contains("not a url"),
            "error should name the offending proxy URL, got: {err}"
        );
    }

    /// A jar per reference, the way a browser keeps one per tab or profile.
    #[derive(Default)]
    struct JarPerReference {
        jars: parking_lot::Mutex<std::collections::HashMap<RequestReference, Vec<String>>>,
    }

    impl FetcherContext for JarPerReference {
        fn observer_for(
            &self,
            _: RequestReference,
            _: RequestId,
            _: ResourceKind,
            _: Initiator,
        ) -> Arc<dyn NetObserver + Send + Sync> {
            Arc::new(crate::net::null_emitter::NullEmitter)
        }
        fn on_ref_active(&self, _: RequestReference) {}
        fn on_ref_done(&self, _: RequestReference) {}
        fn cookies_for(&self, reference: RequestReference, _url: &Url) -> Option<String> {
            let jars = self.jars.lock();
            let jar = jars.get(&reference).filter(|jar| !jar.is_empty())?;
            Some(jar.join("; "))
        }
        fn on_cookies_received(&self, reference: RequestReference, _url: &Url, values: &[&str]) {
            let mut jars = self.jars.lock();
            for v in values {
                let pair = v.split(';').next().unwrap_or(v).trim().to_string();
                jars.entry(reference).or_default().push(pair);
            }
        }
    }

    /// The cookie hooks are asked on the request's behalf: a cookie a redirect hop sets lands in
    /// that request's jar and rides on its next hop, and another reference's request neither
    /// sees it nor adds to that jar.
    #[tokio::test(flavor = "current_thread")]
    async fn cookie_hooks_are_asked_for_the_requests_reference() {
        let srv = TestServer::new()
            .route(
                "/login",
                RouteConfig::redirect_with_cookie("/echo", "sid=1; Path=/"),
            )
            .route("/echo", RouteConfig::echo_cookie_header())
            .start()
            .await;
        let ctx = Arc::new(JarPerReference::default());
        let fetcher = Arc::new(Fetcher::new(test_config(), ctx.clone()).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let body_for = |reference: RequestReference, path: &str| {
            let req = FetchRequest::builder(Method::GET, srv.url(path))
                .with_reference(reference)
                .build();
            let fetcher = fetcher.clone();
            async move {
                match fetcher.fetch(req).await {
                    FetchResult::Buffered { body, .. } => String::from_utf8(body.to_vec()).unwrap(),
                    other => panic!("expected Buffered, got {other:?}"),
                }
            }
        };

        let logged_in = RequestReference::Tagged(1);
        let other = RequestReference::Tagged(2);
        assert_eq!(
            body_for(logged_in, "/login").await,
            "sid=1",
            "the hop's cookie rides on the next hop"
        );
        assert_eq!(
            body_for(other, "/echo").await,
            "",
            "another reference's jar is empty"
        );
        assert_eq!(body_for(logged_in, "/echo").await, "sid=1");

        let jars = ctx.jars.lock();
        assert_eq!(jars.get(&logged_in), Some(&vec!["sid=1".to_string()]));
        assert_eq!(jars.get(&other), None);
        drop(jars);
        shutdown.cancel();
    }

    /// The proxy hooks of a request's policy answer for the client it took last, whatever has been
    /// put in since, and whatever another request took.
    #[test]
    fn the_proxy_hooks_answer_for_the_client_a_request_took() {
        let cfg = FetcherConfig {
            proxy: ProxyConfig::single("http://alice:pw@old.test:3128"),
            ..test_config()
        };
        let ctx: Arc<dyn FetcherContext> = Arc::new(NullContext);
        let built = Arc::default();
        let slot = client_slot(&cfg, &ctx, &built).unwrap();
        let url = Url::parse("http://a.test/").unwrap();
        let req = FetchRequest::builder(Method::GET, url.clone()).build();
        let request = || {
            let client = slot.for_request();
            let slots = SlotPool::new(&cfg);
            let policy = build_policy(&req, &cfg, &ctx, slots, &built, &client);
            (client, policy)
        };
        let answers = |policy: &NetPolicy| {
            let proxy = &policy.proxy;
            (
                proxy.proxied.as_ref().unwrap()(&url),
                proxy.proxy_for.as_ref().unwrap()(&url).map(|proxy| proxy.to_string()),
                proxy.proxy_authorization.as_ref().unwrap()(&url).is_some(),
            )
        };
        let old = (true, Some("http://old.test:3128/".to_string()), true);
        let direct = (false, None, false);

        let (client, policy) = request();
        client.current("", true).unwrap();
        slot.replace(slot.set_with_routes(ProxyRoutes::Disabled).unwrap());
        assert_eq!(answers(&policy), old);

        let (other, other_policy) = request();
        other.current("", true).unwrap();
        assert_eq!(answers(&other_policy), direct);
        assert_eq!(answers(&policy), old);

        client.current("", true).unwrap();
        assert_eq!(answers(&policy), direct);
    }

    /// An HTTP/1.1 server for the `reset_connections` tests: it keeps connections alive, counts
    /// the ones it accepts, and says which path each request asked for and when the client
    /// closes a connection. A `/hold...` path is answered once `release` is called;
    /// `/hold-503` answers 503 the first time and 200 after. `/stream` sends half of a
    /// 20000-byte body (more than the peek), and the rest once released.
    struct PoolServer {
        addr: std::net::SocketAddr,
        accepted: Arc<AtomicUsize>,
        arrived: tokio::sync::mpsc::UnboundedReceiver<String>,
        closed: tokio::sync::mpsc::UnboundedReceiver<usize>,
        release: Arc<tokio::sync::watch::Sender<bool>>,
    }

    impl PoolServer {
        async fn start() -> Self {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let (arrived_tx, arrived) = tokio::sync::mpsc::unbounded_channel();
            let (closed_tx, closed) = tokio::sync::mpsc::unbounded_channel();
            let release = Arc::new(tokio::sync::watch::channel(false).0);
            let failed_once = Arc::new(AtomicBool::new(false));
            let (count, rel) = (accepted.clone(), release.clone());
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let id = count.fetch_add(1, Ordering::SeqCst) + 1;
                    let (arrived_tx, closed_tx) = (arrived_tx.clone(), closed_tx.clone());
                    let (release, failed_once) = (rel.clone(), failed_once.clone());
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 1024];
                        loop {
                            let end = loop {
                                if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break Some(at + 4);
                                }
                                match stream.read(&mut chunk).await {
                                    Ok(0) | Err(_) => break None,
                                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                }
                            };
                            let Some(end) = end else {
                                let _ = closed_tx.send(id);
                                return;
                            };
                            let head: Vec<u8> = buf.drain(..end).collect();
                            let path = String::from_utf8_lossy(&head)
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or_default()
                                .to_string();
                            let _ = arrived_tx.send(path.clone());
                            let released = || async {
                                let _ = release.subscribe().wait_for(|r| *r).await;
                            };
                            if path.starts_with("/hold") {
                                released().await;
                            }
                            let response: Vec<u8> = match path.as_str() {
                                "/hold-redirect" => b"HTTP/1.1 302 Found\r\nLocation: /ok\r\n\
                                    Content-Length: 0\r\n\r\n"
                                    .to_vec(),
                                "/hold-503" if !failed_once.swap(true, Ordering::SeqCst) => {
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
                                        .to_vec()
                                }
                                "/stream" => {
                                    let mut first =
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n"
                                            .to_vec();
                                    first.extend_from_slice(&[b'a'; 10_000]);
                                    if stream.write_all(&first).await.is_err() {
                                        return;
                                    }
                                    released().await;
                                    vec![b'b'; 10_000]
                                }
                                _ => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                            };
                            if stream.write_all(&response).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            });
            Self {
                addr,
                accepted,
                arrived,
                closed,
                release,
            }
        }

        fn url(&self, path: &str) -> Url {
            Url::parse(&format!("http://{}{path}", self.addr)).unwrap()
        }

        fn accepted(&self) -> usize {
            self.accepted.load(Ordering::SeqCst)
        }

        /// Waits until a request for `path` has reached the server.
        async fn arrived(&mut self, path: &str) {
            let seen = tokio::time::timeout(Duration::from_secs(3), async {
                while let Some(p) = self.arrived.recv().await {
                    if p == path {
                        return;
                    }
                }
            })
            .await;
            assert!(seen.is_ok(), "no request for {path} reached the server");
        }

        fn release(&self) {
            self.release.send_replace(true);
        }

        /// The connections the client closes within three seconds, until `n` have closed.
        async fn closed(&mut self, n: usize) -> Vec<usize> {
            let mut closed = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), async {
                while closed.len() < n {
                    match self.closed.recv().await {
                        Some(id) => closed.push(id),
                        None => return,
                    }
                }
            })
            .await;
            closed.sort_unstable();
            closed
        }
    }

    /// A running fetcher with `cfg`, and no proxy: the pool tests count connections to the
    /// server itself, whatever proxy the machine has set.
    fn running_fetcher(cfg: FetcherConfig) -> (Arc<Fetcher>, CancellationToken) {
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Disabled,
            ..cfg
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        (fetcher, shutdown)
    }

    async fn get(fetcher: &Fetcher, url: Url) -> FetchResult {
        let req = FetchRequest::builder(Method::GET, url).build();
        tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
            .await
            .unwrap()
    }

    fn buffered_body(result: &FetchResult) -> &[u8] {
        match result {
            FetchResult::Buffered { body, .. } => body,
            other => panic!("expected a buffered response, got {other:?}"),
        }
    }

    /// Without a reset, a second request to the same server reuses the pooled connection; the
    /// count the reset tests rely on.
    #[tokio::test(flavor = "current_thread")]
    async fn a_second_request_reuses_the_pooled_connection() {
        let srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(test_config());
        assert_eq!(buffered_body(&get(&fetcher, srv.url("/ok")).await), b"ok");
        assert_eq!(buffered_body(&get(&fetcher, srv.url("/ok")).await), b"ok");
        assert_eq!(srv.accepted(), 1);
        shutdown.cancel();
    }

    /// After `reset_connections` the next request opens a connection of its own.
    #[tokio::test(flavor = "current_thread")]
    async fn a_request_after_a_reset_opens_a_new_connection() {
        let srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(test_config());
        assert_eq!(buffered_body(&get(&fetcher, srv.url("/ok")).await), b"ok");
        fetcher.reset_connections().unwrap();
        assert_eq!(buffered_body(&get(&fetcher, srv.url("/ok")).await), b"ok");
        assert_eq!(srv.accepted(), 2);
        shutdown.cancel();
    }

    /// The pool belongs to the client: once a reset drops the old client, its idle connection
    /// is closed, without another request.
    #[tokio::test(flavor = "current_thread")]
    async fn a_reset_closes_the_idle_connections_of_the_old_pool() {
        let mut srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(test_config());
        assert_eq!(buffered_body(&get(&fetcher, srv.url("/ok")).await), b"ok");
        fetcher.reset_connections().unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(3), srv.closed.recv()).await;
        assert_eq!(closed, Ok(Some(1)), "the idle connection was not closed");
        shutdown.cancel();
    }

    /// A request that was sent before the reset gets its response, on its own connection.
    #[tokio::test(flavor = "current_thread")]
    async fn a_request_in_flight_during_a_reset_completes() {
        let mut srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(test_config());
        let f = fetcher.clone();
        let url = srv.url("/hold");
        let pending = tokio::spawn(async move { get(&f, url).await });
        srv.arrived("/hold").await;
        fetcher.reset_connections().unwrap();
        srv.release();
        assert_eq!(buffered_body(&pending.await.unwrap()), b"ok");
        assert_eq!(srv.accepted(), 1);
        // Done, its connection goes with the old client.
        assert_eq!(srv.closed(1).await, [1]);
        shutdown.cancel();
    }

    /// The old pool's idle connections stay open while a request sent through the old client
    /// is still waiting for its response headers, and close once it has them.
    #[tokio::test(flavor = "current_thread")]
    async fn the_old_pool_closes_once_its_last_request_is_done() {
        let mut srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(test_config());
        let f = fetcher.clone();
        let url = srv.url("/hold");
        let pending = tokio::spawn(async move { get(&f, url).await });
        srv.arrived("/hold").await;
        // The first connection is busy, so this one opens a second, idle once it is answered.
        assert_eq!(buffered_body(&get(&fetcher, srv.url("/ok")).await), b"ok");
        assert_eq!(srv.accepted(), 2);

        fetcher.reset_connections().unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            srv.closed.try_recv().is_err(),
            "closed with a request still running"
        );

        srv.release();
        assert_eq!(buffered_body(&pending.await.unwrap()), b"ok");
        assert_eq!(srv.closed(2).await, [1, 2]);
        shutdown.cancel();
    }

    /// A streamed body that is being read when the reset comes is delivered in full.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stream_read_across_a_reset_completes() {
        let mut srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(test_config());
        let req = FetchRequest::builder(Method::GET, srv.url("/stream"))
            .with_streaming(true)
            .build();
        // The stream is handed over with the first half of its body; the rest is held back.
        let (peek_buf, shared) =
            match tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req)).await {
                Ok(FetchResult::Stream {
                    peek_buf, shared, ..
                }) => (peek_buf, shared),
                other => panic!("expected a stream, got {other:?}"),
            };
        let mut reader = crate::net::shared_body::SharedBody::combined_reader(peek_buf, shared);
        let mut body = vec![0u8; 1024];
        let n = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::io::AsyncReadExt::read(&mut reader, &mut body),
        )
        .await
        .unwrap()
        .unwrap();
        body.truncate(n);
        assert!(n > 0 && body.iter().all(|&b| b == b'a'));

        fetcher.reset_connections().unwrap();
        srv.release();
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut body),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(body.len(), 20_000);
        assert!(body.ends_with(&[b'b'; 10_000]));
        // The body is read, its connection goes with the old client.
        drop(reader);
        assert_eq!(srv.closed(1).await, [1]);
        shutdown.cancel();
    }

    /// A request still waiting for its slot when the reset comes is sent on the new client: the
    /// client is taken when a request is sent, not when it is submitted.
    #[tokio::test(flavor = "current_thread")]
    async fn a_request_queued_during_a_reset_is_sent_on_the_new_client() {
        let mut srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(FetcherConfig {
            global_slots: 1,
            ..test_config()
        });
        let (f, url) = (fetcher.clone(), srv.url("/hold"));
        let first = tokio::spawn(async move { get(&f, url).await });
        srv.arrived("/hold").await;
        let (f, url) = (fetcher.clone(), srv.url("/ok"));
        let queued = tokio::spawn(async move { get(&f, url).await });
        // Long enough for the run loop to take the second request and queue it for the slot.
        tokio::time::sleep(Duration::from_millis(100)).await;
        fetcher.reset_connections().unwrap();
        srv.release();
        assert_eq!(buffered_body(&first.await.unwrap()), b"ok");
        assert_eq!(buffered_body(&queued.await.unwrap()), b"ok");
        assert_eq!(srv.accepted(), 2, "the queued request reused the old pool");
        shutdown.cancel();
    }

    /// The redirect hop of a request that started before the reset is sent on the new client.
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirect_hop_after_a_reset_is_sent_on_the_new_client() {
        let mut srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(test_config());
        let (f, url) = (fetcher.clone(), srv.url("/hold-redirect"));
        let pending = tokio::spawn(async move { get(&f, url).await });
        srv.arrived("/hold-redirect").await;
        fetcher.reset_connections().unwrap();
        srv.release();
        assert_eq!(buffered_body(&pending.await.unwrap()), b"ok");
        assert_eq!(srv.accepted(), 2, "the redirect hop reused the old pool");
        shutdown.cancel();
    }

    /// A retry sent after the reset goes out on the new client.
    #[tokio::test(flavor = "current_thread")]
    async fn a_retry_after_a_reset_is_sent_on_the_new_client() {
        let mut srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(retrying_config());
        let (f, url) = (fetcher.clone(), srv.url("/hold-503"));
        let pending = tokio::spawn(async move { get(&f, url).await });
        srv.arrived("/hold-503").await;
        fetcher.reset_connections().unwrap();
        srv.release();
        assert_eq!(buffered_body(&pending.await.unwrap()), b"ok");
        assert_eq!(srv.accepted(), 2, "the retry reused the old pool");
        shutdown.cancel();
    }

    /// Submits a request for `url` and returns where its result arrives.
    async fn submitted(
        fetcher: &Fetcher,
        url: &Url,
        priority: Priority,
    ) -> oneshot::Receiver<FetchResult> {
        let (reply, result) = oneshot::channel();
        let req = FetchRequest::builder(Method::GET, url.clone())
            .with_priority(priority)
            .build();
        fetcher.submit(req, CancellationToken::new(), reply).await;
        result
    }

    /// Waits until the fetches in flight have `subs` requests waiting on them, sorted.
    async fn sharing(fetcher: &Fetcher, subs: &[usize]) {
        let now = || {
            let entries = fetcher.inflight_map.iter();
            let mut now: Vec<_> = entries.map(|e| e.subs.load(Ordering::SeqCst)).collect();
            now.sort_unstable();
            now
        };
        let shared = tokio::time::timeout(Duration::from_secs(5), async {
            while now() != subs {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(shared.await.is_ok(), "{:?}, not {subs:?}", now());
    }

    /// A request made after a reset joins no fetch from before it, whatever the mode or the
    /// method. The ones after the reset still share one, and the fetch from before goes on.
    #[tokio::test(flavor = "current_thread")]
    async fn a_request_after_a_reset_does_not_join_a_fetch_from_before_it() {
        for (method, streaming) in [
            (Method::GET, false),
            (Method::GET, true),
            (Method::HEAD, false),
        ] {
            let mut srv = PoolServer::start().await;
            let (fetcher, shutdown) = running_fetcher(test_config());
            let url = srv.url("/hold");
            let start = || {
                let req = FetchRequest::builder(method.clone(), url.clone())
                    .with_streaming(streaming)
                    .build();
                let fetcher = fetcher.clone();
                tokio::spawn(async move { fetcher.fetch(req).await })
            };
            let before = start();
            srv.arrived("/hold").await;
            fetcher.reset_connections().unwrap();
            let after = [start(), start()];
            srv.arrived("/hold").await;
            sharing(&fetcher, &[1, 2]).await;
            srv.release();
            for request in [before].into_iter().chain(after) {
                let result = request.await.unwrap();
                assert!(!matches!(result, FetchResult::Error(_)), "{result:?}");
            }
            assert_eq!(srv.accepted(), 2, "{method} streaming: {streaming}");
            assert!(srv.arrived.try_recv().is_err(), "a third request was sent");
            sharing(&fetcher, &[]).await;
            shutdown.cancel();
        }
    }

    /// What counts is when a request was submitted, not when the run loop takes it, nor in what
    /// order.
    #[tokio::test(flavor = "current_thread")]
    async fn a_request_queued_before_a_reset_does_not_share_with_one_after_it() {
        for (before, after) in [
            (Priority::High, Priority::Normal),
            (Priority::Normal, Priority::High),
        ] {
            let mut srv = PoolServer::start().await;
            let cfg = FetcherConfig {
                proxy: ProxyConfig::Disabled,
                ..test_config()
            };
            let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
            let url = srv.url("/hold");
            let mut results = Vec::new();
            for _ in 0..2 {
                results.push(submitted(&fetcher, &url, before).await);
            }
            fetcher.reset_connections().unwrap();
            for _ in 0..2 {
                results.push(submitted(&fetcher, &url, after).await);
            }
            let shutdown = CancellationToken::new();
            tokio::spawn(fetcher.clone().run(shutdown.clone()));
            sharing(&fetcher, &[2, 2]).await;
            srv.arrived("/hold").await;
            srv.arrived("/hold").await;
            srv.release();
            for result in results {
                assert_eq!(buffered_body(&result.await.unwrap()), b"ok");
            }
            assert!(srv.arrived.try_recv().is_err(), "a third request was sent");
            shutdown.cancel();
        }
    }

    /// The end of a fetch from before the reset leaves the one after it for others to join.
    #[tokio::test(flavor = "current_thread")]
    async fn a_fetch_from_before_a_reset_takes_only_itself_out_of_the_map() {
        let mut srv = PoolServer::start().await;
        let (fetcher, shutdown) = running_fetcher(test_config());
        let url = srv.url("/hold");
        let cancel = CancellationToken::new();
        let (reply, before) = oneshot::channel();
        let req = FetchRequest::builder(Method::GET, url.clone()).build();
        fetcher.submit(req, cancel.clone(), reply).await;
        srv.arrived("/hold").await;
        fetcher.reset_connections().unwrap();
        let first = submitted(&fetcher, &url, Priority::Normal).await;
        srv.arrived("/hold").await;

        cancel.cancel();
        assert!(matches!(
            before.await.unwrap(),
            FetchResult::Error(NetError::Cancelled(_))
        ));
        sharing(&fetcher, &[1]).await;
        let second = submitted(&fetcher, &url, Priority::Normal).await;
        sharing(&fetcher, &[2]).await;
        srv.release();
        for result in [first, second] {
            assert_eq!(buffered_body(&result.await.unwrap()), b"ok");
        }
        assert!(srv.arrived.try_recv().is_err(), "a third request was sent");
        shutdown.cancel();
    }

    /// The outcomes of fetching each `n` from `srv` in turn, as the number of headers
    /// or the error.
    async fn fetch_large_heads(
        srv: &crate::net::test_support::LargeHeadServer,
        sizes: &[usize],
    ) -> Vec<Result<usize, NetError>> {
        struct AcceptAny;
        impl crate::net::tls::TlsOverrideStore for AcceptAny {
            fn is_accepted(&self, _: &str, _: &crate::net::tls::Fingerprint) -> bool {
                true
            }
            fn accept(&self, _: &str, _: crate::net::tls::Fingerprint) {}
            fn revoke(&self, _: &str) {}
        }
        let cfg = FetcherConfig {
            dns_resolver: Some(Arc::new(Loopback(srv.addr))),
            tls_overrides: Some(Arc::new(AcceptAny)),
            proxy: ProxyConfig::Disabled,
            ..test_config()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        let mut outcomes = Vec::new();
        for n in sizes {
            let (req, _) = make_req(srv.url(*n), Priority::Normal);
            outcomes.push(match fetcher.fetch(req).await {
                FetchResult::Buffered { meta, .. } => Ok(meta.headers.len()),
                FetchResult::Error(e) => Err(e),
                other => panic!("{other:?}"),
            });
        }
        shutdown.cancel();
        outcomes
    }

    /// Whether `outcome` is the error of a response with a head over the limit.
    fn is_too_large(outcome: &Result<usize, NetError>) -> bool {
        matches!(outcome, Err(NetError::Transport(t)) if t.kind == TransportErrorKind::Request)
    }

    /// An HTTP/1.1 response has up to 5000 header lines, where hyper's own limit is 100. One
    /// with more fails, and the next request is answered.
    #[tokio::test(flavor = "current_thread")]
    async fn an_h1_response_has_up_to_5000_headers() {
        let srv = crate::net::test_support::LargeHeadServer::start(false).await;
        let got = fetch_large_heads(&srv, &[100, 101, 500, 5000, 5001, 101]).await;
        let counts: Vec<_> = got.iter().map(|r| r.as_ref().ok().copied()).collect();
        let expected = [Some(100), Some(101), Some(500), Some(5000), None, Some(101)];
        assert_eq!(counts, expected, "{got:?}");
        assert!(is_too_large(&got[4]), "{got:?}");
    }

    /// An HTTP/2 response has a header list of less than 192 KiB, where hyper's own limit is
    /// 16 KiB. One with more fails, and the next request is answered.
    #[tokio::test(flavor = "current_thread")]
    async fn an_h2_response_has_up_to_192_kib_of_headers() {
        const LIMIT: usize = 192 * 1024;
        let srv = crate::net::test_support::LargeHeadServer::start(true).await;
        let sizes = [16_383, 16_384, 100_000, LIMIT - 1, LIMIT, 4 * LIMIT, 20_000];
        let got = fetch_large_heads(&srv, &sizes).await;
        let loaded: Vec<bool> = got.iter().map(|r| r.is_ok()).collect();
        let expected = [true, true, true, true, false, false, true];
        assert_eq!(loaded, expected, "{got:?}");
        assert!(is_too_large(&got[4]), "{got:?}");
        assert!(is_too_large(&got[5]), "{got:?}");
    }
}
