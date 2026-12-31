//! The fetcher's native side: the clients it sends through, the proxies they route by, the HSTS
//! upgrade before a request is keyed, and the background revalidations it queues. On wasm32 the
//! browser's `fetch()` does all of this itself, and `wasm.rs` stands in with the same items.

use super::{Fetcher, FetcherConfig};
use crate::net::fetch::{ClientSet, ClientSlot, NetPolicy, Revalidation, StoredVariant};
use crate::net::fetcher_context::{CookieHop, FetcherContext};
use crate::net::hsts;
use crate::net::proxy::{ProxyConfig, ProxyRoutes};
use crate::net::tls::capture::{TlsRecordLayer, TlsRecords};
use crate::net::tls::{self, HostsLetThrough};
use crate::net::types::{FetchRequest, Priority};
use crate::net::utils::{MAX_H1_HEADERS, MAX_H2_HEADER_LIST};
use parking_lot::Mutex;
use rustls::client::danger::ServerCertVerifier;
use std::sync::{Arc, Weak};
use tokio::sync::{oneshot, Notify};
use tokio_util::sync::CancellationToken;
use url::Url;

pub(super) use tokio::spawn;

/// What the clients record that a request's policy reads, for as long as the fetcher lives, and
/// where a request's policy leaves the background revalidations it starts.
#[derive(Default)]
pub(super) struct ClientsBuilt {
    /// The TLS handshakes of the clients' connections; see [`client_slot`].
    tls_records: Arc<TlsRecords>,
    /// The hosts let through on an override. Here rather than with the clients: a response of a
    /// client before a reset is checked against it too.
    hosts_let_through: Arc<HostsLetThrough>,
    /// Background revalidations on their way to the run loop.
    revalidations: Revalidations,
}

/// Most background revalidations waiting or running at once in one fetcher.
const MAX_REVALIDATIONS: usize = 16;

/// The background revalidations of stale responses that requests were answered with (see
/// [`cache`](mod@crate::net::cache)), handed from a request's policy to the run loop, which
/// queues them as requests of the fetcher's own.
#[derive(Default)]
struct Revalidations {
    /// Started and not yet queued.
    started: std::sync::Mutex<Vec<FetchRequest>>,
    /// Wakes the run loop for a revalidation started while it waits.
    ready: Notify,
    /// The stored responses under revalidation. The request that does it has the `Arc`, so
    /// one is off the list once that request is gone, however it ended.
    under_way: std::sync::Mutex<Vec<Weak<StoredVariant>>>,
}

impl Revalidations {
    /// Whether `from` may start: not while its stored response is being revalidated already,
    /// nor with [`MAX_REVALIDATIONS`] under way. The next stale answer asks again.
    fn admit(&self, from: &Revalidation) -> bool {
        let Some(ref stored) = from.stored else {
            return false;
        };
        let mut under_way = self.under_way.lock().unwrap_or_else(|e| e.into_inner());
        under_way.retain(|other| other.strong_count() > 0);
        if under_way.len() >= MAX_REVALIDATIONS
            || under_way
                .iter()
                .filter_map(Weak::upgrade)
                .any(|other| other == *stored)
        {
            return false;
        }
        under_way.push(Arc::downgrade(stored));
        true
    }
}

impl Fetcher {
    /// Queue the background revalidations requests have started since the last look. Nobody
    /// waits for their result: what they bring back goes to the cache.
    pub(super) async fn queue_revalidations(&self) {
        let started = std::mem::take(
            &mut *self
                .built
                .revalidations
                .started
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        for req in started {
            let (reply, _) = oneshot::channel();
            self.submit(req, CancellationToken::new(), reply).await;
        }
    }

    /// Waits until a request is submitted, a background revalidation is queued, or `shutdown`.
    pub(super) async fn wait_for_work(&self, shutdown: &CancellationToken) {
        tokio::select! {
            _ = self.wake.notified() => {},
            _ = self.built.revalidations.ready.notified() => {},
            _ = shutdown.cancelled() => {},
        }
    }

    /// `url` upgraded to `https`, when HSTS knows its host.
    pub(super) fn hsts_upgrade(&self, url: &Url) -> Option<Url> {
        let store = self.cfg.hsts.as_ref()?;
        hsts::should_upgrade(store.as_ref(), url, time::OffsetDateTime::now_utc())
            .then(|| hsts::upgrade(url))
    }
}

/// Whether a streamed fetch gets a deadline for its response headers alone.
pub(super) const HEADERS_DEADLINE: bool = true;

/// The slot of a new fetcher with `cfg`, with the proxies as they are set now.
pub(super) fn client_slot(
    cfg: &FetcherConfig,
    ctx: &Arc<dyn FetcherContext>,
    built: &Arc<ClientsBuilt>,
) -> anyhow::Result<ClientSlot> {
    let routes = Arc::new(ProxyRoutes::resolve(&cfg.proxy)?);
    let clients = client_set(cfg, ctx, built, routes)?;
    Ok(ClientSlot::new(clients).with_tls_records(built.tls_records.clone()))
}

/// The clients to replace those in `slot` with at a reset: they go by the same proxies.
pub(super) fn reset_clients(
    cfg: &FetcherConfig,
    ctx: &Arc<dyn FetcherContext>,
    built: &Arc<ClientsBuilt>,
    slot: &ClientSlot,
) -> anyhow::Result<ClientSet> {
    client_set(cfg, ctx, built, slot.routes())
}

/// The clients to replace those in `slot` with once the system's proxy settings have changed.
/// `None` when the fetcher does not go by them.
pub(super) fn reloaded_clients(
    cfg: &FetcherConfig,
    slot: &ClientSlot,
) -> anyhow::Result<Option<ClientSet>> {
    match cfg.proxy {
        ProxyConfig::System => slot
            .set_with_routes(ProxyRoutes::resolve(&cfg.proxy)?)
            .map(Some),
        ProxyConfig::Disabled | ProxyConfig::Rules(_) => Ok(None),
    }
}

/// Clients for `cfg` that go by `routes`. They share one verifier, which holds the platform's trust
/// store as read now: reading it is the slow part, and the rest is cheap enough to do at a send.
fn client_set(
    cfg: &FetcherConfig,
    ctx: &Arc<dyn FetcherContext>,
    built: &Arc<ClientsBuilt>,
    routes: Arc<ProxyRoutes>,
) -> anyhow::Result<ClientSet> {
    let verifier = tls::server_verifier(
        cfg.tls_overrides.clone(),
        built.hosts_let_through.clone(),
        ctx.clone(),
        cfg.hsts.clone(),
    )?;
    // So that what is wrong with `cfg` fails here, not at the first send.
    build_client(cfg, verifier.clone(), built, &routes)?;
    let idle_timeout = cfg.pool_idle_timeout;
    let (cfg, built) = (cfg.clone(), built.clone());
    Ok(ClientSet::new(
        Arc::new(move |routes| build_client(&cfg, verifier.clone(), &built, routes)),
        routes,
        idle_timeout,
    ))
}

/// Build a reqwest client from `FetcherConfig`, with a rustls config of its own around `verifier`:
/// the config holds what is remembered of the servers connected to.
///
/// The client decodes no response bodies and adds no `Accept-Encoding`: both are the fetch's,
/// in `get_with_redirects` and [`decode`](crate::net::decode).
fn build_client(
    cfg: &FetcherConfig,
    verifier: Arc<dyn ServerCertVerifier>,
    built: &ClientsBuilt,
    routes: &ProxyRoutes,
) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        // `get_with_redirects` follows redirects itself so that the per-hop mixed content
        // check, HSTS upgrade, SSRF/URL policy, cookie jar, cross-origin header stripping,
        // and `NetEvent::Redirected` all apply at every hop. reqwest's own redirect following
        // must stay disabled or it swallows each 3xx internally and none of that runs — see
        // `fetcher_url_policy_is_applied_to_redirect_targets`.
        .redirect(reqwest::redirect::Policy::none())
        .connection_verbose(false)
        .http2_adaptive_window(true)
        .http1_max_headers(MAX_H1_HEADERS)
        .http2_max_header_list_size(MAX_H2_HEADER_LIST)
        .connect_timeout(cfg.connect_timeout)
        .timeout(cfg.req_timeout)
        .pool_max_idle_per_host(cfg.pool_max_idle_per_host)
        .pool_idle_timeout(cfg.pool_idle_timeout)
        .tcp_keepalive(cfg.tcp_keepalive)
        // Bodies are decoded by `net::decode`, never by the client. Off explicitly too: a
        // crate that enables reqwest's decompression features would turn it on by default.
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd();
    // The rustls config is ours, for the verifier in it: it records each handshake, and lets
    // through what the override store accepts.
    b = b
        .tls_backend_preconfigured(tls::client_config(verifier)?)
        .connector_layer(TlsRecordLayer::new(built.tls_records.clone()));
    if cfg.tls_overrides.is_some() {
        // Responses carry their peer certificate, for the HSTS and cache checks.
        b = b.tls_info(true);
    }
    if let Some(ref ua) = cfg.user_agent {
        // As bytes: from a string it takes ASCII only.
        b = b.user_agent(ua.as_bytes());
    }
    // Always installed, the system's resolver when none is configured, so that
    // `localhost` is answered with loopback rather than looked up.
    let resolver = cfg
        .dns_resolver
        .clone()
        .unwrap_or_else(|| Arc::new(crate::net::dns::SystemResolver));
    b = b.dns_resolver(Arc::new(crate::net::dns::ReqwestResolver(resolver)));
    // Observation only - forwards the request and returns the connector's own result
    // unchanged - so it is installed for every client rather than gated on config.
    b = b.connector_layer(crate::net::connect_timing::ConnectTimingLayer);
    b = routes.apply(b)?;
    Ok(b.build()?)
}

/// The network partition of the first hop of `req`, which it is coalesced and gets its slots in.
pub(super) fn network_partition(ctx: &Arc<dyn FetcherContext>, req: &FetchRequest) -> String {
    let url_list = match req.background_revalidation {
        Some(ref from) => &from.url_list[..],
        None => &[],
    };
    ctx.network_partition(
        req.reference,
        &CookieHop::new(&req.url, &req.method, url_list),
    )
}

/// `policy` with the network partition hook, and the proxy, DNS, HSTS, TLS override and cache
/// hooks the fetcher's config sets. `partition` is kept at that of the hop under way. The proxy
/// hooks answer for the client the request took from `client` last.
pub(super) fn native_policy(
    policy: NetPolicy,
    req: &FetchRequest,
    cfg: &FetcherConfig,
    ctx: &Arc<dyn FetcherContext>,
    built: &Arc<ClientsBuilt>,
    client: &ClientSlot,
    partition: Arc<Mutex<String>>,
) -> NetPolicy {
    let (ctx, reference) = (ctx.clone(), req.reference);
    // Same reason as the user agent: the client would attach `Proxy-Authorization` itself,
    // while executing the request, and an observer would never see the header its own
    // configuration put there.
    let authorization = client.clone();
    let proxy_for = client.clone();
    let proxied = client.clone();
    let policy = policy
        .with_network_partition(Box::new(move |hop| {
            let name = ctx.network_partition(reference, hop);
            partition.lock().clone_from(&name);
            name
        }))
        .with_proxy_authorization(Box::new(move |url| {
            authorization.sent_by().proxy_authorization(url)
        }))
        .with_proxy_for(Box::new(move |url| proxy_for.sent_by().http_proxy(url)))
        .with_proxied(Box::new(move |url| {
            proxied.sent_by().routes_through_proxy(url)
        }))
        .with_dns_resolver(cfg.dns_resolver.clone())
        .with_hsts(cfg.hsts.clone())
        .with_tls_overrides(cfg.tls_overrides.clone())
        .with_hosts_let_through(built.hosts_let_through.clone())
        .with_cache(cfg.cache.clone());
    let policy = match cfg.cache {
        Some(_) => policy.with_background_revalidation(revalidate_later(req, built)),
        None => policy,
    };
    match cfg.cors_preflight_cache.clone() {
        Some(cache) => policy.with_cors_preflight_cache(cache),
        None => policy,
    }
}

/// What starts the background revalidation of a stale response `req` was answered with: a
/// request of the fetcher's own, `req` again (Fetch: a clone of the request) from the hop that
/// was answered, as its redirect chain had left it, in
/// [`CacheMode::NoCache`](crate::net::cache::CacheMode::NoCache) and at [`Priority::Low`],
/// queued by the run loop. It reports to an observer of its own, under a request id of its
/// own, and the stored response it brings back answers the requests after it. Not every stale
/// answer gets one; see [`Revalidations::admit`].
fn revalidate_later(
    req: &FetchRequest,
    built: &Arc<ClientsBuilt>,
) -> crate::net::fetch::BackgroundRevalidationFn {
    let req = req.clone();
    let built = built.clone();
    Box::new(move |from| {
        let revalidations = &built.revalidations;
        if !revalidations.admit(&from) {
            return;
        }
        let mut revalidation = req.clone();
        revalidation.req_id = crate::types::RequestId::new();
        revalidation.url = from.url().clone();
        revalidation.before_hsts = from.before_hsts.clone();
        revalidation.method = from.method().clone();
        revalidation.headers = from.headers().clone();
        // A redirect to `GET` took the body; a hop that is answered from the cache has none.
        revalidation.body = None;
        revalidation.cache_mode = crate::net::cache::CacheMode::NoCache;
        revalidation.background_revalidation = Some(from);
        revalidation.priority = Priority::Low;
        // Read to its end, so the cache gets the whole response.
        revalidation.streaming = false;
        revalidations
            .started
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(revalidation);
        revalidations.ready.notify_one();
    })
}
