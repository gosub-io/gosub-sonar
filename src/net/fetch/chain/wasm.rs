//! The redirect chain on wasm32: the browser's `fetch()` applies HSTS, CORS, its cache and its
//! proxies itself, so the items `native.rs` has for those are here and do nothing.

use super::{browser_referrer, followed_to, HopChain};
use crate::net::auth::{Credentials, ProtectionSpace};
use crate::net::cache::CacheMode;
use crate::net::clock::timer;
use crate::net::fetch::{
    blocked, ClientSlot, HopResponse, NetPolicy, PendingStore, RequestInit, Revalidation,
};
use crate::net::fetch_metadata::SecFetchSite;
use crate::net::observer::NetObserver;
use crate::net::referrer;
use crate::net::tls::TlsRecord;
use crate::net::types::{BlockReason, NetError, RequestCredentials};
use http::{HeaderMap, HeaderValue};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use url::Url;

/// What every hop of a chain is fetched with.
pub(super) struct ChainEnv<'a> {
    client: &'a ClientSlot,
    // Without the method, headers, body and revalidation: those went into the `HopChain`.
    pub(super) init: &'a RequestInit,
    pub(super) cancel: &'a CancellationToken,
    pub(super) observer: &'a Arc<dyn NetObserver + Send + Sync>,
    pub(super) policy: &'a NetPolicy,
}

impl<'a> ChainEnv<'a> {
    /// The env for a chain; `resumed` says whether it is a background revalidation.
    pub(super) fn new(
        client: &'a ClientSlot,
        init: &'a RequestInit,
        cancel: &'a CancellationToken,
        observer: &'a Arc<dyn NetObserver + Send + Sync>,
        policy: &'a NetPolicy,
        _resumed: bool,
    ) -> Self {
        ChainEnv {
            client,
            init,
            cancel,
            observer,
            policy,
        }
    }

    /// The client to send through, read at each send. The browser owns the connections.
    pub(super) fn client(
        &self,
        partition: &str,
        credentials: bool,
    ) -> Result<reqwest::Client, NetError> {
        self.client.current(partition, credentials)
    }

    /// The browser says nothing of its TLS connections.
    pub(super) fn tls_record(
        &self,
        _resp: &reqwest::Response,
        _url: &Url,
    ) -> Option<Arc<TlsRecord>> {
        None
    }

    /// Nor of one that a request failed on.
    pub(super) fn failed_tls_record(
        &self,
        _err: &reqwest::Error,
        _url: &Url,
    ) -> Option<Arc<TlsRecord>> {
        None
    }
}

/// What the stages before a hop's send worked out for it.
pub(super) struct HopPlan {
    pub(super) attach_credentials: bool,
    // Credentials for the first send; taken by it.
    pub(super) upfront: Option<(ProtectionSpace, Credentials)>,
}

/// The response a hop got.
pub(super) struct HopExchange {
    pub(super) response: HopResponse,
    pub(super) request_deadline: Option<timer::Instant>,
}

impl HopExchange {
    pub(super) fn new(
        response: HopResponse,
        _timing: Timing,
        _authorization: Option<http::HeaderValue>,
    ) -> Self {
        HopExchange {
            response,
            request_deadline: None,
        }
    }
}

/// When a send was made: only the cache asks, and there is none here.
pub(super) struct Timing;

impl Timing {
    pub(super) fn requested(_init: &RequestInit) -> Self {
        Timing
    }

    pub(super) fn received(&mut self) {}
}

impl HopChain {
    pub(super) fn revalidation_start(&self, _env: &ChainEnv<'_>) -> Option<Revalidation> {
        None
    }

    pub(super) fn apply_hsts(&mut self, _env: &ChainEnv<'_>) {}

    pub(super) fn enter_network_partition(&mut self, _env: &ChainEnv<'_>) {}

    pub(super) async fn check_ip_literal(&self, _env: &ChainEnv<'_>) -> Result<(), NetError> {
        Ok(())
    }

    pub(super) async fn preflight(
        &self,
        _env: &ChainEnv<'_>,
        _hop_site: SecFetchSite,
    ) -> Result<Option<Infallible>, NetError> {
        Ok(None)
    }

    pub(super) fn plan(
        &self,
        env: &ChainEnv<'_>,
        attach_credentials: bool,
        upfront: Option<(ProtectionSpace, Credentials)>,
        _preflight: Option<Infallible>,
        _revalidation: Option<Revalidation>,
    ) -> Result<HopPlan, NetError> {
        // The browser takes `only-if-cached` from a `same-origin` request only, a mode reqwest
        // cannot ask for, and throws otherwise. Its cache cannot be asked first.
        if env.init.cache_mode == CacheMode::OnlyIfCached {
            return Err(blocked(
                env.observer,
                self.url.clone(),
                BlockReason::NotCached,
            ));
        }
        Ok(HopPlan {
            attach_credentials,
            upfront,
        })
    }

    pub(super) fn reauthorized(
        &self,
        _env: &ChainEnv<'_>,
        _plan: &mut HopPlan,
        _authorization: Option<&HeaderValue>,
    ) {
    }

    pub(super) fn cookies_changed(
        &self,
        _env: &ChainEnv<'_>,
        _plan: &mut HopPlan,
        _authorization: Option<&HeaderValue>,
    ) {
    }

    /// The browser follows redirects without showing them, so a response can be another URL's.
    /// That URL is checked once the response is in, and the response withheld when the policy
    /// refuses it: the request has been made by then. The hops between are never seen, and a
    /// detour through another origin back to the first one goes unnoticed.
    pub(super) fn followed(
        &mut self,
        env: &ChainEnv<'_>,
        hop: &HopResponse,
    ) -> Result<(), NetError> {
        let HopResponse::Network(resp) = hop else {
            return Ok(());
        };
        let Some(to) = followed_to(&self.url, resp.url()) else {
            return Ok(());
        };
        if !(env.policy.transport.url_allowed)(&to) {
            return Err(blocked(env.observer, to, BlockReason::UrlPolicy));
        }
        self.fragment_from_redirect |= resp.url().fragment().is_some();
        self.url_list.push(std::mem::replace(&mut self.url, to));
        self.redirects += 1;
        self.enter_cors_regime(env)
    }

    /// What the browser applies when told: the credentials mode, its cache and the referrer.
    /// `Referer` is a header the browser drops, so it gets the source and the policy and works
    /// out the value for each hop itself.
    pub(super) fn fetch_init(
        &self,
        env: &ChainEnv<'_>,
        req_builder: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        let req_builder = match env.init.credentials {
            RequestCredentials::Omit => req_builder.fetch_credentials_omit(),
            RequestCredentials::SameOrigin => req_builder.fetch_credentials_same_origin(),
            RequestCredentials::Include => req_builder.fetch_credentials_include(),
        };
        let req_builder = match env.init.cache_mode {
            CacheMode::Default => req_builder.fetch_cache_default(),
            CacheMode::NoStore => req_builder.fetch_cache_no_store(),
            CacheMode::Reload => req_builder.fetch_cache_reload(),
            CacheMode::NoCache => req_builder.fetch_cache_no_cache(),
            CacheMode::ForceCache => req_builder.fetch_cache_force_cache(),
            // Refused in `plan`.
            CacheMode::OnlyIfCached => req_builder,
        };
        // An empty referrer is none; left unset, the browser would send the page's URL.
        let source = env.init.referrer.as_ref().and_then(referrer::strip);
        let source = browser_referrer(source, page_origin().as_deref());
        req_builder
            .fetch_referrer(source.as_ref().map_or("", Url::as_str))
            .fetch_referrer_policy(self.referrer_policy.as_str())
    }

    /// No cache on wasm32, so every hop goes out as it is.
    pub(super) async fn exchange(
        &mut self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
    ) -> Result<HopExchange, NetError> {
        self.send(env, plan).await
    }

    pub(super) fn revalidated(
        &self,
        _env: &ChainEnv<'_>,
        _plan: &mut HopPlan,
        _resp: &reqwest::Response,
        _timing: &Timing,
        _authorization: Option<&HeaderValue>,
    ) -> Result<Option<ControlFlow<HopResponse>>, NetError> {
        Ok(None)
    }

    pub(super) fn challenge_proxy(&self, _env: &ChainEnv<'_>) -> Option<Url> {
        None
    }

    pub(super) fn drop_old_proxy_authorization(&mut self, _env: &ChainEnv<'_>) {}

    pub(super) fn add_send_headers(
        &self,
        _env: &ChainEnv<'_>,
        _plan: &HopPlan,
        _hop_headers: &mut HeaderMap,
    ) {
    }

    pub(super) fn order_headers(
        &self,
        _env: &ChainEnv<'_>,
        request: reqwest::Request,
    ) -> reqwest::Request {
        request
    }

    pub(super) fn check_response(
        &self,
        _env: &ChainEnv<'_>,
        _plan: &mut HopPlan,
        _resp: &reqwest::Response,
    ) -> Result<(), NetError> {
        Ok(())
    }

    pub(super) fn check_cors(
        &self,
        _env: &ChainEnv<'_>,
        _plan: &mut HopPlan,
        _headers: &HeaderMap,
    ) -> Result<(), NetError> {
        Ok(())
    }

    pub(super) fn invalidate_cache(
        &self,
        _env: &ChainEnv<'_>,
        _hop: &HopResponse,
        _plan: &HopPlan,
    ) {
    }

    pub(super) fn pending_store(
        &self,
        _env: &ChainEnv<'_>,
        _plan: &HopPlan,
        _exchange: &HopExchange,
        _peer_addr: Option<SocketAddr>,
        _tls: Option<Arc<TlsRecord>>,
    ) -> Option<PendingStore> {
        None
    }
}

pub(super) fn client_deadline(
    _env: &ChainEnv<'_>,
    req_builder: reqwest::RequestBuilder,
) -> reqwest::RequestBuilder {
    req_builder
}

/// reqwest's wasm Response has no version().
pub(super) fn report_protocol(_env: &ChainEnv<'_>, _resp: &reqwest::Response) {}

/// reqwest's wasm Response has neither version() nor remote_addr().
pub(super) fn report_connection(_env: &ChainEnv<'_>, _url: &Url, _resp: &reqwest::Response) {}

/// The origin of the page or worker this runs in, from `self.location.origin`.
fn page_origin() -> Option<String> {
    let location = js_sys::Reflect::get(&js_sys::global(), &"location".into()).ok()?;
    js_sys::Reflect::get(&location, &"origin".into())
        .ok()?
        .as_string()
}
