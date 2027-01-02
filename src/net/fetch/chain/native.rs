//! The redirect chain's native side: HSTS, the resolver check of IP literals, CORS preflights
//! and checks, the HTTP cache and proxies. On wasm32 the browser's `fetch()` does all of this
//! itself, and `wasm.rs` stands in with the same items doing nothing.

use super::{reported_headers, HopChain};
use crate::net::auth::{self, AuthTarget, Credentials, ProtectionSpace};
use crate::net::cache::{
    self, CacheDecision, CacheEntry, CacheKey, CacheMode, CacheOutcome, HttpCache,
};
use crate::net::cors::{self, PreflightKey, ResponseTainting};
use crate::net::events::NetEvent;
use crate::net::fetch::platform::{
    connection_peer, ends_with_connection, ip_literal, order_hop_headers, over_accepted_override,
    without_forbidden, PreflightGrant, NO_CLIENT_DEADLINE,
};
use crate::net::fetch::{
    blocked, modified, origin_peer, report_set_cookie, send_error, AuthSlot, ClientSlot,
    HopResponse, NetPolicy, PendingStore, RequestInit, Revalidation, StoredVariant,
};
use crate::net::fetch_metadata::{self, RequestDestination, RequestMode, SecFetchSite};
use crate::net::fetcher_context::CookieHop;
use crate::net::hsts;
use crate::net::observer::NetObserver;
use crate::net::tls::TlsRecord;
use crate::net::transport::{DnsFailureKind, FailedName, TransportError};
use crate::net::types::{BlockReason, NetError, RequestChange, RequestCredentials, UpgradeReason};
use crate::net::utils::short_hash;
use http::{header, HeaderMap, Method};
use std::borrow::Cow;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Instant;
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
    // The credentialed CORS rules key on the request's credentials *mode*, not on whether
    // cookies were actually attached on a given hop. Only the native checks consult it — on
    // wasm32 the browser enforces the credentialed rules itself.
    credentials_include: bool,
    // Whether a hop may be answered stale and revalidated behind it: only for a request with a
    // client (Fetch, HTTP-network-or-cache fetch), one with an origin here, and only with
    // something to revalidate it.
    background: bool,
    // The chain is a background revalidation.
    resumed: bool,
}

impl<'a> ChainEnv<'a> {
    /// The env for a chain; `resumed` says whether it is a background revalidation.
    pub(super) fn new(
        client: &'a ClientSlot,
        init: &'a RequestInit,
        cancel: &'a CancellationToken,
        observer: &'a Arc<dyn NetObserver + Send + Sync>,
        policy: &'a NetPolicy,
        resumed: bool,
    ) -> Self {
        ChainEnv {
            client,
            init,
            cancel,
            observer,
            policy,
            credentials_include: init.credentials == RequestCredentials::Include,
            background: init.origin.is_some()
                && policy.cache.store.is_some()
                && policy.cache.revalidate_in_background.is_some(),
            resumed,
        }
    }

    /// The client to send a hop of `partition` through, asked for at each send: after a reset
    /// between two hops of a chain, the second goes out on a new client. The policy's proxy hooks
    /// answer for the client given last.
    ///
    /// Fetch keeps the connections of requests with and without credentials apart (section 2.6).
    /// `credentials` is whether this send carries them, not the request's mode.
    pub(super) fn client(
        &self,
        partition: &str,
        credentials: bool,
    ) -> Result<reqwest::Client, NetError> {
        self.client.current(partition, credentials)
    }

    /// The TLS handshake behind `resp`, the answer to `url`.
    pub(super) fn tls_record(&self, resp: &reqwest::Response, url: &Url) -> Option<Arc<TlsRecord>> {
        self.client.tls_record(resp, url)
    }

    /// The TLS handshake of the connection the request to `url` failed on with `err`. For `http`
    /// it is that of an `https` proxy.
    pub(super) fn failed_tls_record(
        &self,
        err: &reqwest::Error,
        url: &Url,
    ) -> Option<Arc<TlsRecord>> {
        let proxy;
        let server = if url.scheme() == "https" {
            url
        } else {
            proxy = self.policy.proxy.proxy_for.as_ref()?(url)?;
            if proxy.scheme() != "https" {
                return None;
            }
            &proxy
        };
        self.client.failed_tls_record(err, server)
    }
}

/// What the stages before a hop's send worked out for it.
pub(super) struct HopPlan {
    pub(super) attach_credentials: bool,
    // Credentials for the first send; taken by it.
    pub(super) upfront: Option<(ProtectionSpace, Credentials)>,
    // The cache partition this hop reads and writes; see `cache_partition`.
    partition: String,
    cache: CacheLookup,
    preflight: Option<PreflightGrant>,
    // Where a background revalidation of this hop would start, if it may have one.
    revalidation: Option<Revalidation>,
}

/// The response a hop got, and when it was asked for and received, for the age of a cache entry
/// made from it (RFC 9111 §4.2.3).
pub(super) struct HopExchange {
    pub(super) response: HopResponse,
    requested_at: time::OffsetDateTime,
    received_at: time::OffsetDateTime,
    // The `Authorization` the send added, for `Vary` to record.
    authorization: Option<header::HeaderValue>,
    /// When the request timeout ends the body, if it covers that.
    pub(super) request_deadline: Option<tokio::time::Instant>,
}

impl HopExchange {
    pub(super) fn new(
        response: HopResponse,
        timing: Timing,
        authorization: Option<header::HeaderValue>,
    ) -> Self {
        HopExchange {
            response,
            requested_at: timing.requested_at,
            received_at: timing.received_at,
            authorization,
            request_deadline: timing.request_deadline,
        }
    }
}

/// When one send of a hop was asked for and its response received.
pub(super) struct Timing {
    requested_at: time::OffsetDateTime,
    received_at: time::OffsetDateTime,
    request_deadline: Option<tokio::time::Instant>,
}

impl Timing {
    /// The send is asked for now.
    pub(super) fn requested(init: &RequestInit) -> Self {
        let now = time::OffsetDateTime::now_utc();
        Timing {
            requested_at: now,
            received_at: now,
            // With a deadline for the headers there is none for the body.
            request_deadline: init
                .timeout
                .filter(|_| init.headers_timeout.is_none())
                .and_then(|timeout| tokio::time::Instant::now().checked_add(timeout)),
        }
    }

    /// Its response is received now.
    pub(super) fn received(&mut self) {
        self.received_at = time::OffsetDateTime::now_utc();
    }
}

/// The cache partition of a hop. One that may carry a jar's cookies is cached for that jar
/// alone, and one that carries `Authorization` or the caller's own `Cookie` for those values
/// alone. Only a hop with none of these uses the empty partition. `authorization` is the value
/// the send adds, if any. `Proxy-Authorization` is left out: it answers the proxy, not the
/// origin.
fn cache_partition(
    policy: &NetPolicy,
    headers: &HeaderMap,
    attach_credentials: bool,
    cookie_from_jar: bool,
    authorization: Option<&header::HeaderValue>,
) -> String {
    let jar = match policy.cookies.cache_partition.as_str() {
        _ if !attach_credentials => "",
        // The key of a jar may be empty, but its cookies do not go in the empty partition.
        "" if cookie_from_jar => "jar:",
        // Keeps a jar that is called that out of it.
        key if key.starts_with("jar:") => &format!("jar:{key}"),
        key => key,
    };
    let mut buf = Vec::new();
    let mut add = |name: header::HeaderName, value: &header::HeaderValue| {
        buf.extend_from_slice(name.as_str().as_bytes());
        buf.push(b':');
        buf.extend_from_slice(value.as_bytes());
        buf.push(b'\n');
    };
    match authorization {
        Some(value) => add(header::AUTHORIZATION, value),
        None => {
            for value in headers.get_all(header::AUTHORIZATION) {
                add(header::AUTHORIZATION, value);
            }
        }
    }
    // The jar's cookies are left out: they change all the time, and `jar` covers them.
    if !cookie_from_jar {
        for value in headers.get_all(header::COOKIE) {
            add(header::COOKIE, value);
        }
    }
    if buf.is_empty() {
        jar.to_string()
    } else {
        let hash = short_hash(&buf);
        let separator = if jar.is_empty() { "" } else { " " };
        format!("{jar}{separator}credentials:{hash:x}")
    }
}

/// What the cache makes of a hop before it is sent.
struct CacheLookup {
    // A stored response that answers the hop without a request.
    hit: Option<Arc<CacheEntry>>,
    // `hit` is stale, and revalidated behind the hop.
    stale: bool,
    // The entry the conditional headers revalidate.
    revalidating: Option<Arc<CacheEntry>>,
    conditional: HeaderMap,
    // The mode as Fetch handles it: a caller's own condition turns `Default` into `NoStore`.
    mode: CacheMode,
}

impl HopChain {
    /// Settles the network partition of the hop, on the URL it goes to. Asked per hop: a
    /// navigation's changes when it is redirected to another site.
    pub(super) fn enter_network_partition(&mut self, env: &ChainEnv<'_>) {
        if let Some(ref partition_of) = env.policy.transport.network_partition {
            self.network_partition =
                partition_of(&CookieHop::new(&self.url, &self.method, &self.url_list));
        }
    }

    /// Where a background revalidation of this hop would start: the chain as it stands before
    /// the hop does anything.
    fn revalidation(&self) -> Revalidation {
        Revalidation {
            url: self.url.clone(),
            before_hsts: self.before_hsts.clone(),
            method: self.method.clone(),
            headers: without_forbidden(&self.headers),
            url_list: self.url_list.clone(),
            referrer: self.referrer.clone(),
            referrer_policy: self.referrer_policy,
            site: self.site,
            origin_tainted: self.origin_tainted,
            tainting: self.tainting,
            redirects: self.redirects,
            form_submission: self.form_submission,
            stored: None,
        }
    }

    /// Where a background revalidation of this hop would start, if the chain allows one.
    pub(super) fn revalidation_start(&self, env: &ChainEnv<'_>) -> Option<Revalidation> {
        env.background.then(|| self.revalidation())
    }

    /// The HSTS upgrade of the hop's URL.
    pub(super) fn apply_hsts(&mut self, env: &ChainEnv<'_>) {
        if let Some(ref store) = env.policy.transport.hsts {
            if hsts::should_upgrade(store.as_ref(), &self.url, time::OffsetDateTime::now_utc()) {
                let upgraded = hsts::upgrade(&self.url);
                env.observer.on_event(NetEvent::SecurityUpgraded {
                    from: self.url.clone(),
                    to: upgraded.clone(),
                    reason: UpgradeReason::Hsts,
                });
                self.url = upgraded;
            }
        }
    }

    /// The client connects to an IP literal without asking the resolver, so a policy in it
    /// would never see e.g. 169.254.169.254. Ask it here with the literal as the name; an Err
    /// refuses the hop like a refused name would, as `Blocked` when the policy refused it. The
    /// returned addresses are unused.
    pub(super) async fn check_ip_literal(&self, env: &ChainEnv<'_>) -> Result<(), NetError> {
        let (Some(resolver), Some(literal)) = (
            env.policy.transport.dns_resolver.as_ref(),
            ip_literal(&self.url),
        ) else {
            return Ok(());
        };
        let refused = tokio::select! {
            _ = env.cancel.cancelled() => {
                let reason = super::super::cancel_reason();
                env.observer.on_event(NetEvent::Cancelled { url: self.url.clone(), reason });
                return Err(NetError::Cancelled(reason.into()));
            }
            r = resolver.lookup(&literal) => r.err(),
        };
        match refused {
            Some(failure) if failure.kind == DnsFailureKind::Refused => Err(blocked(
                env.observer,
                self.url.clone(),
                BlockReason::DnsPolicy,
            )),
            Some(failure) => {
                let mut err = TransportError::new(
                    crate::net::transport::TransportErrorKind::Connect,
                    failure.to_string(),
                );
                err.dns = Some(failure.kind);
                err.dns_name = Some(FailedName::Host(literal));
                err.dns_waits_for = failure.waits_for;
                Err(NetError::Transport(err))
            }
            None => Ok(()),
        }
    }

    /// CORS preflight (Fetch §4.9): a cross-origin cors-mode request whose method or headers
    /// markup could not produce must be approved by the server before it is sent. Running this
    /// per hop is what modern browsers do after a redirect moves the target — the grant is per
    /// (jar, network partition, origin, URL), so a new URL needs its own, usually served from the
    /// cache. The OPTIONS goes out credential-less and never follows redirects (the client has
    /// redirects disabled; a 3xx fails the ok-status test).
    ///
    /// Native-only: on wasm32 the browser preflights itself and does not surface the
    /// `Access-Control-*` response headers this validation would need.
    pub(super) async fn preflight(
        &self,
        env: &ChainEnv<'_>,
        hop_site: SecFetchSite,
    ) -> Result<Option<PreflightGrant>, NetError> {
        if env.init.mode != RequestMode::Cors || self.tainting != ResponseTainting::Cors {
            return Ok(None);
        }
        let Some(ref o) = env.init.origin else {
            return Ok(None);
        };
        let unsafe_names = cors::unsafe_request_header_names(&self.headers);
        if cors::is_cors_safelisted_method(&self.method) && unsafe_names.is_empty() {
            return Ok(None);
        }
        let credentials_include = env.credentials_include;
        let serialized = cors::serialize_origin(o, self.origin_tainted);
        let key = PreflightKey::new(&serialized, &self.url, credentials_include)
            .in_partition(&env.policy.cookies.cache_partition)
            .in_network_partition(&self.network_partition);
        let now = time::OffsetDateTime::now_utc();
        // A grant made with credentials also covers the request without them
        // (Fetch, "method cache entry match"). It is judged by the credentialed
        // rules it was made under, where a `*` is a literal, not a wildcard.
        let granted = env
            .policy
            .cache
            .cors_preflight
            .as_ref()
            .is_some_and(|cache| {
                let fits = |key: &PreflightKey| {
                    cache.get(key, now).is_some_and(|allows| {
                        allows
                            .permits(&self.method, &unsafe_names, key.credentials)
                            .is_ok()
                    })
                };
                let credentialed = || PreflightKey {
                    credentials: true,
                    ..key.clone()
                };
                fits(&key) || (!credentials_include && fits(&credentialed()))
            });
        if !granted {
            let mut pf_headers = cors::preflight_request_headers(&self.method, &unsafe_names);
            if let Ok(v) = serialized.parse() {
                pf_headers.insert(header::ORIGIN, v);
            }
            // The preflight has the request's referrer (Fetch §4.8 step 1), as this
            // hop computed it above.
            if let Some(referer) = self.headers.get(header::REFERER) {
                pf_headers.insert(header::REFERER, referer.clone());
            }
            fetch_metadata::apply_sec_fetch_headers(
                &mut pf_headers,
                &self.url,
                env.init.destination,
                env.init.mode,
                hop_site,
                false,
            );
            env.observer.on_event(NetEvent::CorsPreflight {
                url: self.url.clone(),
            });
            let pf_started = Instant::now();
            let pf_resp = self.send_preflight(env, pf_headers).await?;
            // Reported before validation: a preflight the server answered cost
            // this round-trip whether or not the answer turns out to permit the
            // request. A rejection is separately reported as `Blocked`.
            env.observer.on_event(NetEvent::CorsPreflightDone {
                url: self.url.clone(),
                elapsed: pf_started.elapsed(),
            });
            let allows = cors::validate_preflight_response(
                pf_resp.status().as_u16(),
                pf_resp.headers(),
                o,
                self.origin_tainted,
                credentials_include,
            )
            .and_then(|allows| {
                allows
                    .permits(&self.method, &unsafe_names, credentials_include)
                    .map(|()| allows)
            })
            .map_err(|e| blocked(env.observer, self.url.clone(), BlockReason::Cors(e)))?;
            if let Some(cache) = env.policy.cache.cors_preflight.as_ref() {
                if key.is_cacheable() {
                    let allows = allows.for_cache(&self.method, &unsafe_names);
                    cache.put(key.clone(), allows, now);
                }
            }
        }
        Ok(env
            .policy
            .cache
            .cors_preflight
            .as_ref()
            .map(|cache| PreflightGrant {
                cache: cache.clone(),
                key,
                kept: false,
            }))
    }

    /// The preflight sent, under the same timeouts and deadlines as the request it precedes.
    ///
    /// A `407` from the hop's proxy is answered whatever the credentials mode (Fetch,
    /// HTTP-network-or-cache fetch), as often as `send` would. A `401` is not, and the preflight
    /// never carries `Authorization` or cookies, so it goes out on a connection for requests
    /// without credentials.
    async fn send_preflight(
        &self,
        env: &ChainEnv<'_>,
        headers: HeaderMap,
    ) -> Result<reqwest::Response, NetError> {
        let mut proxy_auth = AuthSlot::default();
        loop {
            // First, as it settles the proxy the headers are for.
            let client = env.client(&self.network_partition, false)?;
            proxy_auth.for_proxy(self.challenge_proxy(env));
            let mut send_headers = headers.clone();
            if let Some(ref value) = proxy_auth.header {
                send_headers.insert(header::PROXY_AUTHORIZATION, value.clone());
            }
            self.add_proxy_authorization(env, &mut send_headers);
            let mut builder = client
                .request(Method::OPTIONS, self.url.clone())
                .headers(send_headers);
            if let Some(timeout) = env.init.timeout {
                builder = builder.timeout(timeout);
            }
            let request = client_deadline(env, builder).build().map_err(|e| {
                send_error(
                    e,
                    &self.url,
                    "CORS preflight request build failed",
                    env.observer,
                    env.policy,
                    None,
                )
            })?;
            let request = self.order_headers(env, request);
            env.observer.on_event(NetEvent::CorsPreflightSent {
                url: self.url.clone(),
                headers: reported_headers(env, &request),
            });
            let resp = self
                .await_response(env, client, request, "CORS preflight request failed")
                .await?;

            if resp.status() != http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                proxy_auth.accepted(env.policy, &self.url);
                return Ok(resp);
            }
            // Without a proxy to answer, the `407` is the origin server's.
            let Some(proxy) = self.challenge_proxy(env) else {
                return Ok(resp);
            };
            let challenges = auth::parse_challenges(
                resp.headers(),
                AuthTarget::Proxy,
                &self.url,
                proxy_auth.attempt,
                Some(&proxy),
            );
            let answer = proxy_auth.answer(env.policy, &challenges);
            env.observer.on_event(NetEvent::AuthRequired {
                url: self.url.clone(),
                target: AuthTarget::Proxy,
                challenges,
                retried: answer.is_some(),
            });
            let Some((space, credentials, value)) = answer else {
                return Ok(resp);
            };
            proxy_auth.header = Some(value);
            proxy_auth.unproven = Some((space, credentials));
            proxy_auth.attempt += 1;
        }
    }

    /// The hop's plan, with what the cache makes of it.
    pub(super) fn plan(
        &self,
        env: &ChainEnv<'_>,
        attach_credentials: bool,
        upfront: Option<(ProtectionSpace, Credentials)>,
        preflight: Option<PreflightGrant>,
        revalidation: Option<Revalidation>,
    ) -> Result<HopPlan, NetError> {
        let authorization = upfront.as_ref().and_then(|(_, c)| c.header_value());
        let partition = self.partition(env, attach_credentials, authorization.as_ref());
        Ok(HopPlan {
            attach_credentials,
            upfront,
            cache: self.consult_cache(env, &partition, authorization.as_ref())?,
            partition,
            preflight,
            revalidation,
        })
    }

    /// The cache partition of this hop when it is sent with `authorization`.
    fn partition(
        &self,
        env: &ChainEnv<'_>,
        attach_credentials: bool,
        authorization: Option<&header::HeaderValue>,
    ) -> String {
        cache_partition(
            env.policy,
            &self.headers,
            attach_credentials,
            self.cookie_from_jar,
            authorization,
        )
    }

    /// The key of this hop in the HTTP cache, with `partition` for its jar and credentials.
    fn cache_key(&self, partition: &str) -> CacheKey {
        CacheKey::new(&self.method, &self.url)
            .in_partition(partition)
            .in_network_partition(&self.network_partition)
    }

    /// The hop is sent again with another `Authorization`: what comes back is stored for that
    /// one. A stored response of the one before is only revalidated with it by a strong `ETag`.
    /// Two logins can have a page each with the same date or weak tag, so a `304` to those would
    /// confirm the body of the other.
    pub(super) fn reauthorized(
        &self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
        authorization: Option<&header::HeaderValue>,
    ) {
        let partition = self.partition(env, plan.attach_credentials, authorization);
        if partition != plan.partition {
            let conditional = &mut plan.cache.conditional;
            conditional.remove(header::IF_MODIFIED_SINCE);
            let tag = conditional.get(header::IF_NONE_MATCH);
            if tag.is_some_and(|tag| tag.as_bytes().starts_with(b"W/")) {
                conditional.remove(header::IF_NONE_MATCH);
            }
            if conditional.is_empty() {
                plan.cache.revalidating = None;
            }
        }
        plan.partition = partition;
    }

    /// The hop is sent again with other cookies: what comes back is stored for those. A stored
    /// response that only the old ones select is not revalidated with the new ones: a `304` by
    /// date alone would confirm the body of another session.
    pub(super) fn cookies_changed(
        &self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
        authorization: Option<&header::HeaderValue>,
    ) {
        let partition = self.partition(env, plan.attach_credentials, authorization);
        let varies = plan.cache.revalidating.as_ref().is_some_and(|entry| {
            entry
                .vary
                .iter()
                .any(|(name, _)| *name == header::COOKIE.as_str())
        });
        if varies || partition != plan.partition {
            plan.cache.revalidating = None;
            plan.cache.conditional = HeaderMap::new();
        }
        plan.partition = partition;
    }

    /// The hop answered from the cache, or sent.
    pub(super) async fn exchange(
        &mut self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
    ) -> Result<HopExchange, NetError> {
        match plan.cache.hit.take() {
            Some(entry) => {
                let response = self.answer_from_cache(env, entry, plan)?;
                // Only a response from the network is stored, so these are not read.
                let now = time::OffsetDateTime::now_utc();
                Ok(HopExchange {
                    response,
                    requested_at: now,
                    received_at: now,
                    authorization: None,
                    request_deadline: None,
                })
            }
            None => self.send(env, plan).await,
        }
    }

    /// The hop's headers as a send that adds `authorization` carries them, for `Vary` to compare
    /// and record.
    fn sent_headers(&self, authorization: Option<&header::HeaderValue>) -> Cow<'_, HeaderMap> {
        let mut headers = Cow::Borrowed(&self.headers);
        if let Some(value) = authorization {
            headers
                .to_mut()
                .insert(header::AUTHORIZATION, value.clone());
        }
        headers
    }

    /// The HTTP cache (RFC 9111), consulted per hop with the headers this hop will actually
    /// send, so `Vary` selects on the cookies, the upfront credentials in `authorization` and
    /// the negotiation headers as sent. A fresh stored response ends the hop without a request; a
    /// stale one that can be revalidated adds its conditional headers to the send. See
    /// [`cache`](mod@crate::net::cache).
    ///
    /// A stale entry its `stale-while-revalidate` covers is used, and revalidated behind the
    /// hop, only where `background` allows. Anything else revalidates it first.
    fn consult_cache(
        &self,
        env: &ChainEnv<'_>,
        partition: &str,
        authorization: Option<&header::HeaderValue>,
    ) -> Result<CacheLookup, NetError> {
        // Read here from the caller's headers, before any conditional header of the cache's own.
        let cache_mode = cache::effective_mode(env.init.cache_mode, &self.headers);
        let mut lookup = CacheLookup {
            hit: None,
            stale: false,
            revalidating: None,
            conditional: HeaderMap::new(),
            mode: cache_mode,
        };
        let Some(ref cache) = env.policy.cache.store else {
            return Ok(lookup);
        };
        let key = self.cache_key(partition);
        let stored = cache.get(&key);
        // A `HEAD` gets no body to decode.
        let decision = cache::decide(
            &stored,
            &self.sent_headers(authorization),
            env.init.auto_decode && self.method != Method::HEAD,
            cache_mode,
            time::OffsetDateTime::now_utc(),
        );
        match if env.background {
            decision
        } else {
            decision.revalidated()
        } {
            CacheDecision::Use(entry) => lookup.hit = Some(entry),
            CacheDecision::UseStale(entry) => {
                lookup.hit = Some(entry);
                lookup.stale = true;
            }
            CacheDecision::Revalidate(entry, conditional) => {
                lookup.revalidating = Some(entry);
                lookup.conditional = conditional;
            }
            CacheDecision::Send => {}
            // `only-if-cached`, with nothing stored to answer it.
            CacheDecision::NotCached => {
                return Err(blocked(
                    env.observer,
                    self.url.clone(),
                    BlockReason::NotCached,
                ))
            }
        }
        Ok(lookup)
    }

    /// The hop answered from the cache, with no request sent.
    fn answer_from_cache(
        &self,
        env: &ChainEnv<'_>,
        entry: Arc<CacheEntry>,
        plan: &mut HopPlan,
    ) -> Result<HopResponse, NetError> {
        // The CORS check applies to a response wherever it came from (Fetch §4.10.3).
        // The entry may have been stored by a same-origin fetch, which needed no
        // `Access-Control-Allow-Origin`; handing it to a cross-origin caller would read
        // it past the check the network path enforces. Blocked rather than re-sent,
        // as browsers do: a server whose allow-origin depends on `Origin` says
        // `Vary: Origin`, and then the entry is not a match in the first place.
        if self.tainting == ResponseTainting::Cors {
            if let Some(ref o) = env.init.origin {
                if let Err(e) = cors::cors_check(
                    o,
                    self.origin_tainted,
                    env.credentials_include,
                    &entry.headers,
                ) {
                    return Err(blocked(
                        env.observer,
                        self.url.clone(),
                        BlockReason::Cors(e),
                    ));
                }
            }
        }
        if let Some(grant) = plan.preflight.take() {
            grant.keep();
        }
        let outcome = if plan.cache.stale {
            CacheOutcome::Stale
        } else {
            CacheOutcome::Hit
        };
        env.observer.on_event(NetEvent::Cache {
            url: self.url.clone(),
            outcome,
        });
        // The stale entry answers this hop; the revalidation that refreshes it for the
        // next request runs on without it (Fetch: "in parallel").
        if plan.cache.stale {
            if let (Some(start), Some(mut from)) = (
                env.policy.cache.revalidate_in_background.as_ref(),
                plan.revalidation.take(),
            ) {
                let key = self.cache_key(&plan.partition);
                from.stored = Some(Arc::new(StoredVariant::new(key, &entry)));
                start(from);
            }
        }
        Ok(HopResponse::Cached(entry))
    }

    /// A `304` that answers the hop's revalidation: `Break` with the refreshed entry, or
    /// `Continue` to ask again without conditions. `None` for any other response.
    /// `authorization` is the value the send added, if any.
    ///
    /// The refreshed entry gets the CORS check the `304` did not have.
    pub(super) fn revalidated(
        &self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
        resp: &reqwest::Response,
        timing: &Timing,
        authorization: Option<&header::HeaderValue>,
    ) -> Result<Option<ControlFlow<HopResponse>>, NetError> {
        if let Some(ref entry) = plan.cache.revalidating {
            // A `304` that names another version than the stored one confirms nothing
            // (RFC 9111 §4.3.4): updating from it would pin the old body under the new
            // tag, and every later revalidation would confirm it again. The entry goes,
            // and the hop is asked again without conditions, once.
            if resp.status().as_u16() == 304 && entry.contradicted_by(resp.headers()) {
                if let Some(ref cache) = env.policy.cache.store {
                    cache.invalidate(&self.cache_key(&plan.partition));
                }
                plan.cache.revalidating = None;
                plan.cache.conditional = HeaderMap::new();
                return Ok(Some(ControlFlow::Continue(())));
            }
            // Nor is one kept that the `304`'s headers would make too large. They cannot be taken
            // in part (RFC 9111 §3.2), so there is no updated response to answer with either.
            if resp.status().as_u16() == 304 && entry.outgrown_by(resp.headers()) {
                if let Some(ref cache) = env.policy.cache.store {
                    cache.invalidate(&self.cache_key(&plan.partition));
                }
                plan.cache.revalidating = None;
                plan.cache.conditional = HeaderMap::new();
                return Ok(Some(ControlFlow::Continue(())));
            }
            if resp.status().as_u16() == 304 {
                let mut updated = entry.updated_by_304(
                    resp.headers(),
                    timing.requested_at,
                    timing.received_at,
                    &self.sent_headers(authorization),
                );
                // The connection that confirmed the entry is where it now comes from.
                updated.peer_addr = origin_peer(resp, &self.url, env.policy);
                updated.tls = env.tls_record(resp, &self.url);
                let updated = Arc::new(updated);
                self.forget_history_page(env, plan);
                // A `304` over a clicked-through certificate confirms nothing to keep.
                if let (Some(cache), false) = (
                    env.policy.cache.store.as_ref(),
                    over_accepted_override(env.policy, resp),
                ) {
                    let key = self.cache_key(&plan.partition);
                    // With another `Vary` the updated entry does not replace the old one, which
                    // would go on answering requests that the new `Vary` tells apart.
                    if updated.vary != entry.vary {
                        cache.invalidate(&key);
                    }
                    // One that no request matches would only take up room, as in `is_storable`.
                    // Reported as `Validated` below, stored or not: it answers this hop.
                    if !updated.vary.iter().any(|(n, _)| cache::never_matches(n)) {
                        cache.put(key, updated.clone());
                    }
                }
                // After the update, which counts for other requests too.
                self.check_cors(env, plan, &updated.headers)?;
                env.observer.on_event(NetEvent::Cache {
                    url: self.url.clone(),
                    outcome: CacheOutcome::Validated,
                });
                // The stored copy keeps no cookies, but the jar gets what the `304`
                // set (RFC 6265 §3): a session rotated on a revalidation is not lost.
                if plan.attach_credentials {
                    report_set_cookie(env.policy, &self.url, resp.headers());
                }
                return Ok(Some(ControlFlow::Break(HopResponse::Cached(updated))));
            }
        }
        Ok(None)
    }

    /// Redirects are followed hop by hop here, so a response is always the hop's own.
    pub(super) fn followed(
        &mut self,
        _env: &ChainEnv<'_>,
        _hop: &HopResponse,
    ) -> Result<(), NetError> {
        Ok(())
    }

    /// Options only the browser's `fetch()` takes.
    pub(super) fn fetch_init(
        &self,
        _env: &ChainEnv<'_>,
        req_builder: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        req_builder
    }

    /// The proxy that may answer a `407` for this hop.
    pub(super) fn challenge_proxy(&self, env: &ChainEnv<'_>) -> Option<Url> {
        (self.url.scheme() == "http")
            .then(|| {
                env.policy
                    .proxy
                    .proxy_for
                    .as_ref()
                    .and_then(|f| f(&self.url))
            })
            .flatten()
    }

    /// Takes out a `Proxy-Authorization` the caller set when the hop goes by another proxy than the
    /// request started with: it belongs to that one (RFC 9110 section 11.7.2).
    pub(super) fn drop_old_proxy_authorization(&mut self, env: &ChainEnv<'_>) {
        if self.headers.contains_key(header::PROXY_AUTHORIZATION)
            && env.client.proxy_changed(&self.url)
        {
            self.headers.remove(header::PROXY_AUTHORIZATION);
            let headers = vec![header::PROXY_AUTHORIZATION];
            modified(
                env.observer,
                &self.url,
                RequestChange::HeadersRemoved { headers },
            );
        }
    }

    /// The headers a send gets from the cache and the proxy configuration.
    pub(super) fn add_send_headers(
        &self,
        env: &ChainEnv<'_>,
        plan: &HopPlan,
        hop_headers: &mut HeaderMap,
    ) {
        for (name, value) in plan.cache.conditional.iter() {
            hop_headers.insert(name.clone(), value.clone());
        }
        // What the cache mode asks of every cache on the way, not just this one (Fetch,
        // HTTP-network-or-cache fetch): a forced revalidation says `max-age=0`, a reload
        // or a no-store request `no-cache`. Each only when the caller set none. Added for
        // the send, after the CORS decision, as Fetch does: neither header is
        // CORS-safelisted, and the mode alone must not cost a preflight.
        {
            let cache_control = match plan.cache.mode {
                // A background revalidation asks this cache alone.
                CacheMode::NoCache if env.resumed => None,
                CacheMode::NoCache => Some("max-age=0"),
                CacheMode::NoStore | CacheMode::Reload => {
                    if !hop_headers.contains_key(header::PRAGMA) {
                        hop_headers
                            .insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
                    }
                    Some("no-cache")
                }
                _ => None,
            };
            if let Some(value) = cache_control {
                if !hop_headers.contains_key(header::CACHE_CONTROL) {
                    hop_headers.insert(
                        header::CACHE_CONTROL,
                        header::HeaderValue::from_static(value),
                    );
                }
            }
        }
        self.add_proxy_authorization(env, hop_headers);
    }

    /// The `Proxy-Authorization` configured for the hop's proxy.
    ///
    /// Written here rather than left to the client, which would add it while executing the
    /// request -- after this hop was reported and its headers ordered. Only when nothing has
    /// already answered a `407` for this hop, which is both the credential that was actually
    /// accepted and what the client itself would defer to.
    fn add_proxy_authorization(&self, env: &ChainEnv<'_>, headers: &mut HeaderMap) {
        if let Some(ref proxy_authorization) = env.policy.proxy.proxy_authorization {
            if !headers.contains_key(header::PROXY_AUTHORIZATION) {
                if let Some(mut value) = proxy_authorization(&self.url) {
                    value.set_sensitive(true);
                    headers.insert(header::PROXY_AUTHORIZATION, value);
                }
            }
        }
    }

    /// The headers in the order the request asked for, `host` and `user-agent` included.
    pub(super) fn order_headers(
        &self,
        env: &ChainEnv<'_>,
        request: reqwest::Request,
    ) -> reqwest::Request {
        order_hop_headers(
            request,
            env.init.header_order.as_deref(),
            env.policy.user_agent.as_ref(),
            !(env.policy.transport.speaks_h2)(&self.url),
        )
    }

    /// The checks on a response that need what the browser keeps to itself on wasm32: HSTS,
    /// CORS and the preflight grant.
    pub(super) fn check_response(
        &self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
        resp: &reqwest::Response,
    ) -> Result<(), NetError> {
        // Harvest HSTS from every hop, not just the final one: a 301 http->https is the usual way
        // a site first arms it, and that response is consumed below.
        // RFC 6797 §8.1: not from a connection the user clicked through.
        if let Some(ref store) = env.policy.transport.hsts {
            if !over_accepted_override(env.policy, resp) {
                hsts::record(
                    store.as_ref(),
                    &self.url,
                    resp.headers(),
                    time::OffsetDateTime::now_utc(),
                );
            }
        }

        // Fetch answers a proxy's `407` before the CORS check, which gets the response that is
        // left (§4.6, HTTP-network-or-cache fetch). `send` checks one that nothing answers.
        if resp.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
            && self.challenge_proxy(env).is_some()
        {
            return Ok(());
        }
        // A `304` that answers a revalidation is not the hop's response, and need not repeat the
        // CORS headers: `revalidated` checks the stored one.
        if resp.status() == http::StatusCode::NOT_MODIFIED && plan.cache.revalidating.is_some() {
            return Ok(());
        }
        self.check_answer_cors(env, plan, resp)
    }

    /// The CORS check of an answer from the network. One that is blocked is not stored, but the
    /// older response does not go on being used in its place either.
    fn check_answer_cors(
        &self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
        resp: &reqwest::Response,
    ) -> Result<(), NetError> {
        let checked = self.check_cors(env, plan, resp.headers());
        if checked.is_err() {
            self.drop_outdated(env, plan, resp);
        }
        checked
    }

    /// The CORS check (Fetch §4.10.3) of a response with `headers` on a cors-tainted chain: of a
    /// redirect too, and of a final same-origin hop reached through a cross-origin detour. A
    /// preflight's grant is kept once it passes. Native-only: on wasm32 the browser has already
    /// enforced this.
    pub(super) fn check_cors(
        &self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
        headers: &HeaderMap,
    ) -> Result<(), NetError> {
        if self.tainting == ResponseTainting::Cors {
            if let Some(ref o) = env.init.origin {
                if let Err(e) =
                    cors::cors_check(o, self.origin_tainted, env.credentials_include, headers)
                {
                    return Err(blocked(
                        env.observer,
                        self.url.clone(),
                        BlockReason::Cors(e),
                    ));
                }
            }
        }
        if let Some(grant) = plan.preflight.take() {
            grant.keep();
        }
        Ok(())
    }

    /// Drops what `hop` shows to be wrong in the cache.
    pub(super) fn invalidate_cache(&self, env: &ChainEnv<'_>, hop: &HopResponse, plan: &HopPlan) {
        let Some(ref cache) = env.policy.cache.store else {
            return;
        };
        // A method that changed the resource makes what is stored for it wrong, including for
        // the `Location` it points at (RFC 9111 §4.4). Only a successful one: a rejected POST
        // changed nothing.
        if cache::invalidates(&self.method) && hop.status() < 400 {
            let mut targets = vec![self.url.clone()];
            for name in [header::LOCATION, header::CONTENT_LOCATION] {
                let target = hop
                    .headers()
                    .get(&name)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| self.url.join(v).ok());
                // Only same-origin: a response cannot invalidate another site's entries.
                if let Some(target) = target.filter(|t| t.origin() == self.url.origin()) {
                    targets.push(target);
                }
            }
            for target in targets {
                // Entries are keyed by method, so both of the cacheable ones go; for every
                // jar of the network partition (see `HttpCache::invalidate`).
                for method in [Method::GET, Method::HEAD] {
                    cache.invalidate(
                        &CacheKey::new(&method, &target)
                            .in_network_partition(&self.network_partition),
                    );
                }
            }
            env.observer.on_event(NetEvent::Cache {
                url: self.url.clone(),
                outcome: CacheOutcome::Invalidated,
            });
        }

        if matches!(hop, HopResponse::Network(_)) {
            self.forget_history_page(env, plan);
        }

        // A `HEAD` that shows the resource changed makes the stored `GET` stale (RFC 9111
        // §4.3.5); it is dropped, for every jar, like a write would drop it.
        if let HopResponse::Network(resp) = hop {
            if self.method == Method::HEAD && resp.status().as_u16() == 200 {
                let get = CacheKey {
                    method: Method::GET,
                    ..self.cache_key(&plan.partition)
                };
                let stored = cache.get(&get);
                if stored.iter().any(|e| e.changed_per_head(resp.headers())) {
                    cache.invalidate(&get);
                    env.observer.on_event(NetEvent::Cache {
                        url: self.url.clone(),
                        outcome: CacheOutcome::Invalidated,
                    });
                }
            }
        }
    }

    /// Drops the page kept for going back. One the server sent or confirmed takes its place, stored
    /// or not: else going back shows an older page than the one last seen.
    fn forget_history_page(&self, env: &ChainEnv<'_>, plan: &HopPlan) {
        if let Some(ref cache) = env.policy.cache.store {
            if self.keeps_page(env, plan, cache.as_ref()) {
                cache.forget_history_page(&self.cache_key(&plan.partition));
            }
        }
    }

    /// Whether this hop loads a page that `cache` may keep for going back to it: only a top-level
    /// navigation that may leave a trace in the cache does.
    fn keeps_page(&self, env: &ChainEnv<'_>, plan: &HopPlan, cache: &dyn HttpCache) -> bool {
        self.method == Method::GET
            && env.init.destination == RequestDestination::Document
            && cache.max_history_page_bytes() > 0
            && plan.cache.mode != CacheMode::NoStore
            && cache::may_update(&self.method, &self.headers)
    }

    /// Whether `resp` may change what the cache holds. `no-store` is both directions: the lookup
    /// skipped the cache, and nothing about this exchange is written to it either. Nor is a
    /// response over a clicked-through certificate: a hit makes no connection, so it would
    /// outlive the override.
    fn updates_cache(&self, env: &ChainEnv<'_>, plan: &HopPlan, resp: &reqwest::Response) -> bool {
        plan.cache.mode != CacheMode::NoStore
            && !over_accepted_override(env.policy, resp)
            && cache::may_update(&self.method, &self.headers)
    }

    /// Drops what is stored for the URL when `resp`, which is not stored, is a newer answer.
    fn drop_outdated(&self, env: &ChainEnv<'_>, plan: &HopPlan, resp: &reqwest::Response) {
        let Some(ref cache) = env.policy.cache.store else {
            return;
        };
        if self.updates_cache(env, plan, resp) && cache::outdates_stored(resp.status().as_u16()) {
            cache.invalidate(&self.cache_key(&plan.partition));
        }
    }

    /// Whether the body of `hop` may be cut off without anyone knowing. That of a redirect is
    /// never read.
    fn may_be_cut_off(&self, hop: &HopResponse, resp: &reqwest::Response) -> bool {
        let followed = hop.is_redirection() && hop.headers().contains_key(header::LOCATION);
        !followed && ends_with_connection(&self.method, &self.url, resp)
    }

    /// What of this exchange the cache will store, if it may store it at all. A response that is
    /// not stored, or only kept for going back, drops the older one it is newer than.
    pub(super) fn pending_store(
        &self,
        env: &ChainEnv<'_>,
        plan: &HopPlan,
        exchange: &HopExchange,
        peer_addr: Option<SocketAddr>,
        tls: Option<Arc<TlsRecord>>,
    ) -> Option<PendingStore> {
        let cache = env.policy.cache.store.as_ref()?;
        let hop = &exchange.response;
        let HopResponse::Network(resp) = hop else {
            return None;
        };
        if !self.updates_cache(env, plan, resp) {
            return None;
        }
        let (status, headers) = (hop.status(), hop.headers());
        let whole = !self.may_be_cut_off(hop, resp);
        let storable = whole && cache::is_storable(&self.method, &self.headers, status, headers);
        let kept_page = whole
            && self.keeps_page(env, plan, cache.as_ref())
            && cache::is_history_storable(&self.method, &self.headers, status, headers);
        // Also for a page that is kept: it takes the place of one variant in its own jar, and the
        // others would be used again once it is gone.
        if !storable {
            self.drop_outdated(env, plan, resp);
        }
        if !storable && !kept_page {
            return None;
        }
        Some(PendingStore {
            cache: cache.clone(),
            key: self.cache_key(&plan.partition),
            url: self.url.clone(),
            status,
            response_headers: headers.clone(),
            request_headers: self
                .sent_headers(exchange.authorization.as_ref())
                .into_owned(),
            // Set once the body's codings are known; a redirect's body is never decoded.
            decoded: false,
            requested_at: exchange.requested_at,
            received_at: exchange.received_at,
            peer_addr,
            tls,
        })
    }
}

/// Lets the client's own deadline run no longer than the headers deadline's: that one is
/// enforced in `await_response`.
pub(super) fn client_deadline(
    env: &ChainEnv<'_>,
    mut req_builder: reqwest::RequestBuilder,
) -> reqwest::RequestBuilder {
    if env.init.headers_timeout.is_some() {
        req_builder = req_builder.timeout(NO_CLIENT_DEADLINE);
    }
    req_builder
}

/// Reports the HTTP version of the hop's response.
pub(super) fn report_protocol(env: &ChainEnv<'_>, resp: &reqwest::Response) {
    (env.policy.transport.on_protocol)(resp.url(), resp.version());
}

/// Reports the version and peer of the connection the hop's response came over. `url` is the
/// hop as sent, which the policy decides proxying by.
pub(super) fn report_connection(env: &ChainEnv<'_>, url: &Url, resp: &reqwest::Response) {
    env.observer.on_event(NetEvent::ResponseConnection {
        url: resp.url().clone(),
        version: resp.version(),
        peer: connection_peer(resp, url, env.policy),
    });
}
