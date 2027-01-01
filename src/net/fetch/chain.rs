//! The redirect chain behind `fetch_response_top`: each hop checked, sent and followed in
//! turn, with what the chain carries from one hop to the next in [`HopChain`].

use super::{
    blocked, hop_checks, location_text, modified, normalize_method, origin_peer, report_set_cookie,
    send_error, strip_url_credentials, trimmed_values, AuthSlot, ChainOutcome, ClientSlot,
    HopCheck, HopResponse, NetPolicy, RequestInit, StartUrl, MAX_REDIRECTS, REFERRER_POLICY,
    SENSITIVE_REDIRECT_HEADERS,
};
use crate::net::auth::{self, AuthTarget, Credentials, ProtectionSpace};
use crate::net::cors::{self, CorsError, ResponseTainting};
use crate::net::events::NetEvent;
use crate::net::fetch_metadata::{self, RequestMode, SecFetchSite};
use crate::net::fetcher_context::CookieHop;
use crate::net::mixed_content;
use crate::net::observer::NetObserver;
use crate::net::referrer::{self, ReferrerPolicy};
use crate::net::transport::TransportError;
use crate::net::types::{
    BlockReason, NetError, RequestBody, RequestChange, RequestCredentials, UpgradeReason,
};
use anyhow::anyhow;
use bytes::Bytes;
use http::{header, HeaderMap, Method};
use std::ops::ControlFlow;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use url::{Origin, Url};

#[cfg_attr(not(target_arch = "wasm32"), path = "chain/native.rs")]
#[cfg_attr(target_arch = "wasm32", path = "chain/wasm.rs")]
mod platform;

use platform::{ChainEnv, HopExchange, HopPlan, Timing};

/// The request as its redirect chain carries it from hop to hop: what a redirect changes, and
/// what each hop works out from the ones before it.
struct HopChain {
    url: Url,
    // The first hop's URL before the scheduler's HSTS upgrade, until that hop is checked.
    before_hsts: Option<Url>,
    method: Method,
    headers: HeaderMap,
    body: Option<RequestBody>,
    // Where the chain has been: every hop's URL before the current one (Fetch, request's URL
    // list), for the cookie hook to judge `SameSite` across the chain.
    url_list: Vec<Url>,
    // The request's referrer as the chain has left it (Fetch, main fetch step 9): each hop
    // determines its `Referer` from what the hop before it sent, not from the document URL, so
    // a referrer once cut down to its origin stays cut down, and one once withheld stays
    // withheld, however the chain moves or what policy a redirect announces.
    referrer: Option<Url>,
    // A redirect may replace this for the remaining hops (Fetch, HTTP-redirect fetch).
    referrer_policy: ReferrerPolicy,
    // `Sec-Fetch-Site` describes the whole chain, not the current hop: it starts at same-origin
    // and can only degrade, so a detour through a foreign site is still visible when the chain
    // lands back home.
    site: SecFetchSite,
    // The tainted origin flag (Fetch, HTTP-redirect fetch): once set, `Origin` is sent as the
    // literal `null` for every remaining hop.
    origin_tainted: bool,
    // `RequestChange::OriginTainted` is reported once per chain, on the first `null` it causes.
    taint_reported: bool,
    // Whether the `Cookie` in `headers` came from the jar rather than from the caller.
    cookie_from_jar: bool,
    // Response tainting (Fetch §2.2.5): basic until the chain leaves the initiating origin,
    // then cors/opaque per the request mode — and it stays there even if a detour redirects
    // back home, which is why the CORS check keys on this and not on the hop's URL.
    tainting: ResponseTainting,
    // The network partition of the current hop; see `FetcherContext::network_partition`. Always
    // empty on wasm32.
    network_partition: String,
    // The redirects followed so far.
    redirects: usize,
    // Whether the fragment of `url` came from a `Location` and not from the request.
    fragment_from_redirect: bool,
    // Whether the request began as a form submission, which a redirect to `GET` does not change.
    form_submission: bool,
    // Armed by the first redirect; `None` until then, and for good without a budget.
    redirect_deadline: Option<tokio::time::Instant>,
}

impl HopChain {
    /// The chain before its first hop: the caller's request, or, for a background revalidation,
    /// the chain where the hop it revalidates left it.
    fn start(
        StartUrl { url, before_hsts }: StartUrl,
        init: &mut RequestInit,
        observer: &Arc<dyn NetObserver + Send + Sync>,
    ) -> Result<Self, NetError> {
        let method = normalize_method(std::mem::take(&mut init.method));
        let mut headers = trimmed_values(std::mem::take(&mut init.headers));
        // The message framing is the body's (RFC 9112 §6): a caller's `Content-Length` that does
        // not match it cuts the body short or leaves the server waiting for bytes that never come,
        // and a `Transfer-Encoding` would contradict the one the connection picks. Web content
        // may not set any forbidden request-header (Fetch §2.2.2): those are the user agent's,
        // and the CORS rules below take that for granted.
        let mut removed: Vec<header::HeaderName> = Vec::new();
        for name in headers.keys() {
            let forbidden = init.origin.is_some()
                && headers
                    .get_all(name)
                    .iter()
                    .any(|value| cors::is_forbidden_request_header_value(name, value));
            let framing = *name == header::CONTENT_LENGTH || *name == header::TRANSFER_ENCODING;
            if forbidden || framing {
                removed.push(name.clone());
            }
        }
        for name in &removed {
            headers.remove(name);
        }
        if !removed.is_empty() {
            modified(
                observer,
                &url,
                RequestChange::HeadersRemoved { headers: removed },
            );
        }
        // Set here rather than left to the client, which would add it while executing the request,
        // after `RequestSent` was reported. Exactly the codings `net::decode` undoes; a caller that
        // asked for raw bytes advertises nothing it cannot decode.
        //
        // A range counts bytes of the representation as it is sent, so a ranged request asks for
        // it unencoded (Fetch §4.6), appended to a value the caller set itself.
        if headers.contains_key(header::RANGE) {
            headers.append(
                header::ACCEPT_ENCODING,
                header::HeaderValue::from_static("identity"),
            );
        } else if !headers.contains_key(header::ACCEPT_ENCODING) {
            headers.insert(
                header::ACCEPT_ENCODING,
                header::HeaderValue::from_static(if init.auto_decode {
                    "gzip, br, deflate"
                } else {
                    "identity"
                }),
            );
        }
        // Web content may not send these (Fetch §2.2.1). A request without an origin is the
        // embedder's own and may.
        if init.origin.is_some() && cors::is_forbidden_method(&method) {
            return Err(blocked(observer, url, BlockReason::ForbiddenMethod));
        }

        let mut chain = HopChain {
            url,
            before_hsts,
            form_submission: init.form_submission || mixed_content::is_form_submission(&method),
            method,
            headers,
            body: init.body.take(),
            url_list: Vec::new(),
            referrer: init.referrer.clone(),
            referrer_policy: init.referrer_policy,
            site: SecFetchSite::SameOrigin,
            origin_tainted: false,
            taint_reported: false,
            cookie_from_jar: false,
            tainting: ResponseTainting::Basic,
            network_partition: String::new(),
            redirects: 0,
            fragment_from_redirect: false,
            redirect_deadline: None,
        };
        // A background revalidation goes on from the hop it revalidates, as the redirect chain had
        // left it (Fetch revalidates with a clone of the request). Its URL, method and headers come
        // in as the request's own; the rest of the chain is taken up here.
        if let Some(from) = init.background_revalidation.take() {
            chain.url_list = from.url_list;
            chain.referrer = from.referrer;
            chain.referrer_policy = from.referrer_policy;
            chain.site = from.site;
            chain.origin_tainted = from.origin_tainted;
            chain.tainting = from.tainting;
            chain.redirects = from.redirects;
            chain.form_submission = from.form_submission;
            // Already redirected: the budget runs from here, as it would from a redirect.
            if chain.redirects > 0 {
                chain.redirect_deadline = init
                    .redirect_timeout
                    .map(|budget| tokio::time::Instant::now() + budget);
            }
        }
        Ok(chain)
    }

    /// The checks and upgrades of the hop's URL, in the order of Fetch's main fetch: `hop_checks`
    /// with its mixed content upgrade (steps 5 to 7), then HSTS (step 10), then `url_allowed`, so
    /// the policy hook always vets the URL actually sent. All of this re-runs on every hop: an
    /// https document may be redirected onto plain http, which the caller cannot see and so
    /// cannot check for itself.
    ///
    /// Returns the URL as it stood before HSTS, which the referrer is judged against (step 9): an
    /// `https` document linking to `http://` is a downgrade for the referrer even when HSTS then
    /// sends the request over TLS.
    fn secure_url(&mut self, env: &ChainEnv<'_>) -> Result<Url, NetError> {
        match hop_checks(
            &self.url,
            env.init.mixed_content,
            env.init.requester(),
            env.init.destination,
            self.form_submission,
            &env.policy.transport.allowed_bad_ports,
        ) {
            HopCheck::Reject(reason) => {
                return Err(blocked(env.observer, self.url.clone(), reason));
            }
            HopCheck::Proceed(target) => {
                if target != self.url {
                    env.observer.on_event(NetEvent::SecurityUpgraded {
                        from: self.url.clone(),
                        to: target.clone(),
                        reason: UpgradeReason::MixedContent,
                    });
                    self.url = target;
                }
            }
        }

        // The scheduler may have applied HSTS to the first hop already.
        let before_hsts = self.before_hsts.take().unwrap_or_else(|| self.url.clone());
        self.apply_hsts(env);
        if !(env.policy.transport.url_allowed)(&self.url) {
            return Err(blocked(
                env.observer,
                self.url.clone(),
                BlockReason::UrlPolicy,
            ));
        }
        Ok(before_hsts)
    }

    /// CORS regime for this hop (Fetch, main fetch). Only a request with a document context is
    /// subject to it, and only once the chain has left the initiating origin — a tainted chain
    /// counts as having left even when a detour lands back home. Navigations are not
    /// CORS-checked, and a WebSocket server opts in via its own handshake instead.
    fn enter_cors_regime(&mut self, env: &ChainEnv<'_>) -> Result<(), NetError> {
        let Some(ref o) = env.init.origin else {
            return Ok(());
        };
        let has_left_origin = self.origin_tainted || *o != self.url.origin();
        if !has_left_origin {
            return Ok(());
        }
        let refused = match env.init.mode {
            RequestMode::SameOrigin => Some(CorsError::SameOriginMode),
            // A no-cors request may go cross-origin, but only in the shape markup can
            // produce: safelisted method, no headers the fetcher does not own. The
            // response becomes opaque.
            RequestMode::NoCors => {
                self.tainting = ResponseTainting::Opaque;
                if !cors::is_cors_safelisted_method(&self.method) {
                    Some(CorsError::UnsafeMethodForNoCors)
                } else if !cors::unsafe_request_header_names(&self.headers).is_empty() {
                    Some(CorsError::UnsafeHeaderForNoCors)
                } else {
                    None
                }
            }
            RequestMode::Cors => {
                self.tainting = ResponseTainting::Cors;
                None
            }
            RequestMode::Navigate | RequestMode::Websocket => None,
        };
        match refused {
            Some(e) => Err(blocked(
                env.observer,
                self.url.clone(),
                BlockReason::Cors(e),
            )),
            None => Ok(()),
        }
    }

    /// Recomputed per hop from what the last hop sent; see `referrer`. Judged against the URL
    /// before HSTS; see [`secure_url`](Self::secure_url).
    fn set_referrer(&mut self, env: &ChainEnv<'_>, before_hsts: &Url) {
        let Some(ref source) = env.init.referrer else {
            return;
        };
        let determined = self
            .referrer
            .as_ref()
            .and_then(|current| referrer::determine(current, self.referrer_policy, before_hsts));
        let sent = match determined {
            Some(value) => match value.as_str().parse() {
                Ok(header_value) => {
                    self.headers.insert(header::REFERER, header_value);
                    Some(value)
                }
                // A URL that will not go into a header is not worth failing the request over.
                Err(_) => {
                    self.headers.remove(header::REFERER);
                    None
                }
            },
            // Drop any value from an earlier hop: this one is not allowed a referrer.
            None => {
                self.headers.remove(header::REFERER);
                None
            }
        };
        self.referrer = sent.clone();
        // Measured against what would go out with no policy. A source that is never sent
        // (not http or https) has nothing to reduce.
        if let Some(full) = referrer::strip(source) {
            if sent.as_ref() != Some(&full) {
                modified(
                    env.observer,
                    &self.url,
                    RequestChange::ReferrerReduced {
                        from: full,
                        to: sent,
                        policy: self.referrer_policy,
                    },
                );
            }
        }
    }

    /// Origin and Sec-Fetch-* are likewise recomputed per hop. Returns the hop's
    /// `Sec-Fetch-Site`.
    fn set_fetch_metadata(&mut self, env: &ChainEnv<'_>) -> SecFetchSite {
        let hop_site = match env.init.origin {
            Some(ref o) => {
                self.site = self.site.min(fetch_metadata::classify_site(o, &self.url));
                self.site
            }
            // No initiating origin means the request was not triggered by web content.
            None => SecFetchSite::None,
        };
        fetch_metadata::apply_sec_fetch_headers(
            &mut self.headers,
            &self.url,
            env.init.destination,
            env.init.mode,
            hop_site,
            env.init.user_activated,
        );

        // Without an initiating origin there is nothing to compute; a hand-set `Origin`
        // header then goes out verbatim, like a hand-set `Referer`.
        if let Some(ref o) = env.init.origin {
            match fetch_metadata::origin_header_value(
                o,
                self.origin_tainted,
                &self.method,
                env.init.mode,
                self.referrer_policy,
                &self.url,
            ) {
                Some(value) => {
                    // `null` for an origin that has a serialisation is a change worth reporting.
                    // An opaque origin serialises to `null` anyway.
                    if value == "null" && matches!(o, Origin::Tuple(..)) {
                        if self.origin_tainted {
                            if !self.taint_reported {
                                self.taint_reported = true;
                                modified(env.observer, &self.url, RequestChange::OriginTainted);
                            }
                        } else {
                            modified(
                                env.observer,
                                &self.url,
                                RequestChange::OriginHidden {
                                    policy: self.referrer_policy,
                                },
                            );
                        }
                    }
                    match value.parse() {
                        Ok(value) => {
                            self.headers.insert(header::ORIGIN, value);
                        }
                        Err(_) => {
                            self.headers.remove(header::ORIGIN);
                        }
                    }
                }
                None => {
                    self.headers.remove(header::ORIGIN);
                }
            }
        }
        hop_site
    }

    /// Whether this hop carries credentials, with the jar's cookies attached when it does.
    ///
    /// Cookies from the jar and an answer to an authentication challenge are both
    /// credentials, so the request's credentials mode gates them together.
    /// Cookies are only injected when no Cookie header is already set; this naturally handles
    /// cross-origin redirects: the cookie was stripped by the redirect, so the jar is
    /// re-queried for the new origin.
    fn attach_credentials(&mut self, env: &ChainEnv<'_>) -> bool {
        let attach = match env.init.credentials {
            RequestCredentials::Include => true,
            RequestCredentials::Omit => false,
            // Without a document origin to compare against, "same-origin" has no meaning and
            // the request is first-party tooling; it keeps its cookies.
            RequestCredentials::SameOrigin => env
                .init
                .origin
                .as_ref()
                .is_none_or(|o| !self.origin_tainted && *o == self.url.origin()),
        };
        if !attach && env.init.credentials == RequestCredentials::SameOrigin {
            modified(env.observer, &self.url, RequestChange::CredentialsWithheld);
        }
        if attach {
            self.attach_jar_cookies(env);
        }
        attach
    }

    /// Sets the hop's `Cookie` to what the jar has for it now, unless the caller set one.
    fn attach_jar_cookies(&mut self, env: &ChainEnv<'_>) {
        if self.headers.contains_key(header::COOKIE) && !self.cookie_from_jar {
            return;
        }
        let mut cookies = None;
        if let Some(cookie_str) = (env.policy.cookies.cookies_for)(&CookieHop::new(
            &self.url,
            &self.method,
            &self.url_list,
        )) {
            cookies = crate::net::utils::header_value(&cookie_str);
            if cookies.is_none() {
                env.observer.on_event(NetEvent::Warning {
                    url: self.url.clone(),
                    message: "cookies not sent: the jar's value is not a valid header value"
                        .to_string(),
                });
            }
        }
        self.cookie_from_jar = cookies.is_some();
        match cookies {
            Some(mut val) => {
                val.set_sensitive(true);
                self.headers.insert(header::COOKIE, val);
            }
            None => {
                self.headers.remove(header::COOKIE);
            }
        }
    }

    /// Asks the jar again before the hop is sent again: the response before may have set cookies,
    /// or another request meanwhile. Fetch appends `Cookie` per send too (HTTP-network-or-cache
    /// fetch, which a challenge runs again). `authorization` is the value this send adds, if any.
    fn renew_cookies(
        &mut self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
        authorization: Option<&header::HeaderValue>,
    ) {
        if !plan.attach_credentials {
            return;
        }
        let before = self.headers.get(header::COOKIE).cloned();
        self.attach_jar_cookies(env);
        if self.headers.get(header::COOKIE) != before.as_ref() {
            self.cookies_changed(env, plan, authorization);
        }
    }

    /// The credentials to send with this hop before any challenge.
    ///
    /// A site already logged in to gets its `Basic` credentials with the first send, as a
    /// browser does, instead of after a `401` every time (RFC 7617 §2.2; Fetch's authentication
    /// entry). Under the same conditions as answering a challenge, for this hop's own URL: a
    /// redirect elsewhere is looked up for where it goes, and finds nothing on another origin.
    ///
    /// Asked before the cache is, which keeps a response for the credentials it was sent and
    /// compares `Vary: Authorization` with them.
    fn upfront_credentials(
        &self,
        env: &ChainEnv<'_>,
        attach_credentials: bool,
    ) -> Option<(ProtectionSpace, Credentials)> {
        if !attach_credentials
            || self.tainting != ResponseTainting::Basic
            || self.headers.contains_key(header::AUTHORIZATION)
        {
            return None;
        }
        let store = env.policy.auth.credentials.as_ref()?;
        store.upfront_for(&self.url)
    }

    /// The hop sent over the network.
    ///
    /// Authentication (RFC 9110 §11): a 401 or 407 is re-sent with credentials whenever they
    /// can be found for one of its challenges, at most `MAX_AUTH_ATTEMPTS` times each. Only a
    /// response that is not a challenge is returned. See [`auth`](mod@crate::net::auth).
    ///
    /// The proxy and the origin server are asked separately, and a hop through an
    /// authenticating proxy to a protected server needs both answers at once
    /// (`Proxy-Authorization` and `Authorization`, RFC 9110 §11.6-11.7): each has its own
    /// header, attempt count and unaccepted credentials.
    async fn send(
        &mut self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
    ) -> Result<HopExchange, NetError> {
        let mut server_auth = AuthSlot::default();
        let mut proxy_auth = AuthSlot::default();
        if let Some((space, credentials)) = plan.upfront.take() {
            server_auth.header = credentials.header_value();
            // Unproven like an answer to a challenge: a 401 forgets them.
            server_auth.unproven = Some((space, credentials));
        }

        // A retried hop overwrites this, so it always describes the send that was kept.
        let mut timing;
        let mut resend = false;

        let response = loop {
            if std::mem::replace(&mut resend, true) {
                self.renew_cookies(env, plan, server_auth.header.as_ref());
            }
            let body = self.open_body(env).await?;
            let client = env.client(&self.network_partition, plan.attach_credentials)?;
            proxy_auth.for_proxy(self.challenge_proxy(env));
            self.drop_old_proxy_authorization(env);
            let request = self.hop_request(env, plan, &client, &server_auth, &proxy_auth, body)?;
            timing = Timing::requested(env.init);
            let resp = self
                .await_response(
                    env,
                    client,
                    request,
                    "net.get_with_redirects request failed",
                )
                .await?;
            timing.received();
            self.received(env, plan, &resp)?;
            // wasm32: the browser followed a redirect, so this is another URL's response.
            let followed = followed_to(&self.url, resp.url());
            let at = followed.as_ref().unwrap_or(&self.url);

            // A `304` answers a revalidation: the stored body stands, with the headers the
            // response carried written over the stored ones (RFC 9111 §4.3.4).
            match self.revalidated(env, plan, &resp, &timing, server_auth.header.as_ref())? {
                Some(ControlFlow::Continue(())) => {
                    // The `304` is not used, but its cookies are the jar's all the same.
                    if plan.attach_credentials {
                        report_set_cookie(env.policy, &self.url, resp.headers());
                    }
                    continue;
                }
                Some(ControlFlow::Break(response)) => break response,
                None => {}
            }

            // After the checks above: a response CORS refuses is blocked even when it asks for
            // credentials. A `407` from the hop's proxy has not had the CORS check yet.
            let Some(target) = AuthTarget::for_status(resp.status().as_u16()) else {
                // Neither the proxy nor the server objected: whatever each was sent is
                // accepted. Not when another URL answered: that says nothing of the first one.
                if followed.is_none() {
                    server_auth.accepted(env.policy, &self.url);
                }
                proxy_auth.accepted(env.policy, &self.url);
                break HopResponse::Network(resp);
            };
            // A server challenge means the proxy let the request through, so the proxy
            // credentials sent with it are accepted.
            if target == AuthTarget::Server {
                proxy_auth.accepted(env.policy, &self.url);
            }
            let slot = match target {
                AuthTarget::Server => &mut server_auth,
                AuthTarget::Proxy => &mut proxy_auth,
            };

            // Only the proxy carrying a plain-http hop can send a 407 we see: over https
            // the proxy's 407 fails the CONNECT tunnel and comes back as a send error. So a
            // 407 *response* on an https or direct hop is the origin server's, and
            // answering it would leak the proxy credentials (or the password dialog) to
            // any server that sends the status. wasm32: the browser owns the proxy.
            let proxy = self.challenge_proxy(env);
            let may_answer = match target {
                // Server credentials follow the request's credentials mode, and are only
                // attached to a chain the CORS regime left untainted. `Authorization` is not a
                // CORS-safelisted header, so adding it to a cors request would need a preflight
                // of its own, and adding it to a no-cors one would be a header markup cannot
                // produce. Navigations and requests without a document origin stay basic, and
                // those are the ones a browser shows its password dialog for. A challenge from
                // where the browser was redirected to is not answered: the retry goes to this
                // hop's URL, and the browser strips `Authorization` from a cross-origin redirect.
                AuthTarget::Server => {
                    plan.attach_credentials
                        && self.tainting == ResponseTainting::Basic
                        && followed.is_none()
                }
                // `Proxy-Authorization` never reaches the origin, so CORS and the credentials
                // mode don't apply; only whether there is a proxy to answer.
                AuthTarget::Proxy => proxy.is_some(),
            };
            let challenges =
                auth::parse_challenges(resp.headers(), target, at, slot.attempt, proxy.as_ref());
            let answer = if may_answer {
                slot.answer(env.policy, &challenges)
            } else {
                None
            };

            env.observer.on_event(NetEvent::AuthRequired {
                url: at.clone(),
                target,
                challenges,
                retried: answer.is_some(),
            });

            let Some((space, credentials, value)) = answer else {
                if target == AuthTarget::Proxy && proxy.is_some() {
                    self.check_cors(env, plan, resp.headers())?;
                }
                break HopResponse::Network(resp);
            };
            // The challenge is not returned, so its cookies are reported here or not at all.
            if plan.attach_credentials {
                report_set_cookie(env.policy, &self.url, resp.headers());
            }
            slot.header = Some(value);
            slot.unproven = Some((space, credentials));
            slot.attempt += 1;
            if target == AuthTarget::Server {
                self.reauthorized(env, plan, server_auth.header.as_ref());
            }
        };

        // The kept send carried this slot's header: it only changes before a retry.
        Ok(HopExchange::new(response, timing, server_auth.header))
    }

    /// The body for one send of the hop, with its length. Built fresh per send so a streamed body
    /// can be replayed on 307/308 and for an authenticated retry of this hop.
    async fn open_body(
        &self,
        env: &ChainEnv<'_>,
    ) -> Result<Option<(reqwest::Body, Option<u64>)>, NetError> {
        let Some(ref body) = self.body else {
            return Ok(None);
        };
        if body.as_bytes().is_some() {
            return Ok(Some(body.to_reqwest_body().await?));
        }
        // The client's timeout only starts with the send, so it is held to here as well.
        let limit = env.init.headers_timeout.or(env.init.timeout);
        let late = "request body not opened";
        let opened = self
            .within(env, limit, late, body.to_reqwest_body())
            .await?;
        Ok(Some(opened?))
    }

    /// The request for one send of the hop, reported as [`NetEvent::RequestSent`].
    fn hop_request(
        &self,
        env: &ChainEnv<'_>,
        plan: &HopPlan,
        client: &reqwest::Client,
        server_auth: &AuthSlot,
        proxy_auth: &AuthSlot,
        body: Option<(reqwest::Body, Option<u64>)>,
    ) -> Result<reqwest::Request, NetError> {
        // The credentials and conditional headers are added for the send only, so a redirect
        // from this hop starts from the caller's headers again.
        let mut hop_headers = self.headers.clone();
        for (target, slot) in [
            (AuthTarget::Server, server_auth),
            (AuthTarget::Proxy, proxy_auth),
        ] {
            if let Some(ref value) = slot.header {
                hop_headers.insert(target.credentials_header(), value.clone());
            }
        }
        self.add_send_headers(env, plan, &mut hop_headers);
        let mut req_builder = client
            .request(self.method.clone(), self.url.clone())
            .headers(hop_headers);
        // A per-request timeout replaces the client's for this request only, so it
        // can be set shorter or longer than the client-wide default. Redirects and
        // authenticated retries come back through here, so every hop gets a fresh one.
        if let Some(timeout) = env.init.timeout {
            req_builder = req_builder.timeout(timeout);
        }
        // A headers deadline takes over from the client's, which would also run over the
        // body: it is enforced in `await_response`, around the wait for the response.
        req_builder = platform::client_deadline(env, req_builder);
        req_builder = self.fetch_init(env, req_builder);
        if let Some((hop_body, explicit_len)) = body {
            // Set here rather than left to the connection, which would otherwise
            // compute the same number while encoding the request -- below any layer
            // holding a header map, and so below anything that could report it. A
            // stream needs it regardless, being unsized as far as the client knows.
            if let Some(len) = explicit_len {
                req_builder = req_builder.header(header::CONTENT_LENGTH, len);
            }
            req_builder = req_builder.body(hop_body);
        } else if self.method == Method::POST || self.method == Method::PUT {
            // Fetch §4.6: a POST or PUT without a body says so, which strict servers
            // require (RFC 9110 §8.6) and the connection would not add.
            req_builder = req_builder.header(header::CONTENT_LENGTH, 0);
        }
        // Built rather than sent straight away, so what is reported is the request the
        // client assembled rather than the arguments it was handed.
        //
        // Reported here rather than beside `Started`: the headers are only final for
        // this hop at this point. Credentials and conditional headers are added just
        // above, and a redirect starts over from the caller's set, so an earlier
        // event would describe a request that was never sent.
        //
        // `build()` does not merge the client's own default headers -- those are
        // applied when the request executes, which is after this. For a client built
        // by `Fetcher` that costs nothing, because every header it would default is
        // written by this crate before the request is assembled. The user agent is the
        // exception, since it is configured on the client and cannot be read back, so
        // `NetPolicy::with_user_agent` carries the value and it is filled in below.
        //
        // What is left is added by the connection and determined by the protocol:
        // `host` (or `:authority` over HTTP/2), and `transfer-encoding: chunked` on
        // HTTP/1.1 for a body of unknown length. Neither reaches a `reqwest::Request`,
        // and neither is guessed at here.
        let request = req_builder.build().map_err(|e| {
            send_error(
                e,
                &self.url,
                "net.get_with_redirects request build failed",
                env.observer,
                env.policy,
                None,
            )
        })?;
        let request = self.order_headers(env, request);
        env.observer.on_event(NetEvent::RequestSent {
            url: self.url.clone(),
            method: request.method().clone(),
            headers: reported_headers(env, &request),
        });
        Ok(request)
    }

    /// Sends `request` through `client` and waits for its response headers.
    async fn await_response(
        &self,
        env: &ChainEnv<'_>,
        client: reqwest::Client,
        request: reqwest::Request,
        what: &str,
    ) -> Result<reqwest::Response, NetError> {
        let sent = client.execute(request);
        let late = format!("{what}: no response headers");
        self.within(env, env.init.headers_timeout, &late, sent)
            .await?
            .map_err(|e| {
                let handshake = env.failed_tls_record(&e, &self.url);
                send_error(e, &self.url, what, env.observer, env.policy, handshake)
            })
    }

    /// Waits for `fut` for as long as neither the callers, the redirect budget nor `limit` give
    /// up on it. `late` says what had not happened when `limit` passed.
    async fn within<T>(
        &self,
        env: &ChainEnv<'_>,
        limit: Option<std::time::Duration>,
        late: &str,
        fut: impl std::future::Future<Output = T>,
    ) -> Result<T, NetError> {
        tokio::pin!(fut);
        let deadline = async {
            match self.redirect_deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(deadline);
        let limited = async {
            match limit {
                Some(timeout) => tokio::time::sleep(timeout).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(limited);

        tokio::select! {
            _ = env.cancel.cancelled() => {
                let reason = super::cancel_reason();
                env.observer.on_event(NetEvent::Cancelled { url: self.url.clone(), reason });
                Err(NetError::Cancelled(reason.into()))
            }
            _ = &mut deadline => {
                Err(NetError::Timeout(format!(
                    "redirect chain exceeded {:?} after {} redirects",
                    env.init.redirect_timeout.unwrap_or_default(),
                    self.redirects
                )))
            }
            _ = &mut limited => {
                Err(NetError::Transport(TransportError::new(
                    crate::net::transport::TransportErrorKind::Timeout,
                    format!("{late} within {:?}", limit.unwrap_or_default()),
                )))
            }
            r = &mut fut => Ok(r),
        }
    }

    /// What every response of the hop goes through, a challenge or a `304` included: the
    /// reports, the HSTS harvest and the CORS check. A `407` the hop's proxy sent and a `304` to a
    /// revalidation are not CORS-checked here.
    fn received(
        &self,
        env: &ChainEnv<'_>,
        plan: &mut HopPlan,
        resp: &reqwest::Response,
    ) -> Result<(), NetError> {
        // Report the HTTP version of every hop, not just the final response, so the fetcher's
        // per-origin limits also learn about intermediate origins. reqwest's wasm Response has
        // no version().
        platform::report_protocol(env, resp);

        // Per hop, like the other events in this loop: the first one marks
        // time-to-first-byte for the request, and a redirect chain reports each hop
        // it waited on. A hop served from the cache received no headers over the
        // wire and reports `Cache` instead.
        env.observer.on_event(NetEvent::ResponseHeaders {
            url: resp.url().clone(),
            status: resp.status().as_u16(),
            headers: resp.headers().clone(),
        });
        platform::report_connection(env, &self.url, resp);

        // A `101` is a final response only to a WebSocket handshake (Fetch §4.7,
        // HTTP-network fetch) or a request that asked for an upgrade itself. Any other is
        // a protocol switch nothing here speaks, not a response to hand on.
        if resp.status() == http::StatusCode::SWITCHING_PROTOCOLS
            && env.init.mode != RequestMode::Websocket
            && !self.headers.contains_key(header::UPGRADE)
        {
            return Err(NetError::Other(Arc::new(anyhow!(
                "101 Switching Protocols to a request that asked for no upgrade"
            ))));
        }

        self.check_response(env, plan, resp)?;
        Ok(())
    }

    /// Moves the chain on to where the redirect `hop` points, as the next hop will send it.
    fn follow_redirect(
        &mut self,
        env: &ChainEnv<'_>,
        hop: &HopResponse,
        attach_credentials: bool,
    ) -> Result<(), NetError> {
        // A redirect — resolve the Location header
        let status = hop.status();
        let from = match hop {
            HopResponse::Network(resp) => resp.url().clone(),
            HopResponse::Cached(_) => self.url.clone(),
        };

        // A redirect may tighten (or loosen) the policy for the rest of the chain. Every field
        // line is part of one list: the last token we understand wins across all of them, and
        // a bad element on any line fails the whole header.
        let lines: Option<Vec<&str>> = hop
            .headers()
            .get_all(&REFERRER_POLICY)
            .iter()
            .map(|v| v.to_str().ok())
            .collect();
        if let Some(updated) =
            lines.and_then(|lines| ReferrerPolicy::parse_header(&lines.join(",")))
        {
            self.referrer_policy = updated;
        }

        // Report Set-Cookie values on this hop to the jar before following the redirect —
        // login flows commonly set the session cookie on a 302.
        let cookies_set = attach_credentials && report_set_cookie(env.policy, &from, hop.headers());
        // The jar's cookies answered for this hop's URL and method. The next hop asks again for
        // its own (Fetch appends `Cookie` per request): another path can match other cookies,
        // and a method changed to `GET` other `SameSite` ones. A caller's own `Cookie` stays,
        // unless the hop set cookies, which the jar now has, or the redirect leaves the origin.
        if self.cookie_from_jar || cookies_set {
            self.headers.remove(header::COOKIE);
            self.cookie_from_jar = false;
        }

        let loc = hop
            .headers()
            .get(reqwest::header::LOCATION)
            .map(|v| location_text(v.as_bytes()))
            .ok_or_else(|| {
                NetError::Redirect(Arc::new(anyhow!(
                    "redirect status {} without Location header",
                    status
                )))
            })?;
        let loc = loc.as_str();

        let mut to = from
            .join(loc)
            .map_err(|e| NetError::Redirect(Arc::new(anyhow!("invalid redirect URL: {}", e))))?;
        // A `Location` without a fragment keeps the request's (Fetch §2.2.6 location URL,
        // RFC 9110 §10.2.2): a redirect of `/a#top` to `/b` leads to `/b#top`. From `url`, the
        // request's current URL: the response's has no fragment.
        if to.fragment().is_none() {
            to.set_fragment(self.url.fragment());
        } else {
            self.fragment_from_redirect = true;
        }

        // A `Location` with embedded `user:password` is refused for a cors-mode request, and
        // for any request when it points at another origin than the hop it came from: following
        // it would replay attacker-chosen credentials against the new target.
        //
        // Deliberately stricter than Fetch §4.5 steps 9-10, which only refuse a cors-mode
        // request whose Location's origin differs from the *request's* origin, or a chain whose
        // response tainting is already cors, and otherwise follow with the credentials kept.
        // Credentials in a redirect target are an attack pattern rather than something a site
        // relies on, and sonar strips them from what it follows anyway, so refusing more only
        // costs a redirect browsers would follow.
        if (!to.username().is_empty() || to.password().is_some())
            && (env.init.mode == RequestMode::Cors || from.origin() != to.origin())
        {
            // Reported without them: the error's text ends up in logs.
            strip_url_credentials(&mut to);
            return Err(blocked(
                env.observer,
                to,
                BlockReason::Cors(CorsError::CredentialedRedirect),
            ));
        }
        let location_credentials_removed = strip_url_credentials(&mut to);

        // Fetch §4.5 step 12: a 301 or 302 turns a `POST` into a `GET`, and a 303 every method
        // but `GET` and `HEAD`; the body goes with the method. Any other method, and every one
        // on a 307 or 308, goes on as it was, body included.
        let method_before = self.method.clone();
        let to_get = match status {
            301 | 302 => self.method == Method::POST,
            303 => self.method != Method::GET && self.method != Method::HEAD,
            _ => false,
        };
        if to_get {
            self.method = Method::GET;
            self.body = None;
            // The request-body-header names (Fetch §2.2.2), with the framing of the body gone.
            for name in [
                header::CONTENT_ENCODING,
                header::CONTENT_LANGUAGE,
                header::CONTENT_LOCATION,
                header::CONTENT_TYPE,
                header::CONTENT_LENGTH,
                header::TRANSFER_ENCODING,
            ] {
                self.headers.remove(name);
            }
        }

        // Strip credential headers when redirecting to a different origin (RFC 9110 §15.4).
        // Cookie will be re-applied from the jar at the start of the next hop.
        let mut stripped = Vec::new();
        if from.origin() != to.origin() {
            for h in SENSITIVE_REDIRECT_HEADERS {
                if self.headers.remove(h).is_none() {
                    continue;
                }
                // Only what the caller set and nothing puts back. Jar cookies are fetched again
                // for the new origin, and a computed `Referer` or `Origin` is recomputed.
                let reported = match *h {
                    header::COOKIE => !self.cookie_from_jar,
                    header::REFERER => env.init.referrer.is_none(),
                    header::ORIGIN => env.init.origin.is_none(),
                    _ => true,
                };
                if reported {
                    stripped.push(h.clone());
                }
            }
            self.cookie_from_jar = false;
        }

        // Fetch's redirect-taint, per hop: a redirect to another origin from a hop that was
        // itself not the request's origin taints the chain, and `Origin` reads `null` from
        // then on. The first cross-origin hop still sends the real origin, which CORS needs.
        if let Some(ref o) = env.init.origin {
            if to.origin() != from.origin() && *o != from.origin() {
                self.origin_tainted = true;
            }
        }

        env.observer.on_event(NetEvent::Redirected {
            from,
            to: to.clone(),
            status,
        });

        // After `Redirected`, so the stream first says where the chain goes, then how the hop changed.
        if location_credentials_removed {
            modified(env.observer, &to, RequestChange::UrlCredentialsRemoved);
        }
        if method_before != self.method {
            modified(
                env.observer,
                &to,
                RequestChange::MethodDowngraded {
                    from: method_before,
                    to: self.method.clone(),
                },
            );
        }
        if !stripped.is_empty() {
            modified(
                env.observer,
                &to,
                RequestChange::SensitiveHeadersStripped { headers: stripped },
            );
        }

        self.url_list.push(std::mem::replace(&mut self.url, to));
        self.redirects += 1;
        Ok(())
    }
}

/// Perform a GET request, following redirects up to MAX_REDIRECTS times, while sending out net events.
///
/// Follow a chain of HTTP redirects, returning the first non-redirect response.
///
/// - `init.method` and `init.body` are preserved on 307/308; downgraded to GET (body dropped)
///   on 301/302/303, matching browser behaviour (RFC 7231 §6.4).
/// - `Authorization` and `Cookie` are stripped on cross-origin redirects (RFC 9110 §15.4);
///   the cookie jar is re-queried for the new origin.
/// - Only `http` and `https` targets are followed; other schemes are rejected.
/// - Credentials embedded in the URL (`user:password@`) are dropped, from the initial URL
///   and from every `Location`, so the client never turns them into an `Authorization`
///   header. A cross-origin or cors-mode `Location` with credentials is refused outright.
/// - Insecure hops requested by a secure `init.origin` are blocked or upgraded per
///   `init.mixed_content`, re-evaluated at every hop so a redirect cannot escape the check.
/// - `Referer` is recomputed at every hop, since the same-origin and downgrade determinations
///   change as the chain moves, from the referrer the previous hop sent (Fetch, main fetch step
///   9): `init.referrer` on the first hop, and what was left of it after that. A referrer once
///   reduced to its origin, or withheld, stays so for the rest of the chain. A
///   `Referrer-Policy` header on a 3xx response replaces the policy for the remaining hops, but
///   cannot bring back what an earlier hop already cut.
/// - `Origin` and the `Sec-Fetch-*` headers are likewise recomputed at every hop from
///   `init.origin`, `init.destination`, and `init.mode`. `Sec-Fetch-Site` only degrades across
///   the chain, and `Origin` collapses to `null` once the chain redirects away from an origin
///   the request had already left — see [`fetch_metadata`](mod@crate::net::fetch_metadata).
/// - Every upgrade to `https` is reported as [`NetEvent::SecurityUpgraded`], and every other
///   change a policy makes to a hop as [`NetEvent::RequestModified`].
/// - `policy.transport.url_allowed` and `policy.cookies.cookies_for` are called at every hop.
/// - A `401`/`407` hop is re-sent with credentials from the credential store or
///   `policy.auth.on_auth_challenge` (see [`auth`](mod@crate::net::auth)); only a response that is
///   not a challenge continues through the chain.
/// - `Set-Cookie` values of every response are reported via `policy.cookies.on_cookies`, and the
///   jar is re-queried for the next hop and before a hop is sent again.
/// - CORS is enforced per hop when `init.origin` is set — the same-origin/no-cors mode rules
///   before sending, a preflight (with `policy.cache.cors_preflight` as its cache) when the method or
///   headers need one, and the CORS check on every response of a cors-tainted chain. The chain's
///   final [`ResponseTainting`] is returned beside the response — see
///   [`cors`](mod@crate::net::cors).
pub(super) async fn get_with_redirects(
    client: ClientSlot,
    start: StartUrl,
    mut init: RequestInit,
    cancel: CancellationToken,
    observer: Arc<dyn NetObserver + Send + Sync>,
    policy: NetPolicy,
) -> Result<ChainOutcome, NetError> {
    let resumed = init.background_revalidation.is_some();
    let mut chain = HopChain::start(start, &mut init, &observer)?;
    let env = ChainEnv::new(&client, &init, &cancel, &observer, &policy, resumed);

    // One request more than the limit: the chain may follow MAX_REDIRECTS redirects, and only a
    // redirect after those is an error (Fetch, HTTP-redirect fetch: a network error when the
    // count is already 20).
    while chain.redirects <= MAX_REDIRECTS {
        let revalidation = chain.revalidation_start(&env);
        let before_hsts = chain.secure_url(&env)?;
        chain.enter_network_partition(&env);
        chain.check_ip_literal(&env).await?;
        chain.enter_cors_regime(&env)?;
        chain.set_referrer(&env, &before_hsts);
        let hop_site = chain.set_fetch_metadata(&env);
        let preflight = chain.preflight(&env, hop_site).await?;
        let attach_credentials = chain.attach_credentials(&env);
        let upfront = chain.upfront_credentials(&env, attach_credentials);
        let mut plan = chain.plan(&env, attach_credentials, upfront, preflight, revalidation)?;

        let exchange = chain.exchange(&env, &mut plan).await?;
        chain.followed(&env, &exchange.response)?;
        chain.invalidate_cache(&env, &exchange.response, &plan);

        let peer_addr = match &exchange.response {
            HopResponse::Network(resp) => origin_peer(resp, &chain.url, &policy),
            HopResponse::Cached(entry) => entry.peer_addr,
        };
        let tls = match &exchange.response {
            HopResponse::Network(resp) => env.tls_record(resp, &chain.url),
            HopResponse::Cached(entry) => entry.tls.clone(),
        };

        // Whether this response may be stored. The body is not here yet: a redirect has none
        // worth keeping and is stored right away, while the final response's write waits for the
        // reader of its body.
        let pending_store = chain.pending_store(&env, &plan, &exchange, peer_addr, tls.clone());
        let request_deadline = exchange.request_deadline;
        let hop = exchange.response;

        // Fetch §4.5 steps 3-5, the location URL: a redirect without a `Location` is the
        // response, returned as it is, and one with more than one is a network error. The field
        // lines are counted, not split on commas: a URL may hold a comma.
        let locations = hop.headers().get_all(header::LOCATION).iter().count();
        if hop.is_redirection() && locations > 1 {
            return Err(NetError::Redirect(Arc::new(anyhow!(
                "redirect status {} with {} Location headers",
                hop.status(),
                locations
            ))));
        }
        if !hop.is_redirection() || locations == 0 {
            if attach_credentials {
                report_set_cookie(&policy, &chain.url, hop.headers());
            }
            return Ok(ChainOutcome {
                response: hop,
                url: chain.url,
                method: chain.method,
                tainting: chain.tainting,
                peer_addr,
                tls,
                store: pending_store,
                request_deadline,
                fragment_from_redirect: chain.fragment_from_redirect,
            });
        }

        // The budget starts here rather than at the first request, so a request that is not
        // redirected is bounded by the request timeout alone.
        if chain.redirect_deadline.is_none() {
            chain.redirect_deadline = init
                .redirect_timeout
                .map(|budget| tokio::time::Instant::now() + budget);
        }

        // A redirect is stored now: the caller never sees its body, and a stored `301` lets the
        // next fetch skip the hop entirely.
        if let Some(store) = pending_store {
            store.commit(Bytes::new(), &observer);
        }

        chain.follow_redirect(&env, &hop, attach_credentials)?;
    }

    Err(NetError::Redirect(Arc::new(anyhow!("too many redirects"))))
}

/// The headers to report for `request`: its own, and the user agent the client adds to it.
fn reported_headers(env: &ChainEnv<'_>, request: &reqwest::Request) -> HeaderMap {
    let mut reported = request.headers().clone();
    // Only when the assembled request does not already carry one: a header set
    // per-request wins over the client default, and reporting the default over
    // the top of it would be a lie in the one direction that matters.
    if let Some(ref ua) = env.policy.user_agent {
        reported
            .entry(http::header::USER_AGENT)
            .or_insert(ua.clone());
    }
    reported
}

/// Where a response to `sent` came from when that is somewhere else, as on wasm32, where the
/// browser follows redirects itself. The browser's response URL has no fragment, so `sent`'s is
/// kept, as a redirect keeps it (Fetch §2.2.6). `None` for the hop's own response.
fn followed_to(sent: &Url, response: &Url) -> Option<Url> {
    if sent == response {
        return None;
    }
    let mut sent_bare = sent.clone();
    sent_bare.set_fragment(None);
    let mut response_bare = response.clone();
    response_bare.set_fragment(None);
    if sent_bare == response_bare {
        return None;
    }
    if response.fragment().is_none() {
        response_bare.set_fragment(sent.fragment());
    }
    Some(response_bare)
}

/// The referrer to hand the browser's `fetch()`. The browser takes one of the page's own origin
/// only and puts the page's URL in place of any other, which with `unsafe-url` is the page's
/// full URL. Such a referrer is not sent at all, as when the page's origin is unknown.
#[cfg(any(test, target_arch = "wasm32"))]
fn browser_referrer(source: Option<Url>, page_origin: Option<&str>) -> Option<Url> {
    source.filter(|url| Some(url.origin().ascii_serialization().as_str()) == page_origin)
}

#[cfg(test)]
mod tests {
    use super::{browser_referrer, followed_to};
    use url::Url;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn a_response_from_the_sent_url_was_not_followed() {
        assert_eq!(
            followed_to(&url("https://a.test/x"), &url("https://a.test/x")),
            None
        );
        // The browser drops the fragment from the response URL.
        assert_eq!(
            followed_to(&url("https://a.test/x#top"), &url("https://a.test/x")),
            None
        );
    }

    #[test]
    fn a_followed_response_keeps_the_sent_fragment() {
        assert_eq!(
            followed_to(&url("https://a.test/x"), &url("https://b.test/y")),
            Some(url("https://b.test/y"))
        );
        assert_eq!(
            followed_to(&url("https://a.test/x#top"), &url("https://a.test/y")),
            Some(url("https://a.test/y#top"))
        );
    }

    #[test]
    fn the_browser_gets_a_referrer_of_the_page_origin_only() {
        let page = Some("https://app.test");
        let same = url("https://app.test/doc?q=1");
        assert_eq!(
            browser_referrer(Some(same.clone()), page),
            Some(same.clone())
        );
        assert_eq!(
            browser_referrer(Some(url("https://other.test/doc")), page),
            None
        );
        assert_eq!(
            browser_referrer(Some(url("http://app.test/doc")), page),
            None
        );
        assert_eq!(browser_referrer(Some(same), None), None);
        assert_eq!(browser_referrer(None, page), None);
    }
}
