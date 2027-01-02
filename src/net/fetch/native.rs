//! The fetch layer's native side: the HTTP cache's pending writes, CORS preflight grants, header
//! order, body decoding and what the client knows about TLS, proxies and peers. On wasm32 the
//! browser's `fetch()` does all of this itself, and `wasm.rs` stands in with the same items.

use super::NetPolicy;
use crate::net::cache::{self, CacheKey, CacheOutcome, HttpCache};
use crate::net::cors::{self, CorsPreflightCache, PreflightKey};
use crate::net::decode::Coding;
use crate::net::events::NetEvent;
use crate::net::observer::NetObserver;
use crate::net::proxy::ProxyRoutes;
use crate::net::tls::TlsRecord;
use crate::net::transport::DnsFailureKind;
use crate::net::types::{BlockReason, ConnectionPeer, NetError};
use bytes::{Bytes, BytesMut};
use futures_util::stream::BoxStream;
use futures_util::{Stream, StreamExt};
use http::{header, HeaderMap, HeaderName, Method};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

/// Builds a client with a pool of its own that goes by the given proxies.
type BuildClientFn = Arc<dyn Fn(&ProxyRoutes) -> anyhow::Result<reqwest::Client> + Send + Sync>;

/// Most network partitions a [`ClientSet`] keeps clients for.
const MAX_PARTITIONS: usize = 128;

/// A client per network partition and credentials flag, each built when it is first asked for.
/// A connection is identified by those two and its origin (Fetch section 2.6), and a client
/// shares its connections between all requests to an origin.
pub(crate) struct ClientSet {
    build: BuildClientFn,
    /// The proxies the clients go by, which what they send is judged by too.
    routes: Arc<ProxyRoutes>,
    /// How long the clients keep an idle connection. `None`: until the server closes it.
    pool_idle_timeout: Option<Duration>,
    partitions: Mutex<HashMap<String, PartitionClients>>,
}

/// The clients of one network partition.
struct PartitionClients {
    with_credentials: Option<reqwest::Client>,
    without_credentials: Option<reqwest::Client>,
    /// When one of them was last asked for.
    used: Instant,
}

impl ClientSet {
    pub(crate) fn new(
        build: BuildClientFn,
        routes: Arc<ProxyRoutes>,
        pool_idle_timeout: Option<Duration>,
    ) -> Self {
        Self {
            build,
            routes,
            pool_idle_timeout,
            partitions: Mutex::default(),
        }
    }

    /// A set like this one but for its proxies, without clients yet. Fails if a client cannot be
    /// built with `routes`, rather than leaving that to the first send.
    pub(crate) fn with_routes(&self, routes: Arc<ProxyRoutes>) -> anyhow::Result<Self> {
        (self.build)(&routes)?;
        Ok(Self::new(
            self.build.clone(),
            routes,
            self.pool_idle_timeout,
        ))
    }

    pub(crate) fn routes(&self) -> &Arc<ProxyRoutes> {
        &self.routes
    }

    /// `client` for every request.
    #[cfg(test)]
    pub(crate) fn of(client: reqwest::Client) -> Self {
        let build = move |_: &ProxyRoutes| Ok(client.clone());
        Self::new(Arc::new(build), Arc::new(ProxyRoutes::Disabled), None)
    }

    /// The client for requests in `partition`, with or without credentials.
    ///
    /// A new partition takes the place of those last asked for longer ago than an idle connection
    /// is kept, and past [`MAX_PARTITIONS`] of the one asked for longest ago. A send under way in
    /// one of them has a client of its own and goes on, but its connection is not reused.
    pub(crate) fn client(
        &self,
        partition: &str,
        credentials: bool,
    ) -> anyhow::Result<reqwest::Client> {
        // Dropped after the lock is given back, as dropping a client closes its idle connections.
        let mut dropped = Vec::new();
        let mut partitions = self.partitions.lock();
        let now = Instant::now();
        if !partitions.contains_key(partition) {
            if let Some(timeout) = self.pool_idle_timeout {
                dropped.extend(
                    partitions.extract_if(|_, clients| now.duration_since(clients.used) > timeout),
                );
            }
            if partitions.len() >= MAX_PARTITIONS {
                let oldest = partitions
                    .iter()
                    .min_by_key(|(_, clients)| clients.used)
                    .map(|(name, _)| name.clone());
                dropped.extend(oldest.and_then(|name| partitions.remove_entry(&name)));
            }
        }
        let clients = partitions
            .entry(partition.to_string())
            .or_insert_with(|| PartitionClients {
                with_credentials: None,
                without_credentials: None,
                used: now,
            });
        clients.used = now;
        let client = if credentials {
            &mut clients.with_credentials
        } else {
            &mut clients.without_credentials
        };
        match client {
            Some(client) => Ok(client.clone()),
            None => Ok(client.insert((self.build)(&self.routes)?).clone()),
        }
    }
}

/// The host of `url` when it is an IP literal, without brackets.
pub(super) fn ip_literal(url: &Url) -> Option<String> {
    match url.host()? {
        url::Host::Ipv4(a) => Some(a.to_string()),
        url::Host::Ipv6(a) => Some(a.to_string()),
        url::Host::Domain(_) => None,
    }
}

/// Whether `resp`'s connection was accepted through the override store. Needs a client built
/// with `tls_info`, which the fetcher does when overrides are enabled.
///
/// reqwest leaves the certificate out for `https` through a proxy. Then a host that any
/// connection was let through for counts as accepted, and every host does when the policy does
/// not know which ones were.
pub(super) fn over_accepted_override(policy: &NetPolicy, resp: &reqwest::Response) -> bool {
    let url = resp.url();
    let (Some(store), Some(host)) = (
        policy.transport.tls_overrides.as_ref(),
        // The verifier's name for an IPv6 address has no brackets.
        ip_literal(url).or_else(|| url.host_str().map(str::to_string)),
    ) else {
        return false;
    };
    let info = resp.extensions().get::<reqwest::tls::TlsInfo>();
    match info.and_then(|info| info.peer_certificate()) {
        Some(der) => store.is_accepted(&host, &crate::net::tls::fingerprint(der)),
        None => {
            let hosts = policy.transport.hosts_let_through.as_ref();
            url.scheme() == "https" && hosts.is_none_or(|hosts| hosts.may_contain(&host))
        }
    }
}

/// A preflight grant a hop is relying on, dropped from the cache unless the hop's response
/// passes its CORS check (Fetch §4.4, main fetch: "If corsWithPreflightResponse is a network
/// error, then clear cache entries using request"). Every way a hop can fail after its grant
/// returns early, so the drop is what catches them all.
pub(super) struct PreflightGrant {
    pub(super) cache: Arc<dyn CorsPreflightCache>,
    pub(super) key: PreflightKey,
    pub(super) kept: bool,
}

impl PreflightGrant {
    /// The hop's response passed: the grant stays cached.
    pub(super) fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for PreflightGrant {
    fn drop(&mut self) {
        if !self.kept {
            self.cache.clear(&self.key);
        }
    }
}

/// `headers` without the forbidden request headers (Fetch §2.2.2).
pub(super) fn without_forbidden(headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        if !cors::is_forbidden_request_header_value(name, value) {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

/// Reorder `headers` so the names in `order` come first (all values of a name together), with
/// the remaining headers after them in insertion order. Names without a header are skipped;
/// duplicates in `order` count once. hyper writes headers in map order, so this is the wire
/// order.
pub(super) fn apply_header_order(headers: &mut HeaderMap, order: &[HeaderName]) {
    if order.is_empty() {
        return;
    }
    let original = std::mem::take(headers);
    let mut ordered = HeaderMap::with_capacity(original.len());
    for name in order {
        if ordered.contains_key(name) {
            continue;
        }
        for value in original.get_all(name) {
            ordered.append(name.clone(), value.clone());
        }
    }
    for (name, value) in original.iter() {
        if !order.contains(name) {
            ordered.append(name.clone(), value.clone());
        }
    }
    *headers = ordered;
}

/// The `Host` value hyper-util would add for `url`: host, plus the port if not the default.
pub(super) fn host_header_value(url: &Url) -> Option<http::HeaderValue> {
    let host = url.host_str()?;
    let value = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    http::HeaderValue::from_str(&value).ok()
}

/// Apply `order` to the request's headers. No-op when `order` is `None`.
///
/// reqwest appends the default `user-agent` and hyper-util the `host` at execute time, after
/// anything we can reorder, so both are inserted here (if absent) with the values they would
/// get. `host` only when `place_host`: hyper-util adds it on HTTP/1 connections only, and we
/// don't know the connection yet, so the caller decides from what it has seen of the origin.
pub(super) fn order_hop_headers(
    mut request: reqwest::Request,
    order: Option<&[HeaderName]>,
    user_agent: Option<&http::HeaderValue>,
    place_host: bool,
) -> reqwest::Request {
    let Some(order) = order else {
        return request;
    };
    let host = if place_host {
        host_header_value(request.url())
    } else {
        None
    };
    let headers = request.headers_mut();
    if let Some(ua) = user_agent {
        headers.entry(header::USER_AGENT).or_insert(ua.clone());
    }
    if let Some(host) = host {
        headers.entry(header::HOST).or_insert(host);
    }
    apply_header_order(headers, order);
    request
}

/// The client's timeout for a request whose [`RequestInit::headers_timeout`] bounds the wait
/// for headers instead: long enough never to end a body, which its own timeouts bound.
pub(super) const NO_CLIENT_DEADLINE: Duration = Duration::from_secs(365 * 24 * 3600);

/// Copies a body on its way to the caller so it can be written to the cache when the stream ends.
///
/// Only a complete body is stored. A fetch that is cancelled, fails, or is dropped mid-stream
/// drops the collector instead, which leaves the cache as it was. A body that grows past the
/// cache's ceiling is refused, see [`PendingStore::refuse`], and no longer copied.
pub(super) struct CacheCollector {
    /// The write to perform on EOF. Taken away when the body turns out to be too large.
    store: Option<PendingStore>,
    /// Body bytes so far, starting with the peek window the caller already read.
    body: BytesMut,
    /// Ceiling from [`PendingStore::max_bytes`].
    limit: usize,
}

impl CacheCollector {
    /// Collector for `store`, seeded with the bytes read before the reader was built.
    pub(super) fn new(store: PendingStore, prefix: &[u8]) -> Self {
        let limit = store.max_bytes();
        let mut body = BytesMut::with_capacity(prefix.len());
        body.extend_from_slice(prefix);
        let mut collector = Self {
            store: Some(store),
            body,
            limit,
        };
        collector.enforce_limit();
        collector
    }

    /// Record bytes handed to the caller.
    pub(super) fn feed(&mut self, chunk: &[u8]) {
        if self.store.is_none() {
            return;
        }
        self.body.extend_from_slice(chunk);
        self.enforce_limit();
    }

    /// Give up on a body the cache would refuse anyway, and stop holding it in memory.
    fn enforce_limit(&mut self) {
        if self.body.len() > self.limit {
            if let Some(store) = self.store.take() {
                store.refuse();
            }
            self.body = BytesMut::new();
        }
    }

    /// Write the complete body to the cache.
    pub(super) fn commit(&mut self, observer: &Arc<dyn NetObserver + Send + Sync>) {
        if let Some(store) = self.store.take() {
            store.commit(exact(std::mem::take(&mut self.body)), observer);
        }
    }
}

/// `body` frozen without its spare capacity, which the cache charges nothing for: a grown
/// buffer can hold up to twice its length.
fn exact(body: BytesMut) -> Bytes {
    if body.capacity() > body.len() {
        Bytes::copy_from_slice(&body)
    } else {
        body.freeze()
    }
}

/// Whether only the end of the connection ends the body of `resp`, the response from `url` to a
/// `method` request (RFC 9112 §6.3), so that one cut off looks whole. Over TLS a connection that
/// is cut off is an error, and HTTP/2 marks the end of every body.
pub(super) fn ends_with_connection(method: &Method, url: &Url, resp: &reqwest::Response) -> bool {
    if url.scheme() != "http"
        || resp.version() > http::Version::HTTP_11
        || super::is_bodiless(method, resp.status().as_u16())
    {
        return false;
    }
    let headers = resp.headers();
    // Codings that do not end in `chunked` leave the end to the connection too, whatever the
    // `Content-Length` says.
    match headers
        .get_all(header::TRANSFER_ENCODING)
        .iter()
        .next_back()
    {
        Some(codings) => !codings
            .as_bytes()
            .rsplit(|b| *b == b',')
            .next()
            .is_some_and(|last| last.trim_ascii().eq_ignore_ascii_case(b"chunked")),
        None => !headers.contains_key(header::CONTENT_LENGTH),
    }
}

/// A storable response whose body has not been read yet.
///
/// `get_with_redirects` decides whether a response may be cached from its headers, but the body
/// only arrives later, in whichever consumer reads it. This carries that decision until then;
/// dropping it (a cancelled or failed fetch) leaves the cache as it was.
pub(crate) struct PendingStore {
    pub(super) cache: Arc<dyn HttpCache>,
    pub(super) key: CacheKey,
    pub(super) url: Url,
    pub(super) status: u16,
    pub(super) response_headers: HeaderMap,
    pub(super) request_headers: HeaderMap,
    pub(super) decoded: bool,
    pub(super) requested_at: time::OffsetDateTime,
    pub(super) received_at: time::OffsetDateTime,
    pub(super) peer_addr: Option<std::net::SocketAddr>,
    pub(super) tls: Option<Arc<TlsRecord>>,
}

impl PendingStore {
    /// Largest body the cache behind this will accept.
    pub(crate) fn max_bytes(&self) -> usize {
        let max = self.cache.max_entry_bytes();
        if cache::is_bare(&self.response_headers) {
            max.min(self.cache.max_history_page_bytes())
        } else {
            max
        }
    }

    /// The body is over what the cache accepts, or the cache refused the entry. The response is
    /// newer than what is stored for the URL all the same, so that goes.
    pub(crate) fn refuse(self) {
        if cache::outdates_stored(self.status) {
            self.cache.invalidate(&self.key);
        }
    }

    /// This store with `decoded` set: whether a coding of the body was undone.
    pub(crate) fn decoded(mut self, decoded: bool) -> Self {
        self.decoded = decoded;
        self
    }

    /// Write the response to the cache now that its body is complete, and report it if the cache
    /// stored it.
    pub(crate) fn commit(self, body: Bytes, observer: &Arc<dyn NetObserver + Send + Sync>) {
        let max_bytes = self.max_bytes();
        let mut entry = cache::entry_from_response(
            self.status,
            &self.response_headers,
            &self.request_headers,
            body,
            self.decoded,
            self.requested_at,
            self.received_at,
        );
        entry.peer_addr = self.peer_addr;
        entry.tls = self.tls.clone();
        // The ceiling of a page kept for going back counts more than the body.
        if entry.is_history_only() && cache::charge(&self.key, &entry) > max_bytes {
            return;
        }
        if self.cache.put(self.key.clone(), Arc::new(entry)) {
            observer.on_event(NetEvent::Cache {
                url: self.url,
                outcome: CacheOutcome::Stored,
            });
        } else {
            self.refuse();
        }
    }
}
/// A response body as the fetch layer passes it on.
pub(super) type BodyStream = BoxStream<'static, Result<Bytes, NetError>>;

/// Boxes `stream` as a [`BodyStream`].
pub(super) fn boxed<S>(stream: S) -> BodyStream
where
    S: Stream<Item = Result<Bytes, NetError>> + Send + 'static,
{
    stream.boxed()
}

/// The codings to undo on a body the caller wants decoded, with the headers and length the
/// caller then gets.
pub(super) fn decoding(
    auto_decode: bool,
    bodiless: bool,
    headers: HeaderMap,
    content_length: Option<u64>,
) -> (Option<Vec<Coding>>, HeaderMap, Option<u64>) {
    let codings = if auto_decode && !bodiless {
        crate::net::decode::codings(&headers).filter(|c| !c.is_empty())
    } else {
        None
    };
    let (headers, content_length) = match codings {
        Some(_) => {
            let mut headers = headers;
            headers.remove(header::CONTENT_ENCODING);
            headers.remove(header::CONTENT_LENGTH);
            (headers, None)
        }
        None => (headers, content_length),
    };
    (codings, headers, content_length)
}

/// `body_stream` with `codings` undone, which ends in a timeout at `deadline`.
pub(super) fn decode<S>(
    body_stream: S,
    codings: Option<Vec<Coding>>,
    deadline: Option<tokio::time::Instant>,
) -> BodyStream
where
    S: Stream<Item = Result<Bytes, NetError>> + Send + 'static,
{
    match codings {
        Some(codings) => crate::net::decode::decode(body_stream.boxed(), codings, deadline),
        None => body_stream.boxed(),
    }
}

/// What a failed send says beyond a transport error: a TLS failure, a lookup the resolver's
/// policy refused, or a proxy that wants credentials.
pub(super) fn classify_send_error(
    e: &reqwest::Error,
    url: &Url,
    observer: &Arc<dyn NetObserver + Send + Sync>,
    policy: &NetPolicy,
    handshake: Option<Arc<TlsRecord>>,
) -> Option<NetError> {
    // First: a failed lookup connected nothing, whatever error the resolver wrapped. A refusal
    // blocks; any other stays a transport error that carries the lookup's kind, so a TLS error
    // from a resolver's own upstream (DNS over HTTPS) is not reported as the destination's.
    match crate::net::transport::dns_failure(e).map(|failure| failure.kind) {
        Some(DnsFailureKind::Refused) => {
            return Some(super::blocked(
                observer,
                url.clone(),
                BlockReason::DnsPolicy,
            ))
        }
        Some(_) => return None,
        None => {}
    }
    let proxy = policy.proxy.proxy_for.as_ref().and_then(|f| f(url));
    let via_tls_proxy = proxy.as_ref().is_some_and(|p| p.scheme() == "https");
    if let Some(tls) = crate::net::tls::classify(e, url, via_tls_proxy, handshake) {
        observer.on_event(NetEvent::TlsFailed {
            url: url.clone(),
            error: tls.clone(),
        });
        return Some(NetError::Tls(tls));
    }
    // Without a proxy to name, the tunnel failure stays a connect failure.
    if crate::net::transport::is_proxy_auth_required(e) {
        if let Some(proxy) = proxy {
            return Some(NetError::ProxyAuthRequired {
                proxy: Arc::new(proxy),
                url: url.clone(),
            });
        }
    }
    None
}

/// The peer `resp` was read from, as [`FetchResultMeta::peer_addr`] reports it: `None` when
/// the request to `url` went through a proxy, whose address says nothing about the host's, or
/// when the policy cannot say whether it did.
///
/// [`FetchResultMeta::peer_addr`]: crate::net::types::FetchResultMeta::peer_addr
pub(super) fn origin_peer(
    resp: &reqwest::Response,
    url: &Url,
    policy: &NetPolicy,
) -> Option<std::net::SocketAddr> {
    match connection_peer(resp, url, policy) {
        ConnectionPeer::Origin(addr) => Some(addr),
        _ => None,
    }
}

/// The other end of the connection `resp` was read from, for the request to `url`.
pub(super) fn connection_peer(
    resp: &reqwest::Response,
    url: &Url,
    policy: &NetPolicy,
) -> ConnectionPeer {
    let (Some(proxied), Some(addr)) = (&policy.proxy.proxied, resp.remote_addr()) else {
        return ConnectionPeer::Unknown;
    };
    if proxied(url) {
        ConnectionPeer::Proxy(addr)
    } else {
        ConnectionPeer::Origin(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::cache::InMemoryHttpCache;
    use crate::net::test_support::{
        tunnel, RecordingObserver, RouteConfig, TestServer, TunnelKind,
    };
    use crate::net::tls::{
        fingerprint, HostsLetThrough, InMemoryTlsOverrideStore, TlsOverrideStore, TlsVerdict,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Without a certificate on the response, the hosts let through decide: a fetcher that let
    /// nothing through still caches what a proxy brings. A policy that was not given them, as
    /// one made with the public functions, takes every host for let through.
    #[tokio::test]
    async fn a_proxied_response_counts_only_for_a_host_let_through() {
        let srv = TestServer::new()
            .tls("tls.test")
            .route("/", RouteConfig::ok(b"x".to_vec()))
            .start()
            .await;
        let plain = TestServer::new()
            .route("/", RouteConfig::ok(b"x".to_vec()))
            .start()
            .await;
        let proxy = tunnel(TunnelKind::HttpConnect, "127.0.0.1:0", srv.socket_addr()).await;
        let proxied = reqwest::Client::builder()
            .tls_info(true)
            .tls_certs_only([reqwest::Certificate::from_pem(srv.cert_pem().unwrap()).unwrap()])
            .proxy(reqwest::Proxy::https(format!("http://{proxy}")).unwrap())
            .build()
            .unwrap();
        let https = proxied.get(srv.url("/")).send().await.unwrap();
        let http = proxied.get(plain.url("/")).send().await.unwrap();

        // What the store says of the certificate is not asked: there is none on the response.
        let store = Arc::new(InMemoryTlsOverrideStore::new());
        store.accept("other.test", fingerprint(srv.cert_der().unwrap()));
        let with_store = || NetPolicy::default().with_tls_overrides(Some(store.clone()));
        let knowing = |host: &str| {
            let hosts = Arc::new(HostsLetThrough::default());
            hosts.add(host);
            with_store().with_hosts_let_through(hosts)
        };
        assert!(!over_accepted_override(&knowing("other.test"), &https));
        assert!(over_accepted_override(&knowing("tls.test"), &https));

        assert!(over_accepted_override(&with_store(), &https));
        let mut by_field = NetPolicy::default();
        by_field.transport.tls_overrides = Some(store.clone());
        assert!(over_accepted_override(&by_field, &https));

        assert!(!over_accepted_override(&NetPolicy::default(), &https));
        assert!(!over_accepted_override(&with_store(), &http));
    }

    #[test]
    fn a_body_without_a_length_ends_with_the_connection_over_plain_http_1() {
        use http::Version;
        let ends = |method: Method, url: &str, version, status: u16, fields: &[(&str, &str)]| {
            let mut resp = http::Response::builder().version(version).status(status);
            for (name, value) in fields {
                resp = resp.header(*name, *value);
            }
            let resp = reqwest::Response::from(resp.body("").unwrap());
            ends_with_connection(&method, &Url::parse(url).unwrap(), &resp)
        };
        let (http, https) = ("http://a.test/", "https://a.test/");
        for version in [Version::HTTP_10, Version::HTTP_11] {
            assert!(ends(Method::GET, http, version, 200, &[]), "{version:?}");
            assert!(!ends(Method::GET, https, version, 200, &[]), "{version:?}");
        }
        assert!(!ends(Method::GET, http, Version::HTTP_2, 200, &[]));
        assert!(!ends(Method::HEAD, http, Version::HTTP_11, 200, &[]));
        assert!(!ends(Method::GET, http, Version::HTTP_11, 204, &[]));
        let (coding, length) = ("transfer-encoding", "content-length");
        for (fields, expected) in [
            (&[(length, "0")][..], false),
            (&[(coding, "chunked")], false),
            (&[(coding, "gzip , Chunked ")], false),
            (&[(coding, "gzip"), (coding, "chunked")], false),
            (&[(coding, "gzip")], true),
            (&[(coding, "gzip"), (length, "4")], true),
            (&[("content-encoding", "gzip")], true),
        ] {
            let ends = ends(Method::GET, http, Version::HTTP_11, 200, fields);
            assert_eq!(ends, expected, "{fields:?}");
        }
    }

    /// The TLS record counts towards the ceiling of a page kept for going back, so one that only
    /// its record brings over it is not reported as stored.
    #[test]
    fn a_kept_page_over_its_ceiling_by_the_tls_record_is_not_reported() {
        for (chain, stored) in [(0, 1), (4096, 0)] {
            let cache = InMemoryHttpCache::new().with_history_limit(4096);
            let cache = Arc::new(cache);
            let url = Url::parse("https://a.test/").unwrap();
            let now = time::OffsetDateTime::UNIX_EPOCH;
            let record = TlsRecord::new(vec![vec![0; chain]], "a.test", TlsVerdict::Trusted, now);
            let store = PendingStore {
                cache: cache.clone(),
                key: CacheKey::new(&http::Method::GET, &url),
                url,
                status: 200,
                response_headers: HeaderMap::new(),
                request_headers: HeaderMap::new(),
                decoded: false,
                requested_at: now,
                received_at: now,
                peer_addr: None,
                tls: Some(Arc::new(record)),
            };
            let observer = Arc::new(RecordingObserver::new());
            let reported: Arc<dyn NetObserver + Send + Sync> = observer.clone();
            store.commit(Bytes::from_static(b"page"), &reported);
            assert_eq!(cache.len(), stored);
            assert_eq!(observer.cache_outcomes().len(), stored);
        }
    }

    /// The partitions a set keeps clients for, in order.
    fn kept(set: &ClientSet) -> Vec<String> {
        let mut names: Vec<_> = set.partitions.lock().keys().cloned().collect();
        names.sort_unstable();
        names
    }

    #[test]
    fn a_client_is_built_once_per_partition_and_credentials_flag() {
        let built = Arc::new(AtomicUsize::new(0));
        let count = built.clone();
        let build = move |_: &ProxyRoutes| {
            // The first one fails.
            anyhow::ensure!(count.fetch_add(1, Ordering::SeqCst) > 0, "no client");
            Ok(reqwest::Client::new())
        };
        let set = ClientSet::new(Arc::new(build), Arc::new(ProxyRoutes::Disabled), None);
        assert!(set.client("a", true).is_err());
        for (partition, credentials, builds) in [
            ("a", true, 2),
            ("a", false, 3),
            ("a", true, 3),
            ("b", true, 4),
            ("a", false, 4),
            ("b", true, 4),
        ] {
            set.client(partition, credentials).unwrap();
            assert_eq!(built.load(Ordering::SeqCst), builds, "{partition}");
        }
    }

    #[test]
    fn a_new_partition_takes_the_place_of_idle_ones() {
        let client = reqwest::Client::new();
        let build = move |_: &ProxyRoutes| Ok(client.clone());
        let routes = Arc::new(ProxyRoutes::Disabled);
        let set = ClientSet::new(Arc::new(build), routes, Some(Duration::from_secs(60)));
        set.client("idle", true).unwrap();
        set.client("used", true).unwrap();
        for clients in set.partitions.lock().values_mut() {
            clients.used -= Duration::from_secs(61);
        }
        // In either credentials mode.
        set.client("used", false).unwrap();
        assert_eq!(kept(&set), ["idle", "used"]);
        set.client("new", true).unwrap();
        assert_eq!(kept(&set), ["new", "used"]);
    }

    /// A set with other proxies builds clients of its own, and is not made when that fails.
    #[test]
    fn a_set_with_other_proxies_shares_no_clients() {
        let built = Arc::new(AtomicUsize::new(0));
        let count = built.clone();
        let build = move |routes: &ProxyRoutes| {
            let proxied = matches!(routes, ProxyRoutes::Rules(_));
            anyhow::ensure!(!proxied, "no client");
            count.fetch_add(1, Ordering::SeqCst);
            Ok(reqwest::Client::new())
        };
        let set = ClientSet::new(Arc::new(build), Arc::new(ProxyRoutes::Disabled), None);
        set.client("a", true).unwrap();
        let rules = Arc::new(ProxyRoutes::Rules(vec![]));
        assert!(set.with_routes(rules).is_err());

        let other = set.with_routes(set.routes().clone()).unwrap();
        assert_eq!(built.load(Ordering::SeqCst), 2);
        assert_eq!((kept(&set), kept(&other)), (vec!["a".to_string()], vec![]));
        other.client("a", true).unwrap();
        assert_eq!(built.load(Ordering::SeqCst), 3);
    }

    /// A grown buffer is copied down to its length before the cache holds it.
    #[test]
    fn a_cached_body_has_no_spare_capacity() {
        let mut body = BytesMut::new();
        for _ in 0..1000 {
            body.extend_from_slice(b"abc");
        }
        assert!(body.capacity() > body.len());
        let stored = exact(body).try_into_mut().expect("unique");
        assert_eq!(stored.capacity(), 3000);
    }
}
