//! Pluggable DNS resolution for the [`Fetcher`].
//!
//! Without configuration the fetcher delegates hostname lookups to reqwest's built-in
//! resolver (the system's `getaddrinfo`), which gives an embedder no way to (a) reject
//! internal, link-local, or otherwise off-limits address ranges, or (b) pin the resolved
//! addresses to the connection so a subsequent re-resolution cannot swap in different ones
//! (DNS rebinding). Set [`FetcherConfig::dns_resolver`] to make classification-and-pinning
//! part of resolution itself: when configured, the resolver is the *only* one the
//! underlying client consults, so every lookup — including each redirect hop the fetcher
//! follows — passes through it, and connections go to exactly the addresses it returns.
//!
//! An IP-literal host (`http://10.0.0.5/`, `http://[::1]/`) is never resolved by the client,
//! so the fetcher asks the resolver about it itself, with the literal as `host`: `Err`
//! refuses the hop, and the returned addresses are ignored. A policy therefore has to
//! classify literals too, as the example below does by resolving them like any name.
//!
//! Through an HTTP proxy, or a `socks4a`/`socks5h` one, the proxy resolves the target and
//! the resolver only sees the proxy's host.
//!
//! `localhost` and every name under it (`app.localhost`, with or without a trailing dot) are
//! never looked up: they are `::1` and `127.0.0.1` (Fetch, resolve an origin, step 2), which
//! the fetcher's mixed content and referrer rules already take them for. The resolver is
//! still asked about each of those two literals, as for an IP-literal host: `Err` refuses the
//! hop, and the returned addresses are ignored, so a policy that refuses loopback keeps
//! refusing `localhost` while no lookup can send it elsewhere.
//!
//! A resolver that knows more than the addresses implements [`DnsResolver::lookup`] as well:
//! where the answer came from, whether it was cached, and why a lookup failed. Sonar reports
//! them on [`NetEvent::DnsResolved`] and [`NetEvent::DnsFailed`], and a failure's kind on the
//! fetch error ([`TransportError::dns`]).
//!
//! ```no_run
//! use std::net::SocketAddr;
//! use std::sync::Arc;
//! use gosub_sonar::net::dns::{DnsResolver, Resolving};
//! use gosub_sonar::FetcherConfig;
//!
//! /// Resolves through the system resolver but refuses loopback, private and link-local
//! /// ranges, and the unspecified address, which reaches the local host too.
//! struct PublicOnly;
//!
//! impl DnsResolver for PublicOnly {
//!     fn resolve(&self, host: &str) -> Resolving {
//!         let host = host.to_owned();
//!         Box::pin(async move {
//!             let addrs: Vec<SocketAddr> =
//!                 tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
//!             let v4_internal = |v4: std::net::Ipv4Addr| {
//!                 v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
//!             };
//!             let internal = |ip: std::net::IpAddr| match ip {
//!                 std::net::IpAddr::V4(v4) => v4_internal(v4),
//!                 // `::ffff:127.0.0.1` is 127.0.0.1 (RFC 4291 §2.5.5.2): judge it as one.
//!                 std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
//!                     Some(v4) => v4_internal(v4),
//!                     None => {
//!                         v6.is_loopback()
//!                             || v6.is_unique_local()
//!                             || v6.is_unicast_link_local()
//!                             || v6.is_unspecified()
//!                     }
//!                 },
//!             };
//!             if addrs.iter().any(|a| internal(a.ip())) {
//!                 return Err(format!("{host} resolves to an internal address").into());
//!             }
//!             Ok(addrs)
//!         })
//!     }
//! }
//!
//! let cfg = FetcherConfig {
//!     dns_resolver: Some(Arc::new(PublicOnly)),
//!     ..FetcherConfig::default()
//! };
//! ```
//!
//! Native-only: on `wasm32` the browser's `fetch()` owns name resolution and offers no way
//! to override it, so this module is not compiled there.
//!
//! [`Fetcher`]: crate::net::fetcher::Fetcher
//! [`FetcherConfig::dns_resolver`]: crate::net::fetcher::FetcherConfig::dns_resolver
//! [`TransportError::dns`]: crate::net::transport::TransportError::dns

use crate::net::events::NetEvent;
use crate::net::transport::DnsFailureKind;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

/// Error returned by [`DnsResolver::resolve`]. Surfaces to the caller as a connection
/// failure carrying this error's message, so make refusals descriptive
/// (`"10.0.0.5 is in a private range"`).
pub type DnsError = Box<dyn std::error::Error + Send + Sync>;

/// Future returned by [`DnsResolver::resolve`].
pub type Resolving = Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, DnsError>> + Send>>;

/// Future returned by [`DnsResolver::lookup`].
pub type Lookup = Pin<Box<dyn Future<Output = Result<DnsAnswer, DnsFailure>> + Send>>;

/// A lookup's answer: the addresses, and what the resolver knows about where they came from.
///
/// Non-exhaustive: build one with [`DnsAnswer::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsAnswer {
    /// The addresses the client may connect to. The client tries them in this order within an
    /// address family, and races the second family against the first.
    pub addrs: Vec<SocketAddr>,
    /// Where the answer came from (`"hosts"`, `"doh"`, ...), in the resolver's own words.
    /// Sonar only passes it on.
    pub source: Option<String>,
    /// Whether the resolver answered from its cache.
    pub cached: bool,
}

impl DnsAnswer {
    /// An answer of `addrs`, with no source, not cached.
    pub fn new(addrs: Vec<SocketAddr>) -> Self {
        Self {
            addrs,
            source: None,
            cached: false,
        }
    }

    /// The answer, with `source` as where it came from.
    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// The answer, marked as served from the resolver's cache or not.
    pub fn with_cached(mut self, cached: bool) -> Self {
        self.cached = cached;
        self
    }
}

/// A lookup that failed: why, and the resolver's error.
///
/// Displays as the error, which is what the caller sees in the connect failure's message, so
/// make it descriptive as for [`DnsError`].
///
/// Non-exhaustive: build one with [`DnsFailure::new`].
#[derive(Debug)]
#[non_exhaustive]
pub struct DnsFailure {
    /// Why the lookup failed.
    pub kind: DnsFailureKind,
    /// The resolver's error.
    pub error: DnsError,
}

impl DnsFailure {
    /// A failure of `kind`, described by `error`.
    pub fn new(kind: DnsFailureKind, error: impl Into<DnsError>) -> Self {
        Self {
            kind,
            error: error.into(),
        }
    }
}

impl std::fmt::Display for DnsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

// The resolver's error stays in the chain, so what the client finds in it (a timeout, a TLS
// failure) is classified as it would be without the wrapper. The flattened message drops this
// layer, which repeats its source's.
impl std::error::Error for DnsFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

/// Resolves hostnames for the [`Fetcher`](crate::net::fetcher::Fetcher)'s outgoing
/// connections.
///
/// `host` is the bare hostname from the URL being connected to — no port, no scheme — or
/// an IP literal (see the [module docs](self)). The
/// port on the returned addresses is ignored when the URL names one explicitly; otherwise
/// a port of `0` is replaced by the scheme's default (80/443), so resolvers that don't
/// carry port information should return `0`.
///
/// To refuse a connection (an SSRF policy rejecting an internal range, say) return `Err`
/// rather than `Ok(vec![])`: both fail the connect, but the error's message is what the
/// caller sees. A resolver that implements [`lookup`](Self::lookup) says it is a refusal
/// with [`DnsFailureKind::Refused`], and the request is then blocked
/// ([`BlockReason::DnsPolicy`](crate::net::types::BlockReason::DnsPolicy)), not failed.
///
/// Lookups happen per *connection*, not per request: a request served from a pooled
/// connection performs no lookup, which is exactly the pinning behaviour that defeats
/// DNS rebinding — a rebound name cannot redirect an existing connection.
pub trait DnsResolver: Send + Sync {
    /// Resolve `host` to the socket addresses the client may connect to.
    fn resolve(&self, host: &str) -> Resolving;

    /// Resolve `host` as [`resolve`](Self::resolve) does, with the answer's source and
    /// whether it was cached, or the kind of the failure. The fetcher calls this one, never
    /// `resolve` directly.
    ///
    /// The default calls `resolve`: an answer has no source and is not cached, and every
    /// failure is [`DnsFailureKind::Other`]. [`SystemResolver`] keeps it, since
    /// `getaddrinfo`'s errors do not say portably why a name failed.
    fn lookup(&self, host: &str) -> Lookup {
        let resolving = self.resolve(host);
        Box::pin(async move {
            resolving
                .await
                .map(DnsAnswer::new)
                .map_err(|e| DnsFailure::new(DnsFailureKind::Other, e))
        })
    }
}

/// Whether `host` is `localhost` or a name under it, with or without one trailing dot.
pub(crate) fn is_localhost(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    let host = host.to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

/// Adapts a [`DnsResolver`] to reqwest's `Resolve` trait so the fetcher's client builder
/// can hand it to `ClientBuilder::dns_resolver`. Installed with [`SystemResolver`] when the
/// embedder configured none, so `localhost` is answered here either way.
pub(crate) struct ReqwestResolver(pub(crate) Arc<dyn DnsResolver>);

impl reqwest::dns::Resolve for ReqwestResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.0.clone();
        Box::pin(async move {
            let started = std::time::Instant::now();
            let looked_up = if is_localhost(name.as_str()) {
                // Fetch, resolve an origin, step 2: loopback, whatever a lookup would say.
                // The resolver may still refuse each address, as for an IP-literal host.
                let loopback: Vec<SocketAddr> = vec![
                    (std::net::Ipv6Addr::LOCALHOST, 0).into(),
                    (std::net::Ipv4Addr::LOCALHOST, 0).into(),
                ];
                let mut refused = None;
                for addr in &loopback {
                    if let Err(e) = resolver.lookup(&addr.ip().to_string()).await {
                        refused = Some(e);
                        break;
                    }
                }
                match refused {
                    Some(e) => Err(e),
                    None => Ok(DnsAnswer::new(loopback)),
                }
            } else {
                resolver.lookup(name.as_str()).await
            };

            // Report to whichever request caused this lookup. A pooled connection resolves
            // nothing, so no event is emitted for it and the absence is the answer: that
            // request spent no time in DNS.
            match looked_up {
                Ok(answer) => {
                    crate::net::observer::emit_to_current(NetEvent::DnsResolved {
                        host: name.as_str().to_string(),
                        elapsed: started.elapsed(),
                        addr_count: answer.addrs.len(),
                        addrs: answer.addrs.clone(),
                        source: answer.source,
                        cached: answer.cached,
                    });
                    Ok(Box::new(answer.addrs.into_iter()) as reqwest::dns::Addrs)
                }
                Err(failure) => {
                    crate::net::observer::emit_to_current(NetEvent::DnsFailed {
                        host: name.as_str().to_string(),
                        elapsed: started.elapsed(),
                        kind: failure.kind,
                        message: failure.to_string(),
                    });
                    // Boxed whole, so `TransportError::from_client` finds the kind in the
                    // client's error chain.
                    Err(Box::new(failure) as DnsError)
                }
            }
        })
    }
}

/// Resolves through the system resolver, refusing nothing.
///
/// Behaviourally the same as reqwest's built-in resolution. It is what the fetcher resolves
/// through when [`FetcherConfig::dns_resolver`] is `None`, and like any [`DnsResolver`] its
/// lookups are reported as [`NetEvent::DnsResolved`] and [`NetEvent::DnsFailed`]. It reports
/// no source, and its failures are [`DnsFailureKind::Other`].
///
/// [`FetcherConfig::dns_resolver`]: crate::net::fetcher::FetcherConfig::dns_resolver
///
/// It applies no SSRF or rebinding protection whatsoever. Anything facing untrusted URLs
/// wants a resolver that classifies addresses - see the module docs.
pub struct SystemResolver;

impl DnsResolver for SystemResolver {
    fn resolve(&self, host: &str) -> Resolving {
        // Port 0: the fetcher substitutes the scheme default when the URL names none.
        let host = format!("{host}:0");
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(host).await?.collect();
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::fetcher::{Fetcher, FetcherConfig};
    use crate::net::fetcher_context::NullContext;
    use crate::net::test_support::{RouteConfig, TestServer};
    use crate::net::types::{FetchRequest, FetchResult};
    use http::Method;
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;
    use url::Url;

    /// Resolves only the hostnames in `map`, records every hostname it is asked about,
    /// and refuses everything else — the shape of an SSRF allow-list resolver.
    struct MapResolver {
        map: HashMap<String, SocketAddr>,
        seen: Mutex<Vec<String>>,
    }

    impl MapResolver {
        fn new(entries: &[(&str, SocketAddr)]) -> Arc<Self> {
            Arc::new(Self {
                map: entries.iter().map(|(h, a)| (h.to_string(), *a)).collect(),
                seen: Mutex::new(Vec::new()),
            })
        }

        fn seen(&self) -> Vec<String> {
            self.seen.lock().clone()
        }
    }

    impl DnsResolver for MapResolver {
        fn resolve(&self, host: &str) -> Resolving {
            self.seen.lock().push(host.to_string());
            let result = match self.map.get(host) {
                Some(addr) => Ok(vec![*addr]),
                None => Err(format!("resolver policy refuses host {host}").into()),
            };
            Box::pin(async move { result })
        }
    }

    fn config_with(resolver: Arc<MapResolver>) -> FetcherConfig {
        FetcherConfig {
            connect_timeout: Duration::from_secs(2),
            req_timeout: Duration::from_secs(5),
            dns_resolver: Some(resolver),
            // these tests count lookups
            retry: None,
            ..FetcherConfig::default()
        }
    }

    fn spawn_fetcher(cfg: FetcherConfig) -> (Arc<Fetcher>, CancellationToken) {
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));
        (fetcher, shutdown)
    }

    async fn fetch(fetcher: &Fetcher, url: Url) -> FetchResult {
        let req = FetchRequest::builder(Method::GET, url).build();
        tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
            .await
            .unwrap()
    }

    /// Allows every host and records what it was asked.
    #[derive(Default)]
    struct Recording {
        seen: Mutex<Vec<String>>,
    }

    impl DnsResolver for Recording {
        fn resolve(&self, host: &str) -> Resolving {
            self.seen.lock().push(host.to_string());
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    /// `localhost` and the names under it connect to loopback without a lookup (Fetch,
    /// resolve an origin, step 2); the resolver is only asked about the loopback literals.
    #[tokio::test(flavor = "current_thread")]
    async fn localhost_names_are_loopback_without_a_lookup() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let port = srv.socket_addr().port();
        let resolver = Arc::new(Recording::default());
        let (fetcher, shutdown) = spawn_fetcher(FetcherConfig {
            dns_resolver: Some(resolver.clone()),
            retry: None,
            ..FetcherConfig::default()
        });
        for host in ["localhost", "app.localhost", "a.b.LOCALHOST."] {
            let url = Url::parse(&format!("http://{host}:{port}/x")).unwrap();
            match fetch(&fetcher, url).await {
                FetchResult::Buffered { meta, .. } => assert_eq!(meta.status, 200, "{host}"),
                other => panic!("{host}: expected Buffered, got {other:?}"),
            }
        }
        let seen = resolver.seen.lock().clone();
        assert!(!seen.iter().any(|h| h.contains("localhost")), "{seen:?}");
        assert!(
            seen.iter().all(|h| h == "::1" || h == "127.0.0.1"),
            "{seen:?}"
        );
        shutdown.cancel();
    }

    /// A resolver that refuses loopback refuses `localhost` too.
    #[tokio::test(flavor = "current_thread")]
    async fn a_resolver_refusing_loopback_refuses_localhost() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let resolver = MapResolver::new(&[]);
        let (fetcher, shutdown) = spawn_fetcher(config_with(resolver.clone()));
        let url = Url::parse(&format!("http://localhost:{}/x", srv.socket_addr().port())).unwrap();
        assert!(
            matches!(fetch(&fetcher, url).await, FetchResult::Error(_)),
            "a refused loopback address must refuse localhost"
        );
        assert_eq!(srv.hit_count("/x"), 0);
        shutdown.cancel();
    }

    /// Without a resolver of the embedder's, a name under `localhost` still reaches loopback,
    /// whatever the system's resolver knows about it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_localhost_subdomain_is_loopback_without_a_configured_resolver() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let (fetcher, shutdown) = spawn_fetcher(FetcherConfig {
            retry: None,
            ..FetcherConfig::default()
        });
        let url = Url::parse(&format!(
            "http://sonar-test.localhost:{}/x",
            srv.socket_addr().port()
        ))
        .unwrap();
        match fetch(&fetcher, url).await {
            FetchResult::Buffered { meta, .. } => assert_eq!(meta.status, 200),
            other => panic!("expected Buffered, got {other:?}"),
        }
        shutdown.cancel();
    }

    #[test]
    fn localhost_names() {
        for host in ["localhost", "localhost.", "a.localhost", "A.LocalHost."] {
            assert!(is_localhost(host), "{host}");
        }
        for host in [
            "notlocalhost",
            "localhost.example",
            "localhost..",
            "example.com",
        ] {
            assert!(!is_localhost(host), "{host}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn custom_resolver_handles_the_lookup() {
        let srv = TestServer::new()
            .route("/fast", RouteConfig::ok(b"x"))
            .start()
            .await;
        let addr = srv.socket_addr();

        let resolver = MapResolver::new(&[("sonar-dns.test", addr)]);
        let (fetcher, shutdown) = spawn_fetcher(config_with(resolver.clone()));

        let url = Url::parse(&format!("http://sonar-dns.test:{}/fast", addr.port())).unwrap();
        match fetch(&fetcher, url).await {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                assert_eq!(&body[..], b"x");
            }
            other => panic!("expected Buffered, got {other:?}"),
        }
        assert_eq!(resolver.seen(), vec!["sonar-dns.test"]);
        shutdown.cancel();
    }

    /// A context that hands the same recording observer to every request, so a test can
    /// assert on events the fetch stack emitted.
    struct RecordingCtx(Arc<dyn crate::net::observer::NetObserver + Send + Sync>);

    impl crate::net::fetcher_context::FetcherContext for RecordingCtx {
        fn observer_for(
            &self,
            _: crate::net::request_ref::RequestReference,
            _: crate::types::RequestId,
            _: crate::net::types::ResourceKind,
            _: crate::net::types::Initiator,
        ) -> Arc<dyn crate::net::observer::NetObserver + Send + Sync> {
            self.0.clone()
        }
        fn on_ref_active(&self, _: crate::net::request_ref::RequestReference) {}
        fn on_ref_done(&self, _: crate::net::request_ref::RequestReference) {}
    }

    /// Establishing a connection is reported to the request that caused it. The layer sits
    /// inside reqwest's connector, so like DNS this can only arrive through the task-local.
    #[tokio::test(flavor = "current_thread")]
    async fn connect_is_reported_to_the_requests_observer() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let addr = srv.socket_addr();

        let resolver = MapResolver::new(&[("sonar-connect.test", addr)]);
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let ctx = Arc::new(RecordingCtx(recorder.clone()));

        let fetcher = Arc::new(Fetcher::new(config_with(resolver), ctx).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let url = Url::parse(&format!("http://sonar-connect.test:{}/x", addr.port())).unwrap();
        let _ = fetch(&fetcher, url).await;

        let connects = recorder.connects();
        assert_eq!(connects.len(), 1, "one connection established, one report");

        shutdown.cancel();
    }

    /// A refused connection reports nothing: `net.connect` means "how long connecting
    /// takes", and a failure has no meaningful duration to contribute to that.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_connect_is_not_reported() {
        // Resolves fine, but nothing is listening on the port.
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let resolver = MapResolver::new(&[("sonar-dead.test", dead)]);
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let ctx = Arc::new(RecordingCtx(recorder.clone()));

        let fetcher = Arc::new(Fetcher::new(config_with(resolver), ctx).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let port = crate::net::test_support::closed_port();
        let url = Url::parse(&format!("http://sonar-dead.test:{port}/x")).unwrap();
        let result = fetch(&fetcher, url).await;
        assert!(
            result.is_error(),
            "expected a connect failure, got {result:?}"
        );

        assert!(
            recorder.connects().is_empty(),
            "a failed connect must not be reported as a connection time"
        );
        // The lookup did happen, though, and is still reported.
        assert_eq!(recorder.dns_lookups().len(), 1);

        shutdown.cancel();
    }

    /// The resolver runs inside reqwest's connection pool, well below the request layer, so
    /// the event it emits can only reach the right observer through the task-local. This is
    /// the test that the plumbing actually holds end to end.
    #[tokio::test(flavor = "current_thread")]
    async fn resolution_is_reported_to_the_requests_observer() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let addr = srv.socket_addr();

        let resolver = MapResolver::new(&[("sonar-timed.test", addr)]);
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let ctx = Arc::new(RecordingCtx(recorder.clone()));

        let fetcher = Arc::new(Fetcher::new(config_with(resolver), ctx).unwrap());
        let shutdown = CancellationToken::new();
        let f = fetcher.clone();
        let s = shutdown.clone();
        tokio::spawn(f.run(s));

        let url = Url::parse(&format!("http://sonar-timed.test:{}/x", addr.port())).unwrap();
        let _ = fetch(&fetcher, url.clone()).await;

        let lookups = recorder.dns_lookups();
        assert_eq!(
            lookups,
            vec![("sonar-timed.test".to_string(), 1)],
            "the lookup should have reached this request's observer"
        );

        // Deliberately not asserting that a second request reuses the connection and so
        // reports no lookup: the test server does not keep connections alive, so a second
        // fetch resolves again here. The per-connection behaviour is reqwest's, documented
        // on `DnsResolver`, and is not this test's to pin down.

        shutdown.cancel();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resolver_rejection_blocks_the_request() {
        let resolver = MapResolver::new(&[]);
        let (fetcher, shutdown) = spawn_fetcher(config_with(resolver.clone()));

        let url = Url::parse("http://sonar-refused.test/").unwrap();
        let result = fetch(&fetcher, url).await;
        assert!(result.is_error(), "expected an error, got {result:?}");
        assert_eq!(resolver.seen(), vec!["sonar-refused.test"]);
        shutdown.cancel();
    }

    /// An IP literal never reaches the resolver through the client, so the fetcher asks it
    /// directly; a refusal blocks the hop and an answer lets it through.
    #[tokio::test(flavor = "current_thread")]
    async fn an_ip_literal_is_put_to_the_resolver() {
        let srv = TestServer::new()
            .route("/fast", RouteConfig::ok(b"x"))
            .start()
            .await;
        let addr = srv.socket_addr();
        let url = Url::parse(&format!("http://127.0.0.1:{}/fast", addr.port())).unwrap();

        let resolver = MapResolver::new(&[]);
        let (fetcher, shutdown) = spawn_fetcher(config_with(resolver.clone()));
        let result = fetch(&fetcher, url.clone()).await;
        assert!(result.is_error(), "expected an error, got {result:?}");
        assert_eq!(resolver.seen(), vec!["127.0.0.1"]);
        assert_eq!(srv.hit_count("/fast"), 0);
        shutdown.cancel();

        let resolver = MapResolver::new(&[("127.0.0.1", addr)]);
        let (fetcher, shutdown) = spawn_fetcher(config_with(resolver.clone()));
        assert!(!fetch(&fetcher, url).await.is_error());
        assert_eq!(resolver.seen(), vec!["127.0.0.1"]);
        assert_eq!(srv.hit_count("/fast"), 1);
        shutdown.cancel();
    }

    /// A redirect onto an IP literal is checked like the initial URL.
    #[tokio::test(flavor = "current_thread")]
    async fn a_redirect_to_an_ip_literal_is_put_to_the_resolver() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute(format!(
                    "http://127.0.0.1:{}/x",
                    crate::net::test_support::closed_port()
                )),
            )
            .start()
            .await;
        let addr = srv.socket_addr();
        let resolver = MapResolver::new(&[("sonar-dns.test", addr)]);
        let (fetcher, shutdown) = spawn_fetcher(config_with(resolver.clone()));

        let url = Url::parse(&format!("http://sonar-dns.test:{}/hop", addr.port())).unwrap();
        let result = fetch(&fetcher, url).await;
        assert!(result.is_error(), "expected an error, got {result:?}");
        assert_eq!(resolver.seen(), vec!["sonar-dns.test", "127.0.0.1"]);
        shutdown.cancel();
    }

    /// The resolver must see the hostname of every redirect hop, not just the initial
    /// URL — that is what makes a rejection enforceable rather than best-effort.
    /// Both hostnames point at the same server; what matters is that the hop's
    /// hostname is looked up through the hook at all.
    #[tokio::test(flavor = "current_thread")]
    async fn resolver_covers_redirect_hops() {
        let target_srv = TestServer::new()
            .route("/fast", RouteConfig::ok(b"x"))
            .start()
            .await;
        let target_addr = target_srv.socket_addr();
        let hop_srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::RedirectAbsolute(format!(
                    "http://sonar-hop.test:{}/fast",
                    target_addr.port()
                )),
            )
            .start()
            .await;
        let hop_addr = hop_srv.socket_addr();

        let resolver = MapResolver::new(&[
            ("sonar-dns.test", hop_addr),
            ("sonar-hop.test", target_addr),
        ]);
        let (fetcher, shutdown) = spawn_fetcher(config_with(resolver.clone()));

        let url = Url::parse(&format!("http://sonar-dns.test:{}/hop", hop_addr.port())).unwrap();
        match fetch(&fetcher, url).await {
            FetchResult::Buffered { meta, body } => {
                assert_eq!(meta.status, 200);
                assert_eq!(&body[..], b"x");
            }
            other => panic!("expected Buffered, got {other:?}"),
        }
        assert_eq!(resolver.seen(), vec!["sonar-dns.test", "sonar-hop.test"]);
        shutdown.cancel();
    }

    /// A hop whose hostname the resolver refuses must fail the whole fetch — the redirect
    /// target cannot slip past the policy that vetted the initial URL.
    #[tokio::test(flavor = "current_thread")]
    async fn resolver_rejection_blocks_a_redirect_hop() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::RedirectAbsolute("http://sonar-internal.test/".to_string()),
            )
            .start()
            .await;
        let addr = srv.socket_addr();

        let resolver = MapResolver::new(&[("sonar-dns.test", addr)]);
        let (fetcher, shutdown) = spawn_fetcher(config_with(resolver.clone()));

        let url = Url::parse(&format!("http://sonar-dns.test:{}/hop", addr.port())).unwrap();
        let result = fetch(&fetcher, url).await;
        assert!(result.is_error(), "expected an error, got {result:?}");
        assert_eq!(
            resolver.seen(),
            vec!["sonar-dns.test", "sonar-internal.test"]
        );
        shutdown.cancel();
    }

    /// Answers through `lookup` from `answers` and fails every other host with `fail`, the
    /// shape of the engine's resolver, which knows the source and why a lookup failed.
    struct Reporting {
        answers: HashMap<String, DnsAnswer>,
        fail: DnsFailureKind,
    }

    impl Reporting {
        fn new(answers: &[(&str, DnsAnswer)], fail: DnsFailureKind) -> Arc<Self> {
            Arc::new(Self {
                answers: answers
                    .iter()
                    .map(|(h, a)| (h.to_string(), a.clone()))
                    .collect(),
                fail,
            })
        }
    }

    impl DnsResolver for Reporting {
        fn resolve(&self, _: &str) -> Resolving {
            Box::pin(async { Err("resolve is not called when lookup is implemented".into()) })
        }

        fn lookup(&self, host: &str) -> Lookup {
            let looked_up = match self.answers.get(host) {
                Some(answer) => Ok(answer.clone()),
                None => Err(DnsFailure::new(self.fail, format!("no answer for {host}"))),
            };
            Box::pin(async move { looked_up })
        }
    }

    /// A fetcher with `resolver` whose events go to the returned recorder.
    fn recorded_fetcher(
        resolver: Arc<dyn DnsResolver>,
    ) -> (
        Arc<Fetcher>,
        Arc<crate::net::test_support::RecordingObserver>,
        CancellationToken,
    ) {
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let cfg = FetcherConfig {
            connect_timeout: Duration::from_secs(2),
            req_timeout: Duration::from_secs(5),
            dns_resolver: Some(resolver),
            // these tests count lookups
            retry: None,
            ..FetcherConfig::default()
        };
        let fetcher =
            Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(recorder.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        (fetcher, recorder, shutdown)
    }

    /// The transport error a failed fetch ended with.
    fn transport_error(result: FetchResult) -> crate::net::transport::TransportError {
        match result {
            FetchResult::Error(crate::net::types::NetError::Transport(e)) => e,
            other => panic!("expected a transport error, got {other:?}"),
        }
    }

    /// A resolver that implements only `resolve` still works, and its answer is reported
    /// with the addresses, no source, and not cached.
    #[tokio::test(flavor = "current_thread")]
    async fn a_resolve_only_answer_is_reported_with_its_addresses_and_no_source() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let addr = srv.socket_addr();
        let (fetcher, recorder, shutdown) =
            recorded_fetcher(MapResolver::new(&[("sonar-plain.test", addr)]));
        let url = Url::parse(&format!("http://sonar-plain.test:{}/x", addr.port())).unwrap();
        assert!(!fetch(&fetcher, url).await.is_error());
        assert_eq!(
            recorder.dns_answers(),
            vec![("sonar-plain.test".to_string(), vec![addr], None, false)]
        );
        assert!(recorder.dns_failures().is_empty());
        shutdown.cancel();
    }

    /// A refusal from a resolver that implements only `resolve` is reported as a failed
    /// lookup of kind `Other`, and the fetch error carries that kind and the resolver's
    /// message, as a connect failure.
    #[tokio::test(flavor = "current_thread")]
    async fn a_resolve_only_refusal_is_reported_as_other() {
        let (fetcher, recorder, shutdown) = recorded_fetcher(MapResolver::new(&[]));
        let url = Url::parse("http://sonar-refused.test/").unwrap();
        let err = transport_error(fetch(&fetcher, url).await);
        assert_eq!(err.kind, crate::net::transport::TransportErrorKind::Connect);
        assert_eq!(err.dns, Some(DnsFailureKind::Other));
        assert!(
            err.message
                .contains("resolver policy refuses host sonar-refused.test"),
            "{}",
            err.message
        );
        assert_eq!(
            recorder.dns_failures(),
            vec![("sonar-refused.test".to_string(), DnsFailureKind::Other)]
        );
        assert!(recorder.dns_answers().is_empty());
        shutdown.cancel();
    }

    /// What `lookup` says about an answer reaches the event: the source, whether it was
    /// cached, and every address in the order given.
    #[tokio::test(flavor = "current_thread")]
    async fn a_lookup_answer_is_reported_with_its_source_and_cached() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let addr = srv.socket_addr();
        let other: SocketAddr = (std::net::Ipv6Addr::LOCALHOST, 0).into();
        let answer = DnsAnswer::new(vec![addr, other])
            .with_source("doh")
            .with_cached(true);
        let (fetcher, recorder, shutdown) = recorded_fetcher(Reporting::new(
            &[("sonar-doh.test", answer)],
            DnsFailureKind::Other,
        ));
        let url = Url::parse(&format!("http://sonar-doh.test:{}/x", addr.port())).unwrap();
        assert!(!fetch(&fetcher, url).await.is_error());
        assert_eq!(
            recorder.dns_answers(),
            vec![(
                "sonar-doh.test".to_string(),
                vec![addr, other],
                Some("doh".to_string()),
                true
            )]
        );
        assert_eq!(
            recorder.dns_lookups(),
            vec![("sonar-doh.test".to_string(), 2)]
        );
        shutdown.cancel();
    }

    /// Each kind a resolver gives reaches the event and the fetch error unchanged. `Refused`
    /// blocks the request instead, see `a_policy_refusal_blocks_the_request`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_lookup_reports_its_kind() {
        for kind in [
            DnsFailureKind::NotFound,
            DnsFailureKind::NoAddresses,
            DnsFailureKind::Blocked,
            DnsFailureKind::Timeout,
            DnsFailureKind::Misconfigured,
            DnsFailureKind::Other,
        ] {
            let (fetcher, recorder, shutdown) = recorded_fetcher(Reporting::new(&[], kind));
            let url = Url::parse("http://sonar-failed.test/").unwrap();
            let err = transport_error(fetch(&fetcher, url).await);
            assert_eq!(
                err.kind,
                crate::net::transport::TransportErrorKind::Connect,
                "{kind:?}"
            );
            assert_eq!(err.dns, Some(kind));
            assert!(
                err.message.contains("no answer for sonar-failed.test"),
                "{kind:?}: {}",
                err.message
            );
            assert_eq!(
                recorder.dns_failures(),
                vec![("sonar-failed.test".to_string(), kind)]
            );
            shutdown.cancel();
        }
    }

    /// The failure event carries how long the lookup took and the resolver's message.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_lookup_reports_its_elapsed_time_and_message() {
        struct Slow;
        impl DnsResolver for Slow {
            fn resolve(&self, _: &str) -> Resolving {
                Box::pin(async { Err("unused".into()) })
            }
            fn lookup(&self, _: &str) -> Lookup {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Err(DnsFailure::new(
                        DnsFailureKind::Misconfigured,
                        "settings are invalid",
                    ))
                })
            }
        }

        /// Keeps the `DnsFailed` events whole.
        #[derive(Default)]
        struct Failures(Mutex<Vec<(String, Duration, DnsFailureKind, String)>>);
        impl crate::net::observer::NetObserver for Failures {
            fn on_event(&self, ev: NetEvent) {
                if let NetEvent::DnsFailed {
                    host,
                    elapsed,
                    kind,
                    message,
                } = ev
                {
                    self.0.lock().push((host, elapsed, kind, message));
                }
            }
        }

        let failures = Arc::new(Failures::default());
        let cfg = FetcherConfig {
            dns_resolver: Some(Arc::new(Slow)),
            retry: None,
            ..FetcherConfig::default()
        };
        let fetcher =
            Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(failures.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        let _ = fetch(&fetcher, Url::parse("http://sonar-slow.test/").unwrap()).await;

        let failed = failures.0.lock().clone();
        assert_eq!(failed.len(), 1, "{failed:?}");
        let (host, elapsed, kind, message) = &failed[0];
        assert_eq!(host, "sonar-slow.test");
        assert!(*elapsed >= Duration::from_millis(50), "{elapsed:?}");
        assert_eq!(*kind, DnsFailureKind::Misconfigured);
        assert_eq!(message, "settings are invalid");
        shutdown.cancel();
    }

    /// `localhost` is answered by sonar, not looked up: its answer has the two loopback
    /// addresses and no source, whatever the resolver would say about a lookup.
    #[tokio::test(flavor = "current_thread")]
    async fn localhost_is_reported_with_the_loopback_addresses_and_no_source() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let any = |ip: &str| DnsAnswer::new(vec![]).with_source(format!("checked {ip}"));
        let resolver = Reporting::new(
            &[("::1", any("::1")), ("127.0.0.1", any("127.0.0.1"))],
            DnsFailureKind::Other,
        );
        let (fetcher, recorder, shutdown) = recorded_fetcher(resolver);
        let url = Url::parse(&format!("http://localhost:{}/x", srv.socket_addr().port())).unwrap();
        assert!(!fetch(&fetcher, url).await.is_error());
        let loopback: Vec<SocketAddr> = vec![
            (std::net::Ipv6Addr::LOCALHOST, 0).into(),
            (std::net::Ipv4Addr::LOCALHOST, 0).into(),
        ];
        assert_eq!(
            recorder.dns_answers(),
            vec![("localhost".to_string(), loopback, None, false)]
        );
        shutdown.cancel();
    }

    /// A resolver that refuses loopback refuses `localhost`, and the failure is reported for
    /// the name the request asked for, with the resolver's kind.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_localhost_is_reported_for_localhost() {
        let (fetcher, recorder, shutdown) =
            recorded_fetcher(Reporting::new(&[], DnsFailureKind::Blocked));
        let port = crate::net::test_support::closed_port();
        let url = Url::parse(&format!("http://localhost:{port}/x")).unwrap();
        let err = transport_error(fetch(&fetcher, url).await);
        assert_eq!(err.dns, Some(DnsFailureKind::Blocked));
        assert_eq!(
            recorder.dns_failures(),
            vec![("localhost".to_string(), DnsFailureKind::Blocked)]
        );
        shutdown.cancel();
    }

    /// An IP literal is checked with the resolver, not looked up: a refusal reports no DNS
    /// event, but the fetch error carries the kind.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_ip_literal_carries_the_kind_without_an_event() {
        let (fetcher, recorder, shutdown) =
            recorded_fetcher(Reporting::new(&[], DnsFailureKind::Blocked));
        let port = crate::net::test_support::closed_port();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/x")).unwrap();
        let err = transport_error(fetch(&fetcher, url).await);
        assert_eq!(err.kind, crate::net::transport::TransportErrorKind::Connect);
        assert_eq!(err.dns, Some(DnsFailureKind::Blocked));
        assert_eq!(err.message, "dns error: no answer for 127.0.0.1");
        assert!(recorder.dns_failures().is_empty());
        assert!(recorder.dns_answers().is_empty());
        shutdown.cancel();
    }

    /// A redirect hop whose name fails is reported for the hop's name, after the answer for
    /// the first one.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_redirect_hop_is_reported_for_the_hop() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::RedirectAbsolute("http://sonar-gone.test/".to_string()),
            )
            .start()
            .await;
        let addr = srv.socket_addr();
        let (fetcher, recorder, shutdown) = recorded_fetcher(Reporting::new(
            &[("sonar-dns.test", DnsAnswer::new(vec![addr]))],
            DnsFailureKind::NotFound,
        ));
        let url = Url::parse(&format!("http://sonar-dns.test:{}/hop", addr.port())).unwrap();
        let err = transport_error(fetch(&fetcher, url).await);
        assert_eq!(err.dns, Some(DnsFailureKind::NotFound));
        assert_eq!(
            recorder.dns_lookups(),
            vec![("sonar-dns.test".to_string(), 1)]
        );
        assert_eq!(
            recorder.dns_failures(),
            vec![("sonar-gone.test".to_string(), DnsFailureKind::NotFound)]
        );
        shutdown.cancel();
    }

    /// Without a resolver of the embedder's, a name that does not resolve is reported too,
    /// as `Other`: the system resolver does not say why.
    #[tokio::test(flavor = "current_thread")]
    async fn the_system_resolvers_failure_is_reported_as_other() {
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let cfg = FetcherConfig {
            connect_timeout: Duration::from_secs(5),
            req_timeout: Duration::from_secs(10),
            retry: None,
            ..FetcherConfig::default()
        };
        let fetcher =
            Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(recorder.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        // `.invalid` never resolves (RFC 6761 section 6.4).
        let url = Url::parse("http://sonar-test.invalid/").unwrap();
        let req = FetchRequest::builder(Method::GET, url).build();
        let result = tokio::time::timeout(Duration::from_secs(15), fetcher.fetch(req))
            .await
            .unwrap();
        let err = transport_error(result);
        // A system resolver that does not answer (no DNS server reachable) outlasts the
        // connect timeout: then nothing failed to report, and there is nothing to check.
        if err.kind == crate::net::transport::TransportErrorKind::Timeout {
            assert!(recorder.dns_failures().is_empty());
            shutdown.cancel();
            return;
        }
        assert_eq!(err.dns, Some(DnsFailureKind::Other));
        assert_eq!(
            recorder.dns_failures(),
            vec![("sonar-test.invalid".to_string(), DnsFailureKind::Other)]
        );
        shutdown.cancel();
    }

    /// A resolver error the client knows as a timeout keeps failing the fetch as one, so it is
    /// not retried: the lookup's kind is added to the error, not put in place of it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_resolver_timeout_stays_a_timeout() {
        struct TimesOut;
        impl DnsResolver for TimesOut {
            fn resolve(&self, _: &str) -> Resolving {
                Box::pin(async {
                    Err(
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer in time")
                            .into(),
                    )
                })
            }
        }
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let cfg = FetcherConfig {
            dns_resolver: Some(Arc::new(TimesOut)),
            retry: Some(crate::net::retry::RetryPolicy {
                initial_backoff: Duration::from_millis(1),
                ..crate::net::retry::RetryPolicy::default()
            }),
            ..FetcherConfig::default()
        };
        let fetcher =
            Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(recorder.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        let err =
            transport_error(fetch(&fetcher, Url::parse("http://sonar-slow.test/").unwrap()).await);
        assert_eq!(err.kind, crate::net::transport::TransportErrorKind::Timeout);
        assert_eq!(err.dns, Some(DnsFailureKind::Other));
        assert!(err.message.contains("no answer in time"), "{}", err.message);
        assert_eq!(
            recorder.dns_failures(),
            vec![("sonar-slow.test".to_string(), DnsFailureKind::Other)],
            "a timeout is not retried"
        );
        shutdown.cancel();
    }

    /// A lookup the connect timeout cuts short reports nothing: it neither answered nor
    /// failed, and the fetch fails with the timeout.
    #[tokio::test(flavor = "current_thread")]
    async fn a_lookup_cut_short_by_the_connect_timeout_reports_nothing() {
        struct Never;
        impl DnsResolver for Never {
            fn resolve(&self, _: &str) -> Resolving {
                Box::pin(std::future::pending())
            }
        }
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let cfg = FetcherConfig {
            connect_timeout: Duration::from_millis(100),
            req_timeout: Duration::from_secs(5),
            dns_resolver: Some(Arc::new(Never)),
            retry: None,
            ..FetcherConfig::default()
        };
        let fetcher =
            Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(recorder.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        let err =
            transport_error(fetch(&fetcher, Url::parse("http://sonar-never.test/").unwrap()).await);
        assert_eq!(err.kind, crate::net::transport::TransportErrorKind::Timeout);
        assert_eq!(err.dns, None);
        assert!(recorder.dns_failures().is_empty());
        assert!(recorder.dns_answers().is_empty());
        shutdown.cancel();
    }

    /// A policy refusal blocks the request, as a refusal it is, not a connect failure. The
    /// lookup is still reported, and a block is not retried.
    #[tokio::test(flavor = "current_thread")]
    async fn a_policy_refusal_blocks_the_request() {
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let cfg = FetcherConfig {
            dns_resolver: Some(Reporting::new(&[], DnsFailureKind::Refused)),
            retry: Some(crate::net::retry::RetryPolicy {
                initial_backoff: Duration::from_millis(1),
                ..crate::net::retry::RetryPolicy::default()
            }),
            ..FetcherConfig::default()
        };
        let fetcher =
            Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(recorder.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        let url = Url::parse("http://sonar-internal.test/").unwrap();
        match fetch(&fetcher, url.clone()).await {
            FetchResult::Error(crate::net::types::NetError::Blocked { reason, url: at }) => {
                assert_eq!(reason, crate::net::types::BlockReason::DnsPolicy);
                assert_eq!(at, url);
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
        assert_eq!(
            recorder.blocked_reason(),
            Some(crate::net::types::BlockReason::DnsPolicy)
        );
        assert_eq!(
            recorder.dns_failures(),
            vec![("sonar-internal.test".to_string(), DnsFailureKind::Refused)]
        );
        shutdown.cancel();
    }

    /// An IP literal the policy refuses is blocked too, without a DNS event.
    #[tokio::test(flavor = "current_thread")]
    async fn a_policy_refusal_of_an_ip_literal_blocks_the_request() {
        let (fetcher, recorder, shutdown) =
            recorded_fetcher(Reporting::new(&[], DnsFailureKind::Refused));
        let port = crate::net::test_support::closed_port();
        let url = Url::parse(&format!("http://169.254.169.254:{port}/")).unwrap();
        match fetch(&fetcher, url.clone()).await {
            FetchResult::Error(crate::net::types::NetError::Blocked { reason, url: at }) => {
                assert_eq!(reason, crate::net::types::BlockReason::DnsPolicy);
                assert_eq!(at, url);
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
        assert_eq!(
            recorder.blocked_reason(),
            Some(crate::net::types::BlockReason::DnsPolicy)
        );
        assert!(recorder.dns_failures().is_empty());
        shutdown.cancel();
    }

    /// A refused `localhost` and a refused redirect hop are blocked at the URL of the hop.
    #[tokio::test(flavor = "current_thread")]
    async fn a_policy_refusal_blocks_localhost_and_a_redirect_hop() {
        let (fetcher, recorder, shutdown) =
            recorded_fetcher(Reporting::new(&[], DnsFailureKind::Refused));
        let port = crate::net::test_support::closed_port();
        let url = Url::parse(&format!("http://localhost:{port}/")).unwrap();
        match fetch(&fetcher, url.clone()).await {
            FetchResult::Error(crate::net::types::NetError::Blocked { reason, url: at }) => {
                assert_eq!(reason, crate::net::types::BlockReason::DnsPolicy);
                assert_eq!(at, url);
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
        assert_eq!(
            recorder.dns_failures(),
            vec![("localhost".to_string(), DnsFailureKind::Refused)]
        );
        shutdown.cancel();

        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::RedirectAbsolute("http://sonar-internal.test/x".to_string()),
            )
            .start()
            .await;
        let addr = srv.socket_addr();
        let (fetcher, recorder, shutdown) = recorded_fetcher(Reporting::new(
            &[("sonar-dns.test", DnsAnswer::new(vec![addr]))],
            DnsFailureKind::Refused,
        ));
        let url = Url::parse(&format!("http://sonar-dns.test:{}/hop", addr.port())).unwrap();
        match fetch(&fetcher, url).await {
            FetchResult::Error(crate::net::types::NetError::Blocked { reason, url: at }) => {
                assert_eq!(reason, crate::net::types::BlockReason::DnsPolicy);
                assert_eq!(at.as_str(), "http://sonar-internal.test/x");
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
        assert_eq!(
            recorder.dns_failures(),
            vec![("sonar-internal.test".to_string(), DnsFailureKind::Refused)]
        );
        shutdown.cancel();
    }

    /// A name the user blocked with an override is not a policy refusal: it stays a connect
    /// failure carrying `Blocked`, so the error page can say who blocked it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_name_blocked_by_an_override_is_not_a_policy_block() {
        let (fetcher, recorder, shutdown) =
            recorded_fetcher(Reporting::new(&[], DnsFailureKind::Blocked));
        let url = Url::parse("http://sonar-blocked.test/").unwrap();
        let err = transport_error(fetch(&fetcher, url).await);
        assert_eq!(err.kind, crate::net::transport::TransportErrorKind::Connect);
        assert_eq!(err.dns, Some(DnsFailureKind::Blocked));
        assert_eq!(recorder.blocked_reason(), None);
        shutdown.cancel();
    }

    /// Through a proxy the resolver is asked about the proxy's host. Refusing it blocks the
    /// request at the target's URL, and the failed lookup names the proxy.
    #[tokio::test(flavor = "current_thread")]
    async fn a_policy_refusal_of_the_proxy_host_blocks_the_request() {
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let cfg = FetcherConfig {
            dns_resolver: Some(Reporting::new(&[], DnsFailureKind::Refused)),
            proxy: crate::net::proxy::ProxyConfig::Rules(vec![crate::net::proxy::ProxyRule::all(
                "http://sonar-proxy.test:3128",
            )]),
            retry: None,
            ..FetcherConfig::default()
        };
        let fetcher =
            Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(recorder.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        let url = Url::parse("http://sonar-target.test/").unwrap();
        match fetch(&fetcher, url.clone()).await {
            FetchResult::Error(crate::net::types::NetError::Blocked { reason, url: at }) => {
                assert_eq!(reason, crate::net::types::BlockReason::DnsPolicy);
                assert_eq!(at, url);
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
        assert_eq!(
            recorder.dns_failures(),
            vec![("sonar-proxy.test".to_string(), DnsFailureKind::Refused)]
        );
        shutdown.cancel();
    }

    /// A refusal blocks even when the resolver's error is a TLS one: nothing was connected,
    /// so there is no handshake to report.
    #[tokio::test(flavor = "current_thread")]
    async fn a_policy_refusal_wrapping_a_tls_error_still_blocks() {
        struct RefusesWithTls;
        impl DnsResolver for RefusesWithTls {
            fn resolve(&self, _: &str) -> Resolving {
                Box::pin(async { Err("resolve is not called when lookup is implemented".into()) })
            }

            fn lookup(&self, _: &str) -> Lookup {
                Box::pin(async {
                    Err(DnsFailure::new(
                        DnsFailureKind::Refused,
                        rustls::Error::General("refused".to_string()),
                    ))
                })
            }
        }
        let (fetcher, recorder, shutdown) = recorded_fetcher(Arc::new(RefusesWithTls));
        let url = Url::parse("https://sonar-internal.test/").unwrap();
        match fetch(&fetcher, url.clone()).await {
            FetchResult::Error(crate::net::types::NetError::Blocked { reason, url: at }) => {
                assert_eq!(reason, crate::net::types::BlockReason::DnsPolicy);
                assert_eq!(at, url);
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
        assert!(recorder.tls_errors().is_empty());
        shutdown.cancel();
    }

    /// Any other failed lookup that wraps a TLS error stays a transport error with the lookup's
    /// kind: the TLS error is the resolver's own upstream, not the destination's.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_lookup_wrapping_a_tls_error_keeps_its_kind() {
        struct FailsWithTls;
        impl DnsResolver for FailsWithTls {
            fn resolve(&self, _: &str) -> Resolving {
                Box::pin(async { Err("resolve is not called when lookup is implemented".into()) })
            }

            fn lookup(&self, _: &str) -> Lookup {
                Box::pin(async {
                    Err(DnsFailure::new(
                        DnsFailureKind::Other,
                        rustls::Error::General("upstream handshake failed".to_string()),
                    ))
                })
            }
        }
        let (fetcher, recorder, shutdown) = recorded_fetcher(Arc::new(FailsWithTls));
        let url = Url::parse("https://sonar-doh.test/").unwrap();
        let err = transport_error(fetch(&fetcher, url).await);
        assert_eq!(err.dns, Some(DnsFailureKind::Other));
        assert!(recorder.tls_errors().is_empty());
        assert_eq!(
            recorder.dns_failures(),
            vec![("sonar-doh.test".to_string(), DnsFailureKind::Other)]
        );
        shutdown.cancel();
    }
}
