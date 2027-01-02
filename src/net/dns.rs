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
//! classify literals too, as [`PublicOnlyResolver`] does.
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
//! fetch error ([`TransportError::dns`]), with the name that failed.
//!
//! [`PublicOnlyResolver`] is a ready-made SSRF policy that refuses every address that is not
//! public. It is not the default. Read its docs on proxies before relying on it.
//!
//! ```no_run
//! use std::sync::Arc;
//! use gosub_sonar::net::dns::PublicOnlyResolver;
//! use gosub_sonar::{FetcherConfig, ProxyConfig};
//!
//! let cfg = FetcherConfig {
//!     dns_resolver: Some(Arc::new(PublicOnlyResolver::default())),
//!     // A proxy would resolve the names itself, and the default takes one from the environment.
//!     proxy: ProxyConfig::Disabled,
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
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
/// Displays as the error, which is all the caller sees in the connect failure's message, so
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
    /// What a [`DnsFailureKind::WaitsForUser`] waits for, in the resolver's own words, so that
    /// its owner can tell one question from another. Sonar only passes it on.
    pub waits_for: Option<String>,
    /// The name the client asked for, once it has the failure.
    pub(crate) name: Option<String>,
}

impl DnsFailure {
    /// A failure of `kind`, described by `error`.
    pub fn new(kind: DnsFailureKind, error: impl Into<DnsError>) -> Self {
        Self {
            kind,
            error: error.into(),
            waits_for: None,
            name: None,
        }
    }

    /// The failure, with `waits_for` as the question it waits for.
    pub fn with_waits_for(mut self, waits_for: impl Into<String>) -> Self {
        self.waits_for = Some(waits_for.into());
        self
    }
}

impl std::fmt::Display for DnsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

// The resolver's error stays in the chain, so what the client finds in it (a timeout, a TLS
// failure) is classified as it would be without the wrapper.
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
/// caller sees. An empty answer for a name is reported as [`DnsFailureKind::NoAddresses`]. A
/// resolver that implements [`lookup`](Self::lookup) says it is a refusal with
/// [`DnsFailureKind::Refused`], and the request is then blocked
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

/// `host` without the brackets of an IPv6 literal.
pub(crate) fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// `failure` of the lookup of `host` for the client. Boxed whole, so that it is found in the
/// client's error chain.
fn failed(mut failure: DnsFailure, host: &str) -> DnsError {
    failure.name = Some(host.to_string());
    Box::new(failure)
}

/// Adapts a [`DnsResolver`] to reqwest's `Resolve` trait so the fetcher's client builder
/// can hand it to `ClientBuilder::dns_resolver`. Installed with [`SystemResolver`] when the
/// embedder configured none, so `localhost` is answered here either way.
pub(crate) struct ReqwestResolver(pub(crate) Arc<dyn DnsResolver>);

impl reqwest::dns::Resolve for ReqwestResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.0.clone();
        Box::pin(async move {
            // For a socks4 or socks5 proxy the client asks about a literal too, an IPv6 one in
            // brackets, and sends the proxy the first address it gets. The resolver may refuse
            // the literal, but there is no lookup to report and its answer is not used.
            let host = strip_brackets(name.as_str());
            if let Ok(ip) = host.parse::<IpAddr>() {
                return match resolver.lookup(host).await {
                    Ok(_) => {
                        Ok(Box::new(std::iter::once(SocketAddr::new(ip, 0)))
                            as reqwest::dns::Addrs)
                    }
                    Err(failure) => Err(failed(failure, host)),
                };
            }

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
                match resolver.lookup(host).await {
                    // On an empty answer the client would send a socks4 or socks5 proxy the name,
                    // for the proxy to resolve.
                    Ok(answer) if answer.addrs.is_empty() => Err(DnsFailure::new(
                        DnsFailureKind::NoAddresses,
                        format!("{host} has no addresses"),
                    )),
                    looked_up => looked_up,
                }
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
                    Err(failed(failure, host))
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
/// wants a resolver that classifies addresses, such as [`PublicOnlyResolver`].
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

/// Resolves through another resolver and refuses every address that is not public.
///
/// Refused are loopback, private, link-local, CGNAT, multicast, documentation and reserved
/// addresses, and the other blocks that the IANA special-purpose address registries do not list
/// as globally reachable. An IPv6 address that carries an IPv4 one (IPv4-mapped, NAT64
/// `64:ff9b::/96`, 6to4) is judged by the IPv4 address.
///
/// A refusal is a [`DnsFailureKind::Refused`], so the request is blocked with
/// [`BlockReason::DnsPolicy`](crate::net::types::BlockReason::DnsPolicy). One address that is
/// not public refuses the whole name, whatever the others are: a name that mixes them is an
/// internal one, or an attempt at DNS rebinding. IP-literal hosts, `localhost` and redirect
/// hops are judged as well (see the [module docs](self)).
///
/// The source, the cached flag and the failures of the wrapped resolver are passed on. An empty
/// answer for a name is a [`DnsFailureKind::NoAddresses`].
///
/// # Proxies
///
/// Through an HTTP proxy, or a `socks4a`/`socks5h` one, the proxy looks up the target. This
/// resolver is then asked about the proxy's host only, and a name that resolves to a private
/// address is not refused, `localhost` included: it is the proxy that connects to it. An
/// IP-literal target is still judged.
///
/// This happens without any proxy in the config: [`FetcherConfig::proxy`] is
/// [`ProxyConfig::System`] by default, which takes `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`
/// from the environment, and the system's settings on macOS and Windows. To rely on this
/// resolver:
///
/// - set [`FetcherConfig::proxy`] to [`ProxyConfig::Disabled`], or to a `socks4`/`socks5` proxy
///   (with the `socks` cargo feature), for which the client looks up the target itself and
///   sends the proxy an address; or
/// - have the proxy refuse private addresses.
///   [`FetcherContext::is_url_allowed`](crate::net::fetcher_context::FetcherContext::is_url_allowed)
///   can refuse names, but does not see what they resolve to.
///
/// A proxy that itself is on a private address is refused when it is configured by name
/// (`http://proxy.corp:3128`, `http://localhost:3128`), and with it every request through it.
/// Configured by address (`http://10.0.0.5:3128`) it is used: the client does not look up an
/// address, so this resolver is not asked. To keep a name other than `localhost`, wrap this
/// resolver in one that answers for the proxy's host itself and passes every other
/// [`lookup`](DnsResolver::lookup) on; passing on only `resolve` would lose the refusal's kind.
/// A request to that host without the proxy is then allowed too.
///
/// # Limits
///
/// Only the address is judged. An IPv6 prefix that a network uses for its own NAT64 looks like
/// any other public prefix, and so does a public address that is routed to an internal host.
///
/// [`FetcherConfig::proxy`]: crate::net::fetcher::FetcherConfig::proxy
/// [`ProxyConfig::System`]: crate::net::proxy::ProxyConfig::System
/// [`ProxyConfig::Disabled`]: crate::net::proxy::ProxyConfig::Disabled
pub struct PublicOnlyResolver {
    inner: Arc<dyn DnsResolver>,
}

impl PublicOnlyResolver {
    /// Looks names up through `inner`.
    pub fn new(inner: Arc<dyn DnsResolver>) -> Self {
        Self { inner }
    }
}

impl Default for PublicOnlyResolver {
    /// Looks names up through [`SystemResolver`].
    fn default() -> Self {
        Self::new(Arc::new(SystemResolver))
    }
}

impl DnsResolver for PublicOnlyResolver {
    fn resolve(&self, host: &str) -> Resolving {
        let looking_up = self.lookup(host);
        Box::pin(async move {
            match looking_up.await {
                Ok(answer) => Ok(answer.addrs),
                Err(failure) => Err(Box::new(failure) as DnsError),
            }
        })
    }

    fn lookup(&self, host: &str) -> Lookup {
        let host = host.to_owned();
        let inner = self.inner.clone();
        Box::pin(async move {
            // Judged here and not by the answer, which the fetcher ignores for a literal.
            // The fetcher asks without brackets, another caller may not.
            let literal: Option<IpAddr> = strip_brackets(&host).parse().ok();
            if let Some(ip) = literal.filter(|ip| !is_public(*ip)) {
                return Err(DnsFailure::new(
                    DnsFailureKind::Refused,
                    format!("{ip} is not a public address"),
                ));
            }
            let answer = inner.lookup(&host).await?;
            if let Some(addr) = answer.addrs.iter().find(|a| !is_public(a.ip())) {
                return Err(DnsFailure::new(
                    DnsFailureKind::Refused,
                    format!("{host} resolves to {}, not a public address", addr.ip()),
                ));
            }
            // The fetcher fails an empty answer as well. This is for other callers.
            if answer.addrs.is_empty() && literal.is_none() {
                return Err(DnsFailure::new(
                    DnsFailureKind::NoAddresses,
                    format!("{host} has no addresses"),
                ));
            }
            Ok(answer)
        })
    }
}

/// Whether `ip` is a public address, or carries a public IPv4 address that is where a
/// connection to it ends up.
///
/// From the "Globally Reachable" column of the IANA registries:
/// <https://www.iana.org/assignments/iana-ipv4-special-registry> (2026-12-08) and
/// <https://www.iana.org/assignments/iana-ipv6-special-registry> (2025-10-09). A block
/// without a value there is not public, and neither is one that
/// <https://www.iana.org/assignments/ipv6-address-space> has as reserved. 6to4 has no value
/// either, but its packets go to the IPv4 address it carries, so that one decides.
fn is_public(ip: IpAddr) -> bool {
    let v6 = match ip {
        IpAddr::V4(v4) => return is_public_v4(v4),
        IpAddr::V6(v6) => v6,
    };
    let carried = |hi: u16, lo: u16| {
        let ([a, b], [c, d]) = (hi.to_be_bytes(), lo.to_be_bytes());
        is_public_v4(Ipv4Addr::new(a, b, c, d))
    };
    match v6.segments() {
        // IPv4-mapped, ::ffff:0:0/96 (RFC 4291 section 2.5.5.2)
        [0, 0, 0, 0, 0, 0xffff, hi, lo] => carried(hi, lo),
        // NAT64, 64:ff9b::/96 (RFC 6052). 64:ff9b:1::/48 (RFC 8215) is for local use.
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => carried(hi, lo),
        // 6to4, 2002::/16 (RFC 3056 section 2)
        [0x2002, hi, lo, ..] => carried(hi, lo),
        // In 2001::/23 (IETF protocol assignments): the PCP, TURN and DNS-SD anycast addresses,
        // AMT, AS112, ORCHIDv2 and drone remote IDs. Not Teredo, 2001::/32, which has no value
        // and is a host behind the NAT whose IPv4 address it carries (RFC 4380).
        [0x2001, 1, 0, 0, 0, 0, 0, 1..=3]
        | [0x2001, 3, ..]
        | [0x2001, 4, 0x112, ..]
        | [0x2001, 0x20..=0x3f, ..] => true,
        [0x2001, 0..=0x1ff, ..] => false,
        // Documentation, 2001:db8::/32 (RFC 3849) and 3fff::/20 (RFC 9637)
        [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..] => false,
        // Global unicast, 2000::/3. Outside it nothing is public: loopback, unspecified,
        // IPv4-compatible, discard-only, SRv6, unique-local, link-local, site-local, multicast.
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

/// [`is_public`] for an IPv4 address.
fn is_public_v4(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        // "This network", 0.0.0.0/8 (RFC 791 section 3.2); connecting to 0.0.0.0 reaches this host
        [0, ..]
        // Private use (RFC 1918)
        | [10, ..] | [172, 16..=31, ..] | [192, 168, ..]
        // Shared address space, 100.64.0.0/10 (RFC 6598)
        | [100, 64..=127, ..]
        // Loopback, 127.0.0.0/8 (RFC 1122 section 3.2.1.3)
        | [127, ..]
        // Link-local, 169.254.0.0/16 (RFC 3927)
        | [169, 254, ..]
        // IETF protocol assignments, 192.0.0.0/24 (RFC 6890 section 2.1), but for the PCP and
        // TURN anycast addresses 192.0.0.9 and 192.0.0.10
        | [192, 0, 0, 0..=8 | 11..=255]
        // Documentation (RFC 5737)
        | [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]
        // Deprecated 6to4 relay anycast, 192.88.99.0/24 (RFC 7526)
        | [192, 88, 99, _]
        // Benchmarking, 198.18.0.0/15 (RFC 2544)
        | [198, 18..=19, ..]
        // Multicast, 224.0.0.0/4 (RFC 5771), and reserved, 240.0.0.0/4 (RFC 1112 section 4),
        // with the broadcast address
        | [224..=255, ..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::fetcher::{Fetcher, FetcherConfig};
    use crate::net::fetcher_context::NullContext;
    use crate::net::test_support::{RouteConfig, TestServer};
    use crate::net::transport::FailedName;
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
        assert_eq!(
            err.message,
            "resolver policy refuses host sonar-refused.test"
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
            DnsFailureKind::WaitsForUser,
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
            assert_eq!(err.message, "no answer for sonar-failed.test", "{kind:?}");
            assert_eq!(
                recorder.dns_failures(),
                vec![("sonar-failed.test".to_string(), kind)]
            );
            shutdown.cancel();
        }
    }

    /// The error has the name that failed, whether it is the host's or the proxy's, and the same
    /// text as the event, wherever the lookup was made for.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_lookup_names_the_host_or_the_proxy() {
        use crate::net::proxy::{ProxyConfig, ProxyRule};

        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute("http://sonar-gone.test/".to_string()),
            )
            .start()
            .await;
        let addr = srv.socket_addr();
        let hop = format!("http://sonar-dns.test:{}/hop", addr.port());
        let get = |url: &str| FetchRequest::builder(Method::GET, Url::parse(url).unwrap());
        let page = Url::parse("http://page.test/").unwrap().origin();
        let preflighted = get("http://sonar-gone.test/")
            .with_method(Method::PUT)
            .with_origin(page)
            .with_mode(crate::RequestMode::Cors);
        let direct = || ProxyConfig::Disabled;
        let through = |proxy: &str| ProxyConfig::single(proxy.to_string());
        const PROXY: &str = "http://sonar-proxy.test:3128";
        let rule = |rule: ProxyRule| ProxyConfig::Rules(vec![rule]);
        let host = |name: &str| FailedName::Host(name.to_string());
        let proxy = |name: &str| FailedName::Proxy(name.to_string());

        let cases = [
            (
                get("http://sonar-gone.test/"),
                direct(),
                host("sonar-gone.test"),
            ),
            (
                get("https://Sonar-Gone.test:8443/"),
                direct(),
                host("sonar-gone.test"),
            ),
            (
                get("http://sonar-gone.test./"),
                direct(),
                host("sonar-gone.test."),
            ),
            (
                get("http://b\u{fc}cher.test/"),
                direct(),
                host("xn--bcher-kva.test"),
            ),
            (get("http://localhost/"), direct(), host("localhost")),
            (get(&hop), direct(), host("sonar-gone.test")),
            (preflighted, direct(), host("sonar-gone.test")),
            (
                get("http://sonar-gone.test/").with_streaming(true),
                direct(),
                host("sonar-gone.test"),
            ),
            (
                get("http://sonar-gone.test/"),
                through(PROXY),
                proxy("sonar-proxy.test"),
            ),
            (
                get("https://sonar-gone.test/"),
                through("https://Sonar-Proxy.test:3128"),
                proxy("sonar-proxy.test"),
            ),
            (
                get("http://127.0.0.2/"),
                through(PROXY),
                proxy("sonar-proxy.test"),
            ),
            (
                get("http://sonar-proxy.test/"),
                through(PROXY),
                proxy("sonar-proxy.test"),
            ),
            (
                get(&hop),
                rule(ProxyRule::all(PROXY).bypassing("sonar-dns.test")),
                proxy("sonar-proxy.test"),
            ),
            (
                get("http://sonar-proxy.test./"),
                through(PROXY),
                proxy("sonar-proxy.test"),
            ),
            (
                get("https://sonar-proxy.test/"),
                through(PROXY),
                proxy("sonar-proxy.test"),
            ),
            // Past the proxy: the host's name, whatever it is.
            (
                get("http://sonar-proxy.test/"),
                rule(ProxyRule::all(PROXY).bypassing("sonar-proxy.test")),
                host("sonar-proxy.test"),
            ),
            (
                get("https://sonar-proxy.test/"),
                rule(ProxyRule::http(PROXY)),
                host("sonar-proxy.test"),
            ),
            #[cfg(feature = "socks")]
            (
                get("http://sonar-gone.test/"),
                through("socks5://sonar-proxy.test:1080"),
                host("sonar-gone.test"),
            ),
        ];
        let known = [
            ("sonar-dns.test", DnsAnswer::new(vec![addr])),
            ("127.0.0.2", DnsAnswer::new(vec![])),
        ];
        for (req, proxy, expected) in cases {
            let resolver = Reporting::new(&known, DnsFailureKind::WaitsForUser);
            let (fetcher, recorder, shutdown) = recorded_through(Some(resolver), proxy);
            let err = transport_error(fetcher.fetch(req.build()).await);
            assert_eq!(err.dns, Some(DnsFailureKind::WaitsForUser), "{expected:?}");
            assert_eq!(err.dns_name.as_ref(), Some(&expected));
            let asked = match expected.as_str() {
                "localhost" => "::1",
                name => name,
            };
            assert_eq!(err.message, format!("no answer for {asked}"));
            assert_eq!(
                recorder.dns_failures(),
                vec![(expected.as_str().to_string(), DnsFailureKind::WaitsForUser)]
            );
            shutdown.cancel();
        }
    }

    /// The question a lookup waits for is on the error, as the resolver gave it, for a name and
    /// for a literal.
    #[tokio::test(flavor = "current_thread")]
    async fn a_lookup_that_waits_says_for_what() {
        struct Waits;
        impl DnsResolver for Waits {
            fn resolve(&self, _: &str) -> Resolving {
                Box::pin(async { Err("unused".into()) })
            }
            fn lookup(&self, _: &str) -> Lookup {
                let failure = DnsFailure::new(DnsFailureKind::WaitsForUser, "asked");
                Box::pin(async { Err(failure.with_waits_for("question 7")) })
            }
        }
        for url in ["http://sonar-asked.test/", "http://127.0.0.1/"] {
            let (fetcher, _, shutdown) = recorded_fetcher(Arc::new(Waits));
            let err = transport_error(fetch(&fetcher, Url::parse(url).unwrap()).await);
            assert_eq!(err.dns_waits_for.as_deref(), Some("question 7"), "{url}");
            shutdown.cancel();
        }
    }

    /// The client does not pass on why the name of a SOCKS proxy did not resolve, so only the
    /// event says it.
    #[cfg(feature = "socks")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_socks_proxy_that_does_not_resolve_is_only_in_the_event() {
        use crate::net::proxy::ProxyConfig;
        for scheme in ["socks5", "socks5h"] {
            let resolver = Reporting::new(
                &[(
                    "sonar-dns.test",
                    DnsAnswer::new(vec!["127.0.0.1:0".parse().unwrap()]),
                )],
                DnsFailureKind::NotFound,
            );
            let proxy = ProxyConfig::single(format!("{scheme}://sonar-proxy.test:1080"));
            let (fetcher, recorder, shutdown) = recorded_through(Some(resolver), proxy);
            let url = Url::parse("http://sonar-dns.test/").unwrap();
            let err = transport_error(fetch(&fetcher, url).await);
            assert_eq!((err.dns, err.dns_name), (None, None), "{scheme}");
            let failures = recorder.dns_failures();
            let expected = ("sonar-proxy.test".to_string(), DnsFailureKind::NotFound);
            assert!(!failures.is_empty(), "{scheme}");
            assert!(failures.iter().all(|f| *f == expected), "{failures:?}");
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
        assert_eq!(err.message, "no answer for 127.0.0.1");
        assert_eq!(err.dns_name, Some(FailedName::Host("127.0.0.1".into())));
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
        assert_eq!(err.message, "no answer in time");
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

    /// Passes lookups on to a [`Reporting`] and records the hosts it is asked about.
    struct Counting {
        inner: Arc<Reporting>,
        asked: Mutex<Vec<String>>,
    }

    impl DnsResolver for Counting {
        fn resolve(&self, host: &str) -> Resolving {
            self.inner.resolve(host)
        }

        fn lookup(&self, host: &str) -> Lookup {
            self.asked.lock().push(host.to_string());
            self.inner.lookup(host)
        }
    }

    /// The default retry policy, with a shorter wait.
    fn default_retry() -> Option<crate::net::retry::RetryPolicy> {
        Some(crate::net::retry::RetryPolicy {
            initial_backoff: Duration::from_millis(1),
            ..crate::net::retry::RetryPolicy::default()
        })
    }

    /// Sends `req`, which has to fail, with a resolver that knows `answers` and fails other
    /// hosts with `fail`. Returns the hosts that were looked up.
    async fn lookups_of(
        req: FetchRequest,
        answers: &[(&str, DnsAnswer)],
        fail: DnsFailureKind,
        cfg: FetcherConfig,
    ) -> Vec<String> {
        let resolver = Arc::new(Counting {
            inner: Reporting::new(answers, fail),
            asked: Mutex::default(),
        });
        let (fetcher, shutdown) = spawn_fetcher(FetcherConfig {
            dns_resolver: Some(resolver.clone()),
            ..cfg
        });
        let result = tokio::time::timeout(Duration::from_secs(90), fetcher.fetch(req))
            .await
            .unwrap();
        assert!(result.is_error(), "{result:?}");
        shutdown.cancel();
        let asked = resolver.asked.lock().clone();
        asked
    }

    /// The default policy looks a name that fails up once, whatever the reason. A name that
    /// resolves to an address nothing listens on is still retried.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_lookup_is_not_retried() {
        let cfg = || FetcherConfig {
            retry: default_retry(),
            // Windows takes seconds to refuse a closed loopback port.
            connect_timeout: Duration::from_secs(20),
            ..FetcherConfig::default()
        };
        let port = crate::net::test_support::closed_port();
        let url = Url::parse(&format!("http://sonar-failed.test:{port}/")).unwrap();
        let get = || FetchRequest::builder(Method::GET, url.clone()).build();
        for kind in [
            DnsFailureKind::NotFound,
            DnsFailureKind::NoAddresses,
            DnsFailureKind::Blocked,
            DnsFailureKind::Timeout,
            DnsFailureKind::Refused,
            DnsFailureKind::Misconfigured,
            DnsFailureKind::WaitsForUser,
            DnsFailureKind::Other,
        ] {
            assert_eq!(
                lookups_of(get(), &[], kind, cfg()).await,
                ["sonar-failed.test"],
                "{kind:?}"
            );
        }

        let closed = DnsAnswer::new(vec![(std::net::Ipv4Addr::LOCALHOST, port).into()]);
        let asked = lookups_of(
            get(),
            &[("sonar-failed.test", closed)],
            DnsFailureKind::Other,
            cfg(),
        )
        .await;
        assert_eq!(asked, ["sonar-failed.test"; 3]);
    }

    /// The same for each place a lookup can fail: the kinds of host, a redirect hop, a
    /// preflight, a streamed request and the host of a proxy.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_lookup_is_not_retried_wherever_it_happens() {
        let srv = TestServer::new()
            .route(
                "/hop",
                RouteConfig::redirect_absolute("http://sonar-gone.test/".to_string()),
            )
            .start()
            .await;
        let addr = srv.socket_addr();
        let get = |url: &str| FetchRequest::builder(Method::GET, Url::parse(url).unwrap());
        let gone = || get("http://sonar-gone.test/");
        let page = Url::parse("http://page.test/").unwrap().origin();
        let direct = crate::net::proxy::ProxyConfig::Disabled;
        let through = |proxy: &str| crate::net::proxy::ProxyConfig::single(proxy.to_string());

        let cases = [
            (get("http://localhost/"), direct.clone(), vec!["::1"]),
            (get("http://127.0.0.1/"), direct.clone(), vec!["127.0.0.1"]),
            (
                get("https://sonar-gone.test/"),
                direct.clone(),
                vec!["sonar-gone.test"],
            ),
            (
                get(&format!("http://sonar-dns.test:{}/hop", addr.port())),
                direct.clone(),
                vec!["sonar-dns.test", "sonar-gone.test"],
            ),
            (
                FetchRequest::builder(Method::PUT, Url::parse("http://sonar-gone.test/").unwrap())
                    .with_origin(page)
                    .with_mode(crate::RequestMode::Cors),
                direct.clone(),
                vec!["sonar-gone.test"],
            ),
            (
                gone().with_streaming(true),
                direct.clone(),
                vec!["sonar-gone.test"],
            ),
            (
                gone(),
                through("http://sonar-proxy.test:3128"),
                vec!["sonar-proxy.test"],
            ),
            (
                get("https://sonar-gone.test/"),
                through("https://sonar-proxy.test:3128"),
                vec!["sonar-proxy.test"],
            ),
            #[cfg(feature = "socks")]
            (
                gone(),
                through("socks5://sonar-proxy.test:1080"),
                vec!["sonar-gone.test"],
            ),
        ];
        for (i, (req, proxy, expected)) in cases.into_iter().enumerate() {
            let cfg = FetcherConfig {
                proxy,
                retry: default_retry(),
                ..FetcherConfig::default()
            };
            let asked = lookups_of(
                req.build(),
                &[("sonar-dns.test", DnsAnswer::new(vec![addr]))],
                DnsFailureKind::NotFound,
                cfg,
            )
            .await;
            assert_eq!(asked, expected, "case {i}");
        }
    }

    /// A resolver that implements only `resolve` is asked once too, whether it fails or has no
    /// addresses.
    #[tokio::test(flavor = "current_thread")]
    async fn a_resolve_only_failure_is_not_retried() {
        let url = Url::parse("http://sonar-refused.test/").unwrap();
        let fails = MapResolver::new(&[]);
        let (fetcher, shutdown) = spawn_fetcher(FetcherConfig {
            retry: default_retry(),
            ..config_with(fails.clone())
        });
        assert!(fetch(&fetcher, url.clone()).await.is_error());
        assert_eq!(fails.seen(), ["sonar-refused.test"]);
        shutdown.cancel();

        let empty = Arc::new(Recording::default());
        let (fetcher, shutdown) = spawn_fetcher(FetcherConfig {
            dns_resolver: Some(empty.clone()),
            retry: default_retry(),
            ..FetcherConfig::default()
        });
        assert!(fetch(&fetcher, url).await.is_error());
        assert_eq!(*empty.seen.lock(), ["sonar-refused.test"]);
        shutdown.cancel();
    }

    /// With `on_timeout` a lookup that timed out is retried, and no other failure is.
    #[tokio::test(flavor = "current_thread")]
    async fn on_timeout_retries_a_lookup_that_timed_out_only() {
        for (kind, lookups) in [(DnsFailureKind::Timeout, 3), (DnsFailureKind::NotFound, 1)] {
            let cfg = FetcherConfig {
                retry: default_retry().map(|policy| crate::net::retry::RetryPolicy {
                    on_timeout: true,
                    ..policy
                }),
                ..FetcherConfig::default()
            };
            let url = Url::parse("http://sonar-slow.test/").unwrap();
            let req = FetchRequest::builder(Method::GET, url).build();
            assert_eq!(
                lookups_of(req, &[], kind, cfg).await.len(),
                lookups,
                "{kind:?}"
            );
        }
    }

    /// The system resolver's failures are not retried either.
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_system_lookup_is_not_retried() {
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let cfg = FetcherConfig {
            retry: default_retry(),
            ..FetcherConfig::default()
        };
        let fetcher =
            Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(recorder.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        // `.invalid` never resolves (RFC 6761 section 6.4). Without a DNS server to ask, the
        // connect timeout can end the lookup first, and then there is no failure to count.
        let url = Url::parse("http://sonar-test.invalid/").unwrap();
        let req = FetchRequest::builder(Method::GET, url).build();
        let result = tokio::time::timeout(Duration::from_secs(60), fetcher.fetch(req))
            .await
            .unwrap();
        assert!(result.is_error(), "{result:?}");
        assert!(recorder.dns_failures().len() <= 1);
        assert!(recorder.retries().is_empty());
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

    /// The first and the last address of every range that is not public.
    #[test]
    fn special_purpose_ranges_are_not_public() {
        for ip in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.0",
            "127.255.255.255",
            "169.254.0.0",
            "169.254.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.0",
            "192.0.0.8",
            "192.0.0.11",
            "192.0.0.170",
            "192.0.0.255",
            "192.0.2.0",
            "192.0.2.255",
            "192.88.99.0",
            "192.88.99.255",
            "192.168.0.0",
            "192.168.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.0",
            "198.51.100.255",
            "203.0.113.0",
            "203.0.113.255",
            "224.0.0.0",
            "239.255.255.255",
            "240.0.0.0",
            "255.255.255.255",
            "::",
            "::1",
            // IPv4-compatible, whatever the IPv4 address
            "::127.0.0.1",
            "::8.8.8.8",
            // IPv4-mapped
            "::ffff:0.0.0.0",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:169.254.169.254",
            "::ffff:255.255.255.255",
            // Around the mapped prefix
            "::fffe:8.8.8.8",
            "::ffff:0:8.8.8.8",
            // NAT64
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.5",
            "64:ff9b:0:0:0:1:808:808",
            "64:ff9b:1::",
            "64:ff9b:1::8.8.8.8",
            "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
            "100::",
            "100::ffff:ffff:ffff:ffff",
            "100:0:0:1::",
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            // Teredo
            "2001::",
            "2001:0:808:808:0:ffff:f7f7:f7f7",
            "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
            // The rest of 2001::/23
            "2001:1::",
            "2001:1::4",
            "2001:2::",
            "2001:2:0:ffff:ffff:ffff:ffff:ffff",
            "2001:4:111:ffff:ffff:ffff:ffff:ffff",
            "2001:4:113::",
            "2001:10::",
            "2001:1f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:40::",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            // 6to4
            "2002::",
            "2002:7f00:1::1",
            "2002:c0a8:101::",
            "2002:a9fe:a9fe::1",
            "3fff::",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
            "4000::",
            "5f00::",
            "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fc00::",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fec0::",
            "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "ff00::",
            "ff02::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    /// The neighbours of the ranges, and the blocks inside them that are globally reachable.
    #[test]
    fn neighbours_and_reachable_blocks_are_public() {
        for ip in [
            "1.0.0.0",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "191.255.255.255",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.0",
            "192.0.3.0",
            "192.31.196.1",
            "192.52.193.1",
            "192.88.98.255",
            "192.88.100.0",
            "192.167.255.255",
            "192.169.0.0",
            "192.175.48.1",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "223.255.255.255",
            "::ffff:8.8.8.8",
            "64:ff9b::8.8.8.8",
            "2000::",
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::",
            "2001:2f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:30::",
            "2001:3f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:200::",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
            "2001:4860:4860::8888",
            "2002:808:808::1",
            "2606:4700:4700::1111",
            "2620:4f:8000::1",
            "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff:1000::",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    fn at(ip: &str) -> SocketAddr {
        (ip.parse::<IpAddr>().unwrap(), 0).into()
    }

    /// The wrapped resolver's answer comes back as it was given.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_passes_a_public_answer_on() {
        let answer = DnsAnswer::new(vec![at("8.8.8.8"), at("2001:4860:4860::8888")])
            .with_source("doh")
            .with_cached(true);
        let resolver = PublicOnlyResolver::new(Reporting::new(
            &[("dns.example", answer.clone())],
            DnsFailureKind::NotFound,
        ));
        assert_eq!(
            resolver.lookup("dns.example").await.unwrap(),
            answer.clone()
        );
        assert_eq!(resolver.resolve("dns.example").await.unwrap(), answer.addrs);
    }

    /// One address that is not public refuses the name, wherever it is in the answer.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_refuses_a_name_with_an_address_that_is_not_public() {
        let public = at("8.8.8.8");
        for addrs in [
            vec![at("10.0.0.5")],
            vec![at("10.0.0.5"), public],
            vec![public, at("10.0.0.5")],
            vec![public, at("::ffff:10.0.0.5")],
            vec![at("2606:4700:4700::1111"), public, at("fd00::1")],
        ] {
            let resolver = PublicOnlyResolver::new(Reporting::new(
                &[("mixed.example", DnsAnswer::new(addrs.clone()))],
                DnsFailureKind::NotFound,
            ));
            let failure = resolver.lookup("mixed.example").await.unwrap_err();
            assert_eq!(failure.kind, DnsFailureKind::Refused, "{addrs:?}");
            let refused = addrs.iter().find(|a| !is_public(a.ip())).unwrap().ip();
            assert_eq!(
                failure.to_string(),
                format!("mixed.example resolves to {refused}, not a public address")
            );
            assert!(resolver.resolve("mixed.example").await.is_err());
        }
    }

    /// The wrapped resolver's failure keeps its kind and its message.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_passes_a_failure_on() {
        for kind in [
            DnsFailureKind::NotFound,
            DnsFailureKind::NoAddresses,
            DnsFailureKind::Blocked,
            DnsFailureKind::Timeout,
            DnsFailureKind::Refused,
            DnsFailureKind::Misconfigured,
            DnsFailureKind::WaitsForUser,
            DnsFailureKind::Other,
        ] {
            let resolver = PublicOnlyResolver::new(Reporting::new(&[], kind));
            let failure = resolver.lookup("gone.example").await.unwrap_err();
            assert_eq!(failure.kind, kind);
            assert_eq!(failure.to_string(), "no answer for gone.example");
        }
    }

    /// The fetcher ignores the addresses returned for a literal, so the literal is judged, not
    /// the answer: `Recording` answers every host with no addresses.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_judges_a_literal_itself() {
        let inner = Arc::new(Recording::default());
        let resolver = PublicOnlyResolver::new(inner.clone());
        for literal in [
            "127.0.0.1",
            "::1",
            "[::1]",
            "::ffff:10.0.0.5",
            "169.254.169.254",
        ] {
            let failure = resolver.lookup(literal).await.unwrap_err();
            assert_eq!(failure.kind, DnsFailureKind::Refused, "{literal}");
        }
        assert!(inner.seen.lock().is_empty());

        // The wrapped resolver still has its say about a public one.
        assert!(resolver.lookup("8.8.8.8").await.is_ok());
        assert_eq!(*inner.seen.lock(), ["8.8.8.8"]);
        let refusing = PublicOnlyResolver::new(Reporting::new(&[], DnsFailureKind::Blocked));
        let failure = refusing.lookup("8.8.8.8").await.unwrap_err();
        assert_eq!(failure.kind, DnsFailureKind::Blocked);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn public_only_fails_a_name_without_addresses() {
        let resolver = PublicOnlyResolver::new(Arc::new(Recording::default()));
        let failure = resolver.lookup("empty.example").await.unwrap_err();
        assert_eq!(failure.kind, DnsFailureKind::NoAddresses);
    }

    /// The default goes through the system resolver, which knows a numeric host without a
    /// lookup.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_resolves_through_the_system_by_default() {
        let resolver = PublicOnlyResolver::default();
        assert_eq!(resolver.resolve("8.8.8.8").await.unwrap(), [at("8.8.8.8")]);
        // Not an IP address to Rust, but the system reads it as 127.0.0.1.
        #[cfg(unix)]
        {
            let failure = resolver.lookup("127.1").await.unwrap_err();
            assert_eq!(failure.kind, DnsFailureKind::Refused);
        }
    }

    /// Asserts that `result` is a request blocked by the resolver's policy at `url`.
    fn assert_dns_blocked(result: FetchResult, url: &str) {
        match result {
            FetchResult::Error(crate::net::types::NetError::Blocked { reason, url: at }) => {
                assert_eq!(reason, crate::net::types::BlockReason::DnsPolicy);
                assert_eq!(at.as_str(), url);
            }
            other => panic!("{url}: expected Blocked, got {other:?}"),
        }
    }

    /// A private name, every spelling of a private literal, and `localhost` are blocked, and
    /// nothing reaches the server.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_blocks_private_hosts() {
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let port = srv.socket_addr().port();
        let inner = Reporting::new(
            &[(
                "sonar-internal.test",
                DnsAnswer::new(vec![srv.socket_addr()]),
            )],
            DnsFailureKind::NotFound,
        );
        let (fetcher, _, shutdown) = recorded_fetcher(Arc::new(PublicOnlyResolver::new(inner)));
        for host in [
            "sonar-internal.test",
            "localhost",
            "app.localhost",
            "127.0.0.1",
            "2130706433",
            "0x7f.1",
            "0.0.0.0",
            "[::1]",
            "[::]",
            "[::ffff:127.0.0.1]",
            "[64:ff9b::7f00:1]",
        ] {
            let url = Url::parse(&format!("http://{host}:{port}/x")).unwrap();
            assert_dns_blocked(fetch(&fetcher, url.clone()).await, url.as_str());
        }
        assert_eq!(srv.hit_count("/x"), 0);
        shutdown.cancel();
    }

    /// Answers `first.test` with the test server and everything else as [`PublicOnlyResolver`]
    /// does: the only way to have a first hop here, where every server is on loopback.
    struct FirstHop {
        addr: SocketAddr,
        rest: PublicOnlyResolver,
    }

    impl DnsResolver for FirstHop {
        fn resolve(&self, host: &str) -> Resolving {
            if host == "first.test" {
                let addr = self.addr;
                return Box::pin(async move { Ok(vec![addr]) });
            }
            self.rest.resolve(host)
        }

        fn lookup(&self, host: &str) -> Lookup {
            if host == "first.test" {
                let addr = self.addr;
                return Box::pin(async move { Ok(DnsAnswer::new(vec![addr])) });
            }
            self.rest.lookup(host)
        }
    }

    /// A redirect to a private name, a literal or `localhost` is blocked at the hop.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_blocks_a_redirect_to_a_private_host() {
        for target in [
            "http://sonar-internal.test/x",
            "http://127.0.0.1/x",
            "http://[::1]/x",
            "http://localhost/x",
        ] {
            let srv = TestServer::new()
                .route("/hop", RouteConfig::redirect_absolute(target.to_string()))
                .start()
                .await;
            let addr = srv.socket_addr();
            let inner = Reporting::new(
                &[("sonar-internal.test", DnsAnswer::new(vec![at("10.0.0.5")]))],
                DnsFailureKind::NotFound,
            );
            let (fetcher, _, shutdown) = recorded_fetcher(Arc::new(FirstHop {
                addr,
                rest: PublicOnlyResolver::new(inner),
            }));
            let url = Url::parse(&format!("http://first.test:{}/hop", addr.port())).unwrap();
            assert_dns_blocked(fetch(&fetcher, url).await, target);
            assert_eq!(srv.hit_count("/hop"), 1);
            shutdown.cancel();
        }
    }

    /// The client gets the addresses that were judged, from a single lookup, so a name that is
    /// public in one answer and private in the next has no second one to give.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_hands_the_client_the_addresses_it_judged() {
        use reqwest::dns::Resolve;

        /// Public in the first answer, loopback in every later one.
        #[derive(Default)]
        struct Rebinding {
            lookups: Mutex<u32>,
        }
        impl DnsResolver for Rebinding {
            fn resolve(&self, _: &str) -> Resolving {
                let mut lookups = self.lookups.lock();
                *lookups += 1;
                let addr = at(if *lookups == 1 {
                    "8.8.8.8"
                } else {
                    "127.0.0.1"
                });
                Box::pin(async move { Ok(vec![addr]) })
            }
        }
        let inner = Arc::new(Rebinding::default());
        let client = ReqwestResolver(Arc::new(PublicOnlyResolver::new(inner.clone())));
        let name = || "rebind.test".parse::<reqwest::dns::Name>().unwrap();
        let addrs: Vec<SocketAddr> = client.resolve(name()).await.unwrap().collect();
        assert_eq!(addrs, [at("8.8.8.8")]);
        assert_eq!(*inner.lookups.lock(), 1);
        // The next connection looks the name up again, and is refused.
        assert!(client.resolve(name()).await.is_err());
    }

    /// A fetcher that only connects to public addresses, through the proxy at `proxy`.
    /// `sonar-proxy.test` and `sonar-internal.test` are both on loopback.
    fn public_only_through(
        proxy: String,
    ) -> (
        Arc<Fetcher>,
        Arc<crate::net::test_support::RecordingObserver>,
        CancellationToken,
    ) {
        let loopback = DnsAnswer::new(vec![at("127.0.0.1")]);
        let inner = Reporting::new(
            &[
                ("sonar-proxy.test", loopback.clone()),
                ("sonar-internal.test", loopback),
            ],
            DnsFailureKind::NotFound,
        );
        recorded_through(
            Some(Arc::new(PublicOnlyResolver::new(inner))),
            crate::net::proxy::ProxyConfig::single(proxy),
        )
    }

    /// A fetcher with `resolver` and `proxy`, whose events go to the returned recorder.
    fn recorded_through(
        resolver: Option<Arc<dyn DnsResolver>>,
        proxy: crate::net::proxy::ProxyConfig,
    ) -> (
        Arc<Fetcher>,
        Arc<crate::net::test_support::RecordingObserver>,
        CancellationToken,
    ) {
        let recorder = Arc::new(crate::net::test_support::RecordingObserver::new());
        let cfg = FetcherConfig {
            connect_timeout: Duration::from_secs(2),
            req_timeout: Duration::from_secs(5),
            dns_resolver: resolver,
            proxy,
            retry: None,
            ..FetcherConfig::default()
        };
        let fetcher =
            Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(recorder.clone()))).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        (fetcher, recorder, shutdown)
    }

    /// The gap the docs warn about: an HTTP proxy resolves the target, so a private name and
    /// `localhost` get through and no lookup is made. A literal target is refused. The proxy
    /// is on a private address, but configured by address, so nobody asks about it.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_does_not_see_names_through_an_http_proxy() {
        let srv = TestServer::new()
            .route("http://sonar-internal.test/x", RouteConfig::ok(b"proxied"))
            .route("http://localhost/x", RouteConfig::ok(b"proxied"))
            .route("http://127.0.0.1/x", RouteConfig::ok(b"proxied"))
            .start()
            .await;
        let (fetcher, recorder, shutdown) =
            public_only_through(format!("http://{}", srv.socket_addr()));
        for url in ["http://sonar-internal.test/x", "http://localhost/x"] {
            let result = fetch(&fetcher, Url::parse(url).unwrap()).await;
            assert!(!result.is_error(), "{url}: {result:?}");
            assert_eq!(srv.hit_count(url), 1);
        }
        assert!(recorder.dns_lookups().is_empty());
        assert!(recorder.dns_failures().is_empty());

        let literal = "http://127.0.0.1/x";
        assert_dns_blocked(fetch(&fetcher, Url::parse(literal).unwrap()).await, literal);
        assert_eq!(srv.hit_count(literal), 0);
        shutdown.cancel();
    }

    /// A proxy on a private address that is configured by name is refused, and so is every
    /// request through it.
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_refuses_a_private_proxy_configured_by_name() {
        let srv = TestServer::new()
            .route("http://example.com/", RouteConfig::ok(b"proxied"))
            .start()
            .await;
        for proxy in ["sonar-proxy.test", "localhost"] {
            let (fetcher, recorder, shutdown) =
                public_only_through(format!("http://{proxy}:{}", srv.socket_addr().port()));
            let url = "http://example.com/";
            assert_dns_blocked(fetch(&fetcher, Url::parse(url).unwrap()).await, url);
            assert_eq!(
                recorder.dns_failures(),
                vec![(proxy.to_string(), DnsFailureKind::Refused)]
            );
            assert_eq!(srv.hit_count(url), 0);
            shutdown.cancel();
        }

        // The way out the docs give: a resolver around it that answers for the proxy's host.
        let resolver = Arc::new(FirstHop {
            addr: srv.socket_addr(),
            rest: PublicOnlyResolver::new(Arc::new(Recording::default())),
        });
        let (fetcher, shutdown) = spawn_fetcher(FetcherConfig {
            dns_resolver: Some(resolver),
            proxy: crate::net::proxy::ProxyConfig::single(format!(
                "http://first.test:{}",
                srv.socket_addr().port()
            )),
            retry: None,
            ..FetcherConfig::default()
        });
        let url = Url::parse("http://example.com/").unwrap();
        assert!(!fetch(&fetcher, url).await.is_error());
        assert_eq!(srv.hit_count("http://example.com/"), 1);
        shutdown.cancel();
    }

    /// A SOCKS proxy on loopback that takes one CONNECT and refuses it: its address, and the
    /// address type and address it was asked for (RFC 1928 section 4). SOCKS4 has no address
    /// type, so it gets SOCKS5's: 1 for an address, 3 for a SOCKS4a name.
    #[cfg(feature = "socks")]
    async fn socks_proxy() -> (SocketAddr, tokio::sync::oneshot::Receiver<(u8, Vec<u8>)>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 2];
            if stream.read_exact(&mut head).await.is_err() {
                // SOCKS4 and an IPv6 address: the client hangs up without asking.
                return;
            }
            if head[0] == 4 {
                // Port, address, user id. A name follows an address of 0.0.0.x.
                let mut to = [0u8; 6];
                stream.read_exact(&mut to).await.unwrap();
                while stream.read_u8().await.unwrap() != 0 {}
                let asked = if to[2..5] == [0, 0, 0] {
                    let mut name = Vec::new();
                    loop {
                        match stream.read_u8().await.unwrap() {
                            0 => break (3, name),
                            b => name.push(b),
                        }
                    }
                } else {
                    (1, to[2..].to_vec())
                };
                let _ = tx.send(asked);
                // Request rejected
                let _ = stream.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await;
                return;
            }
            let mut methods = vec![0u8; head[1] as usize];
            stream.read_exact(&mut methods).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0u8; 4];
            stream.read_exact(&mut request).await.unwrap();
            let len = match request[3] {
                1 => 4,
                4 => 16,
                _ => stream.read_u8().await.unwrap() as usize,
            };
            let mut dst = vec![0u8; len];
            stream.read_exact(&mut dst).await.unwrap();
            let _ = tx.send((request[3], dst));
            // Not allowed by ruleset
            let _ = stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        });
        (addr, rx)
    }

    /// `socks5h` hands the name to the proxy, like an HTTP proxy.
    #[cfg(feature = "socks")]
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_does_not_see_names_through_a_socks5h_proxy() {
        let (addr, asked) = socks_proxy().await;
        let (fetcher, recorder, shutdown) = public_only_through(format!("socks5h://{addr}"));
        let url = Url::parse("http://sonar-internal.test/").unwrap();
        assert!(fetch(&fetcher, url).await.is_error());
        assert_eq!(asked.await.unwrap(), (3, b"sonar-internal.test".to_vec()));
        assert!(recorder.dns_failures().is_empty());
        shutdown.cancel();
    }

    /// `socks5` looks the name up here, so a private one is refused before the proxy hears of
    /// it, and a public one goes to the proxy as the address that was judged.
    #[cfg(feature = "socks")]
    #[tokio::test(flavor = "current_thread")]
    async fn public_only_judges_names_through_a_socks5_proxy() {
        let (addr, mut asked) = socks_proxy().await;
        let (fetcher, _, shutdown) = public_only_through(format!("socks5://{addr}"));
        let url = "http://sonar-internal.test/";
        assert_dns_blocked(fetch(&fetcher, Url::parse(url).unwrap()).await, url);
        assert!(asked.try_recv().is_err());
        shutdown.cancel();

        // An empty answer fails a name, but not a literal.
        let v6: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        for (host, answer, expected) in [
            (
                "sonar-dns.test",
                vec![at("8.8.8.8")],
                Some((1, vec![8, 8, 8, 8])),
            ),
            ("sonar-dns.test", vec![], None),
            (
                "[2606:4700:4700::1111]",
                vec![],
                Some((4, v6.octets().to_vec())),
            ),
        ] {
            let (addr, mut asked) = socks_proxy().await;
            let inner = Reporting::new(
                &[(strip_brackets(host), DnsAnswer::new(answer))],
                DnsFailureKind::NotFound,
            );
            let cfg = FetcherConfig {
                dns_resolver: Some(Arc::new(PublicOnlyResolver::new(inner))),
                proxy: crate::net::proxy::ProxyConfig::single(format!("socks5://{addr}")),
                retry: None,
                ..FetcherConfig::default()
            };
            let (fetcher, shutdown) = spawn_fetcher(cfg);
            let url = Url::parse(&format!("http://{host}/")).unwrap();
            assert!(fetch(&fetcher, url).await.is_error());
            assert_eq!(asked.try_recv().ok(), expected, "{host}");
            shutdown.cancel();
        }
    }

    /// `Recording` as it is and inside `PublicOnlyResolver`. It answers every host with no
    /// addresses.
    fn without_addresses() -> [(Arc<Recording>, Arc<dyn DnsResolver>); 2] {
        let plain = Arc::new(Recording::default());
        let judged = Arc::new(Recording::default());
        [
            (plain.clone(), plain),
            (judged.clone(), Arc::new(PublicOnlyResolver::new(judged))),
        ]
    }

    /// Asserts that `result` failed to connect because `host` has no addresses, and that the
    /// lookup was reported as a failure only.
    fn assert_no_addresses(
        result: FetchResult,
        recorder: &crate::net::test_support::RecordingObserver,
        host: &str,
    ) {
        let err = transport_error(result);
        assert_eq!(err.kind, crate::net::transport::TransportErrorKind::Connect);
        assert_eq!(err.dns, Some(DnsFailureKind::NoAddresses));
        assert_eq!(err.message, format!("{host} has no addresses"));
        assert_eq!(
            recorder.dns_failures(),
            vec![(host.to_string(), DnsFailureKind::NoAddresses)]
        );
        assert!(recorder.dns_lookups().is_empty());
    }

    /// The client gets an error for a name without addresses. A literal may have none: it is
    /// put to the resolver without brackets, and answered with itself.
    #[tokio::test(flavor = "current_thread")]
    async fn only_a_literal_may_have_an_empty_answer() {
        use reqwest::dns::Resolve;

        for (host, asked, allowed) in [
            ("sonar-empty.test", "sonar-empty.test", false),
            ("8.8.8.8", "8.8.8.8", true),
            ("2606:4700:4700::1111", "2606:4700:4700::1111", true),
            ("[2606:4700:4700::1111]", "2606:4700:4700::1111", true),
        ] {
            for (seen, resolver) in without_addresses() {
                let client = ReqwestResolver(resolver);
                match client.resolve(host.parse().unwrap()).await {
                    Ok(addrs) => {
                        assert!(allowed, "{host}");
                        assert_eq!(addrs.collect::<Vec<_>>(), [at(asked)]);
                    }
                    Err(e) => {
                        assert!(!allowed, "{host}: {e}");
                        let failure = e.downcast_ref::<DnsFailure>().unwrap();
                        assert_eq!(failure.kind, DnsFailureKind::NoAddresses);
                    }
                }
                assert_eq!(*seen.seen.lock(), [asked]);
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_empty_answer_fails_a_direct_connect() {
        use crate::net::proxy::ProxyConfig;

        for (_, resolver) in without_addresses() {
            let (fetcher, recorder, shutdown) =
                recorded_through(Some(resolver), ProxyConfig::Disabled);
            let url = Url::parse("http://sonar-empty.test/").unwrap();
            assert_no_addresses(fetch(&fetcher, url).await, &recorder, "sonar-empty.test");
            shutdown.cancel();
        }

        // A literal connects without its answer. Nothing listens on the IPv6 one, so that is a
        // failed connect, but not a failed lookup.
        let srv = TestServer::new()
            .route("/x", RouteConfig::ok(b"x"))
            .start()
            .await;
        let port = srv.socket_addr().port();
        let (fetcher, recorder, shutdown) =
            recorded_through(Some(Arc::new(Recording::default())), ProxyConfig::Disabled);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/x")).unwrap();
        assert!(!fetch(&fetcher, url).await.is_error());
        let url = Url::parse(&format!("http://[::1]:{port}/x")).unwrap();
        assert_eq!(transport_error(fetch(&fetcher, url).await).dns, None);
        assert!(recorder.dns_failures().is_empty());
        shutdown.cancel();
    }

    /// Through an HTTP proxy only the proxy's own name is looked up.
    #[tokio::test(flavor = "current_thread")]
    async fn an_empty_answer_fails_the_connect_to_an_http_proxy() {
        use crate::net::proxy::ProxyConfig;

        let urls = [
            "http://sonar-empty.test/x",
            "http://8.8.8.8/x",
            "http://[2606:4700:4700::1111]/x",
        ];
        let mut srv = TestServer::new();
        for url in urls {
            srv = srv.route(url, RouteConfig::ok(b"proxied"));
        }
        let srv = srv.start().await;
        for (_, resolver) in without_addresses() {
            let by_address = ProxyConfig::single(format!("http://{}", srv.socket_addr()));
            let (fetcher, recorder, shutdown) =
                recorded_through(Some(resolver.clone()), by_address);
            for url in urls {
                let result = fetch(&fetcher, Url::parse(url).unwrap()).await;
                assert!(!result.is_error(), "{url}: {result:?}");
            }
            assert!(recorder.dns_failures().is_empty());
            shutdown.cancel();

            let by_name = ProxyConfig::single("http://sonar-proxy.test:3128");
            let (fetcher, recorder, shutdown) = recorded_through(Some(resolver), by_name);
            let result = fetch(&fetcher, Url::parse(urls[0]).unwrap()).await;
            assert_no_addresses(result, &recorder, "sonar-proxy.test");
            shutdown.cancel();
        }
    }

    /// For `socks4` and `socks5` the client looks the name up, and a name without addresses
    /// does not go to the proxy. `socks4a` and `socks5h` proxies get the name, unasked.
    #[cfg(feature = "socks")]
    #[tokio::test(flavor = "current_thread")]
    async fn an_empty_answer_keeps_a_name_from_a_socks_proxy() {
        use crate::net::proxy::ProxyConfig;

        for scheme in ["socks4", "socks5"] {
            for target in ["http://sonar-empty.test/", "https://sonar-empty.test/"] {
                for (_, resolver) in without_addresses() {
                    let (addr, mut asked) = socks_proxy().await;
                    let proxy = ProxyConfig::single(format!("{scheme}://{addr}"));
                    let (fetcher, recorder, shutdown) = recorded_through(Some(resolver), proxy);
                    let result = fetch(&fetcher, Url::parse(target).unwrap()).await;
                    assert!(asked.try_recv().is_err(), "{scheme} {target}");
                    assert_no_addresses(result, &recorder, "sonar-empty.test");
                    shutdown.cancel();
                }
            }
        }
        for scheme in ["socks4a", "socks5h"] {
            for (seen, resolver) in without_addresses() {
                let (addr, mut asked) = socks_proxy().await;
                let proxy = ProxyConfig::single(format!("{scheme}://{addr}"));
                let (fetcher, _, shutdown) = recorded_through(Some(resolver), proxy);
                let url = Url::parse("http://sonar-empty.test/").unwrap();
                assert!(fetch(&fetcher, url).await.is_error());
                assert_eq!(
                    asked.try_recv().unwrap(),
                    (3, b"sonar-empty.test".to_vec()),
                    "{scheme}"
                );
                assert!(seen.seen.lock().is_empty());
                shutdown.cancel();
            }
        }
    }

    /// A literal goes to a SOCKS proxy as it is, whatever the answer, and the resolver never
    /// sees brackets. SOCKS4 has no IPv6.
    #[cfg(feature = "socks")]
    #[tokio::test(flavor = "current_thread")]
    async fn an_empty_answer_lets_a_literal_through_a_socks_proxy() {
        use crate::net::proxy::ProxyConfig;

        let v6: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let v4 = Some((1, vec![8, 8, 8, 8]));
        let v6_asked = Some((4, v6.octets().to_vec()));
        for (scheme, host, expected) in [
            ("socks4", "8.8.8.8", v4.clone()),
            ("socks4a", "8.8.8.8", v4.clone()),
            ("socks5", "8.8.8.8", v4.clone()),
            ("socks5h", "8.8.8.8", v4),
            ("socks4", "[2606:4700:4700::1111]", None),
            ("socks4a", "[2606:4700:4700::1111]", None),
            ("socks5", "[2606:4700:4700::1111]", v6_asked.clone()),
            ("socks5h", "[2606:4700:4700::1111]", v6_asked),
        ] {
            let url = Url::parse(&format!("http://{host}/")).unwrap();
            for (seen, resolver) in without_addresses() {
                let (addr, mut asked) = socks_proxy().await;
                let proxy = ProxyConfig::single(format!("{scheme}://{addr}"));
                let (fetcher, recorder, shutdown) = recorded_through(Some(resolver), proxy);
                assert!(fetch(&fetcher, url.clone()).await.is_error());
                assert_eq!(asked.try_recv().ok(), expected, "{scheme} {host}");
                assert!(recorder.dns_failures().is_empty(), "{scheme} {host}");
                assert!(recorder.dns_lookups().is_empty(), "{scheme} {host}");
                let seen = seen.seen.lock();
                assert!(!seen.is_empty());
                assert!(
                    seen.iter().all(|h| h == strip_brackets(host)),
                    "{scheme}: {seen:?}"
                );
                shutdown.cancel();
            }

            // The system's resolver answers a literal with itself.
            let (addr, mut asked) = socks_proxy().await;
            let proxy = ProxyConfig::single(format!("{scheme}://{addr}"));
            let (fetcher, recorder, shutdown) = recorded_through(None, proxy);
            assert!(fetch(&fetcher, url).await.is_error());
            assert_eq!(asked.try_recv().ok(), expected, "system: {scheme} {host}");
            assert!(recorder.dns_lookups().is_empty(), "system: {scheme} {host}");
            shutdown.cancel();
        }
    }

    /// `socks4` and `socks5` get a literal as it is, not the address the resolver answered it
    /// with, and nothing is reported. A name goes to them as its answer. SOCKS4 has no IPv6.
    #[cfg(feature = "socks")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_socks_proxy_gets_a_literal_and_not_its_answer() {
        use crate::net::proxy::ProxyConfig;

        let name = "sonar-dns.test";
        let v6: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let v4_asked = Some((1, vec![8, 8, 8, 8]));
        let v6_asked = Some((4, v6.octets().to_vec()));
        let answer_asked = Some((1, vec![9, 9, 9, 9]));
        let name_asked = Some((3, name.as_bytes().to_vec()));
        for (proxy_scheme, host, expected) in [
            ("socks4", "8.8.8.8", v4_asked.clone()),
            ("socks5", "8.8.8.8", v4_asked.clone()),
            ("socks4a", "8.8.8.8", v4_asked.clone()),
            ("socks5h", "8.8.8.8", v4_asked),
            ("socks4", "[2606:4700:4700::1111]", None),
            ("socks5", "[2606:4700:4700::1111]", v6_asked.clone()),
            ("socks4a", "[2606:4700:4700::1111]", None),
            ("socks5h", "[2606:4700:4700::1111]", v6_asked),
            ("socks4", name, answer_asked.clone()),
            ("socks5", name, answer_asked),
            ("socks4a", name, name_asked.clone()),
            ("socks5h", name, name_asked),
        ] {
            for scheme in ["http", "https"] {
                let case = format!("{proxy_scheme} {scheme}://{host}/");
                let (addr, mut asked) = socks_proxy().await;
                let answer = DnsAnswer::new(vec![at("9.9.9.9")]);
                let resolver =
                    Reporting::new(&[(strip_brackets(host), answer)], DnsFailureKind::NotFound);
                let (fetcher, recorder, shutdown) = recorded_through(
                    Some(resolver),
                    ProxyConfig::single(format!("{proxy_scheme}://{addr}")),
                );
                let url = Url::parse(&format!("{scheme}://{host}/")).unwrap();
                assert!(fetch(&fetcher, url).await.is_error(), "{case}");
                assert_eq!(asked.try_recv().ok(), expected, "{case}");
                let looked_up = host == name && matches!(proxy_scheme, "socks4" | "socks5");
                assert_eq!(recorder.dns_lookups().len(), looked_up as usize, "{case}");
                assert!(recorder.dns_failures().is_empty(), "{case}");
                shutdown.cancel();
            }
        }
    }

    /// The client asks about a literal once more for a SOCKS proxy. A refusal then still blocks
    /// the request, without a DNS event.
    #[cfg(feature = "socks")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_literal_refused_for_a_socks_proxy_is_not_reported() {
        /// Allows the first lookup and refuses every later one.
        #[derive(Default)]
        struct AllowsOnce {
            lookups: Mutex<u32>,
        }
        impl DnsResolver for AllowsOnce {
            fn resolve(&self, _: &str) -> Resolving {
                Box::pin(async { Err("resolve is not called when lookup is implemented".into()) })
            }

            fn lookup(&self, host: &str) -> Lookup {
                let mut lookups = self.lookups.lock();
                *lookups += 1;
                let looked_up = if *lookups == 1 {
                    Ok(DnsAnswer::new(Vec::new()))
                } else {
                    Err(DnsFailure::new(
                        DnsFailureKind::Refused,
                        format!("{host} is refused"),
                    ))
                };
                Box::pin(async move { looked_up })
            }
        }

        for scheme in ["socks4", "socks5"] {
            for url in ["http://8.8.8.8/", "http://[2606:4700:4700::1111]/"] {
                let (addr, mut asked) = socks_proxy().await;
                let resolver = Arc::new(AllowsOnce::default());
                let (fetcher, recorder, shutdown) = recorded_through(
                    Some(resolver.clone()),
                    crate::net::proxy::ProxyConfig::single(format!("{scheme}://{addr}")),
                );
                assert_dns_blocked(fetch(&fetcher, Url::parse(url).unwrap()).await, url);
                assert_eq!(*resolver.lookups.lock(), 2, "{scheme} {url}");
                assert!(asked.try_recv().is_err(), "{scheme} {url}");
                assert!(recorder.dns_failures().is_empty(), "{scheme} {url}");
                assert!(recorder.dns_lookups().is_empty(), "{scheme} {url}");
                shutdown.cancel();
            }
        }
    }
}
