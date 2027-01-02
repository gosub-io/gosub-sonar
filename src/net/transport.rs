//! Transport failures, described without naming the HTTP client underneath.
//!
//! An embedder needs to tell a host that never answered from a body that stopped part way, and
//! only the client knows which it was. Asking it directly means depending on reqwest, at the
//! version sonar happened to resolve, so sonar asks and reports the answer as a
//! [`TransportError`] on [`NetError::Transport`].
//!
//! [`NetError::Transport`]: crate::net::types::NetError::Transport

use crate::net::tls::TlsRecord;
use std::fmt;
use std::sync::Arc;

/// Which part of a request the transport failed in.
///
/// Non-exhaustive: a client can learn to tell apart failures it used to lump together, so a
/// `match` over this needs a catch-all arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportErrorKind {
    /// Nothing connected: the name did not resolve, the address refused, or the host was
    /// unreachable. Nothing was sent.
    Connect,
    /// The client's own deadline (connect or request) expired first.
    Timeout,
    /// The client could not follow the redirect chain.
    Redirect,
    /// The transfer started and then stopped part way.
    Body,
    /// The body arrived but would not decode, e.g. a `Content-Encoding` that does not
    /// decompress.
    Decode,
    /// The request could not be sent.
    Request,
    /// The request or the client could not be built from what it was given.
    Builder,
    /// The client reported a failure it did not classify further.
    Other,
}

impl fmt::Display for TransportErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect => "connection failed",
            Self::Timeout => "timed out",
            Self::Redirect => "redirect could not be followed",
            Self::Body => "transfer failed",
            Self::Decode => "body could not be decoded",
            Self::Request => "request could not be sent",
            Self::Builder => "request could not be built",
            Self::Other => "transport error",
        })
    }
}

/// Why a name did not resolve, as the [`DnsResolver`] that looked it up said.
///
/// Non-exhaustive: a resolver can learn to tell apart failures it used to lump together, so a
/// `match` over this needs a catch-all arm.
///
/// [`DnsResolver`]: crate::net::dns::DnsResolver
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsFailureKind {
    /// The name does not exist.
    NotFound,
    /// The name exists but has no address records, or the resolver's answer was empty.
    NoAddresses,
    /// The user blocked the name, e.g. with an override.
    Blocked,
    /// No answer came in time.
    Timeout,
    /// The embedder's policy refused the name or the addresses it resolved to. The request
    /// fails as blocked, with
    /// [`BlockReason::DnsPolicy`](crate::net::types::BlockReason::DnsPolicy), not as a
    /// transport error.
    Refused,
    /// The resolver's settings are invalid, so no lookup could be made.
    Misconfigured,
    /// The resolver asked the user something first, and fails the lookup until there is an
    /// answer. The same request can succeed after it.
    WaitsForUser,
    /// Any other failure, and every error of a resolver that only implements
    /// [`DnsResolver::resolve`](crate::net::dns::DnsResolver::resolve).
    Other,
}

impl fmt::Display for DnsFailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "name not found",
            Self::NoAddresses => "name has no addresses",
            Self::Blocked => "name blocked",
            Self::Timeout => "lookup timed out",
            Self::Refused => "refused by policy",
            Self::Misconfigured => "resolver misconfigured",
            Self::WaitsForUser => "waits for the user's answer",
            Self::Other => "lookup failed",
        })
    }
}

/// A name that did not resolve, and whose it is.
///
/// The name is as the client asked for it: without a port, and an IPv6 literal without
/// brackets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FailedName {
    /// The host of the URL: of the redirect target, when it was a redirect that failed.
    Host(String),
    /// The proxy the request goes through.
    Proxy(String),
}

impl FailedName {
    /// The name `asked`, whose lookup failed for a request to `url`. Through an http(s) proxy
    /// (`proxied`) only the proxy is looked up.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn of(asked: String, url: &url::Url, proxied: bool) -> Self {
        let host = url.host_str().map(crate::net::dns::strip_brackets);
        if !proxied && host.is_some_and(|host| host.eq_ignore_ascii_case(&asked)) {
            Self::Host(asked)
        } else {
            Self::Proxy(asked)
        }
    }

    /// The name, whosever it is.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Host(name) | Self::Proxy(name) => name,
        }
    }
}

/// A failure reported by the HTTP transport beneath the fetch stack.
///
/// Match on `kind`. `message` is the client's own wording, flattened from its error chain, and
/// is for logs and error pages only: it belongs to the client and changes between its releases.
/// Of a failed lookup it is the resolver's wording.
///
/// Non-exhaustive: build one with [`TransportError::new`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransportError {
    /// What failed.
    pub kind: TransportErrorKind,
    /// The client's description of it, source chain included. When `dns` is set, only what the
    /// resolver said, as in [`NetEvent::DnsFailed`](crate::net::events::NetEvent::DnsFailed).
    pub message: String,
    /// Why the name did not resolve, when that is what failed. `kind` is then
    /// [`TransportErrorKind::Connect`], or [`TransportErrorKind::Timeout`] when the resolver's
    /// error is a timeout the client recognises. Always `None` on wasm32, where the browser
    /// resolves.
    pub dns: Option<DnsFailureKind>,
    /// The name that did not resolve. Set with `dns` on what the
    /// [`Fetcher`](crate::net::fetcher::Fetcher) reports. Neither is set for the name of a SOCKS
    /// proxy: the client does not say why it could not reach one.
    pub dns_name: Option<FailedName>,
    /// What the lookup waits for, as the resolver gave it in
    /// [`DnsFailure::waits_for`](crate::net::dns::DnsFailure::waits_for).
    pub dns_waits_for: Option<String>,
    /// The TLS handshake of the connection the request failed on. For an `http` URL it is that of
    /// an `https` proxy; `server_name` in it says whose it is.
    ///
    /// The handshake itself went well. But a TLS 1.3 server that insists on a client certificate
    /// refuses only after it, and then `client_certificate_request` in the record has what the
    /// server asked for. Being asked does not prove that this is why the request failed: many
    /// servers ask and go on without a certificate. A refusal can also be a
    /// [`NetError::Tls`](crate::net::types::NetError::Tls), with the record in
    /// [`TlsError::record`](crate::net::tls::TlsError::record).
    ///
    /// `None` when no connection was made, when there is no TLS on it, when the client does not
    /// say which one it was (after a timeout, for one), when the response headers were in already,
    /// from [`net::simple`](crate::net::simple), and on wasm32. Also when the record is gone, since
    /// a client keeps those of the connections used last: so `None` on `https` means not known.
    pub tls: Option<Arc<TlsRecord>>,
}

/// `tls` is given by the name of the server: the record is long, and its lists are the server's.
impl fmt::Debug for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .field("dns", &self.dns)
            .field("dns_name", &self.dns_name)
            .field("dns_waits_for", &self.dns_waits_for)
            .field("tls", &self.tls.as_ref().map(|tls| &tls.server_name))
            .finish()
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for TransportError {}

impl TransportError {
    /// A failure of `kind`, described by `message`, with no DNS failure or TLS handshake.
    pub fn new(kind: TransportErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            dns: None,
            dns_name: None,
            dns_waits_for: None,
            tls: None,
        }
    }

    /// Classify the client's error.
    ///
    /// Order matters: a timeout and a connect failure are both a failed send, and the timeout is
    /// the more specific answer.
    pub(crate) fn from_client(e: &reqwest::Error) -> Self {
        // `is_connect` is native-only: on wasm32 the browser's fetch() owns the connection and
        // never tells us that it was the part that failed.
        #[cfg(not(all(target_arch = "wasm32", any(target_os = "unknown", target_os = "none"))))]
        let is_connect = e.is_connect();
        #[cfg(all(target_arch = "wasm32", any(target_os = "unknown", target_os = "none")))]
        let is_connect = false;

        let kind = if e.is_timeout() {
            TransportErrorKind::Timeout
        } else if is_connect {
            TransportErrorKind::Connect
        } else if e.is_redirect() {
            TransportErrorKind::Redirect
        } else if e.is_body() || wraps_body_error(e) {
            TransportErrorKind::Body
        } else if e.is_decode() {
            TransportErrorKind::Decode
        } else if e.is_builder() {
            TransportErrorKind::Builder
        } else if e.is_request() {
            TransportErrorKind::Request
        } else {
            TransportErrorKind::Other
        };

        #[cfg(not(target_arch = "wasm32"))]
        if let Some(failure) = dns_failure(e) {
            let mut err = Self::new(kind, failure.to_string());
            err.dns = Some(failure.kind);
            err.dns_waits_for = failure.waits_for.clone();
            return err;
        }

        Self::new(kind, flatten(e))
    }
}

/// The [`DnsFailure`] the resolver gave, if the client's error came from one. The client keeps
/// it as the source of its own connect error.
///
/// [`DnsFailure`]: crate::net::dns::DnsFailure
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn dns_failure(e: &reqwest::Error) -> Option<&crate::net::dns::DnsFailure> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(failure) = err.downcast_ref::<crate::net::dns::DnsFailure>() {
            return Some(failure);
        }
        cur = err.source();
    }
    None
}

/// Whether `e` is a proxy answering a `CONNECT` with `407`. hyper-util reports that as a
/// `TunnelError::ProxyAuthRequired` in a module it does not export, so it is recognised by its
/// message; `fetcher::tests::a_407_on_connect_is_proxy_auth_required` fails if that changes.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn is_proxy_auth_required(e: &reqwest::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if err.to_string() == "tunnel error: proxy authorization required" {
            return true;
        }
        cur = err.source();
    }
    false
}

/// Whether a broken transfer sits somewhere under `e`. The client reports one read from the
/// body as a decode error, wrapping either its own body error or an `io::Error` whose kind says
/// the connection ended. `io::Error::source()` skips its inner error, so that is descended into
/// by hand.
fn wraps_body_error(e: &reqwest::Error) -> bool {
    use std::io::ErrorKind::*;
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(err) = cur {
        if err
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|r| r.is_body())
        {
            return true;
        }
        let io = err.downcast_ref::<std::io::Error>();
        if io.is_some_and(|io| {
            matches!(
                io.kind(),
                UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe
            )
        }) {
            return true;
        }
        cur = match io.and_then(|io| io.get_ref()) {
            Some(inner) => Some(inner),
            None => err.source(),
        };
    }
    false
}

/// Join an error with its source chain into one line.
///
/// The client's own `Display` is terse ("error sending request"); what went wrong sits in the
/// sources below it, which a plain `to_string()` throws away.
fn flatten(e: &reqwest::Error) -> String {
    use std::error::Error as _;

    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(err) = source {
        let next = err.to_string();
        // A layer repeating its source's message verbatim is common enough that the
        // unflattened string would read "connection refused: connection refused".
        if !out.ends_with(&next) {
            out.push_str(": ");
            out.push_str(&next);
        }
        source = err.source();
    }
    out
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::time::Duration;

    /// An IPv6 host has brackets in the URL and none in the lookup.
    #[test]
    fn an_ipv6_host_matches_the_lookup_without_brackets() {
        let url = url::Url::parse("http://[::1]:8080/").unwrap();
        for (proxied, expected) in [
            (false, FailedName::Host("::1".into())),
            (true, FailedName::Proxy("::1".into())),
        ] {
            assert_eq!(FailedName::of("::1".into(), &url, proxied), expected);
        }
    }

    /// A host nothing is listening on. Without the classification it is indistinguishable from a
    /// body that stopped mid-transfer, which sends you looking at the server when the problem is
    /// the address.
    #[tokio::test]
    async fn a_host_that_never_answers_is_a_connect_failure() {
        // Port 1 on loopback: nothing listens there, and nothing leaves the machine.
        let e = reqwest::Client::new()
            .get("http://127.0.0.1:1/")
            .send()
            .await
            .unwrap_err();

        let err = TransportError::from_client(&e);
        assert_eq!(err.kind, TransportErrorKind::Connect);
        // The name resolved; only a resolver's failure carries a DNS kind.
        assert_eq!(err.dns, None);
        // The client's own Display says only "error sending request"; the reason lives in the
        // source chain, and dropping it is what makes these errors useless in a log.
        assert!(
            err.message.len() > e.to_string().len(),
            "source chain was not flattened into the message: {:?}",
            err.message
        );
    }

    /// The client reports a transfer that broke off while its body was read as a decode error.
    /// It is a transfer failure all the same.
    #[tokio::test]
    async fn a_transfer_that_breaks_behind_the_decoder_is_a_body_failure() {
        use crate::net::test_support::{RouteConfig, TestServer};
        let srv = TestServer::new()
            .route("/drop", RouteConfig::drop_mid_body(100, 10_000))
            .start()
            .await;
        let e = reqwest::Client::new()
            .get(srv.url("/drop"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap_err();
        assert!(e.is_decode(), "{e:?}");
        assert_eq!(
            TransportError::from_client(&e).kind,
            TransportErrorKind::Body
        );
    }

    /// A deadline that expires before anything connects is a timeout, not a connect failure.
    #[tokio::test]
    async fn an_expired_deadline_outranks_the_connect_failure_underneath_it() {
        // A resolver that never answers keeps the connect pending until the deadline fires; the
        // client's connect timeout covers resolution too. A real unroutable address would do the
        // same only where a route exists - on a host with no network at all the connect fails at
        // once with "network unreachable", which is a connect failure.
        struct NeverResolves;
        impl reqwest::dns::Resolve for NeverResolves {
            fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
                Box::pin(std::future::pending())
            }
        }

        let e = reqwest::Client::builder()
            .connect_timeout(Duration::from_millis(50))
            .dns_resolver(std::sync::Arc::new(NeverResolves))
            .build()
            .unwrap()
            .get("http://unresolvable.invalid/")
            .send()
            .await
            .unwrap_err();

        assert_eq!(
            TransportError::from_client(&e).kind,
            TransportErrorKind::Timeout
        );
    }
}
