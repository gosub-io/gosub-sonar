//! Events emitted by the fetch stack to observers during a request lifecycle.

use crate::net::auth::{AuthChallenge, AuthTarget};
use crate::net::cache::CacheOutcome;
use crate::net::tls::TlsError;
use crate::net::transport::DnsFailureKind;
use crate::net::types::{BlockReason, ConnectionPeer, RequestChange, UpgradeReason};
use crate::types::RequestId;
use http::{HeaderMap, Method, Version};
use std::net::SocketAddr;
use std::time::Duration;
use url::Url;

/// Events that are emitted by the net::fetch() functions
///
/// Non-exhaustive: new events are added as the stack learns to report more, so a `match`
/// over this needs a catch-all arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum NetEvent {
    /// Io error happened
    Io {
        /// Description of the I/O error
        message: String,
    },
    /// Warning happened
    Warning {
        /// URL the warning applies to
        url: Url,
        /// Description of the warning
        message: String,
    },
    /// A hostname was resolved to addresses.
    ///
    /// Only emitted when a connection actually had to be opened - a request served from
    /// the connection pool resolves nothing and reports nothing, which is the honest
    /// answer rather than a zero.
    ///
    /// Emitted for the fetcher's resolver, whether a
    /// [`DnsResolver`](crate::net::dns::DnsResolver) of the embedder's or the
    /// [`SystemResolver`](crate::net::dns::SystemResolver) it uses when none is configured.
    /// A `localhost` name reports the two loopback addresses it is answered with, and no
    /// source.
    DnsResolved {
        /// Hostname that was looked up
        host: String,
        /// How long resolution took
        elapsed: Duration,
        /// Number of addresses returned
        addr_count: usize,
        /// The addresses, in the order the resolver gave them, with the resolver's ports: the
        /// client connects to the URL's port, or the scheme's default for a port of `0`.
        addrs: Vec<SocketAddr>,
        /// Where the answer came from, as the resolver's
        /// [`DnsResolver::lookup`](crate::net::dns::DnsResolver::lookup) named it. `None` for
        /// a resolver that does not say.
        source: Option<String>,
        /// Whether the resolver answered from its cache
        cached: bool,
    },
    /// A hostname did not resolve, or the resolver refused it. The request fails with a
    /// [`TransportError`](crate::net::transport::TransportError) carrying the same `kind`, name and
    /// `message`, and whether the name is the host's or its proxy's. For the name of a SOCKS proxy
    /// it has none of these: the client does not say why it could not reach one.
    ///
    /// The request is not retried, except a timeout with
    /// [`RetryPolicy::on_timeout`](crate::net::retry::RetryPolicy::on_timeout); each attempt that
    /// looks the name up reports its own. A [`DnsFailureKind::Refused`] blocks the request instead
    /// ([`BlockReason::DnsPolicy`]).
    ///
    /// Emitted where [`NetEvent::DnsResolved`] would be. An IP-literal host is checked with
    /// the resolver but not looked up, so its refusal reports nothing here.
    DnsFailed {
        /// Hostname that was looked up
        host: String,
        /// How long the lookup took to fail
        elapsed: Duration,
        /// Why it failed
        kind: DnsFailureKind,
        /// The resolver's description of the failure
        message: String,
    },
    /// A new connection was established.
    ///
    /// This *encloses* [`NetEvent::DnsResolved`] rather than following it: resolution
    /// happens inside reqwest's connector and this times the connector, so the span covers
    /// name resolution, the TCP handshake, and for https the TLS handshake on top. The
    /// timing phases nest rather than tile; their durations do not add up to elapsed time.
    ///
    /// Like [`NetEvent::DnsResolved`], only emitted when a connection actually had to be
    /// opened. A request served from the pool reports nothing, because it spent no time
    /// connecting.
    ///
    /// Carries no host: reqwest's connector request type is opaque, so the layer cannot
    /// read it. The observer receiving this belongs to the request that caused the
    /// connect, which is the attribution that matters.
    Connected {
        /// How long the connection took to establish
        elapsed: Duration,
    },
    /// The request line and headers sent for one hop.
    ///
    /// Emitted per hop, so a redirect chain reports each leg separately; the headers differ
    /// between legs, since credentials and conditional headers are added for a single send
    /// and a method downgrade drops the body.
    ///
    /// For a request made through [`Fetcher`](crate::net::fetcher::Fetcher), these are the
    /// headers that go on the wire, not an approximation of them.
    ///
    /// That holds because the fetcher writes every header itself instead of letting the HTTP
    /// client fill one in. A client merges its own default headers when a request is
    /// *executed*, not when it is built, and never exposes them for reading -- so anything
    /// left to it would be sent unreported. `accept` and `accept-encoding` are therefore
    /// composed here rather than defaulted by the client, and `content-length` is set from the
    /// body rather than computed by the connection. Everything this crate derives is included
    /// for the same reason: cookies from the jar, `Referer`, `Origin`, the `Sec-Fetch-*` set,
    /// credentials, conditional cache headers.
    ///
    /// The user agent is the one value that cannot be written per request, because it is
    /// configured on the client. It is reported from what
    /// [`NetPolicy::with_user_agent`](crate::net::fetch::NetPolicy::with_user_agent) was told;
    /// a policy that was told nothing reports no user agent rather than guessing.
    ///
    /// Two headers are created below this layer, by the connection, and are deliberately not
    /// guessed at. Both are determined by what is reported here rather than being free
    /// choices: `host` -- `:authority` over HTTP/2, where it is not a header field at all --
    /// is the authority of `url`, and `transfer-encoding: chunked` frames a body of unknown
    /// length over HTTP/1.1, which is exactly the case where no `content-length` appears
    /// below.
    ///
    /// `proxy-authorization` is reported for a proxy configured through
    /// [`ProxyConfig::Rules`](crate::net::proxy::ProxyConfig::Rules) or by the environment
    /// variables of [`ProxyConfig::System`](crate::net::proxy::ProxyConfig::System), computed
    /// with the same matcher the client decides with rather than a second implementation of it.
    /// Two cases stay with the client: an `https` target, where the credentials go on the `CONNECT`
    /// tunnel -- a separate request no observer sees, carrying nothing on the request reported
    /// here -- and a proxy from the operating system's settings, which `ProxyConfig::System`
    /// falls back to on macOS and Windows.
    ///
    /// One narrower gap is worth knowing about: over HTTP/2 the connection drops headers that
    /// only mean something to HTTP/1.1 (`connection`, `transfer-encoding`, `upgrade`,
    /// `keep-alive`, and `te` unless it is `trailers`), so a caller that sets one of those by
    /// hand sees it reported and not sent.
    ///
    /// On `wasm32` the guarantee does not hold at all, and the report is the request this crate
    /// composed rather than the one that went out. The browser's `fetch()` owns the connection
    /// there, and strips every header the Fetch spec forbids a caller from setting --
    /// `accept-encoding`, `content-length`, `cookie`, `origin`, `referer`, the `sec-fetch-*`
    /// set -- before applying its own. They are still computed and reported, because that is
    /// what the request asked for and the browser's substitutes are not observable.
    RequestSent {
        /// Target of this hop
        url: Url,
        /// HTTP method for this hop
        method: Method,
        /// Headers this stack set for this hop. Real values, cookies and credentials
        /// included; those are marked sensitive, so `{:?}` prints them redacted.
        headers: HeaderMap,
    },

    /// The leading bytes of the response body.
    ///
    /// Only emitted when an observer asks for a copy via
    /// [`NetObserver::body_capture_limit`], which also sets the byte limit; nothing is copied
    /// otherwise. The bytes are teed as the consumer reads the body, so the consumer never
    /// waits for the capture, and the event lands when the body ends, fails, or is dropped.
    ///
    /// [`NetObserver::body_capture_limit`]: crate::net::observer::NetObserver::body_capture_limit
    BodyPreview {
        /// URL the body belongs to
        url: Url,
        /// Up to the observer's requested limit, as the caller gets it: with the content coding
        /// undone, unless the request asked for the raw bytes. Not necessarily valid UTF-8.
        body: Vec<u8>,
        /// Whether the body continued past what was captured
        truncated: bool,
    },

    /// The fetcher took the request: the first event of every request its `run` loop picks
    /// up, before any check, any wait for a connection slot, any attempt. (A request still
    /// queued when the fetcher shuts down is answered `Cancelled` through its reply channel
    /// and never reaches an observer.) Every request that reports `Accepted` ends
    /// with exactly one [`NetEvent::Finished`], [`NetEvent::Failed`] or
    /// [`NetEvent::Cancelled`], and reports nothing after it.
    Accepted {
        /// URL as the caller asked for it, before any upgrade to `https`
        url: Url,
        /// The request shares a fetch another request started (coalescing), and sends nothing
        /// of its own: the request id of the one that started it. `None` for a request that
        /// starts its own fetch.
        ///
        /// That request reports the fetch: its `RequestSent`, `ResponseHeaders` and the rest.
        /// It may have ended already, cancelled by its caller while the fetch goes on for the
        /// others. A background revalidation only ever joins another one, so both report to
        /// [`FetcherContext::background_observer_for`](crate::net::fetcher_context::FetcherContext::background_observer_for).
        joined: Option<RequestId>,
    },
    /// An attempt at the request started: it has its connection slot and goes out, or is
    /// answered from the cache. Once per attempt, so a retried request reports it again; a
    /// request refused or cancelled before it was sent reports none.
    Started {
        /// URL being fetched
        url: Url,
    },
    /// Resource was redirected to another URL
    Redirected {
        /// URL that issued the redirect
        from: Url,
        /// URL being redirected to
        to: Url,
        /// HTTP status code of the redirect response (e.g. 301, 302)
        status: u16,
    },
    /// Response headers were received for a hop.
    ///
    /// Emitted per hop, like the other per-connection events: the first one marks
    /// time-to-first-byte, and a redirect chain reports one for every hop it waited on
    /// (each paired with the [`NetEvent::Redirected`] that followed it).
    ResponseHeaders {
        /// URL the response was received from
        url: Url,
        /// HTTP status code of the response
        status: u16,
        /// Response headers
        headers: HeaderMap,
    },
    /// The connection a response came over: its HTTP version and the peer.
    ///
    /// Emitted right after every [`NetEvent::ResponseHeaders`], so once per response received
    /// over the network: a hop re-sent after a `401`/`407` reports one per response. A hop
    /// served from the cache made no connection, and this is not emitted for it. Nor is it on
    /// `wasm32`, where the browser's `fetch()` reports neither the version nor the peer.
    ///
    /// Whether the connection was new or taken from the pool is not a field here. A new one
    /// normally reports [`NetEvent::Connected`] between the request's previous
    /// [`NetEvent::ResponseHeaders`] (or [`NetEvent::Started`]) and this response's, but the
    /// two are not tied together: a CORS preflight's connection is reported there too, and the
    /// client may finish a connect and still send the request over a pooled connection that
    /// became free meanwhile.
    ResponseConnection {
        /// URL the response was received from
        url: Url,
        /// HTTP version the response was read with
        version: Version,
        /// The other end of the connection
        peer: ConnectionPeer,
    },
    /// Progress update: how many bytes have been read so far
    Progress {
        /// Number of body bytes received so far
        received_bytes: u64,
        /// Total expected body length, if known from headers
        expected_length: Option<u64>,
        /// Time elapsed since the request started
        elapsed: Duration,
    },
    /// Resource finished loading
    Finished {
        /// Total number of body bytes received
        received_bytes: u64,
        /// Time elapsed since the request started
        elapsed: Duration,
        /// URL that finished loading
        url: Url,
    },
    /// The request failed. Emitted once for any request that ends in an error, whatever
    /// went wrong and wherever it went wrong - a refused connection, a rejected policy
    /// check, a body that died mid-stream.
    ///
    /// The events that name a specific cause - [`NetEvent::Blocked`],
    /// [`NetEvent::TlsFailed`] - are emitted first and carry the detail; this one is the
    /// terminal event, so an observer can tell a dead request from a slow one without
    /// matching every cause it might have.
    ///
    /// A cancelled request is not a failure: it reports [`NetEvent::Cancelled`] and
    /// nothing else. Every request therefore ends in exactly one of [`NetEvent::Finished`],
    /// `Failed`, or [`NetEvent::Cancelled`], once, however many attempts it took: a retried
    /// attempt reports no end of its own, only [`NetEvent::Retrying`] and the next attempt's
    /// [`NetEvent::Started`].
    Failed {
        /// URL that failed to load
        url: Url,
        /// Error that caused the failure. For every `Failed` this crate emits it is a
        /// [`NetError`](crate::net::types::NetError), so
        /// `error.downcast_ref::<NetError>()` gives the variant to match on.
        error: anyhow::Error,
    },
    /// A failed attempt will be re-sent after `delay`. The attempt reports no end of its own:
    /// `reason` says why it failed, and the request ends once, after its last attempt. See
    /// [`retry`](mod@crate::net::retry).
    Retrying {
        /// URL being retried
        url: Url,
        /// Retry number, from 1
        attempt: u32,
        /// Wait before the next attempt
        delay: Duration,
        /// Why the previous attempt failed
        reason: String,
    },
    /// TLS handshake failed for this hop. The request fails with the same error as
    /// [`NetError::Tls`](crate::net::types::NetError::Tls), and [`NetEvent::Failed`]
    /// follows as the terminal event.
    TlsFailed {
        /// URL of the hop
        url: Url,
        /// The error
        error: TlsError,
    },
    /// A request hop was refused by policy and never sent. [`NetEvent::Failed`] follows as
    /// the terminal event.
    Blocked {
        /// The refused hop (see [`NetError::Blocked`](crate::net::types::NetError::Blocked))
        url: Url,
        /// Why the request was refused
        reason: BlockReason,
    },
    /// A hop was rewritten from `http` to `https` before it was sent.
    ///
    /// Emitted per hop, before that hop's [`NetEvent::RequestSent`]. After a redirect it
    /// follows the [`NetEvent::Redirected`] that led to the hop. The upgraded request is
    /// sent as usual unless a later check refuses it, which [`NetEvent::Blocked`] reports.
    /// Without this event the result looks as if the caller had asked for `https`.
    SecurityUpgraded {
        /// The URL before the upgrade
        from: Url,
        /// The URL that is fetched
        to: Url,
        /// What caused the upgrade
        reason: UpgradeReason,
    },
    /// A policy changed a hop instead of refusing it. One event per change.
    ///
    /// Changes to a hop are reported before its [`NetEvent::RequestSent`]. Changes made while
    /// following a redirect come right after the [`NetEvent::Redirected`] for it, and name
    /// the redirect target. A hop that nothing changed reports nothing. Compare
    /// [`NetEvent::Blocked`], where the hop is not sent.
    RequestModified {
        /// The hop the change applies to
        url: Url,
        /// What changed
        change: RequestChange,
    },
    /// A CORS preflight `OPTIONS` is about to be sent for this hop, because the request's
    /// method or headers need the server's approval and no cached grant covered them.
    /// See [`cors`](crate::net::cors).
    CorsPreflight {
        /// The hop being preflighted
        url: Url,
    },
    /// The `OPTIONS` of a CORS preflight, as it is sent.
    ///
    /// Between [`NetEvent::CorsPreflight`] and [`NetEvent::CorsPreflightDone`], once per send: a
    /// preflight re-sent to answer a proxy's `407` reports each. [`NetEvent::RequestSent`]
    /// reports the request the preflight asks for, never the preflight.
    CorsPreflightSent {
        /// The hop being preflighted
        url: Url,
        /// Headers this stack set, in the order they are sent, as in
        /// [`NetEvent::RequestSent`]: real values, with a `Proxy-Authorization` marked
        /// sensitive.
        headers: HeaderMap,
    },
    /// A CORS preflight `OPTIONS` round-trip completed and a response came back. Paired
    /// with the [`NetEvent::CorsPreflight`] that announced it.
    ///
    /// A preflight blocks the request that needs it, so this is real latency the embedder
    /// would otherwise see as unexplained time before the response.
    ///
    /// Emitted for a response that arrived, whatever it said: if validation then rejects
    /// it the request fails with [`BlockReason::Cors`](crate::net::types::BlockReason),
    /// but the round-trip was still paid for. A preflight that never got a response - the
    /// send failed, or the fetch was cancelled - reports nothing here and is covered by
    /// the resulting [`NetEvent::Failed`] or [`NetEvent::Cancelled`].
    ///
    /// A hop covered by a cached grant emits none of the preflight events: no `OPTIONS` was
    /// sent.
    CorsPreflightDone {
        /// The hop that was preflighted
        url: Url,
        /// How long the `OPTIONS` round-trip took. When a proxy's `407` was answered: from the
        /// first `OPTIONS` to the last response, the lookup of the credentials included.
        elapsed: Duration,
    },
    /// The origin server (`401`) or a proxy (`407`) demanded credentials for this hop.
    ///
    /// See [`auth`](crate::net::auth). Emitted once per challenged response, answered or not, so
    /// an embedder that cannot answer synchronously can prompt the user and re-submit the fetch.
    /// Of the responses to a CORS preflight, only a `407` from the hop's proxy counts.
    AuthRequired {
        /// The hop that was challenged
        url: Url,
        /// Whether the origin server or a proxy is asking
        target: AuthTarget,
        /// Every challenge the response offered, in the order the server listed them. Empty when
        /// the challenge header was missing or unparsable.
        challenges: Vec<AuthChallenge>,
        /// Whether credentials were found and the hop re-sent with them. `false` means the
        /// `401`/`407` is the response the caller gets, or that the request is blocked: for the
        /// `407` of a CORS preflight, and for one that fails the CORS check.
        retried: bool,
    },
    /// The HTTP cache was used for this hop: a stored response was served, one was confirmed by
    /// a `304`, a response was written, or an unsafe method dropped what was stored.
    /// See [`cache`](crate::net::cache).
    Cache {
        /// The hop the cache acted on
        url: Url,
        /// What it did
        outcome: CacheOutcome,
    },
    /// Resource fetching was cancelled
    Cancelled {
        /// URL whose fetch was cancelled
        url: Url,
        /// Short static description of why the fetch was cancelled
        reason: &'static str,
    },
}

impl NetEvent {
    /// Whether this event ends the request: `Finished`, `Failed` or `Cancelled`.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            NetEvent::Finished { .. } | NetEvent::Failed { .. } | NetEvent::Cancelled { .. }
        )
    }
}
