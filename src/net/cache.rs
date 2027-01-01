//! HTTP caching (RFC 9111).
//!
//! A private (per-fetcher) cache. Every hop of a fetch consults it before the request goes out and
//! writes to it when the response comes back, so a redirect is cached as its own entry and a
//! `301` can be followed without touching the network.
//!
//! The store is [`FetcherConfig::cache`], an [`HttpCache`]; the default
//! [`InMemoryHttpCache`] holds entries in memory with a byte budget. Per request,
//! [`FetchRequest::cache_mode`] picks how the cache is used, mirroring the Fetch standard's
//! request cache mode: [`CacheMode::NoCache`] is a browser's normal reload, [`CacheMode::Reload`]
//! its force reload, [`CacheMode::NoStore`] a private-browsing style bypass.
//!
//! What is implemented, per hop:
//!
//! - freshness from `Cache-Control: max-age`, `Expires`/`Date`, or the `Last-Modified` heuristic
//!   (§4.2), with the age of the stored response corrected for `Age` and request latency (§4.2.3)
//! - request directives `no-store`, `no-cache`, `max-age`, `max-stale`, `min-fresh` and
//!   `only-if-cached` (§5.2.1), and `Pragma: no-cache` from a request without `Cache-Control`
//!   (§5.4)
//! - conditional revalidation of a stale entry with `If-None-Match` / `If-Modified-Since`, and a
//!   `304` that updates the stored headers and reuses the stored body (§4.3)
//! - `Vary`: one entry per combination of the request headers the response varies on (§4.1)
//! - invalidation of the target URI (and a same-origin `Location`/`Content-Location`) by an
//!   unsafe method (§4.4)
//! - `stale-while-revalidate` (RFC 5861 §3): a stale response it covers answers a request with
//!   a client (one with an origin) in the default mode at once, on any hop, and is revalidated
//!   in the background, from that hop as the redirect chain had left it ([`CacheDecision::UseStale`], [`CacheOutcome::Stale`]).
//!   The [`Fetcher`] does that with a request of its own; see
//!   [`CachePolicy::revalidate_in_background`].
//!
//! A page with nothing to judge freshness by and no validator is of no use to a normal request,
//! but going back to it may show it again (§6). One loaded as a top-level navigation is kept for
//! that, in a budget of its own; see [`HttpCache::max_history_page_bytes`]. A caller that navigates
//! history asks for it with [`CacheMode::ForceCache`].
//!
//! Not implemented: shared-cache rules (`s-maxage`, the `Authorization` restriction of §3.5, since
//! this is a private cache), and range requests and `206` responses. A request that carries a
//! `Range` or a condition of its own goes past the cache in both directions, since only the
//! server can answer it.
//!
//! `Set-Cookie` is stripped before a response is stored, so that a cache hit cannot re-apply a
//! cookie the jar already has, and so are the hop-by-hop headers, which describe the connection
//! rather than the response.
//!
//! [`FetcherConfig::cache`]: crate::net::fetcher::FetcherConfig::cache
//! [`Fetcher`]: crate::net::fetcher::Fetcher
//! [`CachePolicy::revalidate_in_background`]: crate::net::fetch::CachePolicy::revalidate_in_background
//! [`FetchRequest::cache_mode`]: crate::net::types::FetchRequest::cache_mode

use crate::net::tls::TlsRecord;
use crate::net::utils::{split_outside_quotes, without_fragment, UNSAFE_HEADER_NAMES};
use bytes::{Bytes, BytesMut};
use http::{header, HeaderMap, HeaderName, HeaderValue, Method};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::parsing::Parsed;
use time::{Duration, OffsetDateTime, PrimitiveDateTime, UtcOffset};
use url::Url;

/// Fraction of a response's age at the time it was received that a heuristic freshness lifetime
/// covers (RFC 9111 §4.2.2).
const HEURISTIC_FRACTION: f64 = 0.1;

/// Ceiling on a heuristic freshness lifetime. The spec leaves this to the implementation; a day
/// is what browsers use.
const HEURISTIC_MAX_SECS: i64 = 24 * 60 * 60;

/// Statuses a response may be stored under without explicit cache directives (RFC 9111 §3,
/// "heuristically cacheable"). `206` is absent: partial responses need range support.
const DEFAULT_CACHEABLE: &[u16] = &[200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501];

/// Statuses whose caching rules this cache implements, for `must-understand` (RFC 9111
/// §5.2.2.3): the heuristically cacheable ones, and the redirects it follows and stores.
const UNDERSTOOD: &[u16] = &[
    200, 203, 204, 300, 301, 302, 307, 308, 404, 405, 410, 414, 501,
];

/// Headers that describe the connection rather than the response (RFC 9110 §7.6.1), or the proxy
/// the request went through, and are never stored. RFC 9111 §3.1 names the proxy ones:
/// `Proxy-Authenticate`, `Proxy-Authorization`, and [`PROXY_AUTHENTICATION_INFO`], which has no
/// constant in `http` and so is checked by name.
const HOP_BY_HOP: &[HeaderName] = &[
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

/// `Proxy-Authentication-Info` (RFC 9110 §11.7.3), never stored either; see [`HOP_BY_HOP`].
const PROXY_AUTHENTICATION_INFO: &str = "proxy-authentication-info";

/// The headers a response's `Connection` names (RFC 9110 §7.6.1): they describe that connection
/// like the fixed hop-by-hop ones do, so they are not stored either (RFC 9111 §3.1 allows the
/// removal at storage time). A set, as a server can name over 100,000 of them.
fn connection_listed(headers: &HeaderMap) -> HashSet<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::try_from(name.trim()).ok())
        .collect()
}

/// A field line as text, byte for byte: non-ASCII (`obs-text`) bytes become the chars of the
/// same value. Skipping a line that is not ASCII fails open: a `Cache-Control` line would lose
/// its `no-store`, a `Vary` line its names, a request header compared by `Vary` its value.
fn field_text(value: &HeaderValue) -> Cow<'_, str> {
    match value.to_str() {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => Cow::Owned(value.as_bytes().iter().map(|&b| b as char).collect()),
    }
}

/// `s` without the optional whitespace around it, which is spaces and tabs only (RFC 9110
/// §5.6.3). `str::trim` would also take the chars `field_text` makes of the bytes 0x85 and 0xA0.
fn trim_ows(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// How a request uses the cache, mirroring the Fetch standard's request cache mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CacheMode {
    /// Normal HTTP caching: serve a fresh stored response, revalidate a stale one, store what
    /// comes back.
    #[default]
    Default,
    /// Ignore the cache in both directions: nothing is read, nothing is written, as a
    /// private-browsing session needs.
    NoStore,
    /// Always go to the network, without revalidating, and store the response. A
    /// browser's force reload (Shift+F5).
    Reload,
    /// Always ask the server, revalidating a stored response instead of using it outright.
    /// A browser's normal reload (F5), except that a fresh `immutable` response is revalidated
    /// too, which a reload should leave alone (RFC 8246 §2).
    NoCache,
    /// Use a stored response even when it is stale, and only go to the network when there is
    /// none.
    ForceCache,
    /// Use a stored response even when it is stale, and fail the request when there is none.
    OnlyIfCached,
}

/// What the cache did with a hop, reported as [`NetEvent::Cache`].
///
/// [`NetEvent::Cache`]: crate::net::events::NetEvent::Cache
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheOutcome {
    /// A stored response was used without contacting the server.
    Hit,
    /// A stale stored response was used without contacting the server, as its
    /// `stale-while-revalidate` allows (RFC 5861 §3), and is revalidated in the background. The
    /// fetcher starts none while one for that response, or 16 in all, are under way.
    Stale,
    /// A stored response was revalidated and the server answered `304`; the stored body was
    /// used and its headers updated.
    Validated,
    /// A response from the network was written to the cache: [`HttpCache::put`] returned `true`.
    Stored,
    /// Stored responses for the URL were dropped, because an unsafe method changed it.
    Invalidated,
}

impl std::fmt::Display for CacheOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Hit => "hit",
            Self::Stale => "stale",
            Self::Validated => "validated",
            Self::Stored => "stored",
            Self::Invalidated => "invalidated",
        })
    }
}

/// What a hop's cache lookup came to.
#[derive(Debug, Clone)]
pub enum CacheDecision {
    /// Use this stored response; send nothing.
    Use(Arc<CacheEntry>),
    /// Send the request with these conditional headers added. A `304` means the stored response
    /// is still good.
    Revalidate(Arc<CacheEntry>, HeaderMap),
    /// Use this stored response although it is stale, and revalidate it in the background: its
    /// `stale-while-revalidate` (RFC 5861 §3) still covers it. Only for [`CacheMode::Default`].
    ///
    /// Fetch serves it so only to a request with a client (HTTP-network-or-cache fetch), whose
    /// revalidation can run on after the request itself is answered. Any other request
    /// revalidates it before using it, as for [`Revalidate`](Self::Revalidate) or
    /// [`Send`](Self::Send) by whether it has validators; see [`CacheDecision::revalidated`].
    UseStale(Arc<CacheEntry>),
    /// Send the request; there is nothing usable stored.
    Send,
    /// The request insisted on a stored response ([`CacheMode::OnlyIfCached`]) and there is none.
    NotCached,
}

impl CacheDecision {
    /// The decision for a request that cannot revalidate in the background: a
    /// [`UseStale`](Self::UseStale) becomes a revalidation now, and anything else stays as it is.
    pub fn revalidated(self) -> Self {
        match self {
            Self::UseStale(entry) => revalidate(&entry),
            other => other,
        }
    }
}

/// Revalidate `entry`, or fetch afresh when it has no validators to send.
fn revalidate(entry: &Arc<CacheEntry>) -> CacheDecision {
    let conditional = entry.conditional_headers();
    if conditional.is_empty() {
        CacheDecision::Send
    } else {
        CacheDecision::Revalidate(entry.clone(), conditional)
    }
}

/// The URL and method a cache entry is stored under, whose cookies fetched it, and in which network
/// partition. Make one with [`new`](Self::new), [`in_partition`](Self::in_partition) and
/// [`in_network_partition`](Self::in_network_partition).
///
/// The URL's fragment is dropped: it never goes on the wire, so it cannot distinguish two
/// responses. Entries that differ only in the request headers a response declared in `Vary` are
/// separate variants under one key, not separate keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CacheKey {
    /// Request method. Only `GET` and `HEAD` are ever stored.
    pub method: Method,
    /// Request URL, without its fragment.
    pub url: Url,
    /// The cookie jar the response was fetched with, as
    /// [`FetcherContext::cookie_jar_key`](crate::net::fetcher_context::FetcherContext::cookie_jar_key)
    /// names it; empty for a request that attached none. A response is what one jar's
    /// cookies bought, and a server that does not say `Vary: Cookie` (most do not) would
    /// otherwise have it handed to another jar's request: one cache per jar, as a browser keeps
    /// one per profile. A response to a request with an `Authorization`, whether the caller set
    /// it or the fetcher added it, or with the caller's own `Cookie`, is stored under the jar's
    /// name followed by a hash of those values, so only the same values read it.
    pub partition: String,
    /// The network partition of the hop the response answered, as
    /// [`FetcherContext::network_partition`](crate::net::fetcher_context::FetcherContext::network_partition)
    /// names it; empty by default. It keeps a site from telling by the time a request takes that
    /// another site loaded the same thing. A request without credentials has it too.
    pub network_partition: String,
}

impl CacheKey {
    /// Key for a request that carries no cookies, in the network partition `""`, dropping the
    /// URL's fragment.
    pub fn new(method: &Method, url: &Url) -> Self {
        Self {
            method: method.clone(),
            url: without_fragment(url),
            partition: String::new(),
            network_partition: String::new(),
        }
    }

    /// The same key in `partition`: for a request that carries that jar's cookies.
    pub fn in_partition(mut self, partition: &str) -> Self {
        self.partition = partition.to_string();
        self
    }

    /// The same key in the network partition `name`.
    pub fn in_network_partition(mut self, name: &str) -> Self {
        self.network_partition = name.to_string();
        self
    }
}

/// A stored response.
#[derive(Debug, Clone)]
pub struct CacheEntry {
    /// Status code of the stored response.
    pub status: u16,
    /// Stored response headers, without `Set-Cookie` and the hop-by-hop headers. Sonar copies them
    /// out of the response, so they keep nothing else of it in memory.
    pub headers: HeaderMap,
    /// The complete body, as it was stored.
    pub body: Bytes,
    /// The request headers this variant was selected by: one entry per distinct name in the
    /// response's `Vary`, in lowercase, with the value the request carried (`None` when it
    /// carried none). Empty when the response had no `Vary`; a single `*`, which nothing
    /// matches, when it named more than 64 headers.
    pub vary: Vec<(String, Option<String>)>,
    /// Whether the body is the decoded form of a `Content-Encoding` the client unpacked. Such an
    /// entry only answers requests that also want decoding, and one still in a coding they would
    /// undo only requests that do not; see
    /// [`FetchRequest::auto_decode`](crate::net::types::FetchRequest::auto_decode).
    pub decoded: bool,
    /// When the request that produced this response was sent.
    pub requested_at: OffsetDateTime,
    /// When its response arrived.
    pub received_at: OffsetDateTime,
    /// The peer of the connection the response was read from, or of the one whose `304` last
    /// confirmed it; see [`FetchResultMeta::peer_addr`](crate::net::types::FetchResultMeta::peer_addr).
    /// `None` when the client did not report one.
    pub peer_addr: Option<std::net::SocketAddr>,
    /// The TLS handshake of that same connection; see
    /// [`FetchResultMeta::tls`](crate::net::types::FetchResultMeta::tls).
    pub tls: Option<Arc<TlsRecord>>,
}

/// What one header costs a `HeaderMap` beyond its name and value bytes: the bucket, the index
/// slot, the name and value structs. Measured at 136 bytes per distinct name on 64-bit.
const HEADER_OVERHEAD: usize = 136;

/// Most header lines an entry may have once a `304` has updated it. A single response has fewer.
/// From 6554 names on, an insert into a `HeaderMap` can panic (http 1.6.0): a map whose names
/// collide grows once a fifth of its slots is used, and it has at most 32768.
const MAX_UPDATED_LINES: usize = 6000;

const _: () = assert!(MAX_UPDATED_LINES < UNSAFE_HEADER_NAMES);

// A header over HTTP/2 counts for at least 33 bytes, a name of one character and an empty value.
#[cfg(not(target_arch = "wasm32"))]
const _: () = {
    use crate::net::utils::{MAX_H1_HEADERS, MAX_H2_HEADER_LIST};
    assert!(MAX_H1_HEADERS < MAX_UPDATED_LINES);
    assert!(MAX_H2_HEADER_LIST as usize / 33 < MAX_UPDATED_LINES);
};

/// Most bytes of header names and values an entry may have once a `304` has updated it. A single
/// response has fewer: hyper reads a head of at most some 400 KiB.
const MAX_UPDATED_BYTES: usize = 512 * 1024;

impl CacheEntry {
    /// Bytes this entry occupies: the body plus an estimate of the headers.
    pub fn size(&self) -> usize {
        let headers: usize = self
            .headers
            .iter()
            .map(|(n, v)| n.as_str().len() + v.len() + HEADER_OVERHEAD)
            .sum();
        self.body.len() + headers
    }

    /// Whether this variant answers a request with these headers (RFC 9111 §4.1).
    ///
    /// `decoded` is whether the requesting fetch decodes the body it gets: a stored decoded body
    /// is not the same resource as the encoded one the raw caller asked for, nor a raw gzip body
    /// the decoded one. A body in no coding, or in one that cannot be undone, is the same for
    /// both.
    pub fn matches(&self, request: &HeaderMap, decoded: bool) -> bool {
        let same = if decoded {
            self.decoded || !self.decodable()
        } else {
            !self.decoded
        };
        // `Vary: *` always fails to match (RFC 9111 §4.1).
        if !same || self.vary.iter().any(|(name, _)| name == "*") {
            return false;
        }
        self.vary.iter().all(|(name, stored)| {
            // No request can carry a header by a name that is not one, so like `*` it fails.
            let Ok(name) = HeaderName::try_from(name.as_str()) else {
                return false;
            };
            let current = vary_value(request, &name);
            current.as_deref() == stored.as_deref().map(normalize_list).as_deref()
        })
    }

    /// How long the response may be considered fresh (RFC 9111 §4.2.1), or `None` when it carries
    /// no `max-age`, no usable `Expires`, and no `Last-Modified` to guess from.
    pub fn freshness_lifetime(&self) -> Option<Duration> {
        let directives = ResponseDirectives::parse(&self.headers);
        if let Some(max_age) = directives.max_age {
            return Some(Duration::seconds(max_age));
        }

        let date = header_date(&self.headers, header::DATE, self.received_at);
        if let Some(expires) = header_date(&self.headers, header::EXPIRES, self.received_at) {
            // `header_date` reports an unparsable Expires (`0`, a malformed date) as `None`.
            // That means "already expired", so the heuristic below must not be reached.
            let base = date.unwrap_or(self.received_at);
            return Some((expires - base).max(Duration::ZERO));
        }
        if self.headers.contains_key(header::EXPIRES) {
            return Some(Duration::ZERO);
        }

        // Heuristic freshness (§4.2.2): a fraction of how old the response already was.
        let last_modified = header_date(&self.headers, header::LAST_MODIFIED, self.received_at)?;
        let base = date.unwrap_or(self.received_at);
        let age = (base - last_modified).max(Duration::ZERO);
        let secs = ((age.whole_seconds() as f64) * HEURISTIC_FRACTION) as i64;
        Some(Duration::seconds(secs.min(HEURISTIC_MAX_SECS)))
    }

    /// How old the stored response is now (RFC 9111 §4.2.3), counting the `Age` it arrived with
    /// and the time the request itself took.
    pub fn current_age(&self, now: OffsetDateTime) -> Duration {
        // A list (`Age: 100, 200`) counts by its first member (RFC 9111 §5.1).
        let age_value = self
            .headers
            .get(header::AGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(delta_seconds)
            .map(Duration::seconds)
            .unwrap_or(Duration::ZERO);

        let apparent_age = match header_date(&self.headers, header::DATE, self.received_at) {
            Some(date) => (self.received_at - date).max(Duration::ZERO),
            None => Duration::ZERO,
        };
        let response_delay = (self.received_at - self.requested_at).max(Duration::ZERO);
        let corrected_initial = apparent_age.max(age_value + response_delay);
        let resident_time = (now - self.received_at).max(Duration::ZERO);
        corrected_initial + resident_time
    }

    /// Whether the response is still fresh (RFC 9111 §4.2).
    pub fn is_fresh(&self, now: OffsetDateTime) -> bool {
        match self.freshness_lifetime() {
            Some(lifetime) => self.current_age(now) < lifetime,
            None => false,
        }
    }

    /// The `ETag` and `Last-Modified` of the stored response, as conditional request headers.
    /// Empty when it has neither, i.e. when it cannot be revalidated.
    pub fn conditional_headers(&self) -> HeaderMap {
        let mut out = HeaderMap::new();
        if let Some(etag) = self.headers.get(header::ETAG) {
            out.insert(header::IF_NONE_MATCH, etag.clone());
        }
        if let Some(modified) = self.headers.get(header::LAST_MODIFIED) {
            out.insert(header::IF_MODIFIED_SINCE, modified.clone());
        }
        out
    }

    /// Whether a `304` fails to select this entry for an update (RFC 9111 §4.3.4), i.e. names
    /// another version than the stored one. Such a `304` confirms nothing about this entry, and
    /// updating from it would pin the old body under the new validator.
    ///
    /// - A strong `ETag` selects the entry only if the stored one is the same strong tag
    ///   (strong comparison, RFC 9110 §8.8.3.2).
    /// - A weak `ETag` selects it only if the stored one matches by weak comparison.
    /// - Either `ETag` never selects an entry stored without one.
    /// - A `Last-Modified` and no `ETag` selects it only if the stored `Last-Modified` is the
    ///   same.
    /// - No validator at all selects it only if the entry has none either.
    pub fn contradicted_by(&self, response: &HeaderMap) -> bool {
        let etag = |headers: &HeaderMap| {
            headers
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(|tag| tag.trim().to_string())
        };
        let opaque = |tag: &str| tag.strip_prefix("W/").unwrap_or(tag).to_string();
        match (etag(&self.headers), etag(response)) {
            (Some(stored), Some(sent)) if sent.starts_with("W/") => {
                opaque(&stored) != opaque(&sent)
            }
            (Some(stored), Some(sent)) => stored.starts_with("W/") || stored != sent,
            // The entry has no tag for the `304`'s to correspond to (the server has started
            // sending them, say): nothing proves the stored body is the one it names.
            (None, Some(_)) => true,
            (_, None) => match (
                self.headers.get(header::LAST_MODIFIED),
                response.get(header::LAST_MODIFIED),
            ) {
                (Some(stored), Some(sent)) => stored != sent,
                (None, Some(_)) => true,
                // No validator at all: it selects only an entry that has none either.
                (_, None) => self.is_revalidatable(),
            },
        }
    }

    /// Whether a `200` to a `HEAD` shows that this stored `GET` response is no longer the
    /// current one (RFC 9111 §4.3.5): its `ETag` or `Last-Modified` differs, or one side has it
    /// and the other does not, or its `Content-Length` differs from the stored body's. A decoded
    /// entry's body length says nothing about the encoded one, so it is not compared.
    pub fn changed_per_head(&self, head: &HeaderMap) -> bool {
        let differs = |name: HeaderName| self.headers.get(&name) != head.get(&name);
        let length = || {
            head.get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<usize>().ok())
                .is_some_and(|len| len != self.body.len())
        };
        differs(header::ETAG) || differs(header::LAST_MODIFIED) || (!self.decoded && length())
    }

    /// Whether a fetch that decodes would undo a coding of this stored body.
    #[cfg(not(target_arch = "wasm32"))]
    fn decodable(&self) -> bool {
        crate::net::decode::codings(&self.headers).is_some_and(|c| !c.is_empty())
    }

    /// Nothing is stored on wasm32: the browser caches and decodes itself.
    #[cfg(target_arch = "wasm32")]
    fn decodable(&self) -> bool {
        false
    }

    /// Whether an update takes the `304`'s header `name`, where `connection` is what the `304`'s
    /// `Connection` names.
    fn takes_from_304(&self, name: &HeaderName, connection: &HashSet<HeaderName>) -> bool {
        // Content-Length describes the stored body, which the 304 did not carry. A decoded
        // body was stored without its Content-Encoding, and the 304's would put back a
        // claim the stored bytes no longer meet (RFC 9111 §3.2: the fields the stored
        // response depends on are not updated).
        !(HOP_BY_HOP.contains(name)
            || name == PROXY_AUTHENTICATION_INFO
            || name == header::CONTENT_LENGTH
            || name == header::SET_COOKIE
            || (self.decoded && name == header::CONTENT_ENCODING)
            || connection.contains(name))
    }

    /// Whether the headers of a `304` would make this entry larger than an update may: more than
    /// 6000 header lines, or 512 KiB of names and values. A header the `304` replaces counts once.
    ///
    /// An update takes all of the `304`'s headers or none (RFC 9111 §3.2), so such an entry is
    /// dropped, and the response fetched again.
    pub fn outgrown_by(&self, response: &HeaderMap) -> bool {
        let connection = connection_listed(response);
        let taken = |name: &HeaderName| self.takes_from_304(name, &connection);
        let kept = self
            .headers
            .iter()
            .filter(|(name, _)| !(response.contains_key(*name) && taken(name)));
        let sent = response.iter().filter(|(name, _)| taken(name));
        let (lines, bytes) = kept
            .chain(sent)
            .fold((0, 0), |(lines, bytes), (name, value)| {
                (lines + 1, bytes + name.as_str().len() + value.len())
            });
        lines > MAX_UPDATED_LINES || bytes > MAX_UPDATED_BYTES
    }

    /// Whether the entry carries a validator, i.e. whether a `304` can ever come back for it.
    pub fn is_revalidatable(&self) -> bool {
        self.headers.contains_key(header::ETAG) || self.headers.contains_key(header::LAST_MODIFIED)
    }

    /// Whether the entry has neither a freshness (`max-age`, `Expires`) nor a validator: only a
    /// request that accepts any stale response can use it, as one that goes back in history does.
    pub fn is_history_only(&self) -> bool {
        is_bare(&self.headers)
    }

    /// The entry as updated by a `304` (RFC 9111 §4.3.4): the stored body, the stored headers with
    /// everything the `304` carried written over them, and the age clock restarted.
    /// Not for a `304` the entry is [`outgrown_by`](Self::outgrown_by): its headers can make this
    /// panic.
    ///
    /// A `Vary` on the `304` replaces the stored one (RFC 9110 §15.4.5), so the entry is
    /// selected by the headers it names from now on, with the values `request`, the
    /// revalidating request, carried. A `Vary: *`, or one that names more than 64 headers,
    /// leaves an entry nothing matches.
    pub fn updated_by_304(
        &self,
        headers: &HeaderMap,
        requested_at: OffsetDateTime,
        received_at: OffsetDateTime,
        request: &HeaderMap,
    ) -> Self {
        let mut updated = self.clone();
        let connection = connection_listed(headers);
        for name in headers.keys() {
            if !self.takes_from_304(name, &connection) {
                continue;
            }
            updated.headers.remove(name);
            for value in headers.get_all(name) {
                updated.headers.append(name, value.clone());
            }
        }
        if headers.contains_key(header::VARY) {
            updated.vary = vary_names(&updated.headers)
                .into_iter()
                .map(|name| {
                    let value = HeaderName::try_from(name.as_str())
                        .ok()
                        .and_then(|n| vary_value(request, &n));
                    (name, value)
                })
                .collect();
        }
        // The 304 is a response of its own: one without a `Date` gets the time it arrived, as
        // a stored one does (RFC 9110 §6.6.1), and the `Age` the old one arrived with is not
        // its age. Without a `Date` to give it, the old one goes too: it would make the entry as
        // old as the stored response.
        if !headers.contains_key(header::DATE) {
            match format_http_date(received_at).and_then(|d| HeaderValue::from_str(&d).ok()) {
                Some(date) => updated.headers.insert(header::DATE, date),
                None => updated.headers.remove(header::DATE),
            };
        }
        if !headers.contains_key(header::AGE) {
            updated.headers.remove(header::AGE);
        }
        // A date kept from the stored response was read as of when that one arrived. Should an
        // RFC 850 year read differently as of the 304, it is kept as the date it was. One that
        // was no date at all (a weekday its year does not fall on) and now is: an `Expires`
        // stays expired (RFC 9111 §5.3); a `Last-Modified` can only have moved into the future,
        // where it gives no heuristic freshness, and is left as the validator it was.
        for name in [header::EXPIRES, header::LAST_MODIFIED] {
            // Replaced by the 304, unless it named the field in `Connection` (skipped above).
            if headers.contains_key(&name) && !connection.contains(&name) {
                continue;
            }
            let kept = header_date(&self.headers, name.clone(), self.received_at);
            if header_date(&self.headers, name.clone(), received_at) == kept {
                continue;
            }
            let date = match kept {
                Some(kept) => format_http_date(kept).and_then(|d| HeaderValue::from_str(&d).ok()),
                None if name == header::EXPIRES => Some(HeaderValue::from_static("0")),
                None => None,
            };
            if let Some(date) = date {
                updated.headers.insert(name, date);
            }
        }
        updated.headers = owned_headers(&updated.headers);
        updated.requested_at = requested_at;
        updated.received_at = received_at;
        updated
    }
}

/// Largest delta-seconds value used (RFC 9111 §1.2.2: a cache treats anything greater as
/// 2^31). Keeps every instant below far inside what `OffsetDateTime` holds; moving one past its
/// range panics.
const MAX_DELTA_SECS: i64 = 1 << 31;

/// Parse a delta-seconds value (RFC 9111 §1.2.2): digits only, clamped to `MAX_DELTA_SECS`.
fn delta_seconds(value: &str) -> Option<i64> {
    let value = trim_ows(value);
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(
        value
            .parse::<i64>()
            .unwrap_or(MAX_DELTA_SECS)
            .min(MAX_DELTA_SECS),
    )
}

/// The `Cache-Control` directives of a response that this cache acts on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseDirectives {
    /// `no-store`: may not be written to the cache at all.
    pub no_store: bool,
    /// `no-cache`: may be stored, but never used without revalidating first.
    pub no_cache: bool,
    /// `must-revalidate`: may not be served stale, whatever the request asks for.
    pub must_revalidate: bool,
    /// `immutable` (RFC 8246): will not change while fresh. A fresh response is used without
    /// asking anyway; a forced revalidation asks regardless, as RFC 8246 §2.1 allows.
    pub immutable: bool,
    /// `private`: not for a shared cache. This one is private, so it only records the fact.
    pub private: bool,
    /// `public`.
    pub public: bool,
    /// `must-understand` (RFC 9111 §5.2.2.3): store only if the status code's caching rules
    /// are understood, and then whatever `no-store` says.
    pub must_understand: bool,
    /// `max-age`, in seconds.
    pub max_age: Option<i64>,
    /// `stale-while-revalidate` (RFC 5861 §3), in seconds: how long past its freshness the
    /// response may still be used while it is revalidated in the background.
    pub stale_while_revalidate: Option<i64>,
}

impl ResponseDirectives {
    /// Parse the `Cache-Control` field lines of a response.
    ///
    /// A `max-age` given more than once counts the first time only (RFC 9111 §4.2.1), so a
    /// later `max-age=31536000` cannot extend an earlier `max-age=0`. One that is not a number of
    /// seconds (`max-age=abc`, `max-age=-1`, a bare `max-age`) counts as `max-age=0`: the server
    /// meant to say something about freshness, and §4.2.1 encourages taking that as stale
    /// rather than falling back to `Expires` or a guess.
    pub fn parse(headers: &HeaderMap) -> Self {
        let mut out = Self::default();
        let mut max_age_seen = false;
        let mut swr_seen = false;
        for (name, value) in directives(headers) {
            match name.as_str() {
                "no-store" => out.no_store = true,
                "no-cache" => out.no_cache = true,
                // `proxy-revalidate` is `must-revalidate` for shared caches only (RFC 9111
                // §5.2.2.8); this one is private.
                "must-revalidate" => out.must_revalidate = true,
                "immutable" => out.immutable = true,
                "private" => out.private = true,
                "public" => out.public = true,
                "must-understand" => out.must_understand = true,
                // The first one counts, as for `max-age`, and only a number of seconds: anything
                // else grants nothing (RFC 5861 §3).
                "stale-while-revalidate" if !swr_seen => {
                    swr_seen = true;
                    out.stale_while_revalidate = value.and_then(|v| delta_seconds(&v));
                }
                "max-age" if !max_age_seen => {
                    max_age_seen = true;
                    out.max_age = Some(value.and_then(|v| delta_seconds(&v)).unwrap_or(0));
                }
                _ => {}
            }
        }
        out
    }
}

/// The `Cache-Control` directives of a request that this cache acts on (RFC 9111 §5.2.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestDirectives {
    /// `no-store`: this exchange may not be written to the cache.
    pub no_store: bool,
    /// `no-cache`: a stored response may not be used without revalidating.
    pub no_cache: bool,
    /// `only-if-cached`: do not go to the network.
    pub only_if_cached: bool,
    /// `max-age`: refuse a stored response older than this many seconds.
    pub max_age: Option<i64>,
    /// `max-stale`: accept a response this many seconds past its freshness, or any amount when
    /// the directive carried no value.
    pub max_stale: Option<Option<i64>>,
    /// `min-fresh`: only accept a response that stays fresh for this many more seconds.
    pub min_fresh: Option<i64>,
}

impl RequestDirectives {
    /// Parse the `Cache-Control` field lines of a request.
    ///
    /// A request without `Cache-Control` that says `Pragma: no-cache` asks for `no-cache`: HTTP/1.0
    /// clients and caches still send it that way, and RFC 9111 §5.4 has it count as one.
    pub fn parse(headers: &HeaderMap) -> Self {
        let mut out = Self::default();
        if !headers.contains_key(header::CACHE_CONTROL) {
            out.no_cache = headers.get_all(header::PRAGMA).iter().any(|v| {
                field_text(v)
                    .split(',')
                    .any(|d| trim_ows(d).eq_ignore_ascii_case("no-cache"))
            });
        }
        for (name, value) in directives(headers) {
            match name.as_str() {
                "no-store" => out.no_store = true,
                "no-cache" => out.no_cache = true,
                "only-if-cached" => out.only_if_cached = true,
                "max-age" => out.max_age = value.and_then(|v| delta_seconds(&v)),
                "max-stale" => out.max_stale = Some(value.and_then(|v| delta_seconds(&v))),
                "min-fresh" => out.min_fresh = value.and_then(|v| delta_seconds(&v)),
                _ => {}
            }
        }
        out
    }
}

/// `(name, value)` for every `Cache-Control` directive across all field lines, names lowercased
/// and values unquoted.
fn directives(headers: &HeaderMap) -> Vec<(String, Option<String>)> {
    headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .flat_map(|v| {
            split_outside_quotes(&field_text(v))
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter_map(|part| {
            let part = trim_ows(&part);
            if part.is_empty() {
                return None;
            }
            Some(match part.split_once('=') {
                Some((name, value)) => (
                    trim_ows(name).to_ascii_lowercase(),
                    Some(trim_ows(value).trim_matches('"').to_string()),
                ),
                None => (part.to_ascii_lowercase(), None),
            })
        })
        .collect()
}

/// Whether a response has nothing to decide freshness by and nothing to revalidate with. A field
/// its `Connection` names does not count: it is not stored, so the entry made of the response
/// does not have it either.
pub(crate) fn is_bare(response: &HeaderMap) -> bool {
    let dropped = connection_listed(response);
    let has = |name: HeaderName| response.contains_key(&name) && !dropped.contains(&name);
    let has_max_age =
        has(header::CACHE_CONTROL) && ResponseDirectives::parse(response).max_age.is_some();
    !has_max_age && !has(header::EXPIRES) && !has(header::ETAG) && !has(header::LAST_MODIFIED)
}

/// Whether a page that [`is_storable`] refuses for having neither a freshness nor a validator may
/// be kept for going back to it (RFC 9111 §6). Only for the response to a top-level navigation.
///
/// `no-store` keeps it out, with `must-understand` too. So do `no-cache` and `must-revalidate`:
/// they forbid the stale use it would be kept for. `stale-while-revalidate` does too, since it
/// would let a normal request use the page. A redirect is not a page to go back to.
pub fn is_history_storable(
    method: &Method,
    request: &HeaderMap,
    status: u16,
    response: &HeaderMap,
) -> bool {
    let directives = ResponseDirectives::parse(response);
    // `HEAD` has no page to show.
    *method == Method::GET
        && DEFAULT_CACHEABLE.contains(&status)
        && !(300..400).contains(&status)
        && is_bare(response)
        && !directives.no_store
        && !directives.no_cache
        && !directives.must_revalidate
        && directives.stale_while_revalidate.is_none()
        && !varies_beyond_matching(response)
        && may_store(method, request, status, response)
}

/// Whether a response to this request may be stored (RFC 9111 §3).
///
/// Shared-cache rules do not apply: a response to a request carrying `Authorization` is storable
/// here, and `s-maxage` is ignored, because this cache serves one client.
pub fn is_storable(
    method: &Method,
    request: &HeaderMap,
    status: u16,
    response: &HeaderMap,
) -> bool {
    // A bare response is stale on arrival, so a normal request never uses it. A page is kept for
    // going back to it all the same; see `is_history_storable`.
    if !may_store(method, request, status, response)
        || varies_beyond_matching(response)
        || is_bare(response)
    {
        return false;
    }
    let has_freshness = ResponseDirectives::parse(response).max_age.is_some()
        || response.contains_key(header::EXPIRES);
    let has_validator =
        response.contains_key(header::ETAG) || response.contains_key(header::LAST_MODIFIED);
    // A status that is not heuristically cacheable is only stored with explicit freshness
    // (`max-age` or `Expires`). RFC 9111 §3 would also let `public` or `private` make one
    // storable; that is a MAY, and without freshness such a response is stale on arrival.
    has_freshness || (has_validator && DEFAULT_CACHEABLE.contains(&status))
}

/// Whether a response with this status that is not stored takes what is stored for its URL with
/// it: it is the newer answer, and the older one would go on being used in its place. Not when it
/// only says that the server cannot answer now, which leaves the stored response the best there is
/// (for a 5xx, RFC 9111 §4.3.3). Nor when it says nothing about the resource: a `407` is the
/// proxy's, and a `421` or `425` asks for the request again over another connection or later. A
/// `304` or a 1xx replaces nothing.
// Only the native chain has a cache to drop from.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(crate) fn outdates_stored(status: u16) -> bool {
    !matches!(status, 100..=199 | 304 | 407 | 408 | 421 | 425 | 429 | 500..=599)
}

/// Whether the answer to this request may go into the cache, or take something out of it: a `GET`
/// or `HEAD` that does not itself ask to be kept out.
pub(crate) fn may_update(method: &Method, request: &HeaderMap) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
        && !RequestDirectives::parse(request).no_store
        && !bypasses_cache(request)
}

/// What rules out storing a response whatever it says about its freshness.
fn may_store(method: &Method, request: &HeaderMap, status: u16, response: &HeaderMap) -> bool {
    if !may_update(method, request) {
        return false;
    }
    // A `304` is not a response to keep: it confirms one the client already has, and carries no
    // body of its own (RFC 9110 §15.4.5). Stored, it would answer later requests with an empty
    // `304` that nobody asked for. Sonar's own revalidations never reach this point: their
    // `304` freshens the stored entry instead.
    if status == 304 {
        return false;
    }
    let directives = ResponseDirectives::parse(response);
    // `must-understand` (RFC 9111 §3, §5.2.2.3): a status whose caching rules are not known
    // here is not stored, and for one that is, the directive takes the place of the `no-store`
    // it is sent with for caches that do not know it.
    if directives.must_understand {
        if !UNDERSTOOD.contains(&status) {
            return false;
        }
    } else if directives.no_store {
        return false;
    }
    // Partial content needs range support, which this cache does not have.
    status != 206 && !response.contains_key(header::CONTENT_RANGE)
}

/// Build the entry to store for a response.
///
/// `decoded` says whether `body` is the unpacked form of a `Content-Encoding` the HTTP client
/// removed; the encoding headers are then dropped, since they no longer describe the bytes.
pub fn entry_from_response(
    status: u16,
    response: &HeaderMap,
    request: &HeaderMap,
    body: Bytes,
    decoded: bool,
    requested_at: OffsetDateTime,
    received_at: OffsetDateTime,
) -> CacheEntry {
    let mut headers = response.clone();
    for name in connection_listed(response) {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    headers.remove(PROXY_AUTHENTICATION_INFO);
    // A cache hit must not re-apply a cookie the jar has long since stored or dropped.
    headers.remove(header::SET_COOKIE);
    // A response is cached with the time it arrived when it carries none (RFC 9110 §6.6.1).
    if !headers.contains_key(header::DATE) {
        if let Some(date) =
            format_http_date(received_at).and_then(|d| HeaderValue::from_str(&d).ok())
        {
            headers.insert(header::DATE, date);
        }
    }
    if decoded {
        headers.remove(header::CONTENT_ENCODING);
        headers.remove(header::CONTENT_LENGTH);
    }

    // A name that is not a header name stays in the list, so the entry never matches; see
    // `matches`.
    let vary = vary_names(response)
        .into_iter()
        .map(|name| {
            let value = HeaderName::try_from(name.as_str())
                .ok()
                .and_then(|header_name| vary_value(request, &header_name));
            (name, value)
        })
        .collect();

    CacheEntry {
        status,
        headers: owned_headers(&headers),
        body,
        vary,
        decoded,
        requested_at,
        received_at,
        peer_addr: None,
        tls: None,
    }
}

/// `headers` in memory of their own, for an entry to hold. Over HTTP/1.1 a value is a slice of the
/// buffer the whole response head was read into and keeps all of it alive, and a map keeps the
/// room of the headers removed from it; [`CacheEntry::size`] counts neither.
fn owned_headers(headers: &HeaderMap) -> HeaderMap {
    let mut copied = headers.clone();
    let mut buffer = BytesMut::with_capacity(headers.values().map(HeaderValue::len).sum());
    for value in copied.values_mut() {
        buffer.extend_from_slice(value.as_bytes());
        // The bytes of a valid value are valid again.
        if let Ok(mut copy) = HeaderValue::from_maybe_shared(buffer.split().freeze()) {
            copy.set_sensitive(value.is_sensitive());
            *value = copy;
        }
    }
    let mut owned = HeaderMap::with_capacity(copied.keys_len());
    for (name, value) in &copied {
        // Thousands of names that collide can fit one map and not another, depending on how each
        // grew. The first copy then stays as it is, with its spare room.
        if owned.try_append(name, value.clone()).is_err() {
            return copied;
        }
    }
    // The map allocates for up to twice its headers; a clone allocates for the ones it has.
    owned.clone()
}

/// A request header's value as `Vary` compares it (RFC 9111 §4.1): every field line of it
/// combined into one list, with the whitespace around the list's elements normalized, so
/// `en, nl`, `en,nl` and the two lines `en` and `nl` are the same value. `None` when the request
/// carries no such header.
fn vary_value(request: &HeaderMap, name: &HeaderName) -> Option<String> {
    let lines: Vec<Cow<'_, str>> = request.get_all(name).iter().map(field_text).collect();
    if lines.is_empty() {
        return None;
    }
    Some(normalize_list(&lines.join(",")))
}

/// A comma-separated list with each element trimmed and empty ones dropped, joined by `, `.
/// Commas inside quoted strings are part of their element.
fn normalize_list(value: &str) -> String {
    split_outside_quotes(value)
        .into_iter()
        .map(trim_ows)
        .filter(|e| !e.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Most distinct header names a `Vary` may list for its response to be stored.
const MAX_VARY_NAMES: usize = 64;

/// The header names a response's `Vary` lists, lowercased, each once. More than
/// [`MAX_VARY_NAMES`] of them count as `*`: a shortened list would match requests that the
/// names left out tell apart.
fn vary_names(headers: &HeaderMap) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for value in headers.get_all(header::VARY) {
        for name in field_text(value).split(',').map(trim_ows) {
            if name.is_empty() || names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                continue;
            }
            if names.len() == MAX_VARY_NAMES {
                return vec!["*".to_string()];
            }
            names.push(name.to_ascii_lowercase());
        }
    }
    names
}

/// Whether the response's `Vary` keeps it from being stored. `Vary: *` says the response depends
/// on something the request headers do not capture, so no stored entry can ever be shown to
/// match. Nor can one that varies on a name that is not a header name, or on more names than
/// are kept.
pub(crate) fn varies_beyond_matching(response: &HeaderMap) -> bool {
    vary_names(response).iter().any(|n| never_matches(n))
}

/// Whether an entry with `name` in its [`CacheEntry::vary`] matches no request: `*`, or a name
/// no request can carry a header by.
pub(crate) fn never_matches(name: &str) -> bool {
    name == "*" || HeaderName::try_from(name).is_err()
}

/// Decide what a hop does with what is stored for it.
///
/// `entries` are the variants stored under the hop's key, `request` the headers the hop is about
/// to send, and `decoded` whether it decodes the body it gets.
pub fn decide(
    entries: &[Arc<CacheEntry>],
    request: &HeaderMap,
    decoded: bool,
    mode: CacheMode,
    now: OffsetDateTime,
) -> CacheDecision {
    let asked = RequestDirectives::parse(request);
    // A reload asks for the network itself, and `no-store` means this exchange leaves no trace.
    // A range or conditional request is one only the server can answer, whatever the cache mode
    // says.
    if mode == CacheMode::NoStore
        || mode == CacheMode::Reload
        || asked.no_store
        || bypasses_cache(request)
    {
        return CacheDecision::Send;
    }

    let only_if_cached = mode == CacheMode::OnlyIfCached || asked.only_if_cached;
    // Of several that match, the most recent by `Date` (RFC 9111 §4), the time it arrived for
    // one without.
    let Some(entry) = entries
        .iter()
        .filter(|e| e.matches(request, decoded))
        .max_by_key(|e| {
            header_date(&e.headers, header::DATE, e.received_at).unwrap_or(e.received_at)
        })
    else {
        return if only_if_cached {
            CacheDecision::NotCached
        } else {
            CacheDecision::Send
        };
    };

    let stored = ResponseDirectives::parse(&entry.headers);

    // A stale entry may be served when the caller says so, unless the response forbade it.
    if mode == CacheMode::ForceCache || only_if_cached {
        if stored.no_cache || (stored.must_revalidate && !entry.is_fresh(now)) {
            return match (only_if_cached, revalidate(entry)) {
                (true, _) => CacheDecision::NotCached,
                (false, decision) => decision,
            };
        }
        return CacheDecision::Use(entry.clone());
    }

    // A forced revalidation asks the server, `immutable` or not: Fetch's `no-cache` mode always
    // makes a conditional request, and RFC 8246 §2.1 names a request's `no-cache` as the
    // override `immutable` gives way to. A response that says `no-cache` is never used
    // unvalidated (RFC 9111 §5.2.2.4).
    if mode == CacheMode::NoCache || asked.no_cache || stored.no_cache {
        return revalidate(entry);
    }

    let age = entry.current_age(now);
    let lifetime = entry.freshness_lifetime().unwrap_or(Duration::ZERO);

    // Fresh, or stale by no more than the request's `max-stale` allows. `max-stale` relaxes only
    // this: the request's `max-age` and `min-fresh` below are conditions of their own
    // (RFC 9111 §5.2.1), so a caller that wants nothing older than ten seconds does not get a
    // minute-old response because it also accepts stale ones.
    let mut usable = age < lifetime;
    if !usable && !stored.must_revalidate {
        if let Some(max_stale) = asked.max_stale {
            let staleness = age - lifetime;
            usable = match max_stale {
                Some(limit) => staleness <= Duration::seconds(limit),
                // `max-stale` without a value accepts any staleness.
                None => true,
            };
        }
    }
    // Stale, but within what the response's `stale-while-revalidate` grants: used now and
    // revalidated behind it (RFC 5861 §3), unless `must-revalidate` forbids any stale use
    // (RFC 9111 §5.2.2.2). Fetch serves it so in the default mode alone; a forced revalidation
    // and `no-cache` already returned above.
    let mut stale_usable = false;
    if !usable && mode == CacheMode::Default && !stored.must_revalidate {
        if let Some(window) = stored.stale_while_revalidate {
            stale_usable = age - lifetime <= Duration::seconds(window);
        }
    }
    // The request's own limits hold either way: a stale response is never young enough for its
    // `max-age` past that, and never fresh enough for any `min-fresh`.
    if let Some(max_age) = asked.max_age {
        let young = age <= Duration::seconds(max_age);
        usable &= young;
        stale_usable &= young;
    }
    if let Some(min_fresh) = asked.min_fresh {
        usable &= lifetime - age >= Duration::seconds(min_fresh);
        stale_usable = false;
    }

    if usable {
        CacheDecision::Use(entry.clone())
    } else if stale_usable {
        CacheDecision::UseStale(entry.clone())
    } else {
        revalidate(entry)
    }
}

/// The cache mode a request is handled with (Fetch, HTTP-network-or-cache fetch): `Default`
/// becomes `NoStore` when the caller sent a condition of its own (`If-None-Match`,
/// `If-Modified-Since`, `If-Match`, `If-Unmodified-Since`, `If-Range`). The caller is asking
/// the server, so the caches on the way are told not to answer for it either; sonar's own
/// cache already stays out of such a request (see [`bypasses_cache`]).
pub fn effective_mode(mode: CacheMode, request: &HeaderMap) -> CacheMode {
    let conditional = [
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_MATCH,
        header::IF_UNMODIFIED_SINCE,
        header::IF_RANGE,
    ]
    .iter()
    .any(|name| request.contains_key(name));
    if mode == CacheMode::Default && conditional {
        CacheMode::NoStore
    } else {
        mode
    }
}

/// Whether the request asks for something a whole stored response cannot answer: a byte range,
/// or a condition of the caller's own.
///
/// Such a request bypasses the cache in both directions. Answering a `Range` request with a
/// complete stored body, or a caller's `If-None-Match` with a `200` the cache decided on, would
/// both give the caller something other than what it asked the server for.
pub fn bypasses_cache(request: &HeaderMap) -> bool {
    [
        header::RANGE,
        header::IF_RANGE,
        header::IF_NONE_MATCH,
        header::IF_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_UNMODIFIED_SINCE,
    ]
    .iter()
    .any(|name| request.contains_key(name))
}

/// Whether a method invalidates what is stored for its target (RFC 9111 §4.4).
pub fn invalidates(method: &Method) -> bool {
    !matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    )
}

/// Sun, 06 Nov 1994 08:49:37 GMT
const IMF_FIXDATE: &[BorrowedFormatItem<'_>] = format_description!(
    "[weekday repr:short case_sensitive:false], [day] [month repr:short case_sensitive:false] \
     [year] [hour]:[minute]:[second] GMT"
);
/// Sunday, 06-Nov-94 08:49:37 GMT
const RFC850_DATE: &[BorrowedFormatItem<'_>] = format_description!(
    "[weekday repr:long case_sensitive:false], [day]-[month repr:short case_sensitive:false]-\
     [year repr:last_two] [hour]:[minute]:[second] GMT"
);
/// Sun Nov  6 08:49:37 1994
const ASCTIME_DATE: &[BorrowedFormatItem<'_>] = format_description!(
    "[weekday repr:short case_sensitive:false] [month repr:short case_sensitive:false] \
     [day padding:space] [hour]:[minute]:[second] [year]"
);

/// Parse an HTTP-date (RFC 9110 §5.6.7). Accepts the preferred IMF-fixdate as well as the two
/// obsolete formats servers still emit.
pub fn parse_http_date(value: &str) -> Option<OffsetDateTime> {
    parse_http_date_at(value, OffsetDateTime::now_utc())
}

/// [`parse_http_date`] as of `now`, which places the two-digit year of an RFC 850 date.
fn parse_http_date_at(value: &str, now: OffsetDateTime) -> Option<OffsetDateTime> {
    // The 50 years are counted in GMT, as the date is.
    let now = now.checked_to_offset(UtcOffset::UTC).unwrap_or(now);
    // Matched case-insensitively (RFC 9111 §4.2). The day and month names in the formats above
    // are; the `GMT` is a literal.
    let value = value.trim();
    let upper;
    let value = match value.len().checked_sub(3).and_then(|i| value.get(i..)) {
        Some(zone) if zone.eq_ignore_ascii_case("gmt") => {
            upper = format!("{}GMT", &value[..value.len() - 3]);
            upper.as_str()
        }
        _ => value,
    };
    // A leap second (`23:59:60`) is a valid time, but `time` has no second 60. It is read as
    // the last instant before midnight, as `time`'s own RFC 2822 parser does. In each format
    // the seconds are the only field followed by a colon and a space.
    let leap_second = value.find(":60 ");
    let swapped;
    let value = match leap_second {
        Some(i) => {
            swapped = format!("{}:59{}", &value[..i], &value[i + 3..]);
            swapped.as_str()
        }
        None => value,
    };
    let at = [IMF_FIXDATE, RFC850_DATE, ASCTIME_DATE]
        .into_iter()
        .find_map(|format| parse_date_in(value, format, now))?;
    if leap_second.is_none() {
        return Some(at);
    }
    // Leap seconds are only ever inserted at the end of a UTC day.
    if (at.hour(), at.minute()) != (23, 59) {
        return None;
    }
    at.replace_nanosecond(999_999_999).ok()
}

/// `value` read as a whole in `format`, or `None` when it does not fit or names no real day:
/// one past the end of its month, or a weekday the date does not fall on.
fn parse_date_in(
    value: &str,
    format: &[BorrowedFormatItem<'_>],
    now: OffsetDateTime,
) -> Option<OffsetDateTime> {
    let mut parsed = Parsed::new();
    let rest = parsed.parse_items(value.as_bytes(), format).ok()?;
    if !rest.is_empty() {
        return None;
    }
    if parsed.year().is_none() {
        // RFC 850's two-digit year is the one with those digits that puts the date no more
        // than 50 years ahead of `now` (RFC 9110 §5.6.7): the latest such year. Compared field
        // by field, as 50 years from a 29 February is not a date. The weekday is checked
        // below, against the year chosen here.
        let last_two = i32::from(parsed.year_last_two()?);
        let rest = (
            u8::from(parsed.month()?),
            parsed.day()?.get(),
            parsed.hour_24()?,
            parsed.minute()?,
            parsed.second()?,
        );
        let limit = (
            now.year() + 50,
            (
                u8::from(now.month()),
                now.day(),
                now.hour(),
                now.minute(),
                now.second(),
            ),
        );
        let mut year = now.year() - now.year().rem_euclid(100) + 100 + last_two;
        while (year, rest) > limit {
            year -= 100;
        }
        parsed.set_year(year)?;
    }
    let weekday = parsed.weekday();
    let at = PrimitiveDateTime::try_from(parsed).ok()?;
    if weekday.is_some_and(|day| day != at.weekday()) {
        return None;
    }
    Some(at.assume_utc())
}

/// `time` as an IMF-fixdate (RFC 9110 §5.6.7), the form an HTTP-date is sent in. `None` when
/// it is not representable in UTC.
fn format_http_date(time: OffsetDateTime) -> Option<String> {
    time.checked_to_offset(UtcOffset::UTC)?
        .format(IMF_FIXDATE)
        .ok()
}

/// A stored header's value as an HTTP-date, or `None` when absent or unparsable. An RFC 850
/// year is placed as of `received_at`, when the response arrived, so the header means the same
/// on every read.
fn header_date(
    headers: &HeaderMap,
    name: HeaderName,
    received_at: OffsetDateTime,
) -> Option<OffsetDateTime> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_http_date_at(v, received_at))
}

/// Where stored responses live.
///
/// The default [`InMemoryHttpCache`] keeps them in memory for the lifetime of the fetcher.
/// Implement this to persist them, share them between fetchers, or bound them differently. All
/// methods are called on the request path, so none of them may block for long.
///
/// Entries under one key are variants of the same resource, told apart by the request headers the
/// response listed in `Vary`; see [`CacheEntry::matches`]. Compare the whole [`CacheKey`] to find
/// them: without one of its partitions, one site or jar is handed what another fetched.
///
/// An entry is as private as the login it was fetched with. Its body can be a page of the user's
/// account, and [`CacheEntry::vary`] holds request headers in the clear, the jar's cookies and
/// the `Authorization` the fetcher added included. A cache that writes entries to disk should
/// leave out an entry whose `vary` has a value for `authorization`, `cookie` or another header
/// that holds a secret, and keep the others where only the user can read them. When it leaves
/// one out, it should drop what it has under that key: an older entry without that `Vary` would
/// still match.
pub trait HttpCache: Send + Sync {
    /// Every variant stored for `key`, in no particular order. Usually zero or one.
    fn get(&self, key: &CacheKey) -> Vec<Arc<CacheEntry>>;
    /// Store `entry`, replacing the variant selected by the same request headers. A cache that
    /// does not store it drops that variant all the same: the older one would go on answering.
    ///
    /// Returns whether the entry is stored: `false` when the cache refused it, or dropped it at
    /// once to stay within its budget. Observers hear [`CacheOutcome::Stored`] only for `true`. A
    /// cache that writes it later returns whether it accepted it. A `false` counts as a response
    /// that is not stored, so [`invalidate`](Self::invalidate) follows.
    fn put(&self, key: CacheKey, entry: Arc<CacheEntry>) -> bool;
    /// Drop every variant stored for `key`'s method, URL and
    /// [`network_partition`](CacheKey::network_partition), in every
    /// [`partition`](CacheKey::partition): a write that makes the resource stale makes every jar's
    /// copy stale. The copies of another network partition stay, as in Fetch: a page there could
    /// tell from a missing one what was written here. Also called when a `304` changes an entry's
    /// `Vary`, before the [`put`](Self::put) of the updated entry; there is none when no request
    /// can match the new `Vary`. And called for a newer response to a `GET` or `HEAD` that is not
    /// stored, or only for going back, such as one with `no-store` or a body over
    /// [`max_entry_bytes`](Self::max_entry_bytes), unless its status is a 1xx, a `304`, a
    /// `407`, a `408`, a `421`, a `425`, a `429` or a 5xx.
    fn invalidate(&self, key: &CacheKey);
    /// Drop everything.
    fn clear(&self);
    /// Largest body worth handing to [`put`](Self::put). A response whose length is known to
    /// exceed this is never buffered for the cache, and one that turns out to exceed it while
    /// streaming is dropped rather than stored.
    fn max_entry_bytes(&self) -> usize {
        2 * 1024 * 1024
    }
    /// Largest page to keep for going back in history, counting its body, headers, key, `Vary`
    /// values and TLS record: the response to a top-level navigation with neither a freshness nor
    /// a validator. Such an entry says so in [`CacheEntry::is_history_only`]. Only a request that
    /// accepts any stale response uses it, so a cache that takes them should bound them apart
    /// from its other entries.
    ///
    /// `0`, the default, keeps none. One that keeps them implements
    /// [`forget_history_page`](Self::forget_history_page) too.
    fn max_history_page_bytes(&self) -> usize {
        0
    }
    /// Drop the entries under `key` that are [`CacheEntry::is_history_only`], for its jar and
    /// network partition alone: the server answered a navigation to it with a newer page, or
    /// confirmed a stored one. Its other entries stay.
    fn forget_history_page(&self, _key: &CacheKey) {}
}

/// Default byte budget of an [`InMemoryHttpCache`].
const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Default budget of an [`InMemoryHttpCache`] for pages kept for going back, on top of
/// [`DEFAULT_MAX_BYTES`].
const DEFAULT_HISTORY_BYTES: usize = 4 * 1024 * 1024;

/// Default per-entry ceiling of an [`InMemoryHttpCache`].
const DEFAULT_MAX_ENTRY_BYTES: usize = 2 * 1024 * 1024;

/// One stored variant and what it is charged against the budget.
struct Stored {
    entry: Arc<CacheEntry>,
    charged: usize,
}

impl Stored {
    /// One variant per set of selecting request headers, so a new response for the same headers
    /// replaces the old one instead of being stored beside it.
    fn replaced_by(&self, entry: &CacheEntry) -> bool {
        self.entry.vary == entry.vary && self.entry.decoded == entry.decoded
    }
}

/// The variants under one key, plus when the key was last touched.
struct Keyed {
    variants: Vec<Stored>,
    last_used: u64,
}

/// Contents of an [`InMemoryHttpCache`], behind one lock. A variant is in one of the two.
#[derive(Default)]
struct Pools {
    http: Contents,
    /// Entries that are [`CacheEntry::is_history_only`].
    history: Contents,
}

/// Entries that share a byte budget.
#[derive(Default)]
struct Contents {
    keys: HashMap<CacheKey, Keyed>,
    /// Keys by `last_used`, oldest first; clocks are unique so a key has one slot.
    lru: std::collections::BTreeMap<u64, CacheKey>,
    bytes: usize,
    clock: u64,
}

impl Contents {
    /// Mark `key` as used now, moving it to the young end of the LRU order.
    fn touch(&mut self, key: &CacheKey) {
        self.clock += 1;
        let clock = self.clock;
        if let Some(keyed) = self.keys.get_mut(key) {
            self.lru.remove(&keyed.last_used);
            keyed.last_used = clock;
            self.lru.insert(clock, key.clone());
        }
    }

    /// Remove `key` with every variant, returning what they were charged.
    fn remove(&mut self, key: &CacheKey) -> usize {
        let Some(keyed) = self.keys.remove(key) else {
            return 0;
        };
        self.lru.remove(&keyed.last_used);
        let freed: usize = keyed.variants.iter().map(|s| s.charged).sum();
        self.bytes = self.bytes.saturating_sub(freed);
        freed
    }

    /// Remove the variant of `key` that `entry` takes the place of.
    fn remove_variant(&mut self, key: &CacheKey, entry: &CacheEntry) {
        let Some(keyed) = self.keys.get_mut(key) else {
            return;
        };
        let Some(index) = keyed.variants.iter().position(|s| s.replaced_by(entry)) else {
            return;
        };
        let freed = keyed.variants.swap_remove(index).charged;
        self.bytes = self.bytes.saturating_sub(freed);
        if keyed.variants.is_empty() {
            self.remove(key);
        }
    }
}

/// Estimated overhead of one stored variant beyond its bytes: the map slots, the `Arc`, the
/// header map's own allocation.
const STORED_OVERHEAD: usize = 256;

/// What one element of [`CacheEntry::vary`] costs beyond its name and value bytes: the element
/// itself, and an allocation for each of the two strings, at most 32 bytes over its length.
const VARY_OVERHEAD: usize = std::mem::size_of::<(String, Option<String>)>() + 2 * 32;

/// What a variant costs against the budget: the response plus the key and `Vary` list it is
/// found by, so a flood of tiny bodies under long URLs cannot sit outside the accounting. The
/// key is held twice, in the map and in the LRU order. Entries from one connection share their
/// TLS record; each is charged for all of it, as any of them may be the last to hold it.
pub(crate) fn charge(key: &CacheKey, entry: &CacheEntry) -> usize {
    let vary: usize = entry
        .vary
        .iter()
        .map(|(name, value)| name.len() + value.as_ref().map_or(0, String::len) + VARY_OVERHEAD)
        .sum();
    let tls = entry.tls.as_ref().map_or(0, |record| record.size());
    let key = key.url.as_str().len() + key.partition.len() + key.network_partition.len();
    entry.size() + 2 * key + vary + tls + STORED_OVERHEAD
}

/// [`HttpCache`] holding entries in memory, bounded by a byte budget.
///
/// When a `put` pushes the total over the budget, the least recently used keys are dropped
/// until it fits. Nothing is persisted: a new fetcher starts with an empty cache. All partitions
/// share the one budget, so a jar that stores a lot pushes out what others stored.
///
/// Pages kept for going back in history ([`HttpCache::max_history_page_bytes`]) have a budget of
/// their own, so neither kind pushes out the other.
pub struct InMemoryHttpCache {
    contents: parking_lot::Mutex<Pools>,
    max_bytes: usize,
    history_bytes: usize,
    max_entry_bytes: usize,
}

impl Default for InMemoryHttpCache {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryHttpCache {
    /// Cache with the default limits: 16 MiB, 2 MiB per entry, and 4 MiB on top for pages kept
    /// for going back.
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_BYTES, DEFAULT_MAX_ENTRY_BYTES)
            .with_history_limit(DEFAULT_HISTORY_BYTES)
    }

    /// Cache with an explicit total budget and per-entry ceiling. Both count what an entry is
    /// charged: body, headers, key, `Vary` values and TLS record. Keeps no pages for going back;
    /// see [`with_history_limit`](Self::with_history_limit).
    pub fn with_limits(max_bytes: usize, max_entry_bytes: usize) -> Self {
        Self {
            contents: parking_lot::Mutex::new(Pools::default()),
            max_bytes,
            history_bytes: 0,
            max_entry_bytes,
        }
    }

    /// Keep pages for going back, in a budget of `bytes` on top of the total. The per-entry
    /// ceiling holds for them too. `0` keeps none.
    pub fn with_history_limit(mut self, bytes: usize) -> Self {
        self.history_bytes = bytes;
        Self::evict(&mut self.contents.get_mut().history, bytes);
        self
    }

    /// Number of stored variants.
    pub fn len(&self) -> usize {
        let pools = self.contents.lock();
        [&pools.http, &pools.history]
            .into_iter()
            .flat_map(|contents| contents.keys.values())
            .map(|k| k.variants.len())
            .sum()
    }

    /// True when nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes currently held.
    pub fn byte_len(&self) -> usize {
        let pools = self.contents.lock();
        pools.http.bytes + pools.history.bytes
    }

    /// Drop the least recently used keys until the total is within budget.
    fn evict(contents: &mut Contents, max_bytes: usize) {
        while contents.bytes > max_bytes {
            let Some((_, key)) = contents.lru.pop_first() else {
                contents.bytes = 0;
                return;
            };
            // `remove` would look the slot up again; it is gone already.
            if let Some(keyed) = contents.keys.remove(&key) {
                let freed: usize = keyed.variants.iter().map(|s| s.charged).sum();
                contents.bytes = contents.bytes.saturating_sub(freed);
            }
        }
    }
}

impl HttpCache for InMemoryHttpCache {
    fn get(&self, key: &CacheKey) -> Vec<Arc<CacheEntry>> {
        let mut pools = self.contents.lock();
        pools.http.touch(key);
        pools.history.touch(key);
        [&pools.http, &pools.history]
            .into_iter()
            .filter_map(|contents| contents.keys.get(key))
            .flat_map(|keyed| keyed.variants.iter().map(|s| s.entry.clone()))
            .collect()
    }

    fn put(&self, key: CacheKey, entry: Arc<CacheEntry>) -> bool {
        let charged = charge(&key, &entry);
        let history = self.history_bytes > 0 && entry.is_history_only();
        let (max_charge, max_bytes) = if history {
            (self.max_history_page_bytes(), self.history_bytes)
        } else {
            (self.max_entry_bytes, self.max_bytes)
        };
        let mut pools = self.contents.lock();
        let Pools {
            http,
            history: pages,
        } = &mut *pools;
        let (contents, other) = if history {
            (pages, http)
        } else {
            (http, pages)
        };
        other.remove_variant(&key, &entry);
        if charged > max_charge {
            // The older one would go on answering in its place.
            contents.remove_variant(&key, &entry);
            return false;
        }
        contents.clock += 1;
        let clock = contents.clock;
        if contents.keys.contains_key(&key) {
            contents.touch(&key);
        } else {
            contents.lru.insert(clock, key.clone());
        }
        let keyed = contents.keys.entry(key).or_insert_with(|| Keyed {
            variants: Vec::new(),
            last_used: clock,
        });
        let replaced = keyed.variants.iter().position(|s| s.replaced_by(&entry));
        let stored = Stored { entry, charged };
        let freed = match replaced {
            Some(index) => std::mem::replace(&mut keyed.variants[index], stored).charged,
            None => {
                keyed.variants.push(stored);
                0
            }
        };
        contents.bytes = contents.bytes.saturating_sub(freed) + charged;
        Self::evict(contents, max_bytes);
        // The key is the youngest, so it went only if its variants alone are over the budget.
        contents.lru.contains_key(&contents.clock)
    }

    fn invalidate(&self, key: &CacheKey) {
        let mut pools = self.contents.lock();
        let Pools { http, history } = &mut *pools;
        for contents in [http, history] {
            let doomed: Vec<CacheKey> = contents
                .keys
                .keys()
                .filter(|k| {
                    k.method == key.method
                        && k.url == key.url
                        && k.network_partition == key.network_partition
                })
                .cloned()
                .collect();
            for key in doomed {
                contents.remove(&key);
            }
        }
    }

    fn clear(&self) {
        *self.contents.lock() = Pools::default();
    }

    fn max_entry_bytes(&self) -> usize {
        self.max_entry_bytes
    }

    fn max_history_page_bytes(&self) -> usize {
        self.history_bytes.min(self.max_entry_bytes)
    }

    fn forget_history_page(&self, key: &CacheKey) {
        self.contents.lock().history.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000 + secs).unwrap()
    }

    fn http_date(time: OffsetDateTime) -> String {
        format_http_date(time).unwrap()
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut out = HeaderMap::new();
        for (name, value) in pairs {
            out.append(
                HeaderName::try_from(*name).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        out
    }

    /// An entry stored at `at(0)` with the given response headers.
    fn entry(response: &[(&str, &str)]) -> Arc<CacheEntry> {
        entry_with_request(response, &[])
    }

    fn entry_with_request(response: &[(&str, &str)], request: &[(&str, &str)]) -> Arc<CacheEntry> {
        Arc::new(entry_from_response(
            200,
            &headers(response),
            &headers(request),
            Bytes::from_static(b"body"),
            false,
            at(0),
            at(0),
        ))
    }

    fn key() -> CacheKey {
        CacheKey::new(&Method::GET, &Url::parse("https://example.com/a").unwrap())
    }

    /// HTTP dates match case-insensitively (RFC 9111 §4.2), in each of the three formats.
    #[test]
    fn http_dates_match_case_insensitively() {
        let expected = parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
        for value in [
            "sun, 06 nov 1994 08:49:37 gmt",
            "SUN, 06 NOV 1994 08:49:37 GMT",
            "sunday, 06-nov-94 08:49:37 gmt",
            "SUN NOV  6 08:49:37 1994",
        ] {
            assert_eq!(parse_http_date(value), Some(expected), "{value}");
        }
    }

    /// RFC 9111 §4.3.5: a `HEAD` response with another validator or length than the stored
    /// `GET` shows the stored one is no longer current; the same ones show nothing.
    #[test]
    fn a_head_with_other_validators_shows_the_get_changed() {
        let stored = entry(&[
            ("cache-control", "max-age=600"),
            ("etag", "\"v1\""),
            ("last-modified", &http_date(at(-100))),
        ]);
        let same = headers(&[
            ("etag", "\"v1\""),
            ("last-modified", &http_date(at(-100))),
            ("content-length", "4"),
        ]);
        assert!(!stored.changed_per_head(&same));
        let tag = headers(&[("etag", "\"v2\""), ("last-modified", &http_date(at(-100)))]);
        assert!(stored.changed_per_head(&tag));
        let dated = headers(&[("etag", "\"v1\""), ("last-modified", &http_date(at(-5)))]);
        assert!(stored.changed_per_head(&dated));
        let longer = headers(&[
            ("etag", "\"v1\""),
            ("last-modified", &http_date(at(-100))),
            ("content-length", "40"),
        ]);
        assert!(stored.changed_per_head(&longer));
    }

    /// An `Age` that is a list counts by its first member (RFC 9111 §5.1).
    #[test]
    fn a_list_age_counts_by_its_first_member() {
        let stored = entry(&[("cache-control", "max-age=600"), ("age", "100, 200")]);
        assert_eq!(stored.current_age(at(0)), Duration::seconds(100));
    }

    /// A response without `Date` is stored with the time it arrived (RFC 9110 §6.6.1); one
    /// with a `Date` keeps it.
    #[test]
    fn a_response_without_date_is_stored_with_one() {
        let stored = entry(&[("cache-control", "max-age=60")]);
        assert_eq!(stored.headers[header::DATE], http_date(at(0)).as_str());
        let dated = entry(&[
            ("cache-control", "max-age=60"),
            ("date", &http_date(at(-5))),
        ]);
        assert_eq!(dated.headers[header::DATE], http_date(at(-5)).as_str());
        assert_eq!(dated.headers.get_all(header::DATE).iter().count(), 1);
    }

    #[test]
    fn max_age_decides_freshness() {
        let stored = entry(&[("cache-control", "max-age=60")]);
        assert_eq!(stored.freshness_lifetime(), Some(Duration::seconds(60)));
        assert!(stored.is_fresh(at(59)));
        assert!(!stored.is_fresh(at(61)));
    }

    #[test]
    fn expires_minus_date_decides_freshness_without_max_age() {
        let stored = entry(&[
            ("date", &http_date(at(0))),
            ("expires", &http_date(at(120))),
        ]);
        assert_eq!(stored.freshness_lifetime(), Some(Duration::seconds(120)));
        assert!(stored.is_fresh(at(119)));
        assert!(!stored.is_fresh(at(121)));
    }

    #[test]
    fn delta_seconds_parsing() {
        assert_eq!(delta_seconds("60"), Some(60));
        assert_eq!(delta_seconds(" 60 "), Some(60));
        assert_eq!(delta_seconds("0"), Some(0));
        assert_eq!(delta_seconds("-5"), None);
        assert_eq!(delta_seconds("+5"), None);
        assert_eq!(delta_seconds(""), None);
        assert_eq!(delta_seconds("soon"), None);
        assert_eq!(delta_seconds("9223372036854775807"), Some(MAX_DELTA_SECS));
        assert_eq!(
            delta_seconds("99999999999999999999999"),
            Some(MAX_DELTA_SECS)
        );
    }

    /// Out-of-range values from the server must not panic (adding them to an `OffsetDateTime`
    /// would); they are clamped and the entry still ages.
    #[test]
    fn huge_max_age_and_age_do_not_panic() {
        let stored = entry(&[
            ("cache-control", "max-age=9223372036854775807"),
            ("age", "9223372036854775807"),
        ]);
        assert_eq!(
            stored.freshness_lifetime(),
            Some(Duration::seconds(MAX_DELTA_SECS))
        );
        assert!(stored.current_age(at(1)) >= Duration::seconds(MAX_DELTA_SECS));
        assert!(!stored.is_fresh(at(1)));

        let request = headers(&[(
            "cache-control",
            "max-age=9223372036854775807, min-fresh=9223372036854775807, \
             max-stale=9223372036854775807",
        )]);
        let _ = decide(&[stored], &request, true, CacheMode::Default, at(1));
    }

    #[test]
    fn max_age_wins_over_expires() {
        let stored = entry(&[
            ("cache-control", "max-age=10"),
            ("date", &http_date(at(0))),
            ("expires", &http_date(at(9999))),
        ]);
        assert_eq!(stored.freshness_lifetime(), Some(Duration::seconds(10)));
    }

    #[test]
    fn an_unparsable_expires_means_already_stale() {
        // `Expires: 0` is the common way to say "do not use this without asking".
        let stored = entry(&[("date", &http_date(at(0))), ("expires", "0")]);
        assert_eq!(stored.freshness_lifetime(), Some(Duration::ZERO));
        assert!(!stored.is_fresh(at(0)));
    }

    #[test]
    fn heuristic_freshness_is_a_tenth_of_the_age_at_receipt() {
        // Last modified 1000s before the response was generated: 100s of heuristic freshness.
        let stored = entry(&[
            ("date", &http_date(at(0))),
            ("last-modified", &http_date(at(-1000))),
        ]);
        assert_eq!(stored.freshness_lifetime(), Some(Duration::seconds(100)));
        assert!(stored.is_fresh(at(99)));
        assert!(!stored.is_fresh(at(101)));
    }

    #[test]
    fn heuristic_freshness_is_capped_at_a_day() {
        let stored = entry(&[
            ("date", &http_date(at(0))),
            ("last-modified", &http_date(at(-100 * HEURISTIC_MAX_SECS))),
        ]);
        assert_eq!(
            stored.freshness_lifetime(),
            Some(Duration::seconds(HEURISTIC_MAX_SECS))
        );
    }

    #[test]
    fn a_response_with_nothing_to_go_on_is_never_fresh() {
        let stored = entry(&[("content-type", "text/plain")]);
        assert_eq!(stored.freshness_lifetime(), None);
        assert!(!stored.is_fresh(at(0)));
    }

    /// RFC 9111 §4.2.3: the response was already 30s old at the proxy, and the request took 4s.
    #[test]
    fn current_age_counts_the_age_header_and_the_request_delay() {
        let mut stored = (*entry(&[("age", "30"), ("date", &http_date(at(0)))])).clone();
        stored.requested_at = at(0);
        stored.received_at = at(4);

        // corrected initial age = max(apparent 4s, age 30s + delay 4s) = 34s, plus residence.
        assert_eq!(stored.current_age(at(4)), Duration::seconds(34));
        assert_eq!(stored.current_age(at(14)), Duration::seconds(44));
    }

    #[test]
    fn a_clock_skewed_date_cannot_make_a_response_younger_than_it_is() {
        // Date in the future: apparent age is clamped to zero rather than going negative.
        let mut stored = (*entry(&[("date", &http_date(at(500)))])).clone();
        stored.requested_at = at(0);
        stored.received_at = at(0);
        assert_eq!(stored.current_age(at(10)), Duration::seconds(10));
    }

    #[test]
    fn a_fresh_entry_is_used_without_a_request() {
        let stored = [entry(&[("cache-control", "max-age=60")])];
        let decision = decide(
            &stored,
            &HeaderMap::new(),
            false,
            CacheMode::Default,
            at(30),
        );
        assert!(matches!(decision, CacheDecision::Use(_)), "{decision:?}");
    }

    #[test]
    fn a_stale_entry_with_a_validator_is_revalidated() {
        let stored = [entry(&[
            ("cache-control", "max-age=10"),
            ("etag", "\"v1\""),
        ])];
        match decide(
            &stored,
            &HeaderMap::new(),
            false,
            CacheMode::Default,
            at(30),
        ) {
            CacheDecision::Revalidate(_, conditional) => {
                assert_eq!(conditional.get(header::IF_NONE_MATCH).unwrap(), "\"v1\"");
                assert!(!conditional.contains_key(header::IF_MODIFIED_SINCE));
            }
            other => panic!("expected Revalidate, got {other:?}"),
        }
    }

    #[test]
    fn a_stale_entry_without_a_validator_is_refetched() {
        let stored = [entry(&[("cache-control", "max-age=10")])];
        let decision = decide(
            &stored,
            &HeaderMap::new(),
            false,
            CacheMode::Default,
            at(30),
        );
        assert!(matches!(decision, CacheDecision::Send), "{decision:?}");
    }

    /// RFC 5861 §3: a stale response is used while it is revalidated for as long past its
    /// freshness as `stale-while-revalidate` says, and revalidated first after that.
    #[test]
    fn stale_while_revalidate_covers_its_window_only() {
        let stored = [entry(&[
            ("cache-control", "max-age=10, stale-while-revalidate=20"),
            ("etag", "\"v1\""),
        ])];
        let at_age = |secs| {
            decide(
                &stored,
                &HeaderMap::new(),
                false,
                CacheMode::Default,
                at(secs),
            )
        };
        assert!(matches!(at_age(5), CacheDecision::Use(_)));
        assert!(matches!(at_age(25), CacheDecision::UseStale(_)));
        assert!(matches!(at_age(30), CacheDecision::UseStale(_)));
        assert!(matches!(at_age(31), CacheDecision::Revalidate(..)));
    }

    /// A request that cannot revalidate in the background revalidates first: with its
    /// validators when it has them, afresh when it has none.
    #[test]
    fn a_stale_response_is_revalidated_without_a_background() {
        let swr = "max-age=0, stale-while-revalidate=60";
        let with_tag = [entry(&[("cache-control", swr), ("etag", "\"v1\"")])];
        let without = [entry(&[("cache-control", swr)])];
        let decide_at = |stored: &[Arc<CacheEntry>]| {
            decide(stored, &HeaderMap::new(), false, CacheMode::Default, at(5))
        };
        assert!(matches!(decide_at(&with_tag), CacheDecision::UseStale(_)));
        assert!(matches!(
            decide_at(&with_tag).revalidated(),
            CacheDecision::Revalidate(..)
        ));
        assert!(matches!(decide_at(&without), CacheDecision::UseStale(_)));
        assert!(matches!(
            decide_at(&without).revalidated(),
            CacheDecision::Send
        ));
    }

    /// What `stale-while-revalidate` grants gives way to anything that forbids stale use: the
    /// response's `must-revalidate`, a mode other than the default, and the request's own
    /// `max-age`, `min-fresh` and `no-cache`.
    #[test]
    fn stale_while_revalidate_yields_to_stricter_rules() {
        let swr = "max-age=10, stale-while-revalidate=600";
        let stored = [entry(&[("cache-control", swr), ("etag", "\"v1\"")])];
        let strict = [entry(&[
            (
                "cache-control",
                "max-age=10, must-revalidate, stale-while-revalidate=600",
            ),
            ("etag", "\"v1\""),
        ])];
        let stale = |stored: &[Arc<CacheEntry>], asked: &[(&str, &str)], mode| {
            matches!(
                decide(stored, &headers(asked), false, mode, at(30)),
                CacheDecision::UseStale(_)
            )
        };
        assert!(stale(&stored, &[], CacheMode::Default));
        assert!(!stale(&strict, &[], CacheMode::Default));
        assert!(!stale(&stored, &[], CacheMode::NoCache));
        assert!(!stale(
            &stored,
            &[("cache-control", "max-age=20")],
            CacheMode::Default
        ));
        assert!(stale(
            &stored,
            &[("cache-control", "max-age=40")],
            CacheMode::Default
        ));
        assert!(!stale(
            &stored,
            &[("cache-control", "min-fresh=0")],
            CacheMode::Default
        ));
        assert!(!stale(
            &stored,
            &[("cache-control", "no-cache")],
            CacheMode::Default
        ));
        // Stale use the caller asked for is no reason to revalidate.
        assert!(matches!(
            decide(
                &stored,
                &headers(&[("cache-control", "max-stale")]),
                false,
                CacheMode::Default,
                at(30)
            ),
            CacheDecision::Use(_)
        ));
    }

    /// The first `stale-while-revalidate` counts, and one that is not a number of seconds
    /// grants nothing.
    #[test]
    fn stale_while_revalidate_parsing() {
        let parse = |value: &str| {
            ResponseDirectives::parse(&headers(&[("cache-control", value)])).stale_while_revalidate
        };
        assert_eq!(parse("stale-while-revalidate=30"), Some(30));
        assert_eq!(parse("Stale-While-Revalidate=\"30\""), Some(30));
        assert_eq!(
            parse("stale-while-revalidate=30, stale-while-revalidate=90"),
            Some(30)
        );
        assert_eq!(
            parse("stale-while-revalidate=abc, stale-while-revalidate=90"),
            None
        );
        assert_eq!(parse("stale-while-revalidate"), None);
        assert_eq!(parse("stale-while-revalidate=-1"), None);
    }

    #[test]
    fn last_modified_becomes_if_modified_since() {
        let stored = entry(&[("last-modified", &http_date(at(-1000)))]);
        let conditional = stored.conditional_headers();
        assert_eq!(
            conditional.get(header::IF_MODIFIED_SINCE).unwrap(),
            http_date(at(-1000)).as_str()
        );
    }

    #[test]
    fn no_cache_on_the_response_always_revalidates_even_while_fresh() {
        let stored = [entry(&[
            ("cache-control", "no-cache, max-age=600"),
            ("etag", "\"v1\""),
        ])];
        let decision = decide(&stored, &HeaderMap::new(), false, CacheMode::Default, at(1));
        assert!(
            matches!(decision, CacheDecision::Revalidate(..)),
            "{decision:?}"
        );
    }

    #[test]
    fn request_directives_are_honoured() {
        let fresh = [entry(&[
            ("cache-control", "max-age=600"),
            ("etag", "\"v1\""),
        ])];
        let mode = CacheMode::Default;

        // no-cache: revalidate despite being fresh.
        let asked = headers(&[("cache-control", "no-cache")]);
        assert!(matches!(
            decide(&fresh, &asked, false, mode, at(1)),
            CacheDecision::Revalidate(..)
        ));

        // max-age=0: the stored copy is too old for this caller.
        let asked = headers(&[("cache-control", "max-age=0")]);
        assert!(matches!(
            decide(&fresh, &asked, false, mode, at(30)),
            CacheDecision::Revalidate(..)
        ));

        // min-fresh: must stay fresh for another 300s, and it does.
        let asked = headers(&[("cache-control", "min-fresh=300")]);
        assert!(matches!(
            decide(&fresh, &asked, false, mode, at(30)),
            CacheDecision::Use(_)
        ));
        let asked = headers(&[("cache-control", "min-fresh=590")]);
        assert!(matches!(
            decide(&fresh, &asked, false, mode, at(30)),
            CacheDecision::Revalidate(..)
        ));

        // no-store on the request keeps the exchange off the cache entirely.
        let asked = headers(&[("cache-control", "no-store")]);
        assert!(matches!(
            decide(&fresh, &asked, false, mode, at(1)),
            CacheDecision::Send
        ));
    }

    #[test]
    fn max_stale_accepts_a_stale_entry_unless_the_response_forbids_it() {
        let stale = [entry(&[
            ("cache-control", "max-age=10"),
            ("etag", "\"v1\""),
        ])];
        let asked = headers(&[("cache-control", "max-stale=60")]);
        assert!(matches!(
            decide(&stale, &asked, false, CacheMode::Default, at(40)),
            CacheDecision::Use(_)
        ));
        // 70s past a 10s lifetime is more staleness than was allowed.
        assert!(matches!(
            decide(&stale, &asked, false, CacheMode::Default, at(80)),
            CacheDecision::Revalidate(..)
        ));
        // A bare max-stale accepts any amount.
        let asked = headers(&[("cache-control", "max-stale")]);
        assert!(matches!(
            decide(&stale, &asked, false, CacheMode::Default, at(9999)),
            CacheDecision::Use(_)
        ));

        let must = [entry(&[
            ("cache-control", "max-age=10, must-revalidate"),
            ("etag", "\"v1\""),
        ])];
        let asked = headers(&[("cache-control", "max-stale=60")]);
        assert!(matches!(
            decide(&must, &asked, false, CacheMode::Default, at(40)),
            CacheDecision::Revalidate(..)
        ));
    }

    /// RFC 9111 §5.2.1: `max-stale` lets a stale response through, but the request's `max-age`
    /// and `min-fresh` still hold. A response 50 s into a 100 s lifetime is too old for
    /// `max-age=10` and not fresh enough for `min-fresh=60`, whatever `max-stale` says.
    #[test]
    fn max_stale_does_not_lift_max_age_or_min_fresh() {
        let fresh = [entry(&[
            ("cache-control", "max-age=100"),
            ("etag", "\"v1\""),
        ])];
        for asked in [
            "max-age=10, max-stale",
            "max-age=10, max-stale=3600",
            "min-fresh=60, max-stale",
        ] {
            let asked = headers(&[("cache-control", asked)]);
            assert!(
                matches!(
                    decide(&fresh, &asked, false, CacheMode::Default, at(50)),
                    CacheDecision::Revalidate(..)
                ),
                "{asked:?}"
            );
        }
        // A stale response young enough for the request's max-age is still let through.
        let stale = [entry(&[
            ("cache-control", "max-age=10"),
            ("etag", "\"v1\""),
        ])];
        let asked = headers(&[("cache-control", "max-age=60, max-stale")]);
        assert!(matches!(
            decide(&stale, &asked, false, CacheMode::Default, at(30)),
            CacheDecision::Use(_)
        ));
    }

    /// RFC 9111 §5.4: a request with `Pragma: no-cache` and no `Cache-Control` is treated as if
    /// it carried `Cache-Control: no-cache`. With a `Cache-Control` present, `Pragma` is ignored.
    #[test]
    fn pragma_no_cache_counts_when_there_is_no_cache_control() {
        let fresh = [entry(&[
            ("cache-control", "max-age=100"),
            ("etag", "\"v1\""),
        ])];
        let decision = |asked: &[(&str, &str)]| {
            decide(&fresh, &headers(asked), false, CacheMode::Default, at(1))
        };
        assert!(matches!(
            decision(&[("pragma", "no-cache")]),
            CacheDecision::Revalidate(..)
        ));
        assert!(matches!(
            decision(&[("pragma", "foo, No-Cache")]),
            CacheDecision::Revalidate(..)
        ));
        assert!(matches!(
            decision(&[("pragma", "no-cache"), ("cache-control", "max-stale")]),
            CacheDecision::Use(_)
        ));
        assert!(matches!(
            decision(&[("pragma", "foo")]),
            CacheDecision::Use(_)
        ));
    }

    /// RFC 9111 §5.2.2.8: `proxy-revalidate` binds shared caches only. This cache is private,
    /// so a stale response with it may be served when the request accepts stale ones, unlike
    /// one with `must-revalidate`.
    #[test]
    fn proxy_revalidate_does_not_bind_a_private_cache() {
        let stale = [entry(&[
            ("cache-control", "max-age=10, proxy-revalidate"),
            ("etag", "\"v1\""),
        ])];
        let asked = headers(&[("cache-control", "max-stale=60")]);
        assert!(matches!(
            decide(&stale, &asked, false, CacheMode::Default, at(40)),
            CacheDecision::Use(_)
        ));
        assert!(matches!(
            decide(
                &stale,
                &HeaderMap::new(),
                false,
                CacheMode::ForceCache,
                at(40)
            ),
            CacheDecision::Use(_)
        ));
    }

    /// RFC 9111 §4.2.1: with more than one `max-age`, the first is used (or the response is
    /// taken as stale), never a later, longer one. Across field lines too.
    #[test]
    fn the_first_max_age_counts() {
        let one_line = entry(&[("cache-control", "max-age=0, max-age=600")]);
        assert!(!one_line.is_fresh(at(10)));
        let two_lines = entry(&[
            ("cache-control", "max-age=0"),
            ("cache-control", "max-age=600"),
        ]);
        assert!(!two_lines.is_fresh(at(10)));
        let longer_first = entry(&[("cache-control", "max-age=600, max-age=0")]);
        assert!(longer_first.is_fresh(at(10)));
    }

    /// RFC 9111 §3 and RFC 9110 §15.4.5: a `304` is not a representation, whatever freshness
    /// it carries, so it is never stored as one.
    #[test]
    fn a_304_is_never_stored() {
        for response in [
            headers(&[("cache-control", "max-age=60")]),
            headers(&[("cache-control", "public, max-age=60"), ("etag", "\"v1\"")]),
        ] {
            assert!(!is_storable(
                &Method::GET,
                &HeaderMap::new(),
                304,
                &response
            ));
        }
    }

    /// RFC 9111 §3.2: a `304` does not update the fields the stored response depends on. A body
    /// stored decoded keeps having no `Content-Encoding` when the `304` that confirms it repeats
    /// the encoding; a body stored as it came keeps the one it has.
    #[test]
    fn a_304_does_not_put_an_encoding_back_on_a_decoded_body() {
        let stored = |decoded| {
            entry_from_response(
                200,
                &headers(&[
                    ("cache-control", "max-age=10"),
                    ("etag", "\"v1\""),
                    ("content-encoding", "gzip"),
                ]),
                &HeaderMap::new(),
                Bytes::from_static(b"body"),
                decoded,
                at(0),
                at(0),
            )
        };
        let confirmation = headers(&[("etag", "\"v1\""), ("content-encoding", "gzip")]);

        let decoded =
            stored(true).updated_by_304(&confirmation, at(100), at(100), &HeaderMap::new());
        assert!(!decoded.headers.contains_key(header::CONTENT_ENCODING));
        let raw = stored(false).updated_by_304(&confirmation, at(100), at(100), &HeaderMap::new());
        assert_eq!(raw.headers.get(header::CONTENT_ENCODING).unwrap(), "gzip");
    }

    /// RFC 9111 §4.2.1: a response with invalid freshness information is taken as stale. An
    /// unparsable `max-age` does not fall through to `Expires` or the `Last-Modified` heuristic.
    #[test]
    fn an_invalid_max_age_is_stale() {
        for max_age in ["max-age=abc", "max-age=-1", "max-age=1.5", "max-age"] {
            let e = entry(&[
                ("cache-control", max_age),
                ("date", &http_date(at(0))),
                ("expires", &http_date(at(600))),
                ("last-modified", &http_date(at(-365 * 24 * 3600))),
            ]);
            assert!(!e.is_fresh(at(10)), "{max_age}");
        }
    }

    /// RFC 9111 §4.1: a varied header is compared after combining its field lines and
    /// normalizing the whitespace in the list. Split over two lines or written without spaces, a
    /// value matches; a request that carries more than the stored one does not.
    #[test]
    fn vary_compares_the_whole_header_however_it_is_written() {
        let stored = [entry_with_request(
            &[("cache-control", "max-age=60"), ("vary", "accept-language")],
            &[("accept-language", "en, nl")],
        )];
        let decision = |asked: &[(&str, &str)]| {
            decide(&stored, &headers(asked), false, CacheMode::Default, at(1))
        };
        for same in [
            &[("accept-language", "en, nl")][..],
            &[("accept-language", "en,nl")],
            &[("accept-language", " en ,  nl ")],
            &[("accept-language", "en"), ("accept-language", "nl")],
        ] {
            assert!(matches!(decision(same), CacheDecision::Use(_)), "{same:?}");
        }

        // Stored for `en` alone: a request for `en` and `nl` is another variant, even though its
        // first line says `en`.
        let only_en = [entry_with_request(
            &[("cache-control", "max-age=60"), ("vary", "accept-language")],
            &[("accept-language", "en")],
        )];
        let asked = headers(&[("accept-language", "en"), ("accept-language", "nl")]);
        assert!(matches!(
            decide(&only_en, &asked, false, CacheMode::Default, at(1)),
            CacheDecision::Send
        ));
    }

    /// RFC 9111 §4.3.4: a `304` selects the stored response only through a validator that
    /// corresponds to it. A strong tag by strong comparison, a weak one by weak comparison, a
    /// `Last-Modified` by equality; anything else contradicts it.
    #[test]
    fn a_304_with_a_validator_that_does_not_correspond_contradicts_the_entry() {
        let stored = entry(&[("cache-control", "max-age=10"), ("etag", "\"v1\"")]);
        let with = |etag: &str| headers(&[("etag", etag)]);
        assert!(stored.contradicted_by(&with("\"v2\"")));
        assert!(!stored.contradicted_by(&with("\"v1\"")));
        assert!(stored.contradicted_by(&with("W/\"v2\"")));
        assert!(!stored.contradicted_by(&with("W/\"v1\"")));

        let weak = entry(&[("cache-control", "max-age=10"), ("etag", "W/\"v1\"")]);
        assert!(weak.contradicted_by(&with("W/\"v2\"")));
        assert!(!weak.contradicted_by(&with("W/\"v1\"")));
        // A strong tag needs a strong stored one: strong comparison fails on a weak tag.
        assert!(weak.contradicted_by(&with("\"v1\"")));

        let dated = entry(&[
            ("cache-control", "max-age=10"),
            ("last-modified", &http_date(at(-100))),
        ]);
        let modified = |time| headers(&[("last-modified", &http_date(time))]);
        assert!(!dated.contradicted_by(&modified(at(-100))));
        assert!(dated.contradicted_by(&modified(at(-50))));
    }

    /// A `304` that brings `Vary` replaces the stored one (RFC 9110 §15.4.5): `Vary: *` leaves
    /// an entry nothing matches (RFC 9111 §4.1), and a new name selects by the value the
    /// revalidating request carried.
    #[test]
    fn a_304_that_brings_vary_replaces_it() {
        let stored = entry(&[("cache-control", "max-age=60"), ("etag", "\"v1\"")]);
        let asked = headers(&[("accept-language", "nl")]);
        assert!(stored.matches(&asked, false));

        let star = stored.updated_by_304(
            &headers(&[("etag", "\"v1\""), ("vary", "*")]),
            at(1),
            at(1),
            &asked,
        );
        assert!(!star.matches(&asked, false));

        let by_language = stored.updated_by_304(
            &headers(&[("etag", "\"v1\""), ("vary", "accept-language")]),
            at(1),
            at(1),
            &asked,
        );
        assert!(by_language.matches(&asked, false));
        assert!(!by_language.matches(&headers(&[("accept-language", "en")]), false));

        let unparsable = stored.updated_by_304(
            &headers(&[("etag", "\"v1\""), ("vary", "x@y")]),
            at(1),
            at(1),
            &asked,
        );
        assert!(!unparsable.matches(&asked, false));
    }

    /// `count` distinct header names as a `Vary` lists them.
    fn many_names(count: usize) -> String {
        let names: Vec<String> = (0..count).map(|i| format!("x-{i}")).collect();
        names.join(", ")
    }

    /// A name that `Vary` repeats, in any case and on any line, is held once.
    #[test]
    fn a_repeated_vary_name_is_held_once() {
        let repeated = "a,".repeat(10_000);
        let response = headers(&[
            ("cache-control", "max-age=60"),
            ("vary", &repeated),
            ("vary", "A, b, , a"),
        ]);
        let asked = headers(&[("a", "1")]);
        let expected = vec![
            ("a".to_string(), Some("1".to_string())),
            ("b".to_string(), None),
        ];
        assert!(is_storable(&Method::GET, &asked, 200, &response));
        let body = Bytes::from_static(b"body");
        let stored = entry_from_response(200, &response, &asked, body, false, at(0), at(0));
        assert_eq!(stored.vary, expected);
        assert!(stored.matches(&asked, false));
        assert!(!stored.matches(&headers(&[("a", "2")]), false));

        let plain = entry(&[("cache-control", "max-age=60")]);
        let updated = plain.updated_by_304(&response, at(1), at(1), &asked);
        assert_eq!(updated.vary, expected);
    }

    /// A response whose `Vary` names more headers than are kept is not stored, on one line or
    /// several. Repeats do not count towards the limit.
    #[test]
    fn a_vary_over_the_name_limit_is_not_stored() {
        let storable = |vary: &[&str]| {
            let mut response = headers(&[("cache-control", "max-age=60")]);
            for line in vary {
                response.append(header::VARY, line.parse().unwrap());
            }
            is_storable(&Method::GET, &HeaderMap::new(), 200, &response)
        };
        let most = many_names(MAX_VARY_NAMES);
        assert!(storable(&[&most]));
        assert!(storable(&[&most, &most.to_uppercase()]));
        assert!(!storable(&[&many_names(MAX_VARY_NAMES + 1)]));
        assert!(!storable(&[&most, "accept"]));
    }

    /// Past the limit no list is held, not even the names that fit: they would match requests
    /// that the others tell apart.
    #[test]
    fn an_entry_with_a_vary_over_the_name_limit_matches_nothing() {
        let over = many_names(MAX_VARY_NAMES + 1);
        let none = HeaderMap::new();
        let fields = [("cache-control", "max-age=60"), ("vary", over.as_str())];
        let stored = entry(&fields);
        assert_eq!(stored.vary, vec![("*".to_string(), None)]);
        assert!(!stored.matches(&none, false));

        let plain = entry(&[("cache-control", "max-age=60")]);
        assert!(plain.matches(&none, false));
        let updated = plain.updated_by_304(&headers(&fields), at(1), at(1), &none);
        assert_eq!(updated.vary, vec![("*".to_string(), None)]);
        assert!(!updated.matches(&none, false));
    }

    /// A `Vary` name that is not a header name cannot be matched, so the response is not stored,
    /// as for `Vary: *`. Dropped, it would answer every request.
    #[test]
    fn a_vary_name_that_is_not_a_header_name_is_not_stored() {
        let ok = |vary: &str| headers(&[("cache-control", "max-age=60"), ("vary", vary)]);
        assert!(is_storable(
            &Method::GET,
            &HeaderMap::new(),
            200,
            &ok("accept")
        ));
        assert!(!is_storable(
            &Method::GET,
            &HeaderMap::new(),
            200,
            &ok("accept, x@y")
        ));
        assert!(!is_storable(
            &Method::GET,
            &HeaderMap::new(),
            200,
            &ok("a b")
        ));
    }

    /// A field line with a non-ASCII byte is still read: skipped whole, it would take the
    /// `no-store` or the `Vary` names next to the byte with it.
    #[test]
    fn a_non_ascii_line_is_not_skipped() {
        let with = |name: &str, value: &[u8]| {
            let mut out = headers(&[("cache-control", "max-age=60")]);
            out.append(
                HeaderName::try_from(name).unwrap(),
                HeaderValue::from_bytes(value).unwrap(),
            );
            out
        };
        let get =
            |response: &HeaderMap| is_storable(&Method::GET, &HeaderMap::new(), 200, response);
        assert!(!get(&with("cache-control", b"no-store, x=\"caf\xe9\"")));
        assert!(!get(&with("vary", b"accept, x-caf\xe9")));

        let stored = entry_from_response(
            200,
            &with("vary", b"accept, x-caf\xe9"),
            &HeaderMap::new(),
            Bytes::from_static(b"body"),
            false,
            at(0),
            at(0),
        );
        assert!(!stored.matches(&HeaderMap::new(), false));
    }

    /// A request header with a non-ASCII byte is compared byte for byte, not as absent.
    #[test]
    fn vary_compares_non_ascii_values_by_byte() {
        let request = |value: &[u8]| {
            let mut out = HeaderMap::new();
            out.insert("x-user", HeaderValue::from_bytes(value).unwrap());
            out
        };
        let stored = entry_from_response(
            200,
            &headers(&[("cache-control", "max-age=60"), ("vary", "x-user")]),
            &request(b"Jos\xe9"),
            Bytes::from_static(b"body"),
            false,
            at(0),
            at(0),
        );
        assert!(stored.matches(&request(b"Jos\xe9"), false));
        assert!(!stored.matches(&request(b"Jos\xe8"), false));
        assert!(!stored.matches(&HeaderMap::new(), false));
    }

    /// Only spaces and tabs are trimmed: the bytes 0xA0 and 0x85 are part of a value, though
    /// `str::trim` takes the chars they read as.
    #[test]
    fn vary_trims_only_spaces_and_tabs() {
        let request = |value: &[u8]| {
            let mut out = HeaderMap::new();
            out.insert("x-user", HeaderValue::from_bytes(value).unwrap());
            out
        };
        let stored = entry_from_response(
            200,
            &headers(&[("cache-control", "max-age=60"), ("vary", "x-user")]),
            &request(b"alice"),
            Bytes::from_static(b"body"),
            false,
            at(0),
            at(0),
        );
        assert!(stored.matches(&request(b"alice \t"), false));
        assert!(!stored.matches(&request(b"alice\xa0"), false));
        assert!(!stored.matches(&request(b"alice\x85"), false));
        assert_eq!(delta_seconds("60\u{a0}"), None);
    }

    /// RFC 9111 §4.3.4: a `304` without a validator selects a stored response only if that one
    /// has no validator either; one with a `Last-Modified` the entry lacks selects nothing.
    #[test]
    fn a_304_without_validators_selects_only_an_entry_without() {
        let none = HeaderMap::new();
        let tagged = entry(&[("cache-control", "max-age=10"), ("etag", "\"v1\"")]);
        assert!(tagged.contradicted_by(&none));
        let dated = entry(&[
            ("cache-control", "max-age=10"),
            ("last-modified", &http_date(at(-100))),
        ]);
        assert!(dated.contradicted_by(&none));
        let bare = entry(&[("cache-control", "max-age=10")]);
        assert!(!bare.contradicted_by(&none));
        assert!(tagged.contradicted_by(&headers(&[("last-modified", &http_date(at(-100)))])));
    }

    /// RFC 9111 §4.3.4: if none of the stored responses has the `304`'s strong validator, none
    /// is updated. An entry stored without an `ETag` has none to match, so a `304` that brings
    /// one, strong or weak, refetches.
    #[test]
    fn a_304_with_an_etag_the_entry_lacks_contradicts_it() {
        let dated = entry(&[
            ("cache-control", "max-age=10"),
            ("last-modified", &http_date(at(-100))),
        ]);
        let sent = |etag: &str| headers(&[("etag", etag), ("last-modified", &http_date(at(-100)))]);
        assert!(dated.contradicted_by(&sent("\"x\"")));
        assert!(dated.contradicted_by(&sent("W/\"x\"")));
    }

    /// Fetch, HTTP-network-or-cache fetch: a `default` request with a condition of the caller's
    /// own is a `no-store` one. A range alone is not a condition, and an explicit mode stays.
    #[test]
    fn a_callers_condition_makes_a_default_request_no_store() {
        for name in [
            "if-none-match",
            "if-modified-since",
            "if-match",
            "if-unmodified-since",
            "if-range",
        ] {
            let asked = headers(&[(name, "\"v1\"")]);
            assert_eq!(
                effective_mode(CacheMode::Default, &asked),
                CacheMode::NoStore,
                "{name}"
            );
            assert_eq!(
                effective_mode(CacheMode::Reload, &asked),
                CacheMode::Reload,
                "{name}"
            );
        }
        let range = headers(&[("range", "bytes=0-9")]);
        assert_eq!(
            effective_mode(CacheMode::Default, &range),
            CacheMode::Default
        );
        assert_eq!(
            effective_mode(CacheMode::Default, &HeaderMap::new()),
            CacheMode::Default
        );
    }

    #[test]
    fn cache_modes_pick_their_own_behaviour() {
        let fresh = [entry(&[
            ("cache-control", "max-age=600"),
            ("etag", "\"v1\""),
        ])];
        let stale = [entry(&[("cache-control", "max-age=1"), ("etag", "\"v1\"")])];
        let now = at(30);

        // Reload and no-store never look at what is stored.
        assert!(matches!(
            decide(&fresh, &HeaderMap::new(), false, CacheMode::Reload, now),
            CacheDecision::Send
        ));
        assert!(matches!(
            decide(&fresh, &HeaderMap::new(), false, CacheMode::NoStore, now),
            CacheDecision::Send
        ));

        // no-cache revalidates a fresh entry.
        assert!(matches!(
            decide(&fresh, &HeaderMap::new(), false, CacheMode::NoCache, now),
            CacheDecision::Revalidate(..)
        ));

        // force-cache and only-if-cached use a stale entry as it is.
        assert!(matches!(
            decide(&stale, &HeaderMap::new(), false, CacheMode::ForceCache, now),
            CacheDecision::Use(_)
        ));
        assert!(matches!(
            decide(
                &stale,
                &HeaderMap::new(),
                false,
                CacheMode::OnlyIfCached,
                now
            ),
            CacheDecision::Use(_)
        ));

        // With nothing stored, only-if-cached fails rather than reaching the network.
        assert!(matches!(
            decide(&[], &HeaderMap::new(), false, CacheMode::OnlyIfCached, now),
            CacheDecision::NotCached
        ));
        assert!(matches!(
            decide(&[], &HeaderMap::new(), false, CacheMode::ForceCache, now),
            CacheDecision::Send
        ));
    }

    /// `must-understand` (RFC 9111 §3, §5.2.2.3): a status this cache does not know the rules
    /// of is not stored; a known one is, and the `no-store` sent with it is for caches that do
    /// not understand.
    #[test]
    fn must_understand_stores_only_understood_statuses() {
        let response = headers(&[("cache-control", "max-age=60, must-understand, no-store")]);
        let get = Method::GET;
        let none = HeaderMap::new();
        assert!(is_storable(&get, &none, 200, &response));
        assert!(!is_storable(&get, &none, 299, &response));
        let without = headers(&[("cache-control", "max-age=60, must-understand")]);
        assert!(!is_storable(&get, &none, 299, &without));
        // Without `must-understand`, `no-store` stands.
        let plain = headers(&[("cache-control", "max-age=60, no-store")]);
        assert!(!is_storable(&get, &none, 200, &plain));
    }

    /// A response that says `no-cache` is revalidated before every use (RFC 9111 §5.2.2.4),
    /// `immutable` and fresh or not.
    #[test]
    fn a_no_cache_response_is_revalidated_even_when_immutable() {
        let stored = [entry(&[
            ("cache-control", "max-age=600, immutable, no-cache"),
            ("etag", "\"v1\""),
        ])];
        assert!(matches!(
            decide(
                &stored,
                &HeaderMap::new(),
                false,
                CacheMode::Default,
                at(30)
            ),
            CacheDecision::Revalidate(..)
        ));
    }

    /// A forced revalidation asks the server even for a fresh `immutable` response: Fetch's
    /// `no-cache` mode always makes a conditional request, and RFC 8246 §2.1 names a request's
    /// `no-cache` as the override of `immutable`. A normal request uses it while fresh.
    #[test]
    fn a_forced_revalidation_asks_even_for_immutable() {
        let stored = [entry(&[
            ("cache-control", "max-age=600, immutable"),
            ("etag", "\"v1\""),
        ])];
        assert!(matches!(
            decide(
                &stored,
                &HeaderMap::new(),
                false,
                CacheMode::NoCache,
                at(30)
            ),
            CacheDecision::Revalidate(..)
        ));
        let asked = headers(&[("cache-control", "no-cache")]);
        assert!(matches!(
            decide(&stored, &asked, false, CacheMode::Default, at(30)),
            CacheDecision::Revalidate(..)
        ));
        assert!(matches!(
            decide(
                &stored,
                &HeaderMap::new(),
                false,
                CacheMode::Default,
                at(30)
            ),
            CacheDecision::Use(_)
        ));
    }

    /// When more than one stored response matches, the most recent one by `Date` is used
    /// (RFC 9111 §4), whatever order they were stored in.
    #[test]
    fn the_most_recent_matching_variant_is_used() {
        let variant = |vary: &str, date: i64| {
            Arc::new(entry_from_response(
                200,
                &headers(&[
                    ("cache-control", "max-age=600"),
                    ("vary", vary),
                    ("date", &http_date(at(date))),
                ]),
                &headers(&[("accept", "text/html"), ("accept-language", "nl")]),
                Bytes::from_static(b"body"),
                false,
                at(date),
                at(date),
            ))
        };
        let older = variant("accept", 0);
        let newer = variant("accept-language", 10);
        let asked = headers(&[("accept", "text/html"), ("accept-language", "nl")]);
        for stored in [
            [older.clone(), newer.clone()],
            [newer.clone(), older.clone()],
        ] {
            match decide(&stored, &asked, false, CacheMode::Default, at(20)) {
                CacheDecision::Use(used) => assert_eq!(used.vary, newer.vary),
                other => panic!("expected Use, got {other:?}"),
            }
        }
    }

    /// A cache that looks for `authorization` or `cookie` in `vary` finds it however the response
    /// writes the name.
    #[test]
    fn vary_names_are_held_in_lowercase() {
        let response = headers(&[
            ("cache-control", "max-age=60"),
            ("vary", "Cookie, AUTHORIZATION"),
        ]);
        let asked = headers(&[("cookie", "sid=1")]);
        let expected = vec![
            ("cookie".to_string(), Some("sid=1".to_string())),
            ("authorization".to_string(), None),
        ];
        let body = Bytes::from_static(b"body");
        let stored = entry_from_response(200, &response, &asked, body, false, at(0), at(0));
        assert_eq!(stored.vary, expected);
        let plain = entry(&[("cache-control", "max-age=60")]);
        let updated = plain.updated_by_304(&response, at(1), at(1), &asked);
        assert_eq!(updated.vary, expected);
    }

    #[test]
    fn vary_selects_between_variants() {
        let gzip = entry_with_request(
            &[("cache-control", "max-age=60"), ("vary", "accept-encoding")],
            &[("accept-encoding", "gzip")],
        );
        let plain = entry_with_request(
            &[("cache-control", "max-age=60"), ("vary", "accept-encoding")],
            &[("accept-encoding", "identity")],
        );
        assert_eq!(
            gzip.vary,
            vec![("accept-encoding".to_string(), Some("gzip".to_string()))]
        );

        let stored = [gzip.clone(), plain.clone()];
        let asked = headers(&[("accept-encoding", "identity")]);
        match decide(&stored, &asked, false, CacheMode::Default, at(1)) {
            CacheDecision::Use(used) => assert_eq!(used.vary, plain.vary),
            other => panic!("expected Use, got {other:?}"),
        }

        // A request the stored variants do not cover goes to the network.
        let asked = headers(&[("accept-encoding", "br")]);
        assert!(matches!(
            decide(&stored, &asked, false, CacheMode::Default, at(1)),
            CacheDecision::Send
        ));
    }

    #[test]
    fn a_varied_header_that_is_absent_must_stay_absent() {
        let stored = [entry_with_request(
            &[("cache-control", "max-age=60"), ("vary", "accept-language")],
            &[],
        )];
        assert!(matches!(
            decide(&stored, &HeaderMap::new(), false, CacheMode::Default, at(1)),
            CacheDecision::Use(_)
        ));
        let asked = headers(&[("accept-language", "nl")]);
        assert!(matches!(
            decide(&stored, &asked, false, CacheMode::Default, at(1)),
            CacheDecision::Send
        ));
    }

    #[test]
    fn a_body_in_no_coding_answers_raw_and_decoding_requests() {
        let stored = [entry(&[("cache-control", "max-age=60")])];
        for decoded in [false, true] {
            assert!(matches!(
                decide(
                    &stored,
                    &HeaderMap::new(),
                    decoded,
                    CacheMode::Default,
                    at(1)
                ),
                CacheDecision::Use(_)
            ));
        }
    }

    #[test]
    fn a_raw_coded_body_answers_only_raw_requests() {
        let coded = |coding| {
            [entry(&[
                ("cache-control", "max-age=60"),
                ("content-encoding", coding),
            ])]
        };
        let gzip = coded("gzip");
        assert!(matches!(
            decide(&gzip, &HeaderMap::new(), false, CacheMode::Default, at(1)),
            CacheDecision::Use(_)
        ));
        assert!(matches!(
            decide(&gzip, &HeaderMap::new(), true, CacheMode::Default, at(1)),
            CacheDecision::Send
        ));
        // A coding a decoding fetch cannot undo reaches it unchanged too.
        for coding in ["zstd", "gzip, x-frob"] {
            for decoded in [false, true] {
                assert!(matches!(
                    decide(
                        &coded(coding),
                        &HeaderMap::new(),
                        decoded,
                        CacheMode::Default,
                        at(1)
                    ),
                    CacheDecision::Use(_)
                ));
            }
        }
    }

    #[test]
    fn a_decoded_body_does_not_answer_a_raw_request() {
        let mut decoded = (*entry(&[("cache-control", "max-age=60")])).clone();
        decoded.decoded = true;
        let stored = [Arc::new(decoded)];
        assert!(matches!(
            decide(&stored, &HeaderMap::new(), true, CacheMode::Default, at(1)),
            CacheDecision::Use(_)
        ));
        assert!(matches!(
            decide(&stored, &HeaderMap::new(), false, CacheMode::Default, at(1)),
            CacheDecision::Send
        ));
    }

    #[test]
    fn storability_follows_the_directives() {
        let ok = headers(&[("cache-control", "max-age=60")]);
        assert!(is_storable(&Method::GET, &HeaderMap::new(), 200, &ok));
        assert!(is_storable(&Method::HEAD, &HeaderMap::new(), 200, &ok));
        // Only safe methods with a stable identity are stored.
        assert!(!is_storable(&Method::POST, &HeaderMap::new(), 200, &ok));

        // no-store, on either side.
        let no_store = headers(&[("cache-control", "no-store")]);
        assert!(!is_storable(
            &Method::GET,
            &HeaderMap::new(),
            200,
            &no_store
        ));
        assert!(!is_storable(&Method::GET, &no_store, 200, &ok));

        // Vary: * can never be matched, so it is never stored.
        let vary_star = headers(&[("cache-control", "max-age=60"), ("vary", "*")]);
        assert!(!is_storable(
            &Method::GET,
            &HeaderMap::new(),
            200,
            &vary_star
        ));

        // Partial content needs range support.
        assert!(!is_storable(&Method::GET, &HeaderMap::new(), 206, &ok));

        // Nothing to judge freshness by and nothing to revalidate with.
        let bare = headers(&[("content-type", "text/plain")]);
        assert!(!is_storable(&Method::GET, &HeaderMap::new(), 200, &bare));
        let validator = headers(&[("etag", "\"v1\"")]);
        assert!(is_storable(
            &Method::GET,
            &HeaderMap::new(),
            200,
            &validator
        ));

        // A redirect is cacheable by default; a 500 only when it says so itself.
        assert!(is_storable(
            &Method::GET,
            &HeaderMap::new(),
            301,
            &validator
        ));
        assert!(!is_storable(
            &Method::GET,
            &HeaderMap::new(),
            500,
            &validator
        ));
        assert!(is_storable(&Method::GET, &HeaderMap::new(), 500, &ok));

        // A private cache stores what a shared one may not.
        let private = headers(&[("cache-control", "private, max-age=60")]);
        let with_auth = headers(&[("authorization", "Basic dTpw")]);
        assert!(is_storable(&Method::GET, &with_auth, 200, &private));
    }

    /// A page with neither a freshness nor a validator may be kept for going back, unless it
    /// forbids stale use. What `is_storable` takes is not kept a second way.
    #[test]
    fn only_a_bare_page_is_storable_for_history() {
        let none = HeaderMap::new();
        let page = |status, fields: &[(&str, &str)]| {
            is_history_storable(&Method::GET, &none, status, &headers(fields))
        };
        for fields in [
            &[][..],
            &[("cache-control", "private")],
            &[("vary", "accept")],
        ] {
            assert!(page(200, fields), "{fields:?}");
            let stored = headers(fields);
            assert!(!is_storable(&Method::GET, &none, 200, &stored));
        }
        assert!(page(404, &[]));
        for fields in [
            ("cache-control", "no-store"),
            ("cache-control", "no-store, must-understand"),
            ("cache-control", "no-cache"),
            ("cache-control", "must-revalidate"),
            ("cache-control", "stale-while-revalidate=60"),
            ("cache-control", "max-age=0"),
            ("expires", "0"),
            ("etag", "\"v1\""),
            ("last-modified", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ("vary", "*"),
            ("vary", "not a name"),
            ("vary", &many_names(MAX_VARY_NAMES + 1)),
            ("content-range", "bytes 0-1/2"),
        ] {
            assert!(!page(200, &[fields]), "{fields:?}");
        }
        for status in [206, 301, 302, 304, 308, 500, 503] {
            assert!(!page(status, &[]), "{status}");
        }
        let bare = HeaderMap::new();
        for method in [Method::HEAD, Method::POST] {
            assert!(!is_history_storable(&method, &none, 200, &bare));
        }
        for asked in [("cache-control", "no-store"), ("range", "bytes=0-1")] {
            let asked = headers(&[asked]);
            assert!(!is_history_storable(&Method::GET, &asked, 200, &bare));
        }
    }

    /// What an unstored response does to the older one goes by its status, and by whether the
    /// request had a say in the cache at all.
    #[test]
    fn the_status_decides_whether_an_unstored_response_outdates_what_is_stored() {
        for status in [200, 204, 206, 301, 302, 400, 401, 403, 404, 410, 418] {
            assert!(outdates_stored(status), "{status}");
        }
        for status in [101, 304, 407, 408, 421, 425, 429, 500, 502, 503, 504, 599] {
            assert!(!outdates_stored(status), "{status}");
        }
        let none = HeaderMap::new();
        assert!(may_update(&Method::GET, &none));
        assert!(may_update(&Method::HEAD, &none));
        assert!(!may_update(&Method::POST, &none));
        for asked in [
            ("cache-control", "no-store"),
            ("range", "bytes=0-1"),
            ("if-none-match", "\"v1\""),
        ] {
            assert!(!may_update(&Method::GET, &headers(&[asked])), "{asked:?}");
        }
        assert!(may_update(
            &Method::GET,
            &headers(&[("cache-control", "no-cache")])
        ));
    }

    /// A validator or freshness that `Connection` names is not stored, so it does not make the
    /// response storable. A `no-store` it names still counts.
    #[test]
    fn a_connection_listed_field_does_not_make_a_response_storable() {
        let none = HeaderMap::new();
        for (name, value) in [
            ("etag", "\"v1\""),
            ("last-modified", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ("expires", "Sun, 06 Nov 2094 08:49:37 GMT"),
            ("cache-control", "max-age=60"),
        ] {
            let fields = [(name, value), ("connection", name)];
            let response = headers(&fields);
            assert!(!is_storable(&Method::GET, &none, 200, &response), "{name}");
            assert!(is_history_storable(&Method::GET, &none, 200, &response));
            assert!(entry(&fields).is_history_only(), "{name}");
        }
        let no_store = headers(&[
            ("cache-control", "no-store"),
            ("connection", "cache-control"),
        ]);
        assert!(!is_history_storable(&Method::GET, &none, 200, &no_store));
    }

    #[test]
    fn stored_responses_drop_cookies_and_connection_headers() {
        let stored = entry_from_response(
            200,
            &headers(&[
                ("cache-control", "max-age=60"),
                ("set-cookie", "session=abc"),
                ("connection", "keep-alive"),
                ("transfer-encoding", "chunked"),
                ("content-type", "text/html"),
            ]),
            &HeaderMap::new(),
            Bytes::from_static(b"hi"),
            false,
            at(0),
            at(0),
        );
        assert!(!stored.headers.contains_key(header::SET_COOKIE));
        assert!(!stored.headers.contains_key(header::CONNECTION));
        assert!(!stored.headers.contains_key(header::TRANSFER_ENCODING));
        assert_eq!(
            stored.headers.get(header::CONTENT_TYPE).unwrap(),
            "text/html"
        );

        // RFC 9111 §3.1: the headers of the proxy a request went through are not stored either.
        let stored = entry(&[
            ("cache-control", "max-age=60"),
            ("proxy-authenticate", "Basic realm=\"p\""),
            ("proxy-authentication-info", "nextnonce=\"n\""),
        ]);
        assert!(!stored.headers.contains_key(header::PROXY_AUTHENTICATE));
        assert!(!stored.headers.contains_key("proxy-authentication-info"));
        // Nor what `Connection` names: it describes that connection, not the response.
        let stored = entry(&[
            ("cache-control", "max-age=60"),
            ("connection", "close, X-Hop-Info"),
            ("x-hop-info", "1"),
            ("x-kept", "1"),
        ]);
        assert!(!stored.headers.contains_key("x-hop-info"));
        assert!(stored.headers.contains_key("x-kept"));
        let updated = stored.updated_by_304(
            &headers(&[
                ("connection", "x-hop-304"),
                ("x-hop-304", "1"),
                ("x-new", "1"),
            ]),
            at(1),
            at(1),
            &HeaderMap::new(),
        );
        assert!(!updated.headers.contains_key("x-hop-304"));
        assert!(updated.headers.contains_key("x-new"));
        let stored = entry(&[
            ("cache-control", "max-age=60"),
            ("proxy-authentication-info", "nextnonce=\"n\""),
        ]);

        // Nor does a 304 bring one in.
        let updated = stored.updated_by_304(
            &headers(&[("proxy-authentication-info", "nextnonce=\"m\"")]),
            at(1),
            at(1),
            &HeaderMap::new(),
        );
        assert!(!updated.headers.contains_key("proxy-authentication-info"));
    }

    /// What an update may make of an entry is bounded in header lines and in bytes. Only what the
    /// update takes counts, and a header it replaces counts once.
    #[test]
    fn an_entry_is_outgrown_by_header_lines_or_bytes() {
        let numbered = |from: usize, count: usize, len: usize| {
            let mut out = HeaderMap::new();
            for i in from..from + count {
                let name = HeaderName::try_from(format!("x-{i:05}")).unwrap();
                out.append(name, "v".repeat(len).parse().unwrap());
            }
            out
        };
        let with = |headers: HeaderMap| {
            let mut entry = (*entry(&[])).clone();
            entry.headers = headers;
            entry
        };
        let full = with(numbered(0, MAX_UPDATED_LINES, 1));
        assert!(!full.outgrown_by(&HeaderMap::new()));
        assert!(!full.outgrown_by(&numbered(0, 5000, 1)));
        assert!(full.outgrown_by(&numbered(MAX_UPDATED_LINES, 1, 1)));
        // Lines count, not names.
        let mut repeated = numbered(0, 1, 1);
        assert!(!full.outgrown_by(&repeated));
        repeated.append("x-00000", "v".parse().unwrap());
        assert!(full.outgrown_by(&repeated));
        // What an update leaves out does not count.
        for skipped in [
            &[("set-cookie", "a=1")][..],
            &[("content-length", "4")],
            &[("connection", "x-hop"), ("x-hop", "1")],
        ] {
            assert!(!full.outgrown_by(&headers(skipped)), "{skipped:?}");
        }

        // 1024 names and values of 512 bytes are the limit.
        let full = with(numbered(0, 1024, 512 - 7));
        assert!(!full.outgrown_by(&numbered(0, 100, 512 - 7)));
        assert!(full.outgrown_by(&numbered(0, 1, 512 - 6)));
        assert!(full.outgrown_by(&headers(&[("a", "")])));
    }

    #[test]
    fn a_decoded_body_is_stored_without_its_encoding_headers() {
        let stored = entry_from_response(
            200,
            &headers(&[
                ("cache-control", "max-age=60"),
                ("content-encoding", "gzip"),
                ("content-length", "20"),
            ]),
            &HeaderMap::new(),
            Bytes::from_static(b"decoded bytes"),
            true,
            at(0),
            at(0),
        );
        assert!(!stored.headers.contains_key(header::CONTENT_ENCODING));
        assert!(!stored.headers.contains_key(header::CONTENT_LENGTH));
        assert!(stored.decoded);
    }

    /// Header fields as they come off an HTTP/1.1 connection: every value a slice of the buffer
    /// the head was read into, which is alive for as long as the `Weak` upgrades.
    fn wire_headers(pairs: &[(&str, &str)]) -> (HeaderMap, std::sync::Weak<Vec<u8>>) {
        struct Head(Arc<Vec<u8>>);
        impl AsRef<[u8]> for Head {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        let head: Vec<u8> = pairs.iter().flat_map(|(_, v)| v.bytes()).collect();
        let head = Arc::new(head);
        let alive = Arc::downgrade(&head);
        let mut buffer = Bytes::from_owner(Head(head));
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            let value = HeaderValue::from_maybe_shared(buffer.split_to(value.len())).unwrap();
            map.append(HeaderName::from_bytes(name.as_bytes()).unwrap(), value);
        }
        (map, alive)
    }

    /// An entry that keeps a few small headers does not keep the head they came in.
    #[test]
    fn an_entry_does_not_keep_the_response_head_alive() {
        let cookie = "c".repeat(4000);
        let (mut response, head) = wire_headers(&[
            ("cache-control", "max-age=60"),
            ("link", "</a>"),
            ("x-name", "caf\u{e9}"),
            ("link", "</b>"),
            ("x-empty", ""),
            ("date", "Tue, 29 Dec 2026 12:00:00 GMT"),
            // Last: removing it moves the last header into its place.
            ("set-cookie", &cookie),
        ]);
        response.get_mut("x-name").unwrap().set_sensitive(true);
        let fields = |headers: &HeaderMap| -> Vec<(String, Vec<u8>, bool)> {
            let fields = headers.iter().filter(|(n, _)| *n != header::SET_COOKIE);
            fields
                .map(|(n, v)| (n.to_string(), v.as_bytes().to_vec(), v.is_sensitive()))
                .collect()
        };
        let expected = fields(&response);

        let none = HeaderMap::new();
        let stored = entry_from_response(200, &response, &none, Bytes::new(), false, at(0), at(0));
        drop(response);
        assert!(head.upgrade().is_none());
        assert!(!stored.headers.contains_key(header::SET_COOKIE));
        assert_eq!(fields(&stored.headers), expected);
    }

    /// Nor does an entry that a `304` updated keep the head of the `304`.
    #[test]
    fn an_entry_does_not_keep_the_head_of_a_304_alive() {
        let cookie = "c".repeat(4000);
        let (response, head) = wire_headers(&[
            ("cache-control", "max-age=60"),
            ("set-cookie", &cookie),
            ("link", "</a>"),
            ("link", "</b>"),
        ]);
        let stored = entry(&[("cache-control", "max-age=0"), ("etag", "\"a\"")]);
        let updated = stored.updated_by_304(&response, at(1), at(1), &HeaderMap::new());
        drop(response);
        assert!(head.upgrade().is_none());
        assert_eq!(updated.headers[header::CACHE_CONTROL], "max-age=60");
        assert_eq!(updated.headers[header::ETAG], "\"a\"");
        let links: Vec<_> = updated.headers.get_all(header::LINK).iter().collect();
        assert_eq!(links, ["</a>", "</b>"]);
    }

    /// Names that collide can fit the response's map and not a new one: they came in while it was
    /// smaller. The entry has them all the same, and does not keep the head.
    #[test]
    fn an_entry_takes_colliding_names_that_fit_no_new_map() {
        use std::hash::{Hash, Hasher};
        /// The hash `HeaderMap` starts out with.
        struct Fnv(u64);
        impl Hasher for Fnv {
            fn finish(&self) -> u64 {
                self.0
            }
            fn write(&mut self, bytes: &[u8]) {
                for byte in bytes {
                    self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
                }
            }
        }
        // Where a name goes in a map of the largest size.
        let slot = |name: &str| {
            let mut fnv = Fnv(0xcbf2_9ce4_8422_2325);
            HeaderName::try_from(name).unwrap().hash(&mut fnv);
            fnv.finish() & 32767
        };
        let mut names: Vec<String> = (0..6600).map(|i| format!("x-{i}")).collect();
        // A run of 300 slots in a row, and one more name for the first of them.
        let mut run: Vec<(u64, String)> = (0..300_000)
            .map(|i| format!("y-{i}"))
            .map(|name| (slot(&name), name))
            .filter(|(slot, _)| (1000..1300).contains(slot))
            .collect();
        run.sort();
        let second = run.iter().filter(|(slot, _)| *slot == 1000).nth(1).cloned();
        run.dedup_by_key(|(slot, _)| *slot);
        assert_eq!(run.len(), 300);
        names.extend(run.into_iter().chain(second).map(|(_, name)| name));
        let rest = (0..).map(|i| format!("z-{i}"));
        names.extend(rest.filter(|n| !(600..1320).contains(&slot(n))).take(6000));

        let mut fields = vec![
            ("cache-control", "max-age=60"),
            ("date", "Tue, 29 Dec 2026 12:00:00 GMT"),
        ];
        fields.extend(names.iter().map(|name| (name.as_str(), "v")));
        let (response, head) = wire_headers(&fields);
        let mut fresh = HeaderMap::with_capacity(response.keys_len());
        let mut lines = response.iter();
        assert!(lines.any(|(name, value)| fresh.try_append(name, value.clone()).is_err()));
        drop(fresh);

        let none = HeaderMap::new();
        let stored = entry_from_response(200, &response, &none, Bytes::new(), false, at(0), at(0));
        assert_eq!(stored.headers, response);
        drop(response);
        assert!(head.upgrade().is_none());
    }

    /// The map of an entry has no room left over from the headers that were not stored.
    #[test]
    fn an_entry_keeps_no_room_for_the_headers_it_drops() {
        let names: Vec<String> = (0..100).map(|i| format!("x-{i}")).collect();
        let mut response = headers(&[("cache-control", "max-age=60")]);
        response.insert(header::CONNECTION, names.join(",").parse().unwrap());
        for name in &names {
            response.insert(name.parse::<HeaderName>().unwrap(), "v".parse().unwrap());
        }
        let none = HeaderMap::new();
        let stored = entry_from_response(200, &response, &none, Bytes::new(), false, at(0), at(0));
        assert_eq!(stored.headers.len(), 2);
        assert!(stored.headers.capacity() < 10);
    }

    #[test]
    fn a_304_updates_the_headers_and_restarts_the_age() {
        let stored = entry(&[
            ("cache-control", "max-age=10"),
            ("etag", "\"v1\""),
            ("content-type", "text/html"),
            ("content-length", "4"),
        ]);
        let updated = stored.updated_by_304(
            &headers(&[
                ("cache-control", "max-age=600"),
                ("etag", "\"v2\""),
                ("content-length", "99999"),
            ]),
            at(100),
            at(100),
            &HeaderMap::new(),
        );

        assert_eq!(&updated.body[..], b"body", "the stored body is reused");
        assert_eq!(updated.headers.get(header::ETAG).unwrap(), "\"v2\"");
        assert_eq!(updated.freshness_lifetime(), Some(Duration::seconds(600)));
        // Not overwritten by the 304, which carried no body.
        assert_eq!(updated.headers.get(header::CONTENT_LENGTH).unwrap(), "4");
        // Headers the 304 did not mention survive.
        assert_eq!(
            updated.headers.get(header::CONTENT_TYPE).unwrap(),
            "text/html"
        );
        // The age clock restarts, so the entry is fresh again.
        assert!(updated.is_fresh(at(150)));
    }

    /// A 304 without `Date` or `Age` dates the entry from when it arrived: the old `Date` and
    /// `Age` would make it stale again right after it was confirmed.
    #[test]
    fn a_304_without_date_or_age_restarts_the_age_from_its_arrival() {
        let stored = entry(&[
            ("cache-control", "max-age=60"),
            ("etag", "\"v1\""),
            ("age", "30"),
        ]);
        let updated = stored.updated_by_304(
            &headers(&[("etag", "\"v1\"")]),
            at(1000),
            at(1000),
            &HeaderMap::new(),
        );
        assert_eq!(
            updated.headers.get(header::DATE).unwrap(),
            http_date(at(1000)).as_str()
        );
        assert!(!updated.headers.contains_key(header::AGE));
        assert_eq!(updated.current_age(at(1000)), Duration::ZERO);
        assert!(updated.is_fresh(at(1050)));

        // What the 304 does carry still counts.
        let updated = stored.updated_by_304(
            &headers(&[("date", &http_date(at(990))), ("age", "5")]),
            at(1000),
            at(1000),
            &HeaderMap::new(),
        );
        assert_eq!(updated.current_age(at(1000)), Duration::seconds(10));
    }

    /// A 304 that arrives at an instant no HTTP date can name (here past 9999 in UTC) gets no
    /// `Date` of its own, and keeps none of the stored response's either.
    #[test]
    fn a_304_whose_arrival_has_no_http_date_drops_the_old_date() {
        let stored = entry(&[("cache-control", "max-age=60"), ("etag", "\"v1\"")]);
        assert!(stored.headers.contains_key(header::DATE));
        let arrived = datetime!(9999-12-31 23:59:59 -1);
        let updated = stored.updated_by_304(
            &headers(&[("etag", "\"v1\"")]),
            arrived,
            arrived,
            &HeaderMap::new(),
        );
        assert!(!updated.headers.contains_key(header::DATE));
        assert_eq!(updated.current_age(arrived), Duration::ZERO);
    }

    #[test]
    fn a_range_or_conditional_request_goes_past_the_cache() {
        let fresh = [entry(&[("cache-control", "max-age=600")])];
        for header in [
            ("range", "bytes=0-99"),
            ("if-none-match", "\"caller\""),
            ("if-modified-since", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ("if-match", "\"caller\""),
        ] {
            let asked = headers(&[header]);
            assert!(
                matches!(
                    decide(&fresh, &asked, false, CacheMode::Default, at(1)),
                    CacheDecision::Send
                ),
                "{} should bypass the cache",
                header.0
            );
            assert!(
                !is_storable(
                    &Method::GET,
                    &asked,
                    200,
                    &headers(&[("cache-control", "max-age=60")])
                ),
                "{} should not be stored",
                header.0
            );
        }
    }

    #[test]
    fn unsafe_methods_invalidate() {
        assert!(!invalidates(&Method::GET));
        assert!(!invalidates(&Method::HEAD));
        assert!(!invalidates(&Method::OPTIONS));
        assert!(invalidates(&Method::POST));
        assert!(invalidates(&Method::PUT));
        assert!(invalidates(&Method::DELETE));
        assert!(invalidates(&Method::PATCH));
    }

    #[test]
    fn http_dates_parse_in_all_three_formats() {
        let expected = datetime!(1994-11-06 08:49:37 UTC);
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(expected)
        );
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(expected)
        );
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 1994"), Some(expected));
        assert_eq!(parse_http_date("0"), None);
        assert_eq!(parse_http_date("not a date"), None);
    }

    /// A date that does not exist, or a weekday it does not fall on, is not a date.
    #[test]
    fn http_dates_name_a_real_day() {
        assert_eq!(parse_http_date("Thu, 31 Apr 2025 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Thu, 29 Feb 2025 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Thursday, 31-Apr-25 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Thu Apr 31 08:49:37 2025"), None);
        assert_eq!(parse_http_date("Mon, 06 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 25:49:37 GMT"), None);
        assert_eq!(
            parse_http_date("Sat, 29 Feb 2020 00:00:00 GMT"),
            Some(datetime!(2020-02-29 00:00:00 UTC))
        );
    }

    /// A leap second is a valid time (RFC 9110 §5.6.7 takes it from RFC 5322), read as the
    /// last instant before midnight. It only falls at the end of a day.
    #[test]
    fn http_dates_take_a_leap_second() {
        let last = datetime!(2016-12-31 23:59:59.999_999_999 UTC);
        assert_eq!(parse_http_date("Sat, 31 Dec 2016 23:59:60 GMT"), Some(last));
        assert_eq!(parse_http_date("sat, 31 dec 2016 23:59:60 gmt"), Some(last));
        assert_eq!(parse_http_date("Sat Dec 31 23:59:60 2016"), Some(last));
        assert_eq!(parse_http_date("Sat, 31 Dec 2016 12:30:60 GMT"), None);
        assert_eq!(parse_http_date("Sat, 31 Dec 2016 23:60:00 GMT"), None);
        assert_eq!(parse_http_date("Sat, 31 Dec 2016 23:59:61 GMT"), None);
    }

    /// The whole value is the date: nothing may trail it.
    #[test]
    fn http_dates_take_no_trailing_text() {
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMTX"), None);
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 1994 GMT"), None);
    }

    /// RFC 9110 §5.6.7: an RFC 850 year that would be more than 50 years ahead is the one a
    /// century earlier.
    #[test]
    fn rfc850_years_lie_at_most_50_years_ahead() {
        let in_2026 = datetime!(2026-11-18 10:30:00 UTC);
        let parsed = |value: &str| parse_http_date_at(value, in_2026);
        assert_eq!(
            parsed("Wednesday, 18-Nov-26 10:30:00 GMT"),
            Some(datetime!(2026-11-18 10:30:00 UTC))
        );
        assert_eq!(
            parsed("Tuesday, 01-Jan-69 00:00:00 GMT"),
            Some(datetime!(2069-01-01 00:00:00 UTC))
        );
        assert_eq!(
            parsed("Wednesday, 01-Jan-76 00:00:00 GMT"),
            Some(datetime!(2076-01-01 00:00:00 UTC))
        );
        assert_eq!(
            parsed("Saturday, 01-Jan-77 00:00:00 GMT"),
            Some(datetime!(1977-01-01 00:00:00 UTC))
        );
        // In the boundary year the date and time decide, not the year alone.
        assert_eq!(
            parsed("Friday, 31-Dec-76 00:00:00 GMT"),
            Some(datetime!(1976-12-31 00:00:00 UTC))
        );
        assert_eq!(
            parsed("Wednesday, 18-Nov-76 10:30:00 GMT"),
            Some(datetime!(2076-11-18 10:30:00 UTC))
        );
        assert_eq!(
            parsed("Thursday, 18-Nov-76 10:30:01 GMT"),
            Some(datetime!(1976-11-18 10:30:01 UTC))
        );
        assert_eq!(
            parsed("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(datetime!(1994-11-06 08:49:37 UTC))
        );
        // The weekday is checked against the year the rule picks.
        assert_eq!(parsed("Wednesday, 01-Jan-69 00:00:00 GMT"), None);

        // Near the end of a century the window reaches into the next one.
        let in_2090 = datetime!(2090-06-01 00:00:00 UTC);
        assert_eq!(
            parse_http_date_at("Thursday, 01-Jan-05 00:00:00 GMT", in_2090),
            Some(datetime!(2105-01-01 00:00:00 UTC))
        );
        assert_eq!(
            parse_http_date_at("Friday, 01-Jan-40 00:00:00 GMT", in_2090),
            Some(datetime!(2140-01-01 00:00:00 UTC))
        );
        assert_eq!(
            parse_http_date_at("Tuesday, 01-Jan-41 00:00:00 GMT", in_2090),
            Some(datetime!(2041-01-01 00:00:00 UTC))
        );

        // `now` in another zone counts in GMT: still 2025 there, so 2076 is past the window.
        assert_eq!(
            parse_http_date_at(
                "Thursday, 01-Jan-76 00:00:00 GMT",
                datetime!(2026-01-01 00:30:00 +1)
            ),
            Some(datetime!(1976-01-01 00:00:00 UTC))
        );
    }

    /// A stored RFC 850 date is read as of when the response arrived, not the clock: in 1962,
    /// `01-Jan-62` is 1962; read today, it would be 2062, which is not a Monday.
    #[test]
    fn stored_rfc850_dates_are_read_as_of_their_arrival() {
        let t = datetime!(1962-01-01 00:00:00 UTC);
        let stored = |pairs: &[(&str, &str)], received: OffsetDateTime| {
            Arc::new(entry_from_response(
                200,
                &headers(pairs),
                &HeaderMap::new(),
                Bytes::from_static(b"body"),
                false,
                received,
                received,
            ))
        };
        let imf = |at: OffsetDateTime| format_http_date(at).unwrap();

        // Expires: an hour after Date.
        let expires = stored(
            &[
                ("date", &imf(t)),
                ("expires", "Monday, 01-Jan-62 01:00:00 GMT"),
            ],
            t,
        );
        assert_eq!(expires.freshness_lifetime(), Some(Duration::hours(1)));

        // Last-Modified: the heuristic, capped at a day.
        let heuristic = stored(
            &[
                ("date", &imf(t + Duration::days(30))),
                ("last-modified", "Monday, 01-Jan-62 00:00:00 GMT"),
            ],
            t + Duration::days(30),
        );
        assert_eq!(
            heuristic.freshness_lifetime(),
            Some(Duration::seconds(HEURISTIC_MAX_SECS))
        );

        // Date: the apparent age.
        let dated = stored(
            &[("date", "Monday, 01-Jan-62 00:00:00 GMT")],
            t + Duration::seconds(10),
        );
        assert_eq!(
            dated.current_age(t + Duration::seconds(10)),
            Duration::seconds(10)
        );

        // Date: which of two matching responses is the most recent. The RFC 850 one is older by
        // its Date, though it arrived later.
        let rfc850 = stored(
            &[
                ("cache-control", "max-age=600"),
                ("date", "Monday, 01-Jan-62 00:00:00 GMT"),
            ],
            t + Duration::seconds(100),
        );
        let newer = stored(
            &[
                ("cache-control", "max-age=600"),
                ("date", &imf(t + Duration::seconds(50))),
            ],
            t + Duration::seconds(50),
        );
        let now = t + Duration::seconds(120);
        match decide(
            &[rfc850, newer.clone()],
            &HeaderMap::new(),
            false,
            CacheMode::Default,
            now,
        ) {
            CacheDecision::Use(used) => assert_eq!(used.received_at, newer.received_at),
            other => panic!("expected Use, got {other:?}"),
        }
    }

    /// A 304 two seconds later moves the 50-year window past `18-Nov-76 10:30:01`. The
    /// `Last-Modified` and `Expires` it keeps still mean 1976; one it brings is read as of its
    /// arrival; and one that reads the same either way is kept as sent.
    #[test]
    fn a_304_keeps_what_stored_rfc850_dates_meant() {
        let t = datetime!(2026-11-18 10:30:00 UTC);
        let later = t + Duration::seconds(2);
        let boundary = "Thursday, 18-Nov-76 10:30:01 GMT";
        let stored = Arc::new(entry_from_response(
            200,
            &headers(&[
                ("etag", "\"v1\""),
                ("last-modified", boundary),
                ("expires", boundary),
            ]),
            &HeaderMap::new(),
            Bytes::from_static(b"body"),
            false,
            t,
            t,
        ));
        let in_1976 = datetime!(1976-11-18 10:30:01 UTC);
        let updated = stored.updated_by_304(
            &headers(&[("etag", "\"v1\"")]),
            later,
            later,
            &HeaderMap::new(),
        );
        for name in [header::LAST_MODIFIED, header::EXPIRES] {
            assert_eq!(
                header_date(&updated.headers, name, updated.received_at),
                Some(in_1976)
            );
        }

        // Brought by the 304: read as of its arrival, where 2076 is in the window.
        let updated = stored.updated_by_304(
            &headers(&[
                ("etag", "\"v1\""),
                ("last-modified", "Wednesday, 18-Nov-76 10:30:01 GMT"),
            ]),
            later,
            later,
            &HeaderMap::new(),
        );
        assert_eq!(
            header_date(&updated.headers, header::LAST_MODIFIED, updated.received_at),
            Some(datetime!(2076-11-18 10:30:01 UTC))
        );

        // Not a date as of the stored response (1976 is no Wednesday), and one as of the 304:
        // the `Expires` stays expired, the `Last-Modified` stays as sent and gives no freshness.
        let invalid = "Wednesday, 18-Nov-76 10:30:01 GMT";
        let stored = Arc::new(entry_from_response(
            200,
            &headers(&[
                ("etag", "\"v1\""),
                ("last-modified", invalid),
                ("expires", invalid),
            ]),
            &HeaderMap::new(),
            Bytes::from_static(b"body"),
            false,
            t,
            t,
        ));
        assert_eq!(stored.freshness_lifetime(), Some(Duration::ZERO));
        let updated = stored.updated_by_304(
            &headers(&[("etag", "\"v1\"")]),
            later,
            later,
            &HeaderMap::new(),
        );
        assert_eq!(updated.headers[header::EXPIRES], "0");
        assert_eq!(updated.freshness_lifetime(), Some(Duration::ZERO));
        // An `Expires` the 304 names in `Connection` is not its own, so it replaces nothing.
        let hop = stored.updated_by_304(
            &headers(&[
                ("etag", "\"v1\""),
                ("connection", "expires"),
                ("expires", "Thursday, 18-Nov-76 10:30:01 GMT"),
            ]),
            later,
            later,
            &HeaderMap::new(),
        );
        assert_eq!(hop.headers[header::EXPIRES], "0");
        assert_eq!(updated.headers[header::LAST_MODIFIED], invalid);
        let mut no_expires = updated.clone();
        no_expires.headers.remove(header::EXPIRES);
        assert_eq!(no_expires.freshness_lifetime(), Some(Duration::ZERO));

        // Away from the boundary nothing is rewritten.
        let plain = entry(&[
            ("etag", "\"v1\""),
            ("last-modified", "Sunday, 06-Nov-94 08:49:37 GMT"),
        ]);
        let updated = plain.updated_by_304(
            &headers(&[("etag", "\"v1\"")]),
            at(100),
            at(100),
            &HeaderMap::new(),
        );
        assert_eq!(
            updated.headers[header::LAST_MODIFIED],
            "Sunday, 06-Nov-94 08:49:37 GMT"
        );
    }

    #[test]
    fn http_dates_format_as_imf_fixdate() {
        assert_eq!(
            format_http_date(datetime!(1994-11-06 08:49:37 UTC)).as_deref(),
            Some("Sun, 06 Nov 1994 08:49:37 GMT")
        );
        assert_eq!(
            format_http_date(datetime!(2026-01-02 03:04:05 +2)).as_deref(),
            Some("Fri, 02 Jan 2026 01:04:05 GMT")
        );
        // Past the last instant UTC can hold.
        assert_eq!(format_http_date(datetime!(9999-12-31 23:59:59 -1)), None);
    }

    #[test]
    fn cache_control_parsing_covers_the_shapes_servers_send() {
        let parsed = ResponseDirectives::parse(&headers(&[(
            "cache-control",
            "public, max-age=3600, must-revalidate, no-cache=\"set-cookie, x-thing\"",
        )]));
        assert!(parsed.public);
        assert_eq!(parsed.max_age, Some(3600));
        assert!(parsed.must_revalidate);
        // A qualified no-cache still means "revalidate" here: the field list is not honoured.
        assert!(parsed.no_cache);
        assert!(!parsed.no_store);

        // Directives split across field lines, and mixed case.
        let parsed = ResponseDirectives::parse(&headers(&[
            ("cache-control", "No-Store"),
            ("cache-control", "max-age=5"),
        ]));
        assert!(parsed.no_store);
        assert_eq!(parsed.max_age, Some(5));

        let asked = RequestDirectives::parse(&headers(&[(
            "cache-control",
            "no-cache, max-stale, min-fresh=30, only-if-cached",
        )]));
        assert!(asked.no_cache);
        assert_eq!(asked.max_stale, Some(None));
        assert_eq!(asked.min_fresh, Some(30));
        assert!(asked.only_if_cached);
    }

    #[test]
    fn the_key_ignores_the_fragment() {
        let a = CacheKey::new(
            &Method::GET,
            &Url::parse("https://example.com/a#one").unwrap(),
        );
        let b = CacheKey::new(
            &Method::GET,
            &Url::parse("https://example.com/a#two").unwrap(),
        );
        assert_eq!(a, b);
        let head = CacheKey::new(&Method::HEAD, &Url::parse("https://example.com/a").unwrap());
        assert_ne!(a, head);
    }

    /// Also for a path such as that of a `data:` URL: the spaces at its end are cut off with a
    /// fragment, so they are without one.
    #[test]
    fn a_key_is_the_same_with_and_without_a_fragment() {
        for path in ["x ", "x  ", "x"] {
            let mut url = Url::parse("data:x").unwrap();
            url.set_path(path);
            let mut with_fragment = url.clone();
            with_fragment.set_fragment(Some("top"));
            let key = CacheKey::new(&Method::GET, &url);
            assert_eq!(key, CacheKey::new(&Method::GET, &with_fragment), "{path:?}");
            assert_eq!(String::from(key.url).capacity(), "data:x".len(), "{path:?}");
        }
    }

    /// The budget counts a key by its length, so the cache must not hold more for it.
    #[test]
    fn a_key_does_not_hold_the_memory_of_a_fragment() {
        let long = "f".repeat(60_000);
        for (url, fragment) in [
            ("https://example.com/a", None),
            ("https://example.com/a", Some("")),
            ("https://example.com/a", Some("top")),
            ("https://example.com/a", Some(long.as_str())),
            ("https://user:pw@example.com/a?q", Some(long.as_str())),
        ] {
            let mut with_fragment = Url::parse(url).unwrap();
            with_fragment.set_fragment(fragment);
            let cache = InMemoryHttpCache::new();
            // Not cloned: a clone of a key has its own length.
            let key = || CacheKey::new(&Method::GET, &with_fragment).in_network_partition("site");
            assert_eq!(key().url.as_str(), url);
            cache.put(key(), entry(&[("cache-control", "max-age=60")]));
            cache.put(key().in_partition("jar"), entry(&[]));

            let pools = cache.contents.into_inner();
            for contents in [pools.http, pools.history] {
                assert_eq!(contents.keys.len(), 1);
                for key in contents.keys.into_keys().chain(contents.lru.into_values()) {
                    assert_eq!(key.partition.capacity(), key.partition.len());
                    assert_eq!(key.network_partition.capacity(), "site".len());
                    let held = String::from(key.url).capacity();
                    assert_eq!(
                        held,
                        url.len(),
                        "{} bytes of fragment",
                        fragment.map_or(0, str::len)
                    );
                }
            }
        }
    }

    #[test]
    fn the_in_memory_cache_stores_replaces_and_invalidates() {
        let cache = InMemoryHttpCache::new();
        assert!(cache.is_empty());
        assert!(cache.get(&key()).is_empty());

        cache.put(key(), entry(&[("cache-control", "max-age=60")]));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(&key()).len(), 1);

        // Same selecting headers: replaced, not appended.
        cache.put(key(), entry(&[("cache-control", "max-age=120")]));
        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache.get(&key())[0].freshness_lifetime(),
            Some(Duration::seconds(120))
        );

        // A different variant of the same URL lives beside it.
        cache.put(
            key(),
            entry_with_request(
                &[("cache-control", "max-age=60"), ("vary", "accept-language")],
                &[("accept-language", "nl")],
            ),
        );
        assert_eq!(cache.get(&key()).len(), 2);

        cache.invalidate(&key());
        assert!(cache.get(&key()).is_empty());
        assert!(cache.is_empty());
    }

    #[test]
    fn the_in_memory_cache_evicts_the_least_recently_used_entry() {
        let one = entry(&[("cache-control", "max-age=60")]);
        let keys: Vec<CacheKey> = ["a", "b", "c"]
            .iter()
            .map(|p| {
                CacheKey::new(
                    &Method::GET,
                    &Url::parse(&format!("https://example.com/{p}")).unwrap(),
                )
            })
            .collect();
        // Budget for two entries and a bit.
        let cache = InMemoryHttpCache::with_limits(charge(&keys[0], &one) * 2 + 8, 1024);

        cache.put(keys[0].clone(), one.clone());
        cache.put(keys[1].clone(), one.clone());
        assert_eq!(cache.len(), 2);

        // Touch the first so the second becomes the oldest.
        let _ = cache.get(&keys[0]);
        cache.put(keys[2].clone(), one.clone());

        assert_eq!(cache.len(), 2);
        assert!(!cache.get(&keys[0]).is_empty(), "recently used, kept");
        assert!(
            cache.get(&keys[1]).is_empty(),
            "least recently used, dropped"
        );
        assert!(!cache.get(&keys[2]).is_empty());
        assert!(cache.byte_len() <= charge(&keys[0], &one) * 2 + 8);
    }

    /// Tiny bodies under long URLs are charged for the URL, so they cannot pile up past the
    /// budget in real memory.
    #[test]
    fn the_key_counts_against_the_budget() {
        let cache = InMemoryHttpCache::with_limits(64 * 1024, 1024);
        let one = entry(&[("cache-control", "max-age=60")]);
        for i in 0..1000 {
            let url = format!("https://example.com/{}?{}", i, "x".repeat(8 * 1024));
            cache.put(
                CacheKey::new(&Method::GET, &Url::parse(&url).unwrap()),
                one.clone(),
            );
        }
        assert!(cache.len() <= 8, "{} entries", cache.len());
        assert!(cache.byte_len() <= 64 * 1024);
    }

    /// Each header is charged for the map's own bookkeeping, not just its bytes: 100 empty
    /// headers cost a `HeaderMap` over 13 KB.
    #[test]
    fn near_empty_headers_are_charged_for_the_map() {
        let names: Vec<(String, &str)> = (0..100).map(|i| (format!("x-{i}"), "")).collect();
        let fields: Vec<(&str, &str)> = names.iter().map(|(n, v)| (n.as_str(), *v)).collect();
        assert!(entry(&fields).size() >= 100 * HEADER_OVERHEAD);
    }

    /// A certificate chain can be far larger than the response that came with it.
    #[test]
    fn the_tls_record_is_charged() {
        let (cache, plain) = (InMemoryHttpCache::new(), InMemoryHttpCache::new());
        let key = CacheKey::new(&Method::GET, &Url::parse("https://example.com/").unwrap());
        let one = entry(&[("cache-control", "max-age=60")]);
        plain.put(key.clone(), one.clone());
        let mut with_record = CacheEntry::clone(&one);
        with_record.tls = Some(Arc::new(TlsRecord::new(
            vec![vec![0; 3000], vec![0; 2000]],
            "example.com",
            crate::net::tls::TlsVerdict::Trusted,
            OffsetDateTime::UNIX_EPOCH,
        )));
        cache.put(key, Arc::new(with_record));
        assert!(cache.byte_len() >= plain.byte_len() + 5000);
    }

    /// Each `Vary` name is charged for the element that holds it, also when the request had no
    /// such header.
    #[test]
    fn absent_vary_headers_are_charged_for_their_elements() {
        let mut varying = (*entry(&[("cache-control", "max-age=60")])).clone();
        let plain = charge(&key(), &varying);
        varying.vary = (0..1000).map(|i| (format!("x-{i}"), None)).collect();
        let held = varying.vary.capacity() * std::mem::size_of::<(String, Option<String>)>()
            + varying
                .vary
                .iter()
                .map(|(n, _)| n.capacity())
                .sum::<usize>();
        assert!(charge(&key(), &varying) - plain >= held);
    }

    /// An entry over the ceiling is refused, and the variant it would have replaced goes: it is
    /// older. Another variant and another partition stay.
    #[test]
    fn a_refused_entry_drops_the_variant_it_supersedes() {
        let cache = InMemoryHttpCache::with_limits(1024 * 1024, 4096);
        let fields = [("cache-control", "max-age=60"), ("vary", "accept-language")];
        let nl = entry_with_request(&fields, &[("accept-language", "nl")]);
        let en = entry_with_request(&fields, &[("accept-language", "en")]);
        cache.put(key(), nl.clone());
        cache.put(key(), en.clone());
        cache.put(key().in_partition("jar"), nl.clone());
        let mut large = (*nl).clone();
        large.body = Bytes::from(vec![0; 4096]);
        let large = Arc::new(large);
        cache.put(key(), large.clone());
        let left = cache.get(&key());
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].vary, en.vary);
        let jar = key().in_partition("jar");
        assert_eq!(cache.byte_len(), charge(&key(), &en) + charge(&jar, &nl));

        // The last variant takes the key with it.
        cache.put(jar.clone(), large);
        assert!(cache.get(&jar).is_empty());
        assert_eq!(cache.byte_len(), charge(&key(), &en));
        assert_eq!(cache.contents.lock().http.lru.len(), 1);
    }

    /// `put` returns whether the entry can be read back: not one that is refused, nor one that is
    /// evicted at once, alone or with the other variants of its key.
    #[test]
    fn put_returns_whether_the_entry_is_stored() {
        let http = entry(&[("cache-control", "max-age=60")]);
        let page = entry(&[]);
        let varying = |language: &str| {
            let fields = [("cache-control", "max-age=60"), ("vary", "accept-language")];
            entry_with_request(&fields, &[("accept-language", language)])
        };
        let (nl, en) = (varying("nl"), varying("en"));
        let one = charge(&key(), &nl);
        let limits = InMemoryHttpCache::with_limits;
        for (name, cache, puts) in [
            ("room", limits(8192, 4096), vec![(&http, true)]),
            (
                "replaced",
                limits(8192, 4096),
                vec![(&http, true), (&http, true)],
            ),
            (
                "over the ceiling",
                limits(8192, 300),
                vec![(&http, false), (&page, false)],
            ),
            ("over the budget", limits(300, 4096), vec![(&http, false)]),
            (
                "two variants",
                limits(2 * one, 4096),
                vec![(&nl, true), (&en, true)],
            ),
            (
                "two variants over the budget",
                limits(2 * one - 1, 4096),
                vec![(&nl, true), (&en, false), (&nl, true)],
            ),
            (
                "page",
                limits(8192, 4096).with_history_limit(4096),
                vec![(&page, true), (&http, true), (&page, true)],
            ),
            (
                "page over its budget",
                limits(8192, 4096).with_history_limit(300),
                vec![(&http, true), (&page, false)],
            ),
        ] {
            for (n, (entry, stored)) in puts.into_iter().enumerate() {
                let returned = cache.put(key(), entry.clone());
                assert_eq!(returned, stored, "{name}, put {n}");
                let there = cache.get(&key()).iter().any(|e| Arc::ptr_eq(e, entry));
                assert_eq!(there, stored, "{name}, put {n}");
            }
        }

        // Another key is evicted for it.
        let cache = limits(one + 8, 4096);
        assert!(cache.put(numbered(0), http.clone()));
        assert!(cache.put(numbered(1), http));
        assert_eq!(cache.len(), 1);
    }

    /// The per-entry ceiling covers the whole charge, so a tiny body under a long URL, or in a
    /// partition with a long name, is refused like a large body.
    #[test]
    fn the_per_entry_ceiling_counts_the_key() {
        let cache = InMemoryHttpCache::with_limits(1024 * 1024, 4096);
        let url = format!("https://example.com/?{}", "x".repeat(8 * 1024));
        let k = CacheKey::new(&Method::GET, &Url::parse(&url).unwrap());
        let long = "x".repeat(8 * 1024);
        for k in [
            k,
            key().in_partition(&long),
            key().in_network_partition(&long),
        ] {
            cache.put(k, entry(&[("cache-control", "max-age=60")]));
            assert!(cache.is_empty());
        }
        cache.put(key(), entry(&[("cache-control", "max-age=60")]));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn invalidate_and_replace_keep_the_accounting_straight() {
        let cache = InMemoryHttpCache::with_limits(1024 * 1024, 64 * 1024);
        let k = key();
        let one = entry(&[("cache-control", "max-age=60")]);
        cache.put(k.clone(), one.clone());
        let charged = cache.byte_len();
        assert_eq!(charged, charge(&k, &one));
        // replacing the same variant does not double count
        cache.put(k.clone(), one.clone());
        assert_eq!(cache.byte_len(), charged);
        cache.invalidate(&k);
        assert_eq!(cache.byte_len(), 0);
        assert!(cache.is_empty());
    }

    /// Partitions do not see each other's entries. An invalidation reaches those of every jar in
    /// one network partition.
    #[test]
    fn an_invalidation_reaches_every_jar_of_one_network_partition() {
        let cache = InMemoryHttpCache::new();
        let fresh = entry(&[("cache-control", "max-age=60")]);
        cache.put(key().in_partition("a"), fresh.clone());
        assert!(
            cache.get(&key()).is_empty(),
            "the shared partition does not see jar a's entry"
        );
        assert!(cache.get(&key().in_partition("b")).is_empty());
        let site = key().in_network_partition("a");
        assert!(cache.get(&site).is_empty(), "a site called as jar a");
        assert!(cache.get(&site.clone().in_partition("a")).is_empty());
        cache.put(key().in_partition("b"), fresh.clone());
        cache.put(key(), fresh.clone());
        cache.put(site.clone(), fresh.clone());
        cache.put(site.clone().in_partition("a"), fresh);
        // Pages kept for going back.
        cache.put(key().in_partition("c"), entry(&[]));
        cache.put(site.clone().in_partition("c"), entry(&[]));
        assert_eq!(cache.len(), 7);

        cache.invalidate(&key());
        assert_eq!(
            cache.len(),
            3,
            "every jar's copy goes, not those of the site"
        );
        for jar in ["", "a", "c"] {
            assert_eq!(cache.get(&site.clone().in_partition(jar)).len(), 1);
        }
        cache.invalidate(&site.in_partition("other"));
        assert!(cache.is_empty());
        assert_eq!(cache.byte_len(), 0);
    }

    #[test]
    fn an_entry_over_the_per_entry_ceiling_is_not_stored() {
        let cache = InMemoryHttpCache::with_limits(1024 * 1024, 8);
        cache.put(key(), entry(&[("cache-control", "max-age=60")]));
        assert!(cache.is_empty());
        assert_eq!(cache.byte_len(), 0);
    }

    fn numbered(i: usize) -> CacheKey {
        let url = Url::parse(&format!("https://example.com/{i:03}")).unwrap();
        CacheKey::new(&Method::GET, &url)
    }

    /// Pages kept for going back and entries HTTP can use each push out only their own kind.
    #[test]
    fn history_pages_and_http_entries_do_not_evict_each_other() {
        let http = entry(&[("cache-control", "max-age=60")]);
        let page = entry(&[]);
        let budget = charge(&numbered(0), &http) * 2 + 8;
        let cache = InMemoryHttpCache::with_limits(budget, 4096).with_history_limit(budget);
        let kept = |range: std::ops::Range<usize>| -> Vec<usize> {
            range
                .filter(|i| !cache.get(&numbered(*i)).is_empty())
                .collect()
        };
        cache.put(numbered(0), http.clone());
        for i in 100..110 {
            cache.put(numbered(i), page.clone());
        }
        assert_eq!(kept(0..200), [0, 108, 109]);
        for i in 1..10 {
            cache.put(numbered(i), http.clone());
        }
        assert_eq!(kept(0..200), [8, 9, 108, 109]);
        assert!(cache.byte_len() <= 2 * budget);
    }

    /// A page over the history budget on its own is refused, and pushes nothing out.
    #[test]
    fn a_page_over_the_history_budget_leaves_the_others() {
        let page = entry(&[]);
        let budget = charge(&numbered(0), &page) + 8;
        let cache = InMemoryHttpCache::with_limits(1024 * 1024, 64 * 1024);
        let cache = cache.with_history_limit(budget);
        cache.put(numbered(0), page.clone());
        let mut large = (*page).clone();
        large.body = Bytes::from(vec![0; budget]);
        cache.put(numbered(1), Arc::new(large));
        assert_eq!(cache.get(&numbered(0)).len(), 1);
        assert!(cache.get(&numbered(1)).is_empty());
    }

    /// A refused entry also drops the one it supersedes when that is of the other kind.
    #[test]
    fn a_refused_entry_drops_one_of_either_kind() {
        let http = entry(&[("cache-control", "max-age=60")]);
        let page = entry(&[]);
        for stored in [&http, &page] {
            for refused in [&http, &page] {
                let cache = InMemoryHttpCache::with_limits(1024 * 1024, 4096);
                let cache = cache.with_history_limit(2048);
                cache.put(key(), stored.clone());
                assert_eq!(cache.len(), 1);
                let mut large = (**refused).clone();
                large.body = Bytes::from(vec![0; 4096]);
                cache.put(key(), Arc::new(large));
                assert!(cache.is_empty());
                assert_eq!(cache.byte_len(), 0);
            }
        }
    }

    /// A lower limit for kept pages counts at once, not from the next page on.
    #[test]
    fn a_lower_history_limit_drops_the_oldest_pages() {
        let page = entry(&[]);
        let one = charge(&numbered(0), &page);
        let cache = InMemoryHttpCache::new();
        for i in 0..3 {
            cache.put(numbered(i), page.clone());
        }
        let cache = cache.with_history_limit(one * 2);
        assert_eq!(cache.byte_len(), one * 2);
        assert!(cache.get(&numbered(0)).is_empty());
        let cache = cache.with_history_limit(0);
        assert!(cache.is_empty());
        assert_eq!(cache.byte_len(), 0);
    }

    /// A kept page has no validator to ask with, so no request revalidates it and no `304`
    /// updates it.
    #[test]
    fn a_kept_page_is_never_revalidated() {
        let page = [entry(&[])];
        let none = HeaderMap::new();
        for mode in [CacheMode::Default, CacheMode::NoCache, CacheMode::Reload] {
            let decision = decide(&page, &none, false, mode, at(10));
            assert!(matches!(decision, CacheDecision::Send), "{mode:?}");
        }
        let back = decide(&page, &none, false, CacheMode::ForceCache, at(10));
        assert!(matches!(back, CacheDecision::Use(_)));
    }

    /// A URL's entry is replaced by the next one also when that is of the other kind, and both
    /// kinds are invalidated and cleared.
    #[test]
    fn an_entry_replaces_one_of_the_other_kind() {
        let http = entry(&[("cache-control", "max-age=60")]);
        let page = entry(&[]);
        let cache = InMemoryHttpCache::new();
        for next in [&page, &http, &page] {
            cache.put(key(), next.clone());
            assert_eq!(cache.len(), 1);
            assert_eq!(cache.byte_len(), charge(&key(), next));
            assert_eq!(
                cache.get(&key())[0].is_history_only(),
                next.is_history_only()
            );
        }
        // Another variant stays.
        let varying = entry_with_request(
            &[("cache-control", "max-age=60"), ("vary", "accept-language")],
            &[("accept-language", "nl")],
        );
        cache.put(key(), varying);
        assert_eq!(cache.get(&key()).len(), 2);
        cache.invalidate(&key());
        assert!(cache.is_empty());
        assert_eq!(cache.byte_len(), 0);

        cache.put(key(), page);
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.byte_len(), 0);
    }

    #[test]
    fn clear_empties_the_cache() {
        let cache = InMemoryHttpCache::new();
        cache.put(key(), entry(&[("cache-control", "max-age=60")]));
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.byte_len(), 0);
    }
}
