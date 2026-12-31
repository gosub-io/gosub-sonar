//! The native-only half of CORS: the *CORS check*, preflight validation and the preflight
//! cache. On wasm32 the browser's `fetch()` enforces CORS itself, so none of this is built.

use super::{is_cors_safelisted_method, parse_token_list, CorsError};
use http::header::{self, HeaderMap};
use http::Method;
use std::collections::BTreeSet;
use std::time::Duration;
use time::OffsetDateTime;
use url::Url;

/// The `Origin` serialization used in CORS comparisons: the ASCII serialization of the origin,
/// or the literal `null` once the redirect chain has tainted it (an opaque origin also
/// serializes as `null`).
pub(crate) fn serialize_origin(origin: &url::Origin, tainted: bool) -> String {
    if tainted {
        "null".to_string()
    } else {
        origin.ascii_serialization()
    }
}

/// The *CORS check* ([Fetch] §4.10.3), run against every response — including each redirect
/// hop's — once the request has left its origin in `cors` mode.
///
/// `credentials_include` is the request's credentials **mode**, not whether cookies were
/// actually attached on this hop: the spec keys the wildcard and allow-credentials rules on the
/// mode alone.
///
/// [Fetch]: https://fetch.spec.whatwg.org/#concept-cors-check
pub(crate) fn cors_check(
    origin: &url::Origin,
    tainted: bool,
    credentials_include: bool,
    response: &HeaderMap,
) -> Result<(), CorsError> {
    let mut values = response.get_all(header::ACCESS_CONTROL_ALLOW_ORIGIN).iter();
    let Some(allow) = values.next() else {
        return Err(CorsError::MissingAllowOrigin);
    };
    // A duplicated header would compare as the joined list, which can never match an origin.
    if values.next().is_some() {
        return Err(CorsError::OriginMismatch);
    }
    if allow.as_bytes() == b"*" {
        return if credentials_include {
            Err(CorsError::WildcardWithCredentials)
        } else {
            Ok(())
        };
    }
    if allow.as_bytes() != serialize_origin(origin, tainted).as_bytes() {
        return Err(CorsError::OriginMismatch);
    }
    if !credentials_include {
        return Ok(());
    }
    // Fetch gets the header as one combined value, so a duplicate reads `true, true`, which is
    // not `true`: only a single line saying exactly `true` grants credentials.
    let mut values = response
        .get_all(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
        .iter();
    match (values.next(), values.next()) {
        (Some(v), None) if v.as_bytes() == b"true" => Ok(()),
        _ => Err(CorsError::CredentialsNotAllowed),
    }
}

/// What a preflight response allowed, plus for how long it may be cached.
///
/// Produced by validating a preflight response; consulted (directly, or later out of a
/// [`CorsPreflightCache`]) via [`permits`](Self::permits).
#[derive(Debug, Clone)]
pub struct PreflightAllows {
    methods: BTreeSet<String>,
    methods_wildcard: bool,
    headers: BTreeSet<String>,
    headers_wildcard: bool,
    /// How long this entry may be cached: `Access-Control-Max-Age`, defaulted and capped.
    pub max_age: Duration,
}

/// `Access-Control-Max-Age` when the server sends none ([Fetch] §4.9: 5 seconds).
///
/// [Fetch]: https://fetch.spec.whatwg.org/
pub const DEFAULT_PREFLIGHT_MAX_AGE: Duration = Duration::from_secs(5);

/// Upper bound on `Access-Control-Max-Age`, matching Chromium's two-hour cap, so a
/// misconfigured server cannot pin a stale grant for days.
pub const MAX_PREFLIGHT_MAX_AGE: Duration = Duration::from_secs(2 * 60 * 60);

impl PreflightAllows {
    /// Whether these grants cover a request: its method and every one of its non-safelisted
    /// header names ([Fetch] §4.9 steps 7.5–7.7). The `*` wildcard only counts for a
    /// credential-less request, and `Authorization` must always be listed explicitly.
    ///
    /// [Fetch]: https://fetch.spec.whatwg.org/
    pub fn permits(
        &self,
        method: &Method,
        unsafe_header_names: &[String],
        credentials_include: bool,
    ) -> Result<(), CorsError> {
        let allowed = self.methods.contains(method.as_str())
            || (self.methods_wildcard && !credentials_include)
            || is_cors_safelisted_method(method);
        if !allowed {
            return Err(CorsError::PreflightMethodRejected);
        }
        for name in unsafe_header_names {
            let listed = self.headers.contains(name);
            let wildcard_ok =
                self.headers_wildcard && !credentials_include && name != "authorization";
            if !listed && !wildcard_ok {
                return Err(CorsError::PreflightHeaderRejected);
            }
        }
        Ok(())
    }

    /// The part of these grants worth caching: each list cut to [`MAX_CACHED_LIST_BYTES`], the
    /// names this request asked for first. Fetch caches every listed name but lets a cache drop
    /// entries early ([Fetch] §4.9), so a name cut here costs another preflight.
    /// `unsafe_header_names` is sorted, as `unsafe_request_header_names` returns it.
    ///
    /// [Fetch]: https://fetch.spec.whatwg.org/#concept-cache
    pub(crate) fn for_cache(mut self, method: &Method, unsafe_header_names: &[String]) -> Self {
        self.methods = cut_list(self.methods, |m| m == method.as_str());
        self.headers = cut_list(self.headers, |h| {
            unsafe_header_names
                .binary_search_by(|n| n.as_str().cmp(h))
                .is_ok()
        });
        self
    }
}

/// Budget for one list of a cached grant, spent on each name and the `String` it is in.
/// Room for some 200 names of ordinary length.
const MAX_CACHED_LIST_BYTES: usize = 8 * 1024;

/// `names` up to [`MAX_CACHED_LIST_BYTES`], those that were `asked` for first.
fn cut_list(names: BTreeSet<String>, asked: impl Fn(&str) -> bool) -> BTreeSet<String> {
    let mut left = MAX_CACHED_LIST_BYTES;
    let (first, rest): (Vec<_>, Vec<_>) = names.into_iter().partition(|name| asked(name));
    first
        .into_iter()
        .chain(rest)
        .filter(|name| {
            let after = left.checked_sub(name.len() + size_of::<String>());
            left = after.unwrap_or(left);
            after.is_some()
        })
        .collect()
}

/// Longest URL, partition, network partition or origin a grant is cached for. A page picks its
/// URLs, and often its partitions too: an embedder may name a jar after the document.
const MAX_CACHED_KEY_PART_BYTES: usize = 8 * 1024;

/// Validate a preflight response ([Fetch] §4.9 steps 6–7): ok status, the CORS check, then the
/// allow lists. The caller still has to test the actual request against the result with
/// [`PreflightAllows::permits`].
pub(crate) fn validate_preflight_response(
    status: u16,
    response: &HeaderMap,
    origin: &url::Origin,
    tainted: bool,
    credentials_include: bool,
) -> Result<PreflightAllows, CorsError> {
    if !(200..300).contains(&status) {
        return Err(CorsError::PreflightStatus);
    }
    cors_check(origin, tainted, credentials_include, response)?;
    let (methods, methods_wildcard) =
        parse_token_list(response, header::ACCESS_CONTROL_ALLOW_METHODS, false)?;
    let (headers, headers_wildcard) =
        parse_token_list(response, header::ACCESS_CONTROL_ALLOW_HEADERS, true)?;
    let max_age = preflight_max_age(response).min(MAX_PREFLIGHT_MAX_AGE);
    Ok(PreflightAllows {
        methods,
        methods_wildcard,
        headers,
        headers_wildcard,
        max_age,
    })
}

/// The `Access-Control-Max-Age` of a preflight response ([Fetch] §4.8 step 7.8): one value of
/// ASCII digits (`delta-seconds`). A duplicated header, a sign, a fraction or anything else is
/// a failure and gives the default of five seconds. A number too large to hold saturates.
fn preflight_max_age(response: &HeaderMap) -> Duration {
    let mut values = response.get_all(header::ACCESS_CONTROL_MAX_AGE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return DEFAULT_PREFLIGHT_MAX_AGE;
    };
    let digits = value.as_bytes().trim_ascii();
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return DEFAULT_PREFLIGHT_MAX_AGE;
    }
    let seconds = std::str::from_utf8(digits)
        .ok()
        .and_then(|d| d.parse::<u64>().ok())
        .unwrap_or(u64::MAX);
    Duration::from_secs(seconds)
}

/// The request headers a preflight `OPTIONS` carries ([Fetch] §4.9 steps 1–2). The fetcher
/// adds `Origin` and the `Sec-Fetch-*` set on top through its normal per-hop machinery.
pub(crate) fn preflight_request_headers(
    method: &Method,
    unsafe_header_names: &[String],
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, http::HeaderValue::from_static("*/*"));
    if let Ok(v) = method.as_str().parse() {
        headers.insert(header::ACCESS_CONTROL_REQUEST_METHOD, v);
    }
    if !unsafe_header_names.is_empty() {
        if let Ok(v) = unsafe_header_names.join(",").parse() {
            headers.insert(header::ACCESS_CONTROL_REQUEST_HEADERS, v);
        }
    }
    headers
}

/// What a preflight grant is cached under. Make one with [`new`](Self::new),
/// [`in_partition`](Self::in_partition) and [`in_network_partition`](Self::in_network_partition).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PreflightKey {
    /// The cookie jar of the request, as
    /// [`FetcherContext::cookie_jar_key`](crate::net::fetcher_context::FetcherContext::cookie_jar_key)
    /// names it. A request without credentials has its jar here too: a preflight that is not sent
    /// tells the server that this browser asked before, whatever jar it uses now.
    /// Unlike [`CacheKey::partition`](crate::net::cache::CacheKey::partition) it says nothing
    /// about `Authorization`: a grant is for the header's name, not its value.
    pub partition: String,
    /// The network partition of the hop, as
    /// [`FetcherContext::network_partition`](crate::net::fetcher_context::FetcherContext::network_partition)
    /// names it: the network partition key of [Fetch], empty by default.
    ///
    /// [Fetch]: https://fetch.spec.whatwg.org/#network-partition-keys
    pub network_partition: String,
    /// The serialized origin of the request; `null` for an opaque one.
    pub origin: String,
    /// The URL of the request, without its fragment.
    pub url: Url,
    /// Whether the request's credentials mode is `include`.
    pub credentials: bool,
}

impl PreflightKey {
    /// Key in the empty partition and network partition, dropping the URL's fragment.
    pub fn new(origin: &str, url: &Url, credentials: bool) -> Self {
        let mut url = url.clone();
        if url.fragment().is_some() {
            url.set_fragment(None);
            // Cloned again, as the first clone keeps the memory the fragment took.
            url = url.clone();
        }
        Self {
            partition: String::new(),
            network_partition: String::new(),
            origin: origin.to_string(),
            url,
            credentials,
        }
    }

    /// The same key in `partition`: for a request of that jar.
    pub fn in_partition(mut self, partition: &str) -> Self {
        self.partition = partition.to_string();
        self
    }

    /// The same key in the network partition `name`.
    pub fn in_network_partition(mut self, name: &str) -> Self {
        self.network_partition = name.to_string();
        self
    }

    /// Whether a grant for this key is cached. One for a longer key is asked for every time.
    pub(crate) fn is_cacheable(&self) -> bool {
        [
            self.url.as_str(),
            &self.partition,
            &self.network_partition,
            &self.origin,
        ]
        .iter()
        .all(|part| part.len() <= MAX_CACHED_KEY_PART_BYTES)
    }
}

/// Cache of preflight grants, one per [`PreflightKey`] — the [Fetch] §4.9.1 *CORS-preflight
/// cache*, collapsed to one entry per key like browsers do.
///
/// The crate owns the protocol (validation, `Access-Control-Max-Age`, expiry); an
/// implementation only has to behave like a map. The default is [`InMemoryPreflightCache`];
/// supply your own to share or inspect grants, or set the config field to `None` to preflight
/// every time.
///
/// [Fetch]: https://fetch.spec.whatwg.org/
pub trait CorsPreflightCache: Send + Sync {
    /// Look up an unexpired grant. `now` is the fetcher's clock; return `None` for entries
    /// that have expired.
    fn get(&self, key: &PreflightKey, now: OffsetDateTime) -> Option<PreflightAllows>;

    /// Store a grant. `allows.max_age` is already defaulted and capped, and its lists are
    /// already cut to a bounded size; the entry expires at
    /// `now + allows.max_age`, replacing any previous entry for the key. Not called for a key
    /// with a URL, partition, network partition or origin over 8 KiB.
    fn put(&self, key: PreflightKey, allows: PreflightAllows, now: OffsetDateTime);

    /// Drop the grants for `key`, both with and without credentials whatever
    /// [`key.credentials`](PreflightKey::credentials) says ([Fetch] §4.9, "clear cache
    /// entries"). Those of another partition or network partition stay. Called when a request that
    /// relied on a grant ended in a network error, so the server is asked again next time rather
    /// than trusted for up to the grant's `max-age` after it may have changed its mind. The default
    /// does nothing, for a cache that cannot remove entries.
    ///
    /// [Fetch]: https://fetch.spec.whatwg.org/#concept-cache-clear
    fn clear(&self, _key: &PreflightKey) {}
}

/// In-process [`CorsPreflightCache`] with no persistence; expired entries are pruned on
/// insertion, and past [`MAX_PREFLIGHT_ENTRIES`] the grant expiring soonest is dropped.
#[derive(Default)]
pub struct InMemoryPreflightCache {
    entries: parking_lot::RwLock<std::collections::HashMap<PreflightKey, PreflightEntry>>,
}

/// Most grants an [`InMemoryPreflightCache`] holds.
pub const MAX_PREFLIGHT_ENTRIES: usize = 1024;

/// A grant and the instant it expires.
type PreflightEntry = (PreflightAllows, OffsetDateTime);

impl InMemoryPreflightCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }
}

impl CorsPreflightCache for InMemoryPreflightCache {
    fn get(&self, key: &PreflightKey, now: OffsetDateTime) -> Option<PreflightAllows> {
        let entries = self.entries.read();
        let (allows, expires) = entries.get(key)?;
        (*expires > now).then(|| allows.clone())
    }

    fn put(&self, key: PreflightKey, allows: PreflightAllows, now: OffsetDateTime) {
        // `max_age` is capped at MAX_PREFLIGHT_MAX_AGE, so the conversion cannot overflow;
        // zero (an already-expired entry) is the safe direction if that ever changes. A `now`
        // so late that the expiry is past what `OffsetDateTime` holds stores nothing, and drops
        // the grant it would have replaced: the server's answer is no longer that one.
        let max_age = time::Duration::try_from(allows.max_age).unwrap_or(time::Duration::ZERO);
        let mut entries = self.entries.write();
        let Some(expires) = now.checked_add(max_age) else {
            entries.remove(&key);
            return;
        };
        entries.retain(|_, (_, exp)| *exp > now);
        if entries.len() >= MAX_PREFLIGHT_ENTRIES && !entries.contains_key(&key) {
            if let Some(soonest) = entries
                .iter()
                .min_by_key(|(_, (_, exp))| *exp)
                .map(|(k, _)| k.clone())
            {
                entries.remove(&soonest);
            }
        }
        entries.insert(key, (allows, expires));
    }

    fn clear(&self, key: &PreflightKey) {
        let mut key = key.clone();
        let mut entries = self.entries.write();
        for credentials in [false, true] {
            key.credentials = credentials;
            entries.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name listed again, on the same line, on another one or in another case, is kept once.
    #[test]
    fn a_repeated_name_is_stored_once() {
        let mut response = HeaderMap::new();
        for (name, value) in [
            ("access-control-allow-origin", "*"),
            ("access-control-allow-methods", "PUT, PUT"),
            ("access-control-allow-methods", "PUT"),
            ("access-control-allow-headers", "x-a, x-a, X-A"),
            ("access-control-allow-headers", "x-a, x-b"),
        ] {
            response.append(name, value.parse().unwrap());
        }
        let origin = Url::parse("https://a.test").unwrap().origin();
        let allows = validate_preflight_response(200, &response, &origin, false, false).unwrap();
        assert_eq!(allows.methods.len(), 1);
        assert_eq!(allows.headers.len(), 2);
    }

    #[test]
    fn the_preflight_cache_is_bounded() {
        let cache = InMemoryPreflightCache::new();
        let now = OffsetDateTime::now_utc();
        let allows = |secs: u64| PreflightAllows {
            methods: BTreeSet::new(),
            methods_wildcard: false,
            headers: BTreeSet::new(),
            headers_wildcard: false,
            max_age: Duration::from_secs(secs),
        };
        for i in 0..MAX_PREFLIGHT_ENTRIES {
            let url = Url::parse(&format!("https://api.test/{i}")).unwrap();
            // entry 0 expires soonest
            cache.put(
                PreflightKey::new("https://a.test", &url, false),
                allows(100 + i as u64),
                now,
            );
        }
        let extra = Url::parse("https://api.test/extra").unwrap();
        cache.put(
            PreflightKey::new("https://a.test", &extra, false),
            allows(1000),
            now,
        );
        assert_eq!(cache.entries.read().len(), MAX_PREFLIGHT_ENTRIES);
        let first = Url::parse("https://api.test/0").unwrap();
        assert!(cache
            .get(&PreflightKey::new("https://a.test", &first, false), now)
            .is_none());
        assert!(cache
            .get(&PreflightKey::new("https://a.test", &extra, false), now)
            .is_some());
    }

    /// An expiry past the last instant `OffsetDateTime` holds is not cached, and does not panic.
    #[test]
    fn a_grant_expiring_out_of_range_is_not_cached() {
        let cache = InMemoryPreflightCache::new();
        let now = time::macros::datetime!(9999-12-31 23:59:50 UTC);
        let allows = |secs: u64| PreflightAllows {
            methods: BTreeSet::new(),
            methods_wildcard: false,
            headers: BTreeSet::new(),
            headers_wildcard: false,
            max_age: Duration::from_secs(secs),
        };
        let url = Url::parse("https://api.test/").unwrap();
        let other = Url::parse("https://api.test/other").unwrap();
        // Live grants for the same key and for another URL, expiring at 23:59:55.
        let earlier = now - time::Duration::seconds(10);
        cache.put(
            PreflightKey::new("https://a.test", &url, false),
            allows(15),
            earlier,
        );
        cache.put(
            PreflightKey::new("https://a.test", &other, false),
            allows(15),
            earlier,
        );
        assert!(cache
            .get(&PreflightKey::new("https://a.test", &url, false), now)
            .is_some());

        // Ten seconds from now is past the end of year 9999.
        cache.put(
            PreflightKey::new("https://a.test", &url, false),
            allows(10),
            now,
        );
        assert!(cache
            .get(&PreflightKey::new("https://a.test", &url, false), now)
            .is_none());
        assert!(cache
            .get(&PreflightKey::new("https://a.test", &other, false), now)
            .is_some());
    }

    /// Fetch §4.9, clear cache entries: both grants for the origin and URL go, with and without
    /// credentials; others stay.
    #[test]
    fn clear_drops_the_grants_for_one_origin_and_url() {
        let cache = InMemoryPreflightCache::new();
        let now = OffsetDateTime::now_utc();
        let allows = PreflightAllows {
            methods: BTreeSet::new(),
            methods_wildcard: false,
            headers: BTreeSet::new(),
            headers_wildcard: false,
            max_age: Duration::from_secs(600),
        };
        let url = Url::parse("https://api.test/x").unwrap();
        let other = Url::parse("https://api.test/y").unwrap();
        for credentials in [false, true] {
            cache.put(
                PreflightKey::new("https://a.test", &url, credentials),
                allows.clone(),
                now,
            );
        }
        cache.put(
            PreflightKey::new("https://a.test", &other, false),
            allows.clone(),
            now,
        );
        cache.put(
            PreflightKey::new("https://b.test", &url, false),
            allows,
            now,
        );

        cache.clear(&PreflightKey::new("https://a.test", &url, false));
        assert!(cache
            .get(&PreflightKey::new("https://a.test", &url, false), now)
            .is_none());
        assert!(cache
            .get(&PreflightKey::new("https://a.test", &url, true), now)
            .is_none());
        assert!(cache
            .get(&PreflightKey::new("https://a.test", &other, false), now)
            .is_some());
        assert!(cache
            .get(&PreflightKey::new("https://b.test", &url, false), now)
            .is_some());
    }

    /// Two jars, or two network partitions, do not see each other's grants, and clearing one's
    /// leaves the other's.
    #[test]
    fn a_grant_belongs_to_one_partition() {
        let cache = InMemoryPreflightCache::new();
        let now = OffsetDateTime::now_utc();
        let allows = PreflightAllows {
            methods: BTreeSet::new(),
            methods_wildcard: false,
            headers: BTreeSet::new(),
            headers_wildcard: false,
            max_age: Duration::from_secs(600),
        };
        let url = Url::parse("https://api.test/x").unwrap();
        let new = || PreflightKey::new("https://a.test", &url, false);
        for (a, b) in [
            (new().in_partition("a"), new().in_partition("b")),
            (
                new().in_network_partition("a"),
                new().in_network_partition("b"),
            ),
            (new().in_partition("c"), new().in_network_partition("c")),
        ] {
            cache.put(a.clone(), allows.clone(), now);
            assert!(cache.get(&a, now).is_some());
            assert!(cache.get(&b, now).is_none());
            assert!(cache.get(&new(), now).is_none());

            cache.put(b.clone(), allows.clone(), now);
            cache.clear(&a);
            assert!(cache.get(&a, now).is_none());
            assert!(cache.get(&b, now).is_some());
        }
    }

    /// A fragment has no limit, so a key that only cut it off would still hold its bytes.
    #[test]
    fn a_key_does_not_hold_the_memory_of_a_fragment() {
        let url = Url::parse(&format!("https://api.test/x#{}", "f".repeat(100_000))).unwrap();
        let key = PreflightKey::new("https://a.test", &url, false);
        assert_eq!(key.url.as_str(), "https://api.test/x");
        assert!(key.is_cacheable());
        assert!(String::from(key.url).capacity() < 1000);
    }

    #[test]
    fn a_key_with_a_part_over_the_limit_is_not_cacheable() {
        let cacheable = |url: usize, partition: usize, network: usize, origin: usize| {
            let base = "https://api.test/";
            let url = Url::parse(&format!("{base}{}", "u".repeat(url - base.len()))).unwrap();
            PreflightKey::new(&"o".repeat(origin), &url, false)
                .in_partition(&"p".repeat(partition))
                .in_network_partition(&"n".repeat(network))
                .is_cacheable()
        };
        const MAX: usize = MAX_CACHED_KEY_PART_BYTES;
        assert!(cacheable(MAX, MAX, MAX, MAX));
        assert!(!cacheable(MAX + 1, 0, 0, 0));
        assert!(!cacheable(100, MAX + 1, 0, 0));
        assert!(!cacheable(100, 0, MAX + 1, 0));
        assert!(!cacheable(100, 0, 0, MAX + 1));
    }
}
