//! HTTP Strict Transport Security (RFC 6797).
//!
//! A site declares over HTTPS that it must only ever be reached over HTTPS; later `http://`
//! requests to it are rewritten before any connection is made.
//!
//! This module owns the protocol — header parsing, host matching, expiry, the URL rewrite. An
//! embedder owns only storage, via [`HstsStore`]. [`InMemoryHstsStore`] is the default, so HSTS
//! is enforced without any embedder code.
//!
//! The preload list is out of scope; only the dynamic, header-driven part is implemented.
//!
//! Native-only: on wasm32 the browser's fetch() applies its own HSTS, and CORS filtering hides the
//! `Strict-Transport-Security` response header from us anyway.

use crate::net::fetch_metadata::registrable_domain;
use http::{header, HeaderMap};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use time::{Duration, OffsetDateTime};
use url::{Host, Url};

/// Ceiling on `max-age`. The value is server-controlled and unbounded in the grammar, so this
/// keeps the conversion to an expiry instant total. A century is far beyond any real policy.
const MAX_AGE_CAP_SECS: u64 = 100 * 365 * 24 * 60 * 60;

/// Longest host that is looked up, and the longest a DNS name can be (RFC 1035 §2.3.4, as text and
/// without the final dot). A certificate names no longer one, so there is no entry for it.
const MAX_HOST_LEN: usize = 253;

/// A host's stored HSTS policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HstsEntry {
    /// When this policy stops applying. Derived from `max-age` at the time the header was seen.
    pub expires_at: OffsetDateTime,
    /// Whether the policy extends to subdomains. Gates inherited matches only: a host always
    /// matches its own entry regardless of this flag.
    pub include_subdomains: bool,
}

impl HstsEntry {
    /// Whether this entry has expired as of `now`.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        now >= self.expires_at
    }
}

/// Storage for HSTS policies, keyed by host. Implement to persist across restarts.
///
/// The contract is a plain map: `load` returns whatever `store` was last given for that key.
/// Hosts arrive normalised (lowercase, no trailing dot) and should be treated as opaque — the
/// crate handles `max-age`, subdomain matching, and expiry, and ignores entries past
/// `expires_at` even if `load` returns them.
///
/// `load` runs once per host label on every hop of every request, for the part of the host that fits
/// in a DNS name, so it must not block: keep an in-memory map and persist asynchronously.
pub trait HstsStore: Send + Sync {
    /// Return the entry stored for exactly `host`, if any.
    fn load(&self, host: &str) -> Option<HstsEntry>;
    /// Store `entry` under exactly `host`, replacing any existing entry.
    fn store(&self, host: &str, entry: HstsEntry);
    /// Remove any entry stored under exactly `host`.
    fn remove(&self, host: &str);
}

/// Most hosts an [`InMemoryHstsStore`] holds.
pub const MAX_HSTS_ENTRIES: usize = 4096;

/// Most hosts of one site (registrable domain) an [`InMemoryHstsStore`] holds.
pub const MAX_HSTS_ENTRIES_PER_SITE: usize = 256;

/// The default [`HstsStore`]: an in-memory map that does not survive a restart. Past
/// [`MAX_HSTS_ENTRIES`], expired entries are swept and then the one stored longest ago is
/// dropped. Not the one expiring soonest: `max-age` is the server's to choose, so a site could
/// push out real policies with hosts of its own that never expire. A site refreshes its entry
/// with every response that carries the header.
///
/// A site past [`MAX_HSTS_ENTRIES_PER_SITE`] drops its own oldest entry, so the hosts under one
/// wildcard certificate cannot push out the policies of other sites. The entry of the registrable
/// domain itself is kept: with `includeSubDomains` it covers all the others.
#[derive(Debug, Default)]
pub struct InMemoryHstsStore {
    // One lock for the whole map: making room and inserting have to be one step, or overlapping
    // stores take the map past its caps.
    policies: RwLock<Policies>,
}

#[derive(Debug, Default)]
struct Policies {
    entries: HashMap<String, StoredEntry>,
    clock: u64,
}

#[derive(Debug)]
struct StoredEntry {
    entry: HstsEntry,
    /// The clock value of the last `store`.
    stamp: u64,
    /// See [`site_of`].
    site: String,
}

/// The site `host` counts towards: its registrable domain, or the host itself when it has none (a
/// public suffix, a single label).
fn site_of(host: &str) -> &str {
    registrable_domain(host).unwrap_or(host)
}

impl InMemoryHstsStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of entries held, expired ones included.
    pub fn len(&self) -> usize {
        self.policies.read().entries.len()
    }

    /// Whether the store holds no entries.
    pub fn is_empty(&self) -> bool {
        self.policies.read().entries.is_empty()
    }
}

impl Policies {
    /// Whether `site` holds as many entries as it may.
    fn site_is_full(&self, site: &str) -> bool {
        self.entries.values().filter(|e| e.site == site).count() >= MAX_HSTS_ENTRIES_PER_SITE
    }

    /// Drops what has to go before a new host of `site` is stored.
    fn make_room(&mut self, site: &str) {
        if self.entries.len() < MAX_HSTS_ENTRIES && !self.site_is_full(site) {
            return;
        }
        let now = OffsetDateTime::now_utc();
        self.entries.retain(|_, e| !e.entry.is_expired(now));
        let site_is_full = self.site_is_full(site);
        if self.entries.len() < MAX_HSTS_ENTRIES && !site_is_full {
            return;
        }
        let oldest = self
            .entries
            .iter()
            .filter(|(host, e)| !site_is_full || (e.site == site && host.as_str() != site))
            .min_by_key(|(_, e)| e.stamp)
            .map(|(host, _)| host.clone());
        if let Some(host) = oldest {
            self.entries.remove(&host);
        }
    }
}

impl HstsStore for InMemoryHstsStore {
    fn load(&self, host: &str) -> Option<HstsEntry> {
        let policies = self.policies.read();
        policies.entries.get(host).map(|e| e.entry.clone())
    }

    fn store(&self, host: &str, entry: HstsEntry) {
        let site = site_of(host);
        let mut policies = self.policies.write();
        if !policies.entries.contains_key(host) {
            policies.make_room(site);
        }
        let stamp = policies.clock;
        policies.clock += 1;
        policies.entries.insert(
            host.to_string(),
            StoredEntry {
                entry,
                stamp,
                site: site.to_string(),
            },
        );
    }

    fn remove(&self, host: &str) {
        self.policies.write().entries.remove(host);
    }
}

/// A successfully parsed `Strict-Transport-Security` header value.
#[derive(Debug, PartialEq, Eq)]
struct StsDirectives {
    max_age: u64,
    include_subdomains: bool,
}

/// Strips the root label's trailing dot. `url` already lowercases domain hosts, but
/// `example.org.` and `example.org` must not occupy separate entries.
fn normalize_host(host: &str) -> &str {
    host.trim_end_matches('.')
}

/// The normalised domain host of `url`. IP literals yield `None`: HSTS applies to domain names
/// only (RFC 6797 §8.1).
fn domain_of(url: &Url) -> Option<&str> {
    match url.host() {
        Some(Host::Domain(d)) => Some(normalize_host(d)),
        _ => None,
    }
}

/// A `tchar` (RFC 9110 §5.6.2), what a `token` is made of.
fn is_tchar(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

/// The directives of a `Strict-Transport-Security` value, in order, each a name and the value
/// if it has one, by the grammar of §6.1:
///
/// ```text
/// [ directive ] *( ";" [ directive ] )
/// directive       = directive-name [ "=" directive-value ]
/// directive-name  = token
/// directive-value = token | quoted-string
/// ```
///
/// with optional whitespace around the separators. A quoted-string value comes unescaped, so a
/// `;` inside one does not end the directive. `None` when the value does not follow the
/// grammar: a name or value that is not a token, an unterminated quoted-string, or anything
/// but a `;` after a directive.
fn directives(value: &str) -> Option<Vec<(&str, Option<String>)>> {
    let mut out = Vec::new();
    let mut rest = value;
    let skip_ws = |s: &str| s.trim_start_matches([' ', '\t']).len();
    loop {
        rest = &rest[rest.len() - skip_ws(rest)..];
        if rest.is_empty() {
            return Some(out);
        }
        if let Some(after) = rest.strip_prefix(';') {
            // An empty directive, which the grammar permits (`;;`, a trailing `;`).
            rest = after;
            continue;
        }
        let name_len = rest.find(|c: char| !is_tchar(c)).unwrap_or(rest.len());
        if name_len == 0 {
            return None;
        }
        let name = &rest[..name_len];
        rest = &rest[name_len..];
        rest = &rest[rest.len() - skip_ws(rest)..];
        let mut directive_value = None;
        if let Some(after) = rest.strip_prefix('=') {
            rest = &after[after.len() - skip_ws(after)..];
            if let Some(quoted) = rest.strip_prefix('"') {
                let mut unescaped = String::new();
                let mut chars = quoted.char_indices();
                let end = loop {
                    match chars.next()? {
                        (i, '"') => break i,
                        (_, '\\') => unescaped.push(chars.next()?.1),
                        (_, c) => unescaped.push(c),
                    }
                };
                directive_value = Some(unescaped);
                rest = &quoted[end + 1..];
            } else {
                let len = rest.find(|c: char| !is_tchar(c)).unwrap_or(rest.len());
                if len == 0 {
                    return None;
                }
                directive_value = Some(rest[..len].to_string());
                rest = &rest[len..];
            }
            rest = &rest[rest.len() - skip_ws(rest)..];
        }
        out.push((name, directive_value));
        match rest.strip_prefix(';') {
            Some(after) => rest = after,
            None if rest.is_empty() => return Some(out),
            None => return None,
        }
    }
}

/// A `max-age` value: `delta-seconds`, digits only (§6.1.1), so not `+100` or `-1`, which
/// Rust's integer parsing would take. The grammar sets no bound, so a value past `u64` is the
/// largest one rather than a reason to ignore the header; [`record`] caps it anyway.
fn delta_seconds(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(value.parse::<u64>().unwrap_or(u64::MAX))
}

/// Parses a `Strict-Transport-Security` value, or `None` if it does not conform — §6.1 requires
/// a non-conforming header be ignored whole rather than salvaged in part. `max-age` is required;
/// any directive given twice, an unknown one too, invalidates the header (§6.1 item 2), as does
/// a value on the valueless `includeSubDomains` (§6.1.2); unknown directives are otherwise
/// ignored.
fn parse_sts(value: &str) -> Option<StsDirectives> {
    let mut max_age: Option<u64> = None;
    let mut include_subdomains = false;
    // A set: scanning a list per directive is quadratic in a header the server sizes.
    let mut seen: HashSet<String> = HashSet::new();

    for (name, val) in directives(value)? {
        if !seen.insert(name.to_ascii_lowercase()) {
            return None;
        }
        if name.eq_ignore_ascii_case("max-age") {
            max_age = Some(delta_seconds(&val?)?);
        } else if name.eq_ignore_ascii_case("includeSubDomains") {
            if val.is_some() {
                return None;
            }
            include_subdomains = true;
        }
    }

    Some(StsDirectives {
        max_age: max_age?,
        include_subdomains,
    })
}

/// Records any policy advertised by the hop at `url`.
///
/// Call for every hop, not just the final one: a `301 http://x → https://x` is the usual way a
/// site first arms HSTS.
///
/// Headers arriving over plaintext are ignored (§8.1) — honouring them would let an on-path
/// attacker pin a host persistently. A successful `https` response also implies a validated
/// chain, since the TLS stack rejects it otherwise.
pub(crate) fn record(store: &dyn HstsStore, url: &Url, headers: &HeaderMap, now: OffsetDateTime) {
    if url.scheme() != "https" {
        return;
    }
    let Some(host) = domain_of(url) else {
        return;
    };

    // §8.1: process only the first such header field.
    let Some(raw) = headers.get(header::STRICT_TRANSPORT_SECURITY) else {
        return;
    };
    let Ok(raw) = raw.to_str() else {
        return;
    };
    let Some(sts) = parse_sts(raw) else {
        return;
    };

    // §6.1.1: max-age=0 disarms, so delete rather than store an already-expired entry.
    if sts.max_age == 0 {
        store.remove(host);
        return;
    }

    let secs = sts.max_age.min(MAX_AGE_CAP_SECS) as i64;
    let Some(expires_at) = now.checked_add(Duration::seconds(secs)) else {
        return;
    };

    store.store(
        host,
        HstsEntry {
            expires_at,
            include_subdomains: sts.include_subdomains,
        },
    );
}

/// Whether `url` must be upgraded under the policies in `store`.
///
/// §8.2: a host is a Known HSTS Host given a congruent (exact) match, or *any* superdomain match
/// asserting `includeSubDomains`. So the flag gates inherited matches only — an exact match
/// ignores it — and a nearer non-matching entry does not shadow a permissive ancestor.
pub(crate) fn should_upgrade(store: &dyn HstsStore, url: &Url, now: OffsetDateTime) -> bool {
    if url.scheme() != "http" {
        return false;
    }
    match domain_of(url) {
        Some(host) => is_known_host(store, host, now),
        None => false,
    }
}

/// Whether `host` is a Known HSTS Host (§8.2): an exact entry, or an `includeSubDomains` entry
/// on a superdomain, either one unexpired.
///
/// A URL can have a host of any length, so only names up to [`MAX_HOST_LEN`] are looked up. Trying
/// each superdomain of a longer one would hold up the scheduler for as long as a page likes.
pub(crate) fn is_known_host(store: &dyn HstsStore, host: &str, now: OffsetDateTime) -> bool {
    let mut candidate = normalize_host(host);
    let mut is_exact = true;

    loop {
        let entry = (candidate.len() <= MAX_HOST_LEN).then(|| store.load(candidate));
        if let Some(entry) = entry.flatten() {
            if !entry.is_expired(now) && (is_exact || entry.include_subdomains) {
                return true;
            }
        }
        match candidate.split_once('.') {
            // Stop before the final label: a bare TLD cannot serve the header that would create
            // an entry there. A single-label host still matches its own entry above.
            Some((_, parent)) if parent.contains('.') => {
                candidate = parent;
                is_exact = false;
            }
            _ => return false,
        }
    }
}

/// Rewrites `http://` to `https://` per §8.3.
///
/// Only the scheme changes. An implicit port or an explicit `:80` becomes 443, but any other
/// explicit port is preserved (`http://x:8080/` → `https://x:8080/`) — HSTS upgrades the
/// transport, it does not redirect to 443. `url` normalises default ports away, so `set_scheme`
/// covers all three cases; pinned by `upgrade_follows_rfc_port_rules`.
pub(crate) fn upgrade(url: &Url) -> Url {
    let mut upgraded = url.clone();
    if upgraded.set_scheme("https").is_err() {
        return url.clone();
    }
    upgraded
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host of any length matches the entry of its superdomain, with no more lookups than the
    /// longest DNS name takes.
    #[test]
    fn a_long_host_takes_no_more_lookups_than_a_dns_name() {
        #[derive(Default)]
        struct Counting(InMemoryHstsStore, std::sync::atomic::AtomicUsize);
        impl HstsStore for Counting {
            fn load(&self, host: &str) -> Option<HstsEntry> {
                self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.0.load(host)
            }
            fn store(&self, host: &str, entry: HstsEntry) {
                self.0.store(host, entry);
            }
            fn remove(&self, host: &str) {
                self.0.remove(host);
            }
        }

        let now = OffsetDateTime::now_utc();
        let longest = format!("{}example.org", "a.".repeat(121));
        assert_eq!(longest.len(), MAX_HOST_LEN);
        let huge = format!("{}{longest}", "a.".repeat(50_000));
        // The host, the one with an entry, and whether that is for its subdomains too.
        for (host, known, subdomains, upgraded, lookups) in [
            (longest.clone(), "example.org", true, true, 122),
            (format!("{longest}."), "example.org", true, true, 122),
            (longest.clone(), &longest, false, true, 1),
            (format!("a{longest}"), "example.org", true, true, 121),
            (huge.clone(), "example.org", true, true, 122),
            (huge.clone(), &longest, true, true, 1),
            (huge.clone(), &longest, false, false, 122),
            (huge, "example.com", true, false, 122),
        ] {
            let store = Counting::default();
            let entry = HstsEntry {
                expires_at: now + Duration::days(1),
                include_subdomains: subdomains,
            };
            store.store(known, entry);
            let got = should_upgrade(&store, &url(&format!("http://{host}/")), now);
            let case = format!("{} bytes, {known} {subdomains}", host.len());
            assert_eq!((got, store.1.into_inner()), (upgraded, lookups), "{case}");
        }
    }

    #[test]
    fn the_hsts_store_is_bounded() {
        let store = InMemoryHstsStore::new();
        let now = OffsetDateTime::now_utc();
        let entry = |days: i64| HstsEntry {
            expires_at: now + Duration::days(days),
            include_subdomains: false,
        };
        store.store("expired.test", entry(-1));
        for i in 0..MAX_HSTS_ENTRIES - 1 {
            store.store(&format!("h{i}.test"), entry(2 + i as i64));
        }
        assert_eq!(store.len(), MAX_HSTS_ENTRIES);
        // full: the expired one is swept first
        store.store("new1.test", entry(1000));
        assert_eq!(store.len(), MAX_HSTS_ENTRIES);
        assert!(store.load("expired.test").is_none());
        // full again: the one stored longest ago goes
        store.store("new2.test", entry(1000));
        assert_eq!(store.len(), MAX_HSTS_ENTRIES);
        assert!(store.load("h0.test").is_none());
        assert!(store.load("new2.test").is_some());
    }

    /// A flood of far-future policies does not push out the ones stored after it, nor one
    /// refreshed since: eviction goes by when an entry was stored, not by its `max-age`.
    #[test]
    fn far_future_entries_do_not_push_out_newer_ones() {
        let store = InMemoryHstsStore::new();
        let now = OffsetDateTime::now_utc();
        let entry = |days: i64| HstsEntry {
            expires_at: now + Duration::days(days),
            include_subdomains: false,
        };
        store.store("bank.test", entry(365));
        for i in 0..MAX_HSTS_ENTRIES - 2 {
            store.store(&format!("evil{i}.test"), entry(36_500));
        }
        store.store("shop.test", entry(30));
        assert_eq!(store.len(), MAX_HSTS_ENTRIES);
        // bank.test is the oldest, but a visit refreshes it
        store.store("bank.test", entry(365));
        store.store("evil-next.test", entry(36_500));
        assert!(store.load("bank.test").is_some());
        assert!(store.load("shop.test").is_some());
        assert!(store.load("evil0.test").is_none());
    }

    /// The hosts under one registrable domain compete with each other, not with other sites.
    #[test]
    fn a_flood_from_one_site_leaves_other_sites_alone() {
        let store = InMemoryHstsStore::new();
        let now = OffsetDateTime::now_utc();
        let record_at = |host: &str, value: &str| {
            record(
                &store,
                &url(&format!("https://{host}/")),
                &headers_with(value),
                now,
            )
        };
        record_at("bank.test", "max-age=31536000; includeSubDomains");
        record_at("bob.github.io", "max-age=31536000");
        for i in 0..=MAX_HSTS_ENTRIES {
            record_at(&format!("h{i}.evil.test"), "max-age=60");
            // a private suffix: alice's hosts are not bob's site
            record_at(&format!("h{i}.alice.github.io"), "max-age=60");
        }
        assert!(should_upgrade(&store, &url("http://bank.test/login"), now));
        assert!(should_upgrade(&store, &url("http://bob.github.io/"), now));
        assert_eq!(store.len(), 2 + 2 * MAX_HSTS_ENTRIES_PER_SITE);
    }

    /// Responses are recorded from many tasks at once; the caps hold then too.
    #[test]
    fn a_flood_from_several_threads_stays_within_the_caps() {
        let store = InMemoryHstsStore::new();
        let entry = HstsEntry {
            expires_at: OffsetDateTime::now_utc() + Duration::days(365),
            include_subdomains: false,
        };
        store.store("bank.test", entry.clone());
        std::thread::scope(|s| {
            for t in 0..8 {
                let (store, entry) = (&store, &entry);
                s.spawn(move || {
                    for i in 0..1000 {
                        store.store(&format!("h{t}-{i}.evil.test"), entry.clone());
                    }
                });
            }
        });
        assert_eq!(store.len(), 1 + MAX_HSTS_ENTRIES_PER_SITE);
        store.store("shop.test", entry);
        assert!(store.load("bank.test").is_some());
    }

    /// A site past its cap loses its oldest hosts, but not the entry of the registrable domain,
    /// which may cover the rest. A host that is already stored takes no room.
    #[test]
    fn a_full_site_drops_its_oldest_host_but_not_its_own_entry() {
        let store = InMemoryHstsStore::new();
        let now = OffsetDateTime::now_utc();
        let entry = |days: i64| HstsEntry {
            expires_at: now + Duration::days(days),
            include_subdomains: true,
        };
        store.store("shop.test", entry(365));
        for i in 0..MAX_HSTS_ENTRIES_PER_SITE - 1 {
            store.store(&format!("h{i}.shop.test"), entry(365));
        }
        store.store("h0.shop.test", entry(365));
        assert_eq!(store.len(), MAX_HSTS_ENTRIES_PER_SITE);

        store.store("new.shop.test", entry(365));
        assert_eq!(store.len(), MAX_HSTS_ENTRIES_PER_SITE);
        assert!(store.load("h1.shop.test").is_none());
        for host in ["shop.test", "h0.shop.test", "h2.shop.test", "new.shop.test"] {
            assert!(store.load(host).is_some(), "{host}");
        }

        // an expired one goes first
        store.store("h5.shop.test", entry(-1));
        store.store("new2.shop.test", entry(365));
        assert!(store.load("h5.shop.test").is_none());
        assert!(store.load("h2.shop.test").is_some());
    }

    /// Names directly under a public suffix are sites of their own, and so is a host without a
    /// registrable domain: the cap does not add them up.
    #[test]
    fn hosts_of_different_sites_do_not_share_a_cap() {
        for (host, site) in [
            ("a.b.example.co.uk", "example.co.uk"),
            ("www.alice.github.io", "alice.github.io"),
            ("github.io", "github.io"),
            ("co.uk", "co.uk"),
            ("localhost", "localhost"),
        ] {
            assert_eq!(site_of(host), site, "{host}");
        }
        let store = InMemoryHstsStore::new();
        for i in 0..=MAX_HSTS_ENTRIES_PER_SITE {
            store.store(&format!("user{i}.github.io"), entry(false));
            store.store(&format!("intranet{i}"), entry(false));
        }
        assert_eq!(store.len(), 2 * (MAX_HSTS_ENTRIES_PER_SITE + 1));
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("valid fixed timestamp")
    }

    fn entry(include_subdomains: bool) -> HstsEntry {
        HstsEntry {
            expires_at: now() + Duration::days(365),
            include_subdomains,
        }
    }

    fn url(s: &str) -> Url {
        Url::parse(s).expect("test url must parse")
    }

    fn headers_with(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            value.parse().expect("test header value must parse"),
        );
        h
    }

    #[test]
    fn parse_accepts_max_age_alone() {
        assert_eq!(
            parse_sts("max-age=31536000"),
            Some(StsDirectives {
                max_age: 31_536_000,
                include_subdomains: false
            })
        );
    }

    #[test]
    fn parse_accepts_include_subdomains_and_is_case_insensitive() {
        assert_eq!(
            parse_sts("MAX-AGE=100; IncludeSubDomains"),
            Some(StsDirectives {
                max_age: 100,
                include_subdomains: true
            })
        );
    }

    #[test]
    fn parse_accepts_quoted_max_age() {
        assert_eq!(parse_sts(r#"max-age="600""#).map(|d| d.max_age), Some(600));
    }

    #[test]
    fn parse_ignores_unknown_directives() {
        assert_eq!(
            parse_sts("max-age=1; preload; someFutureThing=4"),
            Some(StsDirectives {
                max_age: 1,
                include_subdomains: false
            })
        );
    }

    #[test]
    fn parse_tolerates_whitespace_and_empty_directives() {
        assert_eq!(
            parse_sts("  max-age = 42 ;; includeSubDomains ; "),
            Some(StsDirectives {
                max_age: 42,
                include_subdomains: true
            })
        );
    }

    /// §6.1: a directive value is a token or a quoted-string. A `;` inside a quoted-string is
    /// part of the value, and a quoted-pair is the character it escapes. A name or value that
    /// is neither, or anything after a directive but a `;`, makes the header non-conforming,
    /// and it is ignored whole.
    #[test]
    fn parse_follows_the_grammar() {
        assert_eq!(
            parse_sts(r#"max-age=100; foo="a;max-age=1""#).map(|d| d.max_age),
            Some(100)
        );
        assert_eq!(parse_sts(r#"max-age="1\00""#).map(|d| d.max_age), Some(100));
        for value in [
            "max-age=100; @@@",
            "max-age=100; foo=bar baz",
            "max-age=100; foo=a,b",
            "max-age=100; fo o",
            r#"max-age=100; foo="open"#,
            "max-age=100; foo=",
        ] {
            assert_eq!(parse_sts(value), None, "{value}");
        }
    }

    /// §6.1 item 2: every directive appears once, case aside, unknown ones included; and
    /// §6.1.2: `includeSubDomains` takes no value. Either makes the header non-conforming.
    #[test]
    fn parse_rejects_a_repeated_directive_and_a_valued_include_subdomains() {
        for value in [
            "max-age=100; preload; preload",
            "max-age=100; preload; PRELOAD",
            "max-age=100; max-age=100",
            "max-age=100; includeSubDomains; includesubdomains",
            "max-age=100; includeSubDomains=yes",
            r#"max-age=100; includeSubDomains="""#,
        ] {
            assert_eq!(parse_sts(value), None, "{value}");
        }
    }

    /// §6.1.1: `max-age` is `delta-seconds`, digits only and unbounded. A sign makes it
    /// non-conforming; a value past `u64` is taken as the largest, and capped when recorded.
    #[test]
    fn max_age_is_digits_and_saturates() {
        assert_eq!(parse_sts("max-age=+100"), None);
        assert_eq!(parse_sts(r#"max-age="+100""#), None);
        assert_eq!(
            parse_sts("max-age=99999999999999999999999").map(|d| d.max_age),
            Some(u64::MAX)
        );
    }

    #[test]
    fn parse_rejects_missing_max_age() {
        assert_eq!(parse_sts("includeSubDomains"), None);
    }

    #[test]
    fn parse_rejects_valueless_or_non_numeric_max_age() {
        assert_eq!(parse_sts("max-age"), None);
        assert_eq!(parse_sts("max-age=soon"), None);
        assert_eq!(parse_sts("max-age=-1"), None);
    }

    #[test]
    fn parse_rejects_repeated_directives() {
        assert_eq!(parse_sts("max-age=1; max-age=2"), None);
        assert_eq!(
            parse_sts("max-age=1; includeSubDomains; includeSubDomains"),
            None
        );
        assert_eq!(parse_sts("max-age=1; Foo; fOO"), None);
    }

    /// A header of 100k distinct directives parses in linear time: the duplicate check used to
    /// scan every earlier name, about 6 s for this one in a release build.
    #[test]
    fn many_distinct_directives_parse_quickly() {
        let names: Vec<String> = (0..100_000).map(|i| format!("x{i}")).collect();
        let value = format!("max-age=1;{}", names.join(";"));
        let started = std::time::Instant::now();
        assert_eq!(parse_sts(&value).map(|d| d.max_age), Some(1));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn record_stores_policy_from_https_response() {
        let store = InMemoryHstsStore::new();
        record(
            &store,
            &url("https://example.org/x"),
            &headers_with("max-age=600; includeSubDomains"),
            now(),
        );
        let e = store.load("example.org").expect("entry must be stored");
        assert!(e.include_subdomains);
        assert_eq!(e.expires_at, now() + Duration::seconds(600));
    }

    #[test]
    fn record_ignores_header_over_plaintext() {
        let store = InMemoryHstsStore::new();
        record(
            &store,
            &url("http://example.org/x"),
            &headers_with("max-age=600"),
            now(),
        );
        assert!(store.is_empty());
    }

    #[test]
    fn record_ignores_ip_literal_hosts() {
        let store = InMemoryHstsStore::new();
        record(
            &store,
            &url("https://192.0.2.1/x"),
            &headers_with("max-age=600"),
            now(),
        );
        record(
            &store,
            &url("https://[2001:db8::1]/x"),
            &headers_with("max-age=600"),
            now(),
        );
        assert!(store.is_empty());
    }

    #[test]
    fn record_max_age_zero_removes_entry() {
        let store = InMemoryHstsStore::new();
        store.store("example.org", entry(false));
        record(
            &store,
            &url("https://example.org/"),
            &headers_with("max-age=0"),
            now(),
        );
        assert_eq!(store.load("example.org"), None);
    }

    #[test]
    fn record_ignores_malformed_header_leaving_existing_entry() {
        let store = InMemoryHstsStore::new();
        let existing = entry(true);
        store.store("example.org", existing.clone());
        record(
            &store,
            &url("https://example.org/"),
            &headers_with("max-age=1; max-age=2"),
            now(),
        );
        assert_eq!(store.load("example.org"), Some(existing));
    }

    #[test]
    fn record_caps_absurd_max_age_instead_of_overflowing() {
        let store = InMemoryHstsStore::new();
        record(
            &store,
            &url("https://example.org/"),
            &headers_with(&format!("max-age={}", u64::MAX)),
            now(),
        );
        let e = store.load("example.org").expect("entry must be stored");
        assert_eq!(
            e.expires_at,
            now() + Duration::seconds(MAX_AGE_CAP_SECS as i64)
        );
    }

    #[test]
    fn record_normalizes_trailing_dot_host() {
        let store = InMemoryHstsStore::new();
        record(
            &store,
            &url("https://example.org./"),
            &headers_with("max-age=600"),
            now(),
        );
        assert!(store.load("example.org").is_some());
    }

    #[test]
    fn record_without_header_stores_nothing() {
        let store = InMemoryHstsStore::new();
        record(
            &store,
            &url("https://example.org/"),
            &HeaderMap::new(),
            now(),
        );
        assert!(store.is_empty());
    }

    #[test]
    fn exact_match_upgrades_regardless_of_include_subdomains() {
        let store = InMemoryHstsStore::new();
        store.store("foo.example.org", entry(false));
        assert!(should_upgrade(
            &store,
            &url("http://foo.example.org/p"),
            now()
        ));
    }

    #[test]
    fn superdomain_match_requires_include_subdomains() {
        let store = InMemoryHstsStore::new();
        store.store("example.org", entry(false));
        assert!(!should_upgrade(
            &store,
            &url("http://foo.example.org/p"),
            now()
        ));

        let store = InMemoryHstsStore::new();
        store.store("example.org", entry(true));
        assert!(should_upgrade(
            &store,
            &url("http://foo.example.org/p"),
            now()
        ));
    }

    #[test]
    fn superdomain_match_walks_multiple_labels() {
        let store = InMemoryHstsStore::new();
        store.store("example.org", entry(true));
        assert!(should_upgrade(
            &store,
            &url("http://a.b.c.example.org/"),
            now()
        ));
    }

    #[test]
    fn non_inheriting_entry_does_not_shadow_permissive_ancestor() {
        // sub.example.org matches nothing here (not congruent, does not inherit), but example.org
        // still arms the host — the walk must not stop at the first entry it finds.
        let store = InMemoryHstsStore::new();
        store.store("sub.example.org", entry(false));
        store.store("example.org", entry(true));
        assert!(should_upgrade(
            &store,
            &url("http://deep.sub.example.org/"),
            now()
        ));
    }

    #[test]
    fn expired_entry_does_not_shadow_live_ancestor() {
        let store = InMemoryHstsStore::new();
        store.store(
            "sub.example.org",
            HstsEntry {
                expires_at: now() - Duration::seconds(1),
                include_subdomains: true,
            },
        );
        store.store("example.org", entry(true));
        assert!(should_upgrade(
            &store,
            &url("http://deep.sub.example.org/"),
            now()
        ));
    }

    #[test]
    fn expired_entry_does_not_upgrade() {
        let store = InMemoryHstsStore::new();
        store.store(
            "example.org",
            HstsEntry {
                expires_at: now() - Duration::seconds(1),
                include_subdomains: false,
            },
        );
        assert!(!should_upgrade(&store, &url("http://example.org/"), now()));
    }

    #[test]
    fn entry_expiring_exactly_now_does_not_upgrade() {
        let store = InMemoryHstsStore::new();
        store.store(
            "example.org",
            HstsEntry {
                expires_at: now(),
                include_subdomains: false,
            },
        );
        assert!(!should_upgrade(&store, &url("http://example.org/"), now()));
    }

    #[test]
    fn unrelated_host_does_not_upgrade() {
        let store = InMemoryHstsStore::new();
        store.store("example.org", entry(true));
        assert!(!should_upgrade(&store, &url("http://example.com/"), now()));
        // A string suffix is not a domain match.
        assert!(!should_upgrade(
            &store,
            &url("http://notexample.org/"),
            now()
        ));
    }

    #[test]
    fn single_label_host_matches_its_own_entry() {
        let store = InMemoryHstsStore::new();
        store.store("intranet", entry(false));
        assert!(should_upgrade(&store, &url("http://intranet/"), now()));
    }

    #[test]
    fn https_url_is_never_upgraded_again() {
        let store = InMemoryHstsStore::new();
        store.store("example.org", entry(true));
        assert!(!should_upgrade(&store, &url("https://example.org/"), now()));
    }

    #[test]
    fn ip_literal_never_upgrades() {
        let store = InMemoryHstsStore::new();
        store.store("192.0.2.1", entry(true));
        assert!(!should_upgrade(&store, &url("http://192.0.2.1/"), now()));
    }

    #[test]
    fn lookup_matches_trailing_dot_host() {
        let store = InMemoryHstsStore::new();
        store.store("example.org", entry(false));
        assert!(should_upgrade(&store, &url("http://example.org./"), now()));
    }

    #[test]
    fn upgrade_follows_rfc_port_rules() {
        // Pins `url`'s default-port normalisation, which is what makes a bare set_scheme correct.
        assert_eq!(upgrade(&url("http://x/p")).as_str(), "https://x/p");
        assert_eq!(upgrade(&url("http://x:80/p")).as_str(), "https://x/p");
        assert_eq!(
            upgrade(&url("http://x:8080/p")).as_str(),
            "https://x:8080/p"
        );
    }

    #[test]
    fn upgrade_preserves_everything_but_the_scheme() {
        assert_eq!(
            upgrade(&url("http://u:pw@x.org/a/b?q=1&r=2#frag")).as_str(),
            "https://u:pw@x.org/a/b?q=1&r=2#frag"
        );
    }
}
