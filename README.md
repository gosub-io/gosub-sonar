# gosub-sonar

[![Crates.io](https://img.shields.io/crates/v/gosub-sonar.svg)](https://crates.io/crates/gosub-sonar)
[![Documentation](https://docs.rs/gosub-sonar/badge.svg)](https://docs.rs/gosub-sonar)
[![CI](https://github.com/gosub-io/gosub-sonar/actions/workflows/ci.yml/badge.svg)](https://github.com/gosub-io/gosub-sonar/actions/workflows/ci.yml)
[![Security audit](https://github.com/gosub-io/gosub-sonar/actions/workflows/security.yml/badge.svg)](https://github.com/gosub-io/gosub-sonar/actions/workflows/security.yml)
[![MSRV](https://img.shields.io/crates/msrv/gosub-sonar.svg)](https://github.com/gosub-io/gosub-sonar/blob/main/Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/gosub-io/gosub-sonar/blob/main/LICENSE)

Browser-agnostic priority-scheduled HTTP/HTTPS fetching library.

## Overview

gosub-sonar provides two fetching APIs:

- **`simple_get`** — one-shot GET for tools and scripts that just need bytes.
- **`Fetcher`** — full priority scheduler with request coalescing, per-origin concurrency limits, and fan-out to multiple subscribers.

The library has no dependency on any browser engine and can be used standalone.

## Features

- Scheduling: four priority lanes, global and per-origin connection limits (h1/h2 aware),
  coalescing of identical in-flight requests with fan-out to all subscribers, per-subscriber
  cancellation.
- Connections, cached responses and CORS preflight grants kept apart per network partition, and
  connections also per whether requests carry credentials, as Fetch has it.
- Bodies: buffered or streamed (`SharedBody`), automatic decompression, `max_bytes`, idle and
  total-body timeouts, request bodies for POST/PUT.
- Web platform policies, applied on every redirect hop: CORS (preflights, response tainting),
  referrer policy, mixed content, `Origin` and `Sec-Fetch-*` headers, HSTS, cookie hooks,
  `Authorization`/`Cookie`/`Proxy-Authorization` stripped on cross-origin redirects.
- Transport: TLS errors with user overrides, pluggable DNS (for SSRF policies), proxy
  configuration, default `User-Agent` of `gosub-sonar/<version>` (`FetcherConfig::user_agent`).
- Authentication: `401`/`407` challenges answered from a credential store or a context hook and
  the request retried; `Basic` is computed for you.
- HTTP caching (RFC 9111) per redirect hop: freshness, revalidation with `ETag`/`Last-Modified`,
  `Vary`, invalidation, and a per-request cache mode.
- `NetEvent`s per request (started, request sent, redirected, headers, progress, blocked,
  preflight, TLS failure, auth challenge, cache, finished) via `NetObserver`; typed
  `NetError` / `BlockReason`. An observer that opts in with `body_capture_limit` also gets a
  `BodyPreview` of the response body, teed as it is read.
- Timing: `DnsResolved`, `Connected` and the CORS preflight pair each carry an `elapsed`, and
  `ResponseHeaders` marks time-to-first-byte, so the wait before the body breaks down into
  resolution, connection setup, preflight and server time.
- Compiles for `wasm32-unknown-unknown` on top of the browser's `fetch()`. HSTS, DNS, proxies,
  TLS, the blocking helpers and `file://` are native only.

The policies are documented in their modules on [docs.rs](https://docs.rs/gosub-sonar)
(`net::cors`, `net::referrer`, `net::mixed_content`, `net::fetch_metadata`, `net::hsts`,
`net::tls`, `net::auth`, `net::cache`, `net::dns`, `net::proxy`);
[docs/architecture.md](https://github.com/gosub-io/gosub-sonar/blob/main/docs/architecture.md)
has the overall picture.

## Usage

Add to your `Cargo.toml` (the scheduler API also uses these companion crates directly):

```toml
[dependencies]
gosub-sonar = "0.22"
http = "1"
tokio = { version = "1", features = ["rt", "macros"] }
tokio-util = "0.7"
url = "2"
```

### One-shot GET

```rust,ignore
use gosub_sonar::net::simple::simple_get;
use url::Url;

let bytes = simple_get(&Url::parse("https://example.org")?).await?;
```

To send headers, a `User-Agent`, or cookies, use `simple_get_with` (and likewise
`sync_get_with` / `sync_fetch_with`) with a `SimpleOptions`:

```rust,ignore
use gosub_sonar::{simple_get_with, SimpleOptions};
use url::Url;

let opts = SimpleOptions::default()
    .with_user_agent("MyBrowser/1.0")
    .with_cookies("session=abc; theme=dark");

let bytes = simple_get_with(&Url::parse("https://example.org")?, &opts).await?;
```

`SimpleOptions` also carries the timeouts, the body cap, and the proxy. Each call still builds
its own client, so there is no connection reuse and no cookie jar between calls: `sync_fetch`
hands back the response's cookies, but carrying them to the next request is the caller's job.
Use `Fetcher` for a real jar and pooling.

These helpers apply no URL policy: there is no `is_url_allowed` hook, and except on wasm32 a
`file:` URL reads any regular file the process can read and `user:password@` in a URL is sent as
`Authorization: Basic`. URLs that a page controls belong in the `Fetcher`, with an `is_url_allowed`
of your own and a DNS policy: by default the hook allows every URL and the resolver every address
(see [DNS and SSRF](#dns-and-ssrf)).

### Priority scheduler

```rust,ignore
use std::sync::Arc;
use gosub_sonar::{FetchRequest, FetchResult, Fetcher, FetcherConfig, NullContext, Priority};
use http::Method;
use tokio_util::sync::CancellationToken;
use url::Url;

// NullContext ignores all lifecycle events; implement FetcherContext to receive them.
let fetcher = Arc::new(Fetcher::new(FetcherConfig::default(), Arc::new(NullContext))?);

let shutdown = CancellationToken::new();
let f = fetcher.clone();
let cancel = shutdown.clone();
tokio::spawn(f.run(cancel));

let req = FetchRequest::builder(Method::GET, Url::parse("https://example.org")?)
    .with_priority(Priority::Normal)
    .with_auto_decode(true)
    .build();

match fetcher.fetch(req).await {
    FetchResult::Buffered { meta, body } => println!("{} — {} bytes", meta.status, body.len()),
    FetchResult::Stream { .. } => println!("streaming"),
    FetchResult::Error(e) => eprintln!("error: {e}"),
}

shutdown.cancel();
```

For per-subscriber cancellation use `fetcher.fetch_with_cancel(req, token)`; for full control
over the reply channel use `fetcher.submit(req, cancel, reply_tx)`.

The timeouts in `FetcherConfig` apply to every request, and a request can override them for
itself: `with_req_timeout` (a hop, headers and body), `with_read_idle_timeout` (silence
between body chunks), `with_total_body_timeout` (the whole body), and `with_redirect_timeout`
(following redirects, counted from the first redirect). A large download that must not be cut
off by the fetcher-wide body deadline uses `without_total_body_timeout()`.

Transient failures (connect errors, broken transfers, 502/503/504) are retried for idempotent
requests, twice with backoff by default. `FetcherConfig::retry` holds the `RetryPolicy` (`None`
disables); `with_retry` / `without_retry` override it per request. `Retry-After` is honoured. A
failed DNS lookup is not retried.

`FetcherConfig::header_order` (or `with_header_order` on a request) sets the order in which
headers are sent, `host` and `user-agent` included. Some servers fingerprint clients on header
order, so a browser engine can match the browser it imitates. Native only.

See the `examples/` directory for runnable versions.

### Hooking into the fetcher

`FetcherContext` is how the host plugs in: it hands out a `NetObserver` per request (a devtools
panel, a progress bar), tracks outstanding work per `RequestReference` (a tab), and answers the
policy questions the fetcher asks on every hop:

```rust
use std::sync::Arc;
use gosub_sonar::{
    FetcherContext, Initiator, NetEvent, NetObserver, RequestId, RequestReference, ResourceKind,
    TlsError,
};
use url::Url;

struct Log;
impl NetObserver for Log {
    fn on_event(&self, ev: NetEvent) {
        println!("{ev:?}");
    }
}

struct MyContext;
impl FetcherContext for MyContext {
    fn observer_for(&self, _: RequestReference, _: RequestId, _: ResourceKind, _: Initiator)
        -> Arc<dyn NetObserver + Send + Sync> {
        Arc::new(Log)
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}

    // All optional; the defaults allow everything, send no cookies and refuse bad certificates.
    fn is_url_allowed(&self, url: &Url) -> bool { url.host_str() != Some("ads.example") }
    fn cookies_for(&self, _: RequestReference, _url: &Url) -> Option<String> { None }
    fn on_cookies_received(&self, _: RequestReference, _url: &Url, _set_cookie: &[&str]) {}
    fn tls_override(&self, _error: &TlsError) -> bool { false }
}
```

`is_url_allowed`, `cookies_for` and `on_cookies_received` are called for the initial URL and
for every redirect target (`cookies_for_hop`, which defaults to `cookies_for`, also gets the
hop's method and the chain before it, for `SameSite`), so a blocklist or cookie jar can't be bypassed by a redirect. The two
cookie hooks follow the request's credentials mode: a `credentials: omit` request neither sends
nor stores cookies. They also get the request's `RequestReference`, so a host with a jar per tab
can answer from the right one; `cookie_jar_key` tells the fetcher which references share a jar,
so their requests can share one fetch and one CORS preflight. `network_partition` names the site (or
profile, or zone) a hop belongs to, so that sites do not share connections, cached responses or
preflight grants; by default there is one for everything. See
`examples/fetcher_context.rs` for a complete one with a cookie jar and an event log.

### HSTS

HTTP Strict Transport Security (RFC 6797) is on by default: a site that sends
`Strict-Transport-Security` over HTTPS is recorded, and later `http://` requests to it are
rewritten to `https://` before any connection is opened. The default store is in-memory, so
policies last for the life of the process and need no setup.

To persist across restarts, implement `HstsStore` — a host-keyed map. The crate handles `max-age`,
`includeSubDomains` matching, and expiry, so the store interprets nothing:

```rust,ignore
use std::sync::Arc;
use gosub_sonar::{HstsEntry, HstsStore, FetcherConfig};

struct ProfileStore { /* in-memory map + async write-through to disk */ }

impl HstsStore for ProfileStore {
    fn load(&self, host: &str) -> Option<HstsEntry> { /* ... */ }
    fn store(&self, host: &str, entry: HstsEntry) { /* ... */ }
    fn remove(&self, host: &str) { /* ... */ }
}

let cfg = FetcherConfig {
    hsts: Some(Arc::new(ProfileStore::open(&profile_dir)?)),
    ..Default::default()
};
```

`load` runs on every hop of every request, so it must not block — keep an in-memory map and
persist in the background.

Set `hsts: None` to disable HSTS: nothing consulted, nothing recorded. This is what a
private-browsing session wants.

There is no preload list. On wasm32 the browser's `fetch()` applies its own HSTS, so the field does
not exist there.

### TLS errors and certificate overrides

A failed handshake comes back as `NetError::Tls(TlsError)` with a `kind` (`Expired`,
`UnknownIssuer`, `HostnameMismatch`, ...) so you can show the right warning. To let the user
proceed anyway, give the fetcher a `TlsOverrideStore`, and accept the certificate by the
fingerprint the error carries:

```rust,ignore
use std::sync::Arc;
use gosub_sonar::{
    FetchResult, FetcherConfig, InMemoryTlsOverrideStore, NetError, TlsOverrideStore,
};

let overrides = Arc::new(InMemoryTlsOverrideStore::new());
let cfg = FetcherConfig {
    tls_overrides: Some(overrides.clone()),
    ..Default::default()
};

// ...
if let FetchResult::Error(NetError::Tls(err)) = fetcher.fetch(req).await {
    if err.kind.is_overridable() && user_clicked_proceed(&err) {
        overrides.accept(&err.host, err.fingerprint.unwrap());
        // retry the request; the next connection is let through
    }
}
```

Overrides are per (host, certificate): a different bad certificate for the same host is a new
error. Known HSTS hosts can't be overridden, nor can a revoked certificate or handshake failures
that aren't about the certificate. For a policy rather than a dialog (say, trust self-signed
certificates on your dev hosts) implement `FetcherContext::tls_override`; it is asked synchronously
during the handshake, after the store. See `examples/tls_override.rs`. Native only.

What a handshake showed is a `TlsRecord`: the certificate chain, the stapled OCSP response, the
protocol version, the verdict, and the CAs the server named if it asked for a client certificate
(none is sent). A response has it in `FetchResultMeta::tls`, an error in `TlsError::record` or
`TransportError::tls`. To find out that a request may have failed for want of a client certificate,
look at `client_certificate_request` in both: a TLS 1.3 server refuses after the handshake, which is
a `NetError::Transport` over HTTP/2 and often over HTTP/1.1.

### HTTP caching

Responses are cached per redirect hop: a fresh one is served without a request, a stale one with
an `ETag` or `Last-Modified` is revalidated and a `304` reuses the stored body, and a cacheable
redirect is followed without asking for it again. `FetchResultMeta::from_cache` says which
responses came from the cache.

`FetcherConfig::cache` holds the store, an `InMemoryHttpCache` with a 16 MiB budget by default,
and 4 MiB more for pages that only a request that accepts a stale response can use:

```rust,ignore
use std::sync::Arc;
use gosub_sonar::{CacheMode, FetchRequest, FetcherConfig, HttpCache, InMemoryHttpCache};
use http::Method;

let cache = Arc::new(InMemoryHttpCache::new());
let cfg = FetcherConfig {
    cache: Some(cache.clone() as Arc<dyn HttpCache>),
    ..Default::default()
};

// A force reload (Shift+F5): back to the server, and the answer replaces what was stored.
let req = FetchRequest::builder(Method::GET, url)
    .with_cache_mode(CacheMode::Reload)
    .build();

// "Clear browsing data".
cache.clear();
```

The cache modes mirror the Fetch standard: `Default`, `Reload` (a force reload), `NoCache`
(a normal reload: always revalidate), `ForceCache` (use a stale entry), `OnlyIfCached` (fail
rather than reach the network), and `NoStore` (neither read nor write, for a private session).
Implement `HttpCache` yourself to persist entries or bound them differently;
`FetcherConfig::cache: None` turns caching off.

For back and forward, navigate with `ForceCache`: it shows the page as it was, without asking the
server. A top-level navigation (`RequestDestination::Document`) is kept for that even when the
response has no freshness and no validator, but not with `no-store`, `no-cache`,
`must-revalidate` or `stale-while-revalidate`.

A response with `stale-while-revalidate` is used stale for as long as that grants, by a request
with an `origin` in the `Default` mode, while the fetcher revalidates it in the background with a
request of its own. That request reports to `FetcherContext::background_observer_for` (by default
`observer_for`) under a request id of its own, and is not counted as the reference's work. There is
one at a time per stored response, and at most 16 in all.

Not implemented: shared-cache rules (`s-maxage`, the `Authorization` restriction), and range
requests and `206` responses. Native only: on wasm32 the browser's `fetch()` brings its own cache.

### Authentication challenges

A `401` (or a proxy's `407`) is answered rather than returned: the challenges are parsed, the
credentials are looked up, and the hop is re-sent with an `Authorization` header. After
`MAX_AUTH_ATTEMPTS` tries the challenge is handed to the caller as before.

Credentials come from `FetcherConfig::credentials` (a `CredentialStore` keyed by protection
space — target, scheme, origin, realm — with an in-memory default) and otherwise from your
context:

```rust,ignore
use gosub_sonar::{AuthChallenge, AuthScheme, Credentials, FetcherContext};

impl FetcherContext for MyApp {
    // ... observer_for / on_ref_active / on_ref_done ...

    fn on_auth_challenge(&self, challenge: &AuthChallenge) -> Option<Credentials> {
        match challenge.scheme {
            // Basic is encoded for you; `challenge.realm` is what to show the user.
            AuthScheme::Basic => self.passwords.lookup(&challenge.url, challenge.realm.as_deref()),
            // Any other scheme: build the header value yourself from `challenge.params`.
            AuthScheme::Bearer => Some(Credentials::Raw(format!("Bearer {}", self.token))),
            _ => None,
        }
    }
}
```

The hook is called once per challenge, in the order the server listed them, so returning `None`
for a scheme you cannot compute lets the next one through. It runs on the request path and must
not block on a password dialog: return `None`, prompt, and then either put the answer in the store
or re-submit the fetch. A password that works is remembered; credentials the server refuses are
dropped, and `challenge.attempt` tells you it is being asked again. A `Raw` value is used but not
remembered, since it was computed for that one challenge, so pre-seed the store yourself for a
stable one such as a bearer token.

Server credentials follow `FetchRequest::credentials` and are not attached to CORS-tainted
requests (`Authorization` is not a CORS-safelisted header). Proxy challenges are native only and
only accepted on a plain-`http` hop that `FetcherConfig::proxy` routes through a proxy; any other
`407` is returned as is.

### DNS and SSRF

`FetcherConfig::dns_resolver` replaces the system resolver. It is used for every connection,
redirect hops included, and the connection goes to exactly the addresses it returns. Return `Err`
to refuse a host.

`net::dns::PublicOnlyResolver` is a ready-made SSRF policy: it looks names up through the resolver
it wraps, the system's by default, and refuses every address that is not public (loopback, private,
link-local, CGNAT, multicast, reserved, and IPv6 forms that carry such an IPv4 address). It is not
the default:

```rust
use std::sync::Arc;
use gosub_sonar::net::dns::PublicOnlyResolver;
use gosub_sonar::{FetcherConfig, ProxyConfig};

let cfg = FetcherConfig {
    dns_resolver: Some(Arc::new(PublicOnlyResolver::default())),
    // A proxy would resolve the names itself, and the default takes one from the environment.
    proxy: ProxyConfig::Disabled,
    ..Default::default()
};
```

Through an HTTP or `socks4a`/`socks5h` proxy a resolver is only asked about the proxy's host, so
names that resolve to private addresses are not refused. `FetcherConfig::proxy` reads `HTTP_PROXY`
and the like by default: disable the proxy, as above, or have the proxy refuse private addresses. A
proxy on a private address has to be configured by address, since its name is refused.

A resolver that knows more than the addresses implements `DnsResolver::lookup` as well, which
returns a `DnsAnswer` (the addresses, a source label such as `"doh"`, and whether it was cached)
or a `DnsFailure` with a `DnsFailureKind` (not found, no addresses, blocked, timeout, refused,
misconfigured, waiting for the user's answer to a question, other). `NetEvent::DnsResolved` carries
the answer, `NetEvent::DnsFailed` the failure, and the request's `TransportError` the kind in `dns`,
the name in `dns_name` (the host's or the proxy's) and the resolver's own text in `message`. A
resolver that waits for the user can say which question it is with `DnsFailure::with_waits_for`; the
error has that text in `dns_waits_for`. A `Refused` failure blocks the request instead:
`NetError::Blocked` with `BlockReason::DnsPolicy`. For the name of a SOCKS proxy only the event has
the failure: the client does not pass it on, so the error has none of these fields and the client's
own message. The default `lookup` calls `resolve`, with no source and `Other` for every failure.

`FetcherContext::is_url_allowed` is the URL-level counterpart; it sees the initial URL and every
redirect target before they are fetched. Native only.

### Proxies

By default the fetcher reads `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` from the
environment. `FetcherConfig::proxy` replaces that with your own settings:

```rust
use gosub_sonar::{FetcherConfig, ProxyConfig, ProxyRule};

let cfg = FetcherConfig {
    proxy: ProxyConfig::Rules(vec![
        ProxyRule::all("http://proxy.corp:8080")
            .with_basic_auth("alice", "hunter2")
            .bypassing("localhost, 10.0.0.0/8, .internal.corp"),
    ]),
    ..Default::default()
};
```

Rules are matched in order; each carries a scope (`http`, `https`, or all), optional credentials,
and an optional `NO_PROXY`-syntax bypass list. Anything other than `ProxyConfig::System` ignores
the environment entirely, so `ProxyConfig::Disabled` guarantees a direct connection. The
environment is read when the fetcher is built; after a network change, call
`Fetcher::reload_proxy_settings` to read it, and the settings of macOS and Windows, again. `socks4`,
`socks5`, and `socks5h` proxy URLs need the `socks` feature. On wasm32 the browser's `fetch()`
uses the user's own proxy settings, so the field does not exist there.

### wasm32

The crate compiles for `wasm32-unknown-unknown`, where reqwest's `fetch()` backend is the
transport. The async API (`Fetcher`, `simple_get`) works there; the browser owns TLS,
connections, redirects, cookies, proxies and DNS, so those knobs don't exist on that target and
the per-hop policies (CORS, referrer, mixed content, fetch metadata, HSTS) are applied by the
browser instead of by sonar. `sync_get` / `sync_fetch`, `file://` URLs and streaming uploads are
native only.

The fetcher spawns its tasks with `spawn_local`, so `Fetcher::run` has to run on a tokio `LocalSet`.
It needs no tokio runtime; timeouts use the page's `setTimeout()`.

## Cargo features

- `test-support` — the in-process mock HTTP/HTTPS server (`net::test_support`) for downstream
  integration tests. Native only.
- `socks` — `socks4://`, `socks5://` and `socks5h://` proxy URLs.

Minimum supported Rust version: 1.92.

## Examples

```text
cargo run --example simple_fetch -- https://example.org
cargo run --example fetcher -- https://example.org
cargo run --example tls_override -- https://self-signed.badssl.com/
cargo run --example timings -- https://example.org
cargo run --example fetcher_context --features test-support
cargo run --example streaming --features test-support
cargo run --example document_fetch --features test-support
cargo run --example auth --features test-support
cargo run --example caching --features test-support
cargo run --example fetcher_harness --features test-support
```

- `simple_fetch` — one-shot GET
- `fetcher` — minimal `Fetcher` setup with a no-op context
- `tls_override` — certificate errors and "proceed anyway" (needs network)
- `timings` — where a fetch's time went, as a waterfall (needs network)
- `fetcher_context` — a `FetcherContext` with an event log, a cookie jar and a URL blocklist
- `streaming` — a streamed body, and two subscribers sharing one fetch
- `document_fetch` — requests as a page makes them: `Referer`, `Sec-Fetch-*`, `Origin`, CORS with
  preflight, mixed content
- `auth` — answering `401` challenges: from the context, from the credential store, and not at all
- `caching` — a cache hit, a revalidation, a reload, and `only-if-cached`
- `fetcher_harness` — concurrency, coalescing, priority, cancellation and error scenarios

The last six run against the mock server, no network needed.

## Documentation

API documentation is on [docs.rs](https://docs.rs/gosub-sonar). Design notes:

- [architecture.md](https://github.com/gosub-io/gosub-sonar/blob/main/docs/architecture.md) — overall structure of the fetch stack
- [net-design.md](https://github.com/gosub-io/gosub-sonar/blob/main/docs/net-design.md) — scheduler design (coalescing, priorities, fan-out)
- [pump.md](https://github.com/gosub-io/gosub-sonar/blob/main/docs/pump.md) — how streamed bodies are pumped to subscribers

Cutting and publishing a version is described in
[RELEASING.md](https://github.com/gosub-io/gosub-sonar/blob/main/RELEASING.md).

## License

MIT — see [LICENSE](https://github.com/gosub-io/gosub-sonar/blob/main/LICENSE).
