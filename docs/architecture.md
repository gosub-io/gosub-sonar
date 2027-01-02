# gosub-sonar — Architecture

`gosub-sonar` is a **browser-agnostic, priority-scheduled HTTP/HTTPS fetching library**. It sits
between a browser engine (or any application) and the raw [`reqwest`] HTTP client, adding the
machinery a real browser needs on top of "just fetch a URL": prioritisation, request coalescing,
per-origin concurrency limits, cancellation, timeouts, streaming with fan-out to multiple
consumers, and a lifecycle event stream.

The crate is deliberately **engine-agnostic**: it knows nothing about tabs, DOM, or navigation. It
reaches back into its host only through two small traits — [`FetcherContext`](#fetchercontext) and
[`NetObserver`](#observability) — so the same fetcher can back a full browser, a CLI tool, or a
test harness.

This document is the top-level map. Three companion docs go deeper:

- [`net-design.md`](net-design.md) — narrative walk-through of the design decisions.
- [`pump.md`](pump.md) — the pump component that tees a body to a `SharedBody` and/or a file.
- [`streaming-protocols.md`](streaming-protocols.md) — design note for EventSource and WebSocket, not
  implemented yet.

---

## Design goals

A naive `reqwest::get(url).await?.text().await?` works, but a browser network stack must also
handle:

1. **Non-blocking I/O** — network work never blocks the UI/main thread.
2. **Bounded memory** — large bodies stream rather than buffering wholesale.
3. **Coalescing** — concurrent requests for the same resource collapse into one fetch.
4. **Cancellation** — closing a tab or navigating away aborts in-flight work promptly.
5. **Priority** — the document matters more than a below-the-fold image.
6. **Robust errors & timeouts** — idle, total-body, connect, and request timeouts, plus a typed
   error model.

Each of these maps to a concrete component below.

---

## Crate layout

All source lives under `src/`. The library exposes three top-level modules (`http`, `net`,
`types`); everything interesting is in `net`.

| Module | File | Responsibility |
|--------|------|----------------|
| `net::fetcher` | `src/net/fetcher.rs` | **The scheduler.** Priority queues, coalescing, concurrency limits, task spawning. `Fetcher::{new, run, submit}`. |
| `net::fetcher::platform` | `src/net/fetcher/native.rs`, `src/net/fetcher/wasm.rs` | The fetcher's per-platform half, one file picked per target: native builds the tuned client and adds the proxy, DNS, HSTS, TLS-override and cache hooks to each request's policy, upgrades a request by HSTS before it is keyed, and queues background revalidations; wasm builds a plain client and does none of the rest. |
| `net::fetch` | `src/net/fetch.rs` | Low-level fetch primitives: `fetch_response_top`, `fetch_response_complete` (crate-private: they need a client with redirects off, which only `Fetcher` builds), `ProgressReader`, `NetPolicy`. |
| `net::fetch::platform` | `src/net/fetch/native.rs`, `src/net/fetch/wasm.rs` | The fetch layer's per-platform half, one file picked per target: native has the cache's pending writes (`PendingStore`, `CacheCollector`), preflight grants, header order, body decoding, TLS and proxy error classification and the response peer; wasm has the same items doing nothing, with `PendingStore` and `CacheCollector` as empty enums. |
| `net::fetch::chain` | `src/net/fetch/chain.rs` | The redirect chain (`get_with_redirects`): `HopChain` carries the request from hop to hop, and each per-hop stage (HSTS and URL checks, CORS, referrer, `Origin`/`Sec-Fetch-*`, preflight, cookies, cache, send and auth retries, redirect follow) is one of its methods. |
| `net::fetch::chain::platform` | `src/net/fetch/chain/native.rs`, `src/net/fetch/chain/wasm.rs` | The chain's per-platform half, one file picked per target: native has HSTS, the IP-literal resolver check, CORS preflights and checks, the HTTP cache and proxy headers as `HopChain` methods; wasm has the same items doing nothing, since the browser's `fetch()` does all of it. |
| `net::fetcher_context` | `src/net/fetcher_context.rs` | `FetcherContext` trait — the host's hook into the fetch lifecycle (observers, ref tracking, URL policy, cookies). |
| `net::cors` | `src/net/cors.rs` | CORS (WHATWG Fetch): safelist predicates, the CORS check, preflight validation, response tainting/filtering. `CorsPreflightCache` / `InMemoryPreflightCache`. Enforcement is native-only. |
| `net::cors::preflight` | `src/net/cors/preflight.rs` | Native-only half of CORS, not built on wasm32: the CORS check, preflight validation and request headers, `PreflightAllows`, `PreflightKey`, `CorsPreflightCache` / `InMemoryPreflightCache`. Re-exported from `net::cors`. |
| `net::cache` | `src/net/cache.rs` | HTTP caching (RFC 9111): freshness and age, request/response `Cache-Control`, conditional revalidation, `Vary`, invalidation. `HttpCache` / `InMemoryHttpCache`, `CacheMode`. Native-only. |
| `net::auth` | `src/net/auth.rs` | HTTP authentication (RFC 9110 §11): `WWW-Authenticate`/`Proxy-Authenticate` parsing into `AuthChallenge`, `Credentials` (Basic computed here, anything else verbatim), `CredentialStore` / `InMemoryCredentialStore`. |
| `net::referrer` | `src/net/referrer.rs` | `Referer` header from a `ReferrerPolicy` (W3C Referrer Policy), recomputed per redirect hop. |
| `net::mixed_content` | `src/net/mixed_content.rs` | Blocking/upgrading insecure sub-resources of a secure document (W3C Mixed Content), checked per hop. `MixedContentPolicy`. |
| `net::fetch_metadata` | `src/net/fetch_metadata.rs` | `Origin` and `Sec-Fetch-Dest/Mode/Site/User` headers (W3C Fetch Metadata). `RequestDestination`, `RequestMode`, `SecFetchSite`. |
| `net::dns` | `src/net/dns.rs` | `DnsResolver` — pluggable name resolution (SSRF policies, pinned addresses). Native-only. |
| `net::proxy` | `src/net/proxy.rs` | `ProxyConfig` / `ProxyRule` — proxy settings, replacing the `*_PROXY` environment. Native-only. |
| `net::hsts` | `src/net/hsts.rs` | HTTP Strict Transport Security (RFC 6797): header parsing, host matching, expiry, URL upgrade. `HstsStore` / `InMemoryHstsStore`. Native-only. |
| `net::tls` | `src/net/tls.rs`, `src/net/tls/` | `TlsError` / `TlsErrorKind`: why a handshake failed (expired, unknown issuer, wrong host name, ...), extracted from the rustls error. Certificate overrides: `TlsOverrideStore` / `InMemoryTlsOverrideStore` and the verifier that consults them. `TlsRecord`: what a handshake showed, and how it gets to the response (`capture.rs`). Native-only but for the types. |
| `net::types` | `src/net/types.rs` | Core data model: `FetchRequest`(+builder), `FetchResult`, `FetchResultMeta`, `Priority`, `NetError`, `BodyStream`, … |
| `net::types::platform` | `src/net/types/native.rs`, `src/net/types/wasm.rs` | Request bodies' per-platform half, one file picked per target: native has `NativePayload` (bodies streamed from a reader or a file) and the regular-file check; wasm has `NativePayload` as an empty enum, since reqwest's wasm body takes bytes only. |
| `net::shared_body` | `src/net/shared_body.rs` | `SharedBody` — bounded fan-out byte stream with per-subscriber queues; waits for a slow reader, drops a lossy one. |
| `net::pump` | `src/net/pump.rs` | Drains an `AsyncRead` into a `SharedBody` and/or a file on disk (atomic temp-file + rename). |
| `net::clock` | `src/net/clock/native.rs`, `src/net/clock/wasm.rs` | The clock and the timers, one file picked per target: native re-exports std's `Instant` and `tokio::time`; wasm has the same from `performance.now()` and `setTimeout()`, since neither works there. Code built for both targets takes the time from here. |
| `net::utils` | `src/net/utils.rs` | `Waiter` (result fan-out to listeners), `stream_to_bytes`, `spawn_named`. |
| `net::events` | `src/net/events.rs` | `NetEvent` enum — lifecycle events emitted during a fetch. |
| `net::observer` | `src/net/observer.rs` | `NetObserver` trait — receives `NetEvent`s. |
| `net::null_emitter` | `src/net/null_emitter.rs` | `NullEmitter` — a no-op `NetObserver`. |
| `net::request_ref` | `src/net/request_ref.rs` | `RequestReference` — opaque host correlation tag (e.g. a tab id). |
| `net::simple` | `src/net/simple.rs` | One-shot `simple_get` / `sync_get` / `sync_fetch` for callers that don't need the scheduler. |
| `net::simple::platform` | `src/net/simple/native.rs`, `src/net/simple/wasm.rs` | The simple API's per-platform half, one file picked per target: native builds the tuned client, follows redirects (dropping credentials for good at the first one to another origin), adds the default `User-Agent` and `Accept-Encoding`, decodes bodies, reads `file:` URLs and runs the blocking fetch; wasm leaves all of it to the browser's `fetch()` and refuses `file:`. |
| `net::fs_utils` | `src/net/fs_utils.rs` | `temp_path_for` — same-directory temp file for atomic renames. |
| `net::test_support` | `src/net/test_support.rs` | In-process mock HTTP server (`TestServer` / `RouteConfig`); crate tests + `test-support` feature. |
| `http::response` | `src/http/response.rs` | Simple `Response` struct returned by the blocking one-shot helpers. |
| `types` | `src/types.rs` | Crate-wide primitives: `PeekBuf`, `RequestId`. |

**Platform gating.** The crate compiles for `wasm32-unknown-unknown` (CI checks it, and runs
`tests/wasm32.rs` in Node). On wasm32, reqwest's fetch()-backed client replaces the native one — the
browser owns TLS, connections, redirects, cookies, and decompression — and tokio is limited to its
wasm-supported features (`sync`, `rt`, `io-util`, `macros`; no `net`), without `time`, which panics
there: see `net::clock`. Facilities that need a filesystem or a blockable thread are native-only:
`net::pump`, `net::fs_utils`, `sync_get`/`sync_fetch`, `file://` URLs, and `net::test_support`.
Tasks spawn via `spawn_named`, or the fetcher's `platform::spawn` without a name; both map to
`tokio::spawn` natively and `tokio::task::spawn_local` on wasm32 (the embedder must drive a
`LocalSet`). The native-only parts of the fetch layer, the fetcher, the simple API and request
bodies sit behind `net::fetch::platform`, `net::fetch::chain::platform`, `net::fetcher::platform`,
`net::simple::platform` and `net::types::platform`, so `fetch.rs`, `chain.rs`, `fetcher.rs`,
`simple.rs` and `types.rs` gate only their public API. The CORS check, preflight validation and the
preflight cache live in `net::cors::preflight`, which is not built on wasm32.

**Lint posture.** The crate forbids `unsafe_code` and denies `todo!`/`unimplemented!`/`dbg!` and
(outside tests) `unwrap`/`expect`/`panic`.

---

## Two entry points

Pick based on how much control you need:

### 1. `net::simple` — one-shot, zero setup

```rust
let body: Bytes = net::simple::simple_get(&url).await?;   // async
let resp = net::simple::sync_fetch(&url)?;                 // blocking, own runtime+thread
```

No coalescing, no prioritisation, no observers. `sync_get`/`sync_fetch` each run on a dedicated OS
thread with their own current-thread Tokio runtime, so they are safe to call even from inside
another runtime. Bodies are capped at 10 MiB.

No URL policy either: there is no `is_url_allowed` hook, and except on wasm32 a `file:` URL reads
any regular file the process can read and URL credentials are sent as `Authorization: Basic`. URLs
that a page controls go through the `Fetcher`.

### 2. `net::fetcher::Fetcher` — the full scheduler

```rust
let fetcher = Arc::new(Fetcher::new(FetcherConfig::default(), ctx)?);
tokio::spawn(fetcher.clone().run(shutdown));

let (tx, rx) = oneshot::channel();
fetcher.submit(request, handle, tx).await;
let result: FetchResult = rx.await?;
```

This is what a browser uses. The rest of this document describes it. See `examples/fetcher.rs` for
a complete runnable setup and `examples/fetcher_harness.rs` for a stress harness.

---

## Component diagram

```mermaid
flowchart TD
    caller["caller (engine / tool)"]

    subgraph fetcher["Fetcher"]
        queues["priority queues<br/>q_high · q_norm · q_low · q_idle"]
        pick["pick_lane<br/>(weighted round-robin)"]
        inflight["inflight_map<br/>coalesce by key → FetchInflightEntry"]
        slots["SlotPool<br/>global_slots + per-origin limits,<br/>handed out by priority"]
        queues --> pick --> inflight --> slots
    end

    complete["fetch_response_complete"]
    top["fetch_response_top"]
    shared["SharedBody<br/>◄ pump / ProgressReader"]
    waiter["Waiter.finish (fan-out)"]

    caller -->|"submit(FetchRequest, CancellationToken, oneshot::Sender)"| queues
    slots -->|"spawn task"| buffered["perform_buffered"]
    slots -->|"spawn task"| streaming["perform_streaming"]

    buffered --> complete --> waiter
    streaming --> top --> shared --> waiter

    waiter -->|"Buffered{body}"| caller
    waiter -->|"Stream{peek, shared} · Buffered (drained)"| caller
```

> If your Markdown viewer doesn't render Mermaid, see the pre-rendered
> [architecture.svg](architecture.svg), or the same flow in words under
> [Request lifecycle](#request-lifecycle) below. To regenerate the SVG, copy the block above into
> a scratch `architecture.mmd` and run `mmdc -i architecture.mmd -o architecture.svg -b transparent`.
> The block above is the source of truth; the `.mmd` is not kept.

---

## Request lifecycle

End to end, a fetch through the scheduler goes:

1. **Submit.** The caller builds a [`FetchRequest`](#core-data-model) (URL, method, headers,
   priority, `streaming`, `auto_decode`, optional body/`max_bytes`) and calls
   `fetcher.submit(req, handle, reply_tx)`. The item is pushed onto the queue for its `Priority`
   and the run loop is woken via a `Notify`.

2. **Dequeue.** `Fetcher::run` picks the next item with `pick_lane` — a weighted round-robin over
   the four lanes (≈ High 8 : Normal 4 : Low 2 : Idle 1 across a 15-slot cycle). When the preferred
   lane is empty it falls through to the nearest lane, then outward (on a Low turn: Normal, then
   High, then Idle), so a turn goes to the priority closest to the one it was for. The run loop does not
   wait for a free slot, so this only orders a backlog it finds; where priority really holds is
   step 4, where requests wait.

3. **Upgrade & coalesce.** If [HSTS](#hsts) applies to the request URL it is rewritten to `https`
   before the key is made, so an `http` and an `https` request for the same armed host share one
   entry instead of keying differently and running as two fetches; this also fixes the origin used
   for the per-origin limit below. Two exceptions: a URL the mixed content check blocks is left
   as it is, and the two do not share when they send a different `Referer`, which is judged
   against the URL from before HSTS. A key is then computed from URL + method + headers
   (`FetchRequest::generate_request_key`) plus the `auto_decode` flag, the request's
   [network partition](#connections--network-partitions) and the
   [generation](#coalescing--fan-out) of its clients. If an entry with that key already exists
   in `inflight_map`, this caller becomes a **follower**: it just registers a listener and returns.
   Otherwise it becomes the **leader** and creates a `FetchInflightEntry`.

4. **Acquire slots.** The leader joins the line at the `SlotPool` (`slots.rs`) for a global
   concurrency slot (`global_slots`, default 32) and a slot of its origin in its network partition
   (`h1_per_origin` = 6 for HTTP/1, `h2_per_origin` = 16 once that partition has seen an HTTP/2 or
   HTTP/3 response from that origin), then spawns the fetch task, which waits for its turn. A freed
   slot goes to the next waiter by the same weighted round-robin over the lanes, first come first
   served within a lane, so a High request that arrives while the slots are busy goes before the Low
   ones already waiting. A waiter whose origin is at its limit is passed over and holds no global
   slot meanwhile. The wait races against the shutdown token and the cancellation of every
   subscriber.

5. **Perform.** If **any** subscriber that has joined by the time the fetch starts wants
   streaming, the task runs `perform_streaming` (→ `FetchResult::Stream` backed by a
   `SharedBody`); otherwise `perform_buffered` (→ `FetchResult::Buffered`). A streaming caller that
   joins a buffered fetch already under way gets the buffered result. Both handle redirects, cookies, timeouts, and the URL policy.

6. **Fan-out.** The result is handed to the entry's `Waiter::finish`, which delivers it to every
   listener — cloning streams for streaming listeners and draining the `SharedBody` into a single
   buffer for buffered listeners (see [coalescing](#coalescing--fan-out)).

7. **Cleanup.** The entry's `done` token fires and it is removed from `inflight_map`. A
   buffered fetch's slots are released as the spawned task ends. A streamed fetch hands them to
   the body reader instead, and they come back when the body ends, fails, or nobody can read it
   any more (every handle to the `SharedBody` and every stream from it dropped), which can be
   well after the task ended. `FetcherContext::on_ref_done` is per request, not per fetch: each
   request's lifecycle calls it as the request ends (`net::lifecycle`).

---

## Core data model

Defined in `src/net/types.rs` (and `src/types.rs`):

| Type | Role |
|------|------|
| `FetchRequest` | Everything about a request: `url`, `method`, `headers`, `body`, `priority`, `streaming`, `auto_decode`, `max_bytes`, `header_order`; the Fetch fields (`origin`, `mixed_content`, `form_submission`, `inherited_upgrade_origins`, `secure_ancestor`, `referrer`, `referrer_policy`, `destination`, `mode`, `credentials`, `cache_mode`); the per-request timeouts and `retry`; plus correlation fields (`reference`, `req_id`, `kind`, `initiator`). Build via `FetchRequest::builder(method, url)`. `generate_request_key()` derives the **coalescing key** from the method, URL, headers and body and every field that changes what a hop sends or accepts, but `header_order`: the order headers go out in does not split the key; it returns `None` for methods other than GET/HEAD and for a streamed body, which are never coalesced. |
| `FetchResult` | The outcome sent back: `Stream { meta, peek_buf, shared }`, `Buffered { meta, body }`, or `Error(NetError)`. |
| `FetchResultMeta` | Response metadata: `final_url`, `status`, `status_text`, `headers`, `content_length`, `content_type`, `has_body`, `from_cache`, `tainting` (how much the initiating document may read), `peer_addr` (the address the response came from), `tls` (the TLS handshake of its connection). |
| `Priority` | `High` / `Normal` (default) / `Low` / `Idle`. |
| `ResourceKind`, `Initiator` | Classification tags handed to `FetcherContext::observer_for`; neither affects scheduling. `Initiator::User` also marks a navigation request as user-activated, which sends `Sec-Fetch-User: ?1` to a potentially trustworthy target and is part of the coalescing key. |
| `RequestReference` | Opaque host correlation id (`Background(u64)` / `Tagged(u64)`) — lets the host group requests (e.g. per tab) without the net layer knowing what a tab is. |
| `RequestId` | UUID identifying one logical request chain, stable across redirects. |
| `RequestBody` | Request payload with a content-type hint (`bytes`/`json`/`form`/`text` constructors). |
| `BodyStream` | An `AsyncRead` body wrapper (optionally seekable/clonable when backed by memory). |
| `PeekBuf` | The first bytes of a body (see [peek](#the-peek-buffer)). |
| `NetError` | Typed error enum (see [errors](#error-model)). |

---

## Scheduling & concurrency

The `Fetcher` holds four `VecDeque` lanes behind mutexes (`q_high`, `q_norm`, `q_low`, `q_idle`)
and a `SlotPool` (`slots.rs`) that counts its connection slots:

- **`global_slots`** — total concurrent fetches (default 32).
- **per origin** — concurrent fetches to one origin, counted for each
  [network partition](#connections--network-partitions) apart. Starts at the HTTP/1 limit (6) and is
  grown to the HTTP/2 limit (16) once that partition has seen an HTTP/2 or HTTP/3 response from that
  origin (reported per hop via `TransportPolicy::on_protocol`; native only, wasm32 stays at the
  HTTP/1 limit).

Fetches waiting for slots sit in the pool in the same four lanes, and a freed slot goes to the
first waiter, by the 8:4:2:1 round-robin, that can use it: one whose origin is below its limit.
Priority is applied here rather than only at dequeue because this is where fetches wait. Each
fetch holds its two slots in a `Slots` guard that gives them back when dropped, so a cancelled
or failed fetch cannot leak one.

`FetcherConfig` (in `fetcher.rs`) also carries `connect_timeout` (5s), `req_timeout` (60s),
`read_idle_timeout` (15s), `total_body_timeout` (180s), a `user_agent` (defaults to
`gosub-sonar/<crate version>`), an optional `header_order` (applied per hop, and to
its CORS preflight, by `order_hop_headers` in `fetch.rs`, which also inserts `host` and
`user-agent` so they can be placed; `host` is skipped for origins the `SlotPool` has seen on
HTTP/2, via `TransportPolicy::speaks_h2`), and a `proxy` (`proxy.rs`) that
defaults to reading `HTTP_PROXY` and friends from the environment, at `new` and at
`Fetcher::reload_proxy_settings`. The fetcher's
`reqwest` clients decode no bodies. A request with `auto_decode: true` has its
body decoded by `net::decode` (gzip, br and deflate, the codings its `Accept-Encoding` names):
every `Content-Encoding` line is read, in order and case-insensitively (RFC 9110 §8.4), and a
list with a coding it cannot undo is passed on as it came. A decoded body loses the
`Content-Encoding` and `Content-Length` that described the coded bytes. The flag is part of the
coalescing key, so decoded and raw requests never merge. The simple API decodes the same way.
Input that decodes to nothing can expand a thousandfold per layer, so a body fails once
its decoders have taken in, all together, more than 1 MiB plus 64 bytes per byte that came out.
Decoding pauses every 64 KiB of work to let timeouts and cancellation through.

---

## Connections & network partitions

A connection a request can reuse tells the server that both came from the same browser, and tells
a page that times its requests that another site was there before. So, as in Fetch (sections 2.6
and 2.7), a connection is used again only by requests with the same origin, the same network
partition and the same answer to whether they carry credentials.

`reqwest` keys its pool by scheme and authority alone, so the fetcher has a client, and with it a
pool, per partition and credentials flag: `ClientSet` in `fetch/native.rs`, behind the `ClientSlot`
every send asks for its client.

- **The partition** is what `FetcherContext::network_partition` returns, `""` by default. It is
  asked per hop, on the hop's final URL, because a navigation's changes when it is redirected to
  another site. A request is asked about once more when it is taken, for the coalescing key and its
  slots.
- **The credentials flag** is whether the hop carries credentials (`HopChain::attach_credentials`),
  not the request's mode. A CORS preflight never does. Always split, also in one partition: a login
  that holds for a connection, such as NTLM, would otherwise cover a `credentials: omit` request.
- **Building one** is cheap, as the clients share the certificate verifier, which is what holds
  the platform's trust store. Each has a rustls config of its own, for what that remembers of
  servers. The TLS handshakes and the hosts let through on an override are recorded per fetcher.
- **Room.** A new partition takes the place of those that have sent nothing for longer than
  `pool_idle_timeout`, and past 128 of the one that last sent longest ago. A request under way goes
  on, on the client it was sent through, but its connection is not reused afterwards.
- **`Fetcher::reset_connections`** puts in a new set with a new verifier.
- **Proxies.** A set holds the `ProxyRoutes` its clients are built with. A send gets its client and
  its routes from one set, and the policy's proxy hooks (`proxied`, `proxy_for`,
  `proxy_authorization`) answer by the routes of the request's last send (`ClientSlot::sent_by`), so
  a response is judged by the way it came. `Fetcher::reload_proxy_settings` puts in a set with the
  routes read again and the verifier it had; a reset keeps the routes. When the hop's proxy changes
  between two sends, what was answered to the old one's `407` is dropped (`AuthSlot::for_proxy`),
  and so is a `Proxy-Authorization` the caller set (`HopChain::drop_old_proxy_authorization`).

Both calls also part the requests submitted before them from those after, which do not
[share a fetch](#coalescing--fan-out).

The [HTTP cache](#http-caching) and the [CORS](#cors) preflight cache have the partition in their
keys. `global_slots` is shared by all partitions, and so are the HSTS and credential stores. On
wasm32 the browser partitions its connections and its cache itself.

---

## Coalescing & fan-out

The heart of the "one fetch, many consumers" behaviour lives in three pieces:

- **`FetchInflightEntry`** (`fetcher.rs`) — one per unique in-flight fetch. Tracks the `Waiter`,
  a `wants_streaming` flag, a subscriber count, and cancellation tokens (`parent_cancel` fires only
  when *all* subscribers cancel).
- **`Waiter`** (`utils.rs`) — the set of listeners. `register(tx, wants_streaming, fragment, end)`
  adds a listener; `finish(result)` delivers to all of them.
- **`SharedBody`** (`shared_body.rs`) — a bounded fan-out stream. Each subscriber has its own queue
  (capacity 32). When one is full the pump **waits** for that subscriber, so everyone gets the whole
  body at the pace of the slowest. A subscriber that stops reading but keeps its stream holds up the
  others until its request is cancelled or `total_body_timeout` passes; `read_idle_timeout` does not
  run meanwhile. `subscribe_lossy` and `combined_reader_lossy` are not waited for: they are
  **dropped** when they can't keep up, and their stream ends with an error. The first
  `FetcherConfig::stream_replay_limit` bytes (4 MiB by default) are kept, so a subscriber that
  attaches late, even after the end, gets the chunks it missed and then the live ones. If more than
  that was pushed before it attached, it gets an error.
  The pump doesn't start reading until the first subscriber attaches, so that one always gets the
  whole body. `subscribe_live` gives only the chunks from now on, for progress observers, and is
  lossy too.

**Streaming and buffered requests coalesce in both directions.** The coalescing key does not
distinguish them, so which mode runs is decided by the subscribers: if any asked for streaming, the
fetch runs as a stream. Then in `Waiter::finish`:

- A **`Buffered`** result is sent to every listener as-is.
- A **`Stream`** result goes to every streaming listener, each with a `SharedBody` handle of its own
  on the one body (`RequestEnd::hand_out`), and for buffered listeners the `SharedBody` is drained
  to its end into a single `Bytes` via `stream_to_bytes`. There is never a second network request or
  a second copy of the body. The buffered listeners stay registered until the body is in, so one
  that cancels meanwhile is still answered at once, and collecting stops when none is left. The body
  is capped as it would be for a buffered fetch: the request's `max_bytes`, or else
  `max_body_bytes`. `max_bytes` is part of the coalescing key, so every listener has the same cap.

The key also has the generation of the clients, which `Fetcher::reset_connections` and
`Fetcher::reload_proxy_settings` raise when they put in new ones. A request takes it when it is
submitted (`ClientSlot::for_request`), together with the proxies it starts with. So a request
submitted after such a call never joins a fetch from before it, which may have its answer from the
old address or by the old proxy. That fetch goes on for its own callers. One submitted before the
call and taken from its lane after it is still of the old generation.

The fragment of the URL is not part of the key. Each listener gets its own back in
`FetchResultMeta::final_url`, unless a redirect's `Location` named one. The events of a shared fetch
have the leader's.

---

## Streaming internals

### The peek buffer

Before the engine can decide how to treat a response (e.g. hand HTML to the parser), it needs the
headers and a sniff of the body. `fetch_response_top` returns a `ResponseTop { meta, peek_buf,
body_deadline, reader }` where `peek_buf` is the first **5 KiB** (`PEEK_MAX`) of the body and
`body_deadline` is when the rest of it must have arrived. Because reading 5 KiB
off the socket may pull in slightly more, any surplus is stashed and the returned `reader` is
reconstructed to re-read that surplus first, so the caller sees a seamless body stream starting
exactly after the peek:

```
|--- peek buffer ---|---- excess ----|---- socket ----|
                    ^ new reader replays excess, then continues from the socket
```

### top vs complete

- **`fetch_response_top`** — headers + peek + a live reader for the tail. Used by
  `perform_streaming`.
- **`fetch_response_complete`** — reads the whole body into one contiguous `BytesMut` (pre-sized
  from `Content-Length` when known) and `freeze`s it into an `Arc`-backed `Bytes`. Single copy per
  chunk, zero-copy at the boundary. Used by `perform_buffered`. See the `READ_CHUNK` note in that
  file for why spare buffer capacity is reserved before each read.

### ProgressReader, pump, and SharedBody

The tail reader is wrapped in a **`ProgressReader`** that emits `NetEvent::Progress` per chunk,
stops at cancellation, emits the request's terminal event, and feeds the HTTP cache. It does not
enforce timeouts or size limits: for a stream, `SharedBody` (via `from_reader`) does, in the
background task that pumps the reader into per-subscriber queues. The
**pump** (`pump.rs`) is the higher-level driver that fans a body out to a `SharedBody` and/or a
file on disk — writing to a temp file and atomically renaming on success (see [`pump.md`](pump.md)).

---

## Cancellation & timeouts

Cancellation is layered with `tokio_util::sync::CancellationToken`:

- Each subscriber passes its own `CancellationToken` to `submit`; when a caller cancels, its
  listener is removed, it is answered at once with `NetError::Cancelled`, and the subscriber
  count drops. Cancelling one caller does not cancel the shared fetch, and does not keep that
  caller waiting for it either.
- A caller whose token fires while its stream is still coming in loses the stream. Its `SharedBody`
  handle lets go of the body (`Hold::release`): every stream made from the handle or a clone of it
  ends with `NetError::Cancelled` at its next read, whatever was still queued for it, and the body
  goes on for the others. When nobody else can read it, the pump stops, gives the slots back and
  stores nothing. When another caller has yet to subscribe, the pump stops at the replay limit and
  waits for it, up to `read_idle_timeout`, so that it does not miss the start. The request's end is
  decided once, in the `RequestEnd` the handle and the `Lifecycle` share, so the stream ends as the
  events say. After that end the token does nothing: what is left of a body that arrived whole can
  still be read.
- The `FetchInflightEntry::parent_cancel` fires only when the *last* subscriber cancels, aborting
  the shared fetch. A request that arrives while that fetch winds down does not join it: it
  takes its place in `inflight_map` and starts a fresh one.
- A `shutdown` token passed to `Fetcher::run` stops the whole scheduler and ends every wait for
  a slot.

Retries (`retry.rs`): `perform_buffered` and `perform_streaming` wrap each attempt in
`with_retries`, which re-sends after a backoff on a retryable error or status, idempotent methods
only, honouring `Retry-After`. Streams are retried until the start of the body (the peek) is
in, since nothing has reached the caller before that; a stream that breaks later is not re-sent.

Timeouts come from `FetcherConfig`: `connect_timeout` and `req_timeout` are enforced by `reqwest`
(`connect_timeout` covers name resolution, TCP and TLS together, and is split evenly across the
addresses of one family, which are tried in turn; `req_timeout` is reqwest's total request
timeout, so it covers the body as well as the headers);
`read_idle_timeout` (max gap between reads) and `total_body_timeout` (whole-body budget, counted
from the response headers) hold from the body's first byte: `fetch_response_top` enforces them
while it reads the peek window, then the read loop of `fetch_response_complete` or the
`SharedBody` pump, which is handed what is left of the total budget. A read that blocks is cut
off when the total budget runs out, not only checked between reads.
`max_bytes` is enforced in the same two places, and a body that ends inside the peek window is
checked against it too;
`redirect_timeout` (budget for the redirect chain, armed by the first redirect) is enforced in
`get_with_redirects` around each hop's send.
A `FetchRequest` can override `req_timeout`, `read_idle_timeout`, and `total_body_timeout` for
itself (`with_req_timeout`, `with_read_idle_timeout`, `with_total_body_timeout`,
`without_total_body_timeout`); `make_request_init` and `effective_*_timeout` in `fetcher.rs`
resolve request over config. The overrides are not part of the coalescing key, so a follower
runs under the leader's timeouts. `connect_timeout` has no per-request form: `reqwest` applies
it to the connection, not the request.

---

## Security & policy

`NetPolicy` (in `fetch.rs`, its hooks grouped as `transport`, `cookies`, `auth`, `cache` and
`proxy`) is the safety hook, populated from the host via
`NetPolicy::from_context`:

- **`transport.url_allowed`** — consulted for the initial URL *and every redirect target*; the
  place to implement SSRF guards, allow/block lists. Wired to `FetcherContext::is_url_allowed`.
- **`cookies.cookies_for`** — supplies the `Cookie` header per origin from the host's jar, asked
  on behalf of the request's `RequestReference` with a `CookieHop`: the hop's URL, its method,
  and the URLs before it. Asked for every hop, and again before a hop is re-sent.
- **`transport.hsts`** — the [HSTS](#hsts) store, consulted to upgrade each hop and updated from
  each hop's response. Set from `FetcherConfig::hsts` rather than `FetcherContext`; `None` disables HSTS.
- **`cache.cors_preflight`** — the [CORS](#cors) preflight-grant cache, consulted before sending a
  preflight `OPTIONS` and updated from its response. Set from
  `FetcherConfig::cors_preflight_cache`; `None` keeps CORS enforced but preflights every time.

`FetcherConfig::dns_resolver` (`net::dns`) is the other SSRF hook, outside `NetPolicy`. When set
it is the only resolver the client uses, for every connection including redirect hops, and the
connection goes to exactly the addresses it returns (a rebound name can't redirect a pooled
connection). Return `Err` to refuse a host. `url_allowed` checks URLs, the resolver checks
addresses; a policy usually wants both. `PublicOnlyResolver` is a ready-made one that refuses every
address that is not public. Through an HTTP or `socks4a`/`socks5h` proxy a resolver only sees the
proxy's host, not the target's. Native-only.

Redirects are handled manually in `get_with_redirects` (up to `MAX_REDIRECTS` = 20 redirects and
within `redirect_timeout`) with
browser-matching semantics:

- Only 301, 302, 303, 307 and 308 are redirects (Fetch). Any other 3xx, a 300 or a 304 nobody
  asked for, is returned to the caller like any response, `Location` or not.
- A 301 or 302 turns a `POST` into a `GET`, and a 303 every method but `GET` and `HEAD`, the
  body going with the method (Fetch §4.5). Every other method keeps its body, as does every
  method on a 307 or 308.
- `Authorization`, `Cookie`, `Referer`, `Origin` and `Proxy-Authorization`
  (`SENSITIVE_REDIRECT_HEADERS`) are stripped on cross-origin redirects (RFC 9110 §15.4).
- The cookie jar is asked again for every hop, with the hop's URL and method.
- A `Location` without a fragment inherits the request's. A redirect without a `Location` is
  returned as the response; one with two is a network error (Fetch §2.2.6, §4.5).
- Only `http`/`https` targets are followed.
- Each hop goes through Fetch's order (main fetch steps 5 to 10): mixed content is upgraded or
  blocked, the referrer is determined, and only then HSTS upgrades what is still `http`. So a
  blockable `http` request from an `https` page is blocked for a known HSTS host too, and the page
  cannot tell whether the user has been there.
- Each hop is upgraded to `https` if HSTS applies, *before* `url_allowed` is consulted, so the
  hook sees the URL that will actually be requested and no plaintext request is ever opened.
- Every hop's response is checked for `Strict-Transport-Security`, not just the final one.
- [CORS](#cors) is enforced per hop when the request carries an initiating origin: mode rules
  before sending, a preflight when the method/headers need one, the CORS check on every response
  of a cors-tainted chain, and a refusal of `Location` targets with embedded credentials.
- `Referer`, `Origin` and the `Sec-Fetch-*` headers are recomputed per hop, and the
  [mixed content](#referrer-mixed-content--fetch-metadata) check runs per hop.

> reqwest's own redirect following must stay disabled (`Policy::none()` in `build_client`). If it
> is re-enabled, reqwest resolves each 3xx internally and `get_with_redirects` only ever sees the
> final response, so none of the above runs. Pinned by
> `fetcher_url_policy_is_applied_to_redirect_targets`.

---

## CORS

`net::cors` implements Cross-Origin Resource Sharing per the WHATWG Fetch spec. The crate owns
the *mechanism* because only the redirect loop sees intermediate hops — the CORS check must run
on every one of them. The embedder owns the *policy* through request fields:

- **Inert without an origin.** No `FetchRequest::origin` → no CORS anywhere, same rule as mixed
  content. A CLI embedder never meets it.
- **`RequestMode` selects the regime.** `SameOrigin` refuses cross-origin targets; `NoCors` (the
  default) allows cross-origin loads only in the shape markup can produce (safelisted method, no
  custom headers) and marks the response opaque; `Cors` runs the full check plus preflight;
  `Navigate` and `Websocket` are exempt.
- **`RequestCredentials`** (`Omit` / `SameOrigin` / `Include`, default `Include`) gates the
  cookie-jar injection per hop and selects the credentialed CORS rules (exact origin echo +
  `Access-Control-Allow-Credentials`, no wildcards).
- **Preflights** (`OPTIONS` + `Access-Control-Request-*`) are sent per hop when the method or
  headers need approval, and their grants cached in `FetcherConfig::cors_preflight_cache`
  (`CorsPreflightCache` trait, in-memory default, `Access-Control-Max-Age` honored with a 2h
  cap). A request is checked against everything the server listed; what is cached of it is cut
  to 8 KiB per list, the names asked for first. A grant is kept per jar
  (`FetcherContext::cookie_jar_key`), [network partition](#connections--network-partitions), origin,
  URL and credentials mode, also for a request without cookies: a preflight left out would tell the
  server that two jars are one browser. One whose URL, jar key, partition or origin is over 8 KiB is
  not cached. Re-preflighting after a redirect matches modern browser behaviour.
- **Tainting is annotated, never enforced by hiding data.** `FetchResultMeta::tainting` says
  what scripts may read (`Basic`/`Cors`/`Opaque`); `readable_headers()` computes that view. The
  full response always reaches the embedder — it must render opaque `<img>`s and can build
  body-sniffing policies (ORB) on top of the annotation. Enforcing script visibility is the
  embedder's job.

Failures surface as `NetError::Blocked { reason: BlockReason::Cors(CorsError), .. }` with a
typed `CorsError` naming the violated rule, and a `NetEvent::CorsPreflight` /
`NetEvent::CorsPreflightDone` pair brackets each preflight for devtools-style observability —
the second carries how long the `OPTIONS` round-trip took, and is emitted for any response that
came back, including one that then fails validation. Between them, `NetEvent::CorsPreflightSent`
reports the headers of each `OPTIONS` sent, re-sends after a proxy's `407` included. `RequestSent`
is never a preflight.

Enforcement is native-only: on wasm32 the browser's `fetch()` enforces CORS itself and hides the
`Access-Control-*` response headers the checks would need.

---

## Referrer, mixed content & fetch metadata

Three smaller policies next to CORS. Like CORS they need `FetchRequest::origin` (the initiating
document) and do nothing without it, and they are recomputed on every redirect hop in
`get_with_redirects`, since same-origin, same-site and downgrade depend on the target.

**Referrer policy** (`net::referrer`). `FetchRequest::referrer` is the initiating document's URL
and `FetchRequest::referrer_policy` its policy; the `Referer` header is computed from those per
hop. Default is `strict-origin-when-cross-origin` like browsers: full URL within the origin, only
the origin when leaving it, nothing on an https → http downgrade. A `Referrer-Policy` header on a
3xx response replaces the policy for the rest of the chain.

**Mixed content** (`net::mixed_content`). A request from a secure origin to an insecure URL is
handled per `FetcherConfig::mixed_content` or the per-request `FetchRequest::mixed_content`, and
checked again at every hop, which the caller can't do itself: a check before `fetch()` never sees
an `https://a` → `http://b` redirect. The default, `Block`, is Mixed Content Level 2 by the
request's destination: images, audio and video are upgraded to https (except on an IP host), a
top-level navigation (`document`) goes through, and everything else is blocked
(`BlockReason::MixedContent`). `Upgrade` upgrades as `upgrade-insecure-requests` does: every
request, except a top-level navigation to another host or port than the origin's, which goes out
unchanged unless it is a form submission: a `POST`, or a request with `form_submission` set. For a
navigation a nested document starts, the hosts and ports of the documents above it that sent
`upgrade-insecure-requests` count too; the caller passes them in `inherited_upgrade_origins`. On a
redirect the hop's URL is compared with these origins, not with the hop before it. `Allow` sends
them as they are. A nested document whose own origin is opaque or insecure, such as a sandboxed or
`data:` frame, is held to the same rules when a document above it is secure; the caller says so with
`secure_ancestor`.

**Fetch metadata** (`net::fetch_metadata`). `Sec-Fetch-Dest`, `-Mode`, `-Site` and `-User` are
set from `FetchRequest::destination`, `::mode` and `Initiator::User`; `Origin` is sent on
non-GET/HEAD and cross-origin CORS requests. `Sec-Fetch-Site` compares registrable domains (public
suffix list, `psl` crate) and can only degrade across a chain; `Origin` becomes `null` after a
tainting cross-origin redirect. The fetcher overwrites hand-set values for these headers, like
browsers do for forbidden header names. On a request with an `origin`, every forbidden
request-header the caller set (`Cookie`, `Host`, `Accept-Encoding`, `Sec-*`, `Proxy-*`, a method
override naming `TRACE`, ...) is removed before the first hop and reported as
`RequestChange::HeadersRemoved`. `Content-Length` and `Transfer-Encoding` always come from the
body.

On wasm32 all three are inert: the browser follows redirects itself and applies its own policies.

---

## HSTS

A site that sends `Strict-Transport-Security` over HTTPS is recorded; later `http://` requests to
it are rewritten to `https://` before any connection is opened. RFC 6797, dynamic part only — no
preload list.

`net::hsts` owns the protocol: header parsing, host matching, expiry, and the URL rewrite. An
embedder implements `HstsStore` (`load` / `store` / `remove`, keyed by host) and nothing else. The
store is a plain map; the crate ignores entries past `expires_at` even if `load` returns them.

`InMemoryHstsStore` holds 4096 hosts, at most 256 of them under one registrable domain. A site past
its share drops its own oldest entry, so one with a wildcard certificate cannot push out the
policies of others.

```rust
// In-memory store, enforced by default.
let cfg = FetcherConfig::default();

// Persist across restarts.
let cfg = FetcherConfig { hsts: Some(Arc::new(MyStore::open(&profile)?)), ..Default::default() };

// Private browsing: nothing consulted, nothing recorded.
let cfg = FetcherConfig { hsts: None, ..Default::default() };
```

`load` runs once per host label on every hop of every request, for the part of the host that fits in
a DNS name, so it must not block — keep an in-memory map and persist asynchronously.

Semantics, each covered by a test in `hsts.rs`:

- `includeSubDomains` gates inherited matches only; an exact match ignores it. Per §8.2 a host is
  a Known HSTS Host given a congruent match *or* any superdomain match asserting the flag, so a
  nearer non-matching entry does not shadow a permissive ancestor.
- A header received over plaintext is ignored (§8.1), and of several fields only the first is
  read.
- The value is parsed by the grammar of §6.1: directives separated by `;`, a value a token or a
  quoted-string (unescaped, so a `;` inside one does not split it). A value off the grammar, a
  directive given twice, a value on `includeSubDomains` or a `max-age` that is not all digits
  has the header ignored whole. A `max-age` too large for a `u64` is capped like any long one.
- `max-age=0` deletes the entry rather than storing an expired one (§6.1.1).
- An implicit port or `:80` becomes 443; any other explicit port is preserved (§8.3), so
  `http://x:8080/` upgrades to `https://x:8080/`.
- IP literals never match.
- A host longer than a DNS name can be (253 bytes) still matches its superdomains, but only names
  up to that length are looked up. A URL can have a host of a megabyte, and looking up each of its
  superdomains would take the scheduler half a minute.

Upgrades happen in `Fetcher::run` before the coalescing key is derived
([lifecycle](#request-lifecycle) step 3), and in `get_with_redirects` per hop before the URL policy
check ([security & policy](#security--policy)).

Native-only: on wasm32 the browser's `fetch()` applies its own HSTS, and CORS filtering hides the
response header.

Testing: HSTS ignores plaintext responses and IP-literal hosts, so the plain mock server on
127.0.0.1 cannot arm a store. `TestServer::tls(domain)` serves HTTPS with a generated certificate —
trust it via `cert_pem()` and point the client at `socket_addr()` with reqwest's `resolve`. An
`#[ignore]`d live check runs against `hsts.badssl.com` (`cargo test -- --ignored hsts_live`).

---

## TLS errors & overrides

A failed handshake fails the request with `NetError::Tls(TlsError)`: kind (`Expired`,
`UnknownIssuer`, `HostnameMismatch`, ...), host and the rustls message, taken from the
`rustls::Error` at the bottom of reqwest's error chain. Observers get `NetEvent::TlsFailed`.

The fetcher builds its own rustls configs (`tls::client_config`), which verify with the platform's
verifier and record each handshake as a `TlsRecord`: the chain as sent, the name it was checked
for, the stapled OCSP response, protocol version, signature scheme, verdict and time. A response has
it as `FetchResultMeta::tls`, a cache entry as `CacheEntry::tls` (replaced when a `304` confirms the
entry), a failure as `TlsError::record` or `TransportError::tls`.

reqwest offers a response the leaf at most, and nothing through a proxy, so the record takes
another way (`net::tls::capture`): `TlsRecordLayer` wraps the connector, the verifier writes to a
task-local the layer set, and the layer files the record under the connection's own and peer
address. The response's `HttpInfo` has the same two. A client is not told when a connection
closes, so records are held up to 2 MiB, the ones used longest ago dropped first. Only a verified
handshake has a record, so TLS sessions are not resumed.

A server that asks for a client certificate gets none. What it asked for is in the record: the
names of the CAs it accepts, up to 32 KiB of them, and the signature schemes. A TLS 1.3 server that
insists on one ends the connection only when the handshake is done, so it is a request that fails.
The client's error then names the connection's addresses, by which the record is found. Over HTTP/2
the error never has a `rustls::Error` in it, so it is a `NetError::Transport` with the record in
`TransportError::tls`. Over HTTP/1.1 it is a `NetError::Tls` with the record in `TlsError::record`,
or a `NetError::Transport` as well when the server was faster than the request. One case has no
record: an HTTP/1.1 connection that ends before the request is on it can give a `NetError::Tls` for
which the client names no connection.

Set `FetcherConfig::tls_overrides` to a `TlsOverrideStore` to allow "proceed anyway". The platform's
verifier is then wrapped in one that, when verification fails:

1. gives up unless it's a certificate error other than a revoked certificate
   (`TlsErrorKind::is_overridable`);
2. refuses if the host is a known HSTS host (RFC 6797 §12.1);
3. accepts if the store has this (host, fingerprint);
4. otherwise asks `FetcherContext::tls_override(&error)`, and records a `true` in the store.

A `TlsError` includes the certificate (DER) and its SHA-256 fingerprint. Usual
flow: request fails, show the certificate, on "proceed" call `store.accept(host, fingerprint)`
and retry. Overrides are per (host, certificate); revoking only affects new connections.

A response over an accepted override is not cached, does not refresh a stored response and does
not arm HSTS. On a direct connection the store is asked again for the response's certificate.
reqwest leaves the certificate out of a response to `https` through a proxy, so there the host
decides: the verifier keeps the hosts it let through (`HostsLetThrough`), and every proxied
response from one of them counts, for as long as the fetcher lives and also after a `revoke`. It
keeps 256 hosts; once it has that many, every proxied `https` response counts.

```rust
let overrides = Arc::new(InMemoryTlsOverrideStore::new());
let cfg = FetcherConfig { tls_overrides: Some(overrides.clone()), ..Default::default() };
// ... on NetError::Tls(e) and the user clicking through:
overrides.accept(&e.host, e.fingerprint.unwrap());
```

Native-only. Testing: `TestServer::tls` is self-signed, so the platform verifier rejects it;
`cert_der()` gives the certificate to compare fingerprints against.

---

## HTTP caching

A private cache, consulted and updated at every hop of `get_with_redirects` rather than once per
fetch, so a cacheable redirect is an entry of its own and a stored `301` is followed without a
request. The store is `FetcherConfig::cache` (an `HttpCache`, in-memory by default);
`FetchRequest::cache_mode` picks how one request uses it.

An entry is stored under a `CacheKey`: the method, the URL, the
[network partition](#connections--network-partitions) of the hop, and the jar and credentials the
hop carried, if any. Two sites that load the same thing each fetch and store it, so neither can
tell from the time it takes that the other did. The partitions share the cache's budget.
Whatever drops an entry because it is wrong (a write, a `304` that changes `Vary`) drops it for
every jar of that network partition. The copies of another partition stay: a page there could tell
from a missing one what happened here.

Because a hop can be answered without a response from the server, the loop and its consumers read
the hop through `HopResponse`, which is either a `reqwest::Response` or a stored `CacheEntry`.

Per hop, after the headers for it are computed (so `Vary` selects on the cookies, the upfront
credentials and the negotiation headers as sent):

1. `cache::decide` looks at the stored variants and the request's directives and cache mode, and
   returns `Use` (serve it, send nothing), `Revalidate` (send with `If-None-Match` /
   `If-Modified-Since`), `Send`, or `NotCached` (`only-if-cached` with nothing stored, which
   fails the request with `BlockReason::NotCached`).
2. A `304` to a revalidation produces the stored entry with the response's headers merged in and
   the age clock restarted (§4.3.4). The caller sees the stored 200, not the 304, and that is what
   the CORS check judges: a `304` need not repeat `Access-Control-Allow-Origin`. When the `304`
   changes `Vary`, everything stored for the URL in the network partition is dropped first: the
   old entry would still match. With a `Vary` that no request can match (`*`, a name that is not a
   header name, or more names than are kept) nothing is stored in its place.
3. `cache::is_storable` decides whether the response may be written (§3). A redirect is written
   immediately; the final response's write waits for its body.

An answer from the server that is not stored is still newer than what is stored for the URL, so it
drops that, in every variant and for every jar of the network partition (`HttpCache::invalidate`):
one with `no-store`, without freshness, with a `Vary` no request can match, with a body over
`HttpCache::max_entry_bytes`, or blocked by the CORS check. So does a page that is only kept for
going back, see below. Else a stale entry would go on answering while each revalidation is thrown
away. What is stored stays when

- the status is a `408`, a `429` or a 5xx: the server cannot answer now, and the stored response is
  the best there is (for a 5xx, §4.3.3). Nor does a `304` or a `101` replace anything;
- the status is a `407`, a `421` or a `425`: it is about the proxy or the connection, not the
  resource;
- the request kept itself out of the cache: `NoStore`, a `no-store`, `Range` or condition of its
  own, or a clicked-through certificate;
- the response could be stored, but its body fails or the caller cancels before its end. One that
  its headers or its `Content-Length` rule out drops what is stored before the body is read.

A body that only ends because the connection does (plain `http`, HTTP/1.x, no `Content-Length`, not
chunked) looks whole when it is cut off, so a response with one is not stored. A redirect is: its
body is never read.

A `304` that names another version, or whose headers would bring the entry over 6000 header lines
or 512 KiB of names and values, updates nothing: the entry is dropped and the hop sent again without
conditions. An update takes all of the `304`'s headers (§3.2), so taking a part is no way out.

A response with neither a freshness nor a validator is not storable by that rule: no normal
request could use it. A top-level navigation (destination `document`) is the exception, since
going back may show a page however stale it is (§6): `cache::is_history_storable` lets it in when
the cache asks for such pages (`HttpCache::max_history_page_bytes`), unless it says `no-store`,
`no-cache`, `must-revalidate` or `stale-while-revalidate`. `InMemoryHttpCache` holds them in a
second LRU with a budget of its own. A `Default` request still goes to the server; the embedder
navigates history with `CacheMode::ForceCache`. The next answer from the server to a navigation to
the URL drops the page its own jar kept (`HttpCache::forget_history_page`), whether it is stored
itself or not, and with a 5xx too. Only a navigation that goes past the cache leaves it: `NoStore`,
a `no-store` of its own, a `Range` or a condition.

The body only exists once someone reads it, so a storable response leaves `get_with_redirects` as
a `PendingStore` that the reader completes. `ProgressReader` carries a `CacheCollector` that
copies bytes as they are delivered and writes the entry when the stream ends, which covers the
buffered and the streaming path in one place: a fetch that is cancelled, fails, or grows past
`HttpCache::max_entry_bytes` never commits, and the last of these drops the older entry.

The cache can still refuse the entry for its headers or key, or have no room for it.
`HttpCache::put` returns whether it is stored, and only then is `CacheOutcome::Stored` reported. An
entry that is refused drops the older ones like any response that is not stored.

The cache mode also tells the caches on the way, as Fetch does: `NoCache` sends
`Cache-Control: max-age=0`, `Reload` and `NoStore` send `Pragma: no-cache` and
`Cache-Control: no-cache`, each only when the caller set none. They are added to the send after
the CORS decision, so the mode alone never costs a preflight. A `Default` request that carries a
condition of the caller's own (`If-None-Match`, `If-Modified-Since`, `If-Match`,
`If-Unmodified-Since`, `If-Range`) is handled as `NoStore`, as Fetch does: the caller is asking
the server, so neither sonar's cache nor one on the way answers for it.

A stale response its `stale-while-revalidate` still covers (RFC 5861 §3) is used without asking
the server by a request with a client, as Fetch puts it: in sonar, one with an `origin`, in the
`Default` mode, on any hop. `NetEvent::Cache` reports it as `CacheOutcome::Stale`, and the hop
hands a `Revalidation` to `CachePolicy::revalidate_in_background`: where the revalidation starts,
which is that hop as the redirect chain had left it at its start. Fetch revalidates with a clone
of the request, so it carries the hop's URL, method and headers (without the ones only the user
agent sets, which every hop works out again), the URLs before it (the `SameSite` context of the
cookies), the referrer and referrer policy, `Sec-Fetch-Site`, a tainted origin, the response
tainting and the redirects counted; `get_with_redirects` takes the chain up from there when the
request carries it in `RequestInit::background_revalidation`. The `Fetcher` turns it into a
request of its own, queued by the run loop: the request again, in `NoCache` mode but without the
`Cache-Control: max-age=0` that mode sends (Fetch's "prevent no-cache cache-control header
modification flag"), at `Priority::Low`, buffered so the cache gets the whole response. It
reports to the observer `FetcherContext::background_observer_for` gives it (by default the one
`observer_for` gives) under a request id of its own,
and is no work of the reference's: `on_ref_active` and `on_ref_done` are not called for it. Two
revalidations from the same place in the same chain share one fetch, as any two alike requests
do; the coalescing key keeps them apart from a caller's own `NoCache` request, which does send
`max-age=0`. The fetcher starts one revalidation at a time per stored response (a cache key and
variant), whatever headers or chain the requests it answers came with, and has at most 16 waiting
or running. One that is left out is not queued: the next stale answer asks again. A request
without an origin, a `must-revalidate` response, and a request whose own `max-age` or `min-fresh`
the stale response does not meet revalidate before using it.

`Set-Cookie` is removed before a response is stored, so a cache hit cannot re-apply a cookie, and
so are the hop-by-hop headers. A body the fetch decoded is stored
without its `Content-Encoding`, and only answers requests that also decode, since the raw caller
asked for different bytes.

Known limits: shared-cache rules (`s-maxage`, the `Authorization` restriction of §3.5) do not
apply to a private cache; range requests and `206` are not stored; and a cors-mode request that
needs a preflight still sends it before a cache hit is considered.

---

## Authentication challenges

A `401` (origin server) or `407` (proxy) is retried as long as credentials for it can be found.
`get_with_redirects` re-sends the hop, at most `MAX_AUTH_ATTEMPTS` times for the server and as
many for the proxy, and only a response that is not a challenge continues through the redirect
chain. A hop through an authenticating proxy to a protected server carries both answers at once,
`Proxy-Authorization` and `Authorization`. Every challenged response is reported as
`NetEvent::AuthRequired`, answered or not.

The re-sent hop carries what the cookie jar has by then, so a session that a `401` renews goes out
with the credentials. The same holds for a hop asked again after a `304` that does not fit the stored
response. A `Cookie` header the caller set stays as it is. With another login, a stored response is
only revalidated by a strong `ETag`: two logins can have a page each with the same date or weak tag,
so a `304` to those would confirm the body of the other.

A CORS preflight answers a `407` from the hop's proxy in the same way, with its own attempts, and
reports only that one: any other challenge is a preflight that failed.

The CORS check runs on the response that is left once the hop's proxy has been answered, as in
Fetch. A `407` from the proxy that nothing answers is checked too, so a cors request it lacks an
`Access-Control-Allow-Origin` for is blocked.

Per challenged hop, for each challenge in the order the server listed them:

1. `FetcherConfig::credentials` (a `CredentialStore`, in-memory by default) is asked for the
   challenge's `ProtectionSpace` — target + scheme + origin + realm, where the origin is the
   server's for a server challenge and the proxy's for a proxy challenge;
2. otherwise `FetcherContext::on_auth_challenge(&challenge)` is asked, so an embedder can answer
   from its own password manager or refuse a scheme it cannot compute;
3. the answer becomes an `Authorization` / `Proxy-Authorization` header (marked sensitive) and the
   hop is re-sent. A password the server then accepts is written to the store; credentials it
   refuses are removed from it, and `challenge.attempt` tells the hook it is being asked again. A
   `Credentials::Raw` answer is used but not stored, since it was computed for the challenge it
   answered.

`Credentials::Basic` is encoded here (RFC 7617). `Credentials::Raw` carries a verbatim header
value for `Digest`, `Bearer` and `Negotiate`; the challenge's `params` (`nonce`, `qop`,
`algorithm`, …) are parsed and handed over to build one from.

The hook is synchronous, like `tls_override`, so a password dialog works the same way as a
certificate warning: return `None`, prompt, then either seed the store or re-submit the fetch.

Two limits:

- Server credentials follow `FetchRequest::credentials` and are only attached to a chain the CORS
  regime left untainted (`ResponseTainting::Basic`). `Authorization` is not a CORS-safelisted
  header, so adding it to a cors request would need its own preflight and adding it to a no-cors
  one would forge a header markup cannot produce. Navigations and requests without a document
  origin are unaffected, and those are the ones a browser shows its password dialog for.
- Proxy challenges are native-only: on wasm32 the browser owns the proxy connection and forbids
  the header.

Credentials do not survive a hop: the header is added to the send, not to the request, so a
redirect starts from the caller's headers again (and `Authorization` is in
`SENSITIVE_REDIRECT_HEADERS` for a hand-set one).

A site already logged in to gets its `Basic` credentials with the first send instead of after a
`401` every time, as browsers do. The store says what to send (`CredentialStore::upfront_for`):
`InMemoryCredentialStore` sends a `Basic` server password to the origin it was accepted on, for
paths at or below the directory where it was accepted (RFC 7617 §2.2), and nothing else. The
same conditions apply as for answering a challenge, per hop, so a redirect to another origin
finds nothing to send. A store that does not implement it keeps the challenge-first behaviour.
The store is asked before the HTTP cache is, which matches `Vary: Authorization` against the
credentials it answers with.

---

## Observability

Two traits decouple the net stack from the host's event system:

### NetObserver

`NetObserver::on_event(&self, ev: NetEvent)` receives lifecycle events. `NetEvent` variants:
`Accepted`, `Started`, `RequestSent`, `Redirected`, `ResponseHeaders`, `ResponseConnection`,
`Progress`, `BodyPreview`, `Finished`, `Failed`, `Cancelled`, `Retrying`, `Blocked`, `TlsFailed`,
`SecurityUpgraded`, `RequestModified`, `CorsPreflight`, `CorsPreflightSent`, `CorsPreflightDone`,
`AuthRequired`, `Cache`, `DnsResolved`, `DnsFailed`, `Connected`, `Warning`, `Io`. `NullEmitter`
is a no-op implementation for callers that don't care.

**Security changes.** When a policy changes a hop instead of refusing it, the observer is told.
`SecurityUpgraded { from, to, reason }` reports an `http` hop sent as `https`, for HSTS or a mixed
content upgrade. `RequestModified { url, change }` reports every other change, one event per
change: credentials removed from the URL, a `Referer` trimmed or suppressed by the referrer
policy, `Origin` sent as `null`, credentials withheld by `same-origin` credentials mode, headers
stripped on a cross-origin redirect, and a method changed by a redirect. `UpgradeReason` and
`RequestChange` are `#[non_exhaustive]`. A hop's changes come before its `RequestSent`. Changes
made while following a redirect come right after its `Redirected`. A hop nothing changed reports
nothing. A refused hop is `Blocked`, never one of these. The `Sec-Fetch-*` headers are always
computed rather than changed, so they only show in `RequestSent`. Coalesced requests each report
their own lifecycle (`net::lifecycle`): every one opens with `Accepted` (a follower's `joined`
is the id of the request that started the fetch) and ends once, with its own `Cancelled` when its
caller cancels. The request that started the fetch reports everything the fetch does; a follower
gets only the shared `Progress`, the fetch's `SecurityUpgraded`, `Blocked` and `TlsFailed` (the
ones before it joined when it joins; a retried fetch reports them per attempt, as the leader
sees them, without the `Retrying` and `Started` in between) and the end.

`NetEvent` is `#[non_exhaustive]`: a `match` over it needs a catch-all arm, and new events can
be added without a breaking release.

**Lifecycle.** A request taken by the `Fetcher` opens with `Accepted` and ends once
(`net::lifecycle`), whatever path it takes. One refused before it was sent is `Accepted`,
`Blocked`, `Failed`; one cancelled while it waited for a slot is `Accepted`, `Cancelled`. Each
attempt that goes out reports `Started`, so a retried request has one per attempt, with
`Retrying` between them; only the last attempt's end is reported. `FetcherContext::on_ref_active`
and `on_ref_done` bracket the same span, per request.

**Terminal events.** Every request ends in exactly one of `Finished`, `Failed`, or `Cancelled`,
including one whose body reader is dropped before end-of-stream. Which of the two that reports
depends on whether the body arrived: one that fit in the peek window is `Finished`, and a
partly-read body that was abandoned is `Cancelled`, because the transfer did not happen. One that
was cut off by a timeout or its size cap is `Failed`, with the error the caller gets. The
elapsed time on a drop is measured to the last read that moved bytes rather than to the drop,
so a reader held idle by its owner does not report that wait as transfer time.
`Failed` is emitted for any failure wherever it happened; the events that name a specific cause
— `Blocked`, `TlsFailed` — are emitted first and carry the detail, so an observer can treat
`Failed` as "this request is over" without matching every cause it might have. A cancelled
request is not a failure and reports only `Cancelled`. The `error` of a `Failed` is an
`anyhow::Error` around a `NetError`; `downcast_ref::<NetError>()` gives it back.

**Request and body reporting.** `RequestSent` carries the method, URL and headers of the
request the HTTP client assembled for one hop, emitted once those headers are final — after
credentials and conditional headers are added, and after a redirect has restarted from the
caller's set. For a request made through the `Fetcher`, those are the headers that go on the
wire rather than an approximation of them, and `tests/e2e.rs` holds that to the wire by
comparing the reported set against what a mock server received.

The guarantee rests on writing every header here instead of leaving one to the HTTP client. A
client merges its own default headers when a request *executes*, not when it is built, and never
exposes them for reading, so anything left to it would be sent unreported — which is why
`accept` and `accept-encoding` are composed by the fetcher rather than defaulted by the client,
and why `content-length` is set from the body instead of being computed by the connection.
Everything the crate derives is included for the same reason: cookies from the jar, `Referer`,
`Origin`, the `Sec-Fetch-*` set. The user agent is the one value that cannot be written per
request, being configured on the client; it is reported from what `NetPolicy::with_user_agent`
was told, and a policy that was told nothing reports none rather than guessing.

What is left is created by the connection, and is determined by what is reported rather than
being a free choice: `host` — `:authority` over HTTP/2, where it is not a header field at all —
is the authority of the reported URL, and `transfer-encoding: chunked` frames a body of unknown
length over HTTP/1.1, which is precisely the case where no `content-length` is reported. Two
narrower gaps remain: HTTP/2 drops headers that only mean something to HTTP/1.1, so a
hand-set `connection` or `te` is reported and not sent; and `Proxy-Authorization` stays with the
client for an `https` target, where it rides the invisible `CONNECT` tunnel, and for a proxy
from the operating system's settings (macOS, Windows). For `ProxyConfig::Rules` and the proxy
environment variables on an `http` target it is reported, whether the credentials are the rule's
`auth` or in the proxy URL, computed through `hyper_util`'s proxy matcher — the same code
the client matches with, so scope, `no_proxy` and the Basic encoding cannot drift from it; a
second implementation would not merely misreport a header, it would send credentials to a host
that was never meant to see them. None of this holds on `wasm32`, where the
browser's `fetch()` owns the connection and strips every header the Fetch spec forbids a caller
from setting — `accept-encoding`, `content-length`, `cookie`, `origin`, `referer`, the
`sec-fetch-*` set — before applying its own; they are still computed and reported, because that
is what the request asked for and the browser's substitutes are not observable.

`BodyPreview` carries the leading bytes of a response body, and is emitted
only when `NetObserver::body_capture_limit(headers, content_length)` returns a limit — asked
once per response with the headers in hand, defaulting to `None`, so an oversized or unwanted
body is refused before anything is copied. The body is teed as the consumer reads it rather
than buffered ahead, so capturing does not move the timings; a consumer that stops early, or a
body that fails part way through, still reports what arrived with `truncated` set. A cache hit
reports a preview cut from the stored entry to the same budget.

**Timing events.** `DnsResolved`, `Connected`, and the `CorsPreflight`/`CorsPreflightDone` pair
each carry an `elapsed`, so the embedder can break the time before the first byte into
resolution, connection setup, and preflight instead of seeing one opaque gap.
`ResponseHeaders` marks time-to-first-byte and `Finished` carries the total, so the whole
waterfall is reconstructable; `examples/timings.rs` prints exactly that.

They **nest rather than tile**: resolution happens inside reqwest's connector and the connect
timing wraps that connector, so `Connected` encloses `DnsResolved`, and the durations
deliberately do not add up to the elapsed total.

They also report only work that actually happened: a request served from the connection pool
emits no `DnsResolved` and no `Connected` (its `ResponseConnection`, right after
`ResponseHeaders`, still gives the HTTP version and the peer), and a hop covered by a cached CORS
grant emits no preflight events — the absence is the answer, rather than a zero that would read
as "instant".
`DnsResolved` comes from the fetcher's resolver: the `FetcherConfig::dns_resolver` set, or
`dns::SystemResolver` when none is, so every lookup the client makes is timed. It carries the
addresses, and the source and whether the answer was cached when the resolver implements
`DnsResolver::lookup`. A lookup that fails reports `DnsFailed` with its kind, and the request's
`TransportError` carries the same kind in `dns` and the name, of the host or the proxy, in
`dns_name`, or for `Refused` the request is blocked with `BlockReason::DnsPolicy`; the default
`lookup` calls `resolve` and calls every failure `Other`. The name of a SOCKS proxy is the
exception: the client does not pass on why it did not resolve, so the error has neither.
`DnsResolved`, `DnsFailed`, `Connected` and the preflight events are native-only: on wasm32 the
browser owns resolution, connection setup, and preflighting alike.

`Connected` is produced by a tower `connector_layer` (`net::connect_timing`) wrapped around
reqwest's connector, and `DnsResolved` from inside the resolver. Both sit below the request
layer, where the request's observer is not in scope, so `net::observer::CURRENT_OBSERVER` — a
`tokio::task_local` bound for the duration of the HTTP exchange — carries the right observer
down. Task-local rather than thread-local because a fetch may resume on a different worker
thread between polls. `Connected` carries no host: reqwest's connector request type is opaque,
and the observer receiving it is the attribution that matters.

### FetcherContext

Implemented by the host and passed to `Fetcher::new`. The bridge between scheduler and application:

- `observer_for(reference, req_id, kind, initiator)` — returns the `NetObserver` for a given
  request (lets the host route events per tab/resource).
- `background_observer_for(reference, req_id, kind, initiator)` — the same for a background
  revalidation the fetcher starts itself, so the host can report it apart from the request it
  refreshes (default: `observer_for`).
- `on_ref_active` / `on_ref_done` — fired for every request, a coalesced one included, as it
  is accepted and as it ends (outstanding-work tracking per reference).
- `is_url_allowed(url)` — URL policy hook (default: allow all).
- `cookies_for(reference, url)` — returns the `Cookie` header value for a request hop (default:
  none), wired into `CookiePolicy::cookies_for`. `reference` is the request's, so a host with a jar
  per tab or partition answers from the right one.
- `cookies_for_hop(reference, hop)` — the same for one `CookieHop`, which also carries the hop's
  method and the request's URL list so far: a host judging `SameSite` needs both (`Lax` only on a
  safe cross-site navigation; a detour through another site taints the rest of the chain).
  Defaults to `cookies_for(reference, hop.url)`; this is what `CookiePolicy::cookies_for` calls.
- `cookie_jar_key(reference)` — which jar the cookie hooks answer `reference` from; credentialed
  requests coalesce only on the same key, and CORS preflight grants are kept per key (default: the
  reference, so none share).
- `network_partition(reference, hop)` — which requests may share connections, the slots of an
  origin, a fetch in flight, cached responses and CORS preflight grants (default: all); see
  [connections & network partitions](#connections--network-partitions).
- `on_cookies_received(reference, hop_url, set_cookie_values)` — called for every response carrying
  `Set-Cookie` headers, redirect hops included, when the request's credentials mode attached
  cookies to that hop; a `credentials: omit` request cannot write the jar.
- `tls_override(error)` — whether to accept a certificate that failed verification (default:
  no). Only used with `FetcherConfig::tls_overrides`, and not asked about a revoked certificate;
  see [TLS errors & overrides](#tls-errors--overrides).
- `on_auth_challenge(challenge)` — credentials for a `401`/`407` challenge (default: none); see
  [Authentication challenges](#authentication-challenges).

All of `is_url_allowed`, `cookies_for`, `on_cookies_received`, `tls_override`, and
`on_auth_challenge` have default implementations, so a minimal context only has to provide
`observer_for`, `on_ref_active`, and `on_ref_done`.

---

## Error model

`NetError` (`types.rs`) is the single error type, cheaply cloneable (`Arc`-wrapped payloads) so one
error can fan out to many listeners:

| Variant | Meaning |
|---------|---------|
| `Blocked` | Hop refused by policy. Carries a `BlockReason` (mixed content, URL policy, unsupported scheme, CORS, not cached, bad port, forbidden method) and the URL of the hop that was refused. |
| `Transport` | The HTTP client failed. Carries a `TransportError`: a `kind` (`Connect`, `Timeout`, `Redirect`, `Body`, `Decode`, `Request`, `Builder`, `Other`) and the client's own message with its source chain flattened into it; for a failed lookup the resolver's message instead, with its kind in `dns`, the name in `dns_name` and what it waits for in `dns_waits_for`; in `tls` the `TlsRecord` of the connection when a send failed on one. |
| `ProxyAuthRequired` | A proxy answered the `CONNECT` for an `https` request with `407`. Carries the proxy (without credentials) and the hop's URL. Not retried. Native-only. |
| `Tls` | TLS handshake failed. Carries a `TlsError` (kind, host, message, and, where known, the certificate, its fingerprint and the `TlsRecord`; see `TlsError::certificate`); also emitted as `NetEvent::TlsFailed`. Native-only. |
| `Redirect` | Redirect resolution failed (missing `Location`, bad scheme, too many hops, blocked). |
| `Io` | I/O error reading the body. |
| `Cancelled` | Request cancelled. |
| `Timeout` | Idle or total-body timeout. |
| `Read` | Body read/assembly error (e.g. a lossy subscriber that fell behind, or one that came too late). |
| `BodyTooLarge` | The body is over its cap (the request's `max_bytes`, or `max_body_bytes` for a buffered fetch without one or one that joined a stream): its `Content-Length` says so, or more arrived, before or after a stream was handed over. Carries the cap. Not retried. |
| `Other` | Anything else, a fetch that [panicked](#panics) included. |

Errors are delivered as `FetchResult::Error(NetError)` to every coalesced listener.

`Transport` spares a caller from reaching past sonar to the client to find out what went wrong:
a send that never connected and a body that stopped part way read the same from above, and only
sonar knows which client is under it. Match on `kind`; `message` is the client's own wording and
changes between its releases.

### Panics

A panic in the task of a fetch, in one of the embedder's hooks or in the crate itself, ends that
fetch: every request waiting for it, and every reader of a stream under way, gets a
`NetError::Other`, and the observers hear `Failed`. The error does not carry the panic's message,
which can hold a URL. The slots are given back and the entry leaves the in-flight map, so the next
request for the URL starts a fetch of its own. A fetch dropped with its runtime ends the same way,
as `Cancelled`.

An observer, `on_ref_active` and `on_ref_done` are only told things, so a panic in one of those
loses that call and the fetch goes on.

The scheduler loop is not covered. The hooks it calls itself (`observer_for`,
`background_observer_for`, `cookie_jar_key`, the first `network_partition` and `is_url_allowed` of a
request, the HSTS store) stop `Fetcher::run` when they panic. Nor is a build with
`panic = "abort"`, wasm32 among them, where a panic ends the program.

---

## Where to go next

- Design rationale and narrative: [`net-design.md`](net-design.md)
- The pump component: [`pump.md`](pump.md)
- Planned long-lived streams: [`streaming-protocols.md`](streaming-protocols.md)
- Runnable code: `examples/simple_fetch.rs`, `examples/fetcher.rs`, `examples/fetcher_harness.rs`

[`reqwest`]: https://docs.rs/reqwest
