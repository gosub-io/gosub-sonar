# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.22.0] - 2027-01-01

### Added

- `CacheEntry::outgrown_by`: whether a `304`'s headers would make the entry larger than
  `updated_by_304` may make it
- `TlsRecord::client_certificate_request`: that the server asked for a client certificate during
  the handshake, with the names of the CAs it accepts (DER, at most 32 KiB of them) and the
  signature schemes, as a `ClientCertificateRequest`. None is sent, as before
- `TransportError::tls`: the `TlsRecord` of the connection a request failed on, for a failure after
  the handshake. A TLS 1.3 server that insists on a client certificate refuses only then, so to
  recognise that look at `client_certificate_request` in both `TlsError::record` and
  `TransportError::tls`: over HTTP/2 it is always a `NetError::Transport`, over HTTP/1.1 either.
  Over HTTP/1.1 a `TlsError` can still be without a record when the server is faster than the
  request
- `FetchRequest::inherited_upgrade_origins` and `RequestInit::inherited_upgrade_origins` (default
  empty), set with `with_inherited_upgrade_origins`: for a nested document, the origins of the
  documents above it that sent `upgrade-insecure-requests`. Under `MixedContentPolicy::Upgrade`, a
  link in a frame that navigates the whole tab to `http` on one of their hosts and ports is
  upgraded, as `upgrade-insecure-requests` does. Without them it is still sent as it is
- `net::hsts::MAX_HSTS_ENTRIES_PER_SITE`: the most hosts of one registrable domain an
  `InMemoryHstsStore` holds (256)
- `SharedBody::subscribe_lossy`, `SharedBody::subscribe_lossy_with_cap` and
  `SharedBody::combined_reader_lossy`: the whole body, from a subscriber that is dropped with an
  error when it falls behind, for a consumer that must not slow down the others
- `FetcherContext::network_partition`: names the network partition of a request, per hop (Fetch
  section 2.7), so that sites, profiles or zones do not share connections. Requests in different
  partitions do not share a fetch in flight either, nor the slots `h1_per_origin` and
  `h2_per_origin` give an origin. By default everything is in one partition
- The cache keeps a page loaded as a top-level navigation (`RequestDestination::Document`) that has
  neither a freshness nor a validator, so that back and forward can show it again with
  `CacheMode::ForceCache`. A normal request still goes to the server. `InMemoryHttpCache::new` keeps
  these pages in 4 MiB on top of its 16; `with_limits` keeps none unless
  `InMemoryHttpCache::with_history_limit` gives them a budget. Another `HttpCache` gets them only
  when it implements the new `max_history_page_bytes` and `forget_history_page`;
  `CacheEntry::is_history_only` tells them apart, and `cache::is_history_storable` is the rule
- `Fetcher::reload_proxy_settings`: reads the system's proxy settings again, for
  `ProxyConfig::System`, to call after a network change. Every send after it goes by the new
  settings, on a connection of its own, the next redirect hop of a request under way included. An
  unusable proxy variable fails the call and changes nothing. A `Proxy-Authorization` the caller set
  on a request is dropped when the call changes the request's proxy, reported as
  `RequestChange::HeadersRemoved`, which can now come after the first hop. `reset_connections` still
  keeps the settings read last
- `FetchRequest::secure_ancestor` and `RequestInit::secure_ancestor` (default `false`), set with
  `with_secure_ancestor`: a document above the requesting one is secure. What a sandboxed or `data:`
  frame in an `https` page loads over `http` is then blocked or upgraded as for the page itself, on
  every hop. Without it such a frame is still not checked, as its own origin is not secure
- `FetchResultMeta::tls`: the TLS handshake of the connection a response was read from, as a
  `TlsRecord`: the certificate chain as the server sent it, the name it was checked for, the
  stapled OCSP response, the protocol version, the signature scheme, the time and the verdict
  (`TlsVerdict`: trusted, let through by an override, or rejected, with the reason). Through a
  proxy it is the host's handshake. A cached response has the one it was stored with, or of the
  connection whose `304` last confirmed it. `None` for `http`, for synthetic results, on wasm32,
  and for a connection whose record had to make room: a fetcher holds 2 MiB of them, some
  hundreds of connections

### Changed

- **Breaking:** `TransportPolicy` has a private field, except on wasm32, so outside this crate it
  can no longer be built with a struct literal, not with `..Default::default()` either, and a
  pattern that takes it apart needs `..`. Start from `NetPolicy::default()` and use its `with_*`
  methods, or assign to the public fields of `TransportPolicy::default()`
- **Security:** mixed content to a known HSTS host is blocked like any other. Under
  `MixedContentPolicy::Block` a script, stylesheet, frame or `fetch()` that an `https` page
  requests over `http` used to be upgraded by HSTS and loaded, on the first hop and after a
  redirect. It now fails with `BlockReason::MixedContent`, as in Fetch, which blocks mixed content
  before it applies HSTS. A page could tell from the difference whether the user had visited the
  host
- Under both `Block` (images, audio, video) and `Upgrade`, `NetEvent::SecurityUpgraded` gives
  `UpgradeReason::MixedContent` for a request the mixed content check upgrades, also when the host
  is a known HSTS host. It gave `UpgradeReason::Hsts`
- **Breaking:** `HttpCache::put` returns a `bool`: whether the entry is stored. A cache of your own
  returns `true` for an entry it stored or accepted to write later, and `false` for one it refused
  or dropped at once
- **Breaking:** `CacheKey` has a new public field, `network_partition`, and is `#[non_exhaustive]`.
  Make one with `CacheKey::new(method, url).in_partition(jar).in_network_partition(name)` instead of
  a struct literal, and add `..` to a pattern. An `HttpCache` that compares the fields one by one,
  or writes them to disk, has to include the new one. `PreflightKey` has the same field, for a
  `CorsPreflightCache`
- **Breaking:** `HttpCache::invalidate` drops the entries of the key's network partition only, for
  every jar. An implementation has to compare `network_partition` there as well as the method and
  the URL
- **Breaking:** cancelling a request ends its stream too. A caller that cancelled after it was
  handed the stream still got the body, while the events of its request ended with `Cancelled`, and the
  download went on even when nobody else read it. Now every stream made from that `FetchResult` ends
  with `NetError::Cancelled` at the next read, and the download stops when no other caller can read
  it, which frees its connection slot. This compiles without a change: code that cancels its token
  once it has the stream, and reads on, has to leave the token alone until it is done reading. Other
  callers of the fetch read on, and are no longer held up by a reader of the cancelled one. Once the
  body has arrived whole the cancel does nothing, and the request's one end event is `Finished`
- `TlsError::certificate`, `fingerprint` and `record` are also set when a TLS 1.3 server ends an
  HTTP/1.1 connection once the handshake is done, as it does for want of a client certificate, if
  the request was sent by then. For an `http` URL `TlsError::host` then names the `https` proxy that
  did so
- **Breaking:** `RequestInit` has a new public field, `inherited_upgrade_origins`. A struct literal
  that lists every field needs it; `RequestInit::new` and `..RequestInit::default()` do not
- **Breaking:** `SharedBody::subscribe_stream`, `SharedBody::subscribe_with_cap` and
  `SharedBody::combined_reader` are no longer dropped with "body subscriber fell behind the
  producer" when they read slower than the body comes in. The download waits for them, as it did
  for `subscribe_lossless` and `combined_reader_lossless`, which are now other names for the same.
  This compiles without a change, so check each use:
  - drop a stream that is no longer read. Kept but not read, it holds up the fetch, its connection
    slot and every caller that shares it, until `total_body_timeout` (`read_idle_timeout` does not
    end it). When that is `None`, only dropping the stream, cancelling its request or shutting down
    the fetcher ends it
  - read two streams of one body at the same time, not one after the other
  - use the `_lossy` names where being dropped is what you want

  `SharedBody::push`, and with it `net::pump`, still waits for nobody and drops any subscriber
  whose queue is full. `subscribe_live` is still dropped when it falls behind
- Requests with and without credentials no longer share a connection (Fetch section 2.6). A host
  that gets both is connected to once more. A CORS preflight counts as one without credentials.
  `FetcherConfig::pool_max_idle_per_host` holds for each of the two pools
- **Breaking:** `get`, `put` and `clear` of `CorsPreflightCache` take one `PreflightKey` (partition,
  origin, URL, credentials) instead of an origin, a URL and a flag. An implementation of the trait
  uses the whole key as its map key, and its `clear` drops the grants with and without credentials.
  A caller makes a key with `PreflightKey::new(origin, url, credentials).in_partition(jar)`
- reqwest's `blocking` feature is no longer enabled. This crate never used it; a crate that uses
  `reqwest::blocking` and got it through this one has to enable it itself
- **Breaking:** `RequestInit` has a new public field, `secure_ancestor`. A struct literal that lists
  every field needs it; `RequestInit::new` and `..RequestInit::default()` do not
- Simple API: a `Referer` in `SimpleOptions::headers` is no longer replaced on a redirect. It is
  sent up to the first redirect to another origin, and not after that, as the `Fetcher` does
  with one set by hand. Credentials and a fragment are taken out of it, on the first request
  too, and one that may have them but is no URL is not sent
- **Breaking:** `TlsError` gained the public `record` field, the `TlsRecord` of the failed
  handshake, so a `TlsError` struct literal outside this crate must set it (`None` will do)
- **Breaking:** `CacheEntry` gained the public `tls` field, so a `CacheEntry` struct literal
  outside this crate must set it (`None` will do). An `InMemoryHttpCache` charges an entry for its
  record, a few kilobytes on `https`
- `TlsError::certificate` and `fingerprint` are set when a handshake fails on the server's
  certificate or later, not only when the certificate is refused with
  `FetcherConfig::tls_overrides` set. Check `TlsErrorKind::is_overridable` before offering "proceed
  anyway", not whether there is a certificate
- TLS sessions are no longer resumed without `FetcherConfig::tls_overrides` either, as they already
  were not with it: a resumed connection does not verify the certificate, so it would have no
  `TlsRecord`. Each new connection to a server that only speaks TLS 1.2 takes one round trip more,
  and so does one to a TLS 1.3 server that wants another key exchange than the client offers
  first, which is no longer remembered
- A response over plain `http` whose body only ends because the connection closes, without a
  `Content-Length` or chunks, is no longer cached: cut off halfway it looks the same, and half a
  page was shown again until it expired
- Docs: what `tainting`, `auto_decode`, `connect_timeout`, `allowed_bad_ports` and the cookie hooks
  do on wasm32

### Fixed

- **Security:** a CORS preflight grant was cached with every name the server listed, repeats
  included, so a page and its own server could make the preflight cache hold megabytes per URL
  for two hours. What is cached of a grant is now cut to about 8 KiB of methods and 8 KiB of
  header names, those the request asked for first. The request itself is still checked against
  the whole list; a later one that needs a name left out is preflighted again
- **Security:** the HTTP cache kept every name a `Vary` lists, repeats included, and charged only
  their bytes to its budget. A response with 195,000 names held over 9 MB and was charged 0.6 MB,
  and a request header it named was copied once per repeat. Each name is now held once, with its
  overhead charged, and a response whose `Vary` lists more than 64 different names is not stored.
  A `304` with such a `Vary` drops what is stored for the URL
- A `304` with `Vary: *`, or with a `Vary` name that is not a header name, no longer leaves an entry
  in the cache that no request can match
- A response that is not stored because of its `Vary` (`*`, a name that is not a header name, too
  many names) drops what is stored for the URL. With the first two, the older response stayed and
  kept answering while it was fresh, also after a reload had fetched the new one
- A proxy URL the HTTP client cannot route through now fails `Fetcher::new` and the simple API,
  from the environment and from `ProxyConfig::Rules` alike: a host with `"`, a backtick, `{` or
  `}` (an unfilled `http://${PROXY_HOST}:3128`), a URL over 65534 bytes with its
  credentials, or a proxy variable that is not Unicode. Such a proxy was skipped without an
  error, and its traffic went direct or through the proxy of another variable
- A socks proxy whose host is not ASCII or has a percent escape (`socks5://bücher.test:1080`) is
  used, with its host as punycode. It was skipped in the same way
- A `REQUEST_METHOD` that is not Unicode counts as CGI too, so `HTTP_PROXY` is ignored
- `hyper-util` 0.1.18 or later is required: older ones skip a proxy that has a user name and no
  password (`http://token@proxy.test`)
- **Security:** the `Referer` of a request `Fetcher` upgrades for HSTS is judged against the
  `http` URL that was asked for. A link from an `https` page to `http://` on a known HSTS host
  sent the origin under the default policy, and the full URL under `no-referrer-when-downgrade`;
  it now sends none. Redirects already did this. For an `http` page on that same host the request
  now counts as same-origin, so it can get the full URL where it got less. An `http` and an
  `https` request for such a host no longer share a fetch when their `Referer` differs
- With `FetcherConfig::tls_overrides` set, a response over a clicked-through certificate is kept
  out of the HTTP cache, does not refresh it with a `304` and does not arm HSTS for two cases that
  were missed: a host that is an IPv6 address, and any `https` request through an HTTP or SOCKS
  proxy. Until now such a response was still served from the cache after
  `TlsOverrideStore::revoke`. Through a proxy the certificate of a response is not known, so
  there it goes by host: once an override let a connection to a host through, no later response
  from that host through a proxy is cached or arms HSTS for as long as the fetcher lives, also
  when the host has a valid certificate by then. Other hosts are not affected, unless overrides
  let 256 hosts through: from then on it goes for every host
- Background revalidations of stale responses (`stale-while-revalidate`) had no limit: a page that
  sent another header value with each request started one for each, all for the same stored
  response, and its other requests to that server waited behind them. A stored response is now
  revalidated once at a time, whatever the requests send, and a fetcher has at most 16
  revalidations waiting or running
- A body cut off after its first 5 KiB by the read idle timeout, the total body timeout or the size
  cap of the fetch ends its request with `NetEvent::Failed`, carrying the `NetError` the caller
  gets. It was reported as `NetEvent::Cancelled`, as if the caller had given up. That includes a
  stream nobody starts to read before the timeout
- `NetEvent::BodyPreview`'s docs said its bytes are not decoded. They are, unless the request turned
  `auto_decode` off
- **Security:** the headers of `304` responses were added to a cached entry without limit. A server
  that sent new names each time could bring it to where the header map panics, and that URL then
  never answered again. An entry that an update would bring over 6000 header lines or 512 KiB of
  header names and values is now dropped, and the response fetched again without conditions
- `InMemoryHttpCache` refused an entry over its per-entry limit but kept the older one it was to
  replace, which could go on answering, such as without what a `304` had changed. It now drops it
- A buffered request that shares a fetch with a streamed one no longer fails with "body subscriber
  fell behind the producer" when the network delivers faster than the body is collected, as on a
  busy runtime or with a large body from a fast server. The download waits for it instead
- **Security:** a cached response kept its whole HTTP/1.1 response head in memory, and the room of
  the headers that are not stored, such as `Set-Cookie`. The cache's budget counted neither: 4000
  responses with large `Set-Cookie` headers held 2.9 GB in a cache of 16 MiB. So did the head of a
  `304` that updated an entry. An entry now holds a copy of the headers it stores and no more
- **Security:** the key of a cached response kept the memory of the URL's fragment, which the
  cache's budget does not count. An entry for a URL with a 60 KB fragment held 60 KB more than it
  was charged for
- The docs had `CacheMode::Reload` and `CacheMode::NoCache` the wrong way round: a browser's normal
  reload is `NoCache`, its force reload is `Reload`. What the modes do has not changed
- `CacheOutcome::Stored` was reported for a response the cache had refused, or evicted at once: one
  whose body fits but whose headers, key or `Vary` values bring it over the limit. It is reported
  only for a response that `HttpCache::put` says it stored
- **Security:** the HTTP cache and the CORS preflight cache were shared by all sites, so a site
  could tell from the time a request took that another site had loaded the same thing. They are now
  kept per `FetcherContext::network_partition`. With the default, one partition for everything,
  nothing changes
- A body collected for buffered callers that had joined a streamed fetch was read to its end after
  all of them had cancelled
- A hop that is sent again, with the answer to a `401` or `407` or after a `304` that does not fit
  the stored response, carried the cookies from before the first send. It asks
  `FetcherContext::cookies_for_hop` again now, so a session that a `401` renews goes out with the
  credentials. A `Cookie` header the caller set stays as it is
- The cookies of a `304` that names another version than the stored response did not reach
  `FetcherContext::on_cookies_received`
- A `304` that confirms a stored response no longer has to repeat its CORS headers. A cross-origin
  `cors` request was blocked on every revalidation when it did not, and the entry was never
  refreshed. The stored response, with the headers of the `304` written over its own, is what is
  checked now, as in Fetch
- **Security:** the errors of the `Fetcher` no longer print the path and query of a URL, which can
  hold a token that then ends up in a log. This goes for `Display` and `Debug` of `NetError`, the
  `message` of a `TransportError`, the `reason` of `NetEvent::Retrying`, and the errors
  `Fetcher::new` gives for an unusable proxy. The texts of a request no longer say which URL it
  was: take it from the `url` of the error or the event, or from the request
- A proxy variable whose URL has an `@` in its path, such as `http://proxy:3128/x@`, was refused as
  unusable
- A `RequestBody::file` is opened on a blocking thread, and the request's timeout, its redirect
  budget and a cancel apply while it is. A file on a mount that hangs, or one replaced by a FIFO,
  blocked a runtime thread without a limit. A path that is a FIFO by then is an error
- A request that was coalesced onto one for the same URL with another fragment got that request's
  fragment in `FetchResultMeta::final_url`. It gets its own now, unless a redirect named one
- **Security:** one site could push every other policy out of an `InMemoryHstsStore`, by
  answering with `Strict-Transport-Security` from 4096 hosts under one wildcard certificate. A
  site past `MAX_HSTS_ENTRIES_PER_SITE` now drops its own oldest entry; the entry of the
  registrable domain itself stays. A store of your own needs its own bound
- Policies recorded at the same time took an `InMemoryHstsStore` past `MAX_HSTS_ENTRIES`, and it
  did not shrink back
- **Security:** a page could hold up every request of the fetcher with one URL: with an entry in the
  HSTS store, a host of 1 MB kept the scheduler busy for 35 seconds. Only names of up to 253 bytes,
  as long as a DNS name can be, are looked up now. A longer host still matches its parent domains
- A response with more than 100 header lines over HTTP/1.1, or 16 KiB of headers over HTTP/2, such
  as a page that sets over a hundred cookies, failed, in the `Fetcher` with
  `TransportErrorKind::Request`. The limits are now 5000 lines over HTTP/1.1, about 400 KiB in total
  as before, and a header list of 192 KiB over HTTP/2, which counts 32 bytes per header besides its
  name and value. They hold for the `Fetcher` and the simple API. On wasm32 the browser's limits
  apply, as before
- A bypass entry with a port that is an address is compared as an address: `[0:0:0:0:0:0:0:1]:853`
  covers `[::1]:853`, which went through the proxy. One that is a name covers names only: `2.53:853`
  and `.192.0.2.53:853` no longer cover `192.0.2.53:853`, which went past it
- `NullEmitter`, and so `NullContext`, no longer records every event it drops as a `debug` level
  tracing span. That wrote `Set-Cookie` values and full URLs to an application's logs
- **Security:** a `401` to the revalidation of a stored response, answered with another login, could
  show that login the stored body of the one before, and store it there: the request went out again
  with the old response's date and `ETag`, and two pages can have the same date or weak tag. Only a
  strong `ETag` goes out with another login now
- A response whose only freshness or validator is in a header its `Connection` names is no longer
  stored: that header is not kept, so only a request that takes any stale response (`ForceCache`,
  `OnlyIfCached`, `max-stale`) could use the entry. It drops what is stored for the URL, as a
  response with a `Vary` no request can match does
- A fetch whose task panicked, for instance in a hook of the embedder's, left its callers waiting
  forever, and every later request for the same URL with them. They now get a `NetError::Other`, as
  do the readers of a stream under way and of a `SharedBody::from_reader` whose reader panics, and
  the observers hear `Failed`. A fetch dropped with its runtime ends as `Cancelled`
- An observer that panicked ended the fetch or the scheduler loop, and could abort the process. It
  now loses that event only, and so do `on_ref_active` and `on_ref_done`
- **Security:** CORS preflight grants were shared by all cookie jars. A server that gave each
  visitor a URL of its own could tell from a preflight that was not sent that two profiles are one
  browser. A grant is now kept per `FetcherContext::cookie_jar_key`, also for requests without
  credentials, so each jar asks once for itself. The default key is the request's reference: a
  context that does not override it gets a preflight per reference, and shares grants again by
  returning a constant
- **Security:** a CORS preflight grant is no longer cached for a URL, jar key or origin over 8 KiB;
  the server is asked each time. A page could fill the cache with 1024 URLs of any length
- A request made after `Fetcher::reset_connections` joined a fetch of the same request from before
  it, so its response could come from the address a name pointed to before the reset. It gets a
  fetch of its own now, and so does one made after `reload_proxy_settings`
- Simple API: the error for a `SimpleOptions::cookies` that is no valid header value no longer
  repeats the cookies, which could end up in a log that way
- **Security:** Simple API: its errors no longer print credentials, the path and the query of a
  URL, each of which can end up in a log that way. They name the scheme, host and port at most, as
  the errors of the `Fetcher` do. A `reqwest::Error` in one has no `url()` any more: take the URL
  from the call. On wasm32 a URL with credentials is refused before the browser sees it, as the
  browser's error repeats it
- **Security:** `Debug` of `SimpleOptions` no longer prints the cookies, nor the values of the
  `Authorization`, `Proxy-Authorization` and `Cookie` headers. `Debug` of `Response` no longer
  prints the values of its cookies and `Set-Cookie` headers; `Display` still does
- Simple API: a redirect to another origin sent the whole previous URL as `Referer`, path and
  query included. It gets only the origin now, and nothing from a secure origin to an insecure
  one (`strict-origin-when-cross-origin`, the `Fetcher`'s default). A URL over 4096 bytes is
  cut down to its origin within the origin too
- Through a `socks4` or `socks5` proxy, a request to an IP literal went to the first address the
  `DnsResolver` returned for the literal, not to the literal itself, and the check of the literal
  was reported as `NetEvent::DnsResolved` or `DnsFailed`. The resolver can still refuse a literal;
  its addresses are now ignored and nothing is reported, as without a proxy
- `TlsError::host` names the `https` proxy when the handshake with the proxy is known to be what
  failed: its certificate was refused, or the request is for an `http` URL and the handshake
  failed after the proxy had sent its certificate. It named the host of the URL, except for a
  refused certificate with `FetcherConfig::tls_overrides` set
- `NetEvent::Failed` for a body that breaks off after the peek window carries the `NetError` the
  caller gets, like every other `Failed`, so `error.downcast_ref::<NetError>()` always works on
  one from this crate. It was a string before: the text loses its `body read failed: ` prefix
- A response that is not stored left the older one for its URL in the cache, which went on
  answering: a page with `stale-while-revalidate` stayed as it was after the server had changed it
  to `no-store`, a `404` or a body over the cache's limit, and `CacheMode::ForceCache` showed a page
  older than the one last seen. Such a response now drops what is stored for the URL, for every jar
  of the network partition. One with status 407, 408, 421, 425, 429 or 5xx does not, nor one to a
  request that keeps itself out of the cache. A cache of your own gets an `HttpCache::invalidate`
  for each response that is not stored, so that call should be cheap
- Under `MixedContentPolicy::Upgrade`, `mixed_content::evaluate` and `evaluate_for` upgrade a `ws`
  URL to `wss`; they made it `https`. An `ftp` URL, which became `https` as well, is now blocked,
  and so is an image, audio or video from a `ws` or `ftp` URL under `Block`. `Fetcher` was not
  affected: it takes `http` and `https` URLs only
- On wasm32 every fetch through a `Fetcher` panicked: std's clock and tokio's timers do not work
  there, and a task was spawned outside the `LocalSet`. The clock and the timeouts now use the
  page's `performance.now()` and `setTimeout()`, and no tokio runtime is needed, only a `LocalSet`
  to run the fetcher on. There, `ResponseTop::body_deadline` is a `web_time::Instant`

## [0.21.0] - 2026-12-29

### Added

- `TlsErrorKind::is_overridable`: whether an override can let the error through, to check before
  offering "proceed anyway". `is_certificate_error` stays true for `Revoked`, so it no longer
  answers that
- `net::dns::PublicOnlyResolver`, a `DnsResolver` that wraps another one (`SystemResolver` by
  default) and refuses every address that is not public by the IANA special-purpose registries:
  loopback, private, link-local, CGNAT, multicast, reserved and the like, also when an IPv6
  address carries it. One such address in an answer refuses the name, and the request is blocked
  with `BlockReason::DnsPolicy`. It is not the default. Through an HTTP or `socks4a`/`socks5h`
  proxy it only sees the proxy's host; its docs say what to do about that. It replaces the
  example in the `dns` module docs, which missed a number of ranges
- `NetEvent::CorsPreflightSent { url, headers }`: the headers of a CORS preflight's `OPTIONS`, once
  per send, between `CorsPreflight` and `CorsPreflightDone`
- `test-support`: `RecordingObserver::cors_preflights_sent()`
- `FetchRequest::form_submission` and `RequestInit::form_submission` (default false), set with
  `with_form_submission`: the navigation submits a form. Only needed for a form sent with `GET`,
  since a `POST` navigation counts as one without it, and only used for a top-level navigation
  under `MixedContentPolicy::Upgrade`

### Changed

- **Breaking:** `RequestInit` has a new public field, `form_submission`. A struct literal that
  lists every field needs it; `RequestInit::new` and `..RequestInit::default()` do not
- The `HttpCache` docs say what a cache that writes entries to disk has to look out for:
  `CacheEntry::vary` holds the `Authorization` and `Cookie` that were sent when the response
  varies on them
- Mixed content: `MixedContentPolicy::Upgrade` no longer rewrites a top-level navigation
  (destination `document`) to another host or port than the requesting origin's, as
  `upgrade-insecure-requests` does not. An embedder that chose `Upgrade` now gets a link from
  `https://a.test` to `http://b.test` sent over `http`, with no `SecurityUpgraded`, and
  `is_url_allowed` sees the `http` URL. A redirect of such a navigation is judged the same way.
  Navigations to the same host and port, form submissions, nested documents and subresources are
  upgraded as before. A form sent with `GET` looks like a link: set `form_submission` on it, or
  to another host it is no longer upgraded. Nor is a top-level navigation that a nested document
  starts to the host of the page embedding it, which the spec does upgrade: only the requesting
  origin is known
- The docs of the simple API say that it applies no URL policy: a `file:` URL reads any regular
  file the process can read, and URL credentials are sent as `Authorization: Basic`. URLs that a
  page controls belong in the `Fetcher`; `sync_fetch` is no longer suggested for a stylesheet
  found while parsing

### Fixed

- **Security:** a response of a few KB with more than one `Content-Encoding` could keep a runtime
  thread decoding for seconds to hours without any output, and no timeout, `max_bytes` or
  cancellation stopped it. A body that takes far more input than it gives output now fails with
  `TransportErrorKind::Decode`, and timeouts and cancellation apply while a body is decoded, also
  the timeout of the simple API
- A revoked certificate is always refused. With `tls_overrides` set, the store or
  `FetcherContext::tls_override` could accept it like an expired one; neither is asked about it now
- `TlsError::host` of an IPv6 literal has no brackets (`::1`) whether or not `tls_overrides` is
  set. Without it, and for a handshake that failed before the certificate was checked, it was
  `[::1]`, which is not the name a `TlsOverrideStore` is asked for
- Cookies from `FetcherContext::cookies_for_hop` or `cookies_for` that are not a valid header
  value are still not sent, but no longer silently: a `NetEvent::Warning` names the hop, without
  the value
- `NetEvent::RequestSent` reports the `proxy-authorization` of a plain-`http` request when the
  credentials are in the proxy's URL, as they are in `HTTP_PROXY` and `ALL_PROXY`. It was sent
  but not reported
- A `304` that changes `Vary` replaces the cached response it updates. The old entry stayed next to
  the new one and kept answering requests that the new `Vary` tells apart: with `Vary: Cookie`
  added, a request with another cookie got the first one's page. What else is stored for the URL is
  dropped too
- With `http` 1.6.0 one non-ASCII cookie from the jar left out the whole `Cookie` header, and
  other non-ASCII header strings were dropped or refused: `Credentials::Raw`, `ProxyAuth::Custom`,
  a `RequestBody`'s `content_type`, the user agent, and `SimpleOptions::cookies`. All are sent as
  UTF-8 again. On wasm32, where reqwest fails a request with such a header, they are still left
  out, and a non-ASCII `FetcherConfig::user_agent` no longer fails `Fetcher::new`
- An empty answer from a `DnsResolver` fails the connect behind a `socks4://` or `socks5://` proxy
  too, as its docs say. The name was sent to the proxy, which then resolved it. For every
  connection it is now reported as `NetEvent::DnsFailed` with `DnsFailureKind::NoAddresses`, also
  in `TransportError::dns`, where it was a `DnsResolved` without addresses
- Behind a `socks4://` or `socks5://` proxy a `DnsResolver` is asked about an IPv6 literal without
  brackets (`::1`), as everywhere else
- `Vary: Authorization` is matched against the credentials the fetcher sends upfront, and a
  `304` that brings it records the ones the fetcher added. Both went by the caller's headers
  alone, so a response stored with that `Vary` was always fetched again for upfront credentials
- `header_order` applies to a CORS preflight too
- A CORS preflight for an `http` URL answers its proxy's `407`, from the credential store or
  `on_auth_challenge`, and reports it as `NetEvent::AuthRequired`. It used to fail with
  `CorsError::PreflightStatus`
- A cross-origin cors request to an `http` URL answers its proxy's `407`. The CORS check ran on the
  `407` first and blocked the request; it now runs on the response that is left, or on the `407`
  when nothing answers it
- A cookie jar with the key `jar:` shared cached responses with one whose key is empty (since
  0.20.1)

## [0.20.1] - 2026-12-27

### Fixed

- **Security:** the HTTP cache served a response to a request with an `Authorization` to
  requests with another one, or with none, when the request attached credentials (the default)
  and used the same cookie jar key. With an empty key, as `NullContext` has, requests with
  credentials `Omit` got it too. This went for a header the caller set, an answer to a `401`,
  and credentials sent upfront. Such a response is now stored for that `Authorization` alone,
  and one to a caller's own `Cookie` for that cookie alone. Cookies from a jar with an empty key
  no longer share a partition with requests that carry none (GHSA-xh33-8gmx-j5wc)
- **Security:** after a redirect to another origin, `simple_get_with`, `sync_get_with` and
  `sync_fetch_with` left the caller's `Authorization` and `Cookie`, and credentials in the URL,
  out of the first request to it, but sent them again when that origin redirected to itself. They
  are now dropped for good at the first redirect to another origin. A proxy's credentials could
  reach a server that is not behind the proxy the same way; they now go with every request
  through the proxy and no other, and credentials in a URL are no longer in the request line
  sent to it. The plain helpers were affected for credentials in the URL and
  the proxy's, the `Fetcher` was not. The error for a refused redirect (too many, to a bad port,
  from `https` to `http`) is no longer a `reqwest::Error`, and names the URL redirected to

## [0.20.0] - 2026-12-21

### Added

- `DnsResolver::lookup`, an optional second method that returns a `DnsAnswer` (the addresses,
  a `source` label such as `"doh"`, and whether it was `cached`) or a `DnsFailure` with a
  `DnsFailureKind`: `NotFound`, `NoAddresses`, `Blocked` (by the user, e.g. an override),
  `Timeout`, `Refused` (by policy), `Misconfigured` or `Other`. The fetcher calls it where it
  called `resolve`. The default calls `resolve`, with no source, not cached, and `Other` for
  every failure, so a resolver that implements only `resolve` works as before; `SystemResolver`
  keeps it (GOS-806)
- `NetEvent::DnsFailed { host, elapsed, kind, message }`: a lookup that fails is reported where
  an answer would be. A retried request reports each failed attempt. An IP-literal host is
  checked with the resolver, not looked up, and reports nothing (GOS-806)
- `TransportError::new(kind, message)` (GOS-806)
- `test-support`: `RecordingObserver::dns_answers()` and `dns_failures()` (GOS-806)

### Changed

- **Breaking:** a lookup that fails with `DnsFailureKind::Refused` blocks the request:
  `NetError::Blocked` and `NetEvent::Blocked` with the new `BlockReason::DnsPolicy`, for a name,
  `localhost` and an IP-literal host alike, instead of a connect failure. A block is not
  retried. A failure from `resolve` alone keeps the classification it had: a connect failure,
  or a timeout when the resolver's error is one (GOS-322)
- **Breaking:** `BlockReason` is `#[non_exhaustive]`, so a `match` on it needs a catch-all arm
  (GOS-322)
- **Breaking:** `NetEvent::DnsResolved` has three new fields: `addrs`, the addresses in the
  order the resolver gave them, and `source` and `cached` from `DnsAnswer`. A pattern without
  `..` and code that builds the variant need them (GOS-806)
- **Breaking:** `TransportError` has a new field, `dns: Option<DnsFailureKind>`: why the name
  did not resolve, when that is why nothing connected (`kind` stays what it was: `Connect`, or
  `Timeout` for a resolver error that is a timeout). It is
  `#[non_exhaustive]` now, so outside sonar build one with `TransportError::new` and set the
  fields after it (GOS-806)

### Fixed

- A body served from the HTTP cache is held to `max_bytes`: one over the cap fails with
  `BodyTooLarge` before it is handed over, as a declared length off the wire does. A buffered
  fetch used to get the whole stored body, and a streamed one reported `Finished` to the
  observer while its reader failed with `BodyTooLarge` (GOS-870)
- `test-support`: an HTTPS `TestServer` builds its TLS config with the process's default
  crypto provider, or aws-lc-rs when none is installed. It panicked in a build where rustls
  has more than one provider and none was installed

## [0.19.0] - 2026-12-15

### Added

- `test-support`: `RecordingObserver::joined()`, the `joined` of the first `Accepted` (GOS-713)
- `Fetcher::reset_connections`: every send from then on goes through a new HTTP client, so
  pooled connections and TLS sessions are no longer used, e.g. after a DNS change. The client
  is taken at each send: a queued request, a redirect hop and a retry after the reset use the
  new one; what was already sent finishes on its connection. No change on wasm32, where the
  browser owns the connections (GOS-808)

### Changed

- `ProxyConfig::System` on macOS and Windows: the client is given the proxy settings read when
  the fetcher was built, instead of reading the operating system's again, so that a later
  `reset_connections` routes as the first client did. A system proxy that cannot be written as a
  URL now fails the request: a link-local IPv6 address with a zone id, or a name whose last
  label is a number. An explicit default port (`:80`) is dropped, a socks proxy without a
  port uses 1080, as with `ProxyConfig::Rules`, not 80, and a socks proxy with empty
  credentials (`socks5://@proxy`) is offered without them (GOS-808)
- **Breaking:** a body over its cap (the request's `max_bytes`, or the fetcher's
  `max_body_bytes` for a buffered fetch without one or one that joined a stream) fails with the new
  `NetError::BodyTooLarge { max }`, not `NetError::Read` with a message, so a caller can tell
  the limit from other failures without parsing text. A `match` on `NetError` needs an arm for
  it. This holds for a declared `Content-Length` over the cap, a buffered body, a stream, and
  a buffered request that joined a stream. The text is `body exceeded maximum size of N
  bytes`; a refused `Content-Length` used to read `content-length L exceeds maximum size of N
  bytes`, and a stream that went over its cap after its first 5 KiB `max size exceeded during
  read` (GOS-712)
- **Breaking:** `ReaderOptions` has a new field, `already_read` (default 0): bytes of the body
  read before the reader was handed over, which count towards `max_size`. A
  `ReaderOptions { .. }` literal without `..Default::default()` needs it. A reader over its
  `max_size` now ends with `NetError::BodyTooLarge { max: max_size }`, not `Read` (GOS-712)
- **Breaking:** `NetEvent::Accepted::joined` is `Option<RequestId>`, not `bool`: the request id
  of the request whose fetch this one joined, `None` for a request that starts its own. That
  request may have ended already (cancelled by its caller while the fetch goes on). A
  background revalidation only ever joins another one, so both ids went to
  `FetcherContext::background_observer_for`. `joined: true` is `joined: Some(_)` (GOS-713)

### Fixed

- A request that joined another's fetch gets the fetch's `SecurityUpgraded`, `Blocked` and
  `TlsFailed` events, not only its `Progress` and end, so a coalesced request upgraded or
  blocked as mixed content says so. One that joins after such an event gets it when it joins
  (GOS-722)
- A buffered request that joins a streamed fetch of the same URL is capped by its own
  `max_bytes`, as it is on its own, and only by `FetcherConfig::max_body_bytes` when it sets
  none. It was always held to `max_body_bytes`, so a body the request allowed could be refused.
  A cap of `usize::MAX` there no longer overflows: it panicked in a debug build and gave an
  empty body in a release one (GOS-724)

## [0.18.1] - 2026-12-09

### Added

- `NetEvent::ResponseConnection`: per hop, right after `ResponseHeaders`, the HTTP version the
  response was read with and the peer of its connection, as a `ConnectionPeer`: the host's
  address, the proxy's address for a proxied request, or `Unknown`. Not emitted for a cache hit
  or on wasm32. Whether the connection was new is still told by `Connected`

## [0.18.0] - 2026-12-02

### Changed

- **Breaking:** `chrono` is replaced by `time`, as `chrono` is unmaintained (RUSTSEC-2026-0543).
  Instants are `time::OffsetDateTime` where they were `chrono::DateTime<Utc>`, and spans are
  `time::Duration` where they were `chrono::TimeDelta`: `HstsEntry::expires_at` and
  `is_expired`, `CacheEntry::requested_at`, `received_at`, `current_age`, `freshness_lifetime`,
  `is_fresh` and `updated_by_304`, `cache::parse_http_date`, `cache::decide`,
  `cache::entry_from_response`, and the `now` of `CorsPreflightCache::get` and `put` (GOS-374).
  The instants sonar takes itself are in UTC; one a caller passes in keeps its offset
- The two-digit year of an RFC 850 HTTP-date is the one no more than 50 years ahead of now
  (RFC 9110 §5.6.7), not a fixed 1970-2069 window

## [0.17.0] - 2026-11-13

### Changed

- **Breaking:** `NetPolicy`'s hooks are grouped into public sub-structs, so a struct literal or
  field access names the group: `transport` (`TransportPolicy`: `url_allowed`,
  `allowed_bad_ports`, `hsts`, `tls_overrides`, `dns_resolver`, `on_protocol`, `speaks_h2`),
  `cookies` (`CookiePolicy`: `cookies_for`, `on_cookies`, `cache_partition`), `auth`
  (`AuthPolicy`: `on_auth_challenge`, `credentials`), `cache` (`CachePolicy`: `store`, formerly
  `NetPolicy::cache`, `revalidate_in_background`, `cors_preflight`) and `proxy` (`ProxyPolicy`:
  `proxy_authorization`, `proxy_for`, `proxied`). `user_agent` stays on `NetPolicy`. A literal
  written as `NetPolicy { cookies_for, ..NetPolicy::default() }` reads
  `NetPolicy { cookies: CookiePolicy { cookies_for, ..CookiePolicy::default() }, .. }`. The
  `with_*` builders are unchanged. `cache` and `proxy` are native only
- Stopping the fetcher (cancelling the token given to `Fetcher::run`) now also cancels fetches
  already under way, streamed bodies included; they used to run on until they finished or
  timed out, holding their connections, slots and request references. Such a fetch ends with
  `Cancelled` and the reason `fetcher shut down`, not `all callers cancelled` (GOS-278)
- `ProxyConfig::System` (the default) fails closed on a proxy from the environment it cannot
  use: `Fetcher::new` and the simple API (`simple_get`, `sync_get`, ...) now return an error
  naming the variable, such as `ALL_PROXY=socks5h://...` in a build without the `socks`
  feature. Such a value used to be skipped with a warning, sending its traffic direct and
  skipping the operating system's proxy settings as well. The error leaves out the URL's
  userinfo (GOS-304)
- On wasm32 the browser's `fetch()` gets the request's credentials mode, cache mode, referrer
  and referrer policy. It got none, and ran on its own defaults (`same-origin` credentials).
  Under the default `RequestCredentials::Include` a cross-origin `cors` request now carries
  cookies, and a server answering `Access-Control-Allow-Origin: *` fails it; `fetch()`-style
  requests want `SameOrigin`. A referrer of another origin than the hosting page's is not
  sent: the browser would send the page's own URL in its place. `CacheMode::OnlyIfCached` is
  refused with `BlockReason::NotCached`: the browser takes it from a `same-origin` request only
  (GOS-358)

### Fixed

- A proxy URL with a scheme other than `http`, `https` or a socks one (`socks://`, `ftp://`, a
  typo such as `htpp://`) now fails `Fetcher::new` and the simple API, from the environment
  and from `ProxyConfig::Rules` alike. Such a rule was accepted and never routed through, so
  its traffic went direct, or through a looser variable after it (GOS-353)
- A response whose `Content-Encoding` lists more than eight codings is no longer decoded: it is
  passed on as it came, like one with a coding that cannot be undone. One decoder was nested
  per coding, and a list of thousands (`gzip,gzip,...` in a 50 KB header) overflowed the stack
  and aborted the process, through the fetcher and the simple API alike (GOS-352)
- `parse_challenges` reads at most `MAX_CHALLENGES` (16) challenges from a `401` or `407`.
  Each carried a copy of the URL and went to the credential store and the context, so a
  `WWW-Authenticate` listing hundreds of thousands cost gigabytes with a long URL (GOS-356)
- A full `InMemoryHstsStore` now drops the entry stored longest ago, not the one expiring
  soonest. `max-age` is the server's to choose, so a site could fill the store with hosts of
  its own set to expire in a century and push out every real policy (GOS-355)
- A response received over a clicked-through certificate (an accepted TLS override) is no
  longer stored in the HTTP cache, and a `304` over one no longer refreshes a stored entry. A
  cache hit makes no connection, so such an entry went on answering after the override was
  revoked (GOS-354)
- `SharedBody` keeps chunks below 16 KiB together in its replay instead of one `Bytes` each.
  The replay limit counted bytes only, so a body sent in 1-byte chunks held about a hundred
  times the limit, and every late subscriber cloned that again: 4 MiB pushed a byte at a time
  now costs about 4.6 MB instead of 394 MB. A late subscriber gets the small chunks it missed
  as fewer, larger ones (GOS-357)
- A `Strict-Transport-Security` header is checked for repeated directives in linear time. The
  check scanned every earlier name per directive, so a 400 KB header of distinct directives
  held a fetch task for seconds (GOS-358)
- `InMemoryHttpCache` charges closer to what an entry really holds: about 136 bytes of map
  bookkeeping per header instead of 4, the key twice (it sits in the map and the LRU order),
  and a body without the spare capacity of the buffer it was collected in. The per-entry
  ceiling now covers the whole charge, URL and `Vary` values included. Small responses with
  many empty headers could hold several times the budget (GOS-358)
- The HTTP cache reads a `Cache-Control`, `Pragma` or `Vary` line with a non-ASCII byte
  instead of skipping it, and compares such a request header value byte for byte under
  `Vary`. Skipping failed open: `no-store` next to the byte was lost, the `Vary` names with
  it, and a request header compared as absent (GOS-358)
- The `Debug` output of a `ProxyRule` without a scheme (`alice:secret@proxy:8080`) no longer
  shows the password. reqwest routes such a rule as `http://`, but only URLs with a scheme
  were redacted (GOS-358)
- A proxy rule without a scheme (`127.0.0.1:8080`, `proxy.corp:8080`) is read as `http://`
  when deciding which rule a request goes through, as reqwest reads it. It counted as not
  routing, so the next rule's credentials went on a request sent to the first rule's proxy
  (GOS-358)
- On wasm32, where the browser follows redirects itself, a response from another URL is
  taken as that URL's: it is the final URL reported, `FetcherContext::is_url_allowed` is asked
  about it (and a `false` withholds the response), and the CORS regime and tainting are judged
  from it. A `401` from it is reported for it and not answered with the first URL's
  credentials (GOS-358)
- Fetches waiting for a connection slot are kept per origin, so an origin at its limit is
  passed over once instead of once per fetch waiting on it, and a cancelled fetch leaves the
  line at once. Every enqueue and every freed slot scanned all waiters under the pool lock:
  queueing 10k fetches on one stalled origin took 2.6 s, 40k took 44 s (GOS-358)
- The connection slot pool forgets an origin once it has no slots in use, and remembers only
  the last 1024 origins seen on HTTP/2 or HTTP/3. It kept an entry for every origin ever
  fetched, for the fetcher's lifetime. A forgotten HTTP/2 origin starts at the HTTP/1 limit
  again until its next response (GOS-358)
- `spawn_pump` writes a file target through the handle its temp file was created with, and
  moves it into place with `persist`. It opened the temp file again by path (create, truncate,
  following a symlink), so whoever could write to the download directory could swap the path
  in between. A destination name of 239 bytes or more no longer fails: it is cut short in the
  temp name, which ran past the 255-byte limit (GOS-358)
- The HTTP cache no longer stores a body in a coding it cannot undo (`zstd`, `gzip, x-frob`)
  as if it were decoded: such a body, and a `HEAD`'s response, keep their `Content-Encoding`
  and `Content-Length`, and a cache hit serves them that way. A body in no coding now answers
  both raw and decoding requests; a raw `gzip` body still answers only raw ones (GOS-305)
- A cached response to a request that carried the caller's own `Authorization` or `Cookie`
  without the jar's cookies (credentials `Omit`, or `SameOrigin` on a cross-origin hop) is no
  longer served to another jar's request without those values or with others. Such a response
  used to be stored in the shared, empty partition. It is now stored under a hash of those
  headers; requests with neither still share the empty partition (GOS-303)
- `Fetcher::submit` removes a `user:password@` from the URL before anything sees it. It used to
  reach `Accepted`, `SecurityUpgraded`, `Blocked`, `Failed`, `Retrying`, `Cancelled`, the task's
  tracing span and `is_url_allowed`, and only the redirect chain removed it. `UrlCredentialsRemoved`
  is now reported once per request, followers of a coalesced fetch included, instead of once per
  attempt by the leader. Two requests that differ only in URL credentials now coalesce (GOS-306)
- Credentials a `CredentialStore` sends upfront are forgotten when the server answers `401`,
  as an answer to a challenge is: the retry asks `on_auth_challenge` instead of re-sending the
  same stale pair from the store (GOS-307)
- A response stored with `Vary: Authorization` records the `Authorization` the send added (an
  answer to a challenge, or credentials sent upfront), not the caller's headers without it. A
  request without credentials no longer matches the variant stored for a login (GOS-307)
- A `Set-Cookie` on a `401` or `407` that is answered and retried is reported to
  `on_cookies`, as one on a challenge that is returned is. It used to be dropped (GOS-307)
- A redirect refused for credentials in its `Location` reports the target without them in
  `NetError::Blocked` and `NetEvent::Blocked`, so the password does not end up in logs (GOS-307)
- A `Referrer-Policy` header with an element that is not a token (`unsafe-url, "x"`) is
  ignored as a whole, as the spec has it, and the current policy stands. Its valid tokens used
  to be kept, which could loosen the policy. The field lines of a redirect's header are read as
  one list, so a bad line fails them all (GOS-307)
- `ProxyAuth` and `ProxyRule` (and so `ProxyConfig`) no longer show a proxy password in their
  `Debug` output, and an unusable proxy URL is named without its `user:password@` in the error
  from `Fetcher::new` and in the warning for one from the environment (GOS-307)
- A stored response confirmed by a `304` without `Date` is dated from when the `304` arrived,
  and loses the `Age` it was first stored with unless the `304` brings one. It used to keep the
  old `Date` and `Age`, so it was stale again right after validation and revalidated on every
  request (GOS-307)
- A response whose `Vary` names something that is not a header name is not stored, as for
  `Vary: *`, and an entry a `304` gives such a `Vary` matches no request. The name used to be
  dropped, so the entry answered every request whatever it varied on (GOS-307)
- A `HEAD` answered from the cache reports the `Content-Length` it declared in
  `FetchResultMeta::content_length`, as the same response off the wire does, instead of `0`.
  A `HEAD` stored with `auto_decode` on reports none, since its `Content-Length` was not
  kept (GOS-307)
- A CORS preflight runs under the request's timeout, headers deadline and redirect deadline.
  It had none of them, so a server that never answered the `OPTIONS` held the request until the
  client's own timeout, if any. Cancelling it reports the same reason as cancelling the request
  (`all callers cancelled` or `fetcher shut down`) (GOS-307)
- A socks proxy rule with `with_basic_auth` and a bypass entry that names a port
  (`localhost:8080`) authenticates in the socks handshake. The credentials went only into a
  header a socks proxy never reads, so the proxy refused the connection (GOS-307)

## [0.16.1] - 2026-10-17

### Fixed

- A streamed fetch is no longer cut off by the request timeout while its body arrives:
  `req_timeout` (fetcher-wide or per request) now ends when a streamed hop's response headers
  arrive, and the body is bounded by `read_idle_timeout` and `total_body_timeout`. A download
  that took longer than the request timeout (60 s by default) used to fail partway with
  "operation timed out". A buffered request that a streaming caller joins is performed
  streamed and is treated the same. A buffered fetch keeps the request timeout over headers and
  body. No change on wasm32

## [0.16.0] - 2026-10-17

### Added

- `SharedBody::subscribe_lossless` and `SharedBody::combined_reader_lossless`: the whole body,
  like `subscribe_stream` and `combined_reader`, from a subscriber that is never dropped for
  lagging. For a consumer that must have every byte at its own pace, such as a writer to disk
- `SharedBody::push_wait`: like `push`, but waits until every lossless subscriber has room for
  the chunk. A lossless stream that is dropped stops being waited for. A body has one producer;
  debug builds panic when a push overlaps a `push_wait` that is still delivering

### Changed

- `SharedBody::from_reader` pushes with `push_wait`, so a lossless subscriber slows the read to
  its own pace instead of losing the body. Cancellation and the total deadline still end a read
  that waits on a stalled subscriber. Without a lossless subscriber nothing changes. `push` keeps
  its behaviour: it never waits, and drops a full lossless queue too

## [0.15.0] - 2026-10-16

### Added

- `FetcherContext::background_observer_for`: the observer for a background revalidation the
  `Fetcher` starts itself, asked with the same reference, kind and initiator as `observer_for`
  and a request id of its own. A host can report these apart from the request they refresh, which
  has already been answered, so a navigation's revalidation need not look like the navigation
  loading again. The default asks `observer_for`, so nothing changes for a host that does not
  override it

### Changed

- **Breaking:** `Fetcher::run` takes `self: Arc<Self>` and returns the loop as a `'static`
  future, reopening the queue when it is called rather than when the loop is first polled. A
  request submitted between a restart and the new loop's first turn used to be cancelled as if
  the fetcher were still stopped; it now waits for the loop. Spawn it as
  `tokio::spawn(fetcher.clone().run(shutdown))`: inside `async move { f.run(t).await }` the queue
  reopens only once that block runs

## [0.14.0] - 2026-10-13

### Added

- `stale-while-revalidate` (RFC 5861 §3): a request with an `origin` in the `Default` cache mode
  is answered from a stale stored response for as long past its freshness as the response's
  `stale-while-revalidate` allows, and the `Fetcher` revalidates it in the background with a
  request of its own. That request goes out in `NoCache` mode without `Cache-Control: max-age=0`,
  at `Priority::Low`; it reports to `FetcherContext::observer_for` under a request id of its own,
  and `on_ref_active`/`on_ref_done` are not called for it. Two for the same response share one
  fetch. On a redirect hop it goes on from that hop as the chain had left it: the URLs before it
  (the `SameSite` context), the referrer and referrer policy, `Sec-Fetch-Site`, a tainted origin,
  the response tainting and the redirects counted. `NetEvent::Cache` reports such a hit as
  `CacheOutcome::Stale`
- `NetPolicy::revalidate_in_background` (`with_background_revalidation`), for direct users of
  `net::fetch`: it is handed a `net::fetch::Revalidation`, where the revalidation starts, to send
  with `RequestInit::background_revalidation` (`as_background_revalidation`)
- test-support: `CacheRouteOptions::delay` (`delayed`)
- `RequestChange::HeadersRemoved`: headers the caller set that were not sent, reported once on
  the first hop. `RequestChange` is `#[non_exhaustive]`, so this needs no new `match` arm
- `NetEvent::Accepted { url, joined }`: the first event of every request the `Fetcher` takes,
  before any check or wait. Every request that reports it ends with exactly one `Finished`,
  `Failed` or `Cancelled` and reports nothing after that, so an observer can open a row on
  `Accepted` and close it on the end. `url` is the one the caller asked for, before an upgrade
  to `https`
- `RequestInit::read_idle_timeout` and `RequestInit::total_body_timeout` (`with_body_timeouts`),
  so direct users of `net::fetch` can bound the first 5 KiB of a body too, and
  `ResponseTop::body_deadline`, when the rest of it must have arrived. Both timeouts default to
  no limit
- `RequestInit::max_bytes` (`with_max_bytes`): a body over it that ends within its first 5 KiB
  is refused by `fetch_response_top`. Defaults to no limit

### Changed

- **Breaking:** `CacheOutcome` gained `Stale` and `CacheDecision` gained `UseStale`, so a `match`
  on either needs an arm for it; `CacheDecision::revalidated` turns a `UseStale` into the
  revalidation a caller without a background does first. `ResponseDirectives` gained the field
  `stale_while_revalidate`
- **Breaking:** `RequestInit` gained the field `background_revalidation`, and `NetPolicy` the
  field `revalidate_in_background`, so a struct literal of either needs it. `RequestInit::new`
  and `NetPolicy::default` set both to `None`
- The simple API (`simple_get`, `sync_get`, `sync_fetch` and their `_with` forms) decodes
  `gzip`, `br` and `deflate` bodies through `net::decode`, as the fetcher does, and sends the
  `Accept-Encoding` for them itself. What it returns is unchanged
- Response bodies are decoded by the fetch (`net::decode`), not by reqwest, which is built
  without its `gzip`, `brotli` and `deflate` features. What a caller sees is unchanged: a
  decoded body comes without `Content-Encoding` and `Content-Length`, and `content_length` is
  `None`. The fetcher now uses one client for decoded and raw requests
- **Breaking:** `NetError` gained `ProxyAuthRequired { proxy, url }`, for a proxy that answers
  the `CONNECT` of an `https` request with `407`. It was a `Transport` error of kind `Connect`,
  told apart only by its message, and retried like a connection that failed. An embedder can
  now recognise it, name the proxy to the user, and build a fetcher with the credentials. A
  `match` on `NetError` needs an arm for it
- **Breaking:** `BlockReason` gained `ForbiddenMethod`, so an exhaustive `match` on it outside
  this crate needs an arm for it. `cors::is_forbidden_method` exposes the rule
- The default `Accept` is the value Fetch §4.1 gives for each destination. Images send
  `image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5` instead of a list naming AVIF first, a
  format the engine does not decode, so a server negotiating on it sent images that could not
  be shown. `json` sends `application/json,*/*;q=0.5` instead of `*/*`, and `object` and
  `embed` send `*/*` instead of the document value
- The fetcher always resolves through a `DnsResolver`: the one configured, or `SystemResolver`,
  which looks names up as before. `NetEvent::DnsResolved` is now emitted without a resolver of
  the embedder's too
- **Breaking:** `CacheEntry::updated_by_304` takes the revalidating request's headers, for the
  `Vary` a `304` may bring
- **Breaking:** `ResponseDirectives` gained the field `must_understand`, so building one with
  a struct literal needs it, or `..Default::default()`
- `CacheMode::NoCache`, and a request's `Cache-Control: no-cache`, used a fresh `immutable`
  response without asking the server. Both always revalidate now, as Fetch's `no-cache` mode
  and RFC 8246 §2.1 say and the `NoCache` docs promised ("a forced reload"). A normal request
  still uses a fresh response without asking
- **Breaking:** `spawn_pump` ends in `Err` whenever the transfer fails: a read error, the idle
  or total timeout, a cancel, or for a file target its setup, write or rename. A file-only pump
  that failed used to resolve to `Ok(None)` with no event, the same as one that was asked for
  no file, so a download that died looked like nothing at all. `Ok(None)` now only means no
  file was asked for. A write error at the end of the stream is a `Warning` naming the URL,
  like the others, instead of an `Io` event
- **Breaking:** `FetcherContext::on_ref_active` and `on_ref_done` are called for every request,
  not once per fetch for the request that started it. A tab whose request joined another tab's
  fetch was never counted as busy, and the tab that started the fetch stayed busy until every
  joined request had its result, however long ago it had cancelled. Each request now counts
  for its own reference from `Accepted` to its end
- **Breaking:** a request that joins another's fetch (coalescing) reports its own lifecycle. It
  used to get no events at all: no start, no end, and an engine that tracks requests from
  their events kept it open for good. Now each request gets an observer from
  `FetcherContext::observer_for`, opens with `Accepted { joined: true }`, gets the shared
  `Progress` and its own end. A caller that cancels ends its request with `Cancelled` at
  once, whether it started the fetch or joined it, while the fetch goes on for the others; a
  cancelled leader used to report `Finished` once the fetch it no longer wanted ended
- `NetEvent::Started` means an attempt went out: once per attempt, after the request got its
  connection slot. A request refused before it was sent reports `Accepted`, `Blocked` and
  `Failed`, and one cancelled while it waited `Accepted` and `Cancelled`, neither with a
  `Started`. A second end the fetch stack reports for a request is dropped
- **Breaking:** a retried request ends once. Before, every attempt reported its own
  `Finished`, `Failed` or `Cancelled`, so a consumer that takes the first end as the request's
  (the engine's network process does) saw a `503` that was then retried into a `200` as the
  end. Now each attempt still reports its `Started`, request and headers, `Retrying` comes
  between attempts with the reason, and only the last attempt's end is reported.
  `NetEvent::is_terminal` names the three ending events
- **Breaking:** `RequestInit` (`read_idle_timeout`, `total_body_timeout`, `max_bytes`) and
  `ResponseTop` (`body_deadline`) gained public fields. A struct literal or pattern that lists
  every field no longer compiles: end it with `..`, or build a `RequestInit` with `new` and the
  `with_*` builders

### Fixed

- A body with its `Content-Encoding` on two field lines (`gzip`, then `gzip`) was decoded
  once and handed over with both lines gone, gzip bytes labelled as plain ones. A coding in
  capitals (`GZIP`) was not decoded at all. Both are read as RFC 9110 §8.4 says now: every
  line, in order, case-insensitively, and every coding in the list is undone
- The README's examples missed imports: `Arc`, `Url` and `Method`, and `TlsOverrideStore`,
  without which `overrides.accept(..)` does not compile
- The `timings` example, `SystemResolver` and `docs/architecture.md` still said
  `DnsResolved` needs a configured `FetcherConfig::dns_resolver`. The fetcher resolves
  through `SystemResolver` when none is set, and reports those lookups too
- `docs/architecture.md` listed fewer fields and reasons than there are: `FetchResultMeta`
  without `from_cache`, `tainting` and `peer_addr`, `BlockReason` without `BadPort` and
  `ForbiddenMethod`, and a coalescing key made of the URL, method and headers alone
- `RequestInit::with_timeout` said it bounds the wait for response headers. Like the
  `timeout` field it sets, it bounds the whole hop, the body included. Both, and
  `FetcherConfig::req_timeout`, said the deadline starts at the first byte sent; it starts
  when the hop starts connecting
- `RequestInit::user_activated` said it sends `Sec-Fetch-User` for the `navigate` mode. It
  goes by the destination, as Fetch does: `document`, `embed`, `frame`, `iframe` or `object`
- `docs/architecture.md` called `Initiator` a tag for logging only. `Initiator::User` also
  sends `Sec-Fetch-User: ?1` on a navigation request, and is part of the coalescing key
- A `Strict-Transport-Security` `max-age` of `+100` armed HSTS for 100 seconds, while one too
  large for a `u64` had the header ignored. `max-age` is digits only (RFC 6797 §6.1.1), and an
  oversized value is capped like any long one now
- A `Strict-Transport-Security` value with an unknown directive given twice (`preload;
  preload`), or with a value on `includeSubDomains`, armed HSTS. Both are non-conforming
  (RFC 6797 §6.1, §6.1.2), and the header is ignored now
- A `Strict-Transport-Security` value was split at every `;`, quoted-string or not, and any
  text between the `;`s was taken as a directive: `max-age=100; fo o` or `foo=a,b` armed HSTS,
  while `foo="a;b"` was cut in two and a quoted-pair was left escaped. The value is parsed by
  the grammar of RFC 6797 §6.1 now, and one that does not follow it is ignored whole, as the
  RFC requires
- A redirect with two `Location` headers was followed to the first. It is a network error now
  (`NetError::Redirect`), as Fetch's location URL makes it
- A 301, 302, 303, 307 or 308 without a `Location` failed with a redirect error. It is the
  response now, returned to the caller as it is (Fetch §4.5)
- A redirect lost the fragment of the URL asked for when its `Location` had none: `/a#top`
  redirected to `/b` ended at `/b`, not `/b#top`. The `Location` inherits it now (Fetch §2.2.6,
  RFC 9110 §10.2.2), in `Redirected` and in the final URL
- A redirect within one origin sent the next hop the cookies the jar had given the first:
  `cookies_for` was only asked again after a `Set-Cookie` or a change of origin. A redirect from
  `/login` to `/app` sent `/login`'s cookies, and a `POST` turned into a `GET` was not asked
  about as a `GET` for `SameSite`. The jar is asked for every hop now, with its URL and method
- A redirect that turned a request into a `GET` dropped its `Content-Type` but went on
  sending `Content-Encoding`, `Content-Language` and `Content-Location`, which described a body
  no longer there. All four request-body headers go with the body now (Fetch §4.5)
- A 301 or 302 turned every method but `HEAD` into `GET` and dropped the body, and a 303 turned
  `HEAD` into `GET` too. Fetch §4.5 changes only a `POST` on a 301 or 302, and every method but
  `GET` and `HEAD` on a 303: a `PUT`, `DELETE` or `PATCH` redirected by a 301 or 302 now goes on
  with its method and body, as browsers send it, and reports no `MethodDowngraded`
- Proxy credentials went to the wrong proxy. With several `ProxyRule`s, a plain-`http`
  request took its `Proxy-Authorization` from the first rule that matched *and* had
  credentials, while the client connected through the first rule that matched. Rules
  `[all(A), all(B).with_basic_auth(..)]` sent B's password to A. With a socks rule first, an
  http rule's credentials went through the socks tunnel to the origin server itself. The
  first rule that routes the request now decides, with its own credentials or none
  (RFC 9110 §11.7.2)
- With a socks rule first, a `407` from the origin server behind it was taken for a proxy
  challenge, because an http rule further down the list was taken for the proxy. Only the
  first rule that routes a request is its proxy now
- A `Proxy-Authorization` the caller set followed a cross-origin redirect, to a host that may
  be reached directly and is then an origin server, not the proxy. It is stripped with
  `Authorization` and `Cookie` now, and reported in `SensitiveHeadersStripped`
- `ProxyRule::with_basic_auth` percent-decoded its username and password: `al%40ice` reached
  the proxy as `al@ice`. They go into the proxy URL encoded now, and arrive as given (RFC 7617
  §2), on the plain-http header and the `CONNECT` alike
- `NO_PROXY` from the environment did not get the bypass rules `ProxyRule::no_proxy` has:
  `NO_PROXY=*` still sent `127.0.0.1` and `[::1]` through the proxy, and `[::1]` or a name
  with a trailing dot matched nothing. An empty `HTTP_PROXY` also hid a set `http_proxy`.
  `ProxyConfig::System` now reads the variables itself, as the rules `ProxyConfig::Rules`
  would hold, so one `NO_PROXY` string means one thing. The environment is read once per
  `Fetcher`, and the client, the reported `Proxy-Authorization` and the 407 handling all go by
  that one reading; with no proxy variable set, the operating system's settings apply as before
- Under CGI (`REQUEST_METHOD` set) every proxy variable was ignored. Only `HTTP_PROXY` is now:
  it is the one a request can set through a CGI server (httpoxy, CVE-2016-5385).
  `HTTPS_PROXY`, `ALL_PROXY` and `http_proxy` count again, as in Go
- A request with an initiating origin carried the caller's forbidden request-headers (Fetch
  §2.2.2): a hand-set `Cookie` under `credentials: omit`, a `Host` naming another site,
  `Sec-*` and `Proxy-*` headers, an `X-HTTP-Method-Override: TRACE`. The CORS rules skip these
  names as the fetcher's own, so they reached cross-origin servers without a preflight. They
  are removed before the first hop now and reported as `RequestChange::HeadersRemoved`;
  `cors::is_forbidden_request_header_value` exposes the rule. A request without an origin is
  the embedder's own and keeps them
- A `101 Switching Protocols` to a request that asked for no upgrade was handed on as the
  final response, with a connection that now spoke something else. It is a network error now
  (`NetError::Other`), as Fetch §4.7 makes it; a WebSocket handshake or a request with its own
  `Upgrade` still gets its `101`
- A request with `Range` advertised `gzip, br, deflate`, so a server could answer with a
  range of the compressed bytes. It asks for `identity` now (Fetch §4.6), appended to an
  `Accept-Encoding` the caller set
- Header values went out with the spaces and tabs a caller left around them. A field value has
  none (RFC 9110 §5.5), and over HTTP/2 a value with any is a malformed request (RFC 9113
  §8.2.1) that a strict server resets. Every value is trimmed now, as Fetch normalizes one
- A request with an initiating origin could use `CONNECT`, `TRACE` or `TRACK`, which Fetch
  forbids web content (§2.2.1); `TRACE` echoes the request back, cookies included. Such a
  request is refused with `BlockReason::ForbiddenMethod` before anything is sent. A request
  without an origin is the embedder's own and still goes out
- A caller's `Content-Length` was sent instead of the body's: a smaller one cut the body short
  (the rest of it was lost and the fetch reported success), a larger one left the server
  waiting for bytes that never came. `Content-Length` and `Transfer-Encoding` are now always
  worked out from the body (RFC 9112 §6), and a caller's are dropped with a
  `RequestChange::HeadersRemoved`
- A POST or PUT without a body went out without `Content-Length`, which strict servers answer
  with `411`. It sends `Content-Length: 0` now (Fetch §4.6, RFC 9110 §8.6)
- Methods were sent as written: `get` went out as `get`, and every check that compares against
  `GET`, `POST` and the rest missed it, the cache key and cache invalidation, the CORS
  safelist and the redirect rules among them. `DELETE`, `GET`, `HEAD`, `OPTIONS`, `POST` and
  `PUT` in any case are uppercased now (Fetch §2.2.1); other methods are left as they are
- `FetcherConfig::connect_timeout` said it timed the TCP and TLS handshakes. It also covers
  name resolution, and is split evenly across the addresses of one family, which are tried in
  turn. The docs say so now, along with the deviation from RFC 8305 that follows: an address
  that never answers holds the next one back for its share of the budget, not for 250 ms
- The `PublicOnly` resolver in the `dns` module docs, the SSRF policy an embedder would start
  from, let `[::ffff:127.0.0.1]` through: Rust's IPv6 checks do not look inside an
  IPv4-mapped address. It judges one as the IPv4 address it is (RFC 4291 §2.5.5.2) now, and
  refuses the unspecified address and IPv6 link-local too
- `localhost` and the names under it (`app.localhost`, with or without a trailing dot) were
  looked up through the configured resolver or the system's, which could answer with any
  address, while the mixed content and referrer rules already took them for loopback. They
  connect to `::1` and `127.0.0.1` now without a lookup (Fetch, resolve an origin). A
  configured resolver is asked about each of the two addresses and can still refuse them
- The comment on `is_storable` said a status outside the heuristically cacheable ones is
  stored "when the response says so itself"; the code needs explicit freshness. The comment
  says that now
- A `200` to a `HEAD` with another `ETag`, `Last-Modified` or length than the stored `GET`
  response left that response in the cache to be served while fresh. It is dropped now
  (RFC 9111 §4.3.5), so the next `GET` asks the server; `CacheEntry::changed_per_head` says
  when
- HTTP dates were matched case-sensitively, so a lowercase `Expires` counted as already expired
  and a lowercase `Last-Modified` gave no heuristic freshness. They match case-insensitively
  now (RFC 9111 §4.2)
- An `Age` that came as a list (`Age: 100, 200`) was ignored, so the response counted as new.
  Its first member counts now (RFC 9111 §5.1)
- A response without `Date` was stored without one, so a cache hit carried no `Date` at all.
  It is stored with the time it arrived (RFC 9110 §6.6.1)
- A `304` that brought a `Vary` left the stored response selected by its old one: a
  `Vary: *`, after which nothing may match (RFC 9111 §4.1), still matched every request.
  The `304`'s `Vary` replaces the stored one now (RFC 9110 §15.4.5)
- A `304` without any validator freshened a stored response that had one. Such a `304`
  selects only a response without validators (RFC 9111 §4.3.4), so it refetches now, as does
  one whose only validator is a `Last-Modified` the stored response lacks. A server sending
  that `304` already breaks RFC 9110 §15.4.5; the cost is one full request
- A `304` that brought an `ETag` the stored response did not have, as when a server starts
  sending them, freshened the stored response and stored the tag with it. Nothing showed the
  stored body was the one the tag names, and every later revalidation confirmed it again. Such
  a `304` refetches now (RFC 9111 §4.3.4)
- A `304` that named another version than the stored one by a weak `ETag` or a
  `Last-Modified` still freshened the stored response, and the old body was then served under
  the new validator. Only a strong `ETag` was compared. Each validator now has to correspond
  to the stored response (RFC 9111 §4.3.4); a `304` that does not confirm it refetches
- With several stored variants that all matched a request, the first one stored was used. The
  most recent one by `Date` is now (RFC 9111 §4)
- A `Set-Cookie` on the `304` that confirmed a stored response never reached the cookie jar:
  the stored headers, which keep no cookies, were reported instead. A session rotated on a
  revalidation was lost. The `304`'s cookies go to the jar now (RFC 6265 §3)
- A response served from the cache kept the `Age` it arrived with, however long it had been
  stored since. It carries the cache's own `Age` now (RFC 9111 §4), the stored response's
  current age
- A response with `must-understand` was stored whatever its status, and never when it also
  said `no-store`. It is stored only for a status whose caching rules this cache implements,
  and then despite the `no-store` sent along for caches that do not understand
  (RFC 9111 §3, §5.2.2.3). `ResponseDirectives::must_understand` records it
- A response with both `no-cache` and `immutable` was used from the cache without asking the
  server while fresh. `no-cache` means never use it unvalidated (RFC 9111 §5.2.2.4), and
  `immutable` cannot lift that
- A body read to its end that was then cancelled reported `Cancelled` after its `Finished`.
  The reader reports one end now. A `Fetcher` request was already held to one end by its
  lifecycle; this is the reader underneath it
- Two requests that send different `Sec-Fetch-User` headers could share one fetch: the
  coalescing key decided by the request's mode, the header by its destination. A request
  initiated by the user to a navigation destination (`object`, `embed`) in another mode got
  the response to one that sent `?1`, or the other way round. Both use the destination now,
  through `RequestDestination::is_navigation`
- `Progress` went back where the first bytes of a body, read to sniff it, ended and the rest
  began: the whole first chunk was counted, and then the part past the sniffed bytes again
  (8131, then 5376). It counts what reached the caller now, so it only goes up
- After a redirect, `Finished`, and a `Failed` or `Cancelled` while the body was read, named the
  URL first asked for instead of the one the body came from. They name the last hop now, as a
  response served from the cache already did
- An HSTS upgrade of a request's first hop was not reported: the fetcher rewrote the URL
  before the request had an observer, so `SecurityUpgraded` never came and the request looked
  as if the caller had asked for `https`. It is reported right after `Accepted` now
  (RFC 6797 §8.3)
- Bodies: `read_idle_timeout` and `total_body_timeout` did not apply to the first 5 KiB of a
  body, the part read before the result is handed over. A server that went silent there held
  the request until the request timeout (60 s by default) instead of the idle timeout (15 s).
  And `total_body_timeout`, documented as the budget for the body after the headers, was
  counted from before the request was sent, so slow headers used up the body's time
- Bodies: a buffered fetch checked `total_body_timeout` only between reads, so a read that
  was blocked when the deadline passed overran it by up to `read_idle_timeout`. The deadline
  now cuts the read off, as it already did for a stream
- Bodies: `max_bytes` was not enforced on a body shorter than 5 KiB without a
  `Content-Length`, buffered or streamed: the cap was checked only on reads after the first
  5 KiB. Such a body over the cap is now refused with `NetError::Read`, like a longer one. A
  stream whose `Content-Length` is over the cap is refused before any of it is read, as a
  buffered fetch already was; and a fetch refused that way reported `Cancelled` to the
  observer, though it had failed. It reports `Failed` now
- Errors: a body that broke off after its first 5 KiB came back as `NetError::Io`, with the
  `Transport` error of kind `Body` buried inside it, where one that broke off earlier was that
  `Transport` error itself; and a stream over `max_bytes` ended with `Io`, where the docs and a
  buffered body say `Read`. Both are as documented now. To that end `From<std::io::Error> for
  NetError` gives back the `NetError` carried by an `io::Error` from `NetError::to_io`, instead
  of wrapping it in `Io` a second time
- Events: a body with no `Content-Length`, chunked or decompressed, that arrived whole in its
  first 5 KiB reported `Cancelled` when its reader was dropped unread, though nothing was
  missing. It reports `Finished`, as a body with a length already did
- Bodies: a response to `HEAD`, and a `304`, reported `content_length` 0, though
  `FetchResultMeta::content_length` is the length the headers give: it is now their
  `Content-Length`, the length the representation would have had. Such a response still has
  no body (`has_body` is false), so a `max_bytes` below that length does not refuse it. A
  `204`, which may not declare a length, reports none

## [0.13.0] - 2026-10-12

### Added

- `mixed_content::evaluate_for`: the mixed content check for a request with a known
  destination. `evaluate` keeps its signature and judges a request of no particular kind
- `CorsPreflightCache::clear`, which drops the grants for one origin and URL. It has a default
  that does nothing, so existing implementations keep compiling
- `CredentialStore::accepted_at` and `CredentialStore::upfront_for`, for sending credentials
  before a challenge. Both have defaults that do nothing, so existing stores keep compiling and
  keep the challenge-first behaviour

### Changed

- **Breaking:** the minimum supported Rust version is 1.92, up from 1.88, the same as
  gosub-engine's. Dependencies have started to need newer compilers (`uuid` 1.27 needs 1.89),
  and one floor across the gosub crates is one toolchain to test
- Mixed content: the default `MixedContentPolicy::Block` follows Mixed Content Level 2. An
  `http` image, audio or video request from a secure document is fetched over `https` instead
  of being blocked, unless its host is an IP address; everything else is still blocked. Before,
  every such request was blocked and an embedder had to classify images itself, which
  `ResourceKind` could not
- CORS: a preflight grant made with credentials also covers the same request without them, as
  Fetch's preflight cache matches, so a page mixing both is not asked twice. It is judged by
  the credentialed rules it was made under, where `*` is not a wildcard
- Auth: `InMemoryCredentialStore` sends a `Basic` server password upfront, to the origin it was
  accepted on, for paths at or below the directory where it was accepted (RFC 7617 §2.2), as
  browsers do. A protected site no longer costs a `401` round trip on every request, nor a
  request body sent twice
- `FetcherContext::on_ref_done` for a streamed fetch fires when the stream ends (read to its
  end, failed, or given up), not when its headers arrive. It tracks outstanding work, and a
  download still under way is that: before, a loading indicator driven by it cleared while the
  body was still coming
- **Breaking:** `RequestDestination` and `RequestMode` are `#[non_exhaustive]`. Fetch adds to
  both (`webidentity`, `webtransport`), and adding a value should not break a `match`
  downstream again; a `match` on either needs a `_` arm once

### Fixed

- Priority was lost as soon as the connection slots were the bottleneck. The run loop dequeued
  by priority but spawned every request straight away, and the spawned tasks then waited on
  the global and per-origin semaphores in whatever order they happened to reach them: a `High`
  request that arrived while the slots were busy went out after every `Low` one already
  waiting, and even a queued backlog went out in an order that varied from run to run.
  Fetches now wait for slots in a priority-aware pool (`net::slots`) that hands a freed slot
  to the next waiter by the same 8:4:2:1 round-robin as the lanes, first come first served
  within a lane. A waiter whose origin is at its limit is passed over instead of holding up
  the ones behind it, and holds no global slot while it waits
- A caller that cancelled while other callers still wanted the same fetch was not released:
  cancelling its token only counted it out, its listener stayed registered, and
  `fetch_with_cancel` went on waiting and returned the full result when the shared fetch ended.
  It now returns at once with `NetError::Cancelled`, as `fetch_with_cancel` and the
  architecture doc describe; a caller whose token fires after the result was handed to it keeps
  the result
- A request that arrived while a fetch every caller had cancelled was still winding down joined
  that fetch and got its cancellation; a caller retrying right after it cancelled hit this
  nearly every time. It now starts a fresh fetch
- The error and the `NetEvent::Cancelled` reason when every caller has cancelled read
  `cancelled net.get_with_redirects`, the name of an internal function; they now say
  `all callers cancelled`
- Every 3xx was treated as a redirect. A 304 that was not an answer to sonar's own revalidation
  (cache off, or the caller's own `If-None-Match`) failed with "redirect status 304 without
  Location header", as did a 300 without a `Location`; a 300 with one was followed. Only 301,
  302, 303, 307 and 308 are redirects now, as in Fetch; any other 3xx is returned to the caller
- One redirect short of the limit: the chain made at most 20 requests, so it followed 19
  redirects and failed on the 20th with "too many redirects". It follows 20 now, as Fetch does
  and as the documentation says
- The simple API (`simple_get`, `sync_get`, `sync_fetch`) had the same off-by-one: it followed
  9 redirects, not the 10 `MAX_SIMPLE_REDIRECTS` allows, because reqwest's list of earlier URLs
  starts with the one first asked for
- Cache: a request's `max-stale` also overrode its own `max-age` and `min-fresh`, so
  `Cache-Control: max-age=10, max-stale` was answered with a stored response of any age. Each
  is now a condition of its own (RFC 9111 §5.2.1): `max-stale` only lets a stale response
  through
- Cache: `Pragma: no-cache` on a request without `Cache-Control` was ignored, so a fresh
  stored response was used where RFC 9111 §5.4 says to revalidate it
- Cache: `proxy-revalidate` was treated as `must-revalidate`, so a request's `max-stale` and
  `CacheMode::ForceCache` could not use a stale response that carried it. It binds shared caches
  only (RFC 9111 §5.2.2.8), and this cache is private
- Cache: a response that gave `max-age` twice was fresh for the last value, so
  `max-age=0, max-age=600` was stored as fresh for ten minutes. The first one counts now
  (RFC 9111 §4.2.1)
- Cache: a `304` that sonar had not asked for was stored when it carried freshness, and
  answered later requests from the cache as an empty `304`. A `304` is never stored; sonar's
  own revalidations still use theirs to freshen the stored response
- Cache: a `304` that repeated `Content-Encoding` put it back on a stored body that had
  been decoded, so later hits claimed an encoding their bytes did not have. A decoded entry keeps
  its encoding headers off (RFC 9111 §3.2)
- Cache: `Proxy-Authentication-Info` was stored with a response, though RFC 9111 §3.1 says the
  headers of the proxy a request went through must not be
- Cache modes were not sent: `CacheMode::NoCache`, `Reload` and `NoStore` only changed
  what sonar's own cache did, so a proxy or CDN on the way still answered from its cache. They
  now add what Fetch adds (HTTP-network-or-cache fetch): `Cache-Control: max-age=0` for
  `NoCache`, `Pragma: no-cache` and `Cache-Control: no-cache` for the other two, unless the
  caller set those headers. Neither triggers a CORS preflight
- Cache: a `max-age` that was not a number of seconds (`max-age=abc`) was ignored, and the
  response was then fresh by its `Expires` or the `Last-Modified` heuristic. It counts as
  `max-age=0` now, as RFC 9111 §4.2.1 encourages and browsers do
- Cache: headers named in a response's `Connection` (`Connection: close, X-Hop-Info`) were
  stored with it and replayed on every hit. They describe that connection, like the fixed
  hop-by-hop headers, and are dropped before storing and from a `304` now (RFC 9110 §7.6.1)
- Cache: `Vary` compared only the first line of a request header, as written. A request
  that sent `Accept-Language` as two lines (`en`, then `nl`) could be answered with the
  variant stored for `en` alone, and `en,nl` missed one stored for `en, nl`. A varied header is
  now compared with all its lines combined and the list's whitespace normalized
  (RFC 9111 §4.1)
- Cache: a `304` naming another strong `ETag` than the stored response was taken as a
  confirmation. The old body was served under the new tag, and every later revalidation, now
  sending the new tag, confirmed it again, so the stale body stayed until eviction. Such a `304`
  now drops the entry and the request is sent once more without conditions (RFC 9111 §4.3.4)
- Cache: a request with a condition of the caller's own (`If-None-Match` and the like) kept
  the `Default` mode. Fetch handles it as `NoStore`, so it now also carries
  `Pragma: no-cache` and `Cache-Control: no-cache`, and a cache between sonar and the server
  does not answer the condition in the server's place
- Referrer: every redirect hop computed its `Referer` from the document URL again, so a
  referrer an earlier hop had cut down to its origin, or withheld, came back in full later in
  the chain. A cross-origin server could recover the full document URL, query string included,
  by redirecting to itself with `Referrer-Policy: unsafe-url`. Each hop now starts from what
  the hop before it sent (Fetch, main fetch step 9)
- Referrer: an `https` document requesting `http://` on an HSTS host was judged against the
  upgraded `https` URL, so `strict-origin-when-cross-origin` sent the origin where browsers
  send nothing. The referrer is decided before the HSTS rewrite now, as Fetch orders it (main
  fetch steps 9 and 11)
- `localhost.` and `*.localhost.`, the fully qualified forms with a trailing dot, were not
  potentially trustworthy, so a secure page's request to them was blocked as mixed content and
  a referrer from them was not treated as leaving a secure origin (secure contexts §3.1)
- Mixed content: a top-level navigation from an `https` document to an `http` URL was
  blocked when the request carried the document's origin, so following a plain link or an
  `https` page's redirect to `http` failed. A request with destination `document` is not mixed
  content (Mixed Content §4.4); `iframe` and `frame` still are
- CORS: CORS-safelisted header values were checked one by one but never added up, so a
  request could carry any amount of data to a cross-origin server in `Accept`,
  `Accept-Language` and the like without a preflight. Values totalling more than 1024 bytes now
  need one, for every safelisted name (Fetch §2.2.2, CORS-unsafe request-header names)
- CORS: a preflight grant outlived a request that then failed. A server that granted a
  method for ten minutes and then refused the actual request was not asked again until the
  grant expired. A request that relied on a grant and ends in a network error now clears it
  (Fetch §4.4, main fetch)
- A same-origin WebSocket handshake (`RequestMode::Websocket`) was sent without `Origin`,
  though the mode's documentation says it always carries one. WebSocket servers check `Origin`
  to refuse handshakes from other sites. It is sent on every handshake now (Fetch §3.1)
- CORS: the `OPTIONS` preflight was sent without `Referer`, though it has the request's
  referrer (Fetch §4.8 step 1). It carries the same `Referer` as the request now
- CORS: a response with `Access-Control-Allow-Credentials` twice passed the check on its first
  line, even `true` followed by `false`. Fetch reads the header as one combined value, which is
  then not `true`: only a single `true` grants credentials now (Fetch §4.10)
- CORS: `Access-Control-Max-Age` accepted `+600` and took the first of two values, caching
  a grant for as long as either said. Anything but a single number of seconds now falls back
  to the five-second default (Fetch §4.8)
- CORS: `Range: bytes=5-1`, a start past the end, counted as CORS-safelisted and went to a
  cross-origin server without a preflight. It is not a range at all (Fetch, parse a single range
  header value)
- CORS: a `Content-Type` with a byte above 0x7F in a parameter (`text/plain;charset=\xE9`)
  was not CORS-safelisted, because it was read as UTF-8, and cost an unneeded preflight. It is
  read byte for byte now, as Fetch's isomorphic decode does
- `Sec-Fetch-User` keyed on `RequestMode::Navigate`, while Fetch Metadata keys it on a navigation
  request, which is a matter of destination (`document`, `embed`, `frame`, `iframe`, `object`).
  A user-activated `embed` or `object` load went without it, and a navigate-mode request of
  another destination got it
- Retry: `Retry-After` dates were only read in RFC 2822 form, so the RFC 850 and asctime
  forms, which RFC 9110 §5.6.7 says a recipient MUST accept, were ignored, and a server asking
  to be left alone for an hour was retried after the normal backoff. All three HTTP-date
  formats are read now
- Retry: `Retry-After: +5` was read as five seconds, and a number of seconds too large for a
  u64 was dropped, so the request was retried after the normal backoff instead of hardly at
  all. delay-seconds is digits only, and a huge one saturates (RFC 9110 §10.2.3)
- Auth: a challenge whose realm had a byte above 0x7F (`realm="Café"`) was dropped whole,
  so no login was possible on that server. Such bytes are opaque data in a quoted-string
  (RFC 9110 §5.5); the challenge is parsed, with the realm read as UTF-8
- Auth: Basic credentials with a control character in the user-id or password (a tab, NUL,
  DEL) were encoded and sent, though RFC 7617 §2 says they MUST NOT contain any. Such
  credentials give no header now, like a colon in the user-id already did
- Auth: an unknown scheme was keyed as spelled, so credentials stored for `Newauth` were not
  found when the server wrote `NEWAUTH`, and the user was asked again. Scheme names are
  case-insensitive (RFC 9110 §11.1); the protection space keys them in lowercase
- Auth: a hop through an authenticating proxy to a protected server could not succeed. The
  answer to the server's 401 replaced the proxy's `Proxy-Authorization` instead of joining it,
  the two challenges then alternated until the attempts ran out, and the proxy password the
  proxy had just accepted was forgotten from the store. The proxy and the server now each have
  their own credentials, attempts and store handling on a hop (RFC 9110 §11.6-11.7)
- Fetcher: a request still queued when `run` stopped was never answered, and `fetch` or
  `submit` after it had stopped waited forever, though `fetch` documents an error for a
  fetcher that stops before delivering. Both are answered with `NetError::Cancelled` now
- Fetcher: a stream every caller had dropped went on being read, to its end or a timeout,
  holding its connection slots meanwhile; a long or endless response kept them for good. The
  body stops being read once no handle to it and no stream from it remains, which gives the
  slots back and ends the reference's outstanding work (`on_ref_done`)
- Events: a request the scheduler refused before sending it (URL policy, bad port, mixed
  content) reported `Blocked` and nothing after it, so an observer could not tell it had ended.
  `Failed` follows as the terminal event now, as it already did for a block on a redirect hop
- Events: a request whose callers all cancelled, or whose fetcher shut down, while it waited
  for a connection slot ended without any event, so an observer never learned it was over. It
  reports `Cancelled` now, as a request cancelled at any later point does
- Proxy: `*` in a bypass list (`ProxyRule::no_proxy`) did not cover IP addresses, so
  `http://127.0.0.1/` and `http://[::1]/` still went through the proxy, though `*` is documented,
  as in curl's `NO_PROXY`, as every host. It covers them now
- Proxy: bypass entries in forms other tools accept never matched: an IPv6 address in brackets
  (`[::1]`), an entry with a port (`localhost:8080`), and a request to a name with a trailing dot
  (`example.com.`). Traffic the user meant to keep off the proxy went through it. They match
  now; an entry with a port bypasses that port only, as Go's proxy settings do
- Coalescing: two GET requests whose bodies had the same bytes but a different
  `Content-Type` (`RequestBody::json` and `RequestBody::form`) shared one fetch, though they
  send different requests. The body's content type is part of the key now
- Coalescing: the key sorted header values as well as names, so `X-Pref: nl` then `en` and
  `en` then `nl` shared one fetch, though they go out differently. Values of one name keep
  their order in the key now
- Coalescing: a request that may not share a fetch (a POST, a streamed body) was kept apart
  from the others only by a nanosecond timestamp in its key. On a coarse clock two identical
  POSTs could share a key, and the second body was never sent. Each gets a number of its own
  now
- Coalescing: `FetchRequest::generate_request_key` left out `auto_decode`, so a raw and a
  decoded request got the same public key; only the fetcher's run loop added it. The key
  includes it now, built in one place

## [0.12.0] - 2026-10-10

### Added

- `FetcherContext::cookies_for_hop` and `CookieHop`: the cookie hook for one hop with its method
  and the URLs the request went to before it, which is what `SameSite` needs. `Lax` cookies ride
  on a cross-site navigation only when its method is safe, so a `307` that keeps a `POST` must
  not carry them; and a chain that passed through another site is cross-site from then on. The
  default asks `cookies_for` with the hop's URL, so an existing context is unchanged

### Changed

- `NetPolicy::cookies_for` (`CookieJarFn`) takes a `&CookieHop` instead of the hop's `&Url`; a
  closure written as `|url| ...` reads `hop.url` instead. `NetPolicy::from_context` calls
  `cookies_for_hop`

## [0.11.0] - 2026-10-10

### Added

- Port blocking (Fetch, "Port blocking"): a request to an `http`/`https` URL on one of the
  standard's bad ports (SMTP, IRC, FTP and the rest) is refused before anything is sent, on
  every hop, redirects included, and through the simple API too. `port_blocking::is_bad_port`
  exposes the list
- `FetcherConfig::allowed_bad_ports`, `SimpleOptions::allowed_bad_ports` and
  `NetPolicy::allowed_bad_ports`: bad ports to fetch from anyway, empty by default. The
  embedder's equivalent of Chromium's `--explicitly-allowed-ports` and Firefox's
  `network.security.ports.banned.override`; a list, so allowing one port opens no other
- `test_support::closed_port`, a loopback port nothing listens on, for tests of a refused
  connection (port 1 is now refused before connecting)

### Changed

- `FetcherContext::cookies_for` and `on_cookies_received` take the request's `RequestReference`
  as their first argument, so a host with a jar per tab, profile or partition can answer each
  hop from the right one; until now such a host could not use the hooks at all and had to attach
  `Cookie` itself, which loses every `Set-Cookie` on a redirect hop. An implementation outside
  this crate must add the parameter. `NetPolicy::from_context` takes the reference too
- While cookies ride along (credentials `include` or `same-origin`), two requests coalesce only
  when the new `FetcherContext::cookie_jar_key` names the same jar for both: the jar is asked
  per reference, so two references can carry different cookies for the same URL. The default
  is the reference itself, so a context that does not override it no longer coalesces
  credentialed requests across references; one with a single jar returns a constant to get
  that back, as `NullContext` does. `credentials: omit` requests coalesce as before
- The cookie hooks are handed a `Set-Cookie` value that is UTF-8, not only visible ASCII: a
  non-ASCII cookie value was dropped before it reached the jar
- The HTTP cache is partitioned by cookie jar: a hop that carries cookies reads and stores
  under the jar `cookie_jar_key` names, a hop without cookies under a shared partition, so a
  response one jar's cookies bought is never served from the cache to another jar's request.
  `CacheKey` gained a public `partition` field (`CacheKey::new` keeps it empty,
  `CacheKey::in_partition` sets it) and `NetPolicy` a public `cache_partition`, so a struct
  literal of either outside this crate must set them. `HttpCache::invalidate` now drops the
  method and URL in every partition, which an implementation outside this crate must honour
- `BlockReason` gained `BadPort`, so an exhaustive `match` on it outside this crate must
  handle it
- `FetcherConfig`, `SimpleOptions` and `NetPolicy` gained the public `allowed_bad_ports`
  field, so a struct literal of one outside this crate must set it (or use `..Default::default()`)
- `net::fetch::fetch_response_top` and `fetch_response_complete` are no longer public. They took
  any `reqwest::Client`, and one that follows redirects itself sends every next hop before
  sonar's per-hop checks see it, so a redirect could reach a bad port, a private address or an
  insecure URL. `Fetcher`, whose clients have redirects off, is the way to fetch

## [0.10.0] - 2026-10-08

### Added

- Headers, `User-Agent`, and cookies in the simple API: `SimpleOptions` plus `simple_get_with`,
  `sync_get_with`, and `sync_fetch_with`. It carries `headers`, `user_agent` (`None` still
  sends `DEFAULT_USER_AGENT`), `cookies` (a `Cookie` header value), `connect_timeout`,
  `timeout`, `max_body`, and `proxy`. A `User-Agent` or `Cookie` written by hand in `headers`
  wins over `user_agent` and `cookies`. `simple_get`,
  `sync_get`, and `sync_fetch` are unchanged and delegate to the `_with` forms with
  `SimpleOptions::default()`. Redirect limits, the https-to-http refusal and the regular-file
  check apply to the `_with` forms too. Still one-shot: a client per call, no connection reuse
  and no cookie jar between calls - use `Fetcher` for those
- `SimpleOptions::max_body` makes the 10 MiB body cap configurable, and applies it to `file:`
  reads and `sync_fetch`, which kept their own copy of the limit
- `FetchResultMeta::peer_addr`: the address the response came from - the peer of the connection
  the final hop was read from, or for a cache hit, of the one that stored or last confirmed the
  entry (`CacheEntry::peer_addr`). An embedder judging a document's network (private or public)
  by it cannot be fooled by a rebinding DNS server the way a fresh lookup of the host can.
  `None` for synthetic results, for a response that came through a proxy (http, https or
  socks: the peer would be the proxy), and on wasm32
- `NetPolicy::proxied` / `NetPolicy::with_proxied`: whether a request goes through a proxy.
  The `Fetcher` sets it from `FetcherConfig::proxy`; a hand-built policy without it cannot
  tell a proxy from the host, so it reports no peer at all

### Changed

- `CacheEntry` gained the public `peer_addr` field, so a `CacheEntry` struct literal outside
  this crate must set it

### Fixed

- With `ProxyConfig::System`, whether a `407` counts as a proxy challenge is decided by the
  proxy environment the `Fetcher`'s clients were built with, which is what they route by. It
  was read afresh per request, so a later change to `HTTP_PROXY` and friends could make the
  two disagree

## [0.9.0] - 2026-09-28

### Added

- `FetcherConfig::stream_replay_limit` and `ReaderOptions::replay_limit` (default
  `DEFAULT_REPLAY_LIMIT`, 4 MiB): how many bytes from the start of a streamed body are kept for
  subscribers that attach late. `SharedBody::with_replay_limit` sets it for a body built by
  hand; `0` keeps nothing. Kept chunks are reference-counted, not copied, and are released when
  the body passes the limit or the last `SharedBody` handle is dropped
- `SharedBody::subscribe_live`: only the chunks pushed from now on, without replay, for
  progress observers
- `NetEvent::SecurityUpgraded { from, to, reason }`: a hop was sent over `https` instead of
  `http`. `UpgradeReason` is `Hsts` or `MixedContent`. HSTS upgrades were not reported at all
  before
- `NetEvent::RequestModified { url, change }`: a policy changed a hop instead of refusing it.
  One event per change. `RequestChange` covers credentials removed from the URL, a `Referer`
  trimmed or suppressed by the referrer policy, `Origin` sent as `null` after a tainting
  redirect or by the referrer policy, credentials withheld from a cross-origin hop in
  `same-origin` credentials mode, headers the caller set that a cross-origin redirect stripped,
  and a method changed by a redirect. Most of these were not reported before. A hop's changes
  come before its `RequestSent`, and changes made by a redirect right after its `Redirected`.
  A hop nothing changed reports nothing. `UpgradeReason` and `RequestChange` are
  `#[non_exhaustive]` and exported from the crate root
- `ReferrerPolicy::as_str` and a `Display` impl that writes the header token
- `RecordingObserver::upgrades`, `modifications` and `event_names` in `test-support`

### Changed

- **Breaking:** `FetcherConfig` (`stream_replay_limit`) and `ReaderOptions` (`replay_limit`)
  gained public fields. A struct literal that lists every field no longer compiles: end it
  with `..Default::default()`
- **Breaking:** every `SharedBody` subscriber now gets the body from its first byte. Before,
  only the first subscriber of a fetcher body and coalesced callers (through `reserve`) did.
  Any other subscriber, such as a second consumer of one `FetchResult::Stream`, got only the
  chunks pushed after it attached, and one that attached after the end got an empty body. A
  late subscriber now gets the chunks it missed and then the live ones. If more than the
  replay limit was pushed before it attached, it gets a `NetError::Read` ("replay limit")
  instead. The first subscriber of a fetcher body still gets the whole body regardless of the
  limit, because reading waits for it. Use `subscribe_live` to see only later chunks
- `SharedBody::reserve` is now a no-op, kept so existing callers compile
- A mixed content upgrade and credentials removed from a URL are reported as
  `SecurityUpgraded` and `RequestModified` instead of `NetEvent::Warning`. The credentials
  event now follows `Started` rather than coming before it

### Fixed

- A `SharedBody` subscriber whose queue was full when the body failed never got the error,
  so it saw a clean end. The body now stores the error, and every subscriber gets it after
  its queued chunks

## [0.8.0] - 2026-09-26

### Added

- Per-request timeout overrides on `FetchRequest`: `req_timeout`, `read_idle_timeout`, and
  `total_body_timeout` each override the same-named `FetcherConfig` setting for one request and
  inherit it when unset. The builder gains `with_req_timeout`, `with_read_idle_timeout`,
  `with_total_body_timeout`, and `without_total_body_timeout`, the last for a large download
  that must not be cut off by the fetcher-wide body deadline. The overrides do not take part in
  the coalescing key: a request that joins an identical in-flight one runs under the timeouts
  of the request that started it. `connect_timeout` stays fetcher-wide, as the client applies
  it per connection rather than per request (#10)
- `FetchRequestBuilder::with_user_agent`, a shorthand for setting the `User-Agent` header on one
  request over the fetcher's `user_agent`
- `RequestInit::timeout` (and `with_timeout`) for callers of the `net::fetch` functions directly:
  bounds each hop's wait for response headers in place of the client's own request timeout
- `FetcherConfig::header_order`, overridable per request with `FetchRequest::header_order`
  (`with_header_order` on the builder): the order in which request headers are sent. Named
  headers go first, in that order; the rest follow in insertion order. `host` and `user-agent`
  can be named too; the fetcher now inserts them itself instead of leaving them for the client
  to append last. No `host` is sent to an origin known to speak HTTP/2. Unset, headers are
  sent in insertion order as before. Native only (#115)
- `NetPolicy::speaks_h2` (`with_protocol_hint`): whether a URL's origin is known to speak
  HTTP/2 or HTTP/3. The fetcher wires it to its per-origin protocol table
- `RequestInit::header_order` (`with_header_order`) for direct users of `net::fetch`
- `FetcherConfig::retry` with `RetryPolicy` (`net::retry`): transient failures (connect
  errors, broken transfers, 502/503/504) are retried for idempotent requests, by default twice
  with exponential backoff and jitter (250 ms, capped at 5 s). `Retry-After` is honoured; a
  value above the cap stops retrying. Streams are retried only until headers arrive. Each
  attempt emits its own events; `NetEvent::Retrying` is emitted before each wait. `None`
  disables. Per-request override via `FetchRequest::retry` (`with_retry` / `without_retry`)
  (#11)
- `FetcherConfig::redirect_timeout` (default 30 s): a wall-clock budget for following
  redirects, counted from the first redirect response up to the final response headers.
  Until now only the hop count was capped, so a chain of slow hops could take up to
  `MAX_REDIRECTS` times the request timeout. A request that is not redirected is unaffected.
  `None` disables the budget. Overridable per request with `FetchRequest::redirect_timeout`
  (`with_redirect_timeout` / `without_redirect_timeout` on the builder), and available to
  direct users of `net::fetch` as `RequestInit::redirect_timeout` (`with_redirect_timeout`),
  where it defaults to no limit as before (#16)

### Changed

- **Breaking:** `FetcherConfig` (`max_body_bytes`, `redirect_timeout`, `header_order`,
  `retry`), `NetPolicy` (`tls_overrides`, `proxy_for`, `dns_resolver`, `speaks_h2`) and
  `RequestInit` (`timeout`, `header_order`, `redirect_timeout`) gained public fields. None of
  them is `#[non_exhaustive]`, so a struct literal that lists every field no longer compiles:
  end it with `..Default::default()`, or start from `Default::default()` / the `with_*`
  builders
- **Breaking:** `AuthChallenge::proxy` (the proxy that sent a 407), a fifth `proxy` argument
  on `parse_challenges`, and `ProtectionSpace::origin` set to the proxy's origin for proxy
  challenges. Callers of `parse_challenges` pass the proxy the response came through, or
  `None` for a server response; a struct literal of `AuthChallenge` adds `proxy`.
  `NetPolicy::proxy_for` (native only) for direct users of `net::fetch`; unset, no 407 is
  answered
- New defaults change what an unchanged `FetcherConfig::default()` does: transient failures
  of idempotent requests are retried twice (`retry: None` restores the old behaviour),
  redirect chains get a 30 s budget (`redirect_timeout: None`), and buffered bodies without
  their own `max_bytes` are capped at 64 MiB (`max_body_bytes: None`)
- `NetPolicy::on_cookies` now also receives the final response's `Set-Cookie` values; the
  fetcher no longer reports them separately. Same sink for fetcher users; direct users of
  `net::fetch` with their own `on_cookies` now see every response

### Fixed

- **Security:** any `407` was treated as a proxy challenge, so an origin server could obtain
  the stored proxy credentials (keyed by realm alone) or trigger the embedder's password
  dialog. A `407` now counts only on a plain-`http` hop that `FetcherConfig::proxy` routes
  through an http(s) proxy (over `https` a proxy's 407 fails the CONNECT tunnel and never
  arrives as a response), and proxy credentials are keyed by the proxy's origin plus realm
- A transfer that broke off while the client was decompressing it is now
  `TransportErrorKind::Body`, not `Decode`: the client wraps the underlying body error in a
  decode error, and the classification looked no further than the outer one
- **Security:** a `Cache-Control: max-age`, `max-stale`, `min-fresh` or `Age` value beyond
  what a duration can hold panicked the fetcher task on the next request for that URL, and
  later requests for it hung on the dead in-flight entry. Delta-seconds are now parsed as RFC
  9111 §1.2.2 says: digits only, anything above 2^31 treated as 2^31
- **Security:** `user:password@` in a URL was passed to the client, which turns it into an
  `Authorization` header: a same-origin `Location` with credentials (the cross-origin and
  cors-mode cases were already refused) or a subresource URL with them sent attacker-chosen
  Basic credentials along with the user's cookies, and the password reached the `Started`,
  `RequestSent` and `Redirected` events and `final_url`. Credentials are now dropped from the
  initial URL and from every `Location`, with a `Warning` event, before anything else sees
  the URL
- **Security:** a response served from the HTTP cache skipped the CORS check. An entry stored
  by a same-origin fetch carries no `Access-Control-Allow-Origin`, and a cross-origin
  `cors`-mode request for the same URL was handed its body from the cache when the network
  path would have refused it. A cache hit on a CORS-tainted chain is now checked like a fresh
  response and blocked with `BlockReason::Cors` when it fails, as browsers do
- **Security:** a `FetcherConfig::dns_resolver` never saw an IP-literal host. The client
  connects to a literal without resolving it, so a resolver refusing internal ranges could be
  sidestepped with `http://169.254.169.254/` or `http://[::1]/`, on the initial URL or a
  redirect. The fetcher now asks the resolver about a literal host itself, with the literal
  as the name; a refusal fails the hop as a refused name does. `NetPolicy::dns_resolver`
  (native only) carries it for direct users of `net::fetch`
- **Security:** `Set-Cookie` was written to the jar whatever the request's credentials mode,
  so a `credentials: omit` (or cross-origin `same-origin`) request let the server plant or
  overwrite cookies. Cookies are now only reported for a hop the credentials mode attached
  cookies to, as Fetch specifies
- **Security:** with `tls_overrides` enabled, TLS session resumption let a connection skip
  certificate verification, so a revoked override, or HSTS armed after a click-through, did
  not apply until the session ticket expired. Resumption is now off for that client
- **Security:** HSTS was recorded from responses over a connection whose certificate the user
  had accepted through `tls_overrides`, against RFC 6797 §8.1; one click-through on an
  attacker's certificate could pin the host for a year. Such responses now leave HSTS alone.
  `NetPolicy::tls_overrides` (native only) carries the store for direct users of `net::fetch`
- **Security:** a buffered fetch without `max_bytes` grew its body without limit, and with
  decompression on (the default) a small gzip bomb could expand to gigabytes. New
  `FetcherConfig::max_body_bytes` (default 64 MiB) caps buffered fetches that set no
  `max_bytes` of their own, and buffered callers joined onto a streamed fetch. `None`
  restores the old behaviour; a request lifts it with `with_max_bytes(usize::MAX)`
- **Security:** the fetcher logged every submitted request with `{:?}` at debug level,
  headers included, so `RUST_LOG=debug` wrote `Authorization` and `Cookie` values to the log.
  The log line is now the request id, method and URL without credentials, and
  `Authorization`, `Proxy-Authorization` and `Cookie` values are marked sensitive on
  submission and where the fetcher adds them, so any `{:?}` of a request or a
  `NetEvent::RequestSent` prints them redacted
- A caller coalesced onto a streamed fetch could receive a truncated body with a clean end:
  every listener shared one body, whichever subscribed first started it, and later ones
  missed what had been pushed. The fetcher now reserves a seat per listener
  (`SharedBody::reserve`); chunks are kept, up to 4 MiB, until every seat is claimed, so each
  listener starts from the beginning, and a seat claimed past that gets an error instead of a
  short body
- `InMemoryHttpCache` eviction scanned every entry, cloning each key, for every entry it
  dropped, so a full cache turned each store into a stall under the lock; it now keeps keys
  in LRU order and evicts in O(log n). Entries are charged for their URL and `Vary` list as
  well as the response, so many tiny bodies under long URLs no longer sit outside the budget.
  Eviction is per key: all variants of a URL go together
- The coalescing key covered only a fixed set of headers, so two in-flight GETs differing in
  any other header (an API key, `If-None-Match`, `Cache-Control`), in a GET body, or in
  `max_bytes` shared one response: a cross-user leak for a fetcher shared without a document
  origin, and a `304` or an over-cap body for the wrong caller otherwise. The key now hashes
  every header in a fixed order, the body, and the cap; a request with a streamed body is
  never coalesced
- A request still waiting for a connection slot when the fetcher shut down, or when all its
  subscribers had cancelled, was abandoned: its in-flight entry stayed in the map, its
  listeners never heard, and `on_ref_done` was not called. It now ends with
  `NetError::Cancelled` and is cleaned up like a finished fetch
- A `Location` header with non-ASCII bytes was treated as absent and the redirect failed. It
  is now decoded as UTF-8, or byte for byte when it is not UTF-8, and followed
  percent-encoded, as browsers do
- Docs: `req_timeout` is the client's total per-hop timeout and covers the body, not only
  the wait for headers, so a large download needs it raised along with `total_body_timeout`.
  A TLS override is keyed by host and certificate, not port. Mixed content does not apply to
  a document opened from a `file:` URL, whose origin is opaque
- The coalescing key joined raw header values with `;` and `=`, so a value containing them
  could read as the next field and two different requests could spell one key. The raw
  components are now length-prefixed
- A streamed fetch gave its connection slots back as soon as the headers arrived, so the
  connection its body still occupied went uncounted against `global_slots` and the per-origin
  limits. The slots now travel with the body and are released when it ends
- The simple helpers (`simple_get`, `sync_get`, `sync_fetch`) no longer follow a redirect
  from `https` down to `http`, refuse a `file:` path that is not a regular file (a FIFO would
  have blocked forever), and `simple_get` reads files without blocking the async runtime.
  Their docs now say what they do not check
- `RequestBody::file` declared `Content-Length` from the file's size at construction and
  reopened the file at each send, so a file that changed in between was sent truncated or
  failed mid-transfer. The length now comes from the handle being sent, and only a regular
  file is accepted
- The in-memory stores grew without bound: `InMemoryPreflightCache` (now at most 1024
  grants, the soonest-expiring dropped first), `InMemoryCredentialStore` (256 protection
  spaces, oldest first), `InMemoryHstsStore` (4096 hosts, expired swept then soonest-expiring
  dropped) and `InMemoryTlsOverrideStore` (256 pairs, oldest first). The limits are the
  `MAX_*` constants in each module

## [0.7.0] - 2026-09-12

### Added

- `net::transport`, with `TransportError { kind, message }` and `TransportErrorKind` (`Connect`,
  `Timeout`, `Redirect`, `Body`, `Decode`, `Request`, `Builder`, `Other`): sonar's own account of
  a transport failure. Match on `kind`. `message` is the client's description with its source
  chain flattened into one line, for logs and error pages only - the wording belongs to the HTTP
  client and changes between its releases. `TransportErrorKind` is `#[non_exhaustive]`, since a
  client can learn to tell apart failures it used to lump together

### Changed

- **Breaking:** `NetError::Reqwest(Arc<reqwest::Error>)` is replaced by
  `NetError::Transport(TransportError)`. The old variant put `reqwest` in sonar's public API: an
  embedder wanting to tell a host that never answered from a body that stopped part way had to
  depend on `reqwest` itself, at the version sonar happened to resolve, and ask it directly.
  Sonar is the one place that knows which client is in use, so it classifies. Nothing in sonar
  ever constructed the old variant - it was reachable only through its `From` impl, which is
  also gone
- **Breaking:** a failed `send()` now fails with `NetError::Transport` instead of
  `NetError::Read(anyhow)`. This is the part that mattered: `Read` is the stack's catch-all, so a
  dead host and a truncated body arrived as the same variant, and the difference could only be
  recovered by downcasting through the `anyhow` chain to a `reqwest::Error`. TLS handshake
  failures still become `NetError::Tls` first, and the context string `anyhow` used to carry is
  now the head of `TransportError::message`
- **Breaking:** an error on the response body stream is likewise `NetError::Transport` (kind
  `Body` or `Decode`) rather than `NetError::Read`

## [0.6.3] - 2026-09-05

### Changed

- `NetEvent::RequestSent` now reports the headers a `Fetcher` request actually carries, rather
  than an approximation of them. An HTTP client merges its own default headers when a request
  executes, not when it is built, and never exposes them for reading — so any header left to the
  client was sent unreported, and an inspector showing every header but those is worse than
  useless, because nothing says which are missing. The fetcher therefore writes them itself:
  - `accept` is composed from the request's destination (`text/html,…` for a document,
    `image/…` for an image, `text/css,…` for a stylesheet, `*/*` otherwise) instead of the bare
    `*/*` the client would have supplied. Every default value is CORS-safelisted, so no request
    becomes preflighted that was not before. A caller that sets its own `accept` keeps it.
  - `accept-encoding` is set from what the client can actually decode, so responses decode
    exactly as before. A request with `auto_decode: false` advertises `identity`, and a caller
    that sets its own `accept-encoding` keeps it.
  - `content-length` is set from the body for buffered bodies too, not only for streamed ones.
    hyper computes the same value while encoding the request and honours an existing one, so
    this changes what can be observed, not what goes out.
  - `proxy-authorization` is computed for a proxy configured through `ProxyConfig::Rules`,
    using `hyper_util`'s proxy matcher — the same code the HTTP client matches with, so scope,
    `no_proxy` and the Basic encoding cannot drift from it. It stays with the client for an
    `https` target, where the credentials ride the `CONNECT` tunnel and never appear on the
    request, and for `ProxyConfig::System`, where the proxy comes from the environment.

  What remains is created by the connection and determined by what is reported: `host` (or
  `:authority`) is the authority of the reported URL, and `transfer-encoding: chunked` frames a
  body of unknown length over HTTP/1.1 — exactly the case where no `content-length` is reported.
  See `NetEvent::RequestSent` for the full account
- The HTTP cache now matches `Vary: accept` correctly, as a consequence: the stored variant is
  keyed on the `accept` the request really carried instead of on its absence

### Added

- `NetPolicy::with_proxy_authorization`, telling a policy how to compute the
  `Proxy-Authorization` for a URL. Set by the `Fetcher` from its own `ProxyConfig`; a caller
  driving `fetch_response_complete` directly can set it for a client it configured itself
- `RouteConfig::echo_request_headers` in `test-support`, answering with every request header
  line as it arrived — the only way to assert on the whole header set a request carried,
  including anything the HTTP client added on its own

## [0.6.2] - 2026-09-04

### Fixed

- A body reader dropped before end-of-stream is no longer always reported as `Finished`.
  0.6.1 gave every such request a completion carrying whatever bytes had arrived and the time
  until the drop, which for a reader its owner sat on for fifteen seconds read as a fifteen
  second transfer of five kilobytes — a plausible number and a false one, which is worse than
  the silence it replaced. Now:
  - a body that arrived whole, which is the ordinary case for a response small enough to fit
    the peek window, still reports `Finished`
  - a partly-read body that was abandoned reports `Cancelled { reason: "body reader dropped
    before end of stream" }`, because the transfer did not happen. Without a declared length
    there is no way to tell the two apart, so it is treated as abandoned rather than guessed
    complete
  - the elapsed time on a drop is measured to the last read that moved bytes, not to the drop
    itself, so a reader held idle does not report the wait as transfer time
- `test-support`: `RecordingObserver::finished()` and `RecordingObserver::cancellations()`

## [0.6.1] - 2026-09-03

### Fixed

- A request whose body reader is dropped before end-of-stream now reports a terminal event.
  `Finished` was only emitted from a read that returned zero bytes, so a consumer that read
  exactly `content-length` and stopped — or took what it needed and dropped the reader — ended
  its request in silence, breaking the documented guarantee that every request reports exactly
  one of `Finished`, `Failed` or `Cancelled`. An observer counting requests in flight never saw
  those come back. Reported as `Finished` rather than `Cancelled`: a consumer stopping because
  it has what it wanted is not a network failure, and `received_bytes` already says how much
  arrived

### Changed

- `NetEvent::RequestSent` now reports the request the HTTP client assembled, rather than a copy
  of the header map handed to it. The gap between what was asked for and what was assembled is
  the thing a network inspector is opened to find
- `RequestSent` also reports the client's user agent, via `NetPolicy::with_user_agent`. The
  client will not say: a default header is merged when a request is *executed*, not when it is
  built, and is never exposed for reading — so a policy is told what the client was configured
  with. `Fetcher` fills this in from its own `FetcherConfig`. A policy told nothing reports no
  user agent rather than guessing, and a per-request `user-agent` still wins, because that is
  what gets sent

  Two omissions remain, deliberately not guessed at: `accept-encoding`, which the client
  composes from the codecs it was compiled with and inserts at execute time, and `host` (or
  `:authority`) and transfer framing, which the connection adds below any layer where a typed
  header map exists

### Added

- `test-support`: `RecordingObserver::len_finished()`

## [0.6.0] - 2026-09-03

### Added

- Request and response body reporting, so an inspector can show what was sent and what came
  back:
  - `NetEvent::RequestSent { url, method, headers }`, emitted once per redirect hop once the
    headers for that hop are final: after credentials and conditional headers are added, and
    after a redirect has restarted from the caller's set. These are the headers this crate set;
    the HTTP client adds `host`, `accept-encoding` and its user agent below this layer, so it
    is not a byte-exact capture of the wire
  - `NetEvent::BodyPreview { url, body, truncated }`, the leading bytes of a response body as
    received: not decoded, not necessarily valid UTF-8
  - `NetObserver::body_capture_limit(headers, content_length)` decides whether a body is copied
    and how much of it. Asked once per response, with the headers in hand, so an oversized or
    unwanted response is refused before anything is copied. Defaults to `None`, which captures
    nothing
  - the body is teed as the consumer reads it, never buffered ahead, so capturing does not
    change the timings being reported. A consumer that stops early, or a body that fails part
    way through, still reports what arrived, marked `truncated`
  - a cache hit reports a preview too, cut from the stored entry to the same budget
  - `test-support`: `RecordingObserver::requests_sent()` and `RecordingObserver::body_previews()`

  `NetEvent` is `#[non_exhaustive]`, so the new variants do not break an existing `match`.

### Changed

- `simple_get`, `sync_get` and `sync_fetch` now send the same `DEFAULT_USER_AGENT`
  (`gosub-sonar/<version>`) the `Fetcher` does. reqwest sets no `User-Agent` of its own, so
  these previously went out with the header absent entirely, which servers are entitled to
  refuse - Wikimedia answers a header-less request with `403`.

## [0.5.1] - 2026-09-01

### Added

- `FetchResultMeta::synthetic(final_url)`, a constructor for metadata the fetcher did not
  produce - a `file://` read, an engine internal page, an inline document. The struct is
  `#[non_exhaustive]`, so an embedder outside the crate cannot build one with a struct literal;
  this starts from a successful, same-origin, non-cached response (status 200 `OK`,
  `ResponseTainting::Basic`, no body, no headers) whose public fields can then be assigned.

## [0.5.0] - 2026-09-01

### Added

- HTTP caching (#1), applied per redirect hop, so a cacheable `301` is followed without a
  request of its own:
  - new `net::cache` module: freshness from `Cache-Control: max-age`, `Expires`/`Date` or the
    `Last-Modified` heuristic, with the stored response's age corrected for `Age` and request
    latency (RFC 9111 §4.2); revalidation of a stale entry with `If-None-Match` /
    `If-Modified-Since`, and a `304` that updates the stored headers and reuses the stored body;
    `Vary`, as one entry per combination of the request headers a response varies on;
    invalidation of the target URI and a same-origin `Location`/`Content-Location` by an unsafe
    method; and the request directives `no-store`, `no-cache`, `max-age`, `max-stale`,
    `min-fresh` and `only-if-cached`
  - `FetcherConfig::cache` takes an `HttpCache` and defaults to `InMemoryHttpCache` with a
    16 MiB budget and a 2 MiB per-entry ceiling, evicting least-recently-used entries. `None`
    disables caching
  - `FetchRequest::cache_mode` (`CacheMode`, mirroring the Fetch standard's request cache mode):
    `Default`, `NoStore`, `Reload`, `NoCache`, `ForceCache`, `OnlyIfCached`. It is part of the
    coalescing key, so a reload never joins a fetch that may be answered from the cache
  - `FetchResultMeta::from_cache` says whether a response came from the cache, including one a
    `304` confirmed; observers get `NetEvent::Cache` with a `CacheOutcome` of `Hit`,
    `Validated`, `Stored` or `Invalidated`
  - `Set-Cookie` and the hop-by-hop headers are stripped before a response is stored, and a body
    the client decompressed is stored without its `Content-Encoding` and only answers requests
    that also want decoding
  - streamed responses are cached too: the body is copied as the caller reads it and written
    when the stream ends, so a cancelled or oversized one stores nothing
  - `BlockReason::NotCached` for a request that demanded a stored response and got none
  - not included: shared-cache rules (`s-maxage`, the `Authorization` restriction), range
    requests and `206`, and `stale-while-revalidate`
  - `test-support`: `RouteConfig::Cacheable` with `CacheRouteOptions` (directives, validators,
    `Vary`, a per-request body) answers `304` to a matching conditional request;
    `RecordingObserver::cache_outcomes`
  - native-only; on wasm32 the browser's `fetch()` has its own HTTP cache
  - `examples/caching.rs` walks through a hit, a revalidation, a reload, and `only-if-cached`

- Authentication challenges (#7): a `401`/`407` hop is now re-sent with credentials instead of
  being handed to the caller as a finished non-2xx response.
  - new `net::auth` module: `AuthChallenge` (scheme, realm, every auth-param, token68) parsed
    from `WWW-Authenticate`/`Proxy-Authenticate`, `AuthScheme`, `AuthTarget`, `Credentials`
    (`Basic`, computed per RFC 7617, or `Raw` for a verbatim header value), and
    `ProtectionSpace` — target + scheme + origin + realm, without the origin for a proxy
  - `FetcherContext::on_auth_challenge(&challenge) -> Option<Credentials>` is asked for each
    challenge in turn, so an unanswerable scheme falls through to the next one. Synchronous, like
    `tls_override`: for a password dialog return `None` and re-submit, or seed the store
  - `FetcherConfig::credentials` takes a `CredentialStore` (in-memory default:
    `InMemoryCredentialStore`) so a realm is only asked about once. Accepted passwords are
    stored, refused ones forgotten, and `challenge.attempt` counts the rejections. A `Raw` answer
    is not stored, since it was computed for one challenge, but the store can be pre-seeded with
    one. `None` keeps authentication working without remembering anything
  - retries are capped at `MAX_AUTH_ATTEMPTS` (3) per hop; the credentials header is added to the
    send only, so it never leaks into a redirect
  - server credentials follow `FetchRequest::credentials` and are only attached to a
    CORS-untainted chain (`Authorization` is not CORS-safelisted); proxy challenges are
    native-only
  - observers get `NetEvent::AuthRequired` for every challenged response, answered or not
  - `test-support`: `RouteConfig::RequireAuth` demands a credentials header before answering,
    and `RecordingObserver::auth_required` collects the events
  - `examples/auth.rs` shows answering, declining, and falling through to a second challenge
- Connection timing is reported to the request's observer, so an embedder can attribute
  the time before the first byte instead of guessing at it:
  - `NetEvent::DnsResolved { host, elapsed, addr_count }` times a hostname lookup. It
    requires a `FetcherConfig::dns_resolver` to be set — reqwest's built-in resolution
    happens below this crate's level and cannot be timed.
  - `NetEvent::Connected { elapsed }` times connection establishment. Note that it *encloses*
    the resolution above: name resolution happens inside reqwest's connector, and the timing
    wraps that connector, so `Connected` covers dns + TCP + (for https) TLS. The phases nest
    rather than tile, and their durations deliberately do not add up to the elapsed total.
    Always reported; it carries no host because reqwest's connector request type is opaque.
  - Both are emitted only when a connection was actually opened. A request served from the
    connection pool reports neither, which is the honest answer rather than a zero.
  - `dns::SystemResolver` is a `DnsResolver` that goes through the system resolver and
    refuses nothing — behaviourally what reqwest already does, for embedders who want the
    timing without a resolution policy of their own. It applies no SSRF or DNS-rebinding
    protection; anything facing untrusted URLs still wants a resolver that classifies
    addresses.
  - `test-support`: `RecordingObserver::connects()` and `RecordingObserver::dns_lookups()`
  - native-only; on wasm32 the browser owns both resolution and connection setup
- `NetEvent::CorsPreflightDone { url, elapsed }` closes the pair that `NetEvent::CorsPreflight`
  opened. A preflight is a blocking extra round-trip whose cost was invisible before — it
  looked like server think-time in the gap before the response. Emitted whenever the
  `OPTIONS` got a response, including one that fails validation: the round-trip was paid for
  either way, and the refusal is separately reported as `Blocked`. A preflight that never got
  a response reports nothing here; the resulting `Failed` or `Cancelled` covers it, and a hop
  served from the grant cache sends no `OPTIONS` and reports neither event.
  `test-support` gains `RecordingObserver::cors_preflights()`.
- `examples/timings.rs` fetches URLs and prints where the time went as a waterfall
  (`cargo run --example timings -- <url>...`). Pass the same URL twice to see what the second
  request did not have to do: no dns, no connect, and — if the response was cacheable — no
  request at all.

### Fixed

- `NetEvent::ResponseHeaders` was declared but never emitted by anything, so there was no
  time-to-first-byte signal. It is now emitted per hop, which also accounts for each hop of
  a redirect chain.
- `NetEvent::Failed` was only emitted for a body-read error while filling the peek buffer.
  Every other failure — a refused connection, a rejected policy check, a TLS handshake
  failure, a body that died mid-stream — returned an error and reported nothing, leaving an
  observer to see `Started` and then silence with no way to tell a dead request from a slow
  one. It is now the terminal event for any failed request: the events naming a specific
  cause (`Blocked`, `TlsFailed`) still come first and carry the detail. Cancellation is not
  a failure and still reports only `Cancelled`, so every request now ends in exactly one of
  `Finished`, `Failed`, or `Cancelled`.
  `test-support` gains `RecordingObserver::response_headers()` and
  `RecordingObserver::failures()`.

### Changed

- **Breaking:** `NetEvent` is now `#[non_exhaustive]`. A `match` over it needs a catch-all
  arm — but from here on, a new event is no longer a breaking change. Done in the same
  release as five new variants (`DnsResolved`, `Connected`, `CorsPreflightDone`,
  `AuthRequired`, `Cache`), when it costs one adjustment rather than five.
- **Breaking:** new public fields — `FetcherConfig::cache`, `FetcherConfig::credentials`,
  `FetchRequest::cache_mode`, `FetchResultMeta::from_cache`. Code that constructs these with
  an exhaustive struct literal needs the new fields; `..FetcherConfig::default()` and the
  `FetchRequest` builder are unaffected. `FetcherContext::on_auth_challenge` has a default
  implementation, so existing contexts keep compiling.
- **Breaking:** `FetchRequest` and `FetchResultMeta` are now `#[non_exhaustive]`, so future
  fields on them are additive. Build a request with `FetchRequest::builder`; `FetchResultMeta`
  is constructed by the fetcher, not by callers.

## [0.4.0] - 2026-08-29

### Changed

- `SharedBody`: a subscriber dropped for falling behind the producer now receives
  `Err(NetError::Read(..))` before its stream ends, instead of the same clean end a
  finished body gives. A consumer that missed chunks could not tell the difference
  before and would deliver a truncated body as complete.

## [0.3.0] - 2026-08-20

### Added

- TLS errors and certificate overrides (#4):
  - a failed handshake now returns `NetError::Tls(TlsError)` instead of an opaque client
    error. `TlsError` has a `TlsErrorKind` (`Expired`, `NotYetValid`, `UnknownIssuer`,
    `HostnameMismatch`, `Revoked`, `InvalidCertificate`, `Handshake`, `Other`), the host and
    the rustls message. Observers get `NetEvent::TlsFailed`.
  - `FetcherConfig::tls_overrides` takes a `TlsOverrideStore` (in-memory default:
    `InMemoryTlsOverrideStore`) and enables browser-style "proceed anyway": the error then
    carries the certificate and its fingerprint, `store.accept(host, fingerprint)` lets the
    next connection through, and `FetcherContext::tls_override` can accept on the spot.
    Per (host, certificate); refused for HSTS hosts and for non-certificate failures.
  - `test-support`: `TestServer::tls_validity` sets the certificate's validity window, to
    test expired and not-yet-valid certificates
  - native-only; on wasm32 the browser does TLS
- CORS per WHATWG Fetch (#2), enforced per redirect hop whenever a request carries
  `FetchRequest::origin`; without one CORS is entirely inert, like mixed content:
  - `RequestMode` is now enforced: `SameOrigin` refuses cross-origin targets, `NoCors` (the
    default) only allows cross-origin loads in the shape markup can produce and marks the
    response opaque, `Cors` runs the CORS check on every response of the chain — redirect
    hops included
  - preflights: an `OPTIONS` round-trip when the method or headers need server approval,
    re-run per hop after redirects; grants cached per (origin, URL, credentials) honoring
    `Access-Control-Max-Age` via `FetcherConfig::cors_preflight_cache` (`CorsPreflightCache`
    trait, in-memory default)
  - `FetchRequest::credentials` (`RequestCredentials`, default `Include` — the old behaviour)
    gates cookie-jar injection per hop and selects the credentialed CORS rules
  - response tainting is annotated, not enforced: `FetchResultMeta::tainting` +
    `readable_headers()` compute the script-visible view; the embedder owns the boundary
  - failures surface as `BlockReason::Cors(CorsError)`, preflights as
    `NetEvent::CorsPreflight`; redirect `Location`s with embedded credentials are refused
  - inert on wasm32; `test-support` gains `RouteConfig::Cors` and separate `OPTIONS` hit
    counts
- `Origin` and `Sec-Fetch-*` fetch metadata headers (#47):
  - `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, and `Sec-Fetch-Site` are sent on every request,
    driven by the new `FetchRequest::destination` and `FetchRequest::mode` fields
    (`RequestDestination` / `RequestMode`, re-exported at the crate root);
    `Sec-Fetch-User: ?1` is sent on user-activated navigations (`Initiator::User`)
  - `Origin` is sent on non-GET/HEAD requests and on cross-origin CORS/WebSocket
    requests, computed from the existing `FetchRequest::origin` field
  - like `Referer`, the values are recomputed at every redirect hop and only sent to
    potentially trustworthy targets; `Sec-Fetch-Site` can only degrade across a chain,
    and `Origin` becomes `null` after a tainting cross-origin redirect
  - `same-site` compares registrable domains using the public suffix list (`psl` crate,
    native only) (#60); same host on another port reports `same-site`
  - inert on wasm32, where the browser owns these headers
- Runnable examples: `document_fetch`, `fetcher_context`, `streaming`, and `tls_override`

### Changed

- Per-origin concurrency limits now follow the negotiated protocol (#49): every origin
  starts at the HTTP/1.1 limit (`h1_per_origin`, default 6) and is raised to the HTTP/2
  limit (`h2_per_origin`, default 16) once an HTTP/2 or HTTP/3 response has been seen from
  it, redirect hops included. Previously every `https` origin was assumed to speak HTTP/2,
  giving HTTP/1.1-only servers 16 connections instead of 6.

- **Breaking:** `FetchRequest` gains the `credentials` field, `FetchResultMeta` gains
  `tainting`, `BlockReason` gains `Cors(CorsError)`, `NetEvent` gains `CorsPreflight` and
  `TlsFailed`, and `NetError` gains `Tls` — struct-literal construction and exhaustive
  `match`es need updating. Requests built through
  `FetchRequest::builder()` keep their previous behaviour (mode `NoCors` restrictions aside)
- Request coalescing now also keys on the credentials mode, so requests that would attach
  different cookies never share a response
- The default `User-Agent` is now `gosub-sonar/<crate version>` instead of no header at all
  (#38). The value is available as `DEFAULT_USER_AGENT`; set `FetcherConfig::user_agent` to
  override it, or to `None` to send no `User-Agent` header.

### Fixed

- Streamed bodies lost data when the subscriber attached after bytes had already been read:
  the first chunk beyond the peek buffer, and everything the server sent before the caller got
  around to `subscribe_stream()`, was pushed to nobody. `SharedBody::from_reader` now waits for
  the first subscriber before it starts reading (bounded by the idle/total timeouts and
  cancellation), and subscribing after the body ended with an error yields that error instead
  of an empty stream.

## [0.2.0] - 2026-08-01

### Added

- wasm32 support: the crate now compiles for `wasm32-unknown-unknown`, where the
  browser's `fetch()` provides the transport. The async API (`Fetcher`,
  `simple_get`) is available there; native-only pieces — the blocking helpers
  (`sync_get`, `sync_fetch`), `file://` URLs, HSTS, proxy configuration, the
  DNS resolver, and streaming uploads — are compiled out, with the browser
  applying its own equivalents where they exist. CI builds the wasm32 target.
- Pluggable DNS resolution — `FetcherConfig::dns_resolver` takes a
  `DnsResolver` implementation which becomes the *only* resolver the underlying
  client consults: every lookup, including each redirect hop, goes through it,
  and connections go to exactly the addresses it returns. Lookups happen per
  connection, not per request, so a rebound DNS name cannot redirect a pooled
  connection (DNS rebinding). Return `Err` to refuse a host — the shape of an
  SSRF policy that classifies resolved addresses rather than URLs.
  `DnsResolver`, `DnsError`, and `Resolving` are re-exported at the crate root.
  Native-only: on wasm32 the browser owns name resolution.
- Proxy configuration (#12) — `FetcherConfig::proxy` takes a `ProxyConfig`, so an embedder
  can point the fetcher at a proxy from its own settings instead of the process environment:
  - `ProxyConfig::System` (the default) keeps the previous behaviour, reading `HTTP_PROXY`,
    `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY`
  - `ProxyConfig::Disabled` connects directly and ignores those variables
  - `ProxyConfig::Rules` uses only the rules given. A `ProxyRule` carries a `ProxyScope`
    (`Http` / `Https` / `All`), the proxy URL, optional `ProxyAuth` (`Basic` or a verbatim
    `Proxy-Authorization` value), and an optional `NO_PROXY`-syntax bypass list
  - an unusable proxy URL or auth header is reported by `Fetcher::new`
  - new `socks` cargo feature to accept `socks4`/`socks5`/`socks5h` proxy URLs
  - native-only: on wasm32 the browser's `fetch()` applies the user's own proxy settings

- `tests/e2e.rs`: integration tests exercising the crate through its public API
  only, as a downstream consumer would — including an externally implemented
  `FetcherContext`. Gated on the `test-support` feature; CI now enables it.
- `NetEvent` is re-exported at the crate root; implementing `NetObserver`
  previously required the `net::events` path.
- HTTP Strict Transport Security (RFC 6797, dynamic part): a `Strict-Transport-Security`
  header received over HTTPS is recorded, and later `http://` requests to that host are
  rewritten to `https://` before any connection is opened. Enabled by default via
  `FetcherConfig::hsts`, which holds an `InMemoryHstsStore` unless you supply your own
  `HstsStore`; set it to `None` to disable HSTS (e.g. for private browsing). The crate owns
  the protocol — header parsing, `includeSubDomains` matching, expiry, and the URL rewrite —
  so a store only has to behave like a map. No preload list. Native-only: on wasm32 the
  browser's `fetch()` applies its own HSTS.
- `NetPolicy::with_hsts` for callers using the low-level `fetch` API directly.
- Streaming uploads: `RequestBody::stream` takes a reader factory (opened once
  per send attempt, so 307/308 redirects can replay the body), and
  `RequestBody::file` streams a file from disk without buffering it. Native
  targets only.
- Connection-pool tuning in `FetcherConfig`: `pool_max_idle_per_host`
  (default 6), `pool_idle_timeout` (default 90s), and `tcp_keepalive`
  (default 60s). Previously reqwest's defaults applied: an unbounded idle
  pool and no keepalive.
- `test-support`: the mock server can now serve HTTPS — `TestServer::tls(domain)` with
  `TestServerHandle::{cert_pem, socket_addr, tls_domain}` — `RouteConfig::ok_with_headers`
  responds 200 with arbitrary extra response headers, and `RouteConfig::redirect_307`
  issues a 307 that preserves the method and body.
- Mixed content blocking (#5) — insecure sub-resources requested by a secure
  document are blocked, or upgraded to `https`, at every redirect hop:
  - `net::mixed_content` — `MixedContentPolicy` (`Allow` / `Upgrade` / `Block`)
    and the secure-context predicates
  - `FetcherConfig::mixed_content` — fetcher-wide default (`Block`)
  - `FetchRequest::origin` — the initiating document's origin; unset leaves the
    check inert
  - `FetchRequest::mixed_content` — per-request override, to permit images
    while still blocking scripts
- Referrer policy (#6) — a `Referer` header computed per the Referrer Policy
  spec, recomputed at every redirect hop and retargeted mid-chain by a
  `Referrer-Policy` response header:
  - `net::referrer` — all eight `ReferrerPolicy` values, defaulting to
    `strict-origin-when-cross-origin`
  - `FetchRequest::referrer` — the initiating document's URL; unset sends no header
  - `FetchRequest::referrer_policy` — how much of it to reveal
- `NetError::Blocked` / `NetEvent::Blocked`, with a typed `BlockReason`
- `test_support`: `RouteConfig::RedirectAbsolute`, `EchoRefererHeader`,
  `RedirectWithReferrerPolicy`, and `RecordingObserver`

### Changed

- `RequestBody`'s `bytes` field is private; use `RequestBody::as_bytes()`.
  `len()` now returns `Option<u64>` (`None` for a stream without a declared
  length).
- **Breaking:** scheme and `is_url_allowed` rejections now return
  `NetError::Blocked` instead of `NetError::Redirect` / `NetError::Other`
- **Breaking:** `NetError` and `NetEvent` gain a `Blocked` variant, and
  `FetchRequest` and `RequestInit` gain public fields — exhaustive `match`es and
  struct-literal construction need updating
- Request coalescing now also keys on the mixed content verdict and the
  referrer, so fewer requests share a response
- `FetchRequest::builder()` now defaults to `auto_decode: true`, matching the
  simple API and the wasm32 build. Use `.with_auto_decode(false)` for raw bytes.
- With decoding on, `max_bytes` caps the decompressed size, and the early
  `Content-Length` rejection no longer applies (reqwest strips the header
  when it decodes).

### Removed

- **Breaking:** `FetchHandle` and `FetchKeyData` are no longer part of the
  public API. The request-coalescing key is an internal detail of the fetcher,
  and everything the handle carried is available from `FetchResult` /
  `FetchResultMeta`.

### Fixed

- **The URL policy is now applied to redirect targets.** `build_client` never disabled reqwest's
  own redirect following, so reqwest resolved each 3xx internally and the manual
  `get_with_redirects` loop only ever saw the final response. `FetcherContext::is_url_allowed`
  was therefore consulted for the initial URL but **not** for any redirect target, contrary to
  its documentation — a redirect to an internal address bypassed an embedder's SSRF guard. The
  `Set-Cookie`-on-3xx jar reporting and the cross-origin `Authorization`/`Cookie` stripping were
  inert for the same reason and are now live.
- `Referer` is now stripped on cross-origin redirects, alongside `Authorization`
  and `Cookie`, so a hand-set one cannot leak to a third-party host

## [0.1.0] - 2026-07-04

Initial release. gosub-sonar is the network stack of the [Gosub](https://gosub.io)
browser engine, extracted into a standalone, browser-agnostic crate.

### Added

- `Fetcher` — priority-scheduled fetcher with:
  - four priority lanes (`High`, `Normal`, `Low`, `Idle`) dequeued via weighted
    round-robin, so lower priorities never starve
  - request coalescing: identical in-flight GET/HEAD requests share one HTTP
    request, with fan-out of the response to all subscribers
  - global and per-origin concurrency limits (separate HTTP/1.1 and HTTP/2 caps)
  - per-subscriber cancellation (`fetch_with_cancel`); the underlying request is
    aborted once all subscribers cancel
  - buffered and streaming response bodies (`FetchResult::Buffered` / `Stream`),
    with a peek buffer for content-type sniffing and an optional `max_bytes` cap
- `FetcherContext` trait for lifecycle integration: URL filtering (scheme
  allowlist / SSRF policy), cookie jar hooks (`cookies_for`,
  `on_cookies_received`, including on intermediate redirect hops), and observer
  selection per request; `NullContext` for when none of this is needed
- `FetchRequest` builder: method, headers, body, priority, initiator, resource
  kind, streaming, auto-decode, and byte-limit settings
- Request bodies (`RequestBody::bytes` / `json` / `form` / `text`) with redirect
  method semantics per RFC 7231 §6.4
- Content decoding (gzip, brotli, deflate) behind a per-request `auto_decode` flag
- Redirect handling with a hop limit, plus typed `NetError` variants
  (reqwest, redirect, I/O, cancelled, read, timeout)
- `NetObserver` / `NetEvent` — progress, redirect, header, and completion events
  for every request
- Simple one-shot API: async `simple_get`, blocking `sync_get` (bytes), and
  blocking `sync_fetch` (full `Response` with status, headers, and cookies)
- `test-support` cargo feature: in-process mock HTTP server (`TestServer`) with
  configurable per-route behaviours (delays, mid-body stalls, connection drops,
  redirect loops, chunked bodies, gzip) for downstream integration tests
- Runnable examples: `simple_fetch`, `fetcher`, and `fetcher_harness`
- No unsafe code (`#![forbid(unsafe_code)]`); full public-API documentation

[Unreleased]: https://github.com/gosub-io/gosub-sonar/compare/v0.22.0...HEAD
[0.22.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.20.1...v0.21.0
[0.20.1]: https://github.com/gosub-io/gosub-sonar/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.18.1...v0.19.0
[0.18.1]: https://github.com/gosub-io/gosub-sonar/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.16.1...v0.17.0
[0.16.1]: https://github.com/gosub-io/gosub-sonar/compare/v0.16.0...v0.16.1
[0.16.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.6.3...v0.7.0
[0.6.3]: https://github.com/gosub-io/gosub-sonar/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/gosub-io/gosub-sonar/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/gosub-io/gosub-sonar/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/gosub-io/gosub-sonar/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/gosub-io/gosub-sonar/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/gosub-io/gosub-sonar/releases/tag/v0.1.0
