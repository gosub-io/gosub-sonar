# Long-lived streams: EventSource and WebSocket

> Design note, agreed but not implemented. Part of the wider network stack: see
> [`architecture.md`](architecture.md) for the pieces named here.

Sonar is shaped around a request, a response and a body that ends. Server-sent events (SSE,
[issue 8](https://github.com/gosub-io/gosub-sonar/issues/8)) and WebSocket have no such end. This
note says where they enter, what they share with a fetch and what they must not, so that neither
finds its own way past the policies. The standards are HTML §9.2 (server-sent events), the
WebSockets standard, Fetch, and RFC 6455 for the WebSocket wire protocol.

## What happens today

Tried on 0.21.0 against a local server:

- **An event stream is not delivered when its events arrive.** `fetch_response_top` hands a
  response over once 5 KiB (`PEEK_MAX`) of the body is in, or the body has ended. A stream that
  sends one small event and goes quiet ends in `NetError::Timeout`, and the event is lost.
- **The body timeouts end it.** `read_idle_timeout` (15 s) is as long as the interval at which
  HTML advises servers to send a keep-alive comment. `total_body_timeout` is 180 s.
- **Two alike requests share one stream** while the first is waiting for its response. Each
  `EventSource` makes its own fetch.
- **A reconnect to another origin is preflighted.** `HopChain::preflight` asks for approval of
  every header that is not safelisted, so `Last-Event-ID` costs an `OPTIONS`. Fetch only does that
  for a request with the unsafe-request flag, which `EventSource` does not set.
- **It holds its slots until it ends** (`HoldsSlots`). Six streams block an HTTP/1 origin; 32
  block the whole fetcher.
- **A WebSocket handshake cannot be made.** `hop_checks` refuses `ws:` and `wss:`. With an
  `origin`, `HopChain::start` removes `Upgrade`, `Connection` and `Sec-WebSocket-*` as forbidden
  headers. Without one the `101` comes back, but as a result with an empty body: the connection
  is out of reach. A redirect is followed, where the standard demands an error.

## Entry point

| Option | Cost |
|---|---|
| A flag on `FetchRequest`, through `submit` | Exceptions in the coalescing key, the peek, `Waiter`, `SharedBody`, retries and timeouts. `FetchResult` has no place for a WebSocket's sending side. |
| Types of their own, with their own client | A second copy of the policy, proxy, DNS, TLS and slot wiring, which can drift from the first. |
| **Methods on `Fetcher`, one for each protocol, over one internal path** | Splits `fetch_response_top_inner` and adds a kind of item to the queues. |

Chosen: the last. A caller asks the `Fetcher` for an event source or a WebSocket and gets a
handle: a stream of events, plus a sending side for WebSocket. Dropping the handle closes the
connection. The parsers and state machines live in modules of their own (`net::event_source`,
`net::websocket`).

The internal path opens one connection attempt:

1. It goes through the same queues, as a second kind of `QueueItem`, so `stop_queue` and HSTS
   (`admit`) work as they do for a fetch. SSE then queues for its slots as a fetch does; WebSocket
   does so later, see below. `run_loop` branches before `join_inflight`. A key no other request
   has, as a `POST` gets, would also prevent sharing, but the in-flight entry answers with a
   `FetchResult`, which cannot carry a handle. `accept` and `refuse` take that entry, so their
   checks and lifecycle are split from answering its waiter.
2. It runs `get_with_redirects` with the policy `build_policy` makes, and stops at its
   `ChainOutcome`: the response, before any body is read. `fetch_response_top_inner` is split
   there, and the peek stays with fetches.
3. SSE continues with the decoded body, WebSocket with the upgraded connection.

`SharedBody` is not used. There is one reader and nothing to replay, and a reader that lags must
slow the server down rather than lose events, so a bounded queue sits between the two.
`req_timeout` still limits the wait for the headers. The idle and total timeouts do not apply.
That leaves `tcp_keepalive` to find a dead peer: after about 105 s by default (60 s idle, then
reqwest's 3 probes 15 s apart), and never when it is `None`. `with_retries` is not used, and
neither is the cache: both protocols fetch with `no-store`.

Neither standard limits the size of one event or message. Sonar caps each at `max_body_bytes`,
which today only covers buffered fetches. An event over it closes the event source for good, since
a reconnect would get the same event again; a message over it closes the WebSocket with code 1009.

## Connection slots

The slots are the only limit on connections: the client has none of its own. The lane is the
request's `Priority`, `Normal` by default, and only matters while connecting. An event source
waiting to reconnect holds nothing and queues again.

SSE, once connected:

| Option | Cost |
|---|---|
| Keeps both slots, as a streamed fetch does | 32 open streams, over all tabs, stop every other request. |
| **Keeps the origin slot, gives the global one back** | `Slots` has to be able to give back one of its two. Six streams still block an HTTP/1 origin. |
| Gives both back | More than six connections to an HTTP/1 origin. |

Chosen: the middle one. The origin slot stands for a connection, or an HTTP/2 stream, that is
really in use. That an origin can run out this way is known; HTML §9.2.7 warns authors about it.

A WebSocket has a connection of its own that no fetch can use, and RFC 6455 §4.1 sets no limit on
established ones, only on those connecting: one at a time for each address and port. Chosen:
it takes a global slot for the handshake, gives it back at the `101`, and never takes an origin
slot.

Handshakes to one address and port wait for each other, whatever the name. The wait is a stage of
the chain just before the send, where `connect_timeout` and `req_timeout` do not run yet. The stage
looks the name up through sonar's resolver, waits for any handshake under way to one of the
addresses found, and keeps the answer for the connect that follows, so that goes where the wait was
for. An IP-literal host is its own address. Behind a proxy that resolves the name the address is
unknown, and the target's host name stands in for it, as the RFC allows. The global slot
is taken after the wait, in the same stage, so a handshake that waits holds none.

Streams that hold no global slot need a limit of their own, or a page can open sockets without
end. Chosen: one count per fetcher for both protocols, in `FetcherConfig`, 256 by default. A
stream over the limit waits in the connecting state.

## What is shared with a fetch

Everything in `NetPolicy`, because both go through `HopChain`, on every attempt again.

| | EventSource | WebSocket |
|---|---|---|
| Mode, credentials | `Cors`; `Include` with `withCredentials`, else `SameOrigin` | `Websocket`, `Include` |
| Redirects | followed | an error (new: the chain has no redirect mode) |
| Referrer | as any request | none |
| CORS | the check on every response; no preflight (new: a field in `RequestInit`) | none: the server judges `Origin`, which is always sent |
| Cookies | `cookies_for`, `on_cookies`, at every hop | the same, `Set-Cookie` on the `101` included |
| HSTS, mixed content, bad ports, URL policy, DNS policy | as any request | the same, on the URL with `ws` made `http` and `wss` made `https` |
| `401`, `407` | as any request | as any request |

The scheme change comes first, as the standard has it, so `is_url_allowed`, the HSTS store and the
events only ever see `http` and `https`.

**Observer.** Each attempt is one request to the observer: a `RequestId` and a `Lifecycle` of its
own, from `Accepted` to one end. `Progress` counts the bytes received. A WebSocket that closes
cleanly is `Finished`, a broken one `Failed`. Events and messages go to the handle only. One new
`NetEvent` says that an event source will reconnect, and when; `Retrying` does not fit, since it
stays within one request. `on_ref_active` and `on_ref_done` bracket the handle, not the attempt: a
host may forget a reference with no work left, and a reconnect still needs its cookies and
observer.

**Errors.** The handle reports the `NetError`. Script may not learn why a WebSocket failed
(WebSockets §4); hiding it is the embedder's job, as with response tainting.

## SSE: reconnecting and `Last-Event-ID`

| Option | Cost |
|---|---|
| **Sonar parses and reconnects** | A state machine and a timer in sonar. |
| Sonar only parses | Every embedder writes the reconnect rules. Sonar still has to send `Last-Event-ID` without a preflight. |

Chosen: sonar does both, and reports open, event, reconnecting and closed. The rules, from
HTML §9.2.2 to §9.2.6 where not marked as ours:

- Only a `200` with `text/event-stream` opens the stream. Any other status or type closes it for
  good. That includes `204`, which is how a server says stop, and `503`, which a fetch would retry.
- The end of the body or a network error reconnects. A refusal by policy (`NetError::Blocked`,
  CORS included) would be refused again, so it closes the stream; HTML allows that.
- The wait is at least the last `retry:` value. Before there is one it is 3 s, our choice: HTML
  says a few seconds. HTML allows waiting longer, and we do in two cases: never under 250 ms, so
  `retry: 0` cannot spin, and after failed attempts, where an extra wait doubles from 250 ms up to
  60 s, with jitter. `RetryPolicy::backoff` cannot be used as it is: its jitter and its ceiling
  would cut the server's value.
- `Last-Event-ID` is the last `id:` whose event was completed by a blank line, sent as UTF-8, and
  left out when empty. An `id:` with a NUL is ignored, and an event cut off by the end of the body
  is dropped. The ID carries over to the next response and stays until a new `id:` replaces it.
  HTML §9.2.6 starts each response with an empty ID buffer, which read to the letter would lose it
  at the first blank line; the web-platform-tests (`eventsource/format-field-id-2.any.js`) expect
  it to be kept.
- A reconnect starts where the last attempt was redirected to. HTML fetches the same request
  again, and Fetch has added each redirect to its URL list. `HopChain::start` can already take up
  a chain from a later hop, for background revalidations.

## WebSocket: the handshake

The handshake is a `GET` built inside the chain, after the caller's forbidden headers are gone:
`Upgrade`, `Connection`, `Sec-WebSocket-Key`, `-Version: 13` and `-Protocol`. The answer must be a
`101` with the right `Upgrade`, `Connection` and `Sec-WebSocket-Accept`, and with a subprotocol
that was asked for if any was. `HopChain::received` already lets a `101` through in this mode.

**Getting the connection.**

| Option | Cost |
|---|---|
| **A second reqwest client, HTTP/1.1 only, with no idle pool, and `Response::upgrade`** | `tls::client_config` fixes ALPN to `h2` and `http/1.1` and needs a parameter; `reset_connections` has to replace both clients. Through an HTTP proxy, `ws:` is forwarded instead of tunnelled. |
| A connector of our own | Proxy, SOCKS, DNS, TLS overrides and connect timing written a second time. |

Chosen: the second client, from the same `build_client`. It has to be HTTP/1.1 only, because
a connection that negotiated HTTP/2 cannot be upgraded. RFC 6455 says a client should tunnel
through a proxy; `wss:` does, `ws:` would depend on the proxy passing the upgrade on. WebSocket
over HTTP/2 (RFC 8441) needs an extended `CONNECT`, which reqwest does not offer.

**Frames.**

| Option | Cost |
|---|---|
| **`tungstenite`, through `tokio-tungstenite`, on the upgraded connection** | A new native dependency. No `permessage-deflate`, which the standard has the client offer. |
| Our own framing | Masking, fragments, control frames, UTF-8 checks and the closing handshake to write and to fuzz. Compression possible. |

Chosen: `tungstenite`, and no compression at first. That is a known deviation: WebSockets §2.2
always offers `permessage-deflate`. Connections still work, since a server may not use an extension
that was not offered, but uncompressed. Support in `tungstenite`, or framing of our own, closes it.
Sonar counts the bytes accepted and not yet written, which `bufferedAmount` needs. There is no
reconnect.

## Native and wasm32

WebSocket is native-only: a page's `fetch()` can neither upgrade nor reach the connection. An
embedder there has the browser's own `WebSocket`.

SSE can work on both. The parser and the reconnect rules have no platform part, and the browser
streams a `fetch()` body. One difference stays: `fetch()` sets the unsafe-request flag, so a
reconnect to another origin with `Last-Event-ID` is preflighted. Chosen: build it on wasm32
too, with that documented. The alternative is native-only, which leaves the embedder the browser's
`EventSource`.

## What the engine needs

Read on gosub-engine `main`, which uses sonar 0.19:

- the `EventSource` and `WebSocket` interfaces, with the script work; `readyState`, tasks, message
  origin, CSP `connect-src`, and closing with the document are the engine's;
- a way through the network process. `ToNet::Fetch` is answered by one reply and at most one body
  ring, network process to broker. Both protocols need an open, events back and a close with a
  limit on what is under way, and WebSocket also needs messages the other way;
- a cookie ticket that lives as long as the stream. `child.rs` drops it when the fetch has been
  performed, and a reconnect asks the vault again.

## Order of work

1. The internal path: the split before the peek, the uncoalesced queue item, the slot changes.
2. SSE on it.
3. WebSocket on it: the redirect mode, the second client, the frames.

HTTP/3 changes how a connection is made, not where a stream enters. SSE would work over it as is.

## Decided

1. Entry: methods on `Fetcher` that return a handle, over one internal path.
2. SSE keeps its origin slot and gives the global one back.
3. A WebSocket takes a global slot for the handshake only, and never an origin slot.
4. A limit on open streams for each fetcher, for both protocols together: 256.
5. Sonar does the SSE reconnecting, not the embedder.
6. WebSocket through a second HTTP/1.1 client, with `ws:` through an HTTP proxy left to the proxy.
7. `tokio-tungstenite` as a new dependency, without `permessage-deflate`.
8. SSE on wasm32 as well, with the preflight difference.
9. `max_body_bytes` as the cap on one event or message, and closing the stream when it is hit.
10. The reconnect wait: 3 s by default, at least 250 ms, up to 60 s extra after failures.
11. A refusal by policy closes an event source for good.
12. Public API next to the handles: the limit in `FetcherConfig` and a field in `RequestInit`, both
    breaking for code that builds those structs in full, and a `NetEvent`, which is not.
