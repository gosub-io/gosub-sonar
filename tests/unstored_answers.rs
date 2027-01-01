//! What an answer from the server that is not stored does to the older one in the cache, and which
//! answers are not stored because their body may have been cut off.

use gosub_sonar::net::fetcher_context::NullContext;
use gosub_sonar::{
    CacheMode, FetchRequest, FetchRequestBuilder, FetchResult, Fetcher, FetcherConfig,
    InMemoryHttpCache, NetError, ProxyConfig, ProxyRule, RequestDestination, RequestMode,
    RequestReference, SharedBody,
};
use http::{header, HeaderMap, HeaderName, Method};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

/// Per-entry ceiling of the cache in these tests.
const MAX_ENTRY: usize = 8 * 1024;
/// Largest body the fetcher in these tests takes.
const MAX_BODY: usize = 64 * 1024;

/// Usable without asking the server, but only by a request that accepts a stale response.
const STALE: &str = "200 OK\r\nCache-Control: max-age=0";
/// Usable once more while it is revalidated.
const REVALIDATED: &str =
    "200 OK\r\nCache-Control: max-age=0, stale-while-revalidate=600\r\nETag: \"1\"";
const NO_STORE: &str = "200 OK\r\nCache-Control: no-store";
const FRESH: &str = "200 OK\r\nCache-Control: max-age=600";

/// A whole HTTP/1.1 response with the status and header lines `head`.
fn answer(head: &str, body: &str) -> Vec<u8> {
    let length = body.len();
    raw(&format!("{head}\r\nContent-Length: {length}"), body)
}

/// The same without a word on the length of the body.
fn raw(head: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {head}\r\nConnection: close\r\n\r\n{body}").into_bytes()
}

/// A chunked response.
fn chunked(head: &str, body: &str) -> Vec<u8> {
    let length = body.len();
    raw(
        &format!("{head}\r\nTransfer-Encoding: chunked"),
        &format!("{length:x}\r\n{body}\r\n0\r\n\r\n"),
    )
}

/// A server, and a fetcher with a cache.
struct Setup {
    url: Url,
    hits: Arc<AtomicUsize>,
    cache: Arc<InMemoryHttpCache>,
    fetcher: Arc<Fetcher>,
    shutdown: CancellationToken,
}

impl Drop for Setup {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl Setup {
    /// The server gives its nth request the nth of `answers`, and later ones `last`. It answers
    /// after `delay`.
    async fn new(answers: Vec<Vec<u8>>, delay: Duration) -> Self {
        Self::start(answers, delay, false).await
    }

    /// Like [`new`](Self::new), but with `proxied` the server is the proxy to the URL's.
    async fn start(answers: Vec<Vec<u8>>, delay: Duration, proxied: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let own = format!("http://{}/r", listener.local_addr().unwrap());
        let (url, proxy) = if proxied {
            let rule = ProxyRule::http(own);
            ("http://origin.test/r", ProxyConfig::Rules(vec![rule]))
        } else {
            (own.as_str(), ProxyConfig::Disabled)
        };
        let url = Url::parse(url).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read_buf(&mut head).await.unwrap_or(0) == 0 {
                        break;
                    }
                }
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let response = answers.get(n).cloned();
                let response = response.unwrap_or_else(|| answer(NO_STORE, "last"));
                tokio::time::sleep(delay).await;
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            }
        });
        let cache =
            InMemoryHttpCache::with_limits(1024 * 1024, MAX_ENTRY).with_history_limit(256 * 1024);
        let cache = Arc::new(cache);
        let cfg = FetcherConfig {
            cache: Some(cache.clone()),
            max_body_bytes: Some(MAX_BODY),
            retry: None,
            proxy,
            ..FetcherConfig::default()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        Self {
            url,
            hits,
            cache,
            fetcher,
            shutdown,
        }
    }

    /// A server that answers with `answers`, the first of which is in the cache.
    async fn stored(answers: Vec<Vec<u8>>) -> Self {
        let setup = Self::new(answers, Duration::ZERO).await;
        setup.fetch(setup.get(CacheMode::Default)).await;
        assert_eq!(setup.cache.len(), 1);
        setup
    }

    fn get(&self, mode: CacheMode) -> FetchRequestBuilder {
        FetchRequest::builder(Method::GET, self.url.clone()).with_cache_mode(mode)
    }

    /// The body's text, and whether it came from the cache.
    async fn fetch(&self, request: FetchRequestBuilder) -> (String, bool) {
        match self.fetcher.fetch(request.build()).await {
            FetchResult::Buffered { meta, body } => {
                (String::from_utf8_lossy(&body).into_owned(), meta.from_cache)
            }
            other => panic!("expected Buffered, got {other:?}"),
        }
    }

    /// Whether a request that takes whatever is stored still gets the older answer.
    async fn has_old(&self) -> bool {
        let got = self.fetch(self.get(CacheMode::ForceCache)).await;
        assert!(got.1 || got.0 != "old", "{got:?}");
        got.0 == "old"
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// Answers that are not stored: a name, the response, and whether the older one goes.
fn unstored() -> Vec<(&'static str, Vec<u8>, bool)> {
    let large = "x".repeat(MAX_ENTRY + 1);
    let mut answers = vec![
        ("no-store", answer(NO_STORE, "new"), true),
        (
            "neither freshness nor validator",
            answer("200 OK", "new"),
            true,
        ),
        (
            "no-cache",
            answer("200 OK\r\nCache-Control: no-cache", "new"),
            true,
        ),
        ("large", answer(FRESH, &large), true),
        ("large, chunked", chunked(FRESH, &large), true),
        (
            "large 500",
            answer("500 Oops\r\nCache-Control: max-age=600", &large),
            false,
        ),
        ("no content", raw("204 No Content", ""), true),
        (
            "partial",
            answer("206 Partial Content\r\nContent-Range: bytes 0-2/9", "new"),
            true,
        ),
        ("no length", raw(FRESH, "new"), true),
        (
            "500 and Vary",
            answer("500 Oops\r\nETag: \"2\"\r\nVary: *", "new"),
            false,
        ),
        ("304 nobody asked for", raw("304 Not Modified", ""), false),
    ];
    for (name, outdates) in [
        ("302 Found\r\nLocation: http://127.0.0.1:9/", true),
        ("401 Unauthorized", true),
        ("403 Forbidden", true),
        ("404 Not Found", true),
        ("410 Gone", true),
        ("408 Request Timeout", false),
        ("421 Misdirected Request", false),
        ("425 Too Early", false),
        ("429 Too Many Requests", false),
        ("500 Internal Server Error", false),
        ("503 Service Unavailable\r\nCache-Control: no-store", false),
    ] {
        answers.push((name, answer(name, "new"), outdates));
    }
    answers
}

/// The older answer goes with every newer one that is not stored, whoever asked for it, unless
/// that says nothing about the page: the server cannot answer now, or wants the request again.
#[tokio::test]
async fn an_unstored_answer_drops_the_older_one() {
    for (name, newer, outdates) in unstored() {
        for destination in [RequestDestination::Empty, RequestDestination::Document] {
            for (mode, streamed) in [
                (CacheMode::Default, false),
                (CacheMode::Reload, false),
                (CacheMode::NoCache, true),
            ] {
                let case = format!("{name}, {destination:?}, {mode:?}, streamed: {streamed}");
                let setup = Setup::stored(vec![answer(STALE, "old"), newer.clone()]).await;
                let request = setup
                    .get(mode)
                    .with_destination(destination)
                    .with_streaming(streamed)
                    .build();
                match setup.fetcher.fetch(request).await {
                    FetchResult::Stream {
                        peek_buf, shared, ..
                    } => {
                        let mut reader = SharedBody::combined_reader(peek_buf, shared);
                        tokio::io::copy(&mut reader, &mut tokio::io::sink())
                            .await
                            .unwrap();
                    }
                    FetchResult::Buffered { .. } => {}
                    // The redirect goes to a closed port.
                    FetchResult::Error(_) => assert!(name.starts_with("302"), "{case}"),
                }
                assert_eq!(setup.has_old().await, !outdates, "{case}");
            }
        }
    }
}

/// A response used while it is revalidated is used once, not until its window ends.
#[tokio::test]
async fn an_unstored_revalidation_ends_the_use_of_the_stale_one() {
    for (name, newer, outdates) in unstored() {
        // The revalidation follows the redirect to a closed port, and the `304` does answer it.
        if name.starts_with("302") || name.starts_with("304") {
            continue;
        }
        let setup = Setup::stored(vec![answer(REVALIDATED, "old"), newer]).await;
        let get = || {
            let request = setup.get(CacheMode::Default);
            setup.fetch(request.with_origin(setup.url.origin()))
        };
        assert_eq!(get().await, ("old".to_string(), true), "{name}");
        let settled = async {
            while setup.hits() < 2 || (outdates && !setup.cache.is_empty()) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        let settled = tokio::time::timeout(Duration::from_secs(5), settled).await;
        assert!(settled.is_ok(), "{name}");
        if !outdates {
            // The server has been asked; give the answer time to be read.
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!setup.cache.is_empty(), "{name}");
        }
        assert_eq!(get().await.1, !outdates, "{name}");
    }
}

/// A request that keeps itself out of the cache leaves what is there, for the next one to drop.
#[tokio::test]
async fn the_answer_to_a_request_past_the_cache_drops_nothing() {
    let cases = [
        (CacheMode::NoStore, None, NO_STORE),
        (
            CacheMode::Reload,
            Some((header::CACHE_CONTROL, "no-store")),
            NO_STORE,
        ),
        (
            CacheMode::Default,
            Some((header::RANGE, "bytes=0-2")),
            "206 Partial Content\r\nContent-Range: bytes 0-2/9",
        ),
        (
            CacheMode::Reload,
            Some((header::IF_NONE_MATCH, "\"0\"")),
            NO_STORE,
        ),
        (
            CacheMode::Default,
            Some((header::IF_MODIFIED_SINCE, "Sun, 06 Nov 1994 08:49:37 GMT")),
            "200 OK",
        ),
    ];
    for (mode, header, newer) in cases {
        let case = format!("{mode:?}, {header:?}");
        let setup = Setup::stored(vec![answer(STALE, "old"), answer(newer, "new")]).await;
        let mut headers = HeaderMap::new();
        if let Some((name, value)) = header {
            headers.insert(name, value.parse().unwrap());
        }
        let got = setup.fetch(setup.get(mode).with_headers(headers)).await;
        assert_eq!(got, ("new".to_string(), false), "{case}");
        assert!(setup.has_old().await, "{case}");
        setup.fetch(setup.get(CacheMode::Reload)).await;
        assert!(setup.cache.is_empty(), "{case}");
    }
}

/// `OnlyIfCached` asks no server, so there is no answer to drop anything for until the next
/// request.
#[tokio::test]
async fn a_request_for_the_cache_alone_drops_nothing() {
    let forbids = "200 OK\r\nCache-Control: max-age=0, must-revalidate\r\nETag: \"1\"";
    let setup = Setup::stored(vec![answer(forbids, "old")]).await;
    let request = setup.get(CacheMode::OnlyIfCached).build();
    let result = setup.fetcher.fetch(request).await;
    assert!(matches!(
        result,
        FetchResult::Error(NetError::Blocked { .. })
    ));
    assert_eq!((setup.hits(), setup.cache.len()), (1, 1));
    setup.fetch(setup.get(CacheMode::Default)).await;
    assert!(setup.cache.is_empty());
}

/// The older answer goes for every jar and every variant, as for a `Vary` nothing can match. Also
/// when it is the cache that refuses the newer one, whose headers bring it over the limit.
#[tokio::test]
async fn an_unstored_answer_drops_every_jar_and_variant() {
    let stored = "200 OK\r\nCache-Control: max-age=600\r\nVary: x-kind";
    let fits = "x".repeat(MAX_ENTRY - 16);
    for (newer, body) in [
        (NO_STORE, "new"),
        (FRESH, &fits),
        ("500 Oops\r\nCache-Control: max-age=600", &fits),
    ] {
        let outdates = !newer.starts_with("500");
        let setup = Setup::new(
            vec![
                answer(stored, "old"),
                answer(stored, "old"),
                answer(stored, "old"),
                answer(newer, body),
            ],
            Duration::ZERO,
        )
        .await;
        let get = |tab: u64, kind: &str, mode| {
            let headers = [
                ("x-kind", kind),
                ("cookie", if tab == 1 { "a=1" } else { "a=2" }),
            ];
            let headers = headers.map(|(name, value)| {
                let name = HeaderName::from_static(name);
                (name, value.parse().unwrap())
            });
            let request = setup
                .get(mode)
                .with_reference(RequestReference::Tagged(tab))
                .with_headers(HeaderMap::from_iter(headers));
            setup.fetch(request)
        };
        get(1, "a", CacheMode::Default).await;
        get(1, "b", CacheMode::Default).await;
        get(2, "a", CacheMode::Default).await;
        assert_eq!(setup.cache.len(), 3);
        get(1, "a", CacheMode::Reload).await;
        let left = if outdates { 0 } else { 3 };
        assert_eq!(setup.cache.len(), left, "{newer}");
        let other = get(2, "a", CacheMode::Default).await;
        let expected = if outdates { "last" } else { "old" };
        assert_eq!(other, (expected.to_string(), !outdates), "{newer}");
    }
}

/// A page that is only kept for going back drops the others too: a server error or a lack of room
/// can take it away again, and an older one is not to come back then.
#[tokio::test]
async fn a_page_kept_for_going_back_drops_every_jar_and_variant() {
    let stored = "200 OK\r\nCache-Control: max-age=600\r\nVary: x-kind";
    for newer in ["200 OK", "200 OK\r\nETag: \"2\"\r\nConnection: etag"] {
        let old = answer(stored, "old");
        let answers = vec![old.clone(), old, answer(newer, "new")];
        let setup = Setup::new(answers, Duration::ZERO).await;
        let get = |tab: u64, mode| {
            let cookie = if tab == 1 { "a=1" } else { "a=2" };
            let headers = HeaderMap::from_iter([(header::COOKIE, cookie.parse().unwrap())]);
            let request = setup.get(mode).with_headers(headers);
            setup.fetch(
                request
                    .with_reference(RequestReference::Tagged(tab))
                    .with_destination(RequestDestination::Document),
            )
        };
        get(1, CacheMode::Default).await;
        get(2, CacheMode::Default).await;
        assert_eq!(setup.cache.len(), 2);
        get(1, CacheMode::Reload).await;
        assert_eq!(setup.cache.len(), 1, "{newer}");
        let back = get(1, CacheMode::ForceCache).await;
        assert_eq!(back, ("new".to_string(), true), "{newer}");
        let other = get(2, CacheMode::ForceCache).await;
        assert_eq!(other, ("last".to_string(), false), "{newer}");
    }
}

/// An answer to a subresource request that is not stored drops the page kept for going back.
#[tokio::test]
async fn an_unstored_answer_drops_a_page_kept_for_going_back() {
    for (newer, stays) in [("200 OK", false), (NO_STORE, false), ("500 Oops", true)] {
        let answers = vec![answer("200 OK", "old"), answer(newer, "new")];
        let setup = Setup::new(answers, Duration::ZERO).await;
        let page = |mode| {
            let request = setup.get(mode);
            setup.fetch(request.with_destination(RequestDestination::Document))
        };
        page(CacheMode::Default).await;
        setup.fetch(setup.get(CacheMode::Default)).await;
        assert_eq!(setup.hits(), 2, "{newer}");
        let back = page(CacheMode::ForceCache).await;
        let expected = if stays { "old" } else { "last" };
        assert_eq!(back, (expected.to_string(), stays), "{newer}");
    }
}

/// The answer to a `HEAD` takes the older one to a `HEAD`, and leaves that to a `GET`.
#[tokio::test]
async fn an_unstored_head_drops_the_older_head() {
    let setup = Setup::stored(vec![
        answer(FRESH, "old"),
        raw(FRESH, ""),
        raw(NO_STORE, ""),
    ])
    .await;
    let head = |mode| {
        let request = FetchRequest::builder(Method::HEAD, setup.url.clone());
        setup.fetch(request.with_cache_mode(mode))
    };
    // Without a length: there is no body to cut off.
    head(CacheMode::Default).await;
    assert_eq!(setup.cache.len(), 2);
    assert!(head(CacheMode::Default).await.1);
    assert!(!head(CacheMode::Reload).await.1);
    assert_eq!(setup.cache.len(), 1);
    assert!(setup.has_old().await);
}

/// An answer the CORS check keeps from the caller is newer all the same, and so is one the caller
/// may not read.
#[tokio::test]
async fn an_answer_the_caller_may_not_read_drops_the_older_one() {
    for (mode, newer, outdates) in [
        (RequestMode::Cors, FRESH, true),
        (RequestMode::Cors, "404 Not Found", true),
        (RequestMode::Cors, "500 Internal Server Error", false),
        (RequestMode::NoCors, NO_STORE, true),
    ] {
        let case = format!("{mode:?}, {newer}");
        let setup = Setup::stored(vec![answer(STALE, "old"), answer(newer, "new")]).await;
        let request = setup
            .get(CacheMode::Default)
            .with_origin(Url::parse("http://other.test/").unwrap().origin())
            .with_mode(mode)
            .build();
        let result = setup.fetcher.fetch(request).await;
        let blocked = matches!(result, FetchResult::Error(NetError::Blocked { .. }));
        assert_eq!(blocked, mode == RequestMode::Cors, "{case}: {result:?}");
        assert_eq!(setup.hits(), 2, "{case}");
        assert_eq!(setup.has_old().await, !outdates, "{case}");
    }
}

/// A proxy that asks for credentials nobody has says nothing about the page, whether the caller may
/// read that or not.
#[tokio::test]
async fn an_unanswered_challenge_of_the_proxy_leaves_the_older_one() {
    let challenge = "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"p\"";
    for blocked in [false, true] {
        let answers = vec![answer(STALE, "old"), answer(challenge, "new")];
        let setup = Setup::start(answers, Duration::ZERO, true).await;
        setup.fetch(setup.get(CacheMode::Default)).await;
        assert_eq!(setup.cache.len(), 1);
        let mut request = setup.get(CacheMode::Default);
        if blocked {
            let origin = Url::parse("http://other.test/").unwrap().origin();
            request = request.with_origin(origin).with_mode(RequestMode::Cors);
        }
        let result = setup.fetcher.fetch(request.build()).await;
        let error = matches!(result, FetchResult::Error(NetError::Blocked { .. }));
        assert_eq!(error, blocked, "{result:?}");
        assert!(setup.has_old().await, "blocked: {blocked}");
        setup.fetch(setup.get(CacheMode::Reload)).await;
        assert!(setup.cache.is_empty(), "blocked: {blocked}");
    }
}

/// A body that fails is no answer, so the older one stays. One over the cache's ceiling is known
/// not to be stored before the fetch refuses it.
#[tokio::test]
async fn a_failed_body_leaves_the_older_answer() {
    let huge = "x".repeat(MAX_BODY + 1);
    let short = raw(&format!("{FRESH}\r\nContent-Length: 100"), "new");
    let cut = raw(
        &format!("{FRESH}\r\nTransfer-Encoding: chunked"),
        "64\r\nnew",
    );
    for (name, newer, outdates) in [
        ("short", short, false),
        ("cut off in a chunk", cut, false),
        ("over both limits", answer(FRESH, &huge), true),
        ("over both limits, chunked", chunked(FRESH, &huge), true),
    ] {
        let setup = Setup::stored(vec![answer(STALE, "old"), newer]).await;
        let request = setup.get(CacheMode::Default).build();
        let result = setup.fetcher.fetch(request).await;
        assert!(
            matches!(result, FetchResult::Error(_)),
            "{name}: {result:?}"
        );
        assert_eq!(setup.has_old().await, !outdates, "{name}");
    }
}

/// A caller that gives up on a body that could be stored leaves the older answer.
#[tokio::test]
async fn a_body_given_up_leaves_the_older_answer() {
    // Longer than what is read ahead of the caller.
    let large = "x".repeat(MAX_ENTRY - 1024);
    for (newer, outdates) in [(FRESH, false), (NO_STORE, true)] {
        let mut cut = answer(newer, &large);
        cut.truncate(cut.len() - 100);
        let setup = Setup::new(vec![answer(STALE, "old"), cut], Duration::ZERO).await;
        setup.fetch(setup.get(CacheMode::Default)).await;
        let request = setup.get(CacheMode::Default).with_streaming(true).build();
        let result = setup.fetcher.fetch(request).await;
        assert!(matches!(result, FetchResult::Stream { .. }), "{newer}");
        drop(result);
        assert_eq!(setup.has_old().await, !outdates, "{newer}");
    }
}

/// Requests that share a fetch all get the newer answer, and the older one is gone for the next.
#[tokio::test]
async fn an_unstored_answer_to_a_shared_fetch_drops_the_older_one() {
    let answers = vec![answer(STALE, "old"), answer(NO_STORE, "new")];
    let setup = Setup::new(answers, Duration::from_millis(100)).await;
    setup.fetch(setup.get(CacheMode::Default)).await;
    let get = || setup.fetch(setup.get(CacheMode::Default));
    let new = ("new".to_string(), false);
    let (a, b, c) = tokio::join!(get(), get(), get());
    assert_eq!((&a, &b, &c), (&new, &new, &new));
    assert_eq!(setup.hits(), 2);
    assert!(!setup.has_old().await);
}

/// A body that only ends because the connection does may have been cut off, so it is not stored,
/// decoded or not, and not for going back either. One whose end is marked is, and so is a response
/// without a body.
#[tokio::test]
async fn a_body_that_ends_with_the_connection_is_not_stored() {
    let http10 = String::from_utf8(raw(FRESH, "half a pa")).unwrap();
    let http10 = http10.replacen("HTTP/1.1", "HTTP/1.0", 1).into_bytes();
    // `new`, gzipped.
    let gzip = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xcb, 0x4b, 0x2d, 0x07, 0x00,
        0x45, 0x44, 0xe3, 0x6b, 0x03, 0x00, 0x00, 0x00,
    ];
    let mut coded = raw(&format!("{FRESH}\r\nContent-Encoding: gzip"), "");
    coded.extend(gzip);
    let mut coded_length = raw(
        &format!(
            "{FRESH}\r\nContent-Encoding: gzip\r\nContent-Length: {}",
            gzip.len()
        ),
        "",
    );
    coded_length.extend(gzip);
    let bare = "200 OK";
    for (name, response, stored) in [
        ("HTTP/1.1", raw(FRESH, "half a pa"), false),
        ("HTTP/1.0", http10, false),
        ("empty", raw(FRESH, ""), false),
        ("coded", coded, false),
        ("a page for going back", raw(bare, "half a pa"), false),
        ("coded, with a length", coded_length, true),
        ("a length", answer(FRESH, "page"), true),
        (
            "a page for going back, with a length",
            answer(bare, "page"),
            true,
        ),
        ("chunked", chunked(FRESH, "page"), true),
        (
            "no content",
            raw("204 No Content\r\nCache-Control: max-age=600", ""),
            true,
        ),
    ] {
        let setup = Setup::new(vec![response], Duration::ZERO).await;
        let get = |mode| {
            let request = setup.get(mode);
            setup.fetch(request.with_destination(RequestDestination::Document))
        };
        let (first, _) = get(CacheMode::Default).await;
        assert_eq!(setup.cache.len(), usize::from(stored), "{name}");
        let expected = if stored {
            (first, true)
        } else {
            ("last".to_string(), false)
        };
        assert_eq!(get(CacheMode::ForceCache).await, expected, "{name}");
    }

    // Nobody reads the body of a redirect.
    let to = "301 Moved Permanently\r\nCache-Control: max-age=600\r\nLocation: /to";
    let answers = vec![raw(to, "moved"), raw(FRESH, "half a pa")];
    let setup = Setup::new(answers, Duration::ZERO).await;
    setup.fetch(setup.get(CacheMode::Default)).await;
    assert_eq!(setup.cache.len(), 1);
    let again = setup.fetch(setup.get(CacheMode::Default)).await;
    assert_eq!((again.0.as_str(), setup.hits()), ("last", 3));
}
