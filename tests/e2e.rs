//! End-to-end tests driving the crate through its public API only, as a downstream consumer
//! would: `use gosub_sonar::…`, an externally implemented [`FetcherContext`], and the
//! `test-support` mock server. Requires `--features test-support`.

use gosub_sonar::net::test_support::{
    CacheRouteOptions, CorsRouteOptions, RecordingObserver, RouteConfig, TestServer,
    TestServerHandle,
};
use gosub_sonar::{
    simple_get, AuthChallenge, AuthScheme, AuthTarget, BlockReason, CacheEntry, CacheKey,
    CacheMode, CorsError, CorsPreflightCache, CredentialStore, Credentials, FetchRequest,
    FetchResult, Fetcher, FetcherConfig, FetcherContext, HttpCache, InMemoryCredentialStore,
    InMemoryHttpCache, InMemoryPreflightCache, Initiator, NetError, NetObserver, NullContext,
    NullEmitter, PreflightAllows, PreflightKey, ProtectionSpace, ProxyConfig, ProxyRule,
    RequestBody, RequestCredentials, RequestDestination, RequestId, RequestMode, RequestReference,
    ResourceKind, ResponseTainting, SharedBody, DEFAULT_USER_AGENT, MAX_AUTH_ATTEMPTS,
};
use http::{header, Method};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;
use url::Url;

fn spawn_fetcher(ctx: Arc<dyn FetcherContext>) -> (Arc<Fetcher>, CancellationToken) {
    let fetcher = Arc::new(Fetcher::new(FetcherConfig::default(), ctx).unwrap());
    let shutdown = CancellationToken::new();
    let (f, c) = (fetcher.clone(), shutdown.clone());
    tokio::spawn(f.run(c));
    (fetcher, shutdown)
}

#[tokio::test]
async fn buffered_get_roundtrip() {
    let srv = TestServer::new()
        .route("/ok", RouteConfig::ok(b"hello"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, srv.url("/ok")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, body } => {
            assert_eq!(meta.status, 200);
            assert_eq!(&body[..], b"hello");
        }
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

#[tokio::test]
async fn streaming_get_roundtrip() {
    let srv = TestServer::new()
        .route("/ok", RouteConfig::ok(b"streamed hello"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, srv.url("/ok"))
        .with_streaming(true)
        .build();
    match fetcher.fetch(req).await {
        FetchResult::Stream {
            meta,
            peek_buf,
            shared,
        } => {
            assert_eq!(meta.status, 200);
            let mut reader = SharedBody::combined_reader(peek_buf, shared);
            let mut body = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut body)
                .await
                .unwrap();
            assert_eq!(&body[..], b"streamed hello");
        }
        other => panic!("expected Stream, got {other:?}"),
    }
    shutdown.cancel();
}

#[tokio::test]
async fn post_body_is_echoed() {
    let srv = TestServer::new()
        .route("/echo", RouteConfig::echo_body())
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::POST, srv.url("/echo"))
        .with_body(RequestBody::text("integration payload"))
        .build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, body } => {
            assert_eq!(meta.status, 200);
            assert_eq!(&body[..], b"integration payload");
        }
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

#[tokio::test]
async fn simple_get_roundtrip() {
    let srv = TestServer::new()
        .route("/ok", RouteConfig::ok(b"simple"))
        .start()
        .await;
    let bytes = simple_get(&srv.url("/ok")).await.unwrap();
    assert_eq!(&bytes[..], b"simple");
}

/// A `Content-Encoding` of thousands of codings comes through as it was, through the fetcher
/// and the simple API; decoding it nested a decoder per coding and overflowed the stack.
#[tokio::test]
async fn a_body_with_thousands_of_codings_is_passed_on_undecoded() {
    let codings = vec!["gzip"; 10_000].join(",");
    let srv = TestServer::new()
        .route(
            "/coded",
            RouteConfig::OkWithHeaders(
                vec![("content-encoding".into(), codings.clone())],
                b"not gzip".to_vec(),
            ),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, srv.url("/coded")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, body } => {
            assert_eq!(&body[..], b"not gzip");
            assert_eq!(
                meta.headers.get("content-encoding").unwrap(),
                codings.as_str()
            );
        }
        other => panic!("expected Buffered, got {other:?}"),
    }
    let bytes = simple_get(&srv.url("/coded")).await.unwrap();
    assert_eq!(&bytes[..], b"not gzip");
    shutdown.cancel();
}

/// Implements only the required methods plus a cookie jar.
struct CookieContext;

impl FetcherContext for CookieContext {
    fn observer_for(
        &self,
        _reference: RequestReference,
        _req_id: RequestId,
        _kind: ResourceKind,
        _initiator: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        Arc::new(NullEmitter)
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
    fn cookies_for(&self, _: RequestReference, _url: &Url) -> Option<String> {
        Some("session=e2e".into())
    }
}

#[tokio::test]
async fn external_context_supplies_cookies() {
    let srv = TestServer::new()
        .route("/cookie", RouteConfig::echo_cookie_header())
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(CookieContext));

    let req = FetchRequest::builder(Method::GET, srv.url("/cookie")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b"session=e2e"),
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

/// The destination and mode set on a request must reach the server as `Sec-Fetch-*` headers
/// when going through the full scheduler.
#[tokio::test]
async fn fetch_metadata_reaches_the_server() {
    let srv = TestServer::new()
        .route("/dest", RouteConfig::echo_request_header("sec-fetch-dest"))
        .route("/mode", RouteConfig::echo_request_header("sec-fetch-mode"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    for (path, expected) in [("/dest", "script"), ("/mode", "cors")] {
        let req = FetchRequest::builder(Method::GET, srv.url(path))
            .with_destination(RequestDestination::Script)
            .with_mode(RequestMode::Cors)
            .build();
        match fetcher.fetch(req).await {
            FetchResult::Buffered { body, .. } => {
                assert_eq!(String::from_utf8_lossy(&body), expected, "{path}")
            }
            other => panic!("expected Buffered, got {other:?}"),
        }
    }
    shutdown.cancel();
}

/// Without an explicit override, requests must identify themselves as `gosub-sonar/<version>`.
#[tokio::test]
async fn default_user_agent_reaches_the_server() {
    let srv = TestServer::new()
        .route("/ua", RouteConfig::echo_request_header("user-agent"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, srv.url("/ua")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { body, .. } => {
            assert_eq!(String::from_utf8_lossy(&body), DEFAULT_USER_AGENT)
        }
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

/// A context that blocks everything.
struct BlockAllContext;

impl FetcherContext for BlockAllContext {
    fn observer_for(
        &self,
        _reference: RequestReference,
        _req_id: RequestId,
        _kind: ResourceKind,
        _initiator: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        Arc::new(NullEmitter)
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
    fn is_url_allowed(&self, _url: &Url) -> bool {
        false
    }
}

#[tokio::test]
async fn external_context_can_block_urls() {
    let srv = TestServer::new()
        .route("/ok", RouteConfig::ok(b"unreachable"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(BlockAllContext));

    let req = FetchRequest::builder(Method::GET, srv.url("/ok")).build();
    let res = fetcher.fetch(req).await;
    assert!(res.is_error(), "blocked URL must not fetch, got {res:?}");
    assert_eq!(
        srv.hit_count("/ok"),
        0,
        "the request must never reach the server"
    );
    shutdown.cancel();
}

/// Unwrap a blocked result down to its [`CorsError`], panicking with context otherwise.
fn cors_block_reason(res: FetchResult) -> CorsError {
    match res {
        FetchResult::Error(NetError::Blocked {
            reason: BlockReason::Cors(err),
            ..
        }) => err,
        other => panic!("expected a CORS block, got {other:?}"),
    }
}

/// A cross-origin CORS request against a server that never grants anything must be refused,
/// and the target must still have been contacted exactly once (the CORS check inspects the
/// response — it is not a client-side guess).
#[tokio::test]
async fn cors_without_allow_origin_is_blocked() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route("/data", RouteConfig::ok(b"secret"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, away.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .build();
    assert_eq!(
        cors_block_reason(fetcher.fetch(req).await),
        CorsError::MissingAllowOrigin
    );
    assert_eq!(away.hit_count("/data"), 1);
    shutdown.cancel();
}

/// `Access-Control-Allow-Origin: *` admits a credential-less request; the response comes back
/// cors-tainted, with the readable-header view filtered down to the safelist + exposed names.
#[tokio::test]
async fn cors_wildcard_admits_credentialless_request() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route(
            "/data",
            RouteConfig::cors(CorsRouteOptions {
                expose_headers: Some("X-Request-Id".into()),
                extra_headers: vec![
                    ("X-Request-Id".to_string(), "42".to_string()),
                    ("X-Secret".to_string(), "s".to_string()),
                ],
                ..Default::default()
            }),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, away.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .with_credentials(RequestCredentials::Omit)
        .build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, body } => {
            assert_eq!(&body[..], b"cors ok");
            assert_eq!(meta.tainting, ResponseTainting::Cors);
            let readable = meta.readable_headers(false);
            assert!(readable.get("x-request-id").is_some(), "exposed header");
            assert!(readable.get("x-secret").is_none(), "unexposed header");
            // The full map is untouched — filtering is the embedder's call.
            assert!(meta.headers.get("x-secret").is_some());
        }
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

/// The same wildcard grant must NOT admit a credentialed request (the spec requires an exact
/// origin echo plus `Access-Control-Allow-Credentials: true` for those).
#[tokio::test]
async fn cors_wildcard_rejects_credentialed_request() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route("/data", RouteConfig::cors(CorsRouteOptions::default()))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    // RequestCredentials::Include is the default.
    let req = FetchRequest::builder(Method::GET, away.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .build();
    assert_eq!(
        cors_block_reason(fetcher.fetch(req).await),
        CorsError::WildcardWithCredentials
    );
    shutdown.cancel();
}

/// A credentialed request is admitted when the server echoes the exact origin and opts in
/// with `Access-Control-Allow-Credentials: true`.
#[tokio::test]
async fn cors_exact_origin_admits_credentialed_request() {
    let home = TestServer::new().start().await;
    let origin = home.base_url().origin().ascii_serialization();
    let away = TestServer::new()
        .route(
            "/data",
            RouteConfig::cors(CorsRouteOptions {
                allow_origin: origin,
                allow_credentials: true,
                ..Default::default()
            }),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, away.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, .. } => assert_eq!(meta.tainting, ResponseTainting::Cors),
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

/// A non-safelisted method triggers exactly one `OPTIONS` preflight; the grant is cached for
/// `Access-Control-Max-Age`, so a second request goes straight through.
#[tokio::test]
async fn preflight_runs_once_then_is_cached() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route(
            "/data",
            RouteConfig::cors(CorsRouteOptions {
                allow_methods: Some("PUT".into()),
                max_age: Some(600),
                ..Default::default()
            }),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    for _ in 0..2 {
        let req = FetchRequest::builder(Method::PUT, away.url("/data"))
            .with_origin(home.base_url().origin())
            .with_mode(RequestMode::Cors)
            .with_credentials(RequestCredentials::Omit)
            .with_body(RequestBody::text("payload"))
            .build();
        match fetcher.fetch(req).await {
            FetchResult::Buffered { .. } => {}
            other => panic!("expected Buffered, got {other:?}"),
        }
    }
    assert_eq!(
        away.hit_count("OPTIONS /data"),
        1,
        "second request must be served from the preflight cache"
    );
    assert_eq!(away.hit_count("/data"), 2);
    shutdown.cancel();
}

/// The default preflight cache, keeping a copy of the last grant it was given.
#[derive(Default)]
struct RecordingPreflightCache {
    inner: InMemoryPreflightCache,
    last: Mutex<Option<PreflightAllows>>,
}

impl CorsPreflightCache for RecordingPreflightCache {
    fn get(&self, key: &PreflightKey, now: time::OffsetDateTime) -> Option<PreflightAllows> {
        self.inner.get(key, now)
    }

    fn put(&self, key: PreflightKey, allows: PreflightAllows, now: time::OffsetDateTime) {
        *self.last.lock().unwrap() = Some(allows.clone());
        self.inner.put(key, allows, now);
    }

    fn clear(&self, key: &PreflightKey) {
        self.inner.clear(key);
    }
}

/// Fetch §4.8 step 7 checks a request against every name the server listed. What is cached of a
/// long list is bounded (§4.9 lets a cache drop entries early), and has the names the request
/// asked for, so the same request again needs no second preflight, unless those are too long too.
#[tokio::test]
async fn a_cached_grant_keeps_a_bounded_part_of_a_long_list() {
    const MAX_LIST_BYTES: usize = 8 * 1024;
    let names =
        |prefix: &str| -> Vec<String> { (0..20_000).map(|i| format!("{prefix}{i}")).collect() };
    let huge = format!("a{}", "b".repeat(100_000));
    let many_asked: Vec<String> = (0..60)
        .map(|i| format!("x-{i:02}{}", "n".repeat(300)))
        .collect();
    let strings = |names: &[&str]| -> Vec<String> { names.iter().map(|n| n.to_string()).collect() };
    let with = |mut names: Vec<String>, last: &str| {
        names.push(last.to_string());
        names
    };

    // (case, method, asked header names, listed methods, listed header names, preflights for
    // the request sent twice)
    let cases = [
        (
            "many header names",
            Method::GET,
            strings(&["x-z"]),
            vec![],
            with(names("a"), "x-z"),
            1,
        ),
        (
            "one huge header name",
            Method::GET,
            strings(&["x-z"]),
            vec![],
            with(vec![huge], "x-z"),
            1,
        ),
        (
            "many methods",
            Method::PUT,
            vec![],
            with(names("A"), "PUT"),
            vec![],
            1,
        ),
        (
            "a wildcard among many header names",
            Method::GET,
            strings(&["x-z"]),
            vec![],
            with(names("a"), "*"),
            1,
        ),
        (
            "many names asked for",
            Method::GET,
            many_asked.clone(),
            vec![],
            many_asked,
            2,
        ),
    ];
    for (case, method, asked, listed_methods, listed_headers, preflights) in cases {
        let home = TestServer::new().start().await;
        let away = TestServer::new()
            .route(
                "/data",
                RouteConfig::cors(CorsRouteOptions {
                    allow_methods: Some(listed_methods.join(",")),
                    allow_headers: Some(listed_headers.join(",")),
                    max_age: Some(600),
                    ..Default::default()
                }),
            )
            .start()
            .await;
        let cache = Arc::new(RecordingPreflightCache::default());
        let cfg = FetcherConfig {
            cors_preflight_cache: Some(cache.clone()),
            ..FetcherConfig::default()
        };
        let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));

        for _ in 0..2 {
            let mut headers = http::HeaderMap::new();
            for name in &asked {
                let name = http::HeaderName::from_bytes(name.as_bytes()).unwrap();
                headers.insert(name, "1".parse().unwrap());
            }
            let req = FetchRequest::builder(method.clone(), away.url("/data"))
                .with_origin(home.base_url().origin())
                .with_mode(RequestMode::Cors)
                .with_credentials(RequestCredentials::Omit)
                .with_headers(headers)
                .build();
            let result = fetcher.fetch(req).await;
            assert!(!result.is_error(), "{case}: {result:?}");
        }
        shutdown.cancel();
        assert_eq!(away.hit_count("OPTIONS /data"), preflights, "{case}");

        let grant = cache.last.lock().unwrap().take().unwrap();
        // Judged with credentials, where a wildcard does not count.
        let kept_methods = listed_methods.iter().filter(|m| {
            let method = Method::from_bytes(m.as_bytes()).unwrap();
            grant.permits(&method, &[], true).is_ok()
        });
        let kept_headers = listed_headers.iter().filter(|name| {
            let name = std::slice::from_ref(*name);
            grant.permits(&Method::GET, name, true).is_ok()
        });
        for kept in [kept_methods.collect::<Vec<_>>(), kept_headers.collect()] {
            let bytes: usize = kept.iter().map(|name| name.len()).sum();
            assert!(bytes <= MAX_LIST_BYTES, "{case}: {bytes} bytes kept");
        }
    }
}

/// The test server reads a whole request before it answers: closing with a part unread resets the
/// connection, and on some platforms the client then loses the response.
#[tokio::test]
async fn the_test_server_reads_the_whole_request() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = TestServer::new()
        .route("/", RouteConfig::ok(b"hello"))
        .start()
        .await;
    for (head, body) in [
        (20_000, 0),
        (250, 7),
        (1000, 100),
        (4000, 1000),
        (200, 50_000),
    ] {
        let request = format!("POST / HTTP/1.1\r\ncontent-length: {body}\r\nx-pad: \r\n\r\n");
        let pad = "n".repeat(head - request.len());
        let request = request.replace("x-pad: ", &format!("x-pad: {pad}")) + &"b".repeat(body);
        let mut stream = tokio::net::TcpStream::connect(server.socket_addr())
            .await
            .unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        let read = stream.read_to_string(&mut response).await;
        assert!(read.is_ok(), "head {head}, body {body}: {read:?}");
        assert!(response.ends_with("hello"), "head {head}, body {body}");
    }
}

/// The echo route answers with the bytes `Content-Length` declares, whatever else was sent.
#[tokio::test]
async fn the_echo_route_echoes_the_declared_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = TestServer::new()
        .route("/", RouteConfig::echo_body())
        .start()
        .await;
    let too_long = format!("content-length: {}\r\n", usize::MAX);
    for (header, echoed) in [
        ("content-length: 10\r\n", "0123456789"),
        ("content-length: 3\r\n", "012"),
        ("", ""),
        (too_long.as_str(), "0123456789"),
    ] {
        let mut stream = tokio::net::TcpStream::connect(server.socket_addr())
            .await
            .unwrap();
        let request = format!("POST / HTTP/1.1\r\n{header}\r\n0123456789");
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let body = response.split_once("\r\n\r\n").unwrap().1;
        assert_eq!(body, echoed, "{header}");
    }
}

/// A grant covers every header the server listed, not only those of the request it was made for:
/// a request with another listed header uses it.
#[tokio::test]
async fn a_cached_grant_covers_the_other_listed_headers() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route(
            "/data",
            RouteConfig::cors(CorsRouteOptions {
                allow_headers: Some("x-one, x-two".into()),
                max_age: Some(600),
                ..Default::default()
            }),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    for name in ["x-one", "x-two", "x-one"] {
        let mut headers = http::HeaderMap::new();
        headers.insert(name, "1".parse().unwrap());
        let req = FetchRequest::builder(Method::GET, away.url("/data"))
            .with_origin(home.base_url().origin())
            .with_mode(RequestMode::Cors)
            .with_credentials(RequestCredentials::Omit)
            .with_headers(headers)
            .build();
        let result = fetcher.fetch(req).await;
        assert!(!result.is_error(), "{name}: {result:?}");
    }
    assert_eq!(away.hit_count("OPTIONS /data"), 1);
    shutdown.cancel();
}

/// A context whose references use the jar this names.
struct JarContext(fn(RequestReference) -> String);

impl FetcherContext for JarContext {
    fn observer_for(
        &self,
        _reference: RequestReference,
        _req_id: RequestId,
        _kind: ResourceKind,
        _initiator: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        Arc::new(NullEmitter)
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
    fn cookie_jar_key(&self, reference: RequestReference) -> String {
        (self.0)(reference)
    }
}

/// A server tells from a missing preflight that it was asked before, so a jar does not use
/// another jar's grant, with credentials or without. Within a jar the grant is shared, whatever
/// the value of `Authorization`.
#[tokio::test]
async fn each_jar_asks_for_its_own_preflight() {
    let by_reference: fn(RequestReference) -> String = |reference| reference.to_string();
    let one_jar: fn(RequestReference) -> String = |_| "jar".to_string();
    let home = TestServer::new().start().await;
    for credentials in [RequestCredentials::Omit, RequestCredentials::Include] {
        for (jar_of, preflights) in [(by_reference, 2), (one_jar, 1)] {
            let away = TestServer::new()
                .route(
                    "/data",
                    RouteConfig::cors(CorsRouteOptions {
                        allow_origin: home.base_url().origin().ascii_serialization(),
                        allow_methods: Some("PUT".into()),
                        allow_headers: Some("authorization".into()),
                        allow_credentials: true,
                        max_age: Some(600),
                        ..Default::default()
                    }),
                )
                .start()
                .await;
            let (fetcher, shutdown) = spawn_fetcher(Arc::new(JarContext(jar_of)));
            for (tab, token) in [
                (1, "Bearer a"),
                (2, "Bearer a"),
                (1, "Bearer b"),
                (2, "Bearer b"),
            ] {
                let mut headers = http::HeaderMap::new();
                headers.insert(header::AUTHORIZATION, token.parse().unwrap());
                let mut req = FetchRequest::builder(Method::PUT, away.url("/data"))
                    .with_origin(home.base_url().origin())
                    .with_mode(RequestMode::Cors)
                    .with_credentials(credentials)
                    .with_headers(headers)
                    .build();
                req.reference = RequestReference::Tagged(tab);
                let result = fetcher.fetch(req).await;
                assert!(!result.is_error(), "{credentials:?}: {result:?}");
            }
            shutdown.cancel();
            assert_eq!(away.hit_count("/data"), 4);
            assert_eq!(
                away.hit_count("OPTIONS /data"),
                preflights,
                "{credentials:?}"
            );
        }
    }
}

/// A grant made with credentials covers the requests without them of the same jar only.
#[tokio::test]
async fn a_credentialed_grant_stays_in_its_jar() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route(
            "/data",
            RouteConfig::cors(CorsRouteOptions {
                allow_origin: home.base_url().origin().ascii_serialization(),
                allow_methods: Some("PUT".into()),
                allow_credentials: true,
                max_age: Some(600),
                ..Default::default()
            }),
        )
        .start()
        .await;
    let context = JarContext(|reference| reference.to_string());
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(context));
    for (step, (tab, credentials, preflights)) in [
        (1, RequestCredentials::Include, 1),
        (2, RequestCredentials::Omit, 2),
        (1, RequestCredentials::Omit, 2),
        (2, RequestCredentials::Include, 3),
    ]
    .into_iter()
    .enumerate()
    {
        let mut req = FetchRequest::builder(Method::PUT, away.url("/data"))
            .with_origin(home.base_url().origin())
            .with_mode(RequestMode::Cors)
            .with_credentials(credentials)
            .build();
        req.reference = RequestReference::Tagged(tab);
        let result = fetcher.fetch(req).await;
        assert!(!result.is_error(), "step {step}: {result:?}");
        assert_eq!(away.hit_count("OPTIONS /data"), preflights, "step {step}");
    }
    shutdown.cancel();
}

/// A page picks its URLs, and often what its jar is called, so a grant is not cached for one over
/// 8 KiB: the server is asked every time. A fragment is never sent and does not count.
#[tokio::test]
async fn a_grant_for_a_long_url_or_jar_is_not_cached() {
    let short: fn(RequestReference) -> String = |_| "jar".to_string();
    let long: fn(RequestReference) -> String = |_| "j".repeat(8 * 1024 + 1);
    let home = TestServer::new().start().await;
    for (case, jar_of, query, fragment, preflights) in [
        ("short", short, 100, 0, 1),
        ("long url", short, 8 * 1024, 0, 2),
        ("long fragment", short, 100, 8 * 1024, 1),
        ("long jar", long, 100, 0, 2),
    ] {
        let away = TestServer::new()
            .route(
                "/data",
                RouteConfig::cors(CorsRouteOptions {
                    allow_methods: Some("PUT".into()),
                    max_age: Some(600),
                    ..Default::default()
                }),
            )
            .start()
            .await;
        let (fetcher, shutdown) = spawn_fetcher(Arc::new(JarContext(jar_of)));
        let mut url = away.url("/data");
        url.set_query(Some(&"q".repeat(query)));
        url.set_fragment(Some(&"f".repeat(fragment)));
        for _ in 0..2 {
            let req = FetchRequest::builder(Method::PUT, url.clone())
                .with_origin(home.base_url().origin())
                .with_mode(RequestMode::Cors)
                .with_credentials(RequestCredentials::Omit)
                .build();
            let result = fetcher.fetch(req).await;
            assert!(!result.is_error(), "{case}: {result:?}");
        }
        shutdown.cancel();
        assert_eq!(away.hit_count("OPTIONS /data"), preflights, "{case}");
    }
}

/// A cache of the host's own may hold a grant for a longer URL than sonar stores. It is used, and
/// cleared like any other when the request that relied on it fails.
#[tokio::test]
async fn a_grant_the_host_stored_for_a_long_url_is_cleared() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route(
            "/ok",
            RouteConfig::cors(CorsRouteOptions {
                allow_methods: Some("PUT".into()),
                max_age: Some(600),
                ..Default::default()
            }),
        )
        .route("/refused", RouteConfig::ok(b"no CORS headers"))
        .start()
        .await;
    let cache = Arc::new(RecordingPreflightCache::default());
    let cfg = FetcherConfig {
        cors_preflight_cache: Some(cache.clone()),
        ..FetcherConfig::default()
    };
    let context = JarContext(|reference| reference.to_string());
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(context)).unwrap());
    let shutdown = CancellationToken::new();
    tokio::spawn(fetcher.clone().run(shutdown.clone()));
    let put = |url: Url| {
        FetchRequest::builder(Method::PUT, url)
            .with_origin(home.base_url().origin())
            .with_mode(RequestMode::Cors)
            .with_credentials(RequestCredentials::Omit)
            .build()
    };
    assert!(!fetcher.fetch(put(away.url("/ok"))).await.is_error());
    let grant = cache.last.lock().unwrap().take().unwrap();

    let mut url = away.url("/refused");
    url.set_query(Some(&"q".repeat(9000)));
    let request = put(url.clone());
    let origin = home.base_url().origin().ascii_serialization();
    let key = |jar: &str| PreflightKey::new(&origin, &url, false).in_partition(jar);
    let own = key(&request.reference.to_string());
    let now = time::OffsetDateTime::now_utc();
    cache.put(own.clone(), grant.clone(), now);
    cache.put(key("another"), grant, now);

    assert!(fetcher.fetch(request).await.is_error());
    shutdown.cancel();
    assert_eq!(away.hit_count("OPTIONS /refused"), 0);
    assert_eq!(away.hit_count("/refused"), 1);
    assert!(cache.get(&own, now).is_none());
    assert!(cache.get(&key("another"), now).is_some());
}

/// The `Cache-Control` and `Pragma` a cache mode adds are not the caller's headers: a simple
/// cors-mode `GET` with `reload` goes out without a preflight, as in Fetch, where they are added
/// after the CORS decision.
#[tokio::test]
async fn a_cache_mode_does_not_cost_a_preflight() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route("/data", RouteConfig::cors(CorsRouteOptions::default()))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    for mode in [CacheMode::Reload, CacheMode::NoStore, CacheMode::NoCache] {
        let req = FetchRequest::builder(Method::GET, away.url("/data"))
            .with_origin(home.base_url().origin())
            .with_mode(RequestMode::Cors)
            .with_credentials(RequestCredentials::Omit)
            .with_cache_mode(mode)
            .build();
        match fetcher.fetch(req).await {
            FetchResult::Buffered { .. } => {}
            other => panic!("{mode:?}: expected Buffered, got {other:?}"),
        }
    }
    assert_eq!(away.hit_count("OPTIONS /data"), 0);
    assert_eq!(away.hit_count("/data"), 3);
    shutdown.cancel();
}

/// Fetch §2.2.2: safelisted headers totalling more than 1024 bytes need a preflight like any
/// other. Nine `Accept` values of 128 bytes each go to a cross-origin server only after it was
/// asked; the server here grants nothing, so the request itself never goes out.
#[tokio::test]
async fn oversized_safelisted_headers_are_preflighted() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route("/data", RouteConfig::cors(CorsRouteOptions::default()))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let mut headers = http::HeaderMap::new();
    for _ in 0..9 {
        headers.append("accept", "a".repeat(128).parse().unwrap());
    }
    let req = FetchRequest::builder(Method::GET, away.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .with_credentials(RequestCredentials::Omit)
        .with_headers(headers)
        .build();
    let result = fetcher.fetch(req).await;
    assert!(result.is_error(), "{result:?}");
    assert_eq!(away.hit_count("OPTIONS /data"), 1);
    assert_eq!(away.hit_count("/data"), 0);
    shutdown.cancel();
}

/// Fetch §4.4, main fetch: "If corsWithPreflightResponse is a network error, then clear cache
/// entries using request." A server grants `PUT` for ten minutes, then fails the actual request
/// its CORS check; the next `PUT` asks it again instead of trusting the cached grant.
#[tokio::test]
async fn a_failed_request_drops_its_preflight_grant() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let home = TestServer::new().start().await;
    let origin = home.base_url().origin().ascii_serialization();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let preflights = Arc::new(AtomicUsize::new(0));
    let seen = preflights.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let response = if buf[..n].starts_with(b"OPTIONS ") {
                seen.fetch_add(1, Ordering::SeqCst);
                format!(
                    "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: {origin}\r\n\
                     Access-Control-Allow-Methods: PUT\r\nAccess-Control-Max-Age: 600\r\n\
                     Connection: close\r\n\r\n"
                )
            } else {
                // No Access-Control-Allow-Origin: the CORS check fails.
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
            };
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));
    let url = Url::parse(&format!("http://127.0.0.1:{port}/data")).unwrap();

    for _ in 0..2 {
        let req = FetchRequest::builder(Method::PUT, url.clone())
            .with_origin(home.base_url().origin())
            .with_mode(RequestMode::Cors)
            .with_credentials(RequestCredentials::Omit)
            .with_body(RequestBody::text("payload"))
            .build();
        let result = fetcher.fetch(req).await;
        assert!(result.is_error(), "{result:?}");
    }
    assert_eq!(preflights.load(Ordering::SeqCst), 2);
    shutdown.cancel();
}

/// Fetch §4.8 step 1: the preflight's referrer is the request's, so the `OPTIONS` carries the
/// same `Referer` as the request it asks about.
#[tokio::test]
async fn the_preflight_carries_the_referer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let home = TestServer::new().start().await;
    let origin = home.base_url().origin().ascii_serialization();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(bool, Option<String>)>();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let referer = head.lines().find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case("referer")
                    .then(|| value.trim().to_string())
            });
            let preflight = head.starts_with("OPTIONS ");
            let _ = tx.send((preflight, referer));
            let response = format!(
                "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: {origin}\r\n\
                 Access-Control-Allow-Methods: PUT\r\nContent-Length: 2\r\n\
                 Connection: close\r\n\r\nok"
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));
    let doc = home.url("/page");
    let req = FetchRequest::builder(
        Method::PUT,
        Url::parse(&format!("http://127.0.0.1:{port}/data")).unwrap(),
    )
    .with_origin(home.base_url().origin())
    .with_referrer(doc)
    .with_mode(RequestMode::Cors)
    .with_credentials(RequestCredentials::Omit)
    .with_body(RequestBody::text("payload"))
    .build();
    let result = fetcher.fetch(req).await;
    assert!(!result.is_error(), "{result:?}");

    let (preflight, preflight_referer) = rx.recv().await.unwrap();
    let (actual, actual_referer) = rx.recv().await.unwrap();
    assert!(preflight && !actual);
    assert!(actual_referer.is_some());
    assert_eq!(preflight_referer, actual_referer);
    shutdown.cancel();
}

/// Fetch, CORS-preflight cache: a grant made with credentials also covers the same request
/// without them, so it is not asked again. Judged by the credentialed rules, though: there a
/// `*` method is a literal, so a credentialed grant that listed `*` (made for a GET with a
/// custom header) does not cover an uncredentialed DELETE.
#[tokio::test]
async fn a_credentialed_grant_covers_the_request_without_credentials() {
    let home = TestServer::new().start().await;
    let origin = home.base_url().origin().ascii_serialization();
    let away = TestServer::new()
        .route(
            "/put",
            RouteConfig::cors(CorsRouteOptions {
                allow_origin: origin.clone(),
                allow_methods: Some("PUT".into()),
                allow_credentials: true,
                max_age: Some(600),
                ..Default::default()
            }),
        )
        .route(
            "/any",
            RouteConfig::cors(CorsRouteOptions {
                allow_origin: origin,
                allow_methods: Some("*".into()),
                allow_headers: Some("x-custom".into()),
                allow_credentials: true,
                max_age: Some(600),
                ..Default::default()
            }),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));
    let request = |method: Method, path: &str, credentials| {
        FetchRequest::builder(method, away.url(path))
            .with_origin(home.base_url().origin())
            .with_mode(RequestMode::Cors)
            .with_credentials(credentials)
            .with_body(RequestBody::text("payload"))
            .build()
    };

    assert!(!fetcher
        .fetch(request(Method::PUT, "/put", RequestCredentials::Include))
        .await
        .is_error());
    assert!(!fetcher
        .fetch(request(Method::PUT, "/put", RequestCredentials::Omit))
        .await
        .is_error());
    assert_eq!(
        away.hit_count("OPTIONS /put"),
        1,
        "the credentialed grant was used"
    );

    // A credentialed GET with a custom header is granted and cached, listing `*` as a method.
    let mut custom = http::HeaderMap::new();
    custom.insert("x-custom", "1".parse().unwrap());
    let get = FetchRequest::builder(Method::GET, away.url("/any"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .with_credentials(RequestCredentials::Include)
        .with_headers(custom.clone())
        .build();
    assert!(!fetcher.fetch(get).await.is_error());
    assert_eq!(away.hit_count("OPTIONS /any"), 1);
    // Under credentials that `*` is the method named `*`, so it granted no DELETE: an
    // uncredentialed DELETE asks for itself rather than reading it as a wildcard.
    let delete = FetchRequest::builder(Method::DELETE, away.url("/any"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .with_credentials(RequestCredentials::Omit)
        .with_headers(custom)
        .build();
    let _ = fetcher.fetch(delete).await;
    assert_eq!(
        away.hit_count("OPTIONS /any"),
        2,
        "asked again without credentials"
    );
    shutdown.cancel();
}

/// Hands the same recording observer to every request, so a test can assert on the events
/// the fetch stack emitted.
struct RecordingCtx(Arc<RecordingObserver>);

impl FetcherContext for RecordingCtx {
    fn observer_for(
        &self,
        _reference: RequestReference,
        _req_id: RequestId,
        _kind: ResourceKind,
        _initiator: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        self.0.clone()
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
}

/// The header set a request actually carried, as `name: value` lines read off the wire by the
/// mock server, lowercased and sorted.
async fn headers_on_the_wire(fetcher: &Arc<Fetcher>, req: FetchRequest) -> Vec<String> {
    let body = match fetcher.fetch(req).await {
        FetchResult::Buffered { body, .. } => body,
        other => panic!("expected Buffered, got {other:?}"),
    };
    let mut lines: Vec<String> = String::from_utf8_lossy(&body)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (name, value) = l.split_once(':').expect("header line");
            format!("{}: {}", name.trim().to_ascii_lowercase(), value.trim())
        })
        .collect();
    lines.sort();
    lines
}

/// The header set `NetEvent::RequestSent` reported for the last hop, in the same shape.
fn headers_reported(obs: &RecordingObserver) -> Vec<String> {
    let (_, _, headers) = obs
        .requests_sent()
        .pop()
        .expect("a request was reported sent");
    let mut lines: Vec<String> = headers
        .iter()
        .map(|(name, value)| format!("{}: {}", name.as_str(), value.to_str().unwrap()))
        .collect();
    lines.sort();
    lines
}

/// The point of the whole exercise: what an observer is told was sent is what was sent.
///
/// Every header this crate can write, it writes -- so nothing is left for the HTTP client to
/// default in after the report has been emitted. `host` is the documented exception, added by
/// the connection from the URL that is reported alongside the headers.
#[tokio::test]
async fn the_reported_headers_are_the_headers_on_the_wire() {
    let srv = TestServer::new()
        .default_route(RouteConfig::echo_request_headers())
        .start()
        .await;
    let obs = Arc::new(RecordingObserver::default());
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(RecordingCtx(obs.clone())));

    let req = FetchRequest::builder(Method::GET, srv.url("/headers"))
        .with_destination(RequestDestination::Document)
        .build();
    let on_the_wire = headers_on_the_wire(&fetcher, req).await;

    let mut expected = headers_reported(&obs);
    expected.push(format!("host: {}", srv.socket_addr()));
    expected.sort();

    assert_eq!(on_the_wire, expected);
    shutdown.cancel();
}

/// The same guarantee for a request with a body, where `content-length` is the header the
/// connection would otherwise have computed for itself, below anything that could report it.
#[tokio::test]
async fn a_body_s_content_length_is_reported_and_sent() {
    let srv = TestServer::new()
        .default_route(RouteConfig::echo_request_headers())
        .start()
        .await;
    let obs = Arc::new(RecordingObserver::default());
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(RecordingCtx(obs.clone())));

    let req = FetchRequest::builder(Method::POST, srv.url("/submit"))
        .with_body(RequestBody::json(r#"{"a":1}"#))
        .build();
    let on_the_wire = headers_on_the_wire(&fetcher, req).await;

    let reported = headers_reported(&obs);
    assert!(
        reported.iter().any(|l| l == "content-length: 7"),
        "the body's length is reported: {reported:?}"
    );

    let mut expected = reported;
    expected.push(format!("host: {}", srv.socket_addr()));
    expected.sort();

    assert_eq!(on_the_wire, expected);
    shutdown.cancel();
}

/// A proxy the embedder configured with credentials gets `Proxy-Authorization` from this crate
/// rather than from the HTTP client, so the header appears in the report -- and is byte-identical
/// to the one the client would have attached, because the mock server standing in for the proxy
/// is what the assertion reads it from.
#[tokio::test]
async fn a_configured_proxy_s_authorization_is_reported_and_sent() {
    // The mock server plays the proxy: a plain-http request through one is sent to the proxy in
    // absolute form, so every path lands on the default route.
    let proxy = TestServer::new()
        .default_route(RouteConfig::echo_request_headers())
        .start()
        .await;
    let addr = proxy.socket_addr();
    for rule in [
        ProxyRule::all(format!("http://{addr}")).with_basic_auth("alice", "hunter2"),
        ProxyRule::all(format!("http://alice:hunter2@{addr}")),
        ProxyRule::all(format!("http://alice:hunter2@{addr}")).bypassing("other.example:8080"),
    ] {
        reported_and_sent_through(rule).await;
    }
}

async fn reported_and_sent_through(rule: ProxyRule) {
    let obs = Arc::new(RecordingObserver::default());
    let cfg = FetcherConfig {
        proxy: ProxyConfig::Rules(vec![rule]),
        ..FetcherConfig::default()
    };
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(obs.clone()))).unwrap());
    let shutdown = CancellationToken::new();
    let (f, c) = (fetcher.clone(), shutdown.clone());
    tokio::spawn(f.run(c));

    let target = Url::parse("http://proxied.example/resource").unwrap();
    let req = FetchRequest::builder(Method::GET, target.clone()).build();
    let on_the_wire = headers_on_the_wire(&fetcher, req).await;

    let reported = headers_reported(&obs);
    assert!(
        // base64("alice:hunter2")
        reported
            .iter()
            .any(|l| l == "proxy-authorization: Basic YWxpY2U6aHVudGVyMg=="),
        "the proxy credentials are reported: {reported:?}"
    );

    let mut expected = reported;
    expected.push(format!("host: {}", target.host_str().unwrap()));
    expected.sort();

    assert_eq!(on_the_wire, expected);
    shutdown.cancel();
}

/// With two rules, the request goes through the first rule's proxy, and that proxy gets no
/// credentials when its rule has none: a later rule's belong to a different proxy (RFC 9110
/// §11.7.2). The mock server stands in for the first proxy and echoes what it received.
#[tokio::test]
async fn a_later_rule_s_proxy_credentials_are_not_sent_to_an_earlier_rule_s_proxy() {
    let proxy = TestServer::new()
        .default_route(RouteConfig::echo_request_headers())
        .start()
        .await;
    let cfg = FetcherConfig {
        proxy: ProxyConfig::Rules(vec![
            ProxyRule::all(format!("http://{}", proxy.socket_addr())),
            ProxyRule::all("http://second.invalid:8080").with_basic_auth("alice", "hunter2"),
        ]),
        ..FetcherConfig::default()
    };
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
    let shutdown = CancellationToken::new();
    let (f, c) = (fetcher.clone(), shutdown.clone());
    tokio::spawn(f.run(c));

    let req = FetchRequest::builder(
        Method::GET,
        Url::parse("http://proxied.example/resource").unwrap(),
    )
    .build();
    let on_the_wire = headers_on_the_wire(&fetcher, req).await;
    assert!(
        !on_the_wire
            .iter()
            .any(|l| l.starts_with("proxy-authorization:")),
        "the first proxy got another proxy's credentials: {on_the_wire:?}"
    );
    shutdown.cancel();
}

/// This crate decides whether a request carries `Proxy-Authorization`, the HTTP client decides
/// where it goes. They have to agree on what the bypass list exempts: a bypassed request reaches
/// the server itself and carries no credentials, any other reaches the proxy with them, and both
/// are reported as sent.
#[tokio::test]
async fn a_bypassed_host_is_reached_directly_and_gets_no_proxy_credentials() {
    let (origin, at_origin) = recording_server(|_| None).await;
    let (proxy, at_proxy) = recording_server(|_| None).await;
    let port = origin.port();
    let address = format!("http://127.0.0.1:{port}/");
    let name = format!("http://localhost:{port}/");
    let subdomain = format!("http://a.localhost:{port}/");

    // Bypass list, URLs it covers, and URLs it does not. Those go to the proxy, so nothing has
    // to answer there.
    let cases = [
        ("*".to_string(), vec![&address, &name], vec![]),
        (
            "127.0.0.1".to_string(),
            vec![&address],
            vec![format!("http://127.0.0.2:{port}/"), name.clone()],
        ),
        (
            "127.0.0.0/8".to_string(),
            vec![&address],
            vec![format!("http://126.255.255.255:{port}/"), name.clone()],
        ),
        (
            "localhost".to_string(),
            vec![&name, &subdomain],
            vec![format!("http://notlocalhost:{port}/"), address.clone()],
        ),
        (
            format!("127.0.0.1:{port}"),
            vec![&address],
            vec![
                format!("http://127.0.0.1:{}/", port ^ 1),
                format!("http://127.0.0.2:{port}/"),
                name.clone(),
            ],
        ),
        (
            format!("localhost:{port}"),
            vec![&name, &subdomain],
            vec![
                format!("http://localhost:{}/", port ^ 1),
                format!("http://notlocalhost:{port}/"),
                address.clone(),
            ],
        ),
    ];
    for (list, bypassed, proxied) in cases {
        let rule = through(proxy)
            .with_basic_auth("user", "pass")
            .bypassing(&list);
        for url in bypassed {
            let head = sent_through(&rule, url, &at_origin, &at_proxy).await;
            assert_eq!(
                header_in(&head, "proxy-authorization"),
                None,
                "{list}: {url}"
            );
        }
        for url in &proxied {
            let head = sent_through(&rule, url, &at_proxy, &at_origin).await;
            assert_eq!(
                header_in(&head, "proxy-authorization").as_deref(),
                Some(USER_PASS),
                "{list}: {url}"
            );
        }
    }
}

/// Fetch `url` under `rule` and return the head `expected` got, checked to hold the reported
/// headers. The request must not reach `other`.
async fn sent_through(
    rule: &ProxyRule,
    url: &str,
    expected: &Mutex<Vec<String>>,
    other: &Mutex<Vec<String>>,
) -> String {
    let what = format!("{:?}: {url}", rule.no_proxy);
    let obs = Arc::new(RecordingObserver::default());
    let cfg = FetcherConfig {
        proxy: ProxyConfig::Rules(vec![rule.clone()]),
        ..FetcherConfig::default()
    };
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(RecordingCtx(obs.clone()))).unwrap());
    let shutdown = CancellationToken::new();
    tokio::spawn(fetcher.clone().run(shutdown.clone()));

    let url = Url::parse(url).unwrap();
    let result = fetcher
        .fetch(FetchRequest::builder(Method::GET, url).build())
        .await;
    shutdown.cancel();
    assert!(!result.is_error(), "{what}: {result:?}");
    let strays = std::mem::take(&mut *other.lock().unwrap());
    assert!(strays.is_empty(), "{what}: went elsewhere: {strays:?}");
    let heads = std::mem::take(&mut *expected.lock().unwrap());
    let [head] = &heads[..] else {
        panic!("{what}: not one request: {heads:?}");
    };

    let mut on_the_wire: Vec<String> = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| format!("{}: {}", name.to_ascii_lowercase(), value.trim()))
        .filter(|line| !line.starts_with("host:"))
        .collect();
    on_the_wire.sort();
    assert_eq!(on_the_wire, headers_reported(&obs), "{what}");
    head.clone()
}

/// `Accept` is composed from the destination rather than left to the client, which would send
/// a bare `*/*` for everything -- and send it after the report was emitted.
#[tokio::test]
async fn accept_is_shaped_by_the_destination() {
    let srv = TestServer::new()
        .default_route(RouteConfig::echo_request_header("accept"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let cases = [
        (
            RequestDestination::Document,
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ),
        (
            RequestDestination::Image,
            "image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5",
        ),
        (RequestDestination::Style, "text/css,*/*;q=0.1"),
        (RequestDestination::Script, "*/*"),
    ];
    for (destination, expected) in cases {
        let req = FetchRequest::builder(Method::GET, srv.url("/accept"))
            .with_destination(destination)
            .build();
        match fetcher.fetch(req).await {
            FetchResult::Buffered { body, .. } => {
                assert_eq!(String::from_utf8_lossy(&body), expected, "{destination:?}")
            }
            other => panic!("expected Buffered, got {other:?}"),
        }
    }
    shutdown.cancel();
}

/// Every hop reports its response headers, so a redirect chain accounts for each round-trip
/// it waited on rather than only the one that produced the body.
#[tokio::test]
async fn response_headers_are_reported_per_hop() {
    let srv = TestServer::new()
        .route("/start", RouteConfig::RedirectTo("/end".into()))
        .route("/end", RouteConfig::ok(b"arrived"))
        .start()
        .await;
    let obs = Arc::new(RecordingObserver::default());
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(RecordingCtx(obs.clone())));

    let req = FetchRequest::builder(Method::GET, srv.url("/start")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b"arrived"),
        other => panic!("expected Buffered, got {other:?}"),
    }

    assert_eq!(
        obs.response_headers(),
        vec![
            (srv.url("/start").to_string(), 302),
            (srv.url("/end").to_string(), 200),
        ]
    );
    shutdown.cancel();
}

/// A request refused by policy reports the reason *and* a terminal `Failed`, so an observer
/// can tell a dead request from a slow one without matching every possible cause.
#[tokio::test]
async fn a_refused_request_reports_a_terminal_failure() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route("/data", RouteConfig::ok(b"nope"))
        .start()
        .await;
    let obs = Arc::new(RecordingObserver::default());
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(RecordingCtx(obs.clone())));

    // cors mode against a route that sends no Access-Control-Allow-Origin.
    let req = FetchRequest::builder(Method::GET, away.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .with_credentials(RequestCredentials::Omit)
        .build();
    assert!(fetcher.fetch(req).await.is_error());

    assert!(
        obs.blocked_reason().is_some(),
        "the cause is still reported"
    );
    assert_eq!(
        obs.failures().len(),
        1,
        "exactly one terminal failure, got {:?}",
        obs.failures()
    );
    shutdown.cancel();
}

/// A cancelled request is not a failure: it reports `Cancelled` and nothing else.
#[tokio::test]
async fn a_cancelled_request_is_not_reported_as_failed() {
    let srv = TestServer::new()
        .route("/slow", RouteConfig::ok(b"never read"))
        .start()
        .await;
    let obs = Arc::new(RecordingObserver::default());
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(RecordingCtx(obs.clone())));

    let cancel = CancellationToken::new();
    cancel.cancel();
    let req = FetchRequest::builder(Method::GET, srv.url("/slow")).build();
    assert!(fetcher.fetch_with_cancel(req, cancel).await.is_error());

    assert!(
        obs.failures().is_empty(),
        "cancellation must not report a failure, got {:?}",
        obs.failures()
    );
    shutdown.cancel();
}

/// The `OPTIONS` round-trip is reported as a completed pair, so its cost is attributable
/// rather than hiding in the gap before the response. A hop served from the grant cache
/// sends no `OPTIONS` and so reports nothing at all.
#[tokio::test]
async fn preflight_reports_its_round_trip() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route(
            "/data",
            RouteConfig::cors(CorsRouteOptions {
                allow_methods: Some("PUT".into()),
                max_age: Some(600),
                ..Default::default()
            }),
        )
        .start()
        .await;
    let obs = Arc::new(RecordingObserver::default());
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(RecordingCtx(obs.clone())));

    for _ in 0..2 {
        let req = FetchRequest::builder(Method::PUT, away.url("/data"))
            .with_origin(home.base_url().origin())
            .with_mode(RequestMode::Cors)
            .with_credentials(RequestCredentials::Omit)
            .with_body(RequestBody::text("payload"))
            .build();
        match fetcher.fetch(req).await {
            FetchResult::Buffered { .. } => {}
            other => panic!("expected Buffered, got {other:?}"),
        }
    }

    let preflights = obs.cors_preflights();
    assert_eq!(
        preflights.len(),
        1,
        "the cached second request must report no preflight, got {preflights:?}"
    );
    assert_eq!(preflights[0].0, away.url("/data").to_string());
    assert!(preflights[0].1, "the preflight got a response");
    shutdown.cancel();
}

/// A rejected preflight still cost a round-trip, so it is reported as completed - the
/// refusal is carried separately by `Blocked`.
#[tokio::test]
async fn rejected_preflight_still_reports_its_cost() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route("/data", RouteConfig::cors(CorsRouteOptions::default()))
        .start()
        .await;
    let obs = Arc::new(RecordingObserver::default());
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(RecordingCtx(obs.clone())));

    let req = FetchRequest::builder(Method::DELETE, away.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .with_credentials(RequestCredentials::Omit)
        .build();
    assert_eq!(
        cors_block_reason(fetcher.fetch(req).await),
        CorsError::PreflightMethodRejected
    );

    assert_eq!(
        obs.cors_preflights(),
        vec![(away.url("/data").to_string(), true)]
    );
    shutdown.cancel();
}

/// A preflight that does not grant the method blocks the request before it is ever sent.
#[tokio::test]
async fn preflight_denial_blocks_the_request() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route(
            "/data",
            // No allow_methods: the preflight response grants nothing beyond safelisted ones.
            RouteConfig::cors(CorsRouteOptions::default()),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::DELETE, away.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .with_credentials(RequestCredentials::Omit)
        .build();
    assert_eq!(
        cors_block_reason(fetcher.fetch(req).await),
        CorsError::PreflightMethodRejected
    );
    assert_eq!(away.hit_count("OPTIONS /data"), 1);
    assert_eq!(
        away.hit_count("/data"),
        0,
        "the denied request must never reach the server"
    );
    shutdown.cancel();
}

/// Same-origin mode refuses a cross-origin target without contacting it.
#[tokio::test]
async fn same_origin_mode_refuses_cross_origin_target() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route("/data", RouteConfig::ok(b"other"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, away.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::SameOrigin)
        .build();
    assert_eq!(
        cors_block_reason(fetcher.fetch(req).await),
        CorsError::SameOriginMode
    );
    assert_eq!(away.hit_count("/data"), 0);
    shutdown.cancel();
}

/// A cross-origin no-cors load (how markup fetches images and scripts) succeeds without any
/// server opt-in, but comes back opaque: the embedder can render it, scripts read nothing.
#[tokio::test]
async fn no_cors_cross_origin_is_opaque() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route("/img", RouteConfig::ok(b"pixels"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    // RequestMode::NoCors is the default.
    let req = FetchRequest::builder(Method::GET, away.url("/img"))
        .with_origin(home.base_url().origin())
        .build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, body } => {
            assert_eq!(&body[..], b"pixels", "the embedder still gets the bytes");
            assert_eq!(meta.tainting, ResponseTainting::Opaque);
            assert!(meta.readable_headers(true).is_empty());
        }
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

/// A cross-origin no-cors request cannot smuggle a method markup could never produce.
#[tokio::test]
async fn no_cors_cross_origin_rejects_unsafe_method() {
    let home = TestServer::new().start().await;
    let away = TestServer::new()
        .route("/data", RouteConfig::ok(b"x"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::DELETE, away.url("/data"))
        .with_origin(home.base_url().origin())
        .build();
    assert_eq!(
        cors_block_reason(fetcher.fetch(req).await),
        CorsError::UnsafeMethodForNoCors
    );
    assert_eq!(away.hit_count("/data"), 0);
    shutdown.cancel();
}

/// A same-origin request in cors mode needs no server opt-in and stays basic.
#[tokio::test]
async fn same_origin_cors_request_stays_basic() {
    let home = TestServer::new()
        .route("/data", RouteConfig::ok(b"mine"))
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, home.url("/data"))
        .with_origin(home.base_url().origin())
        .with_mode(RequestMode::Cors)
        .build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, .. } => assert_eq!(meta.tainting, ResponseTainting::Basic),
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

/// The CORS check runs on every hop: a redirect response that fails to grant the origin kills
/// the chain even when the final target would have granted it.
#[tokio::test]
async fn cors_check_applies_to_redirect_hops() {
    let home = TestServer::new().start().await;

    // Grants on the redirect hop AND on the target: the chain succeeds.
    let away_ok = TestServer::new()
        .route("/data", RouteConfig::cors(CorsRouteOptions::default()))
        .start()
        .await;
    let hop_target = away_ok.url("/data").to_string();
    let away_granting_hop = TestServer::new()
        .route(
            "/hop",
            RouteConfig::redirect_absolute_with_headers(
                &[("Access-Control-Allow-Origin", "*")],
                hop_target.clone(),
            ),
        )
        .start()
        .await;
    // No grant on the redirect hop itself: the chain must die there.
    let away_bare_hop = TestServer::new()
        .route("/hop", RouteConfig::redirect_absolute(&hop_target))
        .start()
        .await;

    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));
    let req = |srv: &TestServerHandle| {
        FetchRequest::builder(Method::GET, srv.url("/hop"))
            .with_origin(home.base_url().origin())
            .with_mode(RequestMode::Cors)
            .with_credentials(RequestCredentials::Omit)
            .build()
    };

    match fetcher.fetch(req(&away_granting_hop)).await {
        FetchResult::Buffered { meta, body } => {
            assert_eq!(&body[..], b"cors ok");
            assert_eq!(meta.tainting, ResponseTainting::Cors);
        }
        other => panic!("expected Buffered, got {other:?}"),
    }

    assert_eq!(
        cors_block_reason(fetcher.fetch(req(&away_bare_hop)).await),
        CorsError::MissingAllowOrigin
    );
    assert_eq!(
        away_ok.hit_count("/data"),
        1,
        "the second chain must die on the ungranted hop"
    );
    shutdown.cancel();
}

/// `RequestCredentials::Omit` keeps the jar's cookies off the wire even same-origin;
/// the default (`Include`) sends them. Headers set by hand are unaffected.
#[tokio::test]
async fn omit_credentials_keeps_jar_cookies_off_the_wire() {
    let srv = TestServer::new()
        .route("/cookie", RouteConfig::echo_cookie_header())
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(CookieContext));

    let req = FetchRequest::builder(Method::GET, srv.url("/cookie"))
        .with_credentials(RequestCredentials::Omit)
        .build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b""),
        other => panic!("expected Buffered, got {other:?}"),
    }

    let req = FetchRequest::builder(Method::GET, srv.url("/cookie")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b"session=e2e"),
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

#[tokio::test]
async fn identical_concurrent_requests_coalesce() {
    let srv = TestServer::new()
        .route(
            "/slow",
            RouteConfig::delay(std::time::Duration::from_millis(200), b"shared"),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = || FetchRequest::builder(Method::GET, srv.url("/slow")).build();
    let (a, b) = tokio::join!(fetcher.fetch(req()), fetcher.fetch(req()));

    for res in [a, b] {
        match res {
            FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b"shared"),
            other => panic!("expected Buffered, got {other:?}"),
        }
    }
    assert_eq!(
        srv.hit_count("/slow"),
        1,
        "identical in-flight GETs must share one fetch"
    );
    shutdown.cancel();
}

/// base64("e2e:hunter2") — what the `/protected` routes below accept.
const E2E_AUTH: &str = "Basic ZTJlOmh1bnRlcjI=";

/// Answers `Basic` challenges with one fixed password and records what it was asked.
struct AuthContext {
    seen: std::sync::Mutex<Vec<AuthChallenge>>,
    password: String,
}

impl AuthContext {
    fn new(password: &str) -> Self {
        Self {
            seen: std::sync::Mutex::new(Vec::new()),
            password: password.to_string(),
        }
    }
}

impl FetcherContext for AuthContext {
    fn observer_for(
        &self,
        _reference: RequestReference,
        _req_id: RequestId,
        _kind: ResourceKind,
        _initiator: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        Arc::new(NullEmitter)
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
    fn on_auth_challenge(&self, challenge: &AuthChallenge) -> Option<Credentials> {
        self.seen.lock().unwrap().push(challenge.clone());
        match challenge.scheme {
            AuthScheme::Basic => Some(Credentials::basic("e2e", self.password.clone())),
            // Nothing here can compute a Digest response.
            _ => None,
        }
    }
}

fn protected_server(challenge: &str) -> TestServer {
    TestServer::new().route(
        "/protected",
        RouteConfig::require_auth(challenge, E2E_AUTH, b"top secret".to_vec()),
    )
}

/// Issue #7: a 401 is answered and retried instead of being the result of the fetch.
#[tokio::test]
async fn a_401_is_answered_from_the_context_hook() {
    let srv = protected_server(r#"Basic realm="Members Only""#)
        .start()
        .await;
    let ctx = Arc::new(AuthContext::new("hunter2"));
    let (fetcher, shutdown) = spawn_fetcher(ctx.clone());

    let req = FetchRequest::builder(Method::GET, srv.url("/protected")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, body } => {
            assert_eq!(meta.status, 200);
            assert_eq!(&body[..], b"top secret");
        }
        other => panic!("expected Buffered, got {other:?}"),
    }
    assert_eq!(srv.hit_count("/protected"), 2);

    let seen = ctx.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].target, AuthTarget::Server);
    assert_eq!(seen[0].realm.as_deref(), Some("Members Only"));
    assert_eq!(seen[0].url, srv.url("/protected"));
    shutdown.cancel();
}

/// A context that answers no challenge gets the 401 back, `WWW-Authenticate` intact.
#[tokio::test]
async fn a_401_without_an_answer_is_still_delivered() {
    let srv = protected_server(r#"Basic realm="Members Only""#)
        .start()
        .await;
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(NullContext));

    let req = FetchRequest::builder(Method::GET, srv.url("/protected")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, .. } => {
            assert_eq!(meta.status, 401);
            assert_eq!(
                meta.headers
                    .get(http::header::WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok()),
                Some(r#"Basic realm="Members Only""#)
            );
        }
        other => panic!("expected Buffered, got {other:?}"),
    }
    assert_eq!(srv.hit_count("/protected"), 1);
    shutdown.cancel();
}

/// A challenge the embedder cannot answer falls through to the next one the server offered.
#[tokio::test]
async fn the_first_answerable_challenge_wins() {
    let srv = protected_server(r#"Digest realm="d", nonce="n", Basic realm="Members Only""#)
        .start()
        .await;
    let ctx = Arc::new(AuthContext::new("hunter2"));
    let (fetcher, shutdown) = spawn_fetcher(ctx.clone());

    let req = FetchRequest::builder(Method::GET, srv.url("/protected")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, .. } => assert_eq!(meta.status, 200),
        other => panic!("expected Buffered, got {other:?}"),
    }

    let seen = ctx.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].scheme, AuthScheme::Digest);
    assert_eq!(seen[0].param("nonce"), Some("n"));
    assert_eq!(seen[1].scheme, AuthScheme::Basic);
    shutdown.cancel();
}

/// A wrong password is retried a bounded number of times and then handed back as the 401.
#[tokio::test]
async fn a_refused_password_is_not_retried_forever() {
    let srv = protected_server(r#"Basic realm="Members Only""#)
        .start()
        .await;
    let ctx = Arc::new(AuthContext::new("wrong"));
    let (fetcher, shutdown) = spawn_fetcher(ctx.clone());

    let req = FetchRequest::builder(Method::GET, srv.url("/protected")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, .. } => assert_eq!(meta.status, 401),
        other => panic!("expected Buffered, got {other:?}"),
    }
    assert_eq!(
        srv.hit_count("/protected"),
        1 + gosub_sonar::MAX_AUTH_ATTEMPTS as usize
    );
    assert_eq!(
        ctx.seen.lock().unwrap().len(),
        gosub_sonar::MAX_AUTH_ATTEMPTS as usize
    );
    shutdown.cancel();
}

/// The credential store can be pre-seeded. An asynchronous password dialog uses that: return
/// `None` from the hook, ask the user, put the answer in the store, fetch again.
#[tokio::test]
async fn a_pre_seeded_credential_store_answers_without_the_hook() {
    let srv = protected_server(r#"Basic realm="Members Only""#)
        .start()
        .await;
    let store = Arc::new(InMemoryCredentialStore::new());
    store.store(
        ProtectionSpace {
            target: AuthTarget::Server,
            scheme: AuthScheme::Basic,
            origin: Some(srv.url("/protected").origin().ascii_serialization()),
            realm: "Members Only".into(),
        },
        Credentials::basic("e2e", "hunter2"),
    );

    let cfg = FetcherConfig {
        credentials: Some(store.clone()),
        ..FetcherConfig::default()
    };
    // This context refuses every challenge; the store answers before it is consulted.
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
    let shutdown = CancellationToken::new();
    let (f, c) = (fetcher.clone(), shutdown.clone());
    tokio::spawn(f.run(c));

    let req = FetchRequest::builder(Method::GET, srv.url("/protected")).build();
    match fetcher.fetch(req).await {
        FetchResult::Buffered { meta, body } => {
            assert_eq!(meta.status, 200);
            assert_eq!(&body[..], b"top secret");
        }
        other => panic!("expected Buffered, got {other:?}"),
    }
    shutdown.cancel();
}

/// Credentials for one origin's realm are not offered to another origin's, even when the realm
/// name matches.
#[tokio::test]
async fn credentials_do_not_cross_origins() {
    let one = protected_server(r#"Basic realm="Members Only""#)
        .start()
        .await;
    let two = protected_server(r#"Basic realm="Members Only""#)
        .start()
        .await;
    let store = Arc::new(InMemoryCredentialStore::new());
    let cfg = FetcherConfig {
        credentials: Some(store.clone()),
        ..FetcherConfig::default()
    };
    let ctx = Arc::new(AuthContext::new("hunter2"));
    let fetcher = Arc::new(Fetcher::new(cfg, ctx.clone()).unwrap());
    let shutdown = CancellationToken::new();
    let (f, c) = (fetcher.clone(), shutdown.clone());
    tokio::spawn(f.run(c));

    for srv in [&one, &two] {
        let req = FetchRequest::builder(Method::GET, srv.url("/protected")).build();
        match fetcher.fetch(req).await {
            FetchResult::Buffered { meta, .. } => assert_eq!(meta.status, 200),
            other => panic!("expected Buffered, got {other:?}"),
        }
    }

    // One entry per origin, and the hook was asked once for each.
    assert_eq!(store.len(), 2);
    assert_eq!(ctx.seen.lock().unwrap().len(), 2);
    shutdown.cancel();
}

/// A fetcher with an explicit cache (or none), plus the cache itself.
fn spawn_with_cache(cache: Option<Arc<InMemoryHttpCache>>) -> (Arc<Fetcher>, CancellationToken) {
    let cfg = FetcherConfig {
        cache: cache.map(|c| c as Arc<dyn HttpCache>),
        ..FetcherConfig::default()
    };
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
    let shutdown = CancellationToken::new();
    let (f, c) = (fetcher.clone(), shutdown.clone());
    tokio::spawn(f.run(c));
    (fetcher, shutdown)
}

fn buffered(result: FetchResult) -> (gosub_sonar::FetchResultMeta, bytes::Bytes) {
    match result {
        FetchResult::Buffered { meta, body } => (meta, body),
        other => panic!("expected Buffered, got {other:?}"),
    }
}

/// Issue #1: a second fetch of a fresh resource does not reach the server.
#[tokio::test]
async fn a_fresh_response_is_served_from_the_cache() {
    let srv = TestServer::new()
        .route(
            "/cached",
            RouteConfig::Cacheable(CacheRouteOptions::max_age(600, Vec::new()).counting()),
        )
        .start()
        .await;
    let cache = Arc::new(InMemoryHttpCache::new());
    let (fetcher, shutdown) = spawn_with_cache(Some(cache.clone()));

    let req = FetchRequest::builder(Method::GET, srv.url("/cached")).build();
    let (meta, body) = buffered(fetcher.fetch(req).await);
    assert_eq!(meta.status, 200);
    assert!(!meta.from_cache);
    assert_eq!(&body[..], b"hit-1");

    let req = FetchRequest::builder(Method::GET, srv.url("/cached")).build();
    let (meta, body) = buffered(fetcher.fetch(req).await);
    assert!(meta.from_cache);
    assert_eq!(&body[..], b"hit-1");
    assert_eq!(srv.hit_count("/cached"), 1);
    assert_eq!(cache.len(), 1);
    shutdown.cancel();
}

/// A `304` is invisible to the caller: the stored body comes back as a 200.
#[tokio::test]
async fn a_revalidated_response_comes_back_as_a_200() {
    let srv = TestServer::new()
        .route(
            "/etag",
            RouteConfig::Cacheable(
                CacheRouteOptions::max_age(0, b"stored body".to_vec()).with_etag("\"v1\""),
            ),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_with_cache(Some(Arc::new(InMemoryHttpCache::new())));

    for expected_from_cache in [false, true] {
        let req = FetchRequest::builder(Method::GET, srv.url("/etag")).build();
        let (meta, body) = buffered(fetcher.fetch(req).await);
        assert_eq!(meta.status, 200);
        assert_eq!(&body[..], b"stored body");
        assert_eq!(meta.from_cache, expected_from_cache);
    }
    // Asked twice, transferred once.
    assert_eq!(srv.hit_count("/etag"), 2);
    shutdown.cancel();
}

/// `CacheMode::Reload` is what a browser's force reload does: back to the server, and the
/// answer replaces what was stored.
#[tokio::test]
async fn a_reload_ignores_a_fresh_entry() {
    let srv = TestServer::new()
        .route(
            "/reload",
            RouteConfig::Cacheable(CacheRouteOptions::max_age(600, Vec::new()).counting()),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_with_cache(Some(Arc::new(InMemoryHttpCache::new())));

    let req = FetchRequest::builder(Method::GET, srv.url("/reload")).build();
    assert_eq!(&buffered(fetcher.fetch(req).await).1[..], b"hit-1");

    let req = FetchRequest::builder(Method::GET, srv.url("/reload"))
        .with_cache_mode(CacheMode::Reload)
        .build();
    let (meta, body) = buffered(fetcher.fetch(req).await);
    assert!(!meta.from_cache);
    assert_eq!(&body[..], b"hit-2");

    // And the reloaded response is what the next normal fetch gets.
    let req = FetchRequest::builder(Method::GET, srv.url("/reload")).build();
    let (meta, body) = buffered(fetcher.fetch(req).await);
    assert!(meta.from_cache);
    assert_eq!(&body[..], b"hit-2");
    assert_eq!(srv.hit_count("/reload"), 2);
    shutdown.cancel();
}

/// `CacheMode::NoStore` neither reads nor writes, for a private session.
#[tokio::test]
async fn no_store_leaves_no_trace() {
    let srv = TestServer::new()
        .route(
            "/private",
            RouteConfig::Cacheable(CacheRouteOptions::max_age(600, b"secret".to_vec())),
        )
        .start()
        .await;
    let cache = Arc::new(InMemoryHttpCache::new());
    let (fetcher, shutdown) = spawn_with_cache(Some(cache.clone()));

    for _ in 0..2 {
        let req = FetchRequest::builder(Method::GET, srv.url("/private"))
            .with_cache_mode(CacheMode::NoStore)
            .build();
        let (meta, _) = buffered(fetcher.fetch(req).await);
        assert!(!meta.from_cache);
    }
    assert_eq!(srv.hit_count("/private"), 2);
    assert!(cache.is_empty());
    shutdown.cancel();
}

/// `only-if-cached` refuses rather than reaching the network.
#[tokio::test]
async fn only_if_cached_without_an_entry_fails() {
    let srv = TestServer::new()
        .route(
            "/absent",
            RouteConfig::Cacheable(CacheRouteOptions::max_age(600, b"x".to_vec())),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_with_cache(Some(Arc::new(InMemoryHttpCache::new())));

    let req = FetchRequest::builder(Method::GET, srv.url("/absent"))
        .with_cache_mode(CacheMode::OnlyIfCached)
        .build();
    match fetcher.fetch(req).await {
        FetchResult::Error(NetError::Blocked { reason, .. }) => {
            assert_eq!(reason, BlockReason::NotCached)
        }
        other => panic!("expected a NotCached block, got {other:?}"),
    }
    assert_eq!(srv.hit_count("/absent"), 0);
    shutdown.cancel();
}

/// A fetcher configured without a cache behaves exactly as it did before caching existed.
#[tokio::test]
async fn a_fetcher_without_a_cache_always_goes_to_the_server() {
    let srv = TestServer::new()
        .route(
            "/uncached",
            RouteConfig::Cacheable(CacheRouteOptions::max_age(600, Vec::new()).counting()),
        )
        .start()
        .await;
    let (fetcher, shutdown) = spawn_with_cache(None);

    for expected in [&b"hit-1"[..], &b"hit-2"[..]] {
        let req = FetchRequest::builder(Method::GET, srv.url("/uncached")).build();
        let (meta, body) = buffered(fetcher.fetch(req).await);
        assert!(!meta.from_cache);
        assert_eq!(&body[..], expected);
    }
    assert_eq!(srv.hit_count("/uncached"), 2);
    shutdown.cancel();
}

/// Clearing the store empties the fetcher's cache: what a "clear browsing data" button does.
#[tokio::test]
async fn clearing_the_store_drops_what_was_cached() {
    let srv = TestServer::new()
        .route(
            "/clearable",
            RouteConfig::Cacheable(CacheRouteOptions::max_age(600, Vec::new()).counting()),
        )
        .start()
        .await;
    let cache = Arc::new(InMemoryHttpCache::new());
    let (fetcher, shutdown) = spawn_with_cache(Some(cache.clone()));

    let req = FetchRequest::builder(Method::GET, srv.url("/clearable")).build();
    assert_eq!(&buffered(fetcher.fetch(req).await).1[..], b"hit-1");
    assert_eq!(cache.len(), 1);

    cache.clear();

    let req = FetchRequest::builder(Method::GET, srv.url("/clearable")).build();
    let (meta, body) = buffered(fetcher.fetch(req).await);
    assert!(!meta.from_cache);
    assert_eq!(&body[..], b"hit-2");
    shutdown.cancel();
}

/// The status and headers of a response with neither a freshness nor a validator.
const BARE: &str = "200 OK";

/// A listener that answers its nth request, from 0, with the status line and headers `answer`
/// gives for n and the body `page <n>`, padded to the length it gives.
async fn numbered_pages(answer: impl Fn(usize) -> (&'static str, usize) + Send + 'static) -> Url {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let url = format!("http://{}/page", listener.local_addr().unwrap());
    tokio::spawn(async move {
        for n in 0.. {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read_buf(&mut head).await.unwrap_or(0) == 0 {
                    break;
                }
            }
            let (status, length) = answer(n);
            let body = format!("{:<length$}", format!("page {n}"));
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    Url::parse(&url).unwrap()
}

/// Loads `url` for `destination`: the body's text without padding, and whether it came from the
/// cache.
async fn load(
    fetcher: &Fetcher,
    url: &Url,
    destination: RequestDestination,
    mode: CacheMode,
) -> (String, bool) {
    let req = FetchRequest::builder(Method::GET, url.clone())
        .with_destination(destination)
        .with_cache_mode(mode)
        .build();
    let (meta, body) = buffered(fetcher.fetch(req).await);
    let text = String::from_utf8(body.to_vec()).unwrap();
    (text.trim_end().to_string(), meta.from_cache)
}

/// Going back shows a page again that has neither a freshness nor a validator. A normal
/// navigation and both reloads ask the server, and their page is the one kept from then on.
#[tokio::test]
async fn going_back_shows_a_bare_page_from_the_cache() {
    let url = numbered_pages(|_| (BARE, 0)).await;
    let (fetcher, shutdown) = spawn_with_cache(Some(Arc::new(InMemoryHttpCache::new())));
    let page = RequestDestination::Document;

    let modes = [CacheMode::Default, CacheMode::NoCache, CacheMode::Reload];
    for (n, mode) in modes.into_iter().enumerate() {
        let expected = format!("page {n}");
        let loaded = load(&fetcher, &url, page, mode).await;
        assert_eq!(loaded, (expected.clone(), false), "{mode:?}");
        let back = load(&fetcher, &url, page, CacheMode::ForceCache).await;
        assert_eq!(back, (expected, true), "back after {mode:?}");
    }
    // A private load leaves no trace, and does not touch what is kept.
    let private = load(&fetcher, &url, page, CacheMode::NoStore).await;
    assert_eq!(private, ("page 3".to_string(), false));
    let back = load(&fetcher, &url, page, CacheMode::ForceCache).await;
    assert_eq!(back, ("page 2".to_string(), true));
    shutdown.cancel();
}

/// A navigation with headers that keep it out of the cache does not touch the kept page either, as
/// one with `CacheMode::NoStore` does not.
#[tokio::test]
async fn a_navigation_past_the_cache_leaves_the_kept_page() {
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::IF_NONE_MATCH, "\"v1\""),
        (header::RANGE, "bytes=0-"),
    ] {
        let url = numbered_pages(|_| (BARE, 0)).await;
        let (fetcher, shutdown) = spawn_with_cache(Some(Arc::new(InMemoryHttpCache::new())));
        let page = RequestDestination::Document;
        load(&fetcher, &url, page, CacheMode::Default).await;
        let mut headers = http::HeaderMap::new();
        headers.insert(name.clone(), value.parse().unwrap());
        let req = FetchRequest::builder(Method::GET, url.clone())
            .with_destination(page)
            .with_headers(headers)
            .build();
        let (_, body) = buffered(fetcher.fetch(req).await);
        assert_eq!(body.as_ref(), b"page 1");
        let back = load(&fetcher, &url, page, CacheMode::ForceCache).await;
        assert_eq!(back, ("page 0".to_string(), true), "{name}");
        shutdown.cancel();
    }
}

/// Only a top-level navigation is kept for going back, and only in a cache that has room for
/// such pages.
#[tokio::test]
async fn a_bare_response_is_kept_for_a_top_level_navigation_only() {
    let limited = || InMemoryHttpCache::with_limits(1024 * 1024, 64 * 1024);
    for (destination, cache, kept) in [
        (RequestDestination::Document, limited(), false),
        (
            RequestDestination::Document,
            limited().with_history_limit(64 * 1024),
            true,
        ),
        (RequestDestination::Iframe, InMemoryHttpCache::new(), false),
        (RequestDestination::Image, InMemoryHttpCache::new(), false),
        (RequestDestination::Empty, InMemoryHttpCache::new(), false),
    ] {
        let url = numbered_pages(|_| (BARE, 0)).await;
        let cache = Arc::new(cache);
        let (fetcher, shutdown) = spawn_with_cache(Some(cache.clone()));
        load(&fetcher, &url, destination, CacheMode::Default).await;
        assert_eq!(cache.len(), usize::from(kept), "{destination:?}");
        let (_, from_cache) = load(&fetcher, &url, destination, CacheMode::ForceCache).await;
        assert_eq!(from_cache, kept, "{destination:?}");
        shutdown.cancel();
    }
}

/// A newer page that is not stored still takes the place of the kept one: going back asks the
/// server instead of showing a page older than the one last seen.
#[tokio::test]
async fn a_newer_page_that_is_not_stored_drops_the_kept_one() {
    for newer in [
        ("200 OK\r\nCache-Control: no-store", 0),
        ("200 OK\r\nCache-Control: no-cache", 0),
        ("200 OK\r\nVary: *", 0),
        ("500 Internal Server Error", 0),
        // Over the per-entry ceiling.
        (BARE, 5000),
    ] {
        let url = numbered_pages(move |n| if n == 1 { newer } else { (BARE, 0) }).await;
        let cache = InMemoryHttpCache::with_limits(1024 * 1024, 4096).with_history_limit(64 * 1024);
        let (fetcher, shutdown) = spawn_with_cache(Some(Arc::new(cache)));
        let page = RequestDestination::Document;
        for (mode, expected) in [
            (CacheMode::Default, ("page 0", false)),
            (CacheMode::ForceCache, ("page 0", true)),
            (CacheMode::Default, ("page 1", false)),
            (CacheMode::ForceCache, ("page 2", false)),
        ] {
            let (body, from_cache) = load(&fetcher, &url, page, mode).await;
            assert_eq!((body.as_str(), from_cache), expected, "{newer:?} {mode:?}");
        }
        shutdown.cancel();
    }
}

/// So does a stored variant that a navigation has the server confirm.
#[tokio::test]
async fn a_confirmed_page_drops_the_kept_one() {
    let json = "200 OK\r\nVary: x-kind\r\nCache-Control: max-age=0\r\nETag: \"v1\"";
    let url = numbered_pages(move |n| match n {
        1 => (json, 0),
        2 | 3 => ("304 Not Modified\r\nVary: x-kind\r\nETag: \"v1\"", 0),
        _ => ("200 OK\r\nVary: x-kind", 0),
    })
    .await;
    let (fetcher, shutdown) = spawn_with_cache(Some(Arc::new(InMemoryHttpCache::new())));
    let page = RequestDestination::Document;
    let first = load(&fetcher, &url, page, CacheMode::Default).await;
    assert_eq!(first, ("page 0".to_string(), false));
    // A subresource stores the variant and has it confirmed, which leaves the kept page.
    let subresource = RequestDestination::Empty;
    for (destination, from_cache) in [(subresource, false), (subresource, true), (page, true)] {
        let back = load(&fetcher, &url, page, CacheMode::ForceCache).await;
        assert_eq!(back, ("page 0".to_string(), true));
        let mut headers = http::HeaderMap::new();
        headers.insert("x-kind", "json".parse().unwrap());
        let req = FetchRequest::builder(Method::GET, url.clone())
            .with_destination(destination)
            .with_headers(headers)
            .build();
        let (meta, body) = buffered(fetcher.fetch(req).await);
        assert_eq!(body.as_ref(), b"page 1");
        assert_eq!(meta.from_cache, from_cache);
    }
    let back = load(&fetcher, &url, page, CacheMode::ForceCache).await;
    assert_eq!(back, ("page 4".to_string(), false));
    shutdown.cancel();
}

/// A newer page takes the place of the one its own jar kept. The other entries for the URL stay:
/// what another jar kept, and the variants a normal request can use.
#[tokio::test]
async fn a_newer_page_drops_only_the_page_it_replaces() {
    let url = numbered_pages(|n| match n {
        2 => ("200 OK\r\nVary: x-kind\r\nCache-Control: max-age=600", 0),
        3 => ("200 OK\r\nCache-Control: no-store", 0),
        _ => ("200 OK\r\nVary: x-kind", 0),
    })
    .await;
    // A jar per reference, the default.
    let ctx = RecordingCtx(Arc::new(RecordingObserver::new()));
    let (fetcher, shutdown) = spawn_fetcher(Arc::new(ctx));
    let get = |tab: u64, mode: CacheMode, kind: Option<&'static str>| {
        let (fetcher, url) = (fetcher.clone(), url.clone());
        async move {
            let mut req = FetchRequest::builder(Method::GET, url)
                .with_reference(RequestReference::Tagged(tab))
                .with_cache_mode(mode);
            req = match kind {
                Some(kind) => {
                    let mut headers = http::HeaderMap::new();
                    headers.insert("x-kind", kind.parse().unwrap());
                    req.with_headers(headers)
                }
                None => req.with_destination(RequestDestination::Document),
            };
            let (meta, body) = buffered(fetcher.fetch(req.build()).await);
            (String::from_utf8(body.to_vec()).unwrap(), meta.from_cache)
        }
    };
    let page = |n: usize, from_cache: bool| (format!("page {n}"), from_cache);

    assert_eq!(get(1, CacheMode::Default, None).await, page(0, false));
    assert_eq!(get(2, CacheMode::Default, None).await, page(1, false));
    let json = get(1, CacheMode::Default, Some("json")).await;
    assert_eq!(json, page(2, false));

    assert_eq!(get(1, CacheMode::Default, None).await, page(3, false));
    let json = get(1, CacheMode::Default, Some("json")).await;
    assert_eq!(json, page(2, true), "the fresh variant stays");
    let other = get(2, CacheMode::ForceCache, None).await;
    assert_eq!(other, page(1, true), "the other jar's page stays");
    assert_eq!(get(1, CacheMode::ForceCache, None).await, page(4, false));
    shutdown.cancel();
}

/// A page over the budget for such pages is not collected, and not reported as stored.
#[tokio::test]
async fn a_page_over_the_history_budget_is_not_reported_as_stored() {
    let url = numbered_pages(|n| (BARE, [3000, 2000, 0][n])).await;
    let cache = InMemoryHttpCache::with_limits(1024 * 1024, 64 * 1024).with_history_limit(2048);
    let cache = Arc::new(cache);
    let observer = Arc::new(RecordingObserver::new());
    let cfg = FetcherConfig {
        cache: Some(cache.clone()),
        ..FetcherConfig::default()
    };
    let ctx = Arc::new(RecordingCtx(observer.clone()));
    let fetcher = Arc::new(Fetcher::new(cfg, ctx).unwrap());
    let shutdown = CancellationToken::new();
    tokio::spawn(fetcher.clone().run(shutdown.clone()));
    // The second fits by its body alone.
    for stored in [0, 0, 1] {
        let page = RequestDestination::Document;
        load(&fetcher, &url, page, CacheMode::Default).await;
        assert_eq!(cache.len(), stored);
        assert_eq!(observer.cache_outcomes().len(), stored);
    }
    shutdown.cancel();
}

/// A cache that says nothing about pages for going back.
struct PlainCache(InMemoryHttpCache);

impl HttpCache for PlainCache {
    fn get(&self, key: &CacheKey) -> Vec<Arc<CacheEntry>> {
        self.0.get(key)
    }
    fn put(&self, key: CacheKey, entry: Arc<CacheEntry>) -> bool {
        self.0.put(key, entry)
    }
    fn invalidate(&self, key: &CacheKey) {
        self.0.invalidate(key)
    }
    fn clear(&self) {
        self.0.clear()
    }
}

/// A subresource whose only validator is one `Connection` names is not stored: it would be an
/// entry for going back, and push the kept pages out.
#[tokio::test]
async fn a_subresource_with_a_connection_listed_validator_leaves_the_kept_pages() {
    let page = numbered_pages(|_| (BARE, 0)).await;
    let image = numbered_pages(|_| ("200 OK\r\nETag: \"v1\"\r\nConnection: etag", 3000)).await;
    let cache = InMemoryHttpCache::with_limits(1024 * 1024, 64 * 1024).with_history_limit(4096);
    let cache = Arc::new(cache);
    let (fetcher, shutdown) = spawn_with_cache(Some(cache.clone()));
    let document = RequestDestination::Document;
    load(&fetcher, &page, document, CacheMode::Default).await;
    let kept = cache.byte_len();
    load(
        &fetcher,
        &image,
        RequestDestination::Image,
        CacheMode::Default,
    )
    .await;
    assert_eq!(cache.byte_len(), kept);
    let back = load(&fetcher, &page, document, CacheMode::ForceCache).await;
    assert_eq!(back, ("page 0".to_string(), true));
    shutdown.cancel();
}

/// A response that is not stored because `Connection` names its validator is still newer than what
/// is stored for the URL: the fresh older one does not go on answering, also when the page itself
/// is kept for going back.
#[tokio::test]
async fn a_connection_listed_validator_does_not_leave_the_older_response() {
    let newer = "200 OK\r\nETag: \"v2\"\r\nConnection: etag";
    for (destination, length, kept) in [
        (RequestDestination::Image, 0, false),
        (RequestDestination::Document, 0, true),
        // Its charge is over the ceiling, its body is not.
        (RequestDestination::Document, 4000, false),
    ] {
        let url = numbered_pages(move |n| match n {
            0 => ("200 OK\r\nCache-Control: max-age=600", 0),
            _ => (newer, length),
        })
        .await;
        let cache = InMemoryHttpCache::with_limits(1024 * 1024, 4096).with_history_limit(4096);
        let (fetcher, shutdown) = spawn_with_cache(Some(Arc::new(cache)));
        for (mode, expected) in [
            (CacheMode::Default, ("page 0", false)),
            (CacheMode::Reload, ("page 1", false)),
            (
                CacheMode::ForceCache,
                if kept {
                    ("page 1", true)
                } else {
                    ("page 2", false)
                },
            ),
        ] {
            let (body, from_cache) = load(&fetcher, &url, destination, mode).await;
            assert_eq!(
                (body.as_str(), from_cache),
                expected,
                "{destination:?} {mode:?}"
            );
        }
        let (_, from_cache) = load(&fetcher, &url, destination, CacheMode::Default).await;
        assert!(!from_cache, "{destination:?}");
        shutdown.cancel();
    }
}

/// A cache of the embedder's own is not handed such pages unless it asks for them: nothing
/// changes for one written before it could.
#[tokio::test]
async fn a_cache_that_does_not_ask_for_history_pages_gets_none() {
    // Empty, so that no ceiling on the body keeps it out.
    let srv = TestServer::new()
        .route("/page", RouteConfig::ok(b""))
        .start()
        .await;
    let cache = Arc::new(PlainCache(InMemoryHttpCache::new()));
    let cfg = FetcherConfig {
        cache: Some(cache.clone()),
        ..FetcherConfig::default()
    };
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
    let shutdown = CancellationToken::new();
    tokio::spawn(fetcher.clone().run(shutdown.clone()));
    let page = RequestDestination::Document;
    load(&fetcher, &srv.url("/page"), page, CacheMode::Default).await;
    assert!(cache.0.is_empty());
    shutdown.cancel();
}

/// A streamed page behind a redirect is kept under its own URL, the one going back asks for. The
/// redirect is not kept.
#[tokio::test]
async fn a_streamed_page_behind_a_redirect_is_kept_under_its_own_url() {
    let srv = TestServer::new()
        .route("/from", RouteConfig::RedirectTo("/page".into()))
        .route("/page", RouteConfig::ok(b"a page"))
        .start()
        .await;
    let cache = Arc::new(InMemoryHttpCache::new());
    let (fetcher, shutdown) = spawn_with_cache(Some(cache.clone()));
    let req = FetchRequest::builder(Method::GET, srv.url("/from"))
        .with_destination(RequestDestination::Document)
        .with_streaming(true)
        .build();
    let FetchResult::Stream {
        peek_buf, shared, ..
    } = fetcher.fetch(req).await
    else {
        panic!("expected Stream");
    };
    let mut reader = SharedBody::combined_reader(peek_buf, shared);
    let mut body = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut body)
        .await
        .unwrap();
    assert_eq!(body, b"a page");

    let page = RequestDestination::Document;
    let back = load(&fetcher, &srv.url("/page"), page, CacheMode::ForceCache).await;
    assert_eq!(back, ("a page".to_string(), true));
    assert_eq!(srv.hit_count("/page"), 1);
    assert_eq!(cache.len(), 1);
    shutdown.cancel();
}

/// `Basic` credentials user:pass, as a header value.
const USER_PASS: &str = "Basic dXNlcjpwYXNz";

/// A raw listener and the head of every request it got. A request `refuse` gives a status line
/// and headers for is answered with those, any other with a `200` that grants a
/// credentialed `PUT` to `http://home.test`.
async fn recording_server(
    refuse: impl Fn(&str) -> Option<&'static str> + Send + 'static,
) -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let log = heads.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&chunk[..n]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let status = refuse(&head).unwrap_or(
                "200 OK\r\nAccess-Control-Allow-Origin: http://home.test\r\n\
                 Access-Control-Allow-Credentials: true\r\nAccess-Control-Allow-Methods: PUT",
            );
            log.lock().unwrap().push(head);
            let response =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    (addr, heads)
}

const PROXY_CHALLENGE: &str =
    "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"corp\"";
const PROXY_CHALLENGE_WITH_COOKIE: &str = "407 Proxy Authentication Required\r\n\
     Set-Cookie: p=1\r\nProxy-Authenticate: Basic realm=\"corp\"";

const SERVER_CHALLENGE: &str = "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"site\"";

/// Refuses every request without user:pass, as a proxy does.
fn demand_password(head: &str) -> Option<&'static str> {
    (header_in(head, "proxy-authorization").as_deref() != Some(USER_PASS))
        .then_some(PROXY_CHALLENGE)
}

fn header_in(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (n, value) = line.split_once(':')?;
        n.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

/// The header names of a request head, in wire order.
fn names_in(head: &str) -> Vec<String> {
    head.lines()
        .skip(1)
        .filter_map(|line| Some(line.split_once(':')?.0.to_ascii_lowercase()))
        .collect()
}

/// The method of each request and whether user:pass went along for the proxy.
fn sends_in(heads: &Mutex<Vec<String>>) -> Vec<(String, bool)> {
    let heads = heads.lock().unwrap();
    let send = |head: &String| {
        let answered = header_in(head, "proxy-authorization").as_deref() == Some(USER_PASS);
        (head.split(' ').next().unwrap().to_string(), answered)
    };
    heads.iter().map(send).collect()
}

fn sends(expected: &[(&str, bool)]) -> Vec<(String, bool)> {
    let own = |(method, answered): &(&str, bool)| (method.to_string(), *answered);
    expected.iter().map(own).collect()
}

/// Answers every challenge with `credentials`, counting them.
struct AnsweringCtx {
    observer: Arc<RecordingObserver>,
    credentials: Option<Credentials>,
    asked: AtomicUsize,
    // What `Set-Cookie` brought in.
    cookies: Mutex<Vec<String>>,
}

impl AnsweringCtx {
    fn new(credentials: Option<Credentials>) -> Arc<Self> {
        Arc::new(Self {
            observer: Arc::new(RecordingObserver::default()),
            credentials,
            asked: AtomicUsize::new(0),
            cookies: Mutex::new(Vec::new()),
        })
    }
}

impl FetcherContext for AnsweringCtx {
    fn observer_for(
        &self,
        _: RequestReference,
        _: RequestId,
        _: ResourceKind,
        _: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        self.observer.clone()
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
    fn cookies_for(&self, _: RequestReference, _: &Url) -> Option<String> {
        Some("session=1".into())
    }
    fn on_cookies_received(&self, _: RequestReference, _: &Url, values: &[&str]) {
        let mut cookies = self.cookies.lock().unwrap();
        cookies.extend(values.iter().map(|v| v.to_string()));
    }
    fn on_auth_challenge(&self, _: &AuthChallenge) -> Option<Credentials> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.credentials.clone()
    }
}

/// A credentialed cors `PUT` to `url` from `http://home.test`, which needs a preflight.
async fn preflighted_put(
    cfg: FetcherConfig,
    ctx: Arc<dyn FetcherContext>,
    url: &str,
) -> FetchResult {
    preflighted_put_with(cfg, ctx, url, RequestCredentials::Include).await
}

async fn preflighted_put_with(
    cfg: FetcherConfig,
    ctx: Arc<dyn FetcherContext>,
    url: &str,
    credentials: RequestCredentials,
) -> FetchResult {
    let mode = RequestMode::Cors;
    fetch_from_home(cfg, ctx, Method::PUT, url, mode, credentials).await
}

/// A request to `url` from `http://home.test`. As a `GET` it needs no preflight.
async fn fetch_from_home(
    cfg: FetcherConfig,
    ctx: Arc<dyn FetcherContext>,
    method: Method,
    url: &str,
    mode: RequestMode,
    credentials: RequestCredentials,
) -> FetchResult {
    let cfg = FetcherConfig { retry: None, ..cfg };
    let fetcher = Arc::new(Fetcher::new(cfg, ctx).unwrap());
    let shutdown = CancellationToken::new();
    tokio::spawn(fetcher.clone().run(shutdown.clone()));
    let req = FetchRequest::builder(method, Url::parse(url).unwrap())
        .with_origin(Url::parse("http://home.test/").unwrap().origin())
        .with_mode(mode)
        .with_credentials(credentials)
        .build();
    let result = fetcher.fetch(req).await;
    shutdown.cancel();
    result
}

fn through(proxy: std::net::SocketAddr) -> ProxyRule {
    ProxyRule::all(format!("http://{proxy}"))
}

/// The proxy's protection space of `PROXY_CHALLENGE`.
fn corp_space(proxy: std::net::SocketAddr) -> ProtectionSpace {
    ProtectionSpace {
        target: AuthTarget::Proxy,
        scheme: AuthScheme::Basic,
        origin: Some(format!("http://{proxy}")),
        realm: "corp".into(),
    }
}

/// `header_order` covers the preflight as it does the request it precedes, with the credentials
/// of the proxy's rule among the headers it places.
#[tokio::test]
async fn the_preflight_follows_the_header_order() {
    let (proxy, heads) = recording_server(|_| None).await;
    let cfg = FetcherConfig {
        proxy: ProxyConfig::Rules(vec![through(proxy).with_basic_auth("user", "pass")]),
        header_order: Some(vec![
            header::HOST,
            header::PROXY_AUTHORIZATION,
            header::USER_AGENT,
            header::ORIGIN,
            header::ACCEPT,
        ]),
        ..FetcherConfig::default()
    };
    let result = preflighted_put(cfg, Arc::new(NullContext), "http://away.invalid/r").await;
    assert!(!result.is_error(), "{result:?}");

    let heads = heads.lock().unwrap();
    assert!(heads[0].starts_with("OPTIONS "), "{heads:?}");
    assert_eq!(
        names_in(&heads[0]),
        [
            "host",
            "proxy-authorization",
            "user-agent",
            "origin",
            "accept",
            "access-control-request-method",
        ]
    );
    assert_eq!(names_in(&heads[1])[..5], names_in(&heads[0])[..5]);
}

/// Fetch, HTTP-network-or-cache fetch: a proxy's `407` to a preflight is answered, whatever the
/// credentials mode, from the store or else the hook. No cookies or `Authorization` go along.
#[tokio::test]
async fn a_preflight_answers_the_proxy_s_challenge() {
    let password = Credentials::basic("user", "pass");
    for stored in [true, false] {
        let (proxy, heads) = recording_server(demand_password).await;
        let store = Arc::new(InMemoryCredentialStore::new());
        if stored {
            store.store(corp_space(proxy), password.clone());
        }
        let ctx = AnsweringCtx::new((!stored).then(|| password.clone()));
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![through(proxy)]),
            credentials: Some(store.clone()),
            ..FetcherConfig::default()
        };
        let result = preflighted_put(cfg, ctx.clone(), "http://away.invalid/r").await;
        assert!(!result.is_error(), "stored: {stored}: {result:?}");

        assert_eq!(
            sends_in(&heads),
            sends(&[
                ("OPTIONS", false),
                ("OPTIONS", true),
                ("PUT", false),
                ("PUT", true),
            ]),
            "stored: {stored}"
        );
        let heads = heads.lock().unwrap();
        // The jar has a cookie to give, and the request itself carries it.
        assert!(header_in(&heads[2], "cookie").is_some());
        for head in &heads[..2] {
            assert_eq!(header_in(head, "cookie"), None);
            assert_eq!(header_in(head, "authorization"), None);
        }
        assert_eq!(ctx.asked.load(Ordering::SeqCst), usize::from(!stored));
        assert_eq!(ctx.observer.auth_required().len(), 2);
        assert_eq!(ctx.observer.cors_preflights().len(), 1);
        assert_eq!(
            store.credentials_for(&corp_space(proxy)),
            Some(password.clone())
        );
    }
}

/// Credentials the proxy refuses are dropped from the store, and a preflight is re-sent no more
/// often than the request itself would be.
#[tokio::test]
async fn a_preflight_gives_up_on_a_proxy_that_refuses_its_credentials() {
    let (proxy, heads) = recording_server(demand_password).await;
    let store = Arc::new(InMemoryCredentialStore::new());
    let wrong = Credentials::basic("user", "wrong");
    store.store(corp_space(proxy), wrong.clone());
    let ctx = AnsweringCtx::new(Some(wrong));
    let cfg = FetcherConfig {
        proxy: ProxyConfig::Rules(vec![through(proxy)]),
        credentials: Some(store.clone()),
        ..FetcherConfig::default()
    };
    let result = preflighted_put(cfg, ctx.clone(), "http://away.invalid/r").await;

    assert!(
        matches!(
            result,
            FetchResult::Error(NetError::Blocked {
                reason: BlockReason::Cors(CorsError::PreflightStatus),
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(heads.lock().unwrap().len(), 1 + MAX_AUTH_ATTEMPTS as usize);
    // The stored password was tried first, the hook asked for the rest.
    assert_eq!(
        ctx.asked.load(Ordering::SeqCst),
        MAX_AUTH_ATTEMPTS as usize - 1
    );
    assert!(store.is_empty());
    let retried: Vec<_> = ctx
        .observer
        .auth_required()
        .iter()
        .map(|(_, retried)| *retried)
        .collect();
    assert_eq!(retried, [true, true, true, false]);
}

/// Proxy credentials do not depend on the request's credentials mode, and a `407` nothing
/// answers is reported all the same, so the embedder can ask the user.
#[tokio::test]
async fn a_preflight_s_proxy_challenge_does_not_depend_on_the_credentials_mode() {
    for credentials in [RequestCredentials::Omit, RequestCredentials::SameOrigin] {
        for known in [true, false] {
            let (proxy, heads) = recording_server(demand_password).await;
            let ctx = AnsweringCtx::new(known.then(|| Credentials::basic("user", "pass")));
            let cfg = FetcherConfig {
                proxy: ProxyConfig::Rules(vec![through(proxy)]),
                ..FetcherConfig::default()
            };
            let url = "http://away.invalid/r";
            let result = preflighted_put_with(cfg, ctx.clone(), url, credentials).await;
            assert_eq!(result.is_error(), !known, "{credentials:?}: {result:?}");
            // Refused: the `OPTIONS` alone. Answered: that and the request, each sent twice.
            assert_eq!(heads.lock().unwrap().len(), if known { 4 } else { 1 });
            let events = ctx.observer.auth_required();
            assert_eq!(events.len(), if known { 2 } else { 1 });
            assert_eq!(events[0].1, known);
        }
    }
}

/// A server's own `407` or `401` to a preflight is not answered: no proxy or server credentials
/// leave for it, and the hook is not asked.
#[tokio::test]
async fn a_preflight_answers_no_challenge_of_the_server() {
    for (challenge, proxied) in [
        (PROXY_CHALLENGE, false),
        (SERVER_CHALLENGE, false),
        (SERVER_CHALLENGE, true),
    ] {
        let (addr, heads) = recording_server(move |_| Some(challenge)).await;
        let ctx = AnsweringCtx::new(Some(Credentials::basic("user", "pass")));
        let (proxy, url) = if proxied {
            let rules = ProxyConfig::Rules(vec![through(addr)]);
            (rules, "http://away.invalid/r".to_string())
        } else {
            (ProxyConfig::Disabled, format!("http://{addr}/r"))
        };
        let cfg = FetcherConfig {
            proxy,
            ..FetcherConfig::default()
        };
        assert!(preflighted_put(cfg, ctx.clone(), &url).await.is_error());
        let heads = heads.lock().unwrap();
        assert_eq!(heads.len(), 1, "{challenge} proxied: {proxied}");
        assert!(heads[0].starts_with("OPTIONS "));
        assert_eq!(ctx.asked.load(Ordering::SeqCst), 0);
    }
}

fn is_blocked_by(result: &FetchResult, error: CorsError) -> bool {
    matches!(
        result,
        FetchResult::Error(NetError::Blocked { reason: BlockReason::Cors(e), .. }) if *e == error
    )
}

/// Fetch, HTTP-network-or-cache fetch: the proxy's `407` is answered first, and the CORS check
/// gets the response after it. The `407` itself has no `Access-Control-Allow-Origin`.
#[tokio::test]
async fn a_cors_request_answers_the_proxy_s_challenge() {
    for credentials in [RequestCredentials::Omit, RequestCredentials::Include] {
        let (proxy, heads) = recording_server(demand_password).await;
        let ctx = AnsweringCtx::new(Some(Credentials::basic("user", "pass")));
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![through(proxy)]),
            ..FetcherConfig::default()
        };
        let url = "http://away.invalid/r";
        let mode = RequestMode::Cors;
        match fetch_from_home(cfg, ctx.clone(), Method::GET, url, mode, credentials).await {
            FetchResult::Buffered { meta, .. } => {
                assert_eq!(meta.status, 200);
                assert_eq!(meta.tainting, ResponseTainting::Cors);
            }
            other => panic!("expected Buffered, got {other:?}"),
        }
        assert_eq!(sends_in(&heads), sends(&[("GET", false), ("GET", true)]));
        assert_eq!(ctx.observer.auth_required().len(), 1);
    }
}

/// Answering the proxy does not excuse the response behind it from the CORS check.
#[tokio::test]
async fn the_response_after_a_proxy_challenge_gets_the_cors_check() {
    let (proxy, heads) = recording_server(|head| demand_password(head).or(Some("200 OK"))).await;
    let ctx = AnsweringCtx::new(Some(Credentials::basic("user", "pass")));
    let cfg = FetcherConfig {
        proxy: ProxyConfig::Rules(vec![through(proxy)]),
        ..FetcherConfig::default()
    };
    let (url, mode) = ("http://away.invalid/r", RequestMode::Cors);
    let credentials = RequestCredentials::Omit;
    let result = fetch_from_home(cfg, ctx, Method::GET, url, mode, credentials).await;
    assert!(
        is_blocked_by(&result, CorsError::MissingAllowOrigin),
        "{result:?}"
    );
    assert_eq!(sends_in(&heads), sends(&[("GET", false), ("GET", true)]));
}

/// A proxy's `407` nothing answers gets the CORS check after all: the request is blocked, its
/// cookies stay out of the jar, and a preflight's grant is dropped with it.
#[tokio::test]
async fn an_unanswered_proxy_challenge_to_a_cors_request_is_blocked() {
    for (method, answer, tries) in [
        (Method::GET, None, 1),
        (Method::PUT, None, 1),
        (Method::GET, Some("wrong"), 1 + MAX_AUTH_ATTEMPTS as usize),
    ] {
        // The preflight passes, only the request itself is challenged.
        let refuse =
            |head: &str| (!head.starts_with("OPTIONS ")).then_some(PROXY_CHALLENGE_WITH_COOKIE);
        let (proxy, heads) = recording_server(refuse).await;
        let ctx = AnsweringCtx::new(answer.map(|pass| Credentials::basic("user", pass)));
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![through(proxy)]),
            ..FetcherConfig::default()
        };
        let preflighted = method == Method::PUT;
        // Twice over one preflight cache: a grant that was kept would spare the second `OPTIONS`.
        for round in 1..=2 {
            let result = fetch_from_home(
                cfg.clone(),
                ctx.clone(),
                method.clone(),
                "http://away.invalid/r",
                RequestMode::Cors,
                RequestCredentials::Include,
            )
            .await;
            assert!(
                is_blocked_by(&result, CorsError::MissingAllowOrigin),
                "{method}: {result:?}"
            );
            let sent = tries + usize::from(preflighted);
            assert_eq!(heads.lock().unwrap().len(), round * sent, "{method}");
        }
        let events = ctx.observer.auth_required();
        assert_eq!(events.len(), 2 * tries);
        assert!(!events[tries - 1].1, "the last one is not answered");
        // Only an answered challenge reports its cookies.
        assert_eq!(ctx.cookies.lock().unwrap().len(), 2 * (tries - 1));
    }
}

/// The cookies of an answered challenge follow the credentials mode, on a cors request as on
/// any other.
#[tokio::test]
async fn an_answered_challenge_s_cookies_follow_the_credentials_mode() {
    for (credentials, cookies) in [
        (RequestCredentials::Include, 1),
        (RequestCredentials::Omit, 0),
    ] {
        let refuse = |head: &str| demand_password(head).map(|_| PROXY_CHALLENGE_WITH_COOKIE);
        let (proxy, _) = recording_server(refuse).await;
        let ctx = AnsweringCtx::new(Some(Credentials::basic("user", "pass")));
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![through(proxy)]),
            ..FetcherConfig::default()
        };
        let (url, mode) = ("http://away.invalid/r", RequestMode::Cors);
        let result = fetch_from_home(cfg, ctx.clone(), Method::GET, url, mode, credentials).await;
        assert!(!result.is_error(), "{result:?}");
        assert_eq!(ctx.cookies.lock().unwrap().len(), cookies);
    }
}

/// A `407` of the origin server and any `401` keep their CORS check, and are not answered on a
/// cors-tainted chain, with a preflight or without.
#[tokio::test]
async fn a_cors_request_answers_no_challenge_of_the_server() {
    for (challenge, proxied) in [
        (PROXY_CHALLENGE, false),
        (SERVER_CHALLENGE, false),
        (SERVER_CHALLENGE, true),
    ] {
        for method in [Method::GET, Method::PUT] {
            let refuse = move |head: &str| (!head.starts_with("OPTIONS ")).then_some(challenge);
            let (addr, heads) = recording_server(refuse).await;
            let ctx = AnsweringCtx::new(Some(Credentials::basic("user", "pass")));
            let (proxy, url) = if proxied {
                let rules = ProxyConfig::Rules(vec![through(addr)]);
                (rules, "http://away.invalid/r".to_string())
            } else {
                (ProxyConfig::Disabled, format!("http://{addr}/r"))
            };
            let cfg = FetcherConfig {
                proxy,
                ..FetcherConfig::default()
            };
            let mode = RequestMode::Cors;
            let credentials = RequestCredentials::Include;
            let result =
                fetch_from_home(cfg, ctx.clone(), method.clone(), &url, mode, credentials).await;
            assert!(
                is_blocked_by(&result, CorsError::MissingAllowOrigin),
                "{method} {challenge}: {result:?}"
            );
            let sent = 1 + usize::from(method == Method::PUT);
            assert_eq!(heads.lock().unwrap().len(), sent);
            assert_eq!(ctx.asked.load(Ordering::SeqCst), 0);
        }
    }
}

/// A no-cors request has no CORS check: its proxy is answered, and a `407` nothing answers is
/// the opaque response.
#[tokio::test]
async fn a_no_cors_request_answers_the_proxy_s_challenge() {
    for known in [true, false] {
        let (proxy, heads) = recording_server(demand_password).await;
        let ctx = AnsweringCtx::new(known.then(|| Credentials::basic("user", "pass")));
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![through(proxy)]),
            ..FetcherConfig::default()
        };
        let (url, mode) = ("http://away.invalid/r", RequestMode::NoCors);
        let credentials = RequestCredentials::Omit;
        match fetch_from_home(cfg, ctx, Method::GET, url, mode, credentials).await {
            FetchResult::Buffered { meta, .. } => {
                assert_eq!(meta.status, if known { 200 } else { 407 });
                assert_eq!(meta.tainting, ResponseTainting::Opaque);
            }
            other => panic!("expected Buffered, got {other:?}"),
        }
        assert_eq!(heads.lock().unwrap().len(), 1 + usize::from(known));
    }
}

/// A redirect to another origin is on a cors-tainted chain from there on, and that hop's proxy
/// is answered too. Without credentials it is blocked.
#[tokio::test]
async fn a_redirect_hop_answers_the_proxy_s_challenge() {
    const TO_AWAY: &str = "302 Found\r\nLocation: http://away.invalid/r";
    for known in [true, false] {
        // Without credentials only the second hop is challenged.
        let refuse = move |head: &str| match head.contains("http://home.test/start") {
            true if known => demand_password(head).or(Some(TO_AWAY)),
            true => Some(TO_AWAY),
            false => demand_password(head),
        };
        let (proxy, heads) = recording_server(refuse).await;
        let ctx = AnsweringCtx::new(known.then(|| Credentials::basic("user", "pass")));
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![through(proxy)]),
            ..FetcherConfig::default()
        };
        let (url, mode) = ("http://home.test/start", RequestMode::Cors);
        let credentials = RequestCredentials::Omit;
        let result = fetch_from_home(cfg, ctx, Method::GET, url, mode, credentials).await;
        if known {
            assert!(!result.is_error(), "{result:?}");
            assert_eq!(
                sends_in(&heads),
                sends(&[("GET", false), ("GET", true), ("GET", false), ("GET", true)])
            );
        } else {
            assert!(
                is_blocked_by(&result, CorsError::MissingAllowOrigin),
                "{result:?}"
            );
            assert_eq!(sends_in(&heads), sends(&[("GET", false), ("GET", false)]));
        }
    }
}

/// The names of the preflight events and `RequestSent` recorded, in order.
fn preflight_events(observer: &RecordingObserver) -> Vec<String> {
    let mut names = observer.event_names();
    names.retain(|name| name.starts_with("CorsPreflight") || name == "RequestSent");
    names
}

/// Each `OPTIONS` is reported with the headers it goes out with, in their order, a re-send after
/// a proxy's `407` too. Only `host` is left out, as in `RequestSent`, unless it is ordered.
#[tokio::test]
async fn each_preflight_send_reports_its_headers() {
    let order = vec![header::ORIGIN, header::USER_AGENT, header::HOST];
    for challenged in [false, true] {
        for order in [None, Some(order.clone())] {
            let refuse = move |head: &str| demand_password(head).filter(|_| challenged);
            let (proxy, heads) = recording_server(refuse).await;
            let ctx = AnsweringCtx::new(Some(Credentials::basic("user", "pass")));
            let ordered = order.is_some();
            let cfg = FetcherConfig {
                proxy: ProxyConfig::Rules(vec![through(proxy)]),
                header_order: order,
                ..FetcherConfig::default()
            };
            let result = preflighted_put(cfg, ctx.clone(), "http://away.invalid/r").await;
            assert!(!result.is_error(), "{result:?}");

            let mut expected = vec!["CorsPreflight", "CorsPreflightSent"];
            expected.extend(challenged.then_some("CorsPreflightSent"));
            expected.extend(["CorsPreflightDone", "RequestSent"]);
            expected.extend(challenged.then_some("RequestSent"));
            assert_eq!(preflight_events(&ctx.observer), expected);

            let reported = ctx.observer.cors_preflights_sent();
            let heads = heads.lock().unwrap();
            for ((url, headers), head) in reported.iter().zip(heads.iter()) {
                assert!(head.starts_with("OPTIONS "));
                assert_eq!(url.as_str(), "http://away.invalid/r");
                let mut sent = names_in(head);
                if !ordered {
                    sent.retain(|name| name != "host");
                }
                let names: Vec<_> = headers.keys().map(|name| name.to_string()).collect();
                assert_eq!(names, sent, "challenged: {challenged}");
                for (name, value) in headers {
                    let value = value.to_str().unwrap().to_string();
                    assert_eq!(header_in(head, name.as_str()), Some(value));
                }
            }
            if challenged {
                assert!(!reported[0].1.contains_key(header::PROXY_AUTHORIZATION));
                let password = &reported[1].1[header::PROXY_AUTHORIZATION];
                assert_eq!(password, USER_PASS);
                assert!(password.is_sensitive());
            }
        }
    }
}

/// The credentials of the proxy's rule are reported, marked sensitive as in `RequestSent`.
#[tokio::test]
async fn a_preflight_reports_the_configured_proxy_credentials() {
    let (proxy, _) = recording_server(|_| None).await;
    let ctx = AnsweringCtx::new(None);
    let cfg = FetcherConfig {
        proxy: ProxyConfig::Rules(vec![through(proxy).with_basic_auth("user", "pass")]),
        ..FetcherConfig::default()
    };
    let result = preflighted_put(cfg, ctx.clone(), "http://away.invalid/r").await;
    assert!(!result.is_error(), "{result:?}");
    let (_, headers) = &ctx.observer.cors_preflights_sent()[0];
    let password = &headers[header::PROXY_AUTHORIZATION];
    assert_eq!(password, USER_PASS);
    assert!(password.is_sensitive());
}

/// A refused preflight was sent, and is reported so. The request it asked for was not.
#[tokio::test]
async fn a_refused_preflight_reports_its_send() {
    let (addr, _) = recording_server(|_| Some("403 Forbidden")).await;
    let ctx = AnsweringCtx::new(None);
    let cfg = FetcherConfig {
        proxy: ProxyConfig::Disabled,
        ..FetcherConfig::default()
    };
    let result = preflighted_put(cfg, ctx.clone(), &format!("http://{addr}/r")).await;
    assert!(
        is_blocked_by(&result, CorsError::PreflightStatus),
        "{result:?}"
    );
    assert_eq!(
        preflight_events(&ctx.observer),
        ["CorsPreflight", "CorsPreflightSent", "CorsPreflightDone"]
    );
}

/// A cached grant spares the `OPTIONS`, and with it every preflight event.
#[tokio::test]
async fn a_cached_grant_reports_no_preflight_send() {
    let (addr, heads) = recording_server(|_| None).await;
    // The preflight cache is shared by the two fetchers these make.
    let cfg = FetcherConfig {
        proxy: ProxyConfig::Disabled,
        ..FetcherConfig::default()
    };
    let url = format!("http://{addr}/r");
    let first = AnsweringCtx::new(None);
    preflighted_put(cfg.clone(), first.clone(), &url).await;
    assert_eq!(first.observer.cors_preflights_sent().len(), 1);
    let second = AnsweringCtx::new(None);
    preflighted_put(cfg, second.clone(), &url).await;
    assert_eq!(preflight_events(&second.observer), ["RequestSent"]);
    assert_eq!(heads.lock().unwrap().len(), 3);
}
