//! A panic in the task of a fetch, in the embedder's code it calls or in its own, ends that fetch
//! and leaves nobody waiting. Requires `--features test-support`.

use futures_util::StreamExt;
use gosub_sonar::net::shared_body::ReaderOptions;
use gosub_sonar::net::test_support::{CacheRouteOptions, RecordingObserver};
use gosub_sonar::net::test_support::{RouteConfig, TestServer, TestServerHandle};
use gosub_sonar::{
    AuthChallenge, CacheEntry, CacheKey, Credentials, DnsResolver, FetchRequest, FetchResult,
    Fetcher, FetcherConfig, FetcherContext, HttpCache, InMemoryHttpCache, Initiator, NetError,
    NetEvent, NetObserver, RequestId, RequestReference, Resolving, ResourceKind, SharedBody,
};
use http::Method;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use url::Url;

const PANICKED: &str = "net error: the task panicked";

/// Past the peek window, so a stream has a body to read.
static BODY: [u8; 64 * 1024] = [b'x'; 64 * 1024];

/// The embedder's side of a fetcher, which panics once: in the hook called `at`, and not before
/// `requests` requests are waiting for the fetch.
struct Embedder {
    at: &'static str,
    requests: usize,
    armed: AtomicBool,
    /// Whether the observers panic, on every event.
    observers_panic: bool,
    observers: Mutex<Vec<Arc<RecordingObserver>>>,
    ended: AtomicUsize,
    cache: InMemoryHttpCache,
    puts: AtomicUsize,
}

impl Embedder {
    fn new(at: &'static str, requests: usize) -> Arc<Self> {
        Arc::new(Self::build(at, requests, false))
    }

    fn build(at: &'static str, requests: usize, observers_panic: bool) -> Self {
        Self {
            at,
            requests,
            armed: AtomicBool::new(true),
            observers_panic,
            observers: Mutex::default(),
            ended: AtomicUsize::new(0),
            cache: InMemoryHttpCache::new(),
            puts: AtomicUsize::new(0),
        }
    }

    fn called(&self, hook: &str) {
        if hook != self.at || !self.armed.swap(false, Ordering::SeqCst) {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.all_wait() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("in {hook}, of http://panic.test/s3cret");
    }

    /// Whether `requests` requests are waiting for the fetch.
    fn all_wait(&self) -> bool {
        self.observers.lock().unwrap().len() >= self.requests
    }

    /// Waits until the first request has had an event called `name`.
    async fn until_heard(&self, name: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let first = self.observers.lock().unwrap().first().cloned();
            if first.is_some_and(|o| o.event_names().iter().any(|n| n == name)) {
                return;
            }
            assert!(Instant::now() < deadline, "no {name}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The events of each request, once `requests` have ended.
    async fn events(&self) -> Vec<Arc<RecordingObserver>> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.ended.load(Ordering::SeqCst) < self.requests {
            assert!(Instant::now() < deadline, "{}: no end", self.at);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.observers.lock().unwrap().clone()
    }
}

/// Records, and then panics if it is to.
struct Observer {
    record: Arc<RecordingObserver>,
    panics: bool,
}

impl NetObserver for Observer {
    fn on_event(&self, ev: NetEvent) {
        self.record.on_event(ev);
        if self.panics {
            panic!("an observer that panics");
        }
    }
    fn body_capture_limit(&self, _: &http::HeaderMap, _: Option<u64>) -> Option<usize> {
        if self.panics {
            panic!("an observer that panics");
        }
        None
    }
}

impl FetcherContext for Embedder {
    fn observer_for(
        &self,
        _: RequestReference,
        _: RequestId,
        _: ResourceKind,
        _: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        let record = Arc::new(RecordingObserver::new());
        self.observers.lock().unwrap().push(record.clone());
        Arc::new(Observer {
            record,
            panics: self.observers_panic,
        })
    }
    fn on_ref_active(&self, _: RequestReference) {
        if self.observers_panic {
            panic!("a context that panics");
        }
    }
    fn on_ref_done(&self, _: RequestReference) {
        self.ended.fetch_add(1, Ordering::SeqCst);
        if self.observers_panic {
            panic!("a context that panics");
        }
    }
    fn is_url_allowed(&self, url: &Url) -> bool {
        if url.path() == "/target" {
            self.called("url policy");
        }
        true
    }
    fn cookies_for(&self, _: RequestReference, _: &Url) -> Option<String> {
        self.called("cookie jar");
        None
    }
    fn on_auth_challenge(&self, _: &AuthChallenge) -> Option<Credentials> {
        self.called("auth hook");
        Some(Credentials::basic("u", "p"))
    }
}

impl HttpCache for Embedder {
    fn get(&self, key: &CacheKey) -> Vec<Arc<CacheEntry>> {
        self.called("cache get");
        self.cache.get(key)
    }
    fn put(&self, key: CacheKey, entry: Arc<CacheEntry>) -> bool {
        if self.puts.fetch_add(1, Ordering::SeqCst) > 0 {
            self.called("second cache put");
        }
        self.called("cache put");
        self.cache.put(key, entry)
    }
    fn invalidate(&self, key: &CacheKey) {
        self.cache.invalidate(key);
    }
    fn clear(&self) {
        self.cache.clear();
    }
}

struct Resolver(Arc<Embedder>);

impl DnsResolver for Resolver {
    fn resolve(&self, _: &str) -> Resolving {
        let embedder = self.0.clone();
        Box::pin(async move {
            embedder.called("resolver");
            // No request joins a streamed fetch once its response is there.
            let deadline = Instant::now() + Duration::from_secs(5);
            while !embedder.all_wait() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Ok(vec![([127, 0, 0, 1], 0).into()])
        })
    }
}

async fn server() -> TestServerHandle {
    TestServer::new()
        .route(
            "/page",
            RouteConfig::Cacheable(CacheRouteOptions::max_age(60, BODY)),
        )
        .route("/redirect", RouteConfig::redirect_to("/target"))
        .route("/target", RouteConfig::ok(BODY))
        .route(
            "/auth",
            RouteConfig::require_auth("Basic realm=\"r\"", "Basic dTpw", BODY),
        )
        .route(
            "/stale",
            RouteConfig::ok_with_headers(
                &[("Cache-Control", "max-age=0, stale-while-revalidate=600")],
                BODY,
            ),
        )
        .route(
            "/stall",
            RouteConfig::stall_mid_body(8 * 1024, Duration::from_secs(30)),
        )
        .route("/hang", RouteConfig::hang_after_connect())
        .start()
        .await
}

/// A fetcher on `embedder` with room for one fetch at a time, so one that keeps its slots stops
/// the next.
fn fetcher(embedder: &Arc<Embedder>) -> Arc<Fetcher> {
    let config = FetcherConfig {
        global_slots: 1,
        retry: None,
        cache: Some(embedder.clone()),
        dns_resolver: Some(Arc::new(Resolver(embedder.clone()))),
        ..FetcherConfig::default()
    };
    Arc::new(Fetcher::new(config, embedder.clone()).unwrap())
}

fn request(url: &Url, streaming: bool) -> FetchRequest {
    let mut req = FetchRequest::builder(Method::GET, url.clone())
        .with_origin(url.origin())
        .build();
    req.streaming = streaming;
    req
}

/// The body `result` comes to, a stream read to its end, or its error.
async fn body_of(result: FetchResult) -> Result<Vec<u8>, NetError> {
    match result {
        FetchResult::Buffered { body, .. } => Ok(body.to_vec()),
        FetchResult::Stream {
            peek_buf, shared, ..
        } => {
            let mut body = Vec::new();
            SharedBody::combined_reader(peek_buf, shared)
                .read_to_end(&mut body)
                .await?;
            Ok(body)
        }
        FetchResult::Error(e) => Err(e),
    }
}

/// `body_of` of the fetch of `req`, or "waits" in place of an answer that does not come.
async fn answer(fetcher: &Fetcher, req: FetchRequest) -> Result<Vec<u8>, String> {
    let fetch = async { body_of(fetcher.fetch(req).await).await };
    match tokio::time::timeout(Duration::from_secs(8), fetch).await {
        Ok(Ok(body)) => Ok(body),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("waits".into()),
    }
}

/// How many of `events` end a request.
fn ends(events: &[String]) -> usize {
    let end = |name: &&String| matches!(name.as_str(), "Finished" | "Failed" | "Cancelled");
    events.iter().filter(end).count()
}

/// Every request that shares the fetch gets the error, streamed or not, and hears `Failed` once.
/// The next request for the URL is fetched, in the one slot there is. An observer that panics as
/// well, while the first panic unwinds, does not abort the process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_panic_in_a_hook_ends_the_fetch_for_everyone() {
    let srv = server().await;
    for (hook, path) in [
        ("cookie jar", "/page"),
        ("cache get", "/page"),
        ("resolver", "/page"),
        ("cache put", "/page"),
        ("url policy", "/redirect"),
        ("auth hook", "/auth"),
    ] {
        for (streaming, observers_panic) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let case = format!("{hook}, streaming {streaming}, observers panic {observers_panic}");
            let embedder = Arc::new(Embedder::build(hook, 3, observers_panic));
            let fetcher = fetcher(&embedder);
            tokio::spawn(fetcher.clone().run(CancellationToken::new()));
            let mut url = srv.url(path);
            url.set_host(Some("panic.test")).unwrap();

            let answers = tokio::join!(
                answer(&fetcher, request(&url, streaming)),
                answer(&fetcher, request(&url, false)),
                answer(&fetcher, request(&url, streaming)),
            );
            for answer in [answers.0, answers.1, answers.2] {
                assert_eq!(answer, Err(PANICKED.into()), "{case}");
            }
            for request in embedder.events().await {
                let events = request.event_names();
                assert_eq!(events.last().unwrap(), "Failed", "{case}: {events:?}");
                assert_eq!(ends(&events), 1, "{case}: {events:?}");
                assert_eq!(request.failures(), [PANICKED], "{case}");
            }

            let later = answer(&fetcher, request(&url, streaming)).await;
            assert_eq!(later.as_deref(), Ok(&BODY[..]), "{case}");
        }
    }
}

/// The caller of a background refresh is nobody, but the next refresh of the URL is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_background_refresh_that_panics_is_followed_by_the_next() {
    let srv = server().await;
    let embedder = Embedder::new("second cache put", 0);
    let fetcher = fetcher(&embedder);
    tokio::spawn(fetcher.clone().run(CancellationToken::new()));
    let url = srv.url("/stale");

    let deadline = Instant::now() + Duration::from_secs(8);
    while embedder.puts.load(Ordering::SeqCst) < 3 {
        assert!(Instant::now() < deadline, "not refreshed again");
        let body = answer(&fetcher, request(&url, false)).await;
        assert_eq!(body.as_deref(), Ok(&BODY[..]));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let failures = |o: &Arc<RecordingObserver>| o.failures();
    let failed: Vec<_> = embedder.events().await.iter().flat_map(failures).collect();
    assert_eq!(failed, [PANICKED]);
}

/// Observers, `on_ref_active` and `on_ref_done` that panic on every call take nothing away from the
/// requests, and still get the events that come after a panic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_observer_that_panics_does_not_end_the_fetch() {
    let srv = server().await;
    for streaming in [false, true] {
        let embedder = Arc::new(Embedder::build("nowhere", 3, true));
        let fetcher = fetcher(&embedder);
        tokio::spawn(fetcher.clone().run(CancellationToken::new()));
        let url = srv.url("/page");

        let answers = tokio::join!(
            answer(&fetcher, request(&url, streaming)),
            answer(&fetcher, request(&url, false)),
            answer(&fetcher, request(&url, streaming)),
        );
        for answer in [answers.0, answers.1, answers.2] {
            assert_eq!(answer.as_deref(), Ok(&BODY[..]), "streaming {streaming}");
        }
        for request in embedder.events().await {
            let events = request.event_names();
            assert_eq!(events.first().unwrap(), "Accepted", "{events:?}");
            assert_eq!(events.last().unwrap(), "Finished", "{events:?}");
            assert_eq!(ends(&events), 1, "{events:?}");
        }
    }
}

/// The event after which a fetch waits for the server: for the rest of a streamed body, or for the
/// response.
fn under_way(streaming: bool) -> &'static str {
    if streaming {
        "Progress"
    } else {
        "RequestSent"
    }
}

/// The runtime a fetch ran on is gone, while its caller is on another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetch_dropped_with_its_runtime_is_cancelled() {
    let srv = server().await;
    for (path, streaming) in [("/hang", false), ("/stall", false), ("/stall", true)] {
        let case = format!("{path}, streaming {streaming}");
        let embedder = Embedder::new("nowhere", 1);
        let fetcher = fetcher(&embedder);
        // One worker: a second one can still run the fetch while the first drops its connection,
        // and then the fetch fails with that.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.spawn(fetcher.clone().run(CancellationToken::new()));

        let pending = tokio::spawn({
            let (fetcher, req) = (fetcher.clone(), request(&srv.url(path), streaming));
            async move { answer(&fetcher, req).await }
        });
        embedder.until_heard(under_way(streaming)).await;
        runtime.shutdown_background();

        let error = pending.await.unwrap().unwrap_err();
        assert!(error.starts_with("net error: cancelled"), "{case}: {error}");
        let events = embedder.events().await[0].event_names();
        assert_eq!(events.last().unwrap(), "Cancelled", "{case}: {events:?}");
    }
}

/// The same when the thread that owns the runtime drops it because it panicked: that is no panic
/// of the fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetch_dropped_by_a_thread_that_panics_is_cancelled() {
    let srv = server().await;
    for (path, streaming) in [("/hang", false), ("/stall", true)] {
        let embedder = Embedder::new("nowhere", 1);
        let fetcher = fetcher(&embedder);
        let pending = tokio::spawn({
            let (fetcher, req) = (fetcher.clone(), request(&srv.url(path), streaming));
            async move { answer(&fetcher, req).await }
        });
        let owner = std::thread::spawn({
            let embedder = embedder.clone();
            move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    tokio::spawn(fetcher.run(CancellationToken::new()));
                    embedder.until_heard(under_way(streaming)).await;
                });
                panic!("the owner of the runtime");
            }
        });

        let error = pending.await.unwrap().unwrap_err();
        assert!(owner.join().is_err());
        assert!(error.starts_with("net error: cancelled"), "{path}: {error}");
        let events = embedder.events().await[0].event_names();
        assert_eq!(events.last().unwrap(), "Cancelled", "{path}: {events:?}");
    }
}

/// A body read from a reader of the caller's own ends when that reader panics, for a subscriber
/// that is waiting and for one that comes afterwards.
#[tokio::test]
async fn a_reader_that_panics_ends_the_body() {
    struct Panics;
    impl tokio::io::AsyncRead for Panics {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            panic!("a reader that panics");
        }
    }
    let body = SharedBody::from_reader(Panics, ReaderOptions::default());
    let mut waiting = body.subscribe_stream();
    let read = async {
        let first = waiting.next().await;
        let mut late = body.subscribe_stream();
        [first, late.next().await]
    };
    for item in tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("an end")
    {
        assert_eq!(item.unwrap().unwrap_err().to_string(), PANICKED);
    }
}
