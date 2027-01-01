//! A caller that cancels its request after it was handed the stream: its readers end, the download
//! stops when nobody else reads it, and the events say the same.
//! Requires `--features test-support`.

use futures_util::StreamExt;
use gosub_sonar::net::shared_body::ReaderOptions;
use gosub_sonar::net::test_support::{CacheRouteOptions, RecordingObserver};
use gosub_sonar::net::test_support::{RouteConfig, TestServer, TestServerHandle};
use gosub_sonar::{
    FetchRequest, FetchResult, Fetcher, FetcherConfig, FetcherContext, InMemoryHttpCache,
    Initiator, NetError, NetObserver, PeekBuf, RequestId, RequestReference, ResourceKind,
    SharedBody,
};
use http::Method;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

/// More than the queue of a reader holds, so a reader that does not read holds up the download.
const LONG: usize = 3 * 1024 * 1024;

/// More than the queue of a reader holds, and less than the long body.
const REPLAY: usize = 1024 * 1024;

/// Past the peek window, and small enough for the queue of a reader.
const PAGE: usize = 64 * 1024;

const BY_CALLER: &str = "net error: cancelled: cancelled by the caller";

/// Records each request's events apart, and counts the `on_ref_done`.
#[derive(Default)]
struct Embedder {
    logs: Mutex<HashMap<RequestId, Arc<RecordingObserver>>>,
    done: AtomicUsize,
}

impl FetcherContext for Embedder {
    fn observer_for(
        &self,
        _: RequestReference,
        id: RequestId,
        _: ResourceKind,
        _: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        let log = Arc::new(RecordingObserver::new());
        self.logs.lock().unwrap().insert(id, log.clone());
        log
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {
        self.done.fetch_add(1, Ordering::SeqCst);
    }
}

/// A server and a fetcher with room for one fetch at a time: one that goes on stops the next.
struct Setup {
    srv: TestServerHandle,
    embedder: Arc<Embedder>,
    fetcher: Arc<Fetcher>,
    shutdown: CancellationToken,
}

impl Setup {
    async fn new() -> Self {
        let setup = Self::idle().await;
        setup.run();
        setup
    }

    fn run(&self) {
        tokio::spawn(self.fetcher.clone().run(self.shutdown.clone()));
    }

    /// Not running yet, so requests wait.
    async fn idle() -> Self {
        let cacheable =
            |len| RouteConfig::Cacheable(CacheRouteOptions::max_age(60, vec![b'x'; len]));
        let srv = TestServer::new()
            .route("/long", cacheable(LONG))
            .route("/page", cacheable(PAGE))
            .route(
                "/slow",
                RouteConfig::chunked_with_delay(
                    vec![&[b'x'; LONG / 192]; 192],
                    Duration::from_millis(2),
                ),
            )
            .route(
                "/dribble",
                RouteConfig::chunked_with_delay(
                    vec![&[b'x'; PAGE / 16]; 16],
                    Duration::from_millis(20),
                ),
            )
            .route("/small", RouteConfig::ok(vec![b'x'; 1024]))
            .route(
                "/stall",
                RouteConfig::stall_mid_body(8 * 1024, Duration::from_secs(30)),
            )
            .route("/next", RouteConfig::ok("next"))
            .start()
            .await;
        let embedder = Arc::new(Embedder::default());
        let config = FetcherConfig {
            global_slots: 1,
            retry: None,
            stream_replay_limit: REPLAY,
            cache: Some(Arc::new(InMemoryHttpCache::new())),
            ..FetcherConfig::default()
        };
        let fetcher = Arc::new(Fetcher::new(config, embedder.clone()).unwrap());
        let shutdown = CancellationToken::new();
        Self {
            srv,
            embedder,
            fetcher,
            shutdown,
        }
    }

    async fn submit(&self, path: &str, streaming: bool) -> Caller {
        let url = self.srv.url(path);
        let req = FetchRequest::builder(Method::GET, url.clone())
            .with_origin(url.origin())
            .with_streaming(streaming)
            .build();
        self.submit_request(req).await
    }

    async fn submit_request(&self, req: FetchRequest) -> Caller {
        let (tx, result) = oneshot::channel();
        let (id, cancel) = (req.req_id, CancellationToken::new());
        self.fetcher.submit(req, cancel.clone(), tx).await;
        Caller { id, cancel, result }
    }

    /// Two callers of one fetch, and what they fetch from.
    async fn with_two(path: &str, streaming: (bool, bool)) -> (Self, Caller, Caller) {
        // The second has to be there before the first is answered.
        let setup = Self::idle().await;
        let a = setup.submit(path, streaming.0).await;
        let b = setup.submit(path, streaming.1).await;
        setup.run();
        (setup, a, b)
    }

    fn events(&self, caller: RequestId) -> Vec<String> {
        let logs = self.embedder.logs.lock().unwrap();
        logs.get(&caller)
            .map(|l| l.event_names())
            .unwrap_or_default()
    }

    /// Waits until the request has ended, and a while longer for a second end. Returns the ends.
    async fn ends(&self, caller: RequestId) -> Vec<String> {
        let is_end = |n: &String| matches!(n.as_str(), "Finished" | "Failed" | "Cancelled");
        within("an end", async {
            while !self.events(caller).iter().any(is_end) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        self.events(caller).into_iter().filter(is_end).collect()
    }

    /// The only slot is free: the next fetch gets its answer.
    async fn next_is_served(&self, case: &str) {
        let next = self.submit("/next", false).await;
        let result = within(case, next.result).await.unwrap();
        assert!(matches!(result, FetchResult::Buffered { .. }), "{case}");
    }
}

struct Caller {
    id: RequestId,
    cancel: CancellationToken,
    result: oneshot::Receiver<FetchResult>,
}

impl Caller {
    async fn stream(self) -> (RequestId, CancellationToken, PeekBuf, Arc<SharedBody>) {
        let result = within("a result", self.result).await.unwrap();
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = result
        else {
            panic!("expected a stream, got {result:?}");
        };
        (self.id, self.cancel, peek_buf, shared)
    }
}

async fn within<T>(what: &str, wait: impl std::future::Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(5), wait).await {
        Ok(done) => done,
        Err(_) => panic!("waits: {what}"),
    }
}

/// The length of the body, or the error it ends with.
async fn read(peek_buf: PeekBuf, shared: Arc<SharedBody>) -> Result<usize, String> {
    let mut body = Vec::new();
    let mut reader = SharedBody::combined_reader(peek_buf, shared);
    match within("the body", reader.read_to_end(&mut body)).await {
        Ok(_) => Ok(body.len()),
        Err(e) => Err(NetError::from(e).to_string()),
    }
}

/// Every reader of the request ends with the cancel, whatever its kind: one that waits for more,
/// one that was not read yet and one made afterwards. Kept as they are, they hold up nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_ends_every_reader_of_the_request() {
    let setup = Setup::new().await;
    let (id, cancel, peek_buf, shared) = setup.submit("/stall", true).await.stream().await;
    let clone = Arc::new(SharedBody::clone(&shared));
    let streams = || {
        [
            ("stream", shared.subscribe_stream()),
            ("own queue", shared.subscribe_with_cap(1)),
            ("lossy", shared.subscribe_lossy()),
            ("live", shared.subscribe_live()),
            ("of a clone", clone.subscribe_stream()),
        ]
    };
    let readers = || {
        [
            SharedBody::combined_reader(peek_buf.clone(), shared.clone()),
            SharedBody::combined_reader_lossy(peek_buf.clone(), shared.clone()),
        ]
    };

    let unread = (streams(), readers());
    let mut waiting = tokio::task::JoinSet::new();
    for (kind, mut stream) in streams() {
        waiting.spawn(async move {
            loop {
                match stream.next().await {
                    Some(Ok(_)) => {}
                    end => return (kind, end.map(|e| e.unwrap_err().to_string())),
                }
            }
        });
    }
    for mut reader in readers() {
        waiting.spawn(async move {
            let error = reader.read_to_end(&mut Vec::new()).await.unwrap_err();
            ("combined", Some(NetError::from(error).to_string()))
        });
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    cancel.cancel();

    while let Some(ended) = within("a reader that waits", waiting.join_next()).await {
        let (kind, end) = ended.unwrap();
        assert_eq!(end.as_deref(), Some(BY_CALLER), "waiting: {kind}");
    }
    assert_eq!(setup.ends(id).await, ["Cancelled"]);
    setup.next_is_served("readers are kept").await;

    let (unread, unread_readers) = unread;
    for (when, streams) in [("unread", unread), ("made afterwards", streams())] {
        for (kind, mut stream) in streams {
            let first = within(kind, stream.next()).await.unwrap();
            assert_eq!(first.unwrap_err().to_string(), BY_CALLER, "{when}: {kind}");
            assert!(within(kind, stream.next()).await.is_none(), "{when}");
        }
    }
    for mut reader in unread_readers.into_iter().chain(readers()) {
        let mut body = Vec::new();
        let error = within("combined", reader.read_to_end(&mut body)).await;
        assert_eq!(NetError::from(error.unwrap_err()).to_string(), BY_CALLER);
        assert_eq!(body.len(), peek_buf.len(), "the caller has the peek");
    }
}

/// The cancel counts until the request has ended, and then no more. Either way what the caller
/// reads is what its one end event says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stream_ends_as_the_events_say() {
    let setup = Setup::new().await;

    // Nobody subscribed yet, so the body has not ended even when all of it is in the peek.
    for path in ["/small", "/page", "/long"] {
        let (id, cancel, peek_buf, shared) = setup.submit(path, true).await.stream().await;
        cancel.cancel();
        assert_eq!(setup.ends(id).await, ["Cancelled"], "{path}");
        assert_eq!(read(peek_buf, shared).await, Err(BY_CALLER.into()));
    }

    // The caller has not taken its result yet.
    let caller = setup.submit("/stall", true).await;
    within("the answer", async {
        while caller.result.is_empty() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    caller.cancel.cancel();
    assert_eq!(setup.ends(caller.id).await, ["Cancelled"]);
    let (_, _, peek_buf, shared) = caller.stream().await;
    assert_eq!(read(peek_buf, shared).await, Err(BY_CALLER.into()));

    // The body arrived whole, and the caller has yet to read it.
    let (id, cancel, peek_buf, shared) = setup.submit("/page", true).await.stream().await;
    let _starts = shared.subscribe_stream();
    assert_eq!(setup.ends(id).await, ["Finished"]);
    cancel.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(setup.ends(id).await, ["Finished"]);
    assert_eq!(read(peek_buf, shared).await, Ok(PAGE));

    // The body failed first.
    let req = FetchRequest::builder(Method::GET, setup.srv.url("/stall"))
        .with_streaming(true)
        .with_read_idle_timeout(Duration::from_millis(50))
        .build();
    let (id, cancel, peek_buf, shared) = setup.submit_request(req).await.stream().await;
    let _starts = shared.subscribe_stream();
    assert_eq!(setup.ends(id).await, ["Failed"]);
    cancel.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let error = read(peek_buf, shared).await.unwrap_err();
    assert!(error.contains("read idle timeout"), "{error}");

    // The fetcher shuts down at the same time.
    let (id, cancel, peek_buf, shared) = setup.submit("/stall", true).await.stream().await;
    let reading = tokio::spawn(read(peek_buf, shared));
    tokio::time::sleep(Duration::from_millis(50)).await;
    setup.shutdown.cancel();
    cancel.cancel();
    let error = reading.await.unwrap().unwrap_err();
    assert!(error.starts_with("net error: cancelled"), "{error}");
    assert_eq!(setup.ends(id).await, ["Cancelled"]);
}

/// The same with the cancel at any moment of the body, also right at its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_that_races_the_end_agrees_with_the_events() {
    let setup = Setup::new().await;
    // From the cache after this, so without a connection each.
    let (_, _, peek_buf, shared) = setup.submit("/page", true).await.stream().await;
    assert_eq!(read(peek_buf, shared).await, Ok(PAGE));

    for round in 0..200 {
        let (id, cancel, peek_buf, shared) = setup.submit("/page", true).await.stream().await;
        let reading = tokio::spawn(read(peek_buf, shared));
        // A timer is too coarse for this.
        let wait = Duration::from_micros(round % 50 * 5);
        let started = Instant::now();
        while started.elapsed() < wait {
            std::hint::spin_loop();
        }
        cancel.cancel();
        let end = match reading.await.unwrap() {
            Ok(PAGE) => "Finished",
            Err(e) if e == BY_CALLER => "Cancelled",
            other => panic!("round {round}: {other:?}"),
        };
        assert_eq!(setup.ends(id).await, [end], "round {round}");
    }
    assert_eq!(setup.srv.hit_count("/page"), 1);
}

/// The other caller of a shared fetch gets the whole body, streamed or buffered, whichever of the
/// two started it. The one that cancelled keeps a stream it does not read, which held it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_other_callers_of_the_fetch_read_on() {
    for (cancel_first, other_streams) in
        [(true, true), (false, true), (true, false), (false, false)]
    {
        let case = format!("cancel first {cancel_first}, other streams {other_streams}");
        let streaming = if cancel_first {
            (true, other_streams)
        } else {
            (other_streams, true)
        };
        // Collecting starts at once, and must not get past the replay limit before the stream
        // that is not read holds it up.
        let path = if other_streams { "/long" } else { "/slow" };
        let (setup, a, b) = Setup::with_two(path, streaming).await;
        let (quits, stays) = if cancel_first { (a, b) } else { (b, a) };

        let (quitter, cancel, _, shared) = quits.stream().await;
        let mut unread = shared.subscribe_stream();
        let stayer = stays.id;
        let reading = tokio::spawn(async move {
            if other_streams {
                let (_, _, peek_buf, shared) = stays.stream().await;
                return read(peek_buf, shared).await;
            }
            match within("the buffered body", stays.result).await.unwrap() {
                FetchResult::Buffered { body, .. } => Ok(body.len()),
                other => panic!("expected a body, got {other:?}"),
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!reading.is_finished(), "{case}: nothing held it up");
        cancel.cancel();

        assert_eq!(reading.await.unwrap(), Ok(LONG), "{case}");
        assert_eq!(setup.ends(stayer).await, ["Finished"], "{case}");
        assert_eq!(setup.ends(quitter).await, ["Cancelled"], "{case}");
        let first = within("unread", unread.next()).await.unwrap();
        assert_eq!(first.unwrap_err().to_string(), BY_CALLER, "{case}");
        assert_eq!(setup.srv.hit_count(path), 1, "{case}");
        setup.next_is_served(&case).await;
    }
}

/// A caller may subscribe after the only reader so far was cancelled, and still gets the body
/// from its start: the download does not run past the replay limit meanwhile. A body that fits
/// does not wait for it, also not for longer than the read idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_subscribes_after_the_cancel_gets_the_whole_body() {
    let idle = Duration::from_millis(300);
    for (path, len, subscribes_after) in [("/long", LONG, idle / 3), ("/dribble", PAGE, idle * 3)] {
        let setup = Setup::idle().await;
        let request = || {
            FetchRequest::builder(Method::GET, setup.srv.url(path))
                .with_streaming(true)
                .with_read_idle_timeout(idle)
                .build()
        };
        let a = setup.submit_request(request()).await;
        let b = setup.submit_request(request()).await;
        setup.run();
        let (_, cancel, _, shared) = a.stream().await;
        let (id, _, peek_buf, late) = b.stream().await;
        let _unread = shared.subscribe_stream();
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();
        tokio::time::sleep(subscribes_after).await;
        assert_eq!(read(peek_buf, late).await, Ok(len), "{path}");
        assert_eq!(setup.ends(id).await, ["Finished"], "{path}");
        assert_eq!(setup.srv.hit_count(path), 1, "{path}");
    }
}

/// The download waits at the replay limit no longer than the read idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_never_subscribes_after_the_cancel_gives_the_slot_back() {
    let setup = Setup::idle().await;
    let request = || {
        FetchRequest::builder(Method::GET, setup.srv.url("/long"))
            .with_streaming(true)
            .with_read_idle_timeout(Duration::from_millis(300))
            .build()
    };
    let a = setup.submit_request(request()).await;
    let b = setup.submit_request(request()).await;
    setup.run();
    let (_, cancel, _, shared) = a.stream().await;
    let (id, _, peek_buf, late) = b.stream().await;
    let _unread = shared.subscribe_stream();
    tokio::time::sleep(Duration::from_millis(50)).await;
    cancel.cancel();
    assert_eq!(setup.ends(id).await, ["Failed"]);
    setup.next_is_served("the slot").await;
    let error = read(peek_buf, late).await.unwrap_err();
    assert!(error.contains("no subscriber attached"), "{error}");
}

/// A reader that has caught up waits for the next chunk while the download waits for the other
/// caller. The cancel reaches it there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_reaches_a_reader_that_waits_for_another_caller() {
    for round in 0..10 {
        let (setup, a, b) = Setup::with_two("/long", (true, true)).await;
        let (id, cancel, peek_buf, shared) = a.stream().await;
        let (_, _, _, other) = b.stream().await;
        let _unread = other.subscribe_stream();
        let reading = tokio::spawn(read(peek_buf, shared));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!reading.is_finished(), "nothing held it up");
        cancel.cancel();
        // At once, not when the wait for the other caller times out.
        let read = tokio::time::timeout(Duration::from_secs(1), reading).await;
        let read = read.expect("the read went on").unwrap();
        assert_eq!(read, Err(BY_CALLER.into()), "round {round}");
        assert_eq!(setup.ends(id).await, ["Cancelled"], "round {round}");
    }
}

/// A body that fails has let go of its reader, which reports the end of a fetch, before anyone
/// hears the error: a caller that cancels on the error is too late to change that end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_body_drops_its_reader_before_it_tells() {
    struct Stalls(Arc<AtomicBool>);
    impl tokio::io::AsyncRead for Stalls {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }
    impl Drop for Stalls {
        fn drop(&mut self) {
            std::thread::sleep(Duration::from_millis(50));
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let opts = ReaderOptions {
        idle_timeout: Some(Duration::from_millis(20)),
        ..ReaderOptions::default()
    };
    let body = SharedBody::from_reader(Stalls(dropped.clone()), opts);
    let first = within("the error", body.subscribe_stream().next()).await;
    assert!(matches!(first, Some(Err(NetError::Timeout(_)))));
    assert!(dropped.load(Ordering::SeqCst));
}

/// The download stops with the last caller that can read it, however the others left. The part
/// that came in is not cached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_download_stops_when_the_last_reader_cancels() {
    for case in ["one", "both", "dropped", "buffered last", "buffered first"] {
        // The long body could be collected before the cancel.
        let buffered = case.starts_with("buffered");
        let path = if buffered { "/stall" } else { "/long" };
        let streaming = (true, !buffered);
        let (setup, a, b) = Setup::with_two(path, streaming).await;
        let ids = [a.id, b.id];
        let (_, cancel_a, _, shared) = a.stream().await;
        let _unread = shared.subscribe_stream();
        tokio::time::sleep(Duration::from_millis(50)).await;

        match case {
            "one" => {
                // The other caller never takes its result.
                drop(b.result);
                cancel_a.cancel();
            }
            "both" => {
                let (_, cancel_b, _, shared_b) = b.stream().await;
                let _unread = shared_b.subscribe_stream();
                cancel_a.cancel();
                cancel_b.cancel();
                setup.ends(ids[1]).await;
            }
            "dropped" => {
                let (_, _, peek_buf, shared_b) = b.stream().await;
                drop((peek_buf, shared_b));
                cancel_a.cancel();
            }
            "buffered last" => {
                cancel_a.cancel();
                setup.ends(ids[0]).await;
                b.cancel.cancel();
            }
            _ => {
                b.cancel.cancel();
                setup.ends(ids[1]).await;
                cancel_a.cancel();
            }
        }
        for id in ids {
            assert_eq!(setup.ends(id).await, ["Cancelled"], "{case}");
        }
        let done = setup.embedder.done.load(Ordering::SeqCst);
        assert_eq!(done, 2, "{case}: on_ref_done");
        setup.next_is_served(case).await;
        if path == "/long" {
            let again = setup.submit(path, false).await;
            let again = within("fetched again", again.result).await.unwrap();
            assert!(matches!(again, FetchResult::Buffered { body, .. } if body.len() == LONG));
            assert_eq!(setup.srv.hit_count(path), 2, "{case}: from the cache");
        }
    }
}

/// A body collected for buffered callers only is given up with the last of them, also when the
/// streaming caller dropped its stream instead of cancelling.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_no_buffered_caller_waits_for_is_not_collected() {
    let (setup, a, b) = Setup::with_two("/stall", (true, false)).await;
    let id = b.id;
    drop(a.stream().await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    b.cancel.cancel();
    assert_eq!(setup.ends(id).await, ["Cancelled"]);
    setup.next_is_served("collected for nobody").await;
}
