//! Fetches on wasm32, in Node or a browser. The page's `fetch()` is replaced by one that answers
//! from here, so no server is needed.
//!
//! Needs `wasm-bindgen-test-runner` from the wasm-bindgen-cli of the version in `Cargo.lock`:
//! ```text
//! CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//!     cargo test --target wasm32-unknown-unknown --test wasm32
//! ```
#![cfg(target_arch = "wasm32")]

use futures_util::StreamExt;
use gloo_timers::future::TimeoutFuture;
use gosub_sonar::{
    FetchRequest, FetchRequestBuilder, FetchResult, Fetcher, FetcherConfig, FetcherContext,
    Initiator, NetError, NetEvent, NetObserver, NullContext, RequestId, RequestReference,
    ResourceKind, RetryPolicy, SharedBody,
};
use http::Method;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::task::LocalSet;
use tokio_util::sync::CancellationToken;
use url::Url;
use wasm_bindgen_test::wasm_bindgen_test;

/// Answers with 10 KB in two parts, the first as long as the peek of a body: `/slow` waits 200 ms
/// between them, `/stall` never sends the second, `/flaky` is a 503 every other time.
/// `/stall-early` stops within the peek.
const PAGE_FETCH: &str = r#"
    const part = new Uint8Array(5120).fill(97);
    const wait = ms => new Promise(done => setTimeout(done, ms));
    let calls = 0;
    globalThis.fetch = async request => {
        const path = new URL(request.url).pathname;
        const body = new ReadableStream({
            async start(body) {
                if (path === "/stall-early") return body.enqueue(part.slice(0, 1000));
                body.enqueue(part);
                if (path === "/stall") return;
                if (path === "/slow") await wait(200);
                body.enqueue(part);
                body.close();
            },
        });
        const status = path === "/flaky" && calls++ % 2 === 0 ? 503 : 200;
        const response = new Response(body, { status });
        Object.defineProperty(response, "url", { value: request.url });
        return response;
    };
"#;

const BODY_LEN: usize = 10240;

#[derive(Default)]
struct Events(Mutex<Vec<NetEvent>>);

impl NetObserver for Events {
    fn on_event(&self, event: NetEvent) {
        self.0.lock().unwrap().push(event);
    }
}

struct Recording(Arc<Events>);

impl FetcherContext for Recording {
    fn observer_for(
        &self,
        _: RequestReference,
        _: RequestId,
        _: ResourceKind,
        _: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        self.0.clone()
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
}

fn get(path: &str) -> FetchRequestBuilder {
    let url = Url::parse("https://example.org").unwrap();
    FetchRequest::builder(Method::GET, url.join(path).unwrap())
}

/// What `test` returns, given a running fetcher.
async fn with_fetcher<F: std::future::Future>(
    ctx: impl FetcherContext + 'static,
    test: impl FnOnce(Arc<Fetcher>) -> F,
) -> F::Output {
    js_sys::Function::new_no_args(PAGE_FETCH)
        .call0(&js_sys::global())
        .unwrap();
    let fetcher = Arc::new(Fetcher::new(FetcherConfig::default(), Arc::new(ctx)).unwrap());
    let shutdown = CancellationToken::new();
    LocalSet::new()
        .run_until(async {
            let running = tokio::task::spawn_local(fetcher.clone().run(shutdown.clone()));
            let output = test(fetcher).await;
            shutdown.cancel();
            running.await.unwrap();
            output
        })
        .await
}

async fn fetch(req: FetchRequestBuilder) -> FetchResult {
    with_fetcher(NullContext, |fetcher| async move {
        fetcher.fetch(req.build()).await
    })
    .await
}

/// What reading the streamed body of `req` ends with: its length, or the error.
async fn stream(req: FetchRequestBuilder) -> Result<usize, NetError> {
    with_fetcher(NullContext, |fetcher| async move {
        let result = fetcher.fetch(req.with_streaming(true).build()).await;
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = result
        else {
            panic!("not a stream: {result:?}");
        };
        let mut chunks = shared.subscribe_lossless();
        let mut len = peek_buf.as_slice().len();
        loop {
            match chunks.next().await {
                Some(Ok(chunk)) => len += chunk.len(),
                Some(Err(e)) => break Err(e),
                None => break Ok(len),
            }
        }
    })
    .await
}

fn assert_whole(result: FetchResult) {
    match result {
        FetchResult::Buffered { meta, body } => {
            assert_eq!((meta.status, body.len()), (200, BODY_LEN));
        }
        other => panic!("not a whole body: {other:?}"),
    }
}

fn assert_timeout(error: NetError, expected: &str) {
    match error {
        NetError::Timeout(message) => assert_eq!(message, expected),
        other => panic!("not a timeout: {other:?}"),
    }
}

fn assert_failed(result: FetchResult, expected: &str) {
    match result {
        FetchResult::Error(error) => assert_timeout(error, expected),
        other => panic!("not an error: {other:?}"),
    }
}

#[wasm_bindgen_test]
async fn buffered_fetch_returns_the_body() {
    assert_whole(fetch(get("/big")).await);
}

#[wasm_bindgen_test]
async fn streamed_fetch_delivers_the_body() {
    assert_eq!(stream(get("/big")).await.unwrap(), BODY_LEN);
}

#[wasm_bindgen_test]
async fn combined_reader_reads_the_streamed_body() {
    with_fetcher(NullContext, |fetcher| async move {
        let result = fetcher
            .fetch(get("/slow").with_streaming(true).build())
            .await;
        let FetchResult::Stream {
            peek_buf, shared, ..
        } = result
        else {
            panic!("not a stream: {result:?}");
        };
        let mut body = Vec::new();
        SharedBody::combined_reader(peek_buf, shared)
            .read_to_end(&mut body)
            .await
            .unwrap();
        assert_eq!(body.len(), BODY_LEN);
    })
    .await;
}

#[wasm_bindgen_test]
async fn finished_reports_the_time_the_body_took() {
    let events = Arc::new(Events::default());
    with_fetcher(Recording(events.clone()), |fetcher| async move {
        assert_whole(fetcher.fetch(get("/slow").build()).await);
    })
    .await;
    let events = events.0.lock().unwrap();
    let took = events.iter().find_map(|event| match event {
        NetEvent::Finished { elapsed, .. } => Some(*elapsed),
        _ => None,
    });
    // `setTimeout()` may fire a little early by the clock.
    assert!(took.unwrap() >= Duration::from_millis(190), "{took:?}");
}

#[wasm_bindgen_test]
async fn stalled_body_hits_the_read_idle_timeout() {
    let req = || get("/stall").with_read_idle_timeout(Duration::from_millis(50));
    assert_failed(fetch(req()).await, "read idle timeout");
    assert_timeout(stream(req()).await.unwrap_err(), "read idle timeout");
}

#[wasm_bindgen_test]
async fn stalled_body_hits_the_total_timeout() {
    let req = || get("/stall").with_total_body_timeout(Duration::from_millis(50));
    assert_failed(fetch(req()).await, "total body timeout");
    assert_timeout(stream(req()).await.unwrap_err(), "total read timeout");
}

#[wasm_bindgen_test]
async fn body_stalled_within_the_peek_hits_its_timeouts() {
    let idle = || get("/stall-early").with_read_idle_timeout(Duration::from_millis(50));
    assert_failed(fetch(idle()).await, "read idle timeout");
    assert_failed(
        fetch(idle().with_streaming(true)).await,
        "read idle timeout",
    );
    let total = || get("/stall-early").with_total_body_timeout(Duration::from_millis(50));
    assert_failed(fetch(total()).await, "total body timeout");
    assert_failed(
        fetch(total().with_streaming(true)).await,
        "total body timeout",
    );
}

#[wasm_bindgen_test]
async fn stream_nobody_reads_hits_the_read_idle_timeout() {
    with_fetcher(NullContext, |fetcher| async move {
        let req = get("/big").with_streaming(true);
        let req = req.with_read_idle_timeout(Duration::from_millis(50));
        let result = fetcher.fetch(req.build()).await;
        let FetchResult::Stream { shared, .. } = result else {
            panic!("not a stream: {result:?}");
        };
        TimeoutFuture::new(150).await;
        let first = shared.subscribe_lossless().next().await;
        assert_timeout(
            first.unwrap().unwrap_err(),
            "no subscriber attached before read idle timeout",
        );
    })
    .await;
}

// A `setTimeout()` of more than `i32::MAX` milliseconds fires at once.
#[wasm_bindgen_test]
async fn very_long_timeouts_do_not_fire() {
    js_sys::Function::new_no_args(
        r#"
        const real = globalThis.setTimeout;
        globalThis.setTimeout = (done, ms) => {
            if (ms < 0 || ms > 0x7fffffff) throw new RangeError(`setTimeout of ${ms} ms`);
            return real(done, ms);
        };
        "#,
    )
    .call0(&js_sys::global())
    .unwrap();
    let month = Duration::from_secs(30 * 24 * 60 * 60);
    assert_whole(
        fetch(
            get("/slow")
                .with_read_idle_timeout(month)
                .with_total_body_timeout(month),
        )
        .await,
    );
    assert_whole(fetch(get("/slow").with_read_idle_timeout(Duration::MAX)).await);
}

#[wasm_bindgen_test]
async fn retry_waits_and_sends_again() {
    let policy = RetryPolicy {
        initial_backoff: Duration::from_millis(100),
        ..RetryPolicy::default()
    };
    let events = Arc::new(Events::default());
    let started = web_time::Instant::now();
    with_fetcher(Recording(events.clone()), |fetcher| async move {
        assert_whole(
            fetcher
                .fetch(get("/flaky").with_retry(policy).build())
                .await,
        );
    })
    .await;
    let took = started.elapsed();
    let events = events.0.lock().unwrap();
    let delay = events.iter().find_map(|event| match event {
        NetEvent::Retrying { delay, .. } => Some(*delay),
        _ => None,
    });
    assert!(took >= delay.unwrap(), "{took:?}, not {delay:?}");
}

/// A reload changes nothing here, so it does not part requests.
#[wasm_bindgen_test]
async fn only_a_request_after_a_reset_gets_its_own_fetch() {
    for (reset, expected) in [(false, 1), (true, 2)] {
        let events = Arc::new(Events::default());
        with_fetcher(Recording(events.clone()), |fetcher| async move {
            let before = fetcher.fetch(get("/slow").build());
            let (before, after) = tokio::join!(before, async {
                TimeoutFuture::new(50).await;
                fetcher.reload_proxy_settings().unwrap();
                if reset {
                    fetcher.reset_connections().unwrap();
                }
                fetcher.fetch(get("/slow").build()).await
            });
            assert_whole(before);
            assert_whole(after);
        })
        .await;
        let events = events.0.lock().unwrap();
        let sent = events
            .iter()
            .filter(|event| matches!(event, NetEvent::Started { .. }));
        assert_eq!(sent.count(), expected, "reset: {reset}");
    }
}

#[wasm_bindgen_test]
async fn cancelled_caller_is_answered() {
    with_fetcher(NullContext, |fetcher| async move {
        let cancel = CancellationToken::new();
        let fetching = fetcher.fetch_with_cancel(get("/stall").build(), cancel.clone());
        let (result, ()) = tokio::join!(fetching, async {
            tokio::task::yield_now().await;
            cancel.cancel();
        });
        assert!(
            matches!(result, FetchResult::Error(NetError::Cancelled(_))),
            "{result:?}"
        );
    })
    .await;
}

#[wasm_bindgen_test]
async fn cancelled_caller_loses_its_stream() {
    let events = Arc::new(Events::default());
    with_fetcher(Recording(events.clone()), |fetcher| async move {
        let cancel = CancellationToken::new();
        let req = get("/stall").with_streaming(true).build();
        let result = fetcher.fetch_with_cancel(req, cancel.clone()).await;
        let FetchResult::Stream { shared, .. } = result else {
            panic!("not a stream: {result:?}");
        };
        let mut waiting = shared.subscribe_stream();
        let (next, ()) = tokio::join!(waiting.next(), async {
            TimeoutFuture::new(20).await;
            cancel.cancel();
        });
        assert!(
            matches!(next, Some(Err(NetError::Cancelled(_)))),
            "{next:?}"
        );
    })
    .await;
    let events = events.0.lock().unwrap();
    let ends = events.iter().filter(|event| event.is_terminal());
    assert!(
        matches!(ends.collect::<Vec<_>>()[..], [NetEvent::Cancelled { .. }]),
        "{events:?}"
    );
}
