//! Internal utilities: URL normalisation, hashing, async helpers.

use crate::net::lifecycle::RequestEnd;
use crate::net::shared_body::SharedBody;
use crate::net::types::{FetchResult, NetError};
use crate::types::PeekBuf;
use bytes::Bytes;
use parking_lot::Mutex;
use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncReadExt, ReadBuf};
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinHandle;
use url::Url;

static HASH_STATE: OnceLock<RandomState> = OnceLock::new();

/// A `HeaderMap` with this many names can fail the next insert, and `insert` and `append` then
/// panic. In http 1.6.0 a map whose names collide has to grow once a fifth of its slots is used,
/// and it has at most 32768. Without collisions it takes 24576. One response must not bring this
/// many.
pub(crate) const UNSAFE_HEADER_NAMES: usize = 6554;

/// Most header lines an HTTP/1 response may have; hyper's default is 100. Browsers limit only
/// the total size, which here is hyper's read buffer of about 400 KiB.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_H1_HEADERS: usize = 5000;

#[cfg(not(target_arch = "wasm32"))]
const _: () = assert!(MAX_H1_HEADERS < UNSAFE_HEADER_NAMES);

/// An HTTP/2 response's header list has to be below this, counted as in RFC 9113 section 6.5.2:
/// name, value and 32 bytes per header. hyper's default is 16 KiB. Chromium takes 256 KiB, which
/// has room for more than [`UNSAFE_HEADER_NAMES`] names.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_H2_HEADER_LIST: u32 = 192 * 1024;

/// Spawn a task with a human-readable name attached as a tracing span, so task activity can
/// be attributed in trace output.
#[cfg(not(target_arch = "wasm32"))]
pub fn spawn_named<F, T>(name: &str, fut: F) -> JoinHandle<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    use tracing::Instrument as _;
    let span = tracing::debug_span!("task", %name);
    tokio::spawn(noting_panics(fut).instrument(span))
}

/// Spawn a task with a human-readable name attached as a tracing span, so task activity can
/// be attributed in trace output.
///
/// wasm32 is single-threaded and its JS-backed futures are `!Send`, so tasks go onto the
/// thread-local task set instead; the caller must drive them from a tokio `LocalSet` (or an
/// equivalent local executor).
#[cfg(target_arch = "wasm32")]
pub fn spawn_named<F, T>(name: &str, fut: F) -> JoinHandle<T>
where
    F: std::future::Future<Output = T> + 'static,
    T: 'static,
{
    use tracing::Instrument as _;
    let span = tracing::debug_span!("task", %name);
    tokio::task::spawn_local(noting_panics(fut).instrument(span))
}

thread_local! {
    /// Whether this thread is polling a task of [`spawn_named`].
    static IN_TASK: Cell<bool> = const { Cell::new(false) };
}

/// `fut`, with [`IN_TASK`] set while it is polled.
async fn noting_panics<F: std::future::Future>(fut: F) -> F::Output {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            IN_TASK.set(self.0);
        }
    }
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(|cx| {
        // A thread that is unwinding already does so from a panic that is not the task's.
        let _restore = Restore(IN_TASK.replace(!std::thread::panicking()));
        fut.as_mut().poll(cx)
    })
    .await
}

/// Whether a panic of the [`spawn_named`] task this runs in is unwinding. Not so when a thread
/// that panicked itself drops the task, with the runtime it owns.
pub(crate) fn task_is_panicking() -> bool {
    std::thread::panicking() && IN_TASK.get()
}

/// Why a fetch ended whose task was dropped with its runtime.
pub(crate) const TASK_DROPPED: &str = "the task was dropped before it ended";

/// The error for whoever waits on a [`spawn_named`] task that is dropped before it answered: it
/// panicked, or its runtime shut down. Call it from the `Drop` of something the task's async
/// block holds: a field of a future written by hand is dropped too late to tell a panic.
///
/// The panic's own message is left out, since it can hold a URL.
pub(crate) fn dropped_task_error() -> NetError {
    if task_is_panicking() {
        NetError::Other(Arc::new(anyhow::anyhow!("net error: the task panicked")))
    } else {
        NetError::Cancelled(TASK_DROPPED.into())
    }
}

/// Runs `call`, a call into the embedder's code that only tells it something. A panic there
/// ends the call and not the fetch; `None` then. The panic hook has reported it by that time.
pub(crate) fn contain_panic<T>(call: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).ok()
}

/// Normalizes a URL by removing its fragment and returning it as a string.
pub fn normalize_url(u: &Url) -> String {
    let mut u = u.clone();
    u.set_fragment(None);
    u.as_str().to_string()
}

/// `url` without its fragment, for a key that is kept. It holds no memory of the fragment.
pub(crate) fn without_fragment(url: &Url) -> Url {
    let mut short = url.clone();
    // Without a fragment too: it also cuts the spaces at the end of a path like `data:x `.
    short.set_fragment(None);
    if short.as_str().len() < url.as_str().len() {
        // Cloned again, as the first clone keeps the memory of what was cut off.
        short = short.clone();
    }
    short
}

/// Computes a short hash for a given byte slice using a randomly seeded hasher.
///
/// The seed is fixed per process so the result is stable within one run but not
/// predictable across runs or by external observers.
pub fn short_hash(bytes: &[u8]) -> u64 {
    HASH_STATE.get_or_init(RandomState::new).hash_one(bytes)
}

/// Returns a URL string truncated to at most `max` bytes with `...` suffix.
pub fn short_url(u: &Url, max: usize) -> String {
    let s = u.as_str();
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", truncate_on_char_boundary(s, max))
    }
}

/// Truncate `s` to at most `max` bytes without slicing through a multi-byte character.
fn truncate_on_char_boundary(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Minimal async reader backed by an in-memory `Bytes` buffer.
pub struct BytesAsyncReader {
    pub data: Bytes,
    pub pos: usize,
}

impl tokio::io::AsyncRead for BytesAsyncReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let remaining = self.data.len().saturating_sub(self.pos);
        if remaining == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let to_copy = std::cmp::min(remaining, buf.remaining());
        let end = self.pos + to_copy;
        buf.put_slice(&self.data[self.pos..end]);
        self.pos = end;
        std::task::Poll::Ready(Ok(()))
    }
}

/// An entry in the waiter, representing a listener and whether it wants streaming or buffered response.
struct WaiterEntry {
    /// Names the entry, so one listener can be taken out again (see [`Waiter::cancel`]).
    id: u64,
    /// Listener for this entry.
    tx: oneshot::Sender<FetchResult>,
    /// Whether the listener wants a streaming response (true) or buffered (false).
    wants_streaming: bool,
    /// The fragment of the URL the listener asked for. Requests that differ only in it share a
    /// fetch.
    fragment: Option<String>,
    /// The listener's request, which a streamed body handed to it belongs to.
    end: Arc<RequestEnd>,
}

impl WaiterEntry {
    /// Hands `res` to the listener, the final URL with the listener's own fragment: `res` has
    /// that of the request that led the fetch. One a redirect named is every listener's.
    fn answer(self, mut res: FetchResult) {
        if let FetchResult::Buffered { meta, .. } | FetchResult::Stream { meta, .. } = &mut res {
            if !meta.fragment_from_redirect {
                meta.final_url.set_fragment(self.fragment.as_deref());
            }
        }
        let _ = self.tx.send(res);
    }
}

// Simple waiter for coalescing responses. If a fetcher detects we are requesting the same resource
// that is already queued, we add them to the waiter for that request, so the request will fetch the
// resource only once and dispatches the result to all listeners. Will also handle the case where some
// listeners want streaming results, and some want buffered results.
#[derive(Default)]
pub struct Waiter {
    /// List of listeners (oneshot senders) waiting for the result.
    /// Uses a non-async mutex so register() is synchronous and never needs to be awaited.
    listeners: Mutex<Vec<WaiterEntry>>,
    /// The id the next registration gets.
    next_id: AtomicU64,
    /// Signalled when a cancel took the last listener out.
    emptied: Notify,
}

impl Waiter {
    pub fn new() -> Self {
        Self {
            listeners: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(0),
            emptied: Notify::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_arc() -> Arc<Waiter> {
        Arc::new(Waiter::new())
    }

    /// Register a consumer for this waiter. We need to know if the consumer is streaming or not.
    /// `fragment` is that of the URL the consumer asked for, `end` how its request ends, and a
    /// stream it is handed with it. Returns the listener's id, for
    /// [`cancel`](Self::cancel).
    ///
    /// This is a plain (non-async) call — the lock is held only for the duration of the push.
    pub fn register(
        &self,
        tx: oneshot::Sender<FetchResult>,
        wants_streaming: bool,
        fragment: Option<&str>,
        end: Arc<RequestEnd>,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.listeners.lock().push(WaiterEntry {
            id,
            tx,
            wants_streaming,
            fragment: fragment.map(str::to_owned),
            end,
        });
        id
    }

    /// Takes one listener out and answers it with `err` at once, so a caller that gives up
    /// stops waiting even while others still wait for the same fetch.
    ///
    /// Does nothing when the listener is no longer registered: [`finish`](Self::finish) already
    /// took it, and it gets (or has) the result. Returns whether the listener was taken out.
    pub fn cancel(&self, id: u64, err: NetError) -> bool {
        let entry = {
            let mut ls = self.listeners.lock();
            let entry = ls.iter().position(|e| e.id == id).map(|at| ls.remove(at));
            if entry.is_some() && ls.is_empty() {
                self.emptied.notify_one();
            }
            entry
        };
        match entry {
            Some(entry) => {
                let _ = entry.tx.send(FetchResult::Error(err));
                true
            }
            None => false,
        }
    }

    /// Process the fetch result with the listeners.
    ///
    /// Takes the listeners out under the lock, releases the lock, then delivers results.
    /// The lock is never held across I/O so slow body streaming does not block new registrations.
    ///
    /// A streamed result reaches the streaming listeners at once. The buffered ones stay
    /// registered while the body is collected for them, so one that gives up meanwhile is still
    /// answered by [`cancel`](Self::cancel) at once instead of waiting for the whole body. When
    /// all of them have given up, the body is no longer collected.
    ///
    /// `buffered_cap` bounds the body a buffered listener of a streamed result collects.
    pub async fn finish(self: &Arc<Self>, result: FetchResult, buffered_cap: Option<usize>) {
        match result {
            FetchResult::Buffered { meta, body } => {
                let res = FetchResult::Buffered { meta, body };
                for entry in self.take_all() {
                    entry.answer(res.clone());
                }
            }
            FetchResult::Stream {
                meta,
                peek_buf,
                shared,
            } => {
                let (streaming_ls, any_buffered) = {
                    let mut ls = self.listeners.lock();
                    let (streaming, buffered): (Vec<_>, Vec<_>) =
                        ls.drain(..).partition(|e| e.wants_streaming);
                    *ls = buffered;
                    (streaming, !ls.is_empty())
                };

                // Every listener gets the body from the beginning, however late it subscribes,
                // up to the SharedBody's replay limit (past it, an error).
                for entry in streaming_ls {
                    let res = FetchResult::Stream {
                        meta: meta.clone(),
                        peek_buf: peek_buf.clone(),
                        shared: entry.end.hand_out(&shared),
                    };
                    entry.answer(res);
                }

                // Lock is released; stream I/O happens without blocking register() or cancel()
                if any_buffered {
                    let collected = tokio::select! {
                        body = stream_to_bytes(peek_buf, shared, buffered_cap) => body,
                        _ = self.all_cancelled() => return,
                    };
                    let res = match collected {
                        Ok(b) => FetchResult::Buffered { meta, body: b },
                        // `e` is already a typed NetError — pass it through unwrapped.
                        Err(e) => FetchResult::Error(e),
                    };
                    // Whoever did not cancel while the body was read.
                    for entry in self.take_all() {
                        entry.answer(res.clone());
                    }
                }
            }
            FetchResult::Error(e) => self.fail(e),
        }
    }

    /// Waits until no listener is left. For [`finish`](Self::finish), when none can come in.
    async fn all_cancelled(&self) {
        while !self.listeners.lock().is_empty() {
            self.emptied.notified().await;
        }
    }

    /// Answers every listener with `err`.
    pub(crate) fn fail(&self, err: NetError) {
        for entry in self.take_all() {
            entry.answer(FetchResult::Error(err.clone()));
        }
    }

    /// Takes every listener out, under the lock.
    fn take_all(&self) -> Vec<WaiterEntry> {
        self.listeners.lock().drain(..).collect()
    }
}

/// `value` as a header value, non-ASCII characters as their UTF-8 bytes. `None` for a control
/// character. `HeaderValue::from_str` refuses non-ASCII since http 1.6.0.
///
/// `None` for non-ASCII too on wasm32: reqwest fails a request that carries such a header there.
pub(crate) fn header_value(value: &str) -> Option<http::HeaderValue> {
    if cfg!(target_arch = "wasm32") && !value.is_ascii() {
        return None;
    }
    http::HeaderValue::from_bytes(value.as_bytes()).ok()
}

/// Mark the values of credential-carrying headers sensitive, so `{:?}` prints them redacted
/// (and HPACK never indexes them). The values on the wire are unchanged.
pub(crate) fn mark_sensitive(headers: &mut http::HeaderMap) {
    use http::header::{AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION};
    for name in [AUTHORIZATION, PROXY_AUTHORIZATION, COOKIE] {
        let values: Vec<_> = headers.get_all(&name).iter().cloned().collect();
        if values.is_empty() {
            continue;
        }
        headers.remove(&name);
        for mut value in values {
            value.set_sensitive(true);
            headers.append(name.clone(), value);
        }
    }
}

/// Convert a streaming body to a buffered fetch-result by reading it to the end, failing once
/// it exceeds `cap` bytes. This could be more efficient with allocations, probably.
///
/// Reads losslessly: a body from [`SharedBody::from_reader`] waits when this falls behind, as the
/// caller wants every byte.
pub async fn stream_to_bytes(
    peek_buf: PeekBuf,
    shared: Arc<SharedBody>,
    cap: Option<usize>,
) -> Result<Bytes, NetError> {
    let mut out = Vec::with_capacity(peek_buf.len() + 8192);
    let reader = SharedBody::combined_reader_lossless(peek_buf, shared);
    // one byte past the cap tells an oversized body from one of exactly the cap; saturating,
    // as a request lifts its cap with `usize::MAX`
    let limit = cap.map_or(u64::MAX, |c| (c as u64).saturating_add(1));
    let mut reader = reader.take(limit);
    if let Err(e) = reader.read_to_end(&mut out).await {
        // The reader wraps stream errors in io::Error (see NetError::to_io); `From` recovers the
        // original typed NetError when one is carried, otherwise wraps the io::Error once.
        return Err(NetError::from(e));
    }
    if let Some(cap) = cap {
        if out.len() > cap {
            return Err(NetError::BodyTooLarge { max: cap as u64 });
        }
    }
    Ok(Bytes::from(out))
}

/// Split a header value on commas that are not inside a quoted-string.
///
/// That is the shape of `Cache-Control`, `WWW-Authenticate` and most other multi-valued fields,
/// where a quoted value (an auth realm, a `no-cache` field list) may contain a comma of its own.
pub(crate) fn split_outside_quotes(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, c) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                parts.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&value[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::types::FetchResultMeta;
    use http::HeaderMap;
    use tokio::io::AsyncReadExt;
    use tokio::sync::oneshot;
    use tokio::time::{sleep, Duration};
    use url::Url;

    /// Truncation must never slice through a multi-byte character. `Url::as_str()` is ASCII in
    /// practice (punycode / percent-encoding), so exercise the boundary logic on the helper.
    #[test]
    fn truncate_on_char_boundary_is_panic_free() {
        let s = "héllo wörld"; // é and ö are 2 bytes each
        for max in 0..=s.len() + 2 {
            let t = truncate_on_char_boundary(s, max);
            assert!(t.len() <= max.min(s.len()));
            assert!(s.starts_with(t));
        }
        assert_eq!(truncate_on_char_boundary("héllo", 2), "h"); // byte 2 is inside é
        assert_eq!(truncate_on_char_boundary("héllo", 3), "hé");
    }

    #[test]
    fn short_url_truncates_with_suffix() {
        let u = Url::parse("https://example.com/a/very/long/path").unwrap();
        assert_eq!(short_url(&u, 19), "https://example.com...");
        // Under the limit: returned untouched, no suffix.
        assert_eq!(short_url(&u, 500), u.as_str());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn spawn_named_runs_task_to_completion() {
        let handle = spawn_named("test-task", async { 21 * 2 });
        assert_eq!(handle.await.unwrap(), 42);
    }

    #[test]
    fn normalize_url_strips_fragment() {
        let u = Url::parse("https://example.org/a/b#frag").unwrap();
        assert_eq!(normalize_url(&u), "https://example.org/a/b");
    }

    #[test]
    fn short_hash_differs_for_diff_inputs() {
        assert_ne!(short_hash(b"abc"), short_hash(b"abd"));
    }

    #[test]
    fn short_url_truncates() {
        let u = Url::parse("https://example.org/very/long/path/here").unwrap();
        let s = short_url(&u, 16);
        assert!(s.ends_with("..."));
        assert!(s.len() <= 19);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bytes_async_reader_reads_all() {
        let data = Bytes::from_static(b"hello world");
        let mut r = BytesAsyncReader { data, pos: 0 };
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        assert_eq!(&out[..], b"hello world");
        let n = r.read(&mut [0u8; 8]).await.unwrap();
        assert_eq!(n, 0);
    }

    fn dummy_meta() -> FetchResultMeta {
        FetchResultMeta {
            final_url: Url::parse("https://example.org/").unwrap(),
            status: 200,
            status_text: "OK".into(),
            headers: HeaderMap::new(),
            content_length: None,
            content_type: None,
            has_body: true,
            from_cache: false,
            tainting: Default::default(),
            peer_addr: None,
            tls: None,
            fragment_from_redirect: false,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn waiter_cancel_answers_one_listener_and_keeps_the_rest() {
        let waiter = Waiter::new_arc();
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        let first = waiter.register(tx1, false, None, Default::default());
        waiter.register(tx2, false, None, Default::default());

        assert!(waiter.cancel(first, NetError::Cancelled("gave up".into())));
        // The cancelled listener hears now, before any result exists.
        assert!(matches!(
            rx1.await.unwrap(),
            FetchResult::Error(NetError::Cancelled(_))
        ));

        waiter
            .finish(
                FetchResult::Buffered {
                    meta: dummy_meta(),
                    body: Bytes::from_static(b"BODY"),
                },
                None,
            )
            .await;
        assert!(matches!(rx2.await.unwrap(), FetchResult::Buffered { .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn waiter_cancel_after_finish_leaves_the_result() {
        let waiter = Waiter::new_arc();
        let (tx, rx) = oneshot::channel();
        let id = waiter.register(tx, false, None, Default::default());
        waiter
            .finish(
                FetchResult::Buffered {
                    meta: dummy_meta(),
                    body: Bytes::from_static(b"BODY"),
                },
                None,
            )
            .await;

        assert!(!waiter.cancel(id, NetError::Cancelled("too late".into())));
        assert!(matches!(rx.await.unwrap(), FetchResult::Buffered { .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn waiter_finishes_buffered_to_all() {
        let waiter = Waiter::new_arc();
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        waiter.register(tx1, false, None, Default::default());
        waiter.register(tx2, true, None, Default::default());

        let body = Bytes::from_static(b"BODY");
        let meta = dummy_meta();
        waiter
            .finish(
                FetchResult::Buffered {
                    meta: meta.clone(),
                    body: body.clone(),
                },
                None,
            )
            .await;

        let r1 = rx1.await.unwrap();
        let r2 = rx2.await.unwrap();
        match r1 {
            FetchResult::Buffered { meta: m, body: b } => {
                assert_eq!(m.status, 200);
                assert_eq!(&b[..], b"BODY");
            }
            _ => panic!("expected buffered"),
        }
        match r2 {
            FetchResult::Buffered { meta: m, body: b } => {
                assert_eq!(m.status, 200);
                assert_eq!(&b[..], b"BODY");
            }
            _ => panic!("expected buffered"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn waiter_stream_is_fanned_out_and_buffered_followers_convert() {
        let (tx_stream, rx_stream) = oneshot::channel();
        let (tx_buf, rx_buf) = oneshot::channel();

        let waiter = Waiter::new_arc();
        waiter.register(tx_stream, true, None, Default::default());
        waiter.register(tx_buf, false, None, Default::default());

        let shared = Arc::new(SharedBody::new(8));
        let shared_writer = shared.clone();

        tokio::spawn(async move {
            sleep(Duration::from_millis(10)).await;
            shared_writer.push(Bytes::from_static(b"TAIL1"));
            shared_writer.push(Bytes::from_static(b"TAIL2"));
            shared_writer.finish();
        });

        let meta = dummy_meta();
        let peek_buf = PeekBuf::from_slice(b"PEEK-");

        waiter
            .finish(
                FetchResult::Stream {
                    meta: meta.clone(),
                    peek_buf: peek_buf.clone(),
                    shared: shared.clone(),
                },
                None,
            )
            .await;

        let r_stream = rx_stream.await.unwrap();
        match r_stream {
            FetchResult::Stream {
                meta: m,
                peek_buf: p,
                ..
            } => {
                assert_eq!(m.status, 200);
                assert_eq!(&p[..], b"PEEK-");
            }
            _ => panic!("expected stream"),
        }

        let r_buf = rx_buf.await.unwrap();
        match r_buf {
            FetchResult::Buffered { meta: m, body } => {
                assert_eq!(m.status, 200);
                assert_eq!(&body[..], b"PEEK-TAIL1TAIL2");
            }
            _ => panic!("expected buffered"),
        }
    }

    /// A buffered listener of a streamed result that gives up while the body is still being
    /// read is answered at once; the one that stays gets the whole body.
    #[tokio::test(flavor = "current_thread")]
    async fn waiter_buffered_listener_can_cancel_while_the_body_is_read() {
        let waiter = Waiter::new_arc();
        let (tx_quit, rx_quit) = oneshot::channel();
        let (tx_stay, rx_stay) = oneshot::channel();
        let quitter = waiter.register(tx_quit, false, None, Default::default());
        waiter.register(tx_stay, false, None, Default::default());

        let shared = Arc::new(SharedBody::new(8));
        let finishing = tokio::spawn({
            let (waiter, shared) = (waiter.clone(), shared.clone());
            async move {
                waiter
                    .finish(
                        FetchResult::Stream {
                            meta: dummy_meta(),
                            peek_buf: PeekBuf::from_slice(b"PEEK-"),
                            shared,
                        },
                        None,
                    )
                    .await
            }
        });
        // finish() is now reading a body that has not ended.
        sleep(Duration::from_millis(10)).await;
        assert!(!finishing.is_finished());

        assert!(waiter.cancel(quitter, NetError::Cancelled("gave up".into())));
        assert!(matches!(
            rx_quit.await.unwrap(),
            FetchResult::Error(NetError::Cancelled(_))
        ));

        shared.push(Bytes::from_static(b"TAIL"));
        shared.finish();
        finishing.await.unwrap();
        match rx_stay.await.unwrap() {
            FetchResult::Buffered { body, .. } => assert_eq!(&body[..], b"PEEK-TAIL"),
            other => panic!("expected buffered, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn waiter_propagates_error() {
        let waiter = Waiter::new_arc();
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        waiter.register(tx1, false, None, Default::default());
        waiter.register(tx2, true, None, Default::default());

        waiter
            .finish(FetchResult::Error(NetError::Cancelled("boom".into())), None)
            .await;

        let r1 = rx1.await.unwrap();
        let r2 = rx2.await.unwrap();
        assert!(matches!(r1, FetchResult::Error(_)));
        assert!(matches!(r2, FetchResult::Error(_)));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn header_value_takes_utf8_but_no_control_character() {
        for ok in [
            "",
            "a=1",
            "a\tb",
            "n=h\u{e9}llo",
            "\u{65e5}\u{672c}",
            "\u{1f36a}",
        ] {
            let value = header_value(ok).unwrap();
            assert_eq!(value.as_bytes(), ok.as_bytes(), "{ok:?}");
        }
        for bad in ["a\nb", "a\rb", "a\0b", "a\u{7f}", "h\u{e9}\n"] {
            assert!(header_value(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn mark_sensitive_redacts_credentials_in_debug_output() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            "Bearer s3cret".parse().unwrap(),
        );
        headers.append(http::header::COOKIE, "a=1".parse().unwrap());
        headers.append(http::header::COOKIE, "b=2".parse().unwrap());
        headers.insert(http::header::ACCEPT, "*/*".parse().unwrap());
        mark_sensitive(&mut headers);

        let shown = format!("{headers:?}");
        assert!(!shown.contains("s3cret"), "{shown}");
        assert!(!shown.contains("a=1"), "{shown}");
        assert!(shown.contains("*/*"), "{shown}");
        assert_eq!(headers[http::header::AUTHORIZATION], "Bearer s3cret");
        let cookies: Vec<_> = headers.get_all(http::header::COOKIE).iter().collect();
        assert_eq!(cookies.len(), 2);
        assert!(cookies.iter().all(|v| v.is_sensitive()));
    }

    /// A coalesced streaming listener that subscribes after another has read the body still
    /// gets all of it.
    #[tokio::test(flavor = "current_thread")]
    async fn late_streaming_listener_gets_the_whole_body() {
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        let waiter = Waiter::new_arc();
        waiter.register(tx1, true, None, Default::default());
        waiter.register(tx2, true, None, Default::default());

        let shared = Arc::new(SharedBody::new(8));
        let shared_clone = shared.clone();
        tokio::spawn(async move {
            shared_clone.push(Bytes::from_static(b"-tail"));
            shared_clone.finish();
        });
        waiter
            .finish(
                FetchResult::Stream {
                    meta: dummy_meta(),
                    peek_buf: PeekBuf::from_slice(b"head"),
                    shared,
                },
                None,
            )
            .await;

        let read = |r: FetchResult| async move {
            match r {
                FetchResult::Stream {
                    peek_buf, shared, ..
                } => {
                    let mut out = Vec::new();
                    SharedBody::combined_reader(peek_buf, shared)
                        .read_to_end(&mut out)
                        .await
                        .unwrap();
                    out
                }
                other => panic!("expected a stream, got {other:?}"),
            }
        };
        // the first listener drains the body before the second even subscribes
        assert_eq!(read(rx1.await.unwrap()).await, b"head-tail");
        assert_eq!(read(rx2.await.unwrap()).await, b"head-tail");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stream_to_bytes_returns_peek_plus_body() {
        let shared = Arc::new(SharedBody::new(8));
        let shared_clone = shared.clone();
        tokio::spawn(async move {
            shared_clone.push(Bytes::from_static(b"-tail"));
            shared_clone.finish();
        });
        let result = stream_to_bytes(PeekBuf::from_slice(b"head"), shared, None)
            .await
            .unwrap();
        assert_eq!(&result[..], b"head-tail");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stream_to_bytes_enforces_the_cap() {
        let body = |cap| async move {
            let shared = Arc::new(SharedBody::new(8));
            let shared_clone = shared.clone();
            tokio::spawn(async move {
                shared_clone.push(Bytes::from_static(b"-tail"));
                shared_clone.finish();
            });
            stream_to_bytes(PeekBuf::from_slice(b"head"), shared, Some(cap)).await
        };
        assert_eq!(&body(9).await.unwrap()[..], b"head-tail");
        let err = body(8).await.unwrap_err();
        assert!(matches!(err, NetError::BodyTooLarge { max: 8 }), "{err:?}");
        assert_eq!(err.to_string(), "body exceeded maximum size of 8 bytes");
        // `usize::MAX` is how a request lifts its cap.
        assert_eq!(&body(usize::MAX).await.unwrap()[..], b"head-tail");
    }

    /// Pushes `chunks` chunks of 1 KiB with `push_wait`, as `from_reader` does, never yielding
    /// unless it has to wait.
    fn spawn_producer(shared: &Arc<SharedBody>, chunks: usize) -> JoinHandle<()> {
        let shared = shared.clone();
        tokio::spawn(async move {
            for i in 0..chunks {
                shared.push_wait(Bytes::from(vec![i as u8; 1024])).await;
            }
            shared.finish();
        })
    }

    /// A body that arrives faster than it is collected comes back whole, however short the
    /// queue is.
    #[tokio::test(flavor = "current_thread")]
    async fn stream_to_bytes_gets_the_whole_body_from_a_faster_producer() {
        for capacity in [1, 2, 32] {
            let shared = Arc::new(SharedBody::new(capacity));
            spawn_producer(&shared, 100);
            let body = stream_to_bytes(PeekBuf::from_slice(b"head"), shared, None)
                .await
                .unwrap_or_else(|e| panic!("capacity {capacity}: {e}"));
            let mut expected = b"head".to_vec();
            expected.extend((0..100u8).flat_map(|i| [i; 1024]));
            assert!(body == expected, "capacity {capacity}: {}", body.len());
        }
    }

    /// Past the cap the reader goes away, so a producer waiting for it goes on.
    #[tokio::test(flavor = "current_thread")]
    async fn stream_to_bytes_over_the_cap_releases_a_waiting_producer() {
        let shared = Arc::new(SharedBody::new(2));
        let producer = spawn_producer(&shared, 100);
        let err = stream_to_bytes(PeekBuf::empty(), shared, Some(10 * 1024))
            .await
            .unwrap_err();
        assert!(
            matches!(err, NetError::BodyTooLarge { max: 10240 }),
            "{err:?}"
        );
        tokio::time::timeout(Duration::from_secs(5), producer)
            .await
            .expect("the producer still waits for a reader that gave up")
            .unwrap();
    }

    /// Buffered listeners get the whole of a body that is longer than the queue and always ready
    /// to be read, next to a streaming listener that reads nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn waiter_buffered_listeners_get_a_body_longer_than_the_queue() {
        let waiter = Waiter::new_arc();
        let (tx_stream, rx_stream) = oneshot::channel();
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        waiter.register(tx_stream, true, None, Default::default());
        waiter.register(tx1, false, None, Default::default());
        waiter.register(tx2, false, None, Default::default());

        let body: Vec<u8> = (0..1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        let shared = SharedBody::from_reader(
            BytesAsyncReader {
                data: body.clone().into(),
                pos: 0,
            },
            Default::default(),
        );
        waiter
            .finish(
                FetchResult::Stream {
                    meta: dummy_meta(),
                    peek_buf: PeekBuf::empty(),
                    shared,
                },
                None,
            )
            .await;

        for rx in [rx1, rx2] {
            match rx.await.unwrap() {
                FetchResult::Buffered { body: got, .. } => assert!(got == body, "{}", got.len()),
                other => panic!("expected buffered, got {other:?}"),
            }
        }
        assert!(matches!(
            rx_stream.await.unwrap(),
            FetchResult::Stream { .. }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn waiter_stream_error_propagates_to_buffered_subscriber() {
        let (tx_buf, rx_buf) = oneshot::channel();
        let waiter = Waiter::new_arc();
        waiter.register(tx_buf, false, None, Default::default());

        let shared = Arc::new(SharedBody::new(8));
        let shared_clone = shared.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(10)).await;
            shared_clone.error(NetError::Cancelled("injected".into()));
        });

        waiter
            .finish(
                FetchResult::Stream {
                    meta: dummy_meta(),
                    peek_buf: PeekBuf::empty(),
                    shared,
                },
                None,
            )
            .await;

        // The typed error must survive the stream→buffered conversion unwrapped: the
        // subscriber sees the original NetError::Cancelled, not a nested Read(Io(...)).
        match rx_buf.await.unwrap() {
            FetchResult::Error(e) => {
                assert!(
                    matches!(e, NetError::Cancelled(_)),
                    "expected the original typed error, got: {e}"
                );
            }
            _ => panic!("expected an error result"),
        }
    }

    /// A header list below the HTTP/2 limit has fewer names than a `HeaderMap` can fail at, with
    /// room for the headers added to it later, even when all names are as short as can be.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn an_h2_header_list_does_not_fill_a_header_map() {
        // The characters of a header name in HTTP/2, which has no uppercase.
        let chars = (0..=u8::MAX)
            .filter(|c| c.is_ascii_graphic() && !c.is_ascii_uppercase())
            .filter(|c| !b"\"(),/:;<=>?@[\\]{}".contains(c))
            .count();
        assert_eq!(chars, 51);
        let mut left = MAX_H2_HEADER_LIST as usize;
        let mut names = 0;
        for len in 1..=3 {
            let fit = chars.pow(len).min(left / (len as usize + 32));
            names += fit;
            left -= fit * (len as usize + 32);
        }
        assert!(names + 500 < UNSAFE_HEADER_NAMES, "{names}");
    }
}
