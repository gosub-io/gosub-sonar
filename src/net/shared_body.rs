//! Bounded, fan-out body stream with per-subscriber queues and replay for late subscribers.
//!
//! `SharedBody` lets one producer push `Bytes` while any number of subscribers
//! receive them as a stream. Each subscriber has a bounded MPSC queue to cap
//! memory usage. When the queue of one that wants the whole body is full, the producer waits
//! for it; a lossy one is dropped instead.
//!
//! Semantics:
//! - `push_wait(Bytes)`, which `from_reader` uses: waits until every subscriber but the lossy
//!   ones has room.
//! - `push(Bytes)`: never waits, so it drops any subscriber whose queue is full.
//! - A dropped subscriber sees an error (`NetError::Read`) before its stream ends, never a
//!   clean EOF - a consumer must not mistake a body it fell behind on for a complete one.
//! - The first [`replay_limit`](SharedBody::with_replay_limit) bytes are also kept for
//!   subscribers that have yet to attach.
//! - `finish()`: closes all subscribers → they observe EOF (`None`) cleanly.
//! - `error(NetError)`: every subscriber gets the chunks already queued for it, then the
//!   error, then the end.
//! - A handle from a [`Fetcher`](crate::net::fetcher::Fetcher) belongs to the request it answered,
//!   and so does every stream made from it. When the caller cancels that request before the body
//!   is in, they end with `NetError::Cancelled`; those of other requests go on.
//! - `subscribe_stream()`: returns a `Stream<Item = Result<Bytes, NetError>>` of the whole
//!   body, whenever it is called: kept chunks first, then live ones. If the start of the body
//!   is no longer kept, the stream is a single error instead.
//! - `subscribe_lossy()`: the same, but dropped when it lags. For a consumer that may lose the
//!   body and must not slow it down for the others.
//! - `subscribe_live()`: only the chunks pushed from now on, for observers that do not need
//!   the body itself (progress). Dropped when it lags.
//! - `combined_reader(peek, shared)`: convenient `AsyncRead` of `peek` then the body;
//!   `combined_reader_lossy` the same over a lossy subscriber.

use crate::net::clock::timer;
use crate::net::lifecycle::{RequestEnd, CANCELLED_BY_CALLER};
use crate::net::types::{MaybeSend, NetError};
use crate::net::utils::{dropped_task_error, spawn_named};
use crate::types::PeekBuf;
use bytes::{Bytes, BytesMut};
use futures_core::stream::BoxStream;
use futures_core::Stream;
use futures_util::{stream, StreamExt, TryStreamExt};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{mpsc, Notify};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::io::StreamReader;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

/// Default for how many bytes from the start of a body a [`SharedBody`] keeps for subscribers
/// that attach after the first chunk was pushed: 4 MiB.
pub const DEFAULT_REPLAY_LIMIT: usize = 4 * 1024 * 1024;

/// Bounded, fan-out byte stream with per-subscriber queues and replay.
///
/// `SharedBody` lets one producer push `Bytes` while any number of subscribers
/// receive them as a `Stream<Item = Result<bytes::Bytes, NetError>>`.
///
/// - Each subscriber has its **own bounded queue** (capacity set on creation).
/// - When a queue is full, a body driven by [`from_reader`](Self::from_reader), as a fetch's
///   is, or by [`push_wait`](Self::push_wait) **waits** for that subscriber. The slowest one
///   sets the pace for all, so drop a stream that is no longer read, or cancel its request.
/// - A [lossy](Self::subscribe_lossy) subscriber is not waited for: it is **dropped** (other
///   subscribers keep receiving) and its stream ends with an error. [`push`](Self::push)
///   waits for nobody, and drops any subscriber that way.
/// - `finish()` ends all subscribers with EOF; `error(e)` delivers `Err(e)`
///   and then ends.
///
/// Every subscriber made with [`subscribe_stream`](Self::subscribe_stream) or
/// [`subscribe_with_cap`](Self::subscribe_with_cap) gets the body **from its first byte**,
/// even one that subscribes after the body has ended. For that, the first
/// [replay limit](Self::with_replay_limit) bytes pushed are kept ([`DEFAULT_REPLAY_LIMIT`]
/// unless set otherwise). A subscriber that attaches after more than that was pushed gets an
/// error instead. A body driven by [`from_reader`](Self::from_reader) waits for the first
/// subscriber before it starts reading, so that one always gets the whole body. Useful to
/// send one response body to several consumers, such as the HTML parser and a download writer.
///
/// # Examples
///
/// Basic broadcast to two subscribers, the second one late:
/// ```
/// # use bytes::Bytes;
/// # use futures_util::StreamExt;
/// # use gosub_sonar::SharedBody;
/// let sb = SharedBody::new(8);
/// let mut a = sb.subscribe_stream();
/// sb.push(Bytes::from_static(b"hi"));
/// let mut b = sb.subscribe_stream();
/// sb.finish();
///
/// # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
/// assert_eq!(&a.next().await.unwrap().unwrap()[..], b"hi");
/// assert!(a.next().await.is_none());
/// assert_eq!(&b.next().await.unwrap().unwrap()[..], b"hi");
/// assert!(b.next().await.is_none());
/// # });
/// ```
#[derive(Clone)]
pub struct SharedBody {
    inner: Arc<Hold>,
}

/// What a handle, its clones and every stream made from them reach the body through.
pub(crate) struct Hold {
    /// `None` once the request was cancelled: the body is not kept alive from here any more.
    state: Mutex<Option<Arc<Mutex<State>>>>,
    /// The request these belong to, if any.
    request: Option<Arc<RequestEnd>>,
}

impl Hold {
    fn state(&self) -> Option<Arc<Mutex<State>>> {
        self.state.lock().clone()
    }

    fn is_cancelled(&self) -> bool {
        is_cancelled(&self.request)
    }

    /// Lets go of the body for the request, which was cancelled, as if its caller had dropped
    /// every handle and stream.
    pub(crate) fn release(&self) {
        let Some(state) = self.state.lock().take() else {
            return;
        };
        let mut st = state.lock();
        let had_subscriber = !st.subs.is_empty();
        st.subs.retain(|_, sub| !is_cancelled(&sub.request));
        // Another request may have yet to subscribe; see `PumpEnd::would_lose_start`.
        if had_subscriber && st.subs.is_empty() {
            st.has_subscriber = false;
        }
    }
}

/// What a reader gets once its request was cancelled.
fn cancelled_error() -> NetError {
    NetError::Cancelled(CANCELLED_BY_CALLER.into())
}

fn is_cancelled(request: &Option<Arc<RequestEnd>>) -> bool {
    request.as_ref().is_some_and(|r| r.is_cancelled())
}

/// Waits until the caller cancels `request`; forever without one.
async fn cancelled(request: &Option<Arc<RequestEnd>>) {
    match request {
        Some(request) => request.cancelled().cancelled().await,
        None => std::future::pending().await,
    }
}

// Internal state of a shared body
struct State {
    /// Active subscribers
    subs: HashMap<u64, Subscriber>,
    /// Monotic id for subscribers
    next_id: AtomicU64,
    /// Limit on how many subscribers per queue are allowed
    max_queue: usize,
    /// If true, any additional push() is ignored. The stream is closed.
    closed: bool,
    /// Signalled when the first subscriber attaches. `from_reader` waits for this before it
    /// starts reading, so nothing is pushed while there is nobody to receive it.
    first_subscriber: Arc<Notify>,
    /// Whether a subscriber has attached. Unset again when a cancelled request took the last
    /// ones with it (see [`Hold::release`]).
    has_subscriber: bool,
    /// A [`push_wait`](SharedBody::push_wait) recorded its chunk and is still delivering it.
    /// Another push meanwhile breaks the single-producer contract: its chunk could reach a
    /// lossless subscriber ahead of the waiting one.
    delivering: bool,
    /// Cancelled when the state is dropped: every handle and every subscriber's stream is
    /// gone or its request cancelled, so nobody can read the body any more. `from_reader` stops
    /// reading on it.
    abandoned: CancellationToken,
    /// The error the body ended with, if any. A subscriber's stream yields it after its queue
    /// drains, and one that attaches after the end gets it after the replay.
    error: Option<NetError>,
    /// Most bytes `replay` may hold.
    replay_limit: usize,
    /// Every byte pushed so far, while they fit in `replay_limit`; `None` once they did not,
    /// after which a new (non-live) subscriber can no longer get the whole body.
    replay: Option<Replay>,
    replay_bytes: usize,
}

/// Chunks below this size are copied together into the replay. Kept one `Bytes` each, a body
/// pushed a byte at a time cost a hundred times its replay limit.
const REPLAY_BLOCK: usize = 16 * 1024;

/// The start of the body, for subscribers that attach late.
#[derive(Default)]
struct Replay {
    // In order: full blocks, and chunks pushed at block size or larger, as they came.
    blocks: Vec<Bytes>,
    // Small chunks since the last block.
    open: BytesMut,
}

impl Replay {
    fn push(&mut self, chunk: &Bytes) {
        if chunk.len() >= REPLAY_BLOCK {
            self.seal();
            self.blocks.push(chunk.clone());
            return;
        }
        if self.open.is_empty() {
            self.open.reserve(REPLAY_BLOCK);
        }
        self.open.extend_from_slice(chunk);
        if self.open.len() >= REPLAY_BLOCK {
            self.seal();
        }
    }

    fn seal(&mut self) {
        if !self.open.is_empty() {
            self.blocks.push(std::mem::take(&mut self.open).freeze());
        }
    }

    /// What a late subscriber is replayed: the blocks, then a copy of the open one.
    fn chunks(&self) -> Vec<Bytes> {
        let mut out = self.blocks.clone();
        if !self.open.is_empty() {
            out.push(Bytes::copy_from_slice(&self.open));
        }
        out
    }
}

impl State {
    fn new(max_queue: usize, replay_limit: usize) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            subs: HashMap::new(),
            next_id: AtomicU64::new(1),
            max_queue,
            closed: false,
            first_subscriber: Arc::new(Notify::new()),
            has_subscriber: false,
            delivering: false,
            abandoned: CancellationToken::new(),
            error: None,
            replay_limit,
            replay: Some(Replay::default()),
            replay_bytes: 0,
        }))
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.abandoned.cancel();
    }
}

/// One subscriber's queue, plus the flag that tells its stream why the queue
/// closed: dropped for lagging (an error is due) or finished (a clean end).
struct Subscriber {
    tx: mpsc::Sender<Result<Bytes, NetError>>,
    lagged: Arc<std::sync::atomic::AtomicBool>,
    /// Not dropped for lagging: [`SharedBody::push_wait`] waits for room in its queue.
    lossless: bool,
    request: Option<Arc<RequestEnd>>,
}

/// A subscriber as one push sees it, taken under the lock and used after it is released.
struct Target {
    id: u64,
    tx: mpsc::Sender<Result<Bytes, NetError>>,
    lagged: Arc<std::sync::atomic::AtomicBool>,
    lossless: bool,
    request: Option<Arc<RequestEnd>>,
}

/// The error a subscriber gets when the start of the body is no longer kept for it.
fn replay_overflow_error(limit: usize) -> NetError {
    NetError::Read(Arc::new(anyhow::anyhow!(
        "body subscribed too late: more than the {limit} byte replay limit was already pushed, \
         so its start is no longer held"
    )))
}

impl SharedBody {
    /// Creates a new `SharedBody` with the given per-subscriber queue capacity and the
    /// default replay limit ([`DEFAULT_REPLAY_LIMIT`]).
    ///
    /// Each subscriber gets a queue with this capacity. What happens when it is full depends
    /// on the subscriber and on how the body is pushed, see [`SharedBody`].
    ///
    /// A capacity of **1–4** keeps latency low; **32+** favors throughput.
    pub fn new(max_queue: usize) -> Self {
        Self::with_replay_limit(max_queue, DEFAULT_REPLAY_LIMIT)
    }

    /// Creates a new `SharedBody` that keeps up to `replay_limit` bytes from the start of the
    /// body for subscribers that attach late.
    ///
    /// While the body pushed so far fits in the limit, a new subscriber gets all of it and
    /// then the live chunks. Once more than that has been pushed, the kept chunks are
    /// released and a subscriber that attaches later gets a [`NetError::Read`]. Subscribers
    /// that were already attached are unaffected. `0` keeps nothing, so only subscribers
    /// that attach before the first non-empty chunk get the body.
    ///
    /// The chunks are kept (reference-counted, not copied) until the limit is passed or the
    /// last handle to the `SharedBody` is dropped, including after the body has ended.
    pub fn with_replay_limit(max_queue: usize, replay_limit: usize) -> Self {
        Self::over(State::new(max_queue, replay_limit))
    }

    /// A handle that belongs to no request.
    fn over(state: Arc<Mutex<State>>) -> Self {
        Self {
            inner: Arc::new(Hold {
                state: Mutex::new(Some(state)),
                request: None,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn holds_body(&self) -> bool {
        self.inner.state().is_some()
    }

    /// Another handle on this body, for the caller of `request`, and what it holds the body by.
    pub(crate) fn for_request(&self, request: Arc<RequestEnd>) -> (Self, Arc<Hold>) {
        let hold = Arc::new(Hold {
            state: Mutex::new(self.inner.state()),
            request: Some(request),
        });
        (
            Self {
                inner: hold.clone(),
            },
            hold,
        )
    }

    /// Does nothing. It used to make the next `n` subscribers start from the beginning of
    /// the body, which every subscriber now does (up to the replay limit). Kept so existing
    /// callers still compile.
    pub fn reserve(&self, n: usize) {
        let _ = n;
    }

    /// Pushes a chunk to all current subscribers (best-effort, non-blocking), and keeps it for
    /// later subscribers while the body so far fits in the replay limit.
    ///
    /// - If a subscriber's queue is **full**, that subscriber is removed and its
    ///   stream yields an error, then ends: it missed this chunk. Only
    ///   [`push_wait`](Self::push_wait) waits for room.
    /// - If a subscriber's queue is **closed** (the stream was dropped), it is removed.
    ///   A dropped stream deregisters itself, so this only happens when a push races
    ///   that drop.
    /// - If [`finish`](Self::finish) or [`error`](Self::error) has been called,
    ///   additional pushes are ignored.
    pub fn push(&self, chunk: Bytes) {
        let Some(state) = self.inner.state() else {
            return;
        };
        let Some(targets) = Self::record(&state, &chunk, false) else {
            return;
        };
        let mut to_remove = Vec::new();
        for target in targets {
            Self::try_deliver(target, &chunk, &mut to_remove);
        }
        Self::remove(&state, &to_remove);
    }

    /// Like [`push`](Self::push), but waits until every subscriber has room for the chunk, so
    /// none of them misses it. Only [lossy](Self::subscribe_lossy) and
    /// [live](Self::subscribe_live) ones are served as `push` serves them. A subscriber whose
    /// stream is dropped, or whose request is cancelled, stops being waited for.
    ///
    /// A subscriber that stops reading without dropping its stream stalls the producer:
    /// callers race this against their own cancellation and deadlines.
    ///
    /// A body has one producer: the next `push` or `push_wait` comes after this one returns
    /// (or is dropped). Overlapping them could deliver a later chunk to a lossless subscriber
    /// before this one; debug builds panic on it.
    pub async fn push_wait(&self, chunk: Bytes) {
        let Some(state) = self.inner.state() else {
            return;
        };
        let Some(targets) = Self::record(&state, &chunk, true) else {
            return;
        };
        // Cleared however this ends, a drop mid-delivery included.
        struct Delivering<'a>(&'a Mutex<State>);
        impl Drop for Delivering<'_> {
            fn drop(&mut self) {
                self.0.lock().delivering = false;
            }
        }
        let _delivering = Delivering(&state);
        let mut to_remove = Vec::new();
        let mut waiting = Vec::new();
        for target in targets {
            if target.lossless {
                waiting.push(target);
            } else {
                Self::try_deliver(target, &chunk, &mut to_remove);
            }
        }
        for target in waiting {
            let sent = tokio::select! {
                sent = target.tx.send(Ok(chunk.clone())) => sent.is_ok(),
                _ = cancelled(&target.request) => false,
            };
            if !sent {
                to_remove.push(target.id);
            }
        }
        Self::remove(&state, &to_remove);
    }

    /// Keeps `chunk` for later subscribers while the body fits in the replay limit, and
    /// returns who it goes to now; `None` once the body has ended.
    ///
    /// Both happen under one lock, so a subscriber attaching at the same time gets the chunk
    /// exactly once, in its replay or live. `waiting` marks a `push_wait` delivering it.
    fn record(state: &Mutex<State>, chunk: &Bytes, waiting: bool) -> Option<Vec<Target>> {
        let mut st = state.lock();
        debug_assert!(
            !st.delivering,
            "SharedBody has one producer: a push overlapped a push_wait still delivering"
        );
        if st.closed {
            return None;
        }
        st.delivering = waiting;
        let total = st.replay_bytes.saturating_add(chunk.len());
        if total <= st.replay_limit {
            if let Some(kept) = st.replay.as_mut() {
                if !chunk.is_empty() {
                    kept.push(chunk);
                }
                st.replay_bytes = total;
            }
        } else {
            st.replay = None;
            st.replay_bytes = 0;
        }
        Some(
            st.subs
                .iter()
                .map(|(id, sub)| Target {
                    id: *id,
                    tx: sub.tx.clone(),
                    lagged: Arc::clone(&sub.lagged),
                    lossless: sub.lossless,
                    request: sub.request.clone(),
                })
                .collect(),
        )
    }

    /// Hands `chunk` to `target` without waiting. A full queue drops the subscriber: it
    /// missed this chunk, and its stream says so with an error.
    fn try_deliver(target: Target, chunk: &Bytes, to_remove: &mut Vec<u64>) {
        match target.tx.try_send(Ok(chunk.clone())) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                target
                    .lagged
                    .store(true, std::sync::atomic::Ordering::Release);
                to_remove.push(target.id);
            }
            // The stream was dropped and is deregistering itself.
            Err(mpsc::error::TrySendError::Closed(_)) => to_remove.push(target.id),
        }
    }

    fn remove(state: &Mutex<State>, ids: &[u64]) {
        if !ids.is_empty() {
            let mut st = state.lock();
            for id in ids {
                st.subs.remove(id);
            }
        }
    }

    /// Ends the body with an error.
    ///
    /// After this call:
    /// - Each subscriber receives what was already queued for it, then `Err(e.clone())`,
    ///   then the end (`None`). The error is not sent through the queue, so a subscriber
    ///   whose queue is full still gets it rather than a clean end.
    /// - New subscribers get the kept chunks (if the body still fit in the replay limit),
    ///   then the same `Err(e)`, then the end.
    pub fn error(&self, e: NetError) {
        // Record the error, then drop the senders: each stream reports it once its queue is
        // drained (see `SubStream::poll_next`).
        let Some(state) = self.inner.state() else {
            return;
        };
        let _dropped: Vec<mpsc::Sender<Result<Bytes, NetError>>> = {
            let mut st = state.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            st.error = Some(e);
            st.subs.drain().map(|(_, sub)| sub.tx).collect()
        };
    }

    /// Finishes the stream cleanly (EOF).
    ///
    /// Dropping all senders causes subscribers to yield `None`. New subscribers
    /// get the kept chunks and then the end, or an error when the body did not fit in the
    /// replay limit.
    pub fn finish(&self) {
        let Some(state) = self.inner.state() else {
            return;
        };
        // closed -> drop all senders so receivers see EOF
        let _dropped: Vec<mpsc::Sender<Result<Bytes, NetError>>> = {
            let mut st = state.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            st.subs.drain().map(|(_, sub)| sub.tx).collect()
        };

        // dropping senders is enough; receivers yield None (EOF)
    }

    /// Subscribes to the whole body, returning a stream of body chunks with a queue of
    /// `max_queue` chunks.
    ///
    /// The stream starts with the chunks pushed before this call, then continues with live
    /// ones, in order. If more than the replay limit was pushed before this call, the stream
    /// is a single [`NetError::Read`] and then the end. Subscribing after the body ended
    /// yields the kept chunks and then the error it ended with, or the end.
    ///
    /// It is not dropped for lagging: [`push_wait`](Self::push_wait), which
    /// [`from_reader`](Self::from_reader) uses, waits for room in its queue. It slows the
    /// producer to its own pace, and with it every other subscriber. One that stops reading
    /// holds up the body until its stream is dropped or the body is cancelled or runs out of
    /// `total_timeout`; the read idle timeout does not run meanwhile. A producer that uses
    /// [`push`](Self::push) does not wait and still drops it.
    ///
    /// See also [`subscribe_stream`](Self::subscribe_stream) for using the
    /// default capacity configured at `SharedBody` creation.
    pub fn subscribe_with_cap(
        &self,
        max_queue: usize,
    ) -> BoxStream<'static, Result<Bytes, NetError>> {
        self.subscribe(Some(max_queue), true, true)
    }

    /// Subscribes to the whole body as [`subscribe_stream`](Self::subscribe_stream) does, but
    /// the producer never waits for this subscriber: once its queue is full it is dropped, and
    /// its stream ends with a [`NetError::Read`]. For a consumer that may lose the body and
    /// must not slow it down for the others.
    pub fn subscribe_lossy(&self) -> BoxStream<'static, Result<Bytes, NetError>> {
        self.subscribe(None, true, false)
    }

    /// [`subscribe_lossy`](Self::subscribe_lossy) with a queue of `max_queue` chunks, which is
    /// how far it can lag before it is dropped.
    pub fn subscribe_lossy_with_cap(
        &self,
        max_queue: usize,
    ) -> BoxStream<'static, Result<Bytes, NetError>> {
        self.subscribe(Some(max_queue), true, false)
    }

    /// Subscribes to the chunks pushed **from now on** only, with the default queue capacity.
    ///
    /// Nothing is replayed, so unless it attaches before the first push this stream is not
    /// the whole body, even when it ends cleanly. Meant for progress observers, so the
    /// producer does not wait for it: it is dropped when its queue is full. Use
    /// [`subscribe_stream`](Self::subscribe_stream) for the body itself.
    pub fn subscribe_live(&self) -> BoxStream<'static, Result<Bytes, NetError>> {
        self.subscribe(None, false, false)
    }

    /// The same as [`subscribe_stream`](Self::subscribe_stream).
    pub fn subscribe_lossless(&self) -> BoxStream<'static, Result<Bytes, NetError>> {
        self.subscribe_stream()
    }

    /// A subscriber with a queue of `max_queue` chunks, or as many as the body was created with.
    fn subscribe(
        &self,
        max_queue: Option<usize>,
        replay: bool,
        lossless: bool,
    ) -> BoxStream<'static, Result<Bytes, NetError>> {
        let Some(state) = self.inner.state() else {
            return stream::once(async { Err(cancelled_error()) }).boxed();
        };
        let (rx, id, lagged, prefix) = {
            let mut st = state.lock();
            // Under the lock `Hold::release` takes: a cancel that comes later finds the
            // subscriber registered below.
            if self.inner.is_cancelled() {
                return stream::once(async { Err(cancelled_error()) }).boxed();
            }
            // The replay is taken under the same lock as the registration below, so every
            // chunk is either in it or delivered live.
            let prefix: Vec<Bytes> = if replay {
                match st.replay.as_ref() {
                    Some(kept) => kept.chunks(),
                    None => {
                        let e = replay_overflow_error(st.replay_limit);
                        return stream::once(async move { Err(e) }).boxed();
                    }
                }
            } else {
                Vec::new()
            };
            if st.closed {
                let tail = match st.error.clone() {
                    Some(e) => stream::once(async move { Err(e) }).boxed(),
                    None => stream::empty::<Result<Bytes, NetError>>().boxed(),
                };
                return stream::iter(prefix.into_iter().map(Ok)).chain(tail).boxed();
            }

            let (tx, rx) = mpsc::channel(max_queue.unwrap_or(st.max_queue));
            let id = st
                .next_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let lagged = Arc::new(std::sync::atomic::AtomicBool::new(false));
            st.subs.insert(
                id,
                Subscriber {
                    tx,
                    lagged: Arc::clone(&lagged),
                    lossless,
                    request: self.inner.request.clone(),
                },
            );
            if !st.has_subscriber {
                st.has_subscriber = true;
                // notify_one stores a permit if the pump isn't waiting yet
                st.first_subscriber.notify_one();
            }
            (rx, id, lagged, prefix)
        };

        SubStream {
            id,
            parent: self.inner.clone(),
            prefix: prefix.into(),
            inner: ReceiverStream::new(rx),
            lagged,
            cancelled: None,
            done: false,
        }
        .boxed()
    }

    /// Subscribes to the whole body with the default per-subscriber queue capacity.
    ///
    /// The capacity is the `max_queue` value that was provided to [`new`](Self::new). See
    /// [`subscribe_with_cap`](Self::subscribe_with_cap) for what the stream yields.
    pub fn subscribe_stream(&self) -> BoxStream<'static, Result<Bytes, NetError>> {
        self.subscribe(None, true, true)
    }

    /// Returns an `AsyncRead` that yields `peek` first, then the body from `shared`.
    ///
    /// This is useful when downstream code expects an `AsyncRead` instead of a
    /// `Stream` (e.g., `tokio::io::copy`). The returned reader:
    ///
    /// 1. Reads the provided `peek` buffer.
    /// 2. Continues with chunks from `shared.subscribe_stream()`, which starts at the
    ///    beginning of `shared` (within the replay limit).
    ///
    /// The producer waits for this reader as it does for `subscribe_stream`: drop it when it
    /// is no longer read.
    ///
    /// # Example
    /// ```ignore
    /// # use std::{pin::Pin, sync::Arc};
    /// # use tokio::io::{self, AsyncReadExt};
    /// # use gosub_net::net::shared_body::SharedBody;
    /// let shared = Arc::new(SharedBody::new(8));
    /// let mut r = SharedBody::combined_reader(b"HEAD".to_vec(), shared.clone());
    /// # tokio_test::block_on(async {
    /// let mut out = Vec::new();
    /// r.read_to_end(&mut out).await.unwrap();
    /// # let _ = out;
    /// # });
    /// ```
    pub fn combined_reader(
        peek_buf: PeekBuf,
        shared: Arc<SharedBody>,
    ) -> Pin<Box<dyn AsyncRead + Send>> {
        let head = stream::iter([Ok::<Bytes, std::io::Error>(peek_buf.into_bytes())]);
        let rest_stream = shared.subscribe_stream().map_err(|e: NetError| e.to_io());

        let combined = head.chain(rest_stream);
        Box::pin(StreamReader::new(combined))
    }

    /// The same as [`combined_reader`](Self::combined_reader).
    pub fn combined_reader_lossless(
        peek_buf: PeekBuf,
        shared: Arc<SharedBody>,
    ) -> Pin<Box<dyn AsyncRead + Send>> {
        Self::combined_reader(peek_buf, shared)
    }

    /// [`combined_reader`](Self::combined_reader) over a [lossy](Self::subscribe_lossy)
    /// subscriber: the producer does not wait for the reader, which fails when it falls behind.
    pub fn combined_reader_lossy(
        peek_buf: PeekBuf,
        shared: Arc<SharedBody>,
    ) -> Pin<Box<dyn AsyncRead + Send>> {
        let head = stream::iter([Ok::<Bytes, std::io::Error>(peek_buf.into_bytes())]);
        let rest_stream = shared.subscribe_lossy().map_err(|e: NetError| e.to_io());
        Box::pin(StreamReader::new(head.chain(rest_stream)))
    }
}

/// Options to wrap an `AsyncRead` into a `SharedBody` via
/// [`SharedBody::from_reader`].
///
/// These control buffering, cancellation, timeouts, and byte limits.
pub struct ReaderOptions {
    /// Per-subscriber queue capacity for the `SharedBody` created by
    /// [`from_reader`](SharedBody::from_reader).
    ///
    /// Larger values increase tolerance for short subscriber stalls, at the cost
    /// of memory. With small values reading waits for a slow subscriber sooner, and a lossy
    /// one is dropped sooner.
    pub capacity: usize,
    /// Size of the temporary read buffer used when pulling from the source
    /// `AsyncRead`. Larger buffers reduce syscalls but may raise latency per chunk.
    pub buf_size: usize,
    /// Optional cooperative cancellation token. If cancelled, reading stops and
    /// subscribers receive `NetError::Cancelled`.
    pub cancel: Option<CancellationToken>,
    /// Maximum allowed time between successful read operations. When exceeded,
    /// reading stops with `NetError::Timeout("read idle timeout")`. It does not run while
    /// reading waits for a slow subscriber; only `total_timeout` and `cancel` end that.
    pub idle_timeout: Option<Duration>,
    /// Total deadline for the entire body. When exceeded, reading stops with
    /// `NetError::Timeout("total read timeout")`.
    pub total_timeout: Option<Duration>,
    /// Maximum size of the body in bytes, counting `already_read`. A body that exceeds this
    /// limit ends with [`NetError::BodyTooLarge`] carrying it and closes the stream; a body of
    /// exactly this size is delivered normally.
    pub max_size: Option<u64>,
    /// Bytes of the body read off `reader` before it was handed over, e.g. a peek buffer. They
    /// count towards `max_size`, so the limit and the error name the whole body. Default 0.
    pub already_read: u64,
    /// How many bytes from the start of the body are kept for subscribers that attach after
    /// reading began; see [`SharedBody::with_replay_limit`]. Default
    /// [`DEFAULT_REPLAY_LIMIT`].
    pub replay_limit: usize,
}

impl Default for ReaderOptions {
    fn default() -> Self {
        Self {
            capacity: 32,
            buf_size: 16 * 1024,
            cancel: None,
            idle_timeout: None,
            total_timeout: None,
            max_size: None,
            already_read: 0,
            replay_limit: DEFAULT_REPLAY_LIMIT,
        }
    }
}

impl SharedBody {
    /// Spawns a background task that reads from `reader` and pushes chunks into
    /// a new `SharedBody`, honoring cancellation, timeouts, and size limits.
    ///
    /// - On EOF: calls [`finish`](Self::finish).
    /// - On I/O error or policy violation: calls [`error`](Self::error). A `reader` that panics
    ///   ends the body with an error too.
    /// - Once every handle to the returned `SharedBody` and every stream from it is dropped:
    ///   stops reading, since nobody can read the body any more, and drops `reader`.
    ///
    /// Reading starts when the first subscriber attaches, so that subscriber gets the whole
    /// body even if it subscribes a while after this returns. If nobody subscribes within
    /// `idle_timeout` (or `total_timeout` / cancellation hits first) the body ends with that
    /// error instead of holding the connection open.
    ///
    /// Reading waits for the slowest subscriber that is not lossy. Read two streams of one body
    /// at the same time, not one after the other: the first would wait for the second.
    ///
    /// # Examples
    /// Wrap a `reqwest` body (converted to `AsyncRead`) and tee it:
    /// ```ignore
    /// # use std::sync::Arc;
    /// # use futures_util::TryStreamExt;
    /// # use gosub_net::net::shared_body::{SharedBody, ReaderOptions};
    /// # async fn demo(mut r: impl tokio::io::AsyncRead + Send + Unpin + 'static) {
    /// let body = SharedBody::from_reader(r, ReaderOptions::default());
    /// let mut a = body.subscribe_stream();
    /// let mut b = body.subscribe_stream();
    ///
    /// // A: count bytes
    /// tokio::spawn(async move {
    ///     let mut total = 0usize;
    ///     while let Some(chunk) = a.next().await {
    ///         total += chunk.unwrap().len();
    ///     }
    ///     println!("A total={}", total);
    /// });
    ///
    /// // B: collect whole body
    /// tokio::spawn(async move {
    ///     let collected = b.try_fold(Vec::new(), |mut acc, bytes| async move {
    ///         acc.extend_from_slice(&bytes);
    ///         Ok(acc)
    ///     }).await.unwrap();
    ///     println!("B len={}", collected.len());
    /// });
    /// # }
    /// ```
    pub fn from_reader<R>(reader: R, opts: ReaderOptions) -> Arc<Self>
    where
        R: AsyncRead + MaybeSend + 'static + Unpin,
    {
        Self::from_reader_with(reader, opts, |_| {})
    }

    /// [`from_reader`](Self::from_reader) that gives `on_error` the error the body ends with,
    /// before `reader` is dropped.
    pub(crate) fn from_reader_with<R>(
        mut reader: R,
        opts: ReaderOptions,
        on_error: impl Fn(&NetError) + Send + Sync + 'static,
    ) -> Arc<Self>
    where
        R: AsyncRead + MaybeSend + 'static + Unpin,
    {
        let state = State::new(opts.capacity, opts.replay_limit);
        let sb = Arc::new(SharedBody::over(state.clone()));
        // The pump holds the state weakly, so it stops once every handle and every subscriber's
        // stream is gone instead of reading on for nobody. Returning drops `reader`, and what
        // it holds with it (a fetch's connection slots).
        let (state, abandoned, first_subscriber) = {
            let st = state.lock();
            (
                Arc::downgrade(&state),
                st.abandoned.clone(),
                st.first_subscriber.clone(),
            )
        };

        // Made here, so that it also ends the body of a pump that never gets to run.
        let end = PumpEnd { state, on_error };

        // read in background
        spawn_named("SharedBody::from_reader pump", async move {
            let ReaderOptions {
                capacity: _,
                buf_size,
                cancel,
                idle_timeout,
                total_timeout,
                max_size,
                already_read,
                replay_limit: _,
            } = opts;

            let live = || end.live();
            let fail = |e: NetError, reader: R| end.fail(e, reader);

            let deadline = total_timeout.map(|d| timer::Instant::now() + d);
            let cancel = cancel.unwrap_or_else(CancellationToken::new);
            let mut buf = vec![0u8; buf_size];
            let mut total_read: u64 = already_read;

            // Some helper functions
            let check_total_deadline = |now: timer::Instant| -> Result<(), NetError> {
                if let Some(dl) = deadline {
                    if now >= dl {
                        return Err(NetError::Timeout("total read timeout".to_string()));
                    }
                }
                Ok(())
            };

            // Make sure we haven't already exceeded the total deadline
            if let Err(e) = check_total_deadline(timer::Instant::now()) {
                fail(e, reader);
                return;
            }

            // What was read before the reader was handed over can be over the cap on its own;
            // the probe below would take a clean EOF for a body of exactly the cap.
            if let Some(max) = max_size {
                if already_read > max {
                    fail(NetError::BodyTooLarge { max }, reader);
                    return;
                }
            }

            // Don't read until someone is listening. A subscriber that attaches after reading
            // began only gets the start of the body if it fits in the replay limit, so reading
            // early would limit the first subscriber too. The reader typically
            // already holds bytes (the part of the first chunk beyond the peek buffer), and the
            // caller gets the SharedBody through a channel before it can subscribe. Same
            // limits as a read while waiting, so an abandoned result doesn't hold the
            // connection forever.
            let wait_for_subscriber = || async {
                let idle_sleep = async {
                    match idle_timeout {
                        Some(d) => timer::sleep(d).await,
                        None => std::future::pending().await,
                    }
                };
                let deadline_sleep = async {
                    match deadline {
                        Some(dl) => timer::sleep_until(dl).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = first_subscriber.notified() => Ok(()),
                    // Ends the body for nobody.
                    _ = abandoned.cancelled() => Err(NetError::Cancelled(
                        "body abandoned".to_string(),
                    )),
                    _ = cancel.cancelled() => Err(NetError::Cancelled(
                        "read cancelled".to_string(),
                    )),
                    _ = idle_sleep => Err(NetError::Timeout(
                        "no subscriber attached before read idle timeout".to_string(),
                    )),
                    _ = deadline_sleep => Err(NetError::Timeout("total read timeout".to_string())),
                }
            };
            if let Err(e) = wait_for_subscriber().await {
                fail(e, reader);
                return;
            }

            loop {
                // User cancelled the read (fast path; the select below also observes a cancel
                // that arrives while a read is blocked)
                if cancel.is_cancelled() {
                    fail(NetError::Cancelled("read cancelled".to_string()), reader);
                    return;
                }

                // Check how much we can read this iteration. When the max-size budget is
                // exhausted, probe one byte: a clean EOF means the body is exactly max_size
                // (legal); any data means the limit is exceeded. `probing` holds the cap then.
                let (read_cap, probing) = if let Some(max) = max_size {
                    let remaining = max.saturating_sub(total_read);
                    if remaining == 0 {
                        (1, Some(max))
                    } else {
                        (remaining.min(buf.len() as u64) as usize, None)
                    }
                } else {
                    (buf.len(), None)
                };

                // Race the read against cancellation, the per-read idle timeout, and the total
                // deadline, so a blocked read cannot outlive any of them.
                let idle_sleep = async {
                    match idle_timeout {
                        Some(d) => timer::sleep(d).await,
                        None => std::future::pending().await,
                    }
                };
                let deadline_sleep = async {
                    match deadline {
                        Some(dl) => timer::sleep_until(dl).await,
                        None => std::future::pending().await,
                    }
                };
                let read_res = tokio::select! {
                    r = reader.read(&mut buf[..read_cap]) => r.map_err(NetError::from),
                    _ = abandoned.cancelled() => return,
                    _ = cancel.cancelled() => Err(NetError::Cancelled("read cancelled".to_string())),
                    _ = idle_sleep => Err(NetError::Timeout("read idle timeout".to_string())),
                    _ = deadline_sleep => Err(NetError::Timeout("total read timeout".to_string())),
                };

                match read_res {
                    Ok(0) => {
                        // EOF — also the probing case where the body ends exactly at max_size
                        if let Some(sb) = live() {
                            sb.finish();
                        }
                        return;
                    }
                    Ok(n) => {
                        if let Some(max) = probing {
                            // The reader produced data beyond the max-size budget
                            fail(NetError::BodyTooLarge { max }, reader);
                            return;
                        }
                        total_read = total_read.saturating_add(n as u64);

                        // A cancelled request took the last subscriber, and the start of the body
                        // would be lost to one that has yet to attach.
                        while end.would_lose_start(n) {
                            if let Err(e) = wait_for_subscriber().await {
                                fail(e, reader);
                                return;
                            }
                        }

                        // Push to shared body, if anyone can still read it. A lossless
                        // subscriber is waited for; the handle held meanwhile does not keep
                        // the body alive past it, since a dropped stream ends the wait.
                        let Some(sb) = live() else { return };
                        let deadline_sleep = async {
                            match deadline {
                                Some(dl) => timer::sleep_until(dl).await,
                                None => std::future::pending().await,
                            }
                        };
                        tokio::select! {
                            _ = sb.push_wait(Bytes::copy_from_slice(&buf[..n])) => {}
                            _ = cancel.cancelled() => {
                                fail(NetError::Cancelled("read cancelled".to_string()), reader);
                                return;
                            }
                            _ = deadline_sleep => {
                                fail(NetError::Timeout("total read timeout".to_string()), reader);
                                return;
                            }
                        }
                        drop(sb);

                        // Did we hit the total deadline?
                        if let Err(e) = check_total_deadline(timer::Instant::now()) {
                            fail(e, reader);
                            return;
                        }
                    }
                    Err(e) => {
                        fail(e, reader);
                        return;
                    }
                }
            }
        });

        sb
    }
}

/// Ends the body of a [`from_reader`](SharedBody::from_reader) pump, also when the pump is dropped
/// before it did: it panicked, or its runtime shut down.
struct PumpEnd<F: Fn(&NetError)> {
    state: Weak<Mutex<State>>,
    on_error: F,
}

impl<F: Fn(&NetError)> PumpEnd<F> {
    /// A strong handle only for the moment it is used: one held across a read would keep the
    /// state alive, and the pump with it.
    fn live(&self) -> Option<SharedBody> {
        self.state.upgrade().map(SharedBody::over)
    }

    /// Whether `n` more bytes would push the start of the body out of the replay while nobody is
    /// subscribed, because a cancelled request took the last subscriber with it.
    fn would_lose_start(&self, n: usize) -> bool {
        self.state.upgrade().is_some_and(|st| {
            let st = st.lock();
            !st.has_subscriber
                && st.replay.is_some()
                && st.replay_bytes.saturating_add(n) > st.replay_limit
        })
    }

    /// Ends the body with `e`. `reader` goes first: its drop reports the end of a fetch, so a
    /// subscriber that has the error cannot cancel the request before that.
    fn fail<R>(&self, e: NetError, reader: R) {
        (self.on_error)(&e);
        drop(reader);
        if let Some(sb) = self.live() {
            sb.error(e);
        }
    }
}

impl<F: Fn(&NetError)> Drop for PumpEnd<F> {
    fn drop(&mut self) {
        let open = self.state.upgrade().is_some_and(|st| !st.lock().closed);
        if open {
            self.fail(dropped_task_error(), ());
        }
    }
}

/// Per-subscriber stream returned by [`SharedBody::subscribe_*`].
///
/// Deregisters itself from the parent `SharedBody` on drop. You normally do not
/// use `SubStream` directly—treat it as an opaque `Stream<Item = Result<Bytes, NetError>>`.
struct SubStream {
    id: u64,
    parent: Arc<Hold>,
    /// Replayed chunks, yielded before anything live.
    prefix: std::collections::VecDeque<Bytes>,
    inner: ReceiverStream<Result<Bytes, NetError>>,
    /// Set by the producer when it dropped this subscriber for lagging.
    lagged: Arc<std::sync::atomic::AtomicBool>,
    /// Wakes a read that waits when the request is cancelled; made by the first that does.
    cancelled: Option<Pin<Box<WaitForCancellationFutureOwned>>>,
    /// The stream has yielded its last item.
    done: bool,
}

impl Stream for SubStream {
    type Item = Result<Bytes, NetError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        // Before what is still queued: the caller has given the body up.
        if this.parent.is_cancelled() {
            this.done = true;
            return Poll::Ready(Some(Err(cancelled_error())));
        }
        if let Some(chunk) = this.prefix.pop_front() {
            return Poll::Ready(Some(Ok(chunk)));
        }
        match Pin::new(&mut this.inner).poll_next(cx) {
            // The queue is closed and drained. If the subscriber was dropped for lagging, it
            // gets an error; if the body failed, it gets that error; otherwise a clean end.
            Poll::Ready(None) => {
                this.done = true;
                // Read after the queue closed: a body that ended whole ended the request too.
                if this.parent.is_cancelled() {
                    return Poll::Ready(Some(Err(cancelled_error())));
                }
                if this.lagged.load(std::sync::atomic::Ordering::Acquire) {
                    return Poll::Ready(Some(Err(NetError::Read(Arc::new(anyhow::anyhow!(
                        "body subscriber fell behind the producer and was dropped; the body is incomplete"
                    ))))));
                }
                let error = match this.parent.state() {
                    Some(state) => state.lock().error.clone(),
                    None => Some(cancelled_error()),
                };
                Poll::Ready(error.map(Err))
            }
            Poll::Pending => {
                let Some(request) = this.parent.request.as_ref() else {
                    return Poll::Pending;
                };
                let cancelled = this
                    .cancelled
                    .get_or_insert_with(|| Box::pin(request.cancelled().clone().cancelled_owned()));
                if cancelled.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                this.done = true;
                Poll::Ready(Some(Err(cancelled_error())))
            }
            other => other,
        }
    }
}

impl Drop for SubStream {
    fn drop(&mut self) {
        if let Some(state) = self.parent.state() {
            state.lock().subs.remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test(flavor = "current_thread")]
    async fn shared_body_broadcasts_and_finishes() {
        let sb = SharedBody::new(8);

        let mut s1 = sb.subscribe_stream();
        let mut s2 = sb.subscribe_stream();

        sb.push(Bytes::from_static(b"hello"));
        sb.push(Bytes::from_static(b" world"));
        sb.finish();

        // s1 sees both chunks then EOF (None)
        let a1 = s1.next().await.unwrap().unwrap();
        let a2 = s1.next().await.unwrap().unwrap();
        let expected1: &[u8] = b"hello";
        let expected2: &[u8] = b" world";
        assert_eq!((&a1[..], &a2[..]), (expected1, expected2));
        assert!(s1.next().await.is_none());

        // s2 sees both chunks then EOF
        let b1 = s2.next().await.unwrap().unwrap();
        let b2 = s2.next().await.unwrap().unwrap();
        let expected1: &[u8] = b"hello";
        let expected2: &[u8] = b" world";
        assert_eq!((&b1[..], &b2[..]), (expected1, expected2));
        assert!(s2.next().await.is_none());
    }

    async fn collect(
        mut s: BoxStream<'static, Result<Bytes, NetError>>,
    ) -> Result<Vec<u8>, NetError> {
        let mut out = Vec::new();
        while let Some(item) = s.next().await {
            out.extend_from_slice(&item?);
        }
        Ok(out)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_reserved_late_subscriber_starts_from_the_beginning() {
        let sb = SharedBody::new(8);
        sb.reserve(2);
        let s1 = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"a"));
        sb.push(Bytes::from_static(b"b"));
        let s2 = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"c"));
        sb.finish();
        assert_eq!(collect(s1).await.unwrap(), b"abc");
        assert_eq!(collect(s2).await.unwrap(), b"abc");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_reserved_subscriber_after_the_end_gets_the_whole_body() {
        let sb = SharedBody::new(8);
        sb.reserve(1);
        sb.push(Bytes::from_static(b"all"));
        sb.push(Bytes::from_static(b" of it"));
        sb.finish();
        assert_eq!(collect(sb.subscribe_stream()).await.unwrap(), b"all of it");

        let sb = SharedBody::new(8);
        sb.reserve(1);
        sb.push(Bytes::from_static(b"part"));
        sb.error(NetError::Cancelled("cut".into()));
        let mut s = sb.subscribe_stream();
        assert_eq!(
            s.next().await.unwrap().unwrap(),
            Bytes::from_static(b"part")
        );
        assert!(matches!(s.next().await, Some(Err(NetError::Cancelled(_)))));
        assert!(s.next().await.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_seat_past_the_replay_cap_gets_an_error_not_a_short_body() {
        let sb = SharedBody::new(8);
        sb.reserve(2);
        let _s1 = sb.subscribe_stream();
        let chunk = Bytes::from(vec![0u8; 1024 * 1024]);
        for _ in 0..5 {
            sb.push(chunk.clone());
        }
        let mut s2 = sb.subscribe_stream();
        assert!(matches!(s2.next().await, Some(Err(_))));
        assert!(s2.next().await.is_none());
    }

    /// A subscriber that attaches mid-stream, without any reservation, gets the chunks it
    /// missed and then the live ones, in order. Small missed chunks come as one.
    #[tokio::test(flavor = "current_thread")]
    async fn a_late_subscriber_gets_the_replay_then_live_chunks_in_order() {
        let sb = SharedBody::new(8);
        let s1 = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"a"));
        sb.push(Bytes::from_static(b"b"));
        sb.push(Bytes::from_static(b"c"));
        let mut s2 = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"d"));
        sb.push(Bytes::from_static(b"e"));
        let s3 = sb.subscribe_stream();
        sb.finish();
        let mut chunks = Vec::new();
        while let Some(chunk) = s2.next().await {
            chunks.push(chunk.unwrap());
        }
        assert_eq!(chunks, [&b"abc"[..], b"d", b"e"]);
        assert_eq!(collect(s1).await.unwrap(), b"abcde");
        assert_eq!(collect(s3).await.unwrap(), b"abcde");
    }

    /// A body pushed a byte at a time is replayed in blocks, not a `Bytes` per byte; a large
    /// chunk is kept as it came, behind the small ones before it.
    #[tokio::test(flavor = "current_thread")]
    async fn small_chunks_are_replayed_in_blocks() {
        let sb = SharedBody::new(8);
        let mut body = Vec::new();
        for i in 0..3 * REPLAY_BLOCK + 10 {
            let byte = Bytes::from(vec![i as u8]);
            body.extend_from_slice(&byte);
            sb.push(byte);
        }
        let big = Bytes::from(vec![7u8; REPLAY_BLOCK]);
        body.extend_from_slice(&big);
        sb.push(big.clone());
        sb.push(Bytes::from_static(b"end"));
        body.extend_from_slice(b"end");
        sb.finish();

        let mut chunks = Vec::new();
        let mut late = sb.subscribe_stream();
        while let Some(chunk) = late.next().await {
            chunks.push(chunk.unwrap());
        }
        let lens: Vec<usize> = chunks.iter().map(Bytes::len).collect();
        assert_eq!(
            lens,
            [
                REPLAY_BLOCK,
                REPLAY_BLOCK,
                REPLAY_BLOCK,
                10,
                REPLAY_BLOCK,
                3
            ]
        );
        assert_eq!(
            chunks[4].as_ptr(),
            big.as_ptr(),
            "a large chunk is not copied"
        );
        assert_eq!(chunks.concat(), body);
    }

    /// Joining mid-stream while the queue still holds chunks for others, and reading the
    /// replay while live chunks arrive behind it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_late_subscriber_reads_its_replay_while_live_chunks_queue_up() {
        let sb = SharedBody::new(8);
        let s1 = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"head-"));
        let mut s2 = sb.subscribe_stream();
        assert_eq!(
            s2.next().await.unwrap().unwrap(),
            Bytes::from_static(b"head-")
        );
        sb.push(Bytes::from_static(b"mid-"));
        sb.push(Bytes::from_static(b"tail"));
        sb.finish();
        assert_eq!(collect(s2).await.unwrap(), b"mid-tail");
        assert_eq!(collect(s1).await.unwrap(), b"head-mid-tail");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_subscriber_after_completion_gets_the_whole_body() {
        let sb = SharedBody::new(8);
        let first = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"all"));
        sb.push(Bytes::from_static(b" of it"));
        sb.finish();
        assert_eq!(collect(first).await.unwrap(), b"all of it");
        // Twice, after the first consumer is done with it: the replay is not used up.
        assert_eq!(collect(sb.subscribe_stream()).await.unwrap(), b"all of it");
        assert_eq!(collect(sb.subscribe_stream()).await.unwrap(), b"all of it");

        // Nobody attached before the end at all.
        let sb = SharedBody::new(8);
        sb.push(Bytes::from_static(b"unseen"));
        sb.finish();
        assert_eq!(collect(sb.subscribe_stream()).await.unwrap(), b"unseen");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_subscriber_after_a_failed_body_gets_what_came_then_the_error() {
        let sb = SharedBody::new(8);
        sb.push(Bytes::from_static(b"part"));
        sb.error(NetError::Cancelled("cut".into()));
        let mut s = sb.subscribe_stream();
        assert_eq!(
            s.next().await.unwrap().unwrap(),
            Bytes::from_static(b"part")
        );
        assert!(matches!(s.next().await, Some(Err(NetError::Cancelled(_)))));
        assert!(s.next().await.is_none());
    }

    /// Past the replay limit, a late subscriber gets one error and then the end, both while
    /// the body is still flowing and after it ended. Subscribers attached before the limit
    /// was passed are unaffected.
    #[tokio::test(flavor = "current_thread")]
    async fn a_late_subscriber_past_the_replay_limit_gets_an_error() {
        let sb = SharedBody::with_replay_limit(8, 10);
        let early = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"12345"));
        sb.push(Bytes::from_static(b"67890"));

        // Exactly the limit is still whole.
        let mut at_limit = sb.subscribe_stream();
        assert_eq!(
            at_limit.next().await.unwrap().unwrap(),
            Bytes::from_static(b"1234567890")
        );

        // One byte past it, the start is gone for anyone attaching now.
        sb.push(Bytes::from_static(b"!"));
        assert_eq!(
            at_limit.next().await.unwrap().unwrap(),
            Bytes::from_static(b"!")
        );
        let mut late = sb.subscribe_stream();
        let err = late.next().await.unwrap().unwrap_err();
        assert!(matches!(err, NetError::Read(_)));
        assert!(err.to_string().contains("replay limit"), "got: {err}");
        assert!(late.next().await.is_none());

        sb.finish();
        assert_eq!(collect(early).await.unwrap(), b"1234567890!");
        assert!(at_limit.next().await.is_none());

        // After a clean end and after an error, the same.
        let err = collect(sb.subscribe_stream()).await.unwrap_err();
        assert!(err.to_string().contains("replay limit"), "got: {err}");
        let sb = SharedBody::with_replay_limit(8, 3);
        sb.push(Bytes::from_static(b"four"));
        sb.error(NetError::Cancelled("cut".into()));
        let err = collect(sb.subscribe_stream()).await.unwrap_err();
        assert!(err.to_string().contains("replay limit"), "got: {err}");
    }

    /// A limit of zero keeps nothing: only a subscriber that attached before the first
    /// non-empty chunk gets the body. Empty chunks do not count.
    #[tokio::test(flavor = "current_thread")]
    async fn a_zero_replay_limit_keeps_nothing() {
        let sb = SharedBody::with_replay_limit(8, 0);
        sb.push(Bytes::new());
        let before = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"x"));
        let mut after = sb.subscribe_stream();
        assert!(matches!(after.next().await, Some(Err(NetError::Read(_)))));
        assert!(after.next().await.is_none());
        sb.finish();
        assert_eq!(collect(before).await.unwrap(), b"x");
    }

    /// A live subscriber gets only what follows, and never the replay-limit error.
    #[tokio::test(flavor = "current_thread")]
    async fn a_live_subscriber_sees_only_what_follows() {
        let sb = SharedBody::with_replay_limit(8, 1);
        let s1 = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"ab"));
        let s2 = sb.subscribe_live();
        sb.push(Bytes::from_static(b"c"));
        sb.finish();
        assert_eq!(collect(s1).await.unwrap(), b"abc");
        assert_eq!(collect(s2).await.unwrap(), b"c");
        // After the end: nothing, or the error the body ended with.
        assert_eq!(collect(sb.subscribe_live()).await.unwrap(), b"");
        let sb = SharedBody::new(8);
        sb.error(NetError::Cancelled("cut".into()));
        assert!(matches!(
            collect(sb.subscribe_live()).await,
            Err(NetError::Cancelled(_))
        ));
    }

    /// `reserve` is a no-op now that every subscriber gets the replay; calling it changes
    /// nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn reserve_changes_nothing() {
        let sb = SharedBody::new(8);
        sb.reserve(0);
        sb.reserve(3);
        sb.push(Bytes::from_static(b"x"));
        sb.finish();
        for _ in 0..5 {
            assert_eq!(collect(sb.subscribe_stream()).await.unwrap(), b"x");
        }
    }

    /// When the body fails while a subscriber's queue is full, that subscriber still gets
    /// the error after its queued chunks. Before, the error was lost and it saw a clean end.
    #[tokio::test(flavor = "current_thread")]
    async fn an_error_reaches_a_subscriber_whose_queue_is_full() {
        let sb = SharedBody::new(1);
        let mut s = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"A"));
        sb.error(NetError::Cancelled("upstream broke".into()));
        assert_eq!(s.next().await.unwrap().unwrap(), Bytes::from_static(b"A"));
        assert!(matches!(s.next().await, Some(Err(NetError::Cancelled(_)))));
        assert!(s.next().await.is_none());
        assert!(s.next().await.is_none());
    }

    /// A subscriber dropped for lagging gets exactly one error even when the body goes on to
    /// fail (or finish) afterwards, and the others are not disturbed.
    #[tokio::test(flavor = "current_thread")]
    async fn a_lagged_subscriber_gets_one_error_however_the_body_ends() {
        let sb = SharedBody::new(1);
        let mut slow = sb.subscribe_stream();
        let mut fast = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"A"));
        assert_eq!(
            fast.next().await.unwrap().unwrap(),
            Bytes::from_static(b"A")
        );
        sb.push(Bytes::from_static(b"B"));
        sb.error(NetError::Cancelled("later".into()));
        assert_eq!(
            slow.next().await.unwrap().unwrap(),
            Bytes::from_static(b"A")
        );
        let err = slow.next().await.unwrap().unwrap_err();
        assert!(err.to_string().contains("fell behind"), "got: {err}");
        assert!(slow.next().await.is_none());
        assert_eq!(
            fast.next().await.unwrap().unwrap(),
            Bytes::from_static(b"B")
        );
        assert!(matches!(
            fast.next().await,
            Some(Err(NetError::Cancelled(_)))
        ));
        assert!(fast.next().await.is_none());
    }

    /// A consumer that drops its stream deregisters; the producer and the other subscribers
    /// carry on, and a new subscriber still gets the whole body.
    #[tokio::test(flavor = "current_thread")]
    async fn a_dropped_stream_does_not_disturb_the_others() {
        let sb = SharedBody::new(1);
        let gone = sb.subscribe_stream();
        let mut kept = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"A"));
        drop(gone);
        assert_eq!(sb.inner.state().unwrap().lock().subs.len(), 1);
        assert_eq!(
            kept.next().await.unwrap().unwrap(),
            Bytes::from_static(b"A")
        );
        sb.push(Bytes::from_static(b"B"));
        sb.finish();
        assert_eq!(collect(kept).await.unwrap(), b"B");
        assert_eq!(collect(sb.subscribe_stream()).await.unwrap(), b"AB");
    }

    /// A push that races a stream's drop finds the queue closed. That subscriber is removed
    /// and nobody else is affected.
    #[tokio::test(flavor = "current_thread")]
    async fn a_push_to_a_closed_queue_removes_that_subscriber() {
        let sb = SharedBody::new(4);
        let (tx, rx) = mpsc::channel(4);
        drop(rx);
        sb.inner.state().unwrap().lock().subs.insert(
            999,
            Subscriber {
                tx,
                lagged: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                lossless: false,
                request: None,
            },
        );
        let s = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"x"));
        assert!(!sb.inner.state().unwrap().lock().subs.contains_key(&999));
        sb.finish();
        assert_eq!(collect(s).await.unwrap(), b"x");
    }

    /// Subscribers attaching from other threads while the producer pushes all get the whole
    /// body, in order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_subscribers_all_get_the_whole_body() {
        const CHUNKS: usize = 400;
        let sb = SharedBody::new(CHUNKS + 1);
        let expected: Vec<u8> = (0..CHUNKS).flat_map(|i| (i as u32).to_be_bytes()).collect();
        let first = sb.subscribe_stream();

        let producer = {
            let sb = sb.clone();
            tokio::spawn(async move {
                for i in 0..CHUNKS {
                    sb.push(Bytes::copy_from_slice(&(i as u32).to_be_bytes()));
                    if i % 8 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                sb.finish();
            })
        };
        let consumers: Vec<_> = (0..16)
            .map(|n| {
                let sb = sb.clone();
                tokio::spawn(async move {
                    for _ in 0..n {
                        tokio::task::yield_now().await;
                    }
                    collect(sb.subscribe_stream()).await
                })
            })
            .collect();

        producer.await.unwrap();
        assert_eq!(collect(first).await.unwrap(), expected);
        for c in consumers {
            assert_eq!(c.await.unwrap().unwrap(), expected);
        }
    }

    /// `from_reader` honours `ReaderOptions::replay_limit`. The first subscriber gets a body
    /// much larger than the limit, and a second one that attaches after that much was read
    /// gets an error.
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_applies_the_replay_limit_to_late_subscribers_only() {
        let data = vec![5u8; 64 * 1024];
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(data.clone()),
            ReaderOptions {
                buf_size: 4096,
                capacity: 64,
                replay_limit: 8 * 1024,
                ..ReaderOptions::default()
            },
        );
        assert_eq!(drain_result(&sb).await.unwrap(), data);
        let err = drain_result(&sb).await.unwrap_err();
        assert!(err.to_string().contains("replay limit"), "got: {err}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shared_body_drops_slow_subscriber() {
        // Small per-sub queue to force lag quickly. Only one item can be buffered.
        let sb = SharedBody::new(1);

        // Slow stream will read "slowly"
        let mut slow = sb.subscribe_stream();
        // Fast stream will read "quickly" (ie: we read before pushing more)
        let mut fast = sb.subscribe_stream();

        // Push first chunk; both get it buffered.
        sb.push(Bytes::from_static(b"A"));

        // Fast stream reads the 'A' quickly
        let fa = fast.next().await.unwrap().unwrap();

        // Fast is drained. Slow is full and thus dropped
        sb.push(Bytes::from_static(b"B"));

        // Consume 'B' from fast
        let fb = fast.next().await.unwrap().unwrap();

        // Slow should get 'A', then an error for the 'B' it missed, then the end.
        let first = slow.next().await.unwrap();
        assert!(first.is_ok());
        let tail = slow.next().await;
        assert!(
            matches!(tail, Some(Err(NetError::Read(_)))),
            "a dropped subscriber must see an error, got {tail:?}"
        );
        assert!(slow.next().await.is_none());

        // Push third chunk; There is no more slow subscriber, only fast.
        sb.push(Bytes::from_static(b"C"));

        // fast should get the remaining 'C'
        let fc = fast.next().await.unwrap().unwrap();

        // Fast should have all three chunks
        let exp1: &[u8] = b"A";
        let exp2: &[u8] = b"B";
        let exp3: &[u8] = b"C";
        assert_eq!((&fa[..], &fb[..], &fc[..]), (exp1, exp2, exp3));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn combined_reader_yields_peek_then_tail() {
        let sb = SharedBody::new(8);
        let sb2 = sb.clone();

        let peek_buf = PeekBuf::from_slice(b"PEEK-");

        // write tail in background
        tokio::spawn(async move {
            sb2.push(Bytes::from_static(b"TAIL1"));
            sb2.push(Bytes::from_static(b"TAIL2"));
            sb2.finish();
        });

        // use the static helper you defined
        let mut reader = SharedBody::combined_reader(peek_buf, Arc::new(sb));

        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(&out[..], b"PEEK-TAIL1TAIL2");
    }

    struct BlockingReader;
    impl tokio::io::AsyncRead for BlockingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }
    impl Unpin for BlockingReader {}

    struct ErrorReader;
    impl tokio::io::AsyncRead for ErrorReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "test",
            )))
        }
    }
    impl Unpin for ErrorReader {}

    async fn drain_result(sb: &Arc<SharedBody>) -> Result<Vec<u8>, NetError> {
        let mut stream = sb.subscribe_stream();
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
            out.extend_from_slice(&chunk?);
        }
        Ok(out)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn push_after_finish_is_noop() {
        let sb = SharedBody::new(8);
        let mut s = sb.subscribe_stream();
        sb.push(Bytes::from_static(b"before"));
        sb.finish();
        sb.push(Bytes::from_static(b"after")); // should be ignored

        let first = s.next().await.unwrap().unwrap();
        assert_eq!(&first[..], b"before");
        assert!(s.next().await.is_none(), "post-finish push must not appear");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn error_after_finish_is_noop() {
        let sb = SharedBody::new(8);
        let mut s = sb.subscribe_stream();
        sb.finish();
        sb.error(NetError::Cancelled("ignored".into())); // should be ignored

        assert!(
            s.next().await.is_none(),
            "error after finish must not reopen stream"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_delivers_all_data() {
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(b"hello reader".to_vec()),
            ReaderOptions::default(),
        );
        assert_eq!(drain_result(&sb).await.unwrap(), b"hello reader");
    }

    /// The pump must not read before anyone subscribes: a subscriber that attaches late still
    /// gets everything, including bytes the reader had ready from the start.
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_waits_for_first_subscriber() {
        let data: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(data.clone()),
            ReaderOptions {
                buf_size: 4096,
                capacity: 128,
                ..ReaderOptions::default()
            },
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(drain_result(&sb).await.unwrap(), data);
    }

    /// Nobody subscribing is not a reason to keep the reader open forever: the idle timeout
    /// applies to the wait too, and a subscriber that turns up afterwards gets the error.
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_gives_up_when_nobody_subscribes() {
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(b"never read".to_vec()),
            ReaderOptions {
                idle_timeout: Some(Duration::from_millis(50)),
                ..ReaderOptions::default()
            },
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        let err = drain_result(&sb).await.unwrap_err();
        assert!(err.to_string().contains("no subscriber"), "got: {err}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn late_subscriber_gets_the_terminal_error() {
        let sb = SharedBody::new(8);
        sb.error(NetError::Cancelled("gone".into()));
        let mut s = sb.subscribe_stream();
        assert!(matches!(s.next().await, Some(Err(NetError::Cancelled(_)))));
        assert!(s.next().await.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_cancellation_errors_subscribers() {
        let cancel = CancellationToken::new();
        let sb = SharedBody::from_reader(
            BlockingReader,
            ReaderOptions {
                cancel: Some(cancel.clone()),
                ..ReaderOptions::default()
            },
        );
        let mut stream = sb.subscribe_stream();
        cancel.cancel();
        assert!(stream.next().await.unwrap().is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_idle_timeout_errors_subscribers() {
        let sb = SharedBody::from_reader(
            BlockingReader,
            ReaderOptions {
                idle_timeout: Some(Duration::from_millis(50)),
                ..ReaderOptions::default()
            },
        );
        let err = drain_result(&sb).await.unwrap_err();
        assert!(err.to_string().contains("idle"), "got: {err}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_total_timeout_errors_subscribers() {
        let sb = SharedBody::from_reader(
            BlockingReader,
            ReaderOptions {
                total_timeout: Some(Duration::ZERO),
                ..ReaderOptions::default()
            },
        );
        let err = drain_result(&sb).await.unwrap_err();
        assert!(err.to_string().contains("total"), "got: {err}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_io_error_errors_subscribers() {
        let sb = SharedBody::from_reader(ErrorReader, ReaderOptions::default());
        assert!(drain_result(&sb).await.is_err());
    }

    /// A body of exactly `max_size` bytes is legal: it must be delivered in full with a clean
    /// EOF, not rejected. Boundary partner to `from_reader_max_size_exceeded_errors_subscribers`.
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_exact_max_size_succeeds() {
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(vec![7u8; 10]),
            ReaderOptions {
                max_size: Some(10),
                ..ReaderOptions::default()
            },
        );
        let body = drain_result(&sb).await.unwrap();
        assert_eq!(body, vec![7u8; 10]);
    }

    /// The total deadline must fire even while a read is blocked (previously it was only
    /// checked between reads, so a stalled reader without an idle timeout hung forever).
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_total_timeout_fires_during_stalled_read() {
        let sb = SharedBody::from_reader(
            BlockingReader,
            ReaderOptions {
                total_timeout: Some(Duration::from_millis(50)),
                ..ReaderOptions::default()
            },
        );
        let err = tokio::time::timeout(Duration::from_secs(2), drain_result(&sb))
            .await
            .expect("total timeout did not interrupt the blocked read")
            .unwrap_err();
        assert!(err.to_string().contains("total"), "got: {err}");
    }

    /// Cancellation must interrupt a blocked read (previously the token was only polled
    /// between reads, so cancelling mid-read hung forever).
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_cancel_interrupts_blocked_read() {
        let cancel = CancellationToken::new();
        let sb = SharedBody::from_reader(
            BlockingReader,
            ReaderOptions {
                cancel: Some(cancel.clone()),
                ..ReaderOptions::default()
            },
        );
        let mut stream = sb.subscribe_stream();
        // Let the reader task start and block in its read before cancelling.
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel.cancel();
        let item = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("cancel did not interrupt the blocked read")
            .unwrap();
        assert!(item.is_err());
    }

    /// A reader that never yields, and says when it was dropped.
    struct DropFlagReader(Arc<std::sync::atomic::AtomicBool>);
    impl tokio::io::AsyncRead for DropFlagReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }
    impl Drop for DropFlagReader {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn drop_flag_body() -> (Arc<SharedBody>, Arc<std::sync::atomic::AtomicBool>) {
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sb = SharedBody::from_reader(
            DropFlagReader(Arc::clone(&dropped)),
            ReaderOptions::default(),
        );
        (sb, dropped)
    }

    /// Once every handle and every stream is gone nobody can read the body, so the pump stops
    /// and drops the reader, even with a read blocked and no timeout set.
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_stops_when_nobody_can_read_any_more() {
        let (sb, dropped) = drop_flag_body();
        let stream = sb.subscribe_stream();
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(sb);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !dropped.load(std::sync::atomic::Ordering::SeqCst),
            "a stream is still reading"
        );

        drop(stream);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// A handle nobody subscribed through is dropped: the pump stops waiting for a subscriber.
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_stops_when_dropped_before_anyone_subscribes() {
        let (sb, dropped) = drop_flag_body();
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(sb);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// While a handle remains someone can still subscribe, so the last stream going is not
    /// the end of the body.
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_keeps_reading_while_a_handle_remains() {
        let (sb, dropped) = drop_flag_body();
        drop(sb.subscribe_stream());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
        drop(sb);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_max_size_exceeded_errors_subscribers() {
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(vec![0u8; 200]),
            ReaderOptions {
                max_size: Some(10),
                ..ReaderOptions::default()
            },
        );
        let mut stream = sb.subscribe_stream();
        let mut got_err = false;
        while let Some(r) = stream.next().await {
            if let Err(e) = r {
                assert!(matches!(e, NetError::BodyTooLarge { max: 10 }), "{e:?}");
                got_err = true;
                break;
            }
        }
        assert!(got_err);
    }

    /// `already_read` counts towards `max_size`: the reader is held to what is left, and the
    /// error names the whole cap.
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_already_read_counts_towards_max_size() {
        let read = |len: usize| async move {
            let sb = SharedBody::from_reader(
                std::io::Cursor::new(vec![0u8; len]),
                ReaderOptions {
                    max_size: Some(10),
                    already_read: 4,
                    ..ReaderOptions::default()
                },
            );
            let mut out = Vec::new();
            let mut stream = sb.subscribe_stream();
            while let Some(r) = stream.next().await {
                out.extend_from_slice(&r?);
            }
            Ok::<_, NetError>(out.len())
        };
        assert_eq!(read(6).await.unwrap(), 6);
        let err = read(7).await.unwrap_err();
        assert!(matches!(err, NetError::BodyTooLarge { max: 10 }), "{err:?}");
    }

    /// What was read before is checked on its own: over `max_size` fails even when the reader
    /// is empty, exactly `max_size` is a whole body.
    #[tokio::test(flavor = "current_thread")]
    async fn from_reader_already_read_over_max_size_fails_without_reading() {
        let read = |already_read: u64| async move {
            let sb = SharedBody::from_reader(
                std::io::Cursor::new(Vec::<u8>::new()),
                ReaderOptions {
                    max_size: Some(10),
                    already_read,
                    ..ReaderOptions::default()
                },
            );
            let mut stream = sb.subscribe_stream();
            while let Some(r) = stream.next().await {
                r?;
            }
            Ok::<_, NetError>(())
        };
        read(10).await.unwrap();
        let err = read(11).await.unwrap_err();
        assert!(matches!(err, NetError::BodyTooLarge { max: 10 }), "{err:?}");
    }

    /// A lossless subscriber that reads far slower than the reader produces still gets every
    /// byte: the pump waits for it instead of dropping it.
    #[tokio::test]
    async fn a_slow_lossless_subscriber_gets_the_whole_body() {
        let body: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(body.clone()),
            ReaderOptions {
                capacity: 2,
                buf_size: 4 * 1024,
                replay_limit: 0,
                ..ReaderOptions::default()
            },
        );
        let mut stream = sb.subscribe_lossless();
        let mut got = Vec::new();
        while let Some(chunk) = stream.next().await {
            got.extend_from_slice(&chunk.expect("a lossless subscriber is never dropped"));
            if got.len() % (64 * 1024) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        assert_eq!(got, body);
    }

    /// The plain readers are waited for: one that reads slower than the body comes in, behind
    /// a queue of one chunk, still gets all of it.
    #[tokio::test(flavor = "current_thread")]
    async fn the_plain_readers_get_the_whole_body_at_their_own_pace() {
        type Reader = Pin<Box<dyn AsyncRead + Send>>;
        type Open = fn(Arc<SharedBody>) -> Reader;
        fn read(s: BoxStream<'static, Result<Bytes, NetError>>) -> Reader {
            Box::pin(StreamReader::new(s.map_err(|e| e.to_io())))
        }
        let readers: [(&str, Open); 3] = [
            ("subscribe_stream", |sb| read(sb.subscribe_stream())),
            ("subscribe_with_cap", |sb| read(sb.subscribe_with_cap(1))),
            ("combined_reader", |sb| {
                SharedBody::combined_reader(PeekBuf::empty(), sb)
            }),
        ];
        let body: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        for (name, open) in readers {
            let sb = SharedBody::from_reader(
                std::io::Cursor::new(body.clone()),
                ReaderOptions {
                    capacity: 1,
                    buf_size: 1024,
                    ..ReaderOptions::default()
                },
            );
            let mut reader = open(sb);
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(e) => panic!("{name}: {e} after {} bytes", got.len()),
                }
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
            }
            assert!(got == body, "{name}: {} bytes", got.len());
        }
    }

    /// The lossy readers are not waited for: they fail when they fall behind, and a plain one
    /// beside them gets the whole body meanwhile.
    #[tokio::test(flavor = "current_thread")]
    async fn the_lossy_readers_are_dropped_when_they_fall_behind() {
        let body = vec![5u8; 64 * 1024];
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(body.clone()),
            ReaderOptions {
                capacity: 2,
                buf_size: 1024,
                ..ReaderOptions::default()
            },
        );
        let lossy = sb.subscribe_lossy();
        let lossy_with_cap = sb.subscribe_lossy_with_cap(4);
        let mut reader =
            SharedBody::combined_reader_lossy(PeekBuf::from_slice(b"HEAD"), sb.clone());
        assert_eq!(collect(sb.subscribe_stream()).await.unwrap(), body);

        for (mut stream, held) in [(lossy, 2), (lossy_with_cap, 4)] {
            for _ in 0..held {
                assert_eq!(stream.next().await.unwrap().unwrap().len(), 1024);
            }
            assert!(matches!(stream.next().await, Some(Err(NetError::Read(_)))));
            assert!(stream.next().await.is_none());
        }
        let mut got = Vec::new();
        let err = reader.read_to_end(&mut got).await.unwrap_err();
        assert!(err.to_string().contains("fell behind"), "{err}");
        assert_eq!(got.len(), 4 + 2 * 1024);
    }

    /// A subscriber that keeps its stream but stops reading holds the body up for the others.
    /// The idle timeout does not end that, the total one does.
    #[tokio::test]
    async fn a_stopped_subscriber_holds_the_body_until_the_total_timeout() {
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(vec![1u8; 64 * 1024]),
            ReaderOptions {
                capacity: 1,
                buf_size: 1024,
                idle_timeout: Some(Duration::from_millis(20)),
                total_timeout: Some(Duration::from_millis(300)),
                ..ReaderOptions::default()
            },
        );
        let _stopped = sb.subscribe_stream();
        let err = collect(sb.subscribe_stream()).await.unwrap_err();
        assert!(
            matches!(&err, NetError::Timeout(m) if m == "total read timeout"),
            "{err:?}"
        );
    }

    /// `push_wait` waits for room in a lossless subscriber's queue; `push` beside it still
    /// drops a full lossy one.
    #[tokio::test(flavor = "current_thread")]
    async fn push_wait_waits_for_a_lossless_subscriber_only() {
        let sb = Arc::new(SharedBody::new(1));
        let mut lossless = sb.subscribe_lossless();
        let mut lossy = sb.subscribe_lossy();
        sb.push_wait(Bytes::from_static(b"A")).await;

        let producer = {
            let sb = sb.clone();
            tokio::spawn(async move {
                sb.push_wait(Bytes::from_static(b"B")).await;
                sb.finish();
            })
        };
        // The lossless queue is full, so B waits for it.
        tokio::task::yield_now().await;
        assert!(!producer.is_finished());

        assert_eq!(&lossless.next().await.unwrap().unwrap()[..], b"A");
        assert_eq!(&lossless.next().await.unwrap().unwrap()[..], b"B");
        assert!(lossless.next().await.is_none());
        producer.await.unwrap();

        // The lossy subscriber was full when B came: it gets A, then the error.
        assert_eq!(&lossy.next().await.unwrap().unwrap()[..], b"A");
        assert!(matches!(lossy.next().await, Some(Err(NetError::Read(_)))));
    }

    /// Dropping a lossless stream ends the wait for it; the body goes on for the others.
    #[tokio::test]
    async fn a_dropped_lossless_stream_stops_being_waited_for() {
        let body: Vec<u8> = vec![9u8; 512 * 1024];
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(body.clone()),
            ReaderOptions {
                capacity: 1,
                buf_size: 4 * 1024,
                ..ReaderOptions::default()
            },
        );
        let stalled = sb.subscribe_lossless();
        let mut other = sb.subscribe_lossless();
        let first = other.next().await.unwrap().unwrap();
        drop(stalled);
        let mut got = first.to_vec();
        while let Some(chunk) = other.next().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got, body);
    }

    /// A cancel reaches a pump that is waiting on a lossless subscriber which stopped reading.
    #[tokio::test(flavor = "current_thread")]
    async fn cancel_ends_a_wait_on_a_stalled_lossless_subscriber() {
        let cancel = CancellationToken::new();
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(vec![1u8; 256 * 1024]),
            ReaderOptions {
                capacity: 1,
                buf_size: 4 * 1024,
                cancel: Some(cancel.clone()),
                ..ReaderOptions::default()
            },
        );
        let mut stream = sb.subscribe_lossless();
        // Let the pump fill the queue and block on the next chunk.
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel.cancel();
        let mut last = None;
        while let Some(item) = stream.next().await {
            last = Some(item);
        }
        assert!(
            matches!(last, Some(Err(NetError::Cancelled(_)))),
            "got {last:?}"
        );
    }

    /// The lossless reader yields the peek, then the whole body.
    #[tokio::test]
    async fn combined_reader_lossless_yields_peek_then_the_whole_body() {
        let body: Vec<u8> = (0..300 * 1024).map(|i| (i % 7) as u8).collect();
        let sb = SharedBody::from_reader(
            std::io::Cursor::new(body.clone()),
            ReaderOptions {
                capacity: 1,
                buf_size: 1024,
                ..ReaderOptions::default()
            },
        );
        let mut reader =
            SharedBody::combined_reader_lossless(PeekBuf::from_slice(b"HEAD"), sb.clone());
        let mut got = Vec::new();
        let mut buf = [0u8; 100];
        loop {
            let n = reader.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            tokio::task::yield_now().await;
        }
        assert_eq!(&got[..4], b"HEAD");
        assert_eq!(&got[4..], &body[..]);
    }

    /// A push while a `push_wait` is still delivering breaks the single-producer contract,
    /// which debug builds catch.
    #[cfg(debug_assertions)]
    #[tokio::test(flavor = "current_thread")]
    #[should_panic(expected = "one producer")]
    async fn a_push_overlapping_a_push_wait_panics_in_debug() {
        let sb = Arc::new(SharedBody::new(1));
        let _lossless = sb.subscribe_lossless();
        sb.push_wait(Bytes::from_static(b"A")).await; // the queue is full now
        let waiting = {
            let sb = sb.clone();
            tokio::spawn(async move { sb.push_wait(Bytes::from_static(b"B")).await })
        };
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        sb.push(Bytes::from_static(b"C"));
    }

    /// A `push_wait` dropped mid-delivery leaves the body free for the next push.
    #[tokio::test(flavor = "current_thread")]
    async fn a_dropped_push_wait_lets_the_next_push_through() {
        let sb = SharedBody::new(1);
        let mut lossless = sb.subscribe_lossless();
        sb.push_wait(Bytes::from_static(b"A")).await;
        let blocked = tokio::time::timeout(
            Duration::from_millis(20),
            sb.push_wait(Bytes::from_static(b"B")),
        )
        .await;
        assert!(blocked.is_err(), "B waits on the full queue");
        assert_eq!(&lossless.next().await.unwrap().unwrap()[..], b"A");
        sb.push(Bytes::from_static(b"C"));
        sb.finish();
        assert_eq!(&lossless.next().await.unwrap().unwrap()[..], b"C");
    }
}
