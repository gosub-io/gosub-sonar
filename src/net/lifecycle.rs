//! One request's events as its caller sees them.
//!
//! Every request a [`Fetcher`](crate::net::fetcher::Fetcher) takes gets a [`Lifecycle`] in front
//! of the observer its context gave it. It opens the request with [`NetEvent::Accepted`] and lets
//! exactly one end through: the first [`Finished`](NetEvent::Finished),
//! [`Failed`](NetEvent::Failed) or [`Cancelled`](NetEvent::Cancelled). Whatever path a request
//! takes, refused before it was sent, cancelled while it waited, retried, an observer sees one
//! `Accepted` and one end, and nothing after the end.
//!
//! Requests that share one fetch (coalescing) each keep their own lifecycle. The fetch reports
//! to a [`Shared`] observer: the request that started it gets everything, every request
//! still attached gets the progress, the security events and the end, and a request whose
//! caller cancels ends with `Cancelled` there and then, however long the fetch goes on for the
//! others. A request that joins late gets the security events it missed when it joins.
//!
//! An observer that panics loses that event and nothing else: the fetch goes on, and so do the
//! requests that share it.

use crate::net::events::NetEvent;
use crate::net::fetcher_context::FetcherContext;
use crate::net::observer::NetObserver;
use crate::net::request_ref::RequestReference;
use crate::net::shared_body::{Hold, SharedBody};
use crate::net::types::NetError;
use crate::net::utils::contain_panic;
use crate::types::RequestId;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio_util::sync::CancellationToken;
use url::Url;

/// Why a request ended whose caller fired its token.
pub(crate) const CANCELLED_BY_CALLER: &str = "cancelled by the caller";

/// How a request ended, decided once. Its [`Lifecycle`] and the body its caller was handed share
/// this, so the event reported and what the caller reads cannot disagree.
#[derive(Default)]
pub(crate) struct RequestEnd {
    /// [`OPEN`], [`ENDED`] or [`CANCELLED`].
    how: AtomicU8,
    /// Fired after `how` became [`CANCELLED`], for whoever waits on it.
    cancelled: CancellationToken,
    /// What the caller was handed of a streamed body. Weak: only the caller keeps that alive.
    body: parking_lot::Mutex<Option<Weak<Hold>>>,
}

const OPEN: u8 = 0;
const ENDED: u8 = 1;
const CANCELLED: u8 = 2;

impl RequestEnd {
    /// Ends the request as `how`. Returns false if it had ended already.
    fn set(&self, how: u8) -> bool {
        self.how
            .compare_exchange(OPEN, how, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// The caller cancels: ends the request, and what the caller holds of the body with it.
    /// Returns false, and does nothing, if the request had ended already.
    pub(crate) fn cancel(&self) -> bool {
        if !self.set(CANCELLED) {
            return false;
        }
        let body = self.body.lock().take();
        if let Some(body) = body.and_then(|body| body.upgrade()) {
            body.release();
        }
        self.cancelled.cancel();
        true
    }

    /// Whether the caller cancelled the request before it ended.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.how.load(Ordering::Acquire) == CANCELLED
    }

    /// Fires when the caller cancels the request before it ended.
    pub(crate) fn cancelled(&self) -> &CancellationToken {
        &self.cancelled
    }

    /// The handle on `body` for this request's caller, which [`cancel`](Self::cancel) ends.
    pub(crate) fn hand_out(self: &Arc<Self>, body: &SharedBody) -> Arc<SharedBody> {
        let (handle, hold) = body.for_request(self.clone());
        let mut slot = self.body.lock();
        // Read under the lock: a cancel from here on finds the hold in the slot.
        if self.is_cancelled() {
            hold.release();
        } else {
            *slot = Some(Arc::downgrade(&hold));
        }
        Arc::new(handle)
    }
}

/// A request's observer, opened with `Accepted` and closed by its first end. See the
/// [module docs](self).
pub(crate) struct Lifecycle {
    inner: Arc<dyn NetObserver + Send + Sync>,
    url: Url,
    end: Arc<RequestEnd>,
    /// Cancelled with the end, for whoever waits on it.
    ended_signal: CancellationToken,
    /// Told the request is outstanding work from `Accepted` until its end.
    work: Option<(Arc<dyn FetcherContext>, RequestReference)>,
}

impl Lifecycle {
    /// Open the lifecycle of a request for `url`, as the caller asked for it: emits
    /// [`NetEvent::Accepted`]. `joined` is the request whose fetch this one shares, if it does.
    /// With `work`, the request counts as outstanding work for its reference
    /// ([`FetcherContext::on_ref_active`]) until it ends ([`FetcherContext::on_ref_done`]).
    pub(crate) fn accept(
        end: Arc<RequestEnd>,
        inner: Arc<dyn NetObserver + Send + Sync>,
        url: Url,
        joined: Option<RequestId>,
        work: Option<(Arc<dyn FetcherContext>, RequestReference)>,
    ) -> Arc<Self> {
        if let Some((ref ctx, reference)) = work {
            contain_panic(|| ctx.on_ref_active(reference));
        }
        let lifecycle = Self {
            inner,
            url: url.clone(),
            end,
            ended_signal: CancellationToken::new(),
            work,
        };
        lifecycle.tell(NetEvent::Accepted { url, joined });
        Arc::new(lifecycle)
    }

    fn tell(&self, ev: NetEvent) {
        contain_panic(|| self.inner.on_event(ev));
    }

    /// The request's work is done.
    fn done(&self) {
        if let Some((ref ctx, reference)) = self.work {
            contain_panic(|| ctx.on_ref_done(reference));
        }
    }

    /// Reports the request's end, once that is decided.
    fn tell_end(&self, ev: NetEvent) {
        self.tell(ev);
        self.done();
        self.ended_signal.cancel();
    }

    /// The caller cancels the request: ends it and the stream the caller has, calls `leave` and
    /// reports `Cancelled`. Does nothing if the request had ended already.
    pub(crate) fn cancel(&self, leave: impl FnOnce()) {
        if !self.end.cancel() {
            return;
        }
        leave();
        self.tell_end(NetEvent::Cancelled {
            url: self.url.clone(),
            reason: CANCELLED_BY_CALLER,
        });
    }

    /// Whether the request has had its end.
    pub(crate) fn has_ended(&self) -> bool {
        self.end.how.load(Ordering::Acquire) != OPEN
    }

    /// Fires once the request has had its end.
    pub(crate) fn ended(&self) -> CancellationToken {
        self.ended_signal.clone()
    }
}

impl NetObserver for Lifecycle {
    fn on_event(&self, ev: NetEvent) {
        let terminal = ev.is_terminal();
        if terminal {
            if !self.end.set(ENDED) {
                return;
            }
        } else if self.has_ended() {
            return;
        }
        if terminal {
            self.tell_end(ev);
        } else {
            self.tell(ev);
        }
    }

    fn body_capture_limit(
        &self,
        headers: &http::HeaderMap,
        content_length: Option<u64>,
    ) -> Option<usize> {
        contain_panic(|| self.inner.body_capture_limit(headers, content_length)).flatten()
    }
}

/// The observer a shared fetch reports to: see the [module docs](self).
pub(crate) struct Shared {
    /// The request that started the fetch: gets every event.
    leader: Arc<Lifecycle>,
    attached: Mutex<Attached>,
}

struct Attached {
    /// The requests still waiting on the fetch, the leader among them until it ends.
    requests: Vec<Arc<Lifecycle>>,
    /// The security events the fetch has had so far, for a request that joins after them.
    security: Vec<NetEvent>,
    /// The fetch's end once it has had one, for a request that joins after it.
    end: Option<NetEvent>,
}

impl Shared {
    pub(crate) fn new(leader: Arc<Lifecycle>) -> Arc<Self> {
        Arc::new(Self {
            attached: Mutex::new(Attached {
                requests: vec![leader.clone()],
                security: Vec::new(),
                end: None,
            }),
            leader,
        })
    }

    /// Another request joins the fetch, and gets the security events it missed. One that
    /// joins once the fetch has ended (it can, until the fetch is out of the in-flight map)
    /// gets that end at once.
    pub(crate) fn attach(&self, request: Arc<Lifecycle>) {
        let end = {
            let mut state = self.lock();
            // Under the lock, so a security event the fetch reports meanwhile comes after
            // these and not before or twice.
            for ev in state.security.iter().filter_map(copy) {
                request.on_event(ev);
            }
            match state.end.as_ref() {
                Some(end) => copy(end),
                None => {
                    state.requests.push(request.clone());
                    None
                }
            }
        };
        if let Some(end) = end {
            request.on_event(end);
        }
    }

    /// A request leaves the fetch, ending on its own.
    pub(crate) fn detach(&self, request: &Arc<Lifecycle>) {
        self.lock().requests.retain(|r| !Arc::ptr_eq(r, request));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Attached> {
        self.attached.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Whether `ev` is a security event: an upgrade, a refusal or a rejected certificate. Every
/// request of the fetch asked for the same URL, so it holds for each of them.
fn is_security(ev: &NetEvent) -> bool {
    matches!(
        ev,
        NetEvent::SecurityUpgraded { .. } | NetEvent::Blocked { .. } | NetEvent::TlsFailed { .. }
    )
}

impl NetObserver for Shared {
    fn on_event(&self, ev: NetEvent) {
        if is_security(&ev) {
            let mut state = self.lock();
            for request in &state.requests {
                if let Some(this) = copy(&ev) {
                    request.on_event(this);
                }
            }
            state.security.push(ev);
            return;
        }
        let shared = ev.is_terminal() || matches!(ev, NetEvent::Progress { .. });
        if !shared {
            self.leader.on_event(ev);
            return;
        }
        let attached: Vec<Arc<Lifecycle>> = if ev.is_terminal() {
            let mut state = self.lock();
            state.end = copy(&ev);
            std::mem::take(&mut state.requests)
        } else {
            self.lock().requests.clone()
        };
        let mut ev = Some(ev);
        for (i, request) in attached.iter().enumerate() {
            let this = if i + 1 == attached.len() {
                ev.take()
            } else {
                ev.as_ref().and_then(copy)
            };
            if let Some(this) = this {
                request.on_event(this);
            }
        }
    }

    fn body_capture_limit(
        &self,
        headers: &http::HeaderMap,
        content_length: Option<u64>,
    ) -> Option<usize> {
        self.leader.body_capture_limit(headers, content_length)
    }
}

/// `ev` for another request of the same fetch: the progress, the security events and the ends,
/// the only events [`Shared`] hands to more than one. A `Failed` keeps its `NetError` when it
/// carries one, and its message otherwise.
fn copy(ev: &NetEvent) -> Option<NetEvent> {
    Some(match ev {
        NetEvent::SecurityUpgraded { from, to, reason } => NetEvent::SecurityUpgraded {
            from: from.clone(),
            to: to.clone(),
            reason: *reason,
        },
        NetEvent::Blocked { url, reason } => NetEvent::Blocked {
            url: url.clone(),
            reason: *reason,
        },
        NetEvent::TlsFailed { url, error } => NetEvent::TlsFailed {
            url: url.clone(),
            error: error.clone(),
        },
        NetEvent::Progress {
            received_bytes,
            expected_length,
            elapsed,
        } => NetEvent::Progress {
            received_bytes: *received_bytes,
            expected_length: *expected_length,
            elapsed: *elapsed,
        },
        NetEvent::Finished {
            received_bytes,
            elapsed,
            url,
        } => NetEvent::Finished {
            received_bytes: *received_bytes,
            elapsed: *elapsed,
            url: url.clone(),
        },
        NetEvent::Cancelled { url, reason } => NetEvent::Cancelled {
            url: url.clone(),
            reason,
        },
        NetEvent::Failed { url, error } => NetEvent::Failed {
            url: url.clone(),
            error: match error.downcast_ref::<NetError>() {
                Some(e) => anyhow::Error::new(e.clone()),
                None => anyhow::anyhow!("{error:#}"),
            },
        },
        _ => return None,
    })
}

impl Drop for Lifecycle {
    /// A request that is let go of without an end still gets one, so no observer is left
    /// waiting for it.
    fn drop(&mut self) {
        if !self.has_ended() {
            self.tell(NetEvent::Cancelled {
                url: self.url.clone(),
                reason: "request dropped before it ended",
            });
            self.done();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::test_support::RecordingObserver;
    use crate::net::types::BlockReason;
    use std::time::Duration;

    fn url() -> Url {
        Url::parse("https://example.test/").unwrap()
    }

    #[test]
    fn opens_with_accepted_and_lets_one_end_through() {
        let rec = Arc::new(RecordingObserver::new());
        let lifecycle = Lifecycle::accept(Default::default(), rec.clone(), url(), None, None);
        lifecycle.on_event(NetEvent::Started { url: url() });
        lifecycle.on_event(NetEvent::Finished {
            received_bytes: 1,
            elapsed: Duration::ZERO,
            url: url(),
        });
        lifecycle.on_event(NetEvent::Cancelled {
            url: url(),
            reason: "late",
        });
        lifecycle.on_event(NetEvent::Started { url: url() });
        drop(lifecycle);
        assert_eq!(rec.event_names(), ["Accepted", "Started", "Finished"]);
    }

    /// A shared fetch: everything reaches the request that started it, the progress and the
    /// end reach every request attached, and one that left has nothing more.
    #[test]
    fn a_shared_fetch_reports_to_each_request() {
        let (lead, follow, gone) = (
            Arc::new(RecordingObserver::new()),
            Arc::new(RecordingObserver::new()),
            Arc::new(RecordingObserver::new()),
        );
        let leader = Lifecycle::accept(Default::default(), lead.clone(), url(), None, None);
        let shared = Shared::new(leader);
        let follower = Lifecycle::accept(
            Default::default(),
            follow.clone(),
            url(),
            Some(RequestId::new()),
            None,
        );
        let leaver = Lifecycle::accept(
            Default::default(),
            gone.clone(),
            url(),
            Some(RequestId::new()),
            None,
        );
        shared.attach(follower.clone());
        shared.attach(leaver.clone());
        shared.on_event(NetEvent::Started { url: url() });
        shared.on_event(NetEvent::Progress {
            received_bytes: 1,
            expected_length: None,
            elapsed: Duration::ZERO,
        });
        shared.detach(&leaver);
        leaver.on_event(NetEvent::Cancelled {
            url: url(),
            reason: "cancelled by the caller",
        });
        shared.on_event(NetEvent::Failed {
            url: url(),
            error: anyhow::Error::new(NetError::Timeout("slow".into())),
        });
        assert_eq!(
            lead.event_names(),
            ["Accepted", "Started", "Progress", "Failed"]
        );
        assert_eq!(follow.event_names(), ["Accepted", "Progress", "Failed"]);
        assert_eq!(gone.event_names(), ["Accepted", "Progress", "Cancelled"]);
    }

    /// A request that joins a fetch after the fetch's end still gets that end.
    #[test]
    fn a_request_that_joins_after_the_end_gets_it() {
        let lead = Arc::new(RecordingObserver::new());
        let shared = Shared::new(Lifecycle::accept(
            Default::default(),
            lead.clone(),
            url(),
            None,
            None,
        ));
        shared.on_event(NetEvent::Finished {
            received_bytes: 1,
            elapsed: Duration::ZERO,
            url: url(),
        });
        let late = Arc::new(RecordingObserver::new());
        let joined = Lifecycle::accept(
            Default::default(),
            late.clone(),
            url(),
            Some(RequestId::new()),
            None,
        );
        shared.attach(joined.clone());
        assert!(joined.has_ended());
        assert_eq!(late.event_names(), ["Accepted", "Finished"]);
    }

    fn upgraded() -> NetEvent {
        NetEvent::SecurityUpgraded {
            from: Url::parse("http://example.test/").unwrap(),
            to: url(),
            reason: crate::net::types::UpgradeReason::MixedContent,
        }
    }

    /// The fetch's security events reach every request attached, the request that started it
    /// once, and a request that joins after one gets it when it joins. One that left gets none.
    #[test]
    fn every_request_of_a_fetch_gets_its_security_events() {
        let (lead, follow, late, gone) = (
            Arc::new(RecordingObserver::new()),
            Arc::new(RecordingObserver::new()),
            Arc::new(RecordingObserver::new()),
            Arc::new(RecordingObserver::new()),
        );
        let shared = Shared::new(Lifecycle::accept(
            Default::default(),
            lead.clone(),
            url(),
            None,
            None,
        ));
        shared.attach(Lifecycle::accept(
            Default::default(),
            follow.clone(),
            url(),
            Some(RequestId::new()),
            None,
        ));
        let leaver = Lifecycle::accept(
            Default::default(),
            gone.clone(),
            url(),
            Some(RequestId::new()),
            None,
        );
        shared.attach(leaver.clone());
        shared.detach(&leaver);
        leaver.on_event(NetEvent::Cancelled {
            url: url(),
            reason: "cancelled by the caller",
        });
        shared.on_event(upgraded());
        shared.on_event(NetEvent::Started { url: url() });
        shared.attach(Lifecycle::accept(
            Default::default(),
            late.clone(),
            url(),
            Some(RequestId::new()),
            None,
        ));
        shared.on_event(NetEvent::Finished {
            received_bytes: 1,
            elapsed: Duration::ZERO,
            url: url(),
        });
        assert_eq!(
            lead.event_names(),
            ["Accepted", "SecurityUpgraded", "Started", "Finished"]
        );
        assert_eq!(
            follow.event_names(),
            ["Accepted", "SecurityUpgraded", "Finished"]
        );
        assert_eq!(
            late.event_names(),
            ["Accepted", "SecurityUpgraded", "Finished"]
        );
        assert_eq!(late.upgrades(), lead.upgrades());
        assert_eq!(gone.event_names(), ["Accepted", "Cancelled"]);
    }

    /// A request that joins after the fetch's end gets the security events before the end.
    #[test]
    fn a_request_that_joins_after_the_end_gets_the_security_events() {
        let lead = Arc::new(RecordingObserver::new());
        let shared = Shared::new(Lifecycle::accept(
            Default::default(),
            lead.clone(),
            url(),
            None,
            None,
        ));
        shared.on_event(NetEvent::Blocked {
            url: url(),
            reason: BlockReason::MixedContent,
        });
        shared.on_event(NetEvent::Failed {
            url: url(),
            error: anyhow::Error::new(NetError::Blocked {
                reason: BlockReason::MixedContent,
                url: url(),
            }),
        });
        let late = Arc::new(RecordingObserver::new());
        shared.attach(Lifecycle::accept(
            Default::default(),
            late.clone(),
            url(),
            Some(RequestId::new()),
            None,
        ));
        assert_eq!(late.event_names(), ["Accepted", "Blocked", "Failed"]);
        assert_eq!(late.blocked_reason(), Some(BlockReason::MixedContent));
    }

    /// A failed TLS handshake is told to every request of the fetch before its `Failed`, to
    /// one attached and to one that joins after the end.
    #[test]
    fn every_request_of_a_fetch_gets_its_tls_failure() {
        let tls = crate::net::tls::TlsError {
            kind: crate::net::tls::TlsErrorKind::UnknownIssuer,
            host: "example.test".into(),
            message: "unknown issuer".into(),
            certificate: None,
            fingerprint: None,
            record: None,
        };
        let (lead, follow, late) = (
            Arc::new(RecordingObserver::new()),
            Arc::new(RecordingObserver::new()),
            Arc::new(RecordingObserver::new()),
        );
        let shared = Shared::new(Lifecycle::accept(
            Default::default(),
            lead.clone(),
            url(),
            None,
            None,
        ));
        shared.attach(Lifecycle::accept(
            Default::default(),
            follow.clone(),
            url(),
            Some(RequestId::new()),
            None,
        ));
        shared.on_event(NetEvent::TlsFailed {
            url: url(),
            error: tls.clone(),
        });
        shared.on_event(NetEvent::Failed {
            url: url(),
            error: anyhow::Error::new(NetError::Tls(tls.clone())),
        });
        shared.attach(Lifecycle::accept(
            Default::default(),
            late.clone(),
            url(),
            Some(RequestId::new()),
            None,
        ));
        for rec in [&lead, &follow, &late] {
            assert_eq!(rec.event_names(), ["Accepted", "TlsFailed", "Failed"]);
            assert_eq!(rec.tls_errors(), std::slice::from_ref(&tls));
        }
    }

    #[test]
    fn a_request_dropped_without_an_end_is_cancelled() {
        let rec = Arc::new(RecordingObserver::new());
        drop(Lifecycle::accept(
            Default::default(),
            rec.clone(),
            url(),
            Some(RequestId::new()),
            None,
        ));
        assert_eq!(rec.event_names(), ["Accepted", "Cancelled"]);
    }

    /// A caller can cancel while the answer is on its way to it: the body it is then handed has
    /// ended already, for every kind of reader.
    #[tokio::test]
    async fn a_body_handed_out_after_the_cancel_has_ended() {
        use futures_util::StreamExt;
        let body = SharedBody::new(4);
        body.push(bytes::Bytes::from_static(b"x"));
        let end = Arc::new(RequestEnd::default());
        assert!(end.cancel());
        let handed = end.hand_out(&body);
        for mut stream in [
            handed.subscribe_stream(),
            handed.subscribe_lossy(),
            handed.subscribe_live(),
        ] {
            let first = stream.next().await;
            assert!(matches!(first, Some(Err(NetError::Cancelled(_)))));
            assert!(stream.next().await.is_none());
        }
        // It keeps nothing alive either.
        assert!(!handed.holds_body());
        let mut other = body.subscribe_stream();
        assert_eq!(&other.next().await.unwrap().unwrap()[..], b"x");
    }

    /// A cancel has decided the end before it lets go of the body. Subscribing in between gives
    /// the cancel too, also on a body that has ended.
    #[tokio::test]
    async fn subscribing_while_the_cancel_is_under_way_gives_the_cancel() {
        use futures_util::StreamExt;
        let body = SharedBody::new(4);
        body.push(bytes::Bytes::from_static(b"x"));
        body.finish();
        let end = Arc::new(RequestEnd::default());
        let handed = end.hand_out(&body);
        assert!(end.set(CANCELLED));
        let first = handed.subscribe_stream().next().await;
        assert!(matches!(first, Some(Err(NetError::Cancelled(_)))));
    }
}
