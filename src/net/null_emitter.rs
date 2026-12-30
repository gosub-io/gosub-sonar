//! No-op [`super::observer::NetObserver`] that discards all events.

use crate::net::events::NetEvent;
use crate::net::observer::NetObserver;

/// Emitter that drops all received events
pub struct NullEmitter;

impl NetObserver for NullEmitter {
    fn on_event(&self, _ev: NetEvent) {
        log::trace!("NullEmitter received an event, but will ignore it.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    /// Counts the spans and events of every level.
    struct Counting(Arc<AtomicUsize>);

    impl Subscriber for Counting {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            self.0.fetch_add(1, Ordering::Relaxed);
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, _: &Event<'_>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    /// An event can hold cookies and full URLs, so a dropped one leaves no trace of itself.
    #[test]
    fn a_dropped_event_is_not_traced() {
        let traced = Arc::new(AtomicUsize::new(0));
        tracing::subscriber::with_default(Counting(traced.clone()), || {
            NullEmitter.on_event(NetEvent::Io {
                message: "session=secret".into(),
            });
        });
        assert_eq!(traced.load(Ordering::Relaxed), 0);
    }
}
