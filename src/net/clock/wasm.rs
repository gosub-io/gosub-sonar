//! The clock and the timers on wasm32, from the page's `performance.now()` and `setTimeout()`:
//! std has no clock there and panics when asked for the time, and tokio's timers read std's.

pub(crate) use web_time::Instant;

/// The part of `tokio::time` this crate uses.
pub(crate) mod timer {
    pub(crate) use web_time::Instant;

    use gloo_timers::future::TimeoutFuture;
    use std::future::Future;
    use std::time::Duration;

    /// The longest wait `setTimeout()` takes, in milliseconds; it fires at once for a longer one.
    const MAX_WAIT: u128 = i32::MAX as u128;

    /// A [`timeout`] passed before its future was done.
    #[derive(Debug)]
    pub(crate) struct Elapsed;

    /// Waits for `duration`; for good when that is past what the clock can express.
    pub(crate) async fn sleep(duration: Duration) {
        match Instant::now().checked_add(duration) {
            Some(at) => sleep_until(at).await,
            None => std::future::pending().await,
        }
    }

    /// Waits until `at`.
    pub(crate) async fn sleep_until(at: Instant) {
        loop {
            let left = at.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            // Rounded up, or the last part of a millisecond is spent in timers of 0 ms.
            let millis = left.as_nanos().div_ceil(1_000_000).min(MAX_WAIT);
            TimeoutFuture::new(millis as u32).await;
        }
    }

    /// Waits for `future`, for no longer than `duration`.
    pub(crate) async fn timeout<F: Future>(
        duration: Duration,
        future: F,
    ) -> Result<F::Output, Elapsed> {
        tokio::select! {
            biased;
            output = future => Ok(output),
            _ = sleep(duration) => Err(Elapsed),
        }
    }
}
