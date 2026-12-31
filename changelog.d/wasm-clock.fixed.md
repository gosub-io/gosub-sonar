- On wasm32 every fetch through a `Fetcher` panicked: std's clock and tokio's timers do not work
  there, and a task was spawned outside the `LocalSet`. The clock and the timeouts now use the
  page's `performance.now()` and `setTimeout()`, and no tokio runtime is needed, only a `LocalSet`
  to run the fetcher on. There, `ResponseTop::body_deadline` is a `web_time::Instant`
