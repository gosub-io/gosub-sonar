- **Breaking:** `SharedBody::subscribe_stream`, `SharedBody::subscribe_with_cap` and
  `SharedBody::combined_reader` are no longer dropped with "body subscriber fell behind the
  producer" when they read slower than the body comes in. The download waits for them, as it did
  for `subscribe_lossless` and `combined_reader_lossless`, which are now other names for the same.
  This compiles without a change, so check each use:
  - drop a stream that is no longer read. Kept but not read, it holds up the fetch, its connection
    slot and every caller that shares it, until `total_body_timeout` (`read_idle_timeout` does not
    end it). When that is `None`, only dropping the stream or shutting down the fetcher ends it. The
    caller's cancellation token does not stop the body once it has its stream; it only ends that
    request's events with `Cancelled`
  - read two streams of one body at the same time, not one after the other
  - use the `_lossy` names where being dropped is what you want

  `SharedBody::push`, and with it `net::pump`, still waits for nobody and drops any subscriber
  whose queue is full. `subscribe_live` is still dropped when it falls behind
