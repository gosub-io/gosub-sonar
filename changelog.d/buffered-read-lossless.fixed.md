- A buffered request that shares a fetch with a streamed one no longer fails with "body subscriber
  fell behind the producer" when the network delivers faster than the body is collected, as on a
  busy runtime or with a large body from a fast server. The download waits for it instead
