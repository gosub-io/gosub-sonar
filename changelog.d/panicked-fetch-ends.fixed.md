- A fetch whose task panicked, for instance in a hook of the embedder's, left its callers waiting
  forever, and every later request for the same URL with them. They now get a `NetError::Other`, as
  do the readers of a stream under way and of a `SharedBody::from_reader` whose reader panics, and
  the observers hear `Failed`. A fetch dropped with its runtime ends as `Cancelled`
- An observer that panicked ended the fetch or the scheduler loop, and could abort the process. It
  now loses that event only, and so do `on_ref_active` and `on_ref_done`
