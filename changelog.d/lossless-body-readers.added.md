- `SharedBody::subscribe_lossy`, `SharedBody::subscribe_lossy_with_cap` and
  `SharedBody::combined_reader_lossy`: the whole body, from a subscriber that is dropped with an
  error when it falls behind, for a consumer that must not slow down the others
