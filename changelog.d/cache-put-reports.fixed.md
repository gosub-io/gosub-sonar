- `CacheOutcome::Stored` was reported for a response the cache had refused, or evicted at once: one
  whose body fits but whose headers, key or `Vary` values bring it over the limit. It is reported
  only for a response that `HttpCache::put` says it stored
