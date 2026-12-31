- **Breaking:** `CacheKey` has a new public field, `network_partition`, and is `#[non_exhaustive]`.
  Make one with `CacheKey::new(method, url).in_partition(jar).in_network_partition(name)` instead of
  a struct literal, and add `..` to a pattern. An `HttpCache` that compares the fields one by one,
  or writes them to disk, has to include the new one. `PreflightKey` has the same field, for a
  `CorsPreflightCache`
- **Breaking:** `HttpCache::invalidate` drops the entries of the key's network partition only, for
  every jar. An implementation has to compare `network_partition` there as well as the method and
  the URL
