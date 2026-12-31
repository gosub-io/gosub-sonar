- The cache keeps a page loaded as a top-level navigation (`RequestDestination::Document`) that has
  neither a freshness nor a validator, so that back and forward can show it again with
  `CacheMode::ForceCache`. A normal request still goes to the server. `InMemoryHttpCache::new` keeps
  these pages in 4 MiB on top of its 16; `with_limits` keeps none unless
  `InMemoryHttpCache::with_history_limit` gives them a budget. Another `HttpCache` gets them only
  when it implements the new `max_history_page_bytes` and `forget_history_page`;
  `CacheEntry::is_history_only` tells them apart, and `cache::is_history_storable` is the rule
