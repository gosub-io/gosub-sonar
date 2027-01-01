- A response that is not stored left the older one for its URL in the cache, which went on
  answering: a page with `stale-while-revalidate` stayed as it was after the server had changed it
  to `no-store`, a `404` or a body over the cache's limit, and `CacheMode::ForceCache` showed a page
  older than the one last seen. Such a response now drops what is stored for the URL, for every jar
  of the network partition. One with status 407, 408, 421, 425, 429 or 5xx does not, nor one to a
  request that keeps itself out of the cache. A cache of your own gets an `HttpCache::invalidate`
  for each response that is not stored, so that call should be cheap
