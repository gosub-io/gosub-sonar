- **Breaking:** `get`, `put` and `clear` of `CorsPreflightCache` take one `PreflightKey` (partition,
  origin, URL, credentials) instead of an origin, a URL and a flag. An implementation of the trait
  uses the whole key as its map key, and its `clear` drops the grants with and without credentials.
  A caller makes a key with `PreflightKey::new(origin, url, credentials).in_partition(jar)`
