- **Breaking:** `HttpCache::put` returns a `bool`: whether the entry is stored. A cache of your own
  returns `true` for an entry it stored or accepted to write later, and `false` for one it refused
  or dropped at once
