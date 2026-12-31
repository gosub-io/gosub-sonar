- `Fetcher::reload_proxy_settings`: reads the system's proxy settings again, for
  `ProxyConfig::System`, to call after a network change. Every send after it goes by the new
  settings, on a connection of its own, the next redirect hop of a request under way included. An
  unusable proxy variable fails the call and changes nothing. A `Proxy-Authorization` the caller set
  on a request is dropped when the call changes the request's proxy, reported as
  `RequestChange::HeadersRemoved`, which can now come after the first hop. `reset_connections` still
  keeps the settings read last
