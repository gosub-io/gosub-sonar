- Requests with and without credentials no longer share a connection (Fetch section 2.6). A host
  that gets both is connected to once more. A CORS preflight counts as one without credentials.
  `FetcherConfig::pool_max_idle_per_host` holds for each of the two pools
