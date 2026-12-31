- A response whose only freshness or validator is in a header its `Connection` names is no longer
  stored: that header is not kept, so only a request that takes any stale response (`ForceCache`,
  `OnlyIfCached`, `max-stale`) could use the entry. It drops what is stored for the URL, as a
  response with a `Vary` no request can match does
