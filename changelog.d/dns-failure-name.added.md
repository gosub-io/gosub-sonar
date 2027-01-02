- `DnsFailureKind::WaitsForUser`: the resolver asked the user something, and fails the lookup until
  there is an answer
- `TransportError::dns_name`: the name that did not resolve, as a `FailedName`: the URL's host or
  the proxy's
- `DnsFailure::waits_for`, set with `with_waits_for`, and `TransportError::dns_waits_for`: which
  question a `WaitsForUser` lookup waits for, in the resolver's own words
