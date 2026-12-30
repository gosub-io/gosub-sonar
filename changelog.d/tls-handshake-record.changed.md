- **Breaking:** `TlsError` gained the public `record` field, the `TlsRecord` of the failed
  handshake, so a `TlsError` struct literal outside this crate must set it (`None` will do)
- **Breaking:** `CacheEntry` gained the public `tls` field, so a `CacheEntry` struct literal
  outside this crate must set it (`None` will do). An `InMemoryHttpCache` charges an entry for its
  record, a few kilobytes on `https`
- `TlsError::certificate` and `fingerprint` are set when a handshake fails on the server's
  certificate or later, not only when the certificate is refused with
  `FetcherConfig::tls_overrides` set. Not when a TLS 1.3 server ends the connection once the
  handshake is done, as it does for want of a client certificate. Check
  `TlsErrorKind::is_overridable` before offering "proceed anyway", not whether there is a
  certificate
- TLS sessions are no longer resumed without `FetcherConfig::tls_overrides` either, as they already
  were not with it: a resumed connection does not verify the certificate, so it would have no
  `TlsRecord`. Each new connection to a server that only speaks TLS 1.2 takes one round trip more,
  and so does one to a TLS 1.3 server that wants another key exchange than the client offers
  first, which is no longer remembered
