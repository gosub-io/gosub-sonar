- `TlsError::host` names the `https` proxy when the handshake with the proxy is known to be what
  failed: its certificate was refused, or the request is for an `http` URL and the handshake
  failed after the proxy had sent its certificate. It named the host of the URL, except for a
  refused certificate with `FetcherConfig::tls_overrides` set
