- `TlsError::certificate`, `fingerprint` and `record` are also set when a TLS 1.3 server ends an
  HTTP/1.1 connection once the handshake is done, as it does for want of a client certificate, if
  the request was sent by then. For an `http` URL `TlsError::host` then names the `https` proxy that
  did so
