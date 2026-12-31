- `TlsRecord::client_certificate_request`: that the server asked for a client certificate during
  the handshake, with the names of the CAs it accepts (DER, at most 32 KiB of them) and the
  signature schemes, as a `ClientCertificateRequest`. None is sent, as before
- `TransportError::tls`: the `TlsRecord` of the connection a request failed on, for a failure after
  the handshake. A TLS 1.3 server that insists on a client certificate refuses only then, so to
  recognise that look at `client_certificate_request` in both `TlsError::record` and
  `TransportError::tls`: over HTTP/2 it is always a `NetError::Transport`, over HTTP/1.1 either.
  Over HTTP/1.1 a `TlsError` can still be without a record when the server is faster than the
  request
