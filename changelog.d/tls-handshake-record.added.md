- `FetchResultMeta::tls`: the TLS handshake of the connection a response was read from, as a
  `TlsRecord`: the certificate chain as the server sent it, the name it was checked for, the
  stapled OCSP response, the protocol version, the signature scheme, the time and the verdict
  (`TlsVerdict`: trusted, let through by an override, or rejected, with the reason). Through a
  proxy it is the host's handshake. A cached response has the one it was stored with, or of the
  connection whose `304` last confirmed it. `None` for `http`, for synthetic results, on wasm32,
  and for a connection whose record had to make room: a fetcher holds 2 MiB of them, some
  hundreds of connections
