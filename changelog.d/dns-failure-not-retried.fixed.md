- A failed DNS lookup was retried as a connect failure, so a name that does not exist was looked up
  three times, and a name server that does not answer held the request up for three lookups. A
  request now fails on the first failed lookup. Only a lookup that timed out is still retried, with
  `RetryPolicy::on_timeout`, which is off by default. The name of a SOCKS proxy is still looked up
  again: the client does not report why it could not reach the proxy
