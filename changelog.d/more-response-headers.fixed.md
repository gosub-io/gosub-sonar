- A response with more than 100 header lines over HTTP/1.1, or 16 KiB of headers over HTTP/2, such
  as a page that sets over a hundred cookies, failed, in the `Fetcher` with
  `TransportErrorKind::Request`. The limits are now 5000 lines over HTTP/1.1, about 400 KiB in total
  as before, and a header list of 192 KiB over HTTP/2, which counts 32 bytes per header besides its
  name and value. They hold for the `Fetcher` and the simple API. On wasm32 the browser's limits
  apply, as before
