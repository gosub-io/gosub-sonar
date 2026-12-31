- **Security:** Simple API: its errors no longer print credentials, the path and the query of a
  URL, each of which can end up in a log that way. They name the scheme, host and port at most, as
  the errors of the `Fetcher` do. A `reqwest::Error` in one has no `url()` any more: take the URL
  from the call. On wasm32 a URL with credentials is refused before the browser sees it, as the
  browser's error repeats it
- **Security:** `Debug` of `SimpleOptions` no longer prints the cookies, nor the values of the
  `Authorization`, `Proxy-Authorization` and `Cookie` headers. `Debug` of `Response` no longer
  prints the values of its cookies and `Set-Cookie` headers; `Display` still does
