- **Security:** the errors of the `Fetcher` no longer print the path and query of a URL, which can
  hold a token that then ends up in a log. This goes for `Display` and `Debug` of `NetError`, the
  `message` of a `TransportError`, the `reason` of `NetEvent::Retrying`, and the errors
  `Fetcher::new` gives for an unusable proxy. The texts of a request no longer say which URL it
  was: take it from the `url` of the error or the event, or from the request. The simple API still
  prints it
- A proxy variable whose URL has an `@` in its path, such as `http://proxy:3128/x@`, was refused as
  unusable
