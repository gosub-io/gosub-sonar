- A hop that is sent again, with the answer to a `401` or `407` or after a `304` that does not fit
  the stored response, carried the cookies from before the first send. It asks
  `FetcherContext::cookies_for_hop` again now, so a session that a `401` renews goes out with the
  credentials. A `Cookie` header the caller set stays as it is
- The cookies of a `304` that names another version than the stored response did not reach
  `FetcherContext::on_cookies_received`
