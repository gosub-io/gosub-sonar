- Simple API: a `Referer` in `SimpleOptions::headers` is no longer replaced on a redirect. It is
  sent up to the first redirect to another origin, and not after that, as the `Fetcher` does
  with one set by hand. Credentials and a fragment are taken out of it, on the first request
  too, and one that may have them but is no URL is not sent
