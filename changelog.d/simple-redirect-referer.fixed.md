- Simple API: a redirect to another origin sent the whole previous URL as `Referer`, path and
  query included. It gets only the origin now, and nothing from a secure origin to an insecure
  one (`strict-origin-when-cross-origin`, the `Fetcher`'s default). A URL over 4096 bytes is
  cut down to its origin within the origin too
