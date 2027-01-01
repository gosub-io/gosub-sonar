- A response over plain `http` whose body only ends because the connection closes, without a
  `Content-Length` or chunks, is no longer cached: cut off halfway it looks the same, and half a
  page was shown again until it expired
