- **Security:** CORS preflight grants were shared by all cookie jars. A server that gave each
  visitor a URL of its own could tell from a preflight that was not sent that two profiles are one
  browser. A grant is now kept per `FetcherContext::cookie_jar_key`, also for requests without
  credentials, so each jar asks once for itself. The default key is the request's reference: a
  context that does not override it gets a preflight per reference, and shares grants again by
  returning a constant
- **Security:** a CORS preflight grant is no longer cached for a URL, jar key or origin over 8 KiB;
  the server is asked each time. A page could fill the cache with 1024 URLs of any length
