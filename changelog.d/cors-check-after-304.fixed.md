- A `304` that confirms a stored response no longer has to repeat its CORS headers. A cross-origin
  `cors` request was blocked on every revalidation when it did not, and the entry was never
  refreshed. The stored response, with the headers of the `304` written over its own, is what is
  checked now, as in Fetch
