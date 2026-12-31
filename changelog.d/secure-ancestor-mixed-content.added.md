- `FetchRequest::secure_ancestor` and `RequestInit::secure_ancestor` (default `false`), set with
  `with_secure_ancestor`: a document above the requesting one is secure. What a sandboxed or `data:`
  frame in an `https` page loads over `http` is then blocked or upgraded as for the page itself, on
  every hop. Without it such a frame is still not checked, as its own origin is not secure
