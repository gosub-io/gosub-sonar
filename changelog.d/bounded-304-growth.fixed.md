- **Security:** the headers of `304` responses were added to a cached entry without limit. A server
  that sent new names each time could bring it to where the header map panics, and that URL then
  never answered again. An entry that an update would bring over 6000 header lines or 512 KiB of
  header names and values is now dropped, and the response fetched again without conditions
- `InMemoryHttpCache` refused an entry over its per-entry limit but kept the older one it was to
  replace, which could go on answering, such as without what a `304` had changed. It now drops it
