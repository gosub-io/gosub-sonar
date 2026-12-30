# Changelog entries

A change adds its changelog entry here as a file of its own, not in `CHANGELOG.md`, so two branches
never conflict over it. A release moves the entries into `CHANGELOG.md` and deletes the files (step 2
of `RELEASING.md`).

The name is `<topic>.<kind>.md`, for example `socks-ip-literal.fixed.md`. The topic is free, the
branch name will do. The kind is one of `added`, `changed`, `deprecated`, `removed`, `fixed` or
`security`, and decides the section the entry ends up in. A change with entries for two sections adds
two files.

The file holds the entry as it will stand in `CHANGELOG.md`, dash included, wrapped at 100 columns:

```
- Through a `socks5` proxy, a request to an IP literal went to the first address the `DnsResolver`
  returned for the literal, not to the literal itself
```

Start a breaking entry with `**Breaking:**` and say what a caller has to change.
