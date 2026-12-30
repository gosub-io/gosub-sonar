- **Security:** one site could push every other policy out of an `InMemoryHstsStore`, by
  answering with `Strict-Transport-Security` from 4096 hosts under one wildcard certificate. A
  site past `MAX_HSTS_ENTRIES_PER_SITE` now drops its own oldest entry; the entry of the
  registrable domain itself stays. A store of your own needs its own bound
- Policies recorded at the same time took an `InMemoryHstsStore` past `MAX_HSTS_ENTRIES`, and it
  did not shrink back
