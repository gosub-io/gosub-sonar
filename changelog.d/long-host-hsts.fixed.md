- **Security:** A page could hold up every request of the fetcher with one URL: with an entry in the
  HSTS store, a host of 1 MB kept the scheduler busy for 35 seconds. Only names of up to 253 bytes,
  as long as a DNS name can be, are looked up now. A longer host still matches its parent domains
