- **Security:** a cached response kept its whole HTTP/1.1 response head in memory, and the room of
  the headers that are not stored, such as `Set-Cookie`. The cache's budget counted neither: 4000
  responses with large `Set-Cookie` headers held 2.9 GB in a cache of 16 MiB. So did the head of a
  `304` that updated an entry. An entry now holds a copy of the headers it stores and no more
