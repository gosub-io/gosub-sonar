- `FetcherContext::network_partition`: names the network partition of a request, per hop (Fetch
  section 2.7), so that sites, profiles or zones do not share connections. Requests in different
  partitions do not share a fetch in flight either, nor the slots `h1_per_origin` and
  `h2_per_origin` give an origin. By default everything is in one partition
