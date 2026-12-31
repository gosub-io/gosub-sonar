- **Security:** the HTTP cache and the CORS preflight cache were shared by all sites, so a site
  could tell from the time a request took that another site had loaded the same thing. They are now
  kept per `FetcherContext::network_partition`. With the default, one partition for everything,
  nothing changes
