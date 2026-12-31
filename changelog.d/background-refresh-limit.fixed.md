- Background revalidations of stale responses (`stale-while-revalidate`) had no limit: a page that
  sent another header value with each request started one for each, all for the same stored
  response, and its other requests to that server waited behind them. A stored response is now
  revalidated once at a time, whatever the requests send, and a fetcher has at most 16
  revalidations waiting or running
