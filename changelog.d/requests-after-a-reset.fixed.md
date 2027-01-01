- A request made after `Fetcher::reset_connections` joined a fetch of the same request from before
  it, so its response could come from the address a name pointed to before the reset. It gets a
  fetch of its own now, and so does one made after `reload_proxy_settings`
