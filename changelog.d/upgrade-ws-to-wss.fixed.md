- Under `MixedContentPolicy::Upgrade`, `mixed_content::evaluate` and `evaluate_for` upgrade a `ws`
  URL to `wss`; they made it `https`. An `ftp` URL, which became `https` as well, is now blocked,
  and so is an image, audio or video from a `ws` or `ftp` URL under `Block`. `Fetcher` was not
  affected: it takes `http` and `https` URLs only
