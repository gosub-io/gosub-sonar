- A request that was coalesced onto one for the same URL with another fragment got that request's
  fragment in `FetchResultMeta::final_url`. It gets its own now, unless a redirect named one
