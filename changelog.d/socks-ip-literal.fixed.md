- Through a `socks4` or `socks5` proxy, a request to an IP literal went to the first address the
  `DnsResolver` returned for the literal, not to the literal itself, and the check of the literal
  was reported as `NetEvent::DnsResolved` or `DnsFailed`. The resolver can still refuse a literal;
  its addresses are now ignored and nothing is reported, as without a proxy
