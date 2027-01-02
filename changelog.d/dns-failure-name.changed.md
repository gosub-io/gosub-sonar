- `TransportError::message` of a failed lookup is only the text of the resolver's error, as in
  `NetEvent::DnsFailed`. It had the HTTP client's in front of it ("net.get_with_redirects request
  failed: error sending request: client error (Connect): dns error: error resolving DNS: ...") and
  the sources of the resolver's error behind it
