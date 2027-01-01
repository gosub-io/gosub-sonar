- **Breaking:** cancelling a request ends its stream too. A caller that cancelled after it was handed
  the stream still got the body, while the events of its request ended with `Cancelled`, and the
  download went on even when nobody else read it. Now every stream made from that `FetchResult` ends
  with `NetError::Cancelled` at the next read, and the download stops when no other caller can read
  it, which frees its connection slot. This compiles without a change: code that cancels its token
  once it has the stream, and reads on, has to leave the token alone until it is done reading. Other
  callers of the fetch read on, and are no longer held up by a reader of the cancelled one. Once the
  body has arrived whole the cancel does nothing, and the request's one end event is `Finished`
