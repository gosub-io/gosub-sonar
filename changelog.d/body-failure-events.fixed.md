- A body cut off after its first 5 KiB by the read idle timeout, the total body timeout or the size
  cap of the fetch ends its request with `NetEvent::Failed`, carrying the `NetError` the caller
  gets. It was reported as `NetEvent::Cancelled`, as if the caller had given up. That includes a
  stream nobody starts to read before the timeout
