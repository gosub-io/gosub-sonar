- A `RequestBody::file` is opened on a blocking thread, and the request's timeout, its redirect
  budget and a cancel apply while it is. A file on a mount that hangs, or one replaced by a FIFO,
  blocked a runtime thread without a limit. A path that is a FIFO by then is an error
