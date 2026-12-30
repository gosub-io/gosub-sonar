- `NetEvent::Failed` for a body that breaks off after the peek window carries the `NetError` the
  caller gets, like every other `Failed`, so `error.downcast_ref::<NetError>()` always works on
  one from this crate. It was a string before: the text loses its `body read failed: ` prefix
