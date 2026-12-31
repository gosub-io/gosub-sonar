//! The clock and the timers, std's and tokio's. `wasm.rs` stands in on wasm32, where neither
//! works.

pub(crate) use std::time::Instant;
pub(crate) use tokio::time as timer;
