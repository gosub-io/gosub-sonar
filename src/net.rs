//! Async HTTP/HTTPS fetching stack.
//!
//! See [`simple::simple_get`] for one-shot requests and [`fetcher::Fetcher`] for the
//! full priority scheduler. Implement [`fetcher_context::FetcherContext`] to hook into
//! the fetch lifecycle, or use [`fetcher_context::NullContext`] if you don't need to.

/// In-process mock HTTP server, available to this crate's tests and — behind the
/// `test-support` cargo feature — to downstream integration tests and examples.
/// Native-only: the mock server listens on a real TCP socket.
#[cfg(all(any(test, feature = "test-support"), not(target_arch = "wasm32")))]
pub mod test_support;

pub mod auth;
mod body_capture;
pub mod cache;
#[cfg_attr(not(target_arch = "wasm32"), path = "net/clock/native.rs")]
#[cfg_attr(target_arch = "wasm32", path = "net/clock/wasm.rs")]
pub(crate) mod clock;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod connect_timing;
pub mod cors;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod decode;
#[cfg(not(target_arch = "wasm32"))]
pub mod dns;
pub mod events;
pub mod fetch;
pub mod fetch_metadata;
pub mod fetcher;
pub mod fetcher_context;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod fs_utils;
#[cfg(not(target_arch = "wasm32"))]
pub mod hsts;
pub(crate) mod lifecycle;
pub mod mixed_content;
pub mod null_emitter;
pub mod observer;
pub mod port_blocking;
#[cfg(not(target_arch = "wasm32"))]
pub mod proxy;
#[cfg(not(target_arch = "wasm32"))]
pub mod pump;
pub mod referrer;
pub mod request_ref;
pub mod retry;
pub mod shared_body;
pub mod simple;
pub(crate) mod slots;
pub mod tls;
pub mod transport;
pub mod types;
pub(crate) mod utils;
