#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::dbg_macro)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
// Shared docs link native-only items; on wasm32 those render as plain text.
#![cfg_attr(target_arch = "wasm32", allow(rustdoc::broken_intra_doc_links))]

pub mod http;
pub mod net;
pub mod types;

pub use net::auth::{
    AuthChallenge, AuthScheme, AuthTarget, CredentialStore, Credentials, InMemoryCredentialStore,
    ProtectionSpace, MAX_AUTH_ATTEMPTS,
};
pub use net::cache::{CacheEntry, CacheKey, CacheMode, CacheOutcome, HttpCache, InMemoryHttpCache};
pub use net::cors::{CorsError, ResponseTainting};
#[cfg(not(target_arch = "wasm32"))]
pub use net::cors::{CorsPreflightCache, InMemoryPreflightCache, PreflightAllows, PreflightKey};
#[cfg(not(target_arch = "wasm32"))]
pub use net::dns::{DnsAnswer, DnsError, DnsFailure, DnsResolver, Lookup, Resolving};
pub use net::events::NetEvent;
pub use net::fetch_metadata::{RequestDestination, RequestMode, SecFetchSite};
pub use net::fetcher::{Fetcher, FetcherConfig, DEFAULT_USER_AGENT};
pub use net::fetcher_context::{CookieHop, FetcherContext, NullContext};
#[cfg(not(target_arch = "wasm32"))]
pub use net::hsts::{HstsEntry, HstsStore, InMemoryHstsStore};
pub use net::mixed_content::MixedContentPolicy;
pub use net::null_emitter::NullEmitter;
pub use net::observer::NetObserver;
#[cfg(not(target_arch = "wasm32"))]
pub use net::proxy::{ProxyAuth, ProxyConfig, ProxyRule, ProxyScope};
pub use net::referrer::ReferrerPolicy;
pub use net::request_ref::RequestReference;
pub use net::retry::RetryPolicy;
pub use net::shared_body::{SharedBody, DEFAULT_REPLAY_LIMIT};
pub use net::simple::{simple_get, simple_get_with, SimpleOptions};
#[cfg(not(target_arch = "wasm32"))]
pub use net::simple::{sync_fetch, sync_fetch_with, sync_get, sync_get_with};
pub use net::tls::{
    ClientCertificateRequest, Fingerprint, InMemoryTlsOverrideStore, TlsError, TlsErrorKind,
    TlsOverrideStore, TlsRecord, TlsVerdict, TlsVersion,
};
pub use net::transport::{DnsFailureKind, FailedName, TransportError, TransportErrorKind};
pub use net::types::{
    BlockReason, BoxedAsyncRead, ConnectionPeer, FetchRequest, FetchRequestBuilder, FetchResult,
    FetchResultMeta, Initiator, NetError, Priority, RequestBody, RequestChange, RequestCredentials,
    ResourceKind, UpgradeReason,
};
pub use types::{PeekBuf, RequestId};
