//! The fetcher on wasm32: the browser's `fetch()` owns proxies, HSTS and its cache, so the
//! items `native.rs` has for those are here and do nothing.

use super::{Fetcher, FetcherConfig};
use crate::net::fetch::{ClientSlot, NetPolicy};
use crate::net::fetcher_context::FetcherContext;
use crate::net::types::FetchRequest;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use url::Url;

/// What the client was built with that a request's policy has to agree with, taken when
/// it was built rather than looked up again per request, and where a request's policy leaves
/// the background revalidations it starts.
pub(super) struct ClientsBuilt;

impl ClientsBuilt {
    pub(super) fn new(_cfg: &FetcherConfig) -> anyhow::Result<Self> {
        Ok(ClientsBuilt)
    }
}

impl Fetcher {
    /// No cache, so no revalidations to queue.
    pub(super) async fn queue_revalidations(&self) {}

    /// Waits until a request is submitted, or `shutdown`.
    pub(super) async fn wait_for_work(&self, shutdown: &CancellationToken) {
        tokio::select! {
            _ = self.wake.notified() => {},
            _ = shutdown.cancelled() => {},
        }
    }

    /// The browser applies HSTS itself.
    pub(super) fn hsts_upgrade(&self, _url: &Url) -> Option<Url> {
        None
    }
}

/// The browser's `fetch()` has no separate deadline for headers.
pub(super) const HEADERS_DEADLINE: bool = false;

/// The client the browser's `fetch()` stands behind.
pub(super) fn build_client(
    cfg: &FetcherConfig,
    _ctx: &Arc<dyn FetcherContext>,
    _built: &ClientsBuilt,
) -> anyhow::Result<reqwest::Client> {
    // The browser's fetch() owns TLS, connection management, timeouts, proxying, and transparent
    // decompression; none of the tuning knobs below exist in reqwest's wasm backend.
    //
    // It also owns redirects: there is no way to ask for them un-followed, so on wasm32
    // `get_with_redirects` only ever sees the final response. The per-hop checks run on the
    // initial URL before it is sent, and the URL policy and CORS regime on the final one after
    // its response is in (`HopChain::followed`). The hops between are never seen; the browser
    // applies its own mixed content blocking to them.
    let mut b = reqwest::Client::builder();
    // A non-ASCII one would fail every request, so the browser's own is sent instead.
    if let Some(ua) = cfg.user_agent.as_ref().filter(|ua| ua.is_ascii()) {
        b = b.user_agent(ua);
    }
    Ok(b.build()?)
}

/// The slot `client` is sent through.
pub(super) fn client_slot(client: reqwest::Client, _built: &ClientsBuilt) -> ClientSlot {
    ClientSlot::new(client)
}

/// No proxies, resolver, HSTS, TLS overrides or cache to hook in.
pub(super) fn native_policy(
    policy: NetPolicy,
    _req: &FetchRequest,
    _cfg: &FetcherConfig,
    _built: &Arc<ClientsBuilt>,
) -> NetPolicy {
    policy
}
