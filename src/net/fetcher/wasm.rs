//! The fetcher on wasm32: the browser's `fetch()` owns proxies, HSTS and its cache, so the
//! items `native.rs` has for those are here and do nothing.

use super::{Fetcher, FetcherConfig};
use crate::net::fetch::{ClientSet, ClientSlot, NetPolicy};
use crate::net::fetcher_context::FetcherContext;
use crate::net::types::FetchRequest;
use parking_lot::Mutex;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use url::Url;

// The thread's own `LocalSet`, where the fetches run too (see `spawn_named`).
pub(super) use tokio::task::spawn_local as spawn;

/// Nothing: the browser records no TLS handshakes for us, and there is no cache to revalidate.
#[derive(Default)]
pub(super) struct ClientsBuilt;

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

/// The slot of a new fetcher with `cfg`.
pub(super) fn client_slot(
    cfg: &FetcherConfig,
    _ctx: &Arc<dyn FetcherContext>,
    _built: &Arc<ClientsBuilt>,
) -> anyhow::Result<ClientSlot> {
    Ok(ClientSlot::new(client_set(cfg)?))
}

/// The client to replace the one in the slot with at a reset.
pub(super) fn reset_clients(
    cfg: &FetcherConfig,
    _ctx: &Arc<dyn FetcherContext>,
    _built: &Arc<ClientsBuilt>,
    _slot: &ClientSlot,
) -> anyhow::Result<ClientSet> {
    client_set(cfg)
}

/// The browser goes by the user's proxy settings itself.
pub(super) fn reloaded_clients(
    _cfg: &FetcherConfig,
    _slot: &ClientSlot,
) -> anyhow::Result<Option<ClientSet>> {
    Ok(None)
}

/// The client the browser's `fetch()` stands behind.
fn client_set(cfg: &FetcherConfig) -> anyhow::Result<ClientSet> {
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
    Ok(ClientSet::new(b.build()?))
}

/// The browser partitions its connections itself, by the page this runs in.
pub(super) fn network_partition(_ctx: &Arc<dyn FetcherContext>, _req: &FetchRequest) -> String {
    String::new()
}

/// No network partitions, proxies, resolver, HSTS, TLS overrides or cache to hook in.
pub(super) fn native_policy(
    policy: NetPolicy,
    _req: &FetchRequest,
    _cfg: &FetcherConfig,
    _ctx: &Arc<dyn FetcherContext>,
    _built: &Arc<ClientsBuilt>,
    _client: &ClientSlot,
    _partition: Arc<Mutex<String>>,
) -> NetPolicy {
    policy
}
