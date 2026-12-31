//! The simple helpers on wasm32: the browser's `fetch()` owns TLS, timeouts, redirects,
//! proxying and decoding, and there is no filesystem, so the items `native.rs` has for those
//! are here and do nothing, but for `get`, which leaves the redirects to the browser.

use super::SimpleOptions;
use crate::net::types::without_path;
use anyhow::Result;
use bytes::Bytes;
use futures_util::Stream;
use http::HeaderMap;
use std::convert::Infallible;
use url::Url;

/// The `User-Agent` sent unless one was set by hand: `user_agent`, else the browser's own.
pub(super) fn user_agent(user_agent: Option<&str>) -> Option<&str> {
    user_agent
}

/// The browser sets `Accept-Encoding`, and decodes.
pub(super) fn accept_encoding(_headers: &mut HeaderMap) {}

/// The browser owns timeouts.
pub(super) fn deadline(_opts: &SimpleOptions) -> Option<Infallible> {
    None
}

/// Send the GET for `url`. The browser follows the redirects.
pub(super) async fn get(url: &Url, opts: &SimpleOptions) -> Result<reqwest::Response> {
    // The browser refuses these too, but with an error that repeats the URL.
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!(
            "refusing to fetch {}: credentials in the URL",
            without_path(url)
        );
    }
    let client = reqwest::Client::builder()
        .default_headers(opts.effective_headers()?)
        .build()?;
    let resp = client.get(url.as_str()).send().await;
    Ok(resp.map_err(reqwest::Error::without_url)?)
}

/// No filesystem: `file:` is an unsupported scheme.
pub(super) async fn read_file(_url: &Url, _max_body: u64) -> Result<Bytes> {
    anyhow::bail!("Unsupported URL scheme: file")
}

/// The browser decodes bodies before they get here.
pub(super) fn decoded(
    resp: reqwest::Response,
    _deadline: Option<Infallible>,
) -> (
    HeaderMap,
    impl Stream<Item = reqwest::Result<Bytes>> + Unpin,
) {
    (resp.headers().clone(), resp.bytes_stream())
}
