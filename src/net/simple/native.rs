//! The simple helpers' native side: the tuned client, following redirects, body decoding,
//! `file:` reads and the blocking fetch. On wasm32 the browser's `fetch()` does the network
//! part itself and there is no filesystem, and `wasm.rs` stands in with the same items.

use super::{content_length, refuse_bad_port, SimpleOptions};
use crate::http::response::Response;
use crate::net::fetcher::DEFAULT_USER_AGENT;
use crate::net::referrer::{self, ReferrerPolicy};
use crate::net::transport::TransportError;
use crate::net::types::{without_path, NetError};
use crate::net::utils::{MAX_H1_HEADERS, MAX_H2_HEADER_LIST};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use cookie::Cookie;
use cow_utils::CowUtils;
use futures_util::StreamExt;
use http::{header, HeaderMap, HeaderName, HeaderValue, Method};
use std::collections::HashMap;
use std::time::Instant;
use url::Url;

/// Most redirect hops followed.
pub(super) const MAX_SIMPLE_REDIRECTS: usize = 10;

/// Headers that stay behind when a redirect leaves the origin, the ones reqwest drops too.
const CREDENTIAL_HEADERS: [HeaderName; 5] = [
    header::AUTHORIZATION,
    header::COOKIE,
    HeaderName::from_static("cookie2"),
    header::PROXY_AUTHORIZATION,
    header::WWW_AUTHENTICATE,
];

/// Whether a redirect from `previous` (every hop so far) to `next` is followed.
///
/// `previous` starts with the URL first asked for, so it holds one URL more than the redirects
/// followed so far.
pub(super) fn allow_redirect(
    previous: &[Url],
    next: &Url,
    allowed_bad_ports: &[u16],
) -> Result<(), &'static str> {
    if previous.len() > MAX_SIMPLE_REDIRECTS {
        return Err("too many redirects");
    }
    if crate::net::port_blocking::should_block(next, allowed_bad_ports) {
        return Err("redirect to a bad port refused");
    }
    match next.scheme() {
        "https" => Ok(()),
        "http" if previous.iter().any(|u| u.scheme() == "https") => {
            Err("redirect from https to http refused")
        }
        "http" => Ok(()),
        _ => Err("redirect to an unsupported scheme"),
    }
}

/// The `User-Agent` sent unless one was set by hand: `user_agent`, else [`DEFAULT_USER_AGENT`].
pub(super) fn user_agent(user_agent: Option<&str>) -> Option<&str> {
    Some(user_agent.unwrap_or(DEFAULT_USER_AGENT))
}

/// The codings `decoded` undoes; the client is built without a decoder of its own.
pub(super) fn accept_encoding(headers: &mut HeaderMap) {
    if !headers.contains_key(header::ACCEPT_ENCODING) {
        headers.insert(
            header::ACCEPT_ENCODING,
            header::HeaderValue::from_static("gzip, br, deflate"),
        );
    }
}

/// `b` with TLS, the limits on response headers, and the connect timeout and the proxy from
/// `opts`. It follows no redirects: `follow` does.
pub(super) fn configure(
    opts: &SimpleOptions,
    b: reqwest::ClientBuilder,
) -> Result<reqwest::ClientBuilder> {
    let b = opts.proxy.apply(
        b.use_rustls_tls()
            // Bodies are decoded by `decoded`, never by the client; off explicitly, as a
            // crate that enables reqwest's decompression features would turn it on.
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .http1_max_headers(MAX_H1_HEADERS)
            .http2_max_header_list_size(MAX_H2_HEADER_LIST)
            .connect_timeout(opts.connect_timeout)
            .redirect(reqwest::redirect::Policy::none()),
    )?;
    Ok(b)
}

/// When a request that starts now runs out of its timeout. `None` when that is too far away to
/// tell.
pub(super) fn deadline(opts: &SimpleOptions) -> Option<tokio::time::Instant> {
    tokio::time::Instant::now().checked_add(opts.timeout)
}

/// Send the GET for `url` and follow its redirects.
pub(super) async fn get(url: &Url, opts: &SimpleOptions) -> Result<reqwest::Response> {
    let client = configure(opts, reqwest::Client::builder())?.build()?;
    follow(&client, url, opts).await
}

/// [`get`] with a client made by [`configure`].
///
/// The credentials are dropped for good at the first redirect to another origin. reqwest does
/// not do that: it builds every hop from the headers of the first request and compares it with
/// the hop before it only, so the second request to the new origin has them again.
pub(super) async fn follow(
    client: &reqwest::Client,
    url: &Url,
    opts: &SimpleOptions,
) -> Result<reqwest::Response> {
    let started = Instant::now();
    // reqwest makes an `Authorization` of `user:password@` in the URL, which wins over one in
    // the options.
    let first = client
        .get(url.as_str())
        .build()
        .map_err(reqwest::Error::without_url)?;
    let mut url = first.url().clone();
    // reqwest leaves them in when the name is not UTF-8.
    strip_credentials(&mut url);
    // Of a header that is there twice the last one is sent.
    let mut headers = HeaderMap::new();
    for (name, value) in opts.effective_headers()?.iter().chain(first.headers()) {
        headers.insert(name, value.clone());
    }
    let callers_referer = headers.remove(header::REFERER);
    if let Some(cleaned) = callers_referer
        .as_ref()
        .and_then(|r| clean_referer(r, &url))
    {
        headers.insert(header::REFERER, cleaned);
    }

    let mut previous = Vec::new();
    loop {
        let mut request = reqwest::Request::new(Method::GET, url.clone());
        *request.headers_mut() = headers.clone();
        // One deadline for all hops and the body.
        *request.timeout_mut() = Some(opts.timeout.saturating_sub(started.elapsed()));
        let resp = client
            .execute(request)
            .await
            .map_err(reqwest::Error::without_url)?;

        let Some(next) = redirect_target(&resp, &url) else {
            return Ok(resp);
        };
        if next.origin() != url.origin() {
            for name in &CREDENTIAL_HEADERS {
                headers.remove(name);
            }
            headers.remove(header::REFERER);
        }
        // One the caller set is not replaced, as in the fetcher.
        if callers_referer.is_none() {
            if let Some(referer) = referer(&url, &next) {
                headers.insert(header::REFERER, referer);
            }
        }
        previous.push(url);
        allow_redirect(&previous, &next, &opts.allowed_bad_ports)
            .map_err(|why| anyhow!("{why}: {}", without_path(&next)))?;
        url = next;
    }
}

/// Where `resp`, the answer to `url`, redirects to, without any `user:password@`. `None` when it
/// is no redirect or has no usable `Location`: then it is the answer.
fn redirect_target(resp: &reqwest::Response, url: &Url) -> Option<Url> {
    if !matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = resp.headers().get(header::LOCATION)?;
    let mut next = url
        .join(std::str::from_utf8(location.as_bytes()).ok()?)
        .ok()?;
    strip_credentials(&mut next);
    // The client cannot send a request to a URL that is no `Uri`, such as one that is too long.
    next.as_str().parse::<http::Uri>().ok()?;
    Some(next)
}

/// Take `user:password@` out of `url`.
fn strip_credentials(url: &mut Url) {
    // These fail only for a URL that cannot have credentials.
    let _ = url.set_username("");
    let _ = url.set_password(None);
}

/// The `Referer` of the request to `next`, which `url` redirected to: the fetcher's default
/// policy with `url` as the referrer. It has no credentials and no fragment.
fn referer(url: &Url, next: &Url) -> Option<HeaderValue> {
    let referer = referrer::determine(url, ReferrerPolicy::default(), next)?;
    referer.as_str().parse().ok()
}

/// What is sent of a `Referer` the caller set for a request to `base`: all of it but credentials
/// and a fragment, which the header must not have (RFC 9110 section 10.1.3). It may be relative.
/// `None` when it can have either and is no URL to take them out of.
fn clean_referer(value: &HeaderValue, base: &Url) -> Option<HeaderValue> {
    if !value.as_bytes().iter().any(|b| matches!(b, b'#' | b'@')) {
        return Some(value.clone());
    }
    let text = std::str::from_utf8(value.as_bytes()).ok()?;
    let mut url = Url::parse(text).or_else(|_| base.join(text)).ok()?;
    let given = url.clone();
    strip_credentials(&mut url);
    url.set_fragment(None);
    if url == given {
        return Some(value.clone());
    }
    url.as_str().parse().ok()
}

/// Fail for anything but a regular file: a FIFO or device has no end to read to.
fn require_regular_file(meta: &std::fs::Metadata) -> Result<()> {
    if meta.is_file() {
        Ok(())
    } else {
        anyhow::bail!("not a regular file")
    }
}

/// The body of the file at `url`, at most `max_body` bytes.
pub(super) async fn read_file(url: &Url, max_body: u64) -> Result<Bytes> {
    use tokio::io::AsyncReadExt as _;
    let path = url
        .to_file_path()
        .map_err(|_| anyhow!("invalid file URL: {}", without_path(url)))?;
    // Checked on the opened handle and read with a hard cap, so there is no window
    // between the check and the read.
    let file = tokio::fs::File::open(&path).await?;
    require_regular_file(&file.metadata().await?)?;
    let mut body = Vec::new();
    file.take(max_body.saturating_add(1))
        .read_to_end(&mut body)
        .await?;
    if body.len() as u64 > max_body {
        anyhow::bail!("file too large (exceeds {} bytes)", max_body);
    }
    Ok(Bytes::from(body))
}

/// The headers and body of `resp` as the caller gets them: a body in content codings decoded
/// by [`decode`](crate::net::decode), without the `Content-Encoding` and `Content-Length` that
/// described the coded bytes, the way the fetcher hands one on. A decoded body
/// ends in a timeout at `deadline`.
pub(super) fn decoded(
    resp: reqwest::Response,
    deadline: Option<tokio::time::Instant>,
) -> (
    HeaderMap,
    futures_util::stream::BoxStream<'static, std::result::Result<Bytes, NetError>>,
) {
    use futures_util::TryStreamExt;
    let mut headers = resp.headers().clone();
    let body = resp
        .bytes_stream()
        .map_err(|e| NetError::Transport(TransportError::from_client(&e)))
        .boxed();
    match crate::net::decode::codings(&headers).filter(|c| !c.is_empty()) {
        Some(codings) => {
            headers.remove(header::CONTENT_ENCODING);
            headers.remove(header::CONTENT_LENGTH);
            (headers, crate::net::decode::decode(body, codings, deadline))
        }
        None => (headers, body),
    }
}

pub(super) fn do_sync_fetch(url: Url, opts: SimpleOptions) -> Result<Response> {
    use std::io::Read as _;

    let max_body = opts.max_body;

    if url.scheme() == "file" {
        let path = url
            .to_file_path()
            .map_err(|_| anyhow!("invalid file URL: {}", without_path(&url)))?;
        // Blocking is fine: this runs on its own thread.
        let file = std::fs::File::open(&path)?;
        require_regular_file(&file.metadata()?)?;
        let mut body = Vec::new();
        file.take(max_body.saturating_add(1))
            .read_to_end(&mut body)?;
        if body.len() as u64 > max_body {
            anyhow::bail!("File too large (> {} bytes)", max_body);
        }
        return Ok(Response::from(body));
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow::anyhow!("tokio runtime: {e}"))?;

    rt.block_on(async move {
        refuse_bad_port(&url, &opts.allowed_bad_ports)?;
        let deadline = deadline(&opts);
        let resp = get(&url, &opts).await?;

        let status = resp.status().as_u16();
        let status_text = resp.status().canonical_reason().unwrap_or("").to_string();
        let version = match resp.version() {
            reqwest::Version::HTTP_10 => "HTTP/1.0",
            reqwest::Version::HTTP_11 => "HTTP/1.1",
            reqwest::Version::HTTP_2 => "HTTP/2",
            reqwest::Version::HTTP_3 => "HTTP/3",
            _ => "HTTP/1.1",
        }
        .to_string();

        let (response_headers, mut stream) = decoded(resp, deadline);
        if let Some(size) = content_length(&response_headers) {
            if size > max_body {
                anyhow::bail!("Response body exceeds maximum size of {} bytes", max_body);
            }
        }

        let headers: HashMap<String, String> = response_headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().cow_to_lowercase().into_owned(), v.to_string()))
            })
            .collect();

        let cookies: HashMap<String, String> = response_headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| {
                let s = v.to_str().ok()?;
                Cookie::parse(s.to_owned())
                    .ok()
                    .map(|c| (c.name().to_owned(), c.value().to_owned()))
            })
            .collect();

        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            body.extend_from_slice(&chunk);
            if body.len() as u64 > max_body {
                anyhow::bail!("Response body exceeds maximum size of {} bytes", max_body);
            }
        }

        Ok(Response {
            status,
            status_text,
            version,
            headers,
            cookies,
            body,
        })
    })
}
