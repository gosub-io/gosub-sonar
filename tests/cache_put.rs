//! `CacheOutcome::Stored` is reported for a response the cache stored, and only for that.
//! Requires `--features test-support`.

use gosub_sonar::net::test_support::RecordingObserver;
use gosub_sonar::{
    CacheEntry, CacheKey, CacheOutcome, FetchRequest, FetchResult, Fetcher, FetcherConfig,
    FetcherContext, HttpCache, InMemoryHttpCache, Initiator, NetObserver, RequestDestination,
    RequestId, RequestReference, ResourceKind, SharedBody,
};
use http::{HeaderMap, Method};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use url::Url;

struct Observed(Arc<RecordingObserver>);

impl FetcherContext for Observed {
    fn observer_for(
        &self,
        _: RequestReference,
        _: RequestId,
        _: ResourceKind,
        _: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        self.0.clone()
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
}

/// A fetcher on `cache`, stopped when the guard is dropped.
fn fetcher_on(
    cache: Arc<dyn HttpCache>,
) -> (
    Arc<Fetcher>,
    Arc<RecordingObserver>,
    tokio_util::sync::DropGuard,
) {
    let observer = Arc::new(RecordingObserver::new());
    let cfg = FetcherConfig {
        cache: Some(cache),
        ..FetcherConfig::default()
    };
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(Observed(observer.clone()))).unwrap());
    let shutdown = CancellationToken::new();
    tokio::spawn(fetcher.clone().run(shutdown.clone()));
    (fetcher, observer, shutdown.drop_guard())
}

/// A server that answers its nth request, from 0, with the status line and headers `heads[n]`,
/// and with the body `body` unless that is a `304` or the request a `HEAD`.
async fn server(heads: Vec<String>) -> Url {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let url = format!("http://{}/page", listener.local_addr().unwrap());
    tokio::spawn(async move {
        for answer in heads {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read_buf(&mut head).await.unwrap_or(0) == 0 {
                    break;
                }
            }
            let bodiless = head.starts_with(b"HEAD ") || answer.starts_with("304");
            let body = if bodiless { "" } else { "body" };
            let response = format!(
                "HTTP/1.1 {answer}\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{body}"
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    Url::parse(&url).unwrap()
}

/// Sends `req` and reads its body to the end.
async fn load(fetcher: &Fetcher, req: FetchRequest) {
    match fetcher.fetch(req).await {
        FetchResult::Buffered { .. } => {}
        FetchResult::Stream {
            peek_buf, shared, ..
        } => {
            let mut reader = SharedBody::combined_reader(peek_buf, shared);
            reader.read_to_end(&mut Vec::new()).await.unwrap();
        }
        other => panic!("expected a response, got {other:?}"),
    }
}

/// The cache charges an entry for more than its body, and for more than the fetch can see.
#[tokio::test]
async fn a_response_the_cache_refuses_is_not_reported_as_stored() {
    let long = "x".repeat(5000);
    let padded = format!("\r\nX-Pad: {long}");
    let roomy = (1024 * 1024, 4096);
    for (case, (total, per_entry), headers, query, kind, stored) in [
        ("fits", roomy, "", "", "", true),
        ("headers", roomy, padded.as_str(), "", "", false),
        ("key", roomy, "", long.as_str(), "", false),
        ("vary", roomy, "\r\nVary: x-kind", "", long.as_str(), false),
        ("evicted at once", (300, 4096), "", "", "", false),
    ] {
        for way in ["buffered", "streamed", "head", "redirect"] {
            let status = match way {
                "redirect" => "301 Moved Permanently\r\nLocation: /end",
                _ => "200 OK",
            };
            let mut url = server(vec![
                format!("{status}\r\nCache-Control: max-age=600{headers}"),
                "200 OK\r\nCache-Control: no-store".to_string(),
            ])
            .await;
            url.set_query(Some(query));
            let cache = Arc::new(InMemoryHttpCache::with_limits(total, per_entry));
            let (fetcher, observer, _guard) = fetcher_on(cache.clone());
            let method = match way {
                "head" => Method::HEAD,
                _ => Method::GET,
            };
            let mut sent = HeaderMap::new();
            sent.insert("x-kind", kind.parse().unwrap());
            let req = FetchRequest::builder(method, url)
                .with_headers(sent)
                .with_streaming(way == "streamed")
                .build();
            load(&fetcher, req).await;
            assert_eq!(cache.len(), usize::from(stored), "{case}, {way}");
            let expected = vec![CacheOutcome::Stored; usize::from(stored)];
            assert_eq!(observer.cache_outcomes(), expected, "{case}, {way}");
        }
    }
}

/// A `304` is reported as such whether or not the entry it updated still fits.
#[tokio::test]
async fn a_confirmed_response_is_reported_as_validated_only() {
    let padded = format!("\r\nX-Pad: {}", "x".repeat(5000));
    let fresh = |more: &str| format!("200 OK\r\nCache-Control: max-age=0\r\nETag: \"v1\"{more}");
    for (update, kept) in [("", 1), (padded.as_str(), 0)] {
        let url = server(vec![
            fresh(""),
            format!("304 Not Modified\r\nETag: \"v1\"{update}"),
            fresh(&padded),
        ])
        .await;
        let cache = Arc::new(InMemoryHttpCache::with_limits(1024 * 1024, 4096));
        let (fetcher, observer, _guard) = fetcher_on(cache.clone());
        let expected = [CacheOutcome::Stored, CacheOutcome::Validated];
        for (n, len) in [1, kept, 0].into_iter().enumerate() {
            load(
                &fetcher,
                FetchRequest::builder(Method::GET, url.clone()).build(),
            )
            .await;
            assert_eq!(cache.len(), len, "{kept}, request {n}");
            let expected = &expected[..(n + 1).min(2)];
            assert_eq!(observer.cache_outcomes(), expected, "{kept}, request {n}");
        }
    }
}

/// A cache of the host's own that keeps nothing: `answer` is what it says of an entry.
struct HostCache {
    answer: bool,
    puts: AtomicUsize,
}

impl HttpCache for HostCache {
    fn get(&self, _: &CacheKey) -> Vec<Arc<CacheEntry>> {
        Vec::new()
    }
    fn put(&self, _: CacheKey, _: Arc<CacheEntry>) -> bool {
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.answer
    }
    fn invalidate(&self, _: &CacheKey) {}
    fn clear(&self) {}
    fn max_history_page_bytes(&self) -> usize {
        4096
    }
}

/// What the host's cache answers decides. A page over its limit for pages to go back to is not
/// handed to it, also when the body alone would fit.
#[tokio::test]
async fn a_cache_of_the_hosts_own_says_what_it_stored() {
    let padded = format!("\r\nX-Pad: {}", "x".repeat(5000));
    for answer in [true, false] {
        for (case, headers, puts) in [
            ("fresh", "\r\nCache-Control: max-age=600", 1),
            ("page", "", 1),
            ("large page", padded.as_str(), 0),
        ] {
            let url = server(vec![format!("200 OK{headers}")]).await;
            let cache = Arc::new(HostCache {
                answer,
                puts: AtomicUsize::new(0),
            });
            let (fetcher, observer, _guard) = fetcher_on(cache.clone());
            let req = FetchRequest::builder(Method::GET, url)
                .with_destination(RequestDestination::Document)
                .build();
            load(&fetcher, req).await;
            assert_eq!(cache.puts.load(Ordering::SeqCst), puts, "{case}, {answer}");
            let reported = if answer { puts } else { 0 };
            let expected = vec![CacheOutcome::Stored; reported];
            assert_eq!(observer.cache_outcomes(), expected, "{case}, {answer}");
        }
    }
}
