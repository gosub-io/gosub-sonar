//! What the HTTP cache and the CORS preflight cache of a [`Fetcher`] keep apart, seen from what
//! reaches a server: by network partition, by cookie jar, and by credentials.

use gosub_sonar::net::dns::{DnsResolver, Resolving};
use gosub_sonar::net::fetcher_context::FetcherContext;
use gosub_sonar::{
    CacheEntry, CacheKey, CacheMode, CookieHop, FetchRequest, FetchRequestBuilder, FetchResult,
    Fetcher, FetcherConfig, HttpCache, InMemoryHttpCache, Initiator, NetObserver, NullEmitter,
    ProxyConfig, RequestCredentials, RequestDestination, RequestId, RequestMode, RequestReference,
    ResourceKind,
};
use http::Method;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use url::Url;
use RequestCredentials::{Include, Omit};

/// A server that logs the method and path of each request.
struct Server {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    release: watch::Sender<bool>,
}

/// The status line and headers for a request, given whether it is conditional and how many of the
/// same method and path came before it.
///
/// `/hold` and the third and later `/swr` wait for [`Server::release`].
fn answer(method: &str, path: &str, conditional: bool, before: usize) -> String {
    let fresh = "Cache-Control: max-age=600\r\nETag: \"1\"\r\n";
    let cors = "Access-Control-Allow-Origin: http://page.test\r\n\
                Access-Control-Allow-Credentials: true\r\n";
    match (method, path) {
        ("OPTIONS", _) => format!(
            "204 No Content\r\n{cors}Access-Control-Allow-Methods: PUT\r\n\
             Access-Control-Max-Age: 600\r\n"
        ),
        // Without CORS headers the third one fails.
        ("PUT", "/fails-third") if before == 2 => "200 OK\r\n".into(),
        ("PUT", _) => format!("200 OK\r\n{cors}"),
        ("POST", _) => "200 OK\r\n".into(),
        ("GET", "/page") if before == 0 => "200 OK\r\n".into(),
        ("GET", "/page") => "200 OK\r\nCache-Control: no-store\r\n".into(),
        ("HEAD", _) => "200 OK\r\nETag: \"2\"\r\n".into(),
        (_, "/new-vary") if conditional => {
            "304 Not Modified\r\nETag: \"1\"\r\nVary: X-Other\r\n".into()
        }
        (_, "/other-version") if conditional => "304 Not Modified\r\nETag: \"2\"\r\n".into(),
        // Together these are more than an update may bring an entry to.
        (_, "/outgrown") if conditional => {
            format!("304 Not Modified\r\nETag: \"1\"\r\n{}", large("new"))
        }
        (_, "/outgrown") => format!("200 OK\r\n{fresh}{}", large("old")),
        (_, "/gone") if conditional => "404 Not Found\r\n".into(),
        (_, "/refused-vary") if conditional => format!("200 OK\r\n{fresh}Vary: *\r\n"),
        (_, "/swr") => "200 OK\r\nCache-Control: max-age=0, stale-while-revalidate=600\r\n".into(),
        (_, path) => match path.strip_prefix("/to?") {
            Some(to) => format!("301 Moved Permanently\r\nLocation: {to}\r\n{fresh}"),
            None => format!("200 OK\r\n{fresh}"),
        },
    }
}

/// 300 KiB of headers.
fn large(name: &str) -> String {
    let value = "x".repeat(60 * 1024);
    (0..5)
        .map(|i| format!("X-{name}-{i}: {value}\r\n"))
        .collect()
}

impl Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let release = watch::channel(false).0;
        let (log, held) = (seen.clone(), release.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (log, held) = (log.clone(), held.clone());
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(byte) = stream.read_u8().await else {
                            return;
                        };
                        head.push(byte);
                    }
                    let head = String::from_utf8(head).unwrap();
                    let mut line = head.split(' ');
                    let (method, path) = (line.next().unwrap(), line.next().unwrap());
                    let request = format!("{method} {path}");
                    let before = {
                        let mut log = log.lock().unwrap();
                        log.push(request.clone());
                        log.iter().filter(|r| **r == request).count() - 1
                    };
                    if path == "/hold" || (path == "/swr" && before >= 2) {
                        let _ = held.subscribe().wait_for(|r| *r).await;
                    }
                    let conditional = head.to_lowercase().contains("if-none-match");
                    let answer = answer(method, path, conditional, before);
                    let body = if answer.starts_with("20") && method == "GET" {
                        "Content-Length: 2\r\nConnection: close\r\n\r\nok"
                    } else {
                        "Content-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = stream
                        .write_all(format!("HTTP/1.1 {answer}{body}").as_bytes())
                        .await;
                });
            }
        });
        Self {
            addr,
            seen,
            release,
        }
    }

    fn url(&self, host: &str, path: &str) -> Url {
        Url::parse(&format!("http://{host}:{}{path}", self.addr.port())).unwrap()
    }

    /// How many times `request` came in, a method and a path.
    fn count(&self, request: &str) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.iter().filter(|r| *r == request).count()
    }

    async fn arrived(&self, request: &str, n: usize) {
        for _ in 0..500 {
            if self.count(request) >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{request} did not arrive {n} times");
    }
}

/// Every name is this machine.
struct Loopback;

impl DnsResolver for Loopback {
    fn resolve(&self, _: &str) -> Resolving {
        Box::pin(async { Ok(vec![SocketAddr::from(([127, 0, 0, 1], 0))]) })
    }
}

/// A page with a jar and a network partition.
#[derive(Clone, Copy, Debug)]
struct Page {
    jar: &'static str,
    partition: &'static str,
}

const fn page(jar: &'static str, partition: &'static str) -> Page {
    Page { jar, partition }
}

/// A browser with a page per tagged reference, and navigations as background ones.
#[derive(Default)]
struct Browser {
    pages: Mutex<Vec<Page>>,
}

impl Browser {
    fn page(&self, reference: RequestReference) -> Option<Page> {
        match reference {
            RequestReference::Tagged(n) => Some(self.pages.lock().unwrap()[n as usize]),
            RequestReference::Background(_) => None,
        }
    }
}

impl FetcherContext for Browser {
    fn observer_for(
        &self,
        _: RequestReference,
        _: RequestId,
        _: ResourceKind,
        _: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        Arc::new(NullEmitter)
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
    fn cookie_jar_key(&self, reference: RequestReference) -> String {
        self.page(reference).map_or("", |page| page.jar).to_string()
    }
    fn network_partition(&self, reference: RequestReference, hop: &CookieHop<'_>) -> String {
        match self.page(reference) {
            Some(page) => page.partition.to_string(),
            None => hop.url.host_str().unwrap().to_string(),
        }
    }
}

struct Client {
    browser: Arc<Browser>,
    fetcher: Arc<Fetcher>,
    shutdown: CancellationToken,
}

impl Client {
    fn new() -> Self {
        Self::with_cache(Arc::new(InMemoryHttpCache::new()))
    }

    fn with_cache(cache: Arc<dyn HttpCache>) -> Self {
        let config = FetcherConfig {
            dns_resolver: Some(Arc::new(Loopback)),
            proxy: ProxyConfig::Disabled,
            cache: Some(cache),
            ..Default::default()
        };
        let browser = Arc::new(Browser::default());
        let fetcher = Arc::new(Fetcher::new(config, browser.clone()).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        Self {
            browser,
            fetcher,
            shutdown,
        }
    }

    /// `request` made by `page`.
    fn by(&self, page: Page, request: FetchRequestBuilder) -> FetchRequestBuilder {
        let mut pages = self.browser.pages.lock().unwrap();
        pages.push(page);
        request.with_reference(RequestReference::Tagged(pages.len() as u64 - 1))
    }

    async fn result(&self, request: FetchRequestBuilder) -> FetchResult {
        tokio::time::timeout(Duration::from_secs(20), self.fetcher.fetch(request.build()))
            .await
            .expect("no answer")
    }

    /// Whether the answer to `request` came from the cache.
    async fn cached(&self, request: FetchRequestBuilder) -> bool {
        match self.result(request).await {
            FetchResult::Buffered { meta, .. } => meta.from_cache,
            other => panic!("expected a response, got {other:?}"),
        }
    }

    /// The same for a `GET` of `url` by `page`.
    async fn hit(&self, page: Page, url: &Url, credentials: RequestCredentials) -> bool {
        self.cached(self.by(page, get(url).with_credentials(credentials)))
            .await
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn get(url: &Url) -> FetchRequestBuilder {
    FetchRequest::builder(Method::GET, url.clone())
}

/// A top-level navigation, in the partition of its host.
fn navigate(url: &Url, mode: CacheMode) -> FetchRequestBuilder {
    get(url)
        .with_reference(RequestReference::Background(1))
        .with_destination(RequestDestination::Document)
        .with_mode(RequestMode::Navigate)
        .with_cache_mode(mode)
}

/// A request that needs a preflight.
fn put(url: &Url, credentials: RequestCredentials) -> FetchRequestBuilder {
    FetchRequest::builder(Method::PUT, url.clone())
        .with_origin(Url::parse("http://page.test").unwrap().origin())
        .with_mode(RequestMode::Cors)
        .with_credentials(credentials)
}

/// A second page gets the first one's response only in the same network partition, and with
/// credentials only from the same jar. In one partition that is what it was without partitions.
#[tokio::test]
async fn a_cached_response_stays_in_its_network_partition() {
    for (first, second, omit, include) in [
        (page("jar", ""), page("jar", ""), true, true),
        (page("jar", ""), page("other", ""), true, false),
        (page("jar", "a"), page("jar", "a"), true, true),
        (page("jar", "a"), page("other", "a"), true, false),
        (page("jar", "a"), page("jar", "b"), false, false),
        (page("jar", "a"), page("jar", ""), false, false),
        // What one is called cannot stand in for the other.
        (page("a", "b"), page("b", "a"), false, false),
        (page("ab", ""), page("a", "b"), false, false),
    ] {
        for (credentials, expected) in [(Omit, omit), (Include, include)] {
            let server = Server::start().await;
            let client = Client::new();
            let url = server.url("a.test", "/x");
            assert!(!client.hit(first, &url, credentials).await);
            assert_eq!(
                client.hit(second, &url, credentials).await,
                expected,
                "{first:?} then {second:?}, {credentials:?}"
            );
            for page in [first, second] {
                assert!(client.hit(page, &url, credentials).await, "{page:?}");
            }
            assert_eq!(server.count("GET /x"), 2 - usize::from(expected));
        }
    }
}

/// Each hop is stored in the partition it has: that of a navigation changes with the redirect,
/// that of a page's request does not.
#[tokio::test]
async fn a_redirect_chain_is_cached_in_the_partition_of_each_hop() {
    let server = Server::start().await;
    let client = Client::new();
    let to_b = server.url("a.test", &format!("/to?{}", server.url("b.test", "/x")));
    let redirect = format!("GET {}", &to_b[url::Position::BeforePath..]);
    let navigate = |url| get(url).with_reference(RequestReference::Background(1));
    let counts = || (server.count(&redirect), server.count("GET /x"));

    client.cached(navigate(&to_b)).await;
    assert_eq!(counts(), (1, 1));
    // A page at b.test has what the navigation got there.
    let at_b = page("", "b.test");
    assert!(client.hit(at_b, &server.url("b.test", "/x"), Include).await);
    // One at a.test has the redirect, but not what b.test sent.
    let at_a = page("", "a.test");
    assert!(!client.hit(at_a, &to_b, Include).await);
    assert_eq!(counts(), (1, 2));
    assert!(client.cached(navigate(&to_b)).await);
    assert!(client.hit(at_a, &to_b, Include).await);
    assert_eq!(counts(), (1, 2));
}

/// Two requests that share a fetch store it once, in the partition they share.
#[tokio::test]
async fn a_shared_fetch_is_cached_in_its_partition() {
    let server = Server::start().await;
    let client = Client::new();
    let url = server.url("a.test", "/hold");
    let release = async {
        server.arrived("GET /hold", 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        server.release.send_replace(true);
    };
    let (jar, other) = (page("jar", "a"), page("other", "a"));
    tokio::join!(
        client.hit(jar, &url, Omit),
        client.hit(other, &url, Omit),
        release
    );
    assert_eq!(server.count("GET /hold"), 1);
    assert!(client.hit(jar, &url, Omit).await);
    assert!(!client.hit(page("jar", "b"), &url, Omit).await);
}

/// A stale response is refreshed once at a time, in each partition for itself.
#[tokio::test]
async fn each_partition_refreshes_its_own_stale_response() {
    let server = Server::start().await;
    let client = Client::new();
    let url = server.url("a.test", "/swr");
    let (a, b) = (page("jar", "a"), page("jar", "b"));
    let request = |page| client.by(page, get(&url).with_origin(url.origin()));
    for page in [a, b] {
        assert!(!client.cached(request(page)).await);
    }
    // The refreshes wait at the server, so the second round finds them under way.
    for page in [a, b, a, b] {
        assert!(client.cached(request(page)).await);
    }
    server.arrived("GET /swr", 4).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.count("GET /swr"), 4);
    server.release.send_replace(true);
}

/// What makes a stored response wrong drops it for every jar of the network partition. A page in
/// another one cannot notice.
#[tokio::test]
async fn an_invalidation_stays_in_its_network_partition() {
    let cases = [
        ("/post", Method::POST, CacheMode::Default),
        ("/head", Method::HEAD, CacheMode::Default),
        ("/new-vary", Method::GET, CacheMode::NoCache),
        ("/other-version", Method::GET, CacheMode::NoCache),
        ("/outgrown", Method::GET, CacheMode::NoCache),
        ("/refused-vary", Method::GET, CacheMode::NoCache),
    ];
    let a = page("jar", "a");
    let others = [page("jar", "b"), page("other", "b"), page("jar", "")];
    let same = page("other", "a");
    for (path, method, mode) in cases {
        let server = Server::start().await;
        let client = Client::new();
        let url = server.url("a.test", path);
        for page in others.into_iter().chain([same, a]) {
            assert!(!client.hit(page, &url, Include).await, "{path}: {page:?}");
            assert!(client.hit(page, &url, Include).await, "{path}: {page:?}");
        }
        let request = FetchRequest::builder(method, url.clone()).with_cache_mode(mode);
        client.cached(client.by(a, request)).await;
        assert!(!client.hit(same, &url, Include).await, "{path}");
        for page in others {
            assert!(client.hit(page, &url, Include).await, "{path}: {page:?}");
        }
    }
}

/// A `HEAD` is compared with the response its own partition has.
#[tokio::test]
async fn a_head_drops_nothing_when_its_partition_has_no_response() {
    let server = Server::start().await;
    let client = Client::new();
    let url = server.url("a.test", "/x");
    let (a, b) = (page("jar", "a"), page("jar", "b"));
    client.hit(a, &url, Omit).await;
    let head = || FetchRequest::builder(Method::HEAD, url.clone()).with_credentials(Omit);
    client.cached(client.by(b, head())).await;
    assert!(client.hit(a, &url, Omit).await);
    client.cached(client.by(a, head())).await;
    assert!(!client.hit(a, &url, Omit).await);
}

/// A cache of the host's own, which looks at the keys it gets.
#[derive(Default)]
struct HostCache {
    inner: InMemoryHttpCache,
    stored: Mutex<Vec<(String, String)>>,
}

impl HttpCache for HostCache {
    fn get(&self, key: &CacheKey) -> Vec<Arc<CacheEntry>> {
        self.inner.get(key)
    }
    fn put(&self, key: CacheKey, entry: Arc<CacheEntry>) -> bool {
        let names = (key.partition.clone(), key.network_partition.clone());
        self.stored.lock().unwrap().push(names);
        self.inner.put(key, entry)
    }
    fn invalidate(&self, key: &CacheKey) {
        self.inner.invalidate(key);
    }
    fn clear(&self) {
        self.inner.clear();
    }
}

#[tokio::test]
async fn a_cache_of_the_host_gets_the_jar_and_the_network_partition() {
    let server = Server::start().await;
    let cache = Arc::new(HostCache::default());
    let client = Client::with_cache(cache.clone());
    let url = server.url("a.test", "/x");
    for (page, credentials) in [
        (page("jar", "site"), Include),
        (page("jar", "site"), Omit),
        (page("jar", ""), Omit),
    ] {
        client.hit(page, &url, credentials).await;
    }
    let stored = cache.stored.lock().unwrap();
    let stored: Vec<_> = stored.iter().map(|(a, b)| (&a[..], &b[..])).collect();
    assert_eq!(stored, [("jar", "site"), ("", "site"), ("", "")]);
}

/// The second page asks the server itself unless it has both the first one's jar and its network
/// partition, with credentials or without.
#[tokio::test]
async fn a_preflight_grant_stays_in_its_network_partition() {
    for (second, preflights) in [
        (page("jar", "a"), 1),
        (page("jar", "b"), 2),
        (page("jar", ""), 2),
        (page("other", "a"), 2),
    ] {
        for credentials in [Omit, Include] {
            let server = Server::start().await;
            let client = Client::new();
            let url = server.url("a.test", "/x");
            for page in [page("jar", "a"), second, second] {
                client.cached(client.by(page, put(&url, credentials))).await;
            }
            assert_eq!(
                server.count("OPTIONS /x"),
                preflights,
                "{second:?}, {credentials:?}"
            );
        }
    }
}

/// A request that fails drops the grant it relied on, and not that of another partition.
#[tokio::test]
async fn a_failed_request_drops_the_grant_of_its_partition() {
    let server = Server::start().await;
    let client = Client::new();
    let url = server.url("a.test", "/fails-third");
    let (a, b) = (page("jar", "a"), page("jar", "b"));
    for (page, fails, preflights) in [
        (a, false, 1),
        (b, false, 2),
        (a, true, 2),
        (b, false, 2),
        (a, false, 3),
    ] {
        let result = client.result(client.by(page, put(&url, Omit))).await;
        assert_eq!(result.is_error(), fails, "{result:?}");
        assert_eq!(server.count("OPTIONS /fails-third"), preflights, "{page:?}");
    }
}

/// As for a long jar key: the server is asked every time. The response cache has no such limit,
/// it charges the name to its budget.
#[tokio::test]
async fn a_grant_in_a_partition_with_a_long_name_is_not_cached() {
    for (len, preflights) in [(8 * 1024, 1), (8 * 1024 + 1, 2)] {
        let server = Server::start().await;
        let client = Client::new();
        let url = server.url("a.test", "/x");
        let long = page("jar", "n".repeat(len).leak());
        for _ in 0..2 {
            client.cached(client.by(long, put(&url, Omit))).await;
        }
        assert_eq!(server.count("OPTIONS /x"), preflights, "{len}");
        client.hit(long, &url, Omit).await;
        assert!(client.hit(long, &url, Omit).await, "{len}");
    }
}

/// The page kept for going back goes when a navigation gets a newer one.
#[tokio::test]
async fn a_newer_page_drops_the_one_kept_in_its_partition() {
    let server = Server::start().await;
    let client = Client::new();
    let url = server.url("a.test", "/page");
    assert!(!client.cached(navigate(&url, CacheMode::Default)).await);
    let elsewhere = get(&url).with_cache_mode(CacheMode::ForceCache);
    let elsewhere = client.by(page("", "b.test"), elsewhere);
    assert!(!client.cached(elsewhere).await);
    assert!(client.cached(navigate(&url, CacheMode::ForceCache)).await);
    assert!(!client.cached(navigate(&url, CacheMode::Default)).await);
    assert!(!client.cached(navigate(&url, CacheMode::ForceCache)).await);
}

/// As for any stored response, a write drops the page kept for going back in its own partition.
#[tokio::test]
async fn a_write_drops_the_kept_page_of_its_partition() {
    for (partition, stays) in [("a.test", false), ("b.test", true)] {
        let server = Server::start().await;
        let client = Client::new();
        let url = server.url("a.test", "/page");
        assert!(!client.cached(navigate(&url, CacheMode::Default)).await);
        let post = FetchRequest::builder(Method::POST, url.clone());
        client.cached(client.by(page("jar", partition), post)).await;
        let kept = client.cached(navigate(&url, CacheMode::ForceCache)).await;
        assert_eq!(kept, stays, "{partition}");
    }
}

/// An answer that is not stored drops the older one for every jar of its network partition, and
/// leaves those of another.
#[tokio::test]
async fn an_unstored_answer_drops_in_its_network_partition() {
    let server = Server::start().await;
    let client = Client::new();
    let url = server.url("a.test", "/gone");
    let pages = [page("a", "one"), page("b", "one"), page("a", "two")];
    for page in pages {
        assert!(!client.hit(page, &url, Include).await, "{page:?}");
    }
    let reload = client.by(pages[0], get(&url).with_cache_mode(CacheMode::NoCache));
    client.result(reload).await;
    assert!(client.hit(pages[2], &url, Include).await);
    assert!(!client.hit(pages[1], &url, Include).await);
}
