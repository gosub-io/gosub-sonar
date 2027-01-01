//! `Fetcher::reload_proxy_settings` with the process environment. A test binary of its own, and
//! each test holds [`Env`], so that nothing else runs while the variables are set.

use gosub_sonar::net::fetcher_context::{CookieHop, FetcherContext};
use gosub_sonar::{
    AuthChallenge, ConnectionPeer, Credentials, FetchRequest, FetchRequestBuilder, FetchResult,
    FetchResultMeta, Fetcher, FetcherConfig, Initiator, NetError, NetEvent, NetObserver,
    ProxyConfig, ProxyRule, RequestChange, RequestCredentials, RequestId, RequestMode,
    RequestReference, ResourceKind, RetryPolicy, SharedBody,
};
use http::{header, HeaderMap, Method};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use url::Url;

/// The process environment without proxies, for one test at a time.
struct Env {
    _held: tokio::sync::MutexGuard<'static, ()>,
}

impl Env {
    // `REQUEST_METHOD` too: with it set, as under CGI, the uppercase `HTTP_PROXY` is not read.
    const VARS: [&'static str; 9] = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "REQUEST_METHOD",
    ];

    async fn new() -> Self {
        static ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let env = Self {
            _held: ENV.lock().await,
        };
        env.direct();
        env
    }

    /// Leaves only `vars` set.
    fn set(&self, vars: &[(&str, &str)]) {
        for name in Self::VARS {
            std::env::remove_var(name);
        }
        for (name, value) in vars {
            std::env::set_var(name, value);
        }
    }

    /// `NO_PROXY` keeps a proxy set in the operating system (macOS, Windows) out of it.
    fn direct(&self) {
        self.set(&[("NO_PROXY", "127.0.0.1")]);
    }

    fn proxy(&self, url: &str) {
        self.set(&[("HTTP_PROXY", url)]);
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.set(&[]);
    }
}

/// A request as a server got it.
#[derive(Debug, Clone)]
struct Seen {
    /// The connection it came in on, counted from 1.
    connection: usize,
    method: Method,
    path: String,
    headers: HeaderMap,
}

struct State {
    seen: Mutex<Vec<Seen>>,
    accepted: AtomicUsize,
    closed: AtomicUsize,
    release: watch::Sender<bool>,
    /// The only `Proxy-Authorization` it takes, when it wants one.
    wants: Option<&'static str>,
}

/// A server that keeps its connections open. It answers as an origin server or as an HTTP proxy
/// that fetches nothing itself.
struct Server {
    addr: SocketAddr,
    state: Arc<State>,
}

impl Server {
    async fn start() -> Self {
        Self::wanting(None).await
    }

    /// A proxy that answers `407` without the `Proxy-Authorization` in `wants`.
    async fn wanting(wants: Option<&'static str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(State {
            seen: Mutex::default(),
            accepted: AtomicUsize::new(0),
            closed: AtomicUsize::new(0),
            release: watch::channel(false).0,
            wants,
        });
        let shared = state.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let id = shared.accepted.fetch_add(1, Ordering::SeqCst) + 1;
                let state = shared.clone();
                tokio::spawn(async move {
                    let _ = serve(stream, id, &state).await;
                    state.closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Self { addr, state }
    }

    fn url(&self, path: &str) -> Url {
        Url::parse(&format!("http://{}{path}", self.addr)).unwrap()
    }

    /// Its URL as a proxy, with credentials.
    fn proxy_url(&self, credentials: &str) -> String {
        format!("http://{credentials}@{}", self.addr)
    }

    fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    fn paths(&self) -> Vec<String> {
        self.seen().into_iter().map(|seen| seen.path).collect()
    }

    fn connections(&self) -> Vec<usize> {
        self.seen().iter().map(|seen| seen.connection).collect()
    }

    /// The `Proxy-Authorization` of each request.
    fn credentials(&self) -> Vec<Option<String>> {
        let credentials = |seen: Seen| proxy_authorization(&seen.headers);
        self.seen().into_iter().map(credentials).collect()
    }

    async fn arrived(&self, n: usize) {
        eventually(|| self.seen().len() >= n, "requests did not arrive").await;
    }

    /// Lets the server go on with the `/hold` requests.
    fn release(&self) {
        self.state.release.send_replace(true);
    }
}

fn proxy_authorization(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::PROXY_AUTHORIZATION)?;
    Some(value.to_str().unwrap().to_string())
}

async fn eventually(done: impl Fn() -> bool, what: &str) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what}");
}

/// Answers the requests of one connection. A path that starts with `/hold` waits for
/// [`Server::release`]; what follows says how it is answered.
async fn serve(mut stream: TcpStream, id: usize, state: &State) -> std::io::Result<()> {
    loop {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await?);
        }
        let head = String::from_utf8(head).unwrap();
        let mut lines = head.lines();
        let mut request = lines.next().unwrap().split(' ');
        let method: Method = request.next().unwrap().parse().unwrap();
        // A proxy gets the whole URL.
        let target = request.next().unwrap();
        let path = match Url::parse(target) {
            Ok(url) if url.has_host() => url[url::Position::BeforePath..].to_string(),
            _ => target.to_string(),
        };
        let mut headers = HeaderMap::new();
        for (name, value) in lines.filter_map(|line| line.split_once(": ")) {
            let name: http::HeaderName = name.parse().unwrap();
            headers.append(name, value.parse().unwrap());
        }
        let authorized =
            state.wants.is_none() || proxy_authorization(&headers).as_deref() == state.wants;
        state.seen.lock().unwrap().push(Seen {
            connection: id,
            method: method.clone(),
            path: path.clone(),
            headers,
        });

        let mut answer = "200 OK\r\ncache-control: no-store".to_string();
        if !authorized {
            answer = "407 x\r\nproxy-authenticate: Basic realm=\"p\"".into();
        } else if method == Method::CONNECT {
            answer = "502 x".into();
        } else if method != Method::OPTIONS {
            let what = match path.strip_prefix("/hold") {
                Some(what) => {
                    if what == "-body" {
                        let half = "HTTP/1.1 200 OK\r\ncontent-length: 20000\r\n\r\n".to_string()
                            + &"a".repeat(10_000);
                        stream.write_all(half.as_bytes()).await?;
                    }
                    let _ = state.release.subscribe().wait_for(|r| *r).await;
                    what
                }
                None => path.as_str(),
            };
            if what == "-body" {
                stream.write_all("b".repeat(10_000).as_bytes()).await?;
                continue;
            } else if what == "-503" {
                answer = "503 x".into();
            } else if what == "/swr" {
                answer = "200 OK\r\ncache-control: max-age=0, stale-while-revalidate=600".into();
            } else if let Some(to) = what.strip_prefix("/to?") {
                answer = format!("302 x\r\nlocation: {to}");
            }
        }
        let response = format!(
            "HTTP/1.1 {answer}\r\naccess-control-allow-origin: https://page.test\r\n\
             access-control-allow-methods: PUT\r\ncontent-length: 2\r\n\r\nok"
        );
        stream.write_all(response.as_bytes()).await?;
    }
}

/// What is reported of the requests, and who answers a proxy's challenge.
#[derive(Default)]
struct Browser {
    peers: Mutex<Vec<ConnectionPeer>>,
    /// The `Proxy-Authorization` each request was reported with.
    credentials: Mutex<Vec<Option<String>>>,
    removed: Mutex<Vec<http::HeaderName>>,
    accepted: AtomicUsize,
    on_challenge: OnceLock<Box<dyn Fn() + Send + Sync>>,
    on_preflight_done: OnceLock<Box<dyn Fn() + Send + Sync>>,
    this: OnceLock<Weak<Browser>>,
}

struct Report(Arc<Browser>);

impl NetObserver for Report {
    fn on_event(&self, event: NetEvent) {
        match event {
            NetEvent::ResponseConnection { peer, .. } => self.0.peers.lock().unwrap().push(peer),
            NetEvent::RequestSent { headers, .. } | NetEvent::CorsPreflightSent { headers, .. } => {
                let sent = proxy_authorization(&headers);
                self.0.credentials.lock().unwrap().push(sent);
            }
            NetEvent::Accepted { .. } => {
                self.0.accepted.fetch_add(1, Ordering::SeqCst);
            }
            NetEvent::RequestModified {
                change: RequestChange::HeadersRemoved { headers },
                ..
            } => self.0.removed.lock().unwrap().extend(headers),
            NetEvent::CorsPreflightDone { .. } => {
                if let Some(run) = self.0.on_preflight_done.get() {
                    run();
                }
            }
            _ => {}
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
        Arc::new(Report(self.this.get().unwrap().upgrade().unwrap()))
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
    fn network_partition(&self, _: RequestReference, hop: &CookieHop<'_>) -> String {
        hop.url.query().unwrap_or_default().to_string()
    }
    fn on_auth_challenge(&self, _: &AuthChallenge) -> Option<Credentials> {
        self.on_challenge.get()?();
        Some(Credentials::basic("typed", "in"))
    }
}

struct Client {
    browser: Arc<Browser>,
    fetcher: Arc<Fetcher>,
    shutdown: CancellationToken,
}

impl Client {
    /// Goes by the environment as it is now.
    fn new() -> Self {
        Self::with(FetcherConfig::default())
    }

    fn with(config: FetcherConfig) -> Self {
        let browser = Arc::new(Browser::default());
        let _ = browser.this.set(Arc::downgrade(&browser));
        let fetcher = Arc::new(Fetcher::new(config, browser.clone()).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        Self {
            browser,
            fetcher,
            shutdown,
        }
    }

    fn reload(&self) {
        self.fetcher.reload_proxy_settings().unwrap();
    }

    /// Sets `HTTP_PROXY` to `proxy`, or no proxy at all, and reloads.
    fn switch(&self, proxy: Option<String>) -> impl Fn() + Send + Sync + 'static {
        let fetcher = Arc::downgrade(&self.fetcher);
        move || {
            match proxy {
                Some(ref url) => {
                    std::env::remove_var("NO_PROXY");
                    std::env::set_var("HTTP_PROXY", url);
                }
                None => {
                    std::env::remove_var("HTTP_PROXY");
                    std::env::set_var("NO_PROXY", "127.0.0.1");
                }
            }
            fetcher.upgrade().unwrap().reload_proxy_settings().unwrap();
        }
    }

    async fn send(&self, request: FetchRequestBuilder) -> FetchResultMeta {
        finished(self.start(request)).await
    }

    /// Sends `request` while the test goes on.
    fn start(&self, request: FetchRequestBuilder) -> tokio::task::JoinHandle<FetchResult> {
        let (fetcher, request) = (self.fetcher.clone(), request.build());
        tokio::spawn(async move { fetcher.fetch(request).await })
    }

    fn peers(&self) -> Vec<ConnectionPeer> {
        self.browser.peers.lock().unwrap().clone()
    }

    /// The `Proxy-Authorization` each request was reported with.
    fn reported(&self) -> Vec<Option<String>> {
        self.browser.credentials.lock().unwrap().clone()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn finished(request: tokio::task::JoinHandle<FetchResult>) -> FetchResultMeta {
    match tokio::time::timeout(Duration::from_secs(20), request).await {
        Ok(Ok(FetchResult::Buffered { meta, .. })) => meta,
        other => panic!("expected a response, got {other:?}"),
    }
}

fn get(url: Url) -> FetchRequestBuilder {
    FetchRequest::builder(Method::GET, url)
}

fn direct(server: &Server) -> ConnectionPeer {
    ConnectionPeer::Origin(server.addr)
}

fn through(proxy: &Server) -> ConnectionPeer {
    ConnectionPeer::Proxy(proxy.addr)
}

// `alice:pw`, `bob:pw` and `typed:in`.
const ALICE: &str = "Basic YWxpY2U6cHc=";
const BOB: &str = "Basic Ym9iOnB3";
const TYPED: &str = "Basic dHlwZWQ6aW4=";

fn some(credentials: &str) -> Option<String> {
    Some(credentials.to_string())
}

#[tokio::test]
async fn a_request_goes_by_the_settings_read_last() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    let client = Client::new();

    env.proxy(&proxy.proxy_url("alice:pw"));
    let meta = client.send(get(origin.url("/not-reloaded"))).await;
    assert_eq!(meta.peer_addr, Some(origin.addr));

    client.reload();
    let meta = client.send(get(origin.url("/proxied"))).await;
    assert_eq!(meta.peer_addr, None);

    // Bypassed by `NO_PROXY`, and then no proxy at all: its credentials stay with it.
    env.set(&[
        ("HTTP_PROXY", &proxy.proxy_url("alice:pw")),
        ("NO_PROXY", "127.0.0.1"),
    ]);
    client.reload();
    client.send(get(origin.url("/bypassed"))).await;
    env.direct();
    client.reload();
    let meta = client.send(get(origin.url("/direct"))).await;
    assert_eq!(meta.peer_addr, Some(origin.addr));

    assert_eq!(origin.paths(), ["/not-reloaded", "/bypassed", "/direct"]);
    assert_eq!(origin.credentials(), [None, None, None]);
    assert_eq!(proxy.paths(), ["/proxied"]);
    assert_eq!(proxy.credentials(), [some(ALICE)]);
    assert_eq!(client.reported(), [None, some(ALICE), None, None]);
    let peers = [
        direct(&origin),
        through(&proxy),
        direct(&origin),
        direct(&origin),
    ];
    assert_eq!(client.peers(), peers);
}

/// Each network partition has a client for requests with credentials and one for those without.
#[tokio::test]
async fn every_partition_goes_by_the_settings_read_last() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    let client = Client::new();
    let send_all = || async {
        for path in ["/?a", "/?b", "/?a", "/?b"] {
            for credentials in [RequestCredentials::Include, RequestCredentials::Omit] {
                client
                    .send(get(origin.url(path)).with_credentials(credentials))
                    .await;
            }
        }
    };
    send_all().await;
    assert_eq!(origin.connections(), [1, 2, 3, 4, 1, 2, 3, 4]);

    env.proxy(&proxy.proxy_url("alice:pw"));
    client.reload();
    let closed = || origin.state.closed.load(Ordering::SeqCst) == 4;
    eventually(closed, "the old route's connections were not closed").await;
    send_all().await;
    assert_eq!(proxy.connections(), [1, 2, 3, 4, 1, 2, 3, 4]);
    assert_eq!(client.peers()[..8], vec![direct(&origin); 8]);
    assert_eq!(client.peers()[8..], vec![through(&proxy); 8]);
}

/// The hop before the reload is reported by the route it was sent by, the one after it by the
/// new one.
#[tokio::test]
async fn a_redirect_hop_goes_by_the_settings_read_last() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    let to = format!("/hold/to?{}", origin.url("/there"));

    let client = Client::new();
    let request = client.start(get(origin.url(&to)));
    origin.arrived(1).await;
    env.proxy(&proxy.proxy_url("alice:pw"));
    client.reload();
    origin.release();
    let meta = finished(request).await;
    assert_eq!((meta.status, meta.peer_addr), (200, None));
    assert_eq!(client.peers(), [direct(&origin), through(&proxy)]);
    assert_eq!(proxy.credentials(), [some(ALICE)]);

    // The other way round.
    let request = client.start(get(origin.url(&to)));
    proxy.arrived(2).await;
    env.direct();
    client.reload();
    proxy.release();
    let meta = finished(request).await;
    assert_eq!((meta.status, meta.peer_addr), (200, Some(origin.addr)));
    assert_eq!(client.peers()[2..], [through(&proxy), direct(&origin)]);
    assert_eq!(origin.paths(), [to.as_str(), "/there"]);
    assert_eq!(origin.credentials(), [None, None]);
}

#[tokio::test]
async fn a_retry_goes_by_the_settings_read_last() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    let client = Client::new();
    let retry = RetryPolicy {
        initial_backoff: Duration::from_millis(1),
        ..RetryPolicy::default()
    };
    let request = client.start(get(origin.url("/hold-503")).with_retry(RetryPolicy {
        max_retries: 1,
        ..retry
    }));
    origin.arrived(1).await;
    env.proxy(&proxy.proxy_url("alice:pw"));
    client.reload();
    origin.release();
    proxy.release();
    finished(request).await;
    assert_eq!(client.peers(), [direct(&origin), through(&proxy)]);
    assert_eq!(client.reported(), [None, some(ALICE)]);
}

/// Neither the route nor the pooled connections change.
#[tokio::test]
async fn unusable_settings_change_nothing() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    let unusable = [
        ("HTTP_PROXY", "http://carol:hunter2@[not-an-address"),
        ("ALL_PROXY", "gopher://carol:hunter2@127.0.0.1:70"),
        ("HTTP_PROXY", "http://carol:hunter2@${PROXY_HOST}:3128"),
    ];
    let fails = |client: &Client| {
        for (name, value) in unusable {
            env.set(&[(name, value)]);
            let e = client.fetcher.reload_proxy_settings().unwrap_err();
            let e = format!("{e:#}");
            assert!(e.contains(name) && !e.contains("hunter2"), "{e}");
        }
    };

    let client = Client::new();
    client.send(get(origin.url("/"))).await;
    fails(&client);
    client.send(get(origin.url("/"))).await;
    assert_eq!(origin.connections(), [1, 1]);

    env.proxy(&proxy.proxy_url("alice:pw"));
    client.reload();
    client.send(get(origin.url("/"))).await;
    fails(&client);
    client.send(get(origin.url("/"))).await;
    assert_eq!(proxy.connections(), [1, 1]);
    assert_eq!(proxy.credentials(), [some(ALICE), some(ALICE)]);
    assert_eq!(client.peers()[2..], [through(&proxy), through(&proxy)]);

    // And the next one that can be read counts.
    env.direct();
    client.reload();
    client.send(get(origin.url("/"))).await;
    assert_eq!(origin.connections(), [1, 1, 2]);
}

/// The embedder's own settings do not come from the environment, so not even an unusable proxy
/// in it matters, and the connections stay.
#[tokio::test]
async fn rules_and_disabled_are_not_reloaded() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    let rule = ProxyRule::all(format!("http://{}", proxy.addr));
    for (config, server) in [
        (ProxyConfig::Rules(vec![rule]), &proxy),
        (ProxyConfig::Disabled, &origin),
    ] {
        env.direct();
        let client = Client::with(FetcherConfig {
            proxy: config,
            ..Default::default()
        });
        client.send(get(origin.url("/"))).await;
        for value in ["http://127.0.0.1:1", "http://[not-an-address"] {
            env.proxy(value);
            client.reload();
            client.send(get(origin.url("/"))).await;
        }
        assert_eq!(server.connections(), [1, 1, 1]);
    }
}

#[tokio::test]
async fn a_reset_keeps_the_settings_read_last() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    let client = Client::new();
    env.proxy(&proxy.proxy_url("alice:pw"));
    client.reload();
    env.direct();
    client.fetcher.reset_connections().unwrap();
    client.send(get(origin.url("/"))).await;
    assert_eq!(client.peers(), [through(&proxy)]);
    assert_eq!(proxy.credentials(), [some(ALICE)]);
}

/// A reset takes much longer than a reload, as it reads the trust store, and starts from the
/// settings in use.
#[tokio::test]
async fn a_reset_at_the_same_time_does_not_undo_a_reload() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    let client = Client::new();
    for round in 0..20 {
        env.direct();
        client.reload();
        let fetcher = client.fetcher.clone();
        let (started, has_started) = std::sync::mpsc::channel();
        let reset = std::thread::spawn(move || {
            started.send(()).unwrap();
            fetcher.reset_connections().unwrap();
        });
        has_started.recv().unwrap();
        std::thread::sleep(Duration::from_micros(200));
        env.proxy(&proxy.proxy_url("alice:pw"));
        client.reload();
        reset.join().unwrap();
        client.send(get(origin.url("/"))).await;
        assert_eq!(client.peers()[round..], [through(&proxy)], "{round}");
    }
}

/// A request that was sent finishes on its connection and is reported by the route it took, and
/// the idle connections of the old route are closed.
#[tokio::test]
async fn a_request_under_way_finishes_on_the_old_route() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    env.proxy(&proxy.proxy_url("alice:pw"));
    let client = Client::new();

    let request = client.start(get(origin.url("/hold")));
    proxy.arrived(1).await;
    let stream = client.start(get(origin.url("/hold-body")).with_streaming(true));
    proxy.arrived(2).await;
    let Ok(FetchResult::Stream {
        meta,
        peek_buf,
        shared,
    }) = stream.await
    else {
        panic!("expected a stream");
    };
    assert_eq!(meta.peer_addr, None);

    env.direct();
    client.reload();
    client.send(get(origin.url("/"))).await;
    proxy.release();
    let meta = finished(request).await;
    assert_eq!((meta.status, meta.peer_addr), (200, None));
    let mut body = Vec::new();
    let mut reader = SharedBody::combined_reader(peek_buf, shared);
    let read = tokio::time::timeout(Duration::from_secs(20), reader.read_to_end(&mut body)).await;
    assert_eq!(read.unwrap().unwrap(), 20_000);

    let peers = [through(&proxy), direct(&origin), through(&proxy)];
    assert_eq!(client.peers(), peers);
    let closed = || proxy.state.closed.load(Ordering::SeqCst) == 2;
    eventually(closed, "the old route's connections were not closed").await;
}

/// The settings change while the challenge of the old proxy is answered. The answer is for that
/// proxy only.
#[tokio::test]
async fn an_answer_to_a_proxy_stays_with_it() {
    let env = Env::new().await;
    let origin = Server::start().await;
    let old = Server::wanting(Some(TYPED)).await;
    let new = Server::wanting(Some(BOB)).await;

    // To another proxy, which has credentials of its own.
    env.proxy(&old.proxy_url("alice:pw"));
    let client = Client::new();
    let _ = client
        .browser
        .on_challenge
        .set(Box::new(client.switch(Some(new.proxy_url("bob:pw")))));
    let meta = client.send(get(origin.url("/"))).await;
    assert_eq!(meta.status, 200);
    assert_eq!(old.credentials(), [some(ALICE)]);
    assert_eq!(new.credentials(), [some(BOB)]);
    assert_eq!(client.reported(), [some(ALICE), some(BOB)]);

    // To none.
    env.proxy(&old.proxy_url("alice:pw"));
    let client = Client::new();
    let _ = client
        .browser
        .on_challenge
        .set(Box::new(client.switch(None)));
    let meta = client.send(get(origin.url("/"))).await;
    assert_eq!(meta.status, 200);
    assert_eq!(origin.credentials(), [None]);
    assert_eq!(client.reported(), [some(ALICE), None]);
    // Never sent, so not remembered as accepted either: the old proxy asks again.
    env.proxy(&old.proxy_url("alice:pw"));
    client.reload();
    client.send(get(origin.url("/"))).await;
    assert_eq!(old.credentials()[2..], [some(ALICE)]);
}

/// A `Proxy-Authorization` the caller set is for the proxy its request started with. A retry
/// starts from the caller's headers again.
#[tokio::test]
async fn a_callers_proxy_authorization_stays_with_its_proxy() {
    let env = Env::new().await;
    let headers = HeaderMap::from_iter([(header::PROXY_AUTHORIZATION, TYPED.parse().unwrap())]);
    let retry = RetryPolicy {
        max_retries: 1,
        initial_backoff: Duration::from_millis(1),
        ..RetryPolicy::default()
    };
    for path in ["/hold/to?/there", "/hold-503"] {
        for to in ["another", "none", "the same"] {
            let (origin, old, new) = (
                Server::start().await,
                Server::start().await,
                Server::start().await,
            );
            env.proxy(&old.proxy_url("alice:pw"));
            let client = Client::new();
            let request = get(origin.url(path)).with_headers(headers.clone());
            let request = client.start(request.with_retry(retry.clone()));
            old.arrived(1).await;
            let (server, expected) = match to {
                "another" => {
                    env.proxy(&new.proxy_url("bob:pw"));
                    (&new, vec![some(BOB)])
                }
                "none" => {
                    env.direct();
                    (&origin, vec![None])
                }
                _ => (&old, vec![some(TYPED), some(TYPED)]),
            };
            client.reload();
            for server in [&old, &new, &origin] {
                server.release();
            }
            finished(request).await;
            assert_eq!(server.credentials(), expected, "{path}, to {to}");
            assert_eq!(old.credentials()[0], some(TYPED), "{path}, to {to}");
            let removed = client.browser.removed.lock().unwrap().len();
            assert_eq!(removed, usize::from(to != "the same"), "{path}, to {to}");
        }
    }
}

/// The same for a request that still waits for its slot at the reload, buffered or streamed.
#[tokio::test]
async fn a_waiting_requests_proxy_authorization_stays_with_its_proxy() {
    let env = Env::new().await;
    let headers = HeaderMap::from_iter([(header::PROXY_AUTHORIZATION, TYPED.parse().unwrap())]);
    for streaming in [false, true] {
        let (origin, old) = (Server::start().await, Server::start().await);
        env.proxy(&old.proxy_url("alice:pw"));
        let client = Client::with(FetcherConfig {
            global_slots: 1,
            ..Default::default()
        });
        let first = client.start(get(origin.url("/hold")));
        old.arrived(1).await;
        let waiting = get(origin.url("/waiting")).with_headers(headers.clone());
        let waiting = client.start(waiting.with_streaming(streaming));
        let accepted = || client.browser.accepted.load(Ordering::SeqCst) == 2;
        eventually(accepted, "the request was not accepted").await;
        env.direct();
        client.reload();
        old.release();
        finished(first).await;
        let _ = waiting.await.unwrap();
        assert_eq!(origin.paths(), ["/waiting"]);
        assert_eq!(origin.credentials(), [None], "streaming: {streaming}");
    }
}

/// And for one submitted before the reload that the run loop has not taken yet.
#[tokio::test]
async fn a_submitted_requests_proxy_authorization_stays_with_its_proxy() {
    let env = Env::new().await;
    let (origin, old) = (Server::start().await, Server::start().await);
    env.proxy(&old.proxy_url("alice:pw"));
    let client = Client::new();
    let headers = HeaderMap::from_iter([(header::PROXY_AUTHORIZATION, TYPED.parse().unwrap())]);
    let request = get(origin.url("/")).with_headers(headers).build();
    let (reply, result) = tokio::sync::oneshot::channel();
    let submit = client
        .fetcher
        .submit(request, CancellationToken::new(), reply);
    submit.await;
    env.direct();
    client.reload();
    assert!(matches!(result.await, Ok(FetchResult::Buffered { .. })));
    assert_eq!(origin.credentials(), [None]);
}

/// A request made after a reload joins no fetch from before it, also when the settings turn out to
/// be the same. Two made after it share one.
#[tokio::test]
async fn a_request_after_a_reload_does_not_join_a_fetch_from_before_it() {
    let env = Env::new().await;
    for to in ["another", "none", "the same"] {
        let (origin, old, new) = (
            Server::start().await,
            Server::start().await,
            Server::start().await,
        );
        env.proxy(&old.proxy_url("alice:pw"));
        let client = Client::new();
        let before = client.start(get(origin.url("/hold")));
        old.arrived(1).await;
        let (server, arrived) = match to {
            "another" => {
                env.proxy(&new.proxy_url("bob:pw"));
                (&new, 1)
            }
            "none" => {
                env.direct();
                (&origin, 1)
            }
            _ => (&old, 2),
        };
        client.reload();
        let after = [(); 2].map(|_| client.start(get(origin.url("/hold"))));
        server.arrived(arrived).await;
        let accepted = || client.browser.accepted.load(Ordering::SeqCst) == 3;
        eventually(accepted, "the requests were not accepted").await;
        for server in [&old, &new, &origin] {
            server.release();
        }
        for request in [before].into_iter().chain(after) {
            assert_eq!(finished(request).await.status, 200, "{to}");
        }
        assert_eq!(server.seen().len(), arrived, "{to}");
        assert_eq!(client.peers().len(), 2, "{to}");
    }
}

/// A request waits for its slot when the proxy changes, and is made again for the new proxy. The
/// `Proxy-Authorization` of the first is not for that proxy, that of the second is.
#[tokio::test]
async fn a_request_after_a_reload_keeps_its_own_proxy_authorization() {
    let env = Env::new().await;
    let origin = Server::start().await;
    let old = Server::start().await;
    let new = Server::wanting(Some(TYPED)).await;
    env.proxy(&format!("http://{}", old.addr));
    let client = Client::with(FetcherConfig {
        global_slots: 1,
        ..Default::default()
    });
    let first = client.start(get(origin.url("/hold")));
    old.arrived(1).await;
    let headers = HeaderMap::from_iter([(header::PROXY_AUTHORIZATION, TYPED.parse().unwrap())]);
    let request = || get(origin.url("/")).with_headers(headers.clone());
    let accepted = |n| client.browser.accepted.load(Ordering::SeqCst) == n;
    let before = client.start(request());
    eventually(|| accepted(2), "the request was not accepted").await;
    env.proxy(&format!("http://{}", new.addr));
    client.reload();
    let after = client.start(request());
    eventually(|| accepted(3), "the request was not accepted").await;
    old.release();
    finished(first).await;
    assert_eq!(finished(before).await.status, 407);
    assert_eq!(finished(after).await.status, 200);
    assert_eq!(new.credentials(), [None, some(TYPED)]);
}

/// Without new clients the requests share a fetch as before: a reload that fails, and one of a
/// fetcher that does not go by the system's settings.
#[tokio::test]
async fn a_reload_that_changes_nothing_does_not_part_requests() {
    let env = Env::new().await;
    for proxy in [ProxyConfig::System, ProxyConfig::Disabled] {
        env.direct();
        let origin = Server::start().await;
        let system = matches!(proxy, ProxyConfig::System);
        let client = Client::with(FetcherConfig {
            proxy,
            ..Default::default()
        });
        let before = client.start(get(origin.url("/hold")));
        origin.arrived(1).await;
        env.proxy("http://[not-an-address");
        assert_eq!(client.fetcher.reload_proxy_settings().is_err(), system);
        let after = client.start(get(origin.url("/hold")));
        let accepted = || client.browser.accepted.load(Ordering::SeqCst) == 2;
        eventually(accepted, "the request was not accepted").await;
        origin.release();
        assert_eq!(finished(before).await.status, 200);
        assert_eq!(finished(after).await.status, 200);
        assert_eq!(origin.seen().len(), 1);
    }
}

/// The settings are read again and still name the proxy that asked.
#[tokio::test]
async fn an_answer_is_sent_to_the_same_proxy_after_a_reload() {
    let env = Env::new().await;
    let origin = Server::start().await;
    let proxy = Server::wanting(Some(TYPED)).await;
    let url = proxy.proxy_url("alice:pw");
    env.proxy(&url);
    let client = Client::new();
    let _ = client
        .browser
        .on_challenge
        .set(Box::new(client.switch(Some(url))));
    let meta = client.send(get(origin.url("/"))).await;
    assert_eq!(meta.status, 200);
    assert_eq!(proxy.credentials(), [some(ALICE), some(TYPED)]);
    assert_eq!(proxy.connections(), [1, 2]);
}

fn put(url: Url) -> FetchRequestBuilder {
    FetchRequest::builder(Method::PUT, url)
        .with_origin(Url::parse("https://page.test").unwrap().origin())
        .with_mode(RequestMode::Cors)
        .with_credentials(RequestCredentials::Omit)
}

#[tokio::test]
async fn a_preflight_and_its_request_each_go_by_the_settings_read_last() {
    let env = Env::new().await;
    let origin = Server::start().await;
    let old = Server::wanting(Some(TYPED)).await;
    let new = Server::wanting(Some(BOB)).await;

    // Between the preflight's `407` and its next send.
    env.proxy(&old.proxy_url("alice:pw"));
    let client = Client::new();
    let _ = client
        .browser
        .on_challenge
        .set(Box::new(client.switch(Some(new.proxy_url("bob:pw")))));
    assert_eq!(client.send(put(origin.url("/"))).await.status, 200);
    assert_eq!(old.credentials(), [some(ALICE)]);
    assert_eq!(new.credentials(), [some(BOB), some(BOB)]);
    assert_eq!(client.reported(), [some(ALICE), some(BOB), some(BOB)]);

    // The same, to no proxy, and to the one that asked.
    env.proxy(&old.proxy_url("alice:pw"));
    let client = Client::new();
    let _ = client
        .browser
        .on_challenge
        .set(Box::new(client.switch(None)));
    assert_eq!(client.send(put(origin.url("/"))).await.status, 200);
    assert_eq!(client.reported(), [some(ALICE), None, None]);
    assert_eq!(origin.credentials(), [None, None]);

    let url = old.proxy_url("alice:pw");
    env.proxy(&url);
    let client = Client::new();
    let _ = client
        .browser
        .on_challenge
        .set(Box::new(client.switch(Some(url))));
    assert_eq!(client.send(put(origin.url("/"))).await.status, 200);
    assert_eq!(client.reported()[..2], [some(ALICE), some(TYPED)]);

    // Between the preflight and the request.
    env.direct();
    let client = Client::new();
    let _ = client
        .browser
        .on_preflight_done
        .set(Box::new(client.switch(Some(new.proxy_url("bob:pw")))));
    assert_eq!(client.send(put(origin.url("/"))).await.status, 200);
    let methods = |server: &Server| -> Vec<Method> {
        server.seen().into_iter().map(|seen| seen.method).collect()
    };
    assert_eq!(methods(&origin)[2..], [Method::OPTIONS]);
    assert_eq!(methods(&new)[2..], [Method::PUT]);
    assert_eq!(client.reported(), [None, some(BOB)]);
    assert_eq!(client.peers(), [through(&new)]);
}

#[tokio::test]
async fn a_background_revalidation_goes_by_the_settings_read_last() {
    let env = Env::new().await;
    let (origin, proxy) = (Server::start().await, Server::start().await);
    let client = Client::new();
    let stale = || get(origin.url("/swr")).with_origin(origin.url("/").origin());
    client.send(stale()).await;
    env.proxy(&proxy.proxy_url("alice:pw"));
    client.reload();
    let meta = client.send(stale()).await;
    // Stored before the reload, over a direct connection.
    assert_eq!((meta.from_cache, meta.peer_addr), (true, Some(origin.addr)));
    proxy.arrived(1).await;
    eventually(|| client.peers().len() == 2, "no response").await;
    assert_eq!(client.peers(), [direct(&origin), through(&proxy)]);
    assert_eq!(proxy.credentials(), [some(ALICE)]);
}

/// For `https` the proxy is asked for a tunnel. The one that refuses it is named by the settings
/// the request was sent by.
#[tokio::test]
async fn a_tunnel_goes_by_the_settings_read_last() {
    let env = Env::new().await;
    let (old, new) = (
        Server::wanting(Some(TYPED)).await,
        Server::wanting(Some(TYPED)).await,
    );
    env.set(&[("HTTPS_PROXY", &old.proxy_url("alice:pw"))]);
    let client = Client::new();
    for proxy in [&old, &new] {
        env.set(&[("HTTPS_PROXY", &proxy.proxy_url("alice:pw"))]);
        client.reload();
        let url = Url::parse("https://a.test/").unwrap();
        match client.fetcher.fetch(get(url).build()).await {
            FetchResult::Error(NetError::ProxyAuthRequired { proxy: named, .. }) => {
                assert_eq!(named.port(), Some(proxy.addr.port()));
            }
            other => panic!("expected a refused tunnel, got {other:?}"),
        }
        assert_eq!(proxy.paths(), ["a.test:443"]);
        assert_eq!(proxy.credentials(), [some(ALICE)]);
    }
}
