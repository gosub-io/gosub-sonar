//! Which requests of a [`Fetcher`] share a connection, and what they wait for, seen from real
//! servers: by network partition, by whether they carry credentials, and through a proxy.

use gosub_sonar::net::dns::{DnsResolver, Resolving};
use gosub_sonar::net::fetcher_context::FetcherContext;
use gosub_sonar::{
    AuthChallenge, AuthScheme, CookieHop, Credentials, FetchRequest, FetchRequestBuilder,
    FetchResult, FetchResultMeta, Fetcher, FetcherConfig, HstsEntry, HstsStore, InMemoryHstsStore,
    InMemoryTlsOverrideStore, Initiator, NetObserver, NullEmitter, ProxyConfig, RequestCredentials,
    RequestId, RequestMode, RequestReference, ResourceKind, TlsError,
};
use http::{HeaderMap, Method};
use rustls::pki_types::PrivateKeyDer;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Protocol {
    /// HTTP/1.1 without TLS.
    Http,
    Https1,
    Https2,
}

const HTTPS: [Protocol; 2] = [Protocol::Https1, Protocol::Https2];

/// A request as a server got it.
#[derive(Debug, Clone)]
struct Seen {
    /// The connection it came in on, counted from 1.
    connection: usize,
    method: Method,
    path: String,
    headers: HeaderMap,
}

/// What a server and its connections share.
struct State {
    seen: Mutex<Vec<Seen>>,
    accepted: AtomicUsize,
    closed: Mutex<Vec<usize>>,
    release: watch::Sender<bool>,
}

/// A server that keeps its connections open. It answers as an origin server or as an HTTP proxy
/// that fetches nothing itself.
struct Server {
    protocol: Protocol,
    addr: SocketAddr,
    state: Arc<State>,
}

impl Server {
    async fn start(protocol: Protocol) -> Self {
        let own = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![own.cert.der().clone()],
            PrivateKeyDer::try_from(own.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
        if protocol == Protocol::Https2 {
            tls.alpn_protocols = vec![b"h2".to_vec()];
        }
        let acceptor = TlsAcceptor::from(Arc::new(tls));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(State {
            seen: Mutex::default(),
            accepted: AtomicUsize::new(0),
            closed: Mutex::default(),
            release: watch::channel(false).0,
        });
        let shared = state.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let id = shared.accepted.fetch_add(1, Ordering::SeqCst) + 1;
                let (acceptor, state) = (acceptor.clone(), shared.clone());
                tokio::spawn(async move {
                    match protocol {
                        Protocol::Http => serve(stream, id, &state).await,
                        Protocol::Https1 => {
                            serve(acceptor.accept(stream).await.unwrap(), id, &state).await
                        }
                        Protocol::Https2 => {
                            serve_h2(acceptor.accept(stream).await.unwrap(), id, &state).await
                        }
                    }
                    state.closed.lock().unwrap().push(id);
                });
            }
        });
        Self {
            protocol,
            addr,
            state,
        }
    }

    fn url(&self, host: &str, path: &str) -> Url {
        let scheme = match self.protocol {
            Protocol::Http => "http",
            _ => "https",
        };
        Url::parse(&format!("{scheme}://{host}:{}{path}", self.addr.port())).unwrap()
    }

    fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    /// The connection of each request, in the order they came in.
    fn connections(&self) -> Vec<usize> {
        self.seen().iter().map(|seen| seen.connection).collect()
    }

    fn accepted(&self) -> usize {
        self.state.accepted.load(Ordering::SeqCst)
    }

    /// Waits until `n` requests have come in.
    async fn arrived(&self, n: usize) {
        eventually(|| self.seen().len() >= n, "requests did not arrive").await;
    }

    /// Lets the server answer the `/hold` requests.
    fn release(&self) {
        self.state.release.send_replace(true);
    }

    /// The connections the client has closed, once there are `n`.
    async fn closed(&self, n: usize) -> Vec<usize> {
        let closed = || {
            let mut closed = self.state.closed.lock().unwrap().clone();
            closed.sort_unstable();
            closed
        };
        eventually(|| closed().len() >= n, "connections were not closed").await;
        closed()
    }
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

/// How far a connection got with a login that holds for the connection, as NTLM's does.
#[derive(Default, Clone, Copy, PartialEq)]
enum Login {
    #[default]
    None,
    Challenged,
    Done,
}

struct Answer {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: &'static str,
}

/// Records a request and answers it.
///
/// `/hold` waits for [`Server::release`], `/to?<url>` redirects there, `/login` wants the
/// connection logged in and `/proxy-login` the same of the client of a proxy, `/swr` is stale at
/// once and may be used while it is revalidated.
async fn answer(
    connection: usize,
    login: &Mutex<Login>,
    state: &State,
    method: Method,
    path: String,
    headers: HeaderMap,
) -> Answer {
    state.seen.lock().unwrap().push(Seen {
        connection,
        method: method.clone(),
        path: path.clone(),
        headers: headers.clone(),
    });
    let mut answer = Answer {
        status: 200,
        headers: vec![
            ("cache-control", "no-store".to_string()),
            ("access-control-allow-origin", "https://page.test".into()),
            ("access-control-allow-credentials", "true".into()),
        ],
        body: "ok",
    };
    if method == Method::OPTIONS {
        answer
            .headers
            .push(("access-control-allow-methods", "PUT".into()));
        return answer;
    }
    match path.as_str() {
        "/hold" => {
            let _ = state.release.subscribe().wait_for(|r| *r).await;
        }
        "/swr" => {
            answer.headers[0].1 = "max-age=0, stale-while-revalidate=600".into();
        }
        "/login" | "/proxy-login" => {
            let (status, challenge, credentials) = match path.as_str() {
                "/login" => (401, "www-authenticate", "authorization"),
                _ => (407, "proxy-authenticate", "proxy-authorization"),
            };
            let mut login = login.lock().unwrap();
            let sent = headers.get(credentials).map(|v| v.to_str().unwrap());
            let refused = match (sent, *login) {
                (Some("NTLM one"), _) => {
                    *login = Login::Challenged;
                    Some("NTLM two")
                }
                (Some("NTLM three"), Login::Challenged) => {
                    *login = Login::Done;
                    None
                }
                (_, Login::Done) => None,
                _ => Some("NTLM"),
            };
            if let Some(value) = refused {
                answer.status = status;
                answer.headers.push((challenge, value.into()));
            }
        }
        path => {
            if let Some(to) = path.strip_prefix("/to?") {
                answer.status = 302;
                answer.headers.push(("location", to.into()));
            }
        }
    }
    answer
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    Some(String::from_utf8(head).unwrap())
}

async fn serve(mut stream: impl AsyncRead + AsyncWrite + Unpin, id: usize, state: &State) {
    let login = Mutex::default();
    while let Some(head) = read_head(&mut stream).await {
        let mut lines = head.lines();
        let mut request = lines.next().unwrap().split(' ');
        let method = request.next().unwrap().parse().unwrap();
        // A proxy gets the whole URL.
        let target = request.next().unwrap();
        let path = match Url::parse(target) {
            Ok(url) => url[url::Position::BeforePath..].to_string(),
            Err(_) => target.to_string(),
        };
        let mut headers = HeaderMap::new();
        for (name, value) in lines.filter_map(|line| line.split_once(": ")) {
            let name: http::HeaderName = name.parse().unwrap();
            headers.append(name, value.parse().unwrap());
        }
        let answer = answer(id, &login, state, method, path, headers).await;
        let mut response = format!("HTTP/1.1 {} x\r\n", answer.status);
        for (name, value) in &answer.headers {
            response += &format!("{name}: {value}\r\n");
        }
        response += &format!(
            "content-length: {}\r\n\r\n{}",
            answer.body.len(),
            answer.body
        );
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

async fn serve_h2(stream: impl AsyncRead + AsyncWrite + Unpin, id: usize, state: &Arc<State>) {
    let login = Arc::new(Mutex::default());
    let mut connection = h2::server::handshake(stream).await.unwrap();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let (login, state) = (login.clone(), state.clone());
        tokio::spawn(async move {
            let path = request.uri().path_and_query().unwrap().to_string();
            let (method, headers) = (request.method().clone(), request.headers().clone());
            let answer = answer(id, &login, &state, method, path, headers).await;
            let mut response = http::Response::builder().status(answer.status);
            for (name, value) in &answer.headers {
                response = response.header(*name, value);
            }
            let response = response.body(()).unwrap();
            if let Ok(mut body) = respond.send_response(response, false) {
                let _ = body.send_data(answer.body.into(), true);
            }
        });
    }
}

/// A proxy that tunnels every connection to `target`, by `CONNECT` or as SOCKS5, and counts them.
async fn tunnel(socks: bool, target: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let opened = Arc::new(AtomicUsize::new(0));
    let count = opened.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                if socks {
                    let mut start = [0; 2];
                    client.read_exact(&mut start).await.unwrap();
                    let mut methods = vec![0; start[1].into()];
                    client.read_exact(&mut methods).await.unwrap();
                    client.write_all(&[5, 0]).await.unwrap();
                    let mut request = [0; 5];
                    client.read_exact(&mut request).await.unwrap();
                    assert_eq!(request[3], 3, "asked for a name");
                    let mut rest = vec![0; usize::from(request[4]) + 2];
                    client.read_exact(&mut rest).await.unwrap();
                    let done = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                    client.write_all(&done).await.unwrap();
                } else {
                    let head = read_head(&mut client).await.unwrap();
                    assert!(head.starts_with("CONNECT "), "{head}");
                    // `user:password`.
                    let credentials = "authorization: basic dxnlcjpwyxnzd29yza==";
                    assert!(head.to_lowercase().contains(credentials), "{head}");
                    let ok = b"HTTP/1.1 200 OK\r\n\r\n";
                    client.write_all(ok).await.unwrap();
                }
                count.fetch_add(1, Ordering::SeqCst);
                let mut server = TcpStream::connect(target).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    (addr, opened)
}

/// Every name is this machine; the port tells the servers apart.
struct Loopback;

impl DnsResolver for Loopback {
    fn resolve(&self, _: &str) -> Resolving {
        Box::pin(async { Ok(vec![SocketAddr::from(([127, 0, 0, 1], 0))]) })
    }
}

/// A browser with a page per tagged reference and navigations as background ones. It accepts any
/// certificate, and logs in to what asks for NTLM.
#[derive(Default)]
struct Browser {
    /// The hops it was asked the partition of: the URL without port and query, and how many URLs
    /// came before.
    asked: Mutex<Vec<(String, usize)>>,
}

impl Browser {
    /// Checks which hops it was asked about since the last call.
    #[track_caller]
    fn was_asked(&self, hops: &[(&str, usize)]) {
        let asked = std::mem::take(&mut *self.asked.lock().unwrap());
        let asked: Vec<_> = asked.iter().map(|(url, n)| (url.as_str(), *n)).collect();
        assert_eq!(asked, hops);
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
    fn network_partition(&self, reference: RequestReference, hop: &CookieHop<'_>) -> String {
        let mut url = hop.url.clone();
        url.set_port(None).unwrap();
        url.set_query(None);
        let asked = (url.to_string(), hop.url_list.len());
        self.asked.lock().unwrap().push(asked);
        match reference {
            RequestReference::Background(_) => hop.url.host_str().unwrap().to_string(),
            RequestReference::Tagged(PAGE_AT_A) => "a.test".to_string(),
            RequestReference::Tagged(page) => format!("page {page}"),
        }
    }
    fn tls_override(&self, _: &TlsError) -> bool {
        true
    }
    fn on_auth_challenge(&self, challenge: &AuthChallenge) -> Option<Credentials> {
        assert_eq!(challenge.scheme, AuthScheme::Ntlm);
        let step = match challenge.token68.as_deref() {
            None => "NTLM one",
            Some(_) => "NTLM three",
        };
        Some(Credentials::Raw(step.to_string()))
    }
}

const NAVIGATION: RequestReference = RequestReference::Background(1);
/// The reference of a page at `a.test`.
const PAGE_AT_A: u64 = 100;

struct Client {
    browser: Arc<Browser>,
    fetcher: Arc<Fetcher>,
    shutdown: CancellationToken,
}

impl Client {
    fn new() -> Self {
        Self::with(FetcherConfig::default())
    }

    /// `config` with names on this machine, and without a proxy unless `config` has one.
    fn with(config: FetcherConfig) -> Self {
        let config = FetcherConfig {
            dns_resolver: Some(Arc::new(Loopback)),
            tls_overrides: Some(Arc::new(InMemoryTlsOverrideStore::new())),
            proxy: match config.proxy {
                ProxyConfig::System => ProxyConfig::Disabled,
                proxy => proxy,
            },
            ..config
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

    fn proxied(proxy: String) -> Self {
        Self::with(FetcherConfig {
            proxy: ProxyConfig::single(proxy),
            ..Default::default()
        })
    }

    async fn send(&self, request: FetchRequestBuilder) -> FetchResultMeta {
        let result = self.fetcher.fetch(request.build());
        match tokio::time::timeout(Duration::from_secs(20), result).await {
            Ok(FetchResult::Buffered { meta, .. }) => meta,
            other => panic!("expected a response, got {other:?}"),
        }
    }

    /// Sends `request` while the test goes on.
    fn start(&self, request: FetchRequestBuilder) -> tokio::task::JoinHandle<FetchResult> {
        let (fetcher, request) = (self.fetcher.clone(), request.build());
        tokio::spawn(async move { fetcher.fetch(request).await })
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// A request of `page`, with credentials.
fn get(page: u64, url: Url) -> FetchRequestBuilder {
    FetchRequest::builder(Method::GET, url).with_reference(RequestReference::Tagged(page))
}

fn omit(page: u64, url: Url) -> FetchRequestBuilder {
    get(page, url).with_credentials(RequestCredentials::Omit)
}

fn origin(url: &str) -> url::Origin {
    Url::parse(url).unwrap().origin()
}

/// The status of a request that was started, which must end soon.
async fn status(request: tokio::task::JoinHandle<FetchResult>) -> u16 {
    match tokio::time::timeout(Duration::from_secs(5), request).await {
        Ok(Ok(FetchResult::Buffered { meta, .. })) => meta.status,
        other => panic!("expected a response, got {other:?}"),
    }
}

#[tokio::test]
async fn each_partition_has_connections_of_its_own() {
    for protocol in HTTPS {
        let server = Server::start(protocol).await;
        let client = Client::new();
        for page in [1, 2, 1, 2] {
            let meta = client.send(get(page, server.url("a.test", "/"))).await;
            assert!(meta.tls.is_some(), "{protocol:?}: no handshake recorded");
        }
        assert_eq!(server.connections(), [1, 2, 1, 2], "{protocol:?}");
    }
}

#[tokio::test]
async fn requests_without_credentials_have_connections_of_their_own() {
    for protocol in HTTPS {
        let server = Server::start(protocol).await;
        let client = Client::new();
        let url = || server.url("a.test", "/");
        client.send(get(1, url())).await;
        let meta = client.send(omit(1, url())).await;
        assert!(meta.tls.is_some(), "{protocol:?}: no handshake recorded");
        client.send(get(1, url())).await;
        // The mode is `same-origin` in both; what counts is whether the hop carries credentials.
        for page in [url().origin(), origin("https://page.test")] {
            let request = get(1, url())
                .with_origin(page)
                .with_mode(RequestMode::NoCors)
                .with_credentials(RequestCredentials::SameOrigin);
            client.send(request).await;
        }
        assert_eq!(server.connections(), [1, 2, 1, 1, 2], "{protocol:?}");
    }
}

#[tokio::test]
async fn a_preflight_goes_with_the_requests_without_credentials() {
    for protocol in HTTPS {
        let server = Server::start(protocol).await;
        let client = Client::new();
        client.send(omit(1, server.url("a.test", "/"))).await;
        let request = FetchRequest::builder(Method::PUT, server.url("a.test", "/put"))
            .with_reference(RequestReference::Tagged(1))
            .with_origin(origin("https://page.test"))
            .with_mode(RequestMode::Cors)
            .with_credentials(RequestCredentials::Include);
        client.send(request).await;
        let methods: Vec<_> = server
            .seen()
            .iter()
            .map(|seen| seen.method.clone())
            .collect();
        assert_eq!(methods, [Method::GET, Method::OPTIONS, Method::PUT]);
        assert_eq!(server.connections(), [1, 1, 2], "{protocol:?}");
    }
}

#[tokio::test]
async fn a_redirected_navigation_changes_partition_and_a_subresource_does_not() {
    for protocol in HTTPS {
        let server = Server::start(protocol).await;
        let client = Client::new();
        let at_b = server.url("b.test", "/");
        let to_b = server.url("a.test", &format!("/to?{at_b}"));
        let navigate = |url| FetchRequest::builder(Method::GET, url).with_reference(NAVIGATION);

        client.send(navigate(at_b)).await;
        // From a.test to b.test, and on the connection b.test has.
        client.send(navigate(to_b.clone())).await;
        // The page at a.test shares a.test's connection, and has another to b.test.
        client.send(get(PAGE_AT_A, to_b)).await;
        assert_eq!(server.connections(), [1, 2, 1, 2, 3], "{protocol:?}");
    }
}

#[tokio::test]
async fn requests_of_two_partitions_are_not_coalesced() {
    for protocol in HTTPS {
        let server = Server::start(protocol).await;
        let client = Client::new();
        // Without credentials: with them, two pages do not share a fetch anyway.
        let hold = |page| client.start(omit(page, server.url("a.test", "/hold")));
        let requests = [hold(1), hold(1), hold(2)];
        server.arrived(2).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        server.release();
        for request in requests {
            assert_eq!(status(request).await, 200);
        }
        let mut connections = server.connections();
        connections.sort_unstable();
        assert_eq!(connections, [1, 2], "{protocol:?}");
    }
}

#[tokio::test]
async fn a_background_revalidation_stays_in_its_partition() {
    // Without TLS: what comes over an accepted certificate is not cached.
    let server = Server::start(Protocol::Http).await;
    let client = Client::new();
    client.send(get(2, server.url("a.test", "/"))).await;
    let url = server.url("a.test", "/swr");
    let stale = || get(1, url.clone()).with_origin(url.origin());
    client.send(stale()).await;
    let meta = client.send(stale()).await;
    assert!(meta.from_cache);
    server.arrived(3).await;
    assert_eq!(server.connections(), [1, 2, 2]);
}

/// Once for the request, and once for each hop. A background revalidation is asked about as the
/// hop it goes on from.
#[tokio::test]
async fn the_partition_is_asked_for_the_request_and_each_hop() {
    let server = Server::start(Protocol::Http).await;
    let client = Client::new();
    let url = server.url("a.test", "/to?/swr");
    let request = || get(1, url.clone()).with_origin(url.origin());
    let (to, swr) = ("http://a.test/to", "http://a.test/swr");

    client.send(request()).await;
    client.browser.was_asked(&[(to, 0), (to, 0), (swr, 1)]);

    client.send(request()).await;
    server.arrived(4).await;
    client
        .browser
        .was_asked(&[(to, 0), (to, 0), (swr, 1), (swr, 1), (swr, 1)]);
}

/// A site includes its scheme, so the hook has to see the one the hop goes out with.
#[tokio::test]
async fn the_partition_is_asked_for_the_url_after_hsts() {
    let server = Server::start(Protocol::Https1).await;
    let hsts = Arc::new(InMemoryHstsStore::new());
    hsts.store(
        "b.test",
        HstsEntry {
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
            include_subdomains: false,
        },
    );
    let client = Client::with(FetcherConfig {
        hsts: Some(hsts),
        ..Default::default()
    });
    let plain = format!("http://b.test:{}/", server.addr.port());
    let redirect = server.url("a.test", &format!("/to?{plain}"));
    let navigate = |url| FetchRequest::builder(Method::GET, url).with_reference(NAVIGATION);
    let (to, b) = ("https://a.test/to", "https://b.test/");

    // How these end does not matter: b.test is asked about before it is connected to.
    let direct = navigate(Url::parse(&plain).unwrap()).build();
    let _ = client.fetcher.fetch(direct).await;
    client.browser.was_asked(&[(b, 0), (b, 0)]);

    let _ = client.fetcher.fetch(navigate(redirect).build()).await;
    client.browser.was_asked(&[(to, 0), (to, 0), (b, 1)]);
}

#[tokio::test]
async fn a_partition_does_not_wait_for_the_slots_of_another() {
    for protocol in HTTPS {
        let server = Server::start(protocol).await;
        let client = Client::with(FetcherConfig {
            h1_per_origin: 1,
            h2_per_origin: 1,
            ..Default::default()
        });
        let holding = client.start(get(1, server.url("a.test", "/hold")));
        server.arrived(1).await;
        // One page has one slot, with credentials or without.
        let waiting = client.start(omit(1, server.url("a.test", "/waiting")));
        let other = client.start(get(2, server.url("a.test", "/other")));
        assert_eq!(status(other).await, 200, "{protocol:?}");
        assert!(!waiting.is_finished(), "{protocol:?}");
        assert_eq!(server.seen().len(), 2, "{protocol:?}");

        server.release();
        assert_eq!(status(holding).await, 200);
        assert_eq!(status(waiting).await, 200);
    }
}

/// `host` is left out once an origin is known to speak HTTP/2. Known to the partition: the
/// server would otherwise see that another site was there before.
#[tokio::test]
async fn a_partition_does_not_know_the_protocol_another_has_seen() {
    let server = Server::start(Protocol::Https2).await;
    let ordered = || {
        Client::with(FetcherConfig {
            header_order: Some(vec![http::header::HOST]),
            ..Default::default()
        })
    };
    // Whether each request had `host`, from the `skip`th on.
    let host = |skip| {
        let seen = server.seen();
        let host = seen[skip..].iter().map(|s| s.headers.contains_key("host"));
        host.collect::<Vec<_>>()
    };

    let client = ordered();
    for page in [1, 1, 2, 2] {
        client.send(get(page, server.url("a.test", "/"))).await;
    }
    assert_eq!(host(0), [true, false, true, false]);

    // What a redirected navigation finds out is known to the partition of each hop.
    let client = ordered();
    let b = server.url("b.test", "/");
    let to_b = server.url("a.test", &format!("/to?{b}"));
    let navigate = |url| FetchRequest::builder(Method::GET, url).with_reference(NAVIGATION);
    client.send(navigate(to_b)).await;
    client.send(navigate(b.clone())).await;
    client.send(get(PAGE_AT_A, b)).await;
    assert_eq!(host(4), [true, true, false, true]);
}

#[tokio::test]
async fn past_the_limit_the_partition_used_longest_ago_loses_its_connections() {
    for protocol in [Protocol::Http, Protocol::Https2] {
        let server = Server::start(protocol).await;
        let client = Client::with(FetcherConfig {
            pool_idle_timeout: None,
            ..Default::default()
        });
        let url = || server.url("a.test", "/");
        let holding = client.start(get(0, server.url("a.test", "/hold")));
        server.arrived(1).await;
        for page in 1..128 {
            client.send(get(page, url())).await;
        }
        // Used again, so page 2 is the oldest but for page 0.
        client.send(get(1, url())).await;
        assert_eq!(server.accepted(), 128, "{protocol:?}");
        client.send(get(128, url())).await;
        client.send(get(129, url())).await;
        assert_eq!(server.closed(1).await, [3], "{protocol:?}");

        // Page 0 went first. What it had under way goes on, on the connection it had.
        server.release();
        assert_eq!(status(holding).await, 200, "{protocol:?}");
        assert_eq!(server.closed(2).await, [1, 3], "{protocol:?}");

        client.send(get(1, url())).await;
        assert_eq!(server.accepted(), 130, "{protocol:?}");
        client.send(get(0, url())).await;
        assert_eq!(server.accepted(), 131, "{protocol:?}");
    }
}

#[tokio::test]
async fn a_reset_replaces_the_connections_of_every_partition() {
    for protocol in HTTPS {
        let server = Server::start(protocol).await;
        let client = Client::new();
        let url = || server.url("a.test", "/");
        let everyone = || async {
            for page in [1, 2] {
                client.send(get(page, url())).await;
                client.send(omit(page, url())).await;
            }
        };
        everyone().await;
        assert_eq!(server.connections(), [1, 2, 3, 4], "{protocol:?}");
        // Under way on a connection of its own.
        let holding = client.start(get(3, server.url("a.test", "/hold")));
        server.arrived(5).await;

        client.fetcher.reset_connections().unwrap();
        assert_eq!(server.closed(4).await, [1, 2, 3, 4], "{protocol:?}");
        server.release();
        assert_eq!(status(holding).await, 200, "{protocol:?}");
        assert_eq!(server.closed(5).await, [1, 2, 3, 4, 5], "{protocol:?}");

        everyone().await;
        assert_eq!(server.connections()[5..], [6, 7, 8, 9], "{protocol:?}");
    }
}

/// A login that holds for a connection stays with the requests that carry credentials.
#[tokio::test]
async fn a_login_of_a_connection_stays_in_its_partition_and_off_requests_without_credentials() {
    let server = Server::start(Protocol::Https1).await;
    let client = Client::new();
    let login = || server.url("a.test", "/login");
    assert_eq!(client.send(get(1, login())).await.status, 200);
    assert_eq!(client.send(get(1, login())).await.status, 200);
    // Three sends to log in, and one that already was.
    assert_eq!(server.connections(), [1, 1, 1, 1]);
    assert_eq!(client.send(omit(1, login())).await.status, 401);
    assert_eq!(client.send(get(2, login())).await.status, 200);
    assert_eq!(server.connections()[4..], [2, 3, 3, 3]);
}

/// The same for a proxy, which is answered whatever the credentials mode.
#[tokio::test]
async fn each_connection_logs_in_to_the_proxy_itself() {
    let proxy = Server::start(Protocol::Http).await;
    let client = Client::proxied(format!("http://{}", proxy.addr));
    let url = || Url::parse("http://origin.test/proxy-login").unwrap();
    for request in [get(1, url()), omit(1, url()), get(2, url()), omit(1, url())] {
        assert_eq!(client.send(request).await.status, 200);
    }
    assert_eq!(proxy.connections(), [1, 1, 1, 2, 2, 2, 3, 3, 3, 2]);
    let last = proxy.seen().pop().unwrap();
    assert!(!last.headers.contains_key("proxy-authorization"));
}

#[tokio::test]
async fn connections_to_an_http_proxy_are_partitioned() {
    let proxy = Server::start(Protocol::Http).await;
    let client = Client::proxied(format!("http://user:password@{}", proxy.addr));
    let url = || Url::parse("http://origin.test/").unwrap();
    for request in [get(1, url()), get(2, url()), omit(1, url()), get(1, url())] {
        client.send(request).await;
    }
    assert_eq!(proxy.connections(), [1, 2, 3, 1]);
    for seen in proxy.seen() {
        assert_eq!(
            seen.headers.get("proxy-authorization").unwrap(),
            "Basic dXNlcjpwYXNzd29yZA==",
            "{}",
            seen.path
        );
    }
}

#[tokio::test]
async fn tunnels_are_partitioned() {
    for protocol in HTTPS {
        let mut proxies = vec![(false, "http://user:password@")];
        if cfg!(feature = "socks") {
            proxies.push((true, "socks5h://"));
        }
        for (socks, scheme) in proxies {
            let server = Server::start(protocol).await;
            let (proxy, opened) = tunnel(socks, server.addr).await;
            let client = Client::proxied(format!("{scheme}{proxy}"));
            let url = || server.url("a.test", "/");
            for request in [get(1, url()), get(2, url()), omit(1, url()), get(1, url())] {
                let meta = client.send(request).await;
                assert!(meta.tls.is_some(), "no handshake recorded");
            }
            assert_eq!(server.connections(), [1, 2, 3, 1], "{protocol:?} {scheme}");
            assert_eq!(opened.load(Ordering::SeqCst), 3, "{protocol:?} {scheme}");
        }
    }
}
