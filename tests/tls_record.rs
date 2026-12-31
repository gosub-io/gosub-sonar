//! What a [`Fetcher`] reports of a TLS handshake, on responses and on failures.
//!
//! A test binary of its own, because it replaces the platform's trust store with its own root
//! through `SSL_CERT_FILE`, which only the store on Linux and the BSDs reads.
#![cfg(target_os = "linux")]

use gosub_sonar::net::cache::InMemoryHttpCache;
use gosub_sonar::net::dns::{DnsResolver, Resolving};
use gosub_sonar::net::fetcher_context::FetcherContext;
use gosub_sonar::net::proxy::ProxyConfig;
use gosub_sonar::net::tls::fingerprint;
use gosub_sonar::{
    FetchRequest, FetchResult, FetchResultMeta, Fetcher, FetcherConfig, InMemoryTlsOverrideStore,
    NetError, NullContext, RequestMode, TlsError, TlsErrorKind, TlsRecord, TlsVerdict, TlsVersion,
    TransportError, TransportErrorKind,
};
use http::Method;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use url::Url;

/// An intermediate under a root that the platform verifier trusts from here on.
struct Ca {
    intermediate: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

static CA: LazyLock<Ca> = LazyLock::new(|| {
    let ca_params = || {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    };
    let root_key = KeyPair::generate().unwrap();
    let mut root_params = ca_params();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test root");
    let root = root_params.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(root_params, root_key);

    let key = KeyPair::generate().unwrap();
    let mut params = ca_params();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test intermediate");
    let intermediate = params.signed_by(&key, &root_issuer).unwrap();

    let mut file = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    std::io::Write::write_all(&mut file, root.pem().as_bytes()).unwrap();
    let (_, path) = file.keep().unwrap();
    std::env::remove_var("SSL_CERT_DIR");
    std::env::set_var("SSL_CERT_FILE", path);
    Ca {
        intermediate: intermediate.der().clone(),
        issuer: Issuer::new(params, key),
    }
});

/// A certificate with its key, and the chain a server sends for it.
struct Identity {
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
}

impl Identity {
    /// Trusted for `names`.
    fn trusted(names: &[&str]) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let leaf = CertificateParams::new(names)
            .unwrap()
            .signed_by(&key, &CA.issuer)
            .unwrap();
        Self {
            chain: vec![leaf.der().clone(), CA.intermediate.clone()],
            key: key.serialize_der(),
        }
    }

    /// Self-signed, followed by a certificate that has nothing to do with it.
    fn untrusted(name: &str) -> Self {
        let own = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
        Self {
            chain: vec![own.cert.der().clone(), CA.intermediate.clone()],
            key: own.signing_key.serialize_der(),
        }
    }

    fn sent(&self) -> Vec<Vec<u8>> {
        self.chain.iter().map(|cert| cert.to_vec()).collect()
    }

    fn config(&self, version: TlsVersion, ocsp: &[u8]) -> rustls::ServerConfig {
        let version = match version {
            TlsVersion::Tls12 => &rustls::version::TLS12,
            _ => &rustls::version::TLS13,
        };
        rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert_with_ocsp(self.chain.clone(), self.private_key(), ocsp.to_vec())
            .unwrap()
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::try_from(self.key.clone()).unwrap()
    }

    fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(Arc::new(self.config(TlsVersion::Tls13, &[])))
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A server that keeps its connections open.
struct Server {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
}

impl Server {
    async fn new(identity: &Identity) -> Self {
        Self::with(vec![identity.acceptor()]).await
    }

    /// The n-th connection is accepted with the n-th of `acceptors`, or the last.
    async fn with(acceptors: Vec<TlsAcceptor>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let (count, asked) = (connections.clone(), requests.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let nth = count.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptors[nth.min(acceptors.len() - 1)].clone();
                let asked = asked.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                            serve_h2(stream, &asked).await;
                        } else {
                            serve(stream, &asked).await;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            connections,
            requests,
        }
    }

    fn url(&self, host: &str, path: &str) -> Url {
        Url::parse(&format!("https://{host}:{}{path}", self.addr.port())).unwrap()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    Some(String::from_utf8(head).unwrap())
}

/// Answers `/to?<url>` with a redirect there, `/stale` with a response to revalidate, after
/// which it closes the connection, `/gone` by closing it, and anything else with one that is
/// fresh for a while.
async fn serve(mut stream: impl AsyncRead + AsyncWrite + Unpin, requests: &AtomicUsize) {
    while let Some(head) = read_head(&mut stream).await {
        requests.fetch_add(1, Ordering::SeqCst);
        let path = head.split(' ').nth(1).unwrap();
        if path.ends_with("/gone") {
            return;
        }
        let (status, headers) = if let Some(to) = path.strip_prefix("/to?") {
            ("302 Found", format!("Location: {to}\r\n"))
        } else if path == "/stale" {
            let status = match head.to_ascii_lowercase().contains("if-none-match") {
                true => "304 Not Modified",
                false => "200 OK",
            };
            let headers = "ETag: \"1\"\r\nCache-Control: max-age=0\r\nConnection: close\r\n";
            (status, headers.to_string())
        } else {
            ("200 OK", "Cache-Control: max-age=600\r\n".to_string())
        };
        let body = if status == "200 OK" { "x" } else { "" };
        let length = match status {
            "304 Not Modified" => String::new(),
            _ => format!("Content-Length: {}\r\n", body.len()),
        };
        // Long enough for a second request to join this one.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let response = format!("HTTP/1.1 {status}\r\n{headers}{length}\r\n{body}");
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        if headers.contains("close") {
            let _ = stream.shutdown().await;
            return;
        }
    }
}

/// [`serve`] without TLS.
async fn http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move { serve(stream, &AtomicUsize::new(0)).await });
        }
    });
    addr
}

async fn serve_h2(stream: impl AsyncRead + AsyncWrite + Unpin, requests: &AtomicUsize) {
    let mut connection = h2::server::handshake(stream).await.unwrap();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        requests.fetch_add(1, Ordering::SeqCst);
        if request.uri().path() == "/gone" {
            return;
        }
        let mut body = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        body.send_data("x".into(), true).unwrap();
    }
}

/// A proxy that sends every connection on to `target`: a `CONNECT` as a tunnel, any other
/// request as it is. It speaks TLS itself when given an acceptor.
async fn http_proxy(target: SocketAddr, tls: Option<TlsAcceptor>) -> SocketAddr {
    async fn relay(mut client: impl AsyncRead + AsyncWrite + Unpin, target: SocketAddr) {
        let Some(head) = read_head(&mut client).await else {
            return;
        };
        let mut server = TcpStream::connect(target).await.unwrap();
        if head.starts_with("CONNECT ") {
            let ok = b"HTTP/1.1 200 OK\r\n\r\n";
            client.write_all(ok).await.unwrap();
        } else {
            server.write_all(head.as_bytes()).await.unwrap();
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(tls) => {
                        if let Ok(client) = tls.accept(client).await {
                            relay(client, target).await;
                        }
                    }
                    None => relay(client, target).await,
                }
            });
        }
    });
    addr
}

/// A SOCKS5 proxy without authentication that connects to `target` whatever it is asked.
#[cfg(feature = "socks")]
async fn socks_proxy(target: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut greeting = [0; 2];
                client.read_exact(&mut greeting).await.unwrap();
                let mut methods = vec![0; greeting[1].into()];
                client.read_exact(&mut methods).await.unwrap();
                client.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 5];
                client.read_exact(&mut request).await.unwrap();
                assert_eq!(request[3], 3, "asked for a name");
                let mut rest = vec![0; usize::from(request[4]) + 2];
                client.read_exact(&mut rest).await.unwrap();
                let done = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                client.write_all(&done).await.unwrap();
                let mut server = TcpStream::connect(target).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    addr
}

/// Every name is this machine; the port tells the servers apart.
struct Loopback;

impl DnsResolver for Loopback {
    fn resolve(&self, _: &str) -> Resolving {
        Box::pin(async { Ok(vec![SocketAddr::from(([127, 0, 0, 1], 0))]) })
    }
}

struct Client {
    fetcher: Arc<Fetcher>,
    shutdown: CancellationToken,
}

impl Client {
    /// `config` with names on this machine, and without a proxy unless `config` has one.
    fn new(config: FetcherConfig) -> Self {
        Self::with_context(config, Arc::new(NullContext))
    }

    fn with_context(config: FetcherConfig, ctx: Arc<dyn FetcherContext>) -> Self {
        LazyLock::force(&CA);
        let config = FetcherConfig {
            dns_resolver: Some(Arc::new(Loopback)),
            proxy: match config.proxy {
                ProxyConfig::System => ProxyConfig::Disabled,
                proxy => proxy,
            },
            ..config
        };
        let fetcher = Arc::new(Fetcher::new(config, ctx).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        Self { fetcher, shutdown }
    }

    fn direct() -> Self {
        Self::new(FetcherConfig::default())
    }

    fn proxied(proxy: String) -> Self {
        Self::new(FetcherConfig {
            proxy: ProxyConfig::single(proxy),
            ..Default::default()
        })
    }

    fn caching() -> Self {
        Self::new(FetcherConfig {
            cache: Some(Arc::new(InMemoryHttpCache::new())),
            ..Default::default()
        })
    }

    async fn fetch(&self, url: Url) -> FetchResult {
        let request = FetchRequest::builder(Method::GET, url).build();
        tokio::time::timeout(Duration::from_secs(10), self.fetcher.fetch(request))
            .await
            .unwrap()
    }

    async fn meta(&self, url: Url) -> FetchResultMeta {
        match self.fetch(url).await {
            FetchResult::Buffered { meta, .. } => meta,
            other => panic!("expected a response, got {other:?}"),
        }
    }

    async fn record(&self, url: Url) -> Arc<TlsRecord> {
        self.meta(url).await.tls.expect("a TLS record")
    }

    async fn tls_error(&self, url: Url) -> TlsError {
        match self.fetch(url).await {
            FetchResult::Error(NetError::Tls(error)) => error,
            other => panic!("expected a TLS error, got {other:?}"),
        }
    }

    /// Of the first attempt: the client does not retry.
    async fn transport_error(&self, url: Url) -> TransportError {
        let request = FetchRequest::builder(Method::GET, url)
            .without_retry()
            .build();
        match self.fetcher.fetch(request).await {
            FetchResult::Error(NetError::Transport(error)) => error,
            other => panic!("expected a transport error, got {other:?}"),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

#[tokio::test]
async fn a_response_has_the_handshake_of_its_connection() {
    for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let identity = Identity::trusted(&["a.test"]);
        let config = identity.config(version, b"stapled");
        let server = Server::with(vec![TlsAcceptor::from(Arc::new(config))]).await;
        let client = Client::direct();

        let record = client.record(server.url("a.test", "/1")).await;
        assert_eq!(record.chain, identity.sent());
        assert_eq!(record.leaf(), Some(&identity.chain[0][..]));
        assert_eq!(record.fingerprint(), Some(fingerprint(&identity.chain[0])));
        assert_eq!(record.server_name, "a.test");
        assert_eq!(record.ocsp_response, b"stapled");
        assert_eq!(record.version, Some(version));
        assert_eq!(record.signature_scheme, Some(0x0403), "{version}");
        assert_eq!(record.verdict, TlsVerdict::Trusted);
        let age = time::OffsetDateTime::now_utc() - record.verified_at;
        assert!(age < time::Duration::minutes(1), "{age}");

        // The pooled connection made no handshake of its own.
        let pooled = client.record(server.url("a.test", "/2")).await;
        assert_eq!(server.connections(), 1);
        assert!(Arc::ptr_eq(&record, &pooled));

        // A new one to the same host verifies again: it resumes no session, which would leave
        // it without a record.
        client.record(server.url("a.test", "/stale")).await;
        let again = client.record(server.url("a.test", "/3")).await;
        assert_eq!(server.connections(), 2);
        assert!(!Arc::ptr_eq(&record, &again));
        assert_eq!(again.chain, record.chain);
    }
}

#[tokio::test]
async fn http2_requests_share_the_record_of_their_connection() {
    let identity = Identity::trusted(&["a.test"]);
    let mut config = identity.config(TlsVersion::Tls13, &[]);
    config.alpn_protocols = vec![b"h2".to_vec()];
    let server = Server::with(vec![TlsAcceptor::from(Arc::new(config))]).await;
    let client = Client::direct();

    let first = client.record(server.url("a.test", "/0")).await;
    let (a, b) = tokio::join!(
        client.record(server.url("a.test", "/1")),
        client.record(server.url("a.test", "/2")),
    );
    assert_eq!(server.connections(), 1);
    assert_eq!(server.requests(), 3);
    assert_eq!(first.chain, identity.sent());
    assert!(Arc::ptr_eq(&first, &a) && Arc::ptr_eq(&first, &b));
}

/// One certificate for two names: each connection keeps the name it was checked for.
#[tokio::test]
async fn hosts_with_the_same_certificate_have_their_own_record() {
    let identity = Identity::trusted(&["a.test", "b.test", "127.0.0.1"]);
    let server = Server::new(&identity).await;
    let client = Client::direct();
    for (host, path) in [
        ("a.test", "/1"),
        ("b.test", "/"),
        ("127.0.0.1", "/"),
        ("a.test", "/2"),
    ] {
        let record = client.record(server.url(host, path)).await;
        assert_eq!(record.server_name, host);
        assert_eq!(record.chain, identity.sent());
    }
    assert_eq!(server.connections(), 3);
}

#[tokio::test]
async fn a_redirect_ends_with_the_record_of_the_last_hop() {
    let (from, to) = (
        Identity::trusted(&["a.test"]),
        Identity::trusted(&["b.test"]),
    );
    let (first, last) = (Server::new(&from).await, Server::new(&to).await);
    let client = Client::direct();
    let target = last.url("b.test", "/");
    let record = client
        .record(first.url("a.test", &format!("/to?{target}")))
        .await;
    assert_eq!(first.requests(), 1);
    assert_eq!(record.server_name, "b.test");
    assert_eq!(record.chain, to.sent());

    // To `http`, there is none.
    let port = http_server().await.port();
    let path = format!("/to?http://b.test:{port}/");
    let meta = client.meta(first.url("a.test", &path)).await;
    assert_eq!(meta.final_url.scheme(), "http");
    assert_eq!(meta.tls, None);
}

#[tokio::test]
async fn requests_that_share_a_fetch_share_its_record() {
    let identity = Identity::trusted(&["a.test"]);
    let server = Server::new(&identity).await;
    let client = Client::direct();
    let url = server.url("a.test", "/");
    let (a, b) = tokio::join!(client.record(url.clone()), client.record(url));
    assert_eq!(server.requests(), 1);
    assert_eq!(a.chain, identity.sent());
    assert!(Arc::ptr_eq(&a, &b));
}

#[tokio::test]
async fn a_cached_response_has_the_record_it_was_stored_with() {
    let identity = Identity::trusted(&["a.test"]);
    let server = Server::new(&identity).await;
    let client = Client::caching();
    let stored = client.record(server.url("a.test", "/")).await;
    let meta = client.meta(server.url("a.test", "/")).await;
    assert!(meta.from_cache);
    assert_eq!(server.requests(), 1);
    assert!(Arc::ptr_eq(&stored, &meta.tls.unwrap()));
}

/// The server has another certificate by the time it confirms the stored response.
#[tokio::test]
async fn a_revalidated_response_has_the_record_of_the_connection_that_confirmed_it() {
    let (old, new) = (
        Identity::trusted(&["a.test"]),
        Identity::trusted(&["a.test"]),
    );
    let server = Server::with(vec![old.acceptor(), new.acceptor()]).await;
    let client = Client::caching();
    let first = client.record(server.url("a.test", "/stale")).await;
    assert_eq!(first.chain, old.sent());
    let meta = client.meta(server.url("a.test", "/stale")).await;
    assert!(meta.from_cache);
    assert_eq!(server.connections(), 2);
    assert_eq!(meta.tls.unwrap().chain, new.sent());
}

#[tokio::test]
async fn through_a_proxy_the_record_is_the_hosts() {
    let host = Identity::trusted(&["a.test"]);
    let server = Server::new(&host).await;
    let own = Identity::trusted(&["proxy.test"]);
    let plain = http_proxy(server.addr, None).await;
    let tls = http_proxy(server.addr, Some(own.acceptor())).await;
    // Only pushed to with `socks`.
    #[allow(unused_mut)]
    let mut proxies = vec![
        format!("http://{plain}"),
        format!("https://proxy.test:{}", tls.port()),
    ];
    #[cfg(feature = "socks")]
    proxies.push(format!("socks5h://{}", socks_proxy(server.addr).await));
    for proxy in proxies {
        let client = Client::proxied(proxy.clone());
        for path in ["/1", "/2"] {
            let meta = client.meta(server.url("a.test", path)).await;
            assert_eq!(meta.peer_addr, None, "{proxy}");
            let record = meta.tls.expect(&proxy);
            assert_eq!(record.chain, host.sent(), "{proxy}");
            assert_eq!(record.server_name, "a.test", "{proxy}");
        }
    }
}

/// The connection to the proxy is encrypted, the one to the host is not, not even when the two
/// have the same name.
#[tokio::test]
async fn http_through_an_https_proxy_has_no_record() {
    let addr = http_server().await;
    let own = Identity::trusted(&["proxy.test"]);
    let proxy = http_proxy(addr, Some(own.acceptor())).await;
    let client = Client::proxied(format!("https://proxy.test:{}", proxy.port()));
    for url in ["http://a.test/", "http://proxy.test/"] {
        let meta = client.meta(Url::parse(url).unwrap()).await;
        assert_eq!(meta.status, 200);
        assert_eq!(meta.tls, None, "{url}");
    }
}

fn assert_refused(error: &TlsError, kind: TlsErrorKind, host: &str, sent: &Identity) {
    assert_eq!(error.kind, kind);
    assert_eq!(error.host, host);
    assert_eq!(error.certificate.as_deref(), Some(&sent.chain[0][..]));
    assert_eq!(error.fingerprint, Some(fingerprint(&sent.chain[0])));
    let record = error.record.as_ref().expect("a TLS record");
    assert_eq!(record.chain, sent.sent());
    assert_eq!(record.server_name, host);
    assert_eq!(record.verdict, TlsVerdict::Rejected(kind));
}

#[tokio::test]
async fn a_refused_certificate_is_reported_with_its_chain() {
    let untrusted = Identity::untrusted("a.test");
    let other = Identity::trusted(&["other.test"]);
    for overrides in [false, true] {
        let client = Client::new(FetcherConfig {
            tls_overrides: match overrides {
                true => Some(Arc::new(InMemoryTlsOverrideStore::new())),
                false => None,
            },
            ..Default::default()
        });
        for (identity, kind) in [
            (&untrusted, TlsErrorKind::UnknownIssuer),
            (&other, TlsErrorKind::HostnameMismatch),
        ] {
            let server = Server::new(identity).await;
            let error = client.tls_error(server.url("a.test", "/")).await;
            assert_refused(&error, kind, "a.test", identity);
            let error = client.tls_error(server.url("127.0.0.1", "/")).await;
            assert_eq!(error.host, "127.0.0.1");
            assert_eq!(error.record.unwrap().server_name, "127.0.0.1");
        }
    }
}

/// A server that wants a certificate from the client too, which it does not get.
async fn wants_client_certificate(
    identity: &Identity,
    version: &'static rustls::SupportedProtocolVersion,
) -> Server {
    let config = asks_client_certificate(identity, version, &[STAFF, GUESTS], true);
    Server::with(vec![TlsAcceptor::from(Arc::new(config))]).await
}

/// The X.501 names `CN=staff` and `CN=guests`.
const STAFF: &[u8] = b"\x30\x10\x31\x0e\x30\x0c\x06\x03\x55\x04\x03\x0c\x05staff";
const GUESTS: &[u8] = b"\x30\x11\x31\x0f\x30\x0d\x06\x03\x55\x04\x03\x0c\x06guests";

/// For a server that asks for a client certificate from one of `authorities`, and goes on without
/// one unless it `insists`.
fn asks_client_certificate(
    identity: &Identity,
    version: &'static rustls::SupportedProtocolVersion,
    authorities: &[&[u8]],
    insists: bool,
) -> rustls::ServerConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CA.intermediate.clone()).unwrap();
    let names = authorities.iter().map(|name| name.to_vec().into());
    let mut clients =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .clear_root_hint_subjects()
            .add_root_hint_subjects(names);
    if !insists {
        clients = clients.allow_unauthenticated();
    }
    rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_client_cert_verifier(clients.build().unwrap())
        .with_single_cert(identity.chain.clone(), identity.private_key())
        .unwrap()
}

fn authorities(record: &TlsRecord) -> Option<Vec<&[u8]>> {
    let request = record.client_certificate_request.as_ref()?;
    assert_eq!(request.authorities_omitted, 0);
    Some(request.authorities.iter().map(Vec::as_slice).collect())
}

#[tokio::test]
async fn a_request_for_a_client_certificate_is_in_the_record() {
    let identity = Identity::trusted(&["a.test"]);
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for (alpn, names) in [
            ("http/1.1", &[STAFF, GUESTS][..]),
            ("h2", &[GUESTS]),
            // It takes a certificate from any CA.
            ("http/1.1", &[]),
        ] {
            let mut config = asks_client_certificate(&identity, version, names, false);
            config.alpn_protocols = vec![alpn.into()];
            let server = Server::with(vec![TlsAcceptor::from(Arc::new(config))]).await;
            let client = Client::direct();
            let record = client.record(server.url("a.test", "/1")).await;
            assert_eq!(authorities(&record).unwrap(), names, "{version:?} {alpn}");
            assert_eq!(record.chain, identity.sent());
            assert_eq!(record.verdict, TlsVerdict::Trusted);
            let request = record.client_certificate_request.as_ref().unwrap();
            assert!(request.signature_schemes.contains(&0x0403));
            // `rsa_pkcs1_sha256`, which TLS 1.3 has no use for in a handshake.
            assert_eq!(
                request.signature_schemes.contains(&0x0401),
                record.version == Some(TlsVersion::Tls12)
            );

            let pooled = client.record(server.url("a.test", "/2")).await;
            assert_eq!(server.connections(), 1);
            assert!(Arc::ptr_eq(&record, &pooled));
        }

        let version = match version.version {
            rustls::ProtocolVersion::TLSv1_2 => TlsVersion::Tls12,
            _ => TlsVersion::Tls13,
        };
        let config = identity.config(version, &[]);
        let server = Server::with(vec![TlsAcceptor::from(Arc::new(config))]).await;
        let record = Client::direct().record(server.url("a.test", "/")).await;
        assert_eq!(record.version, Some(version));
        assert_eq!(record.client_certificate_request, None);
    }
}

/// Also when the proxy asks for one itself.
#[tokio::test]
async fn through_a_proxy_the_request_for_a_client_certificate_is_the_hosts() {
    let host = Identity::trusted(&["a.test"]);
    let own = Identity::trusted(&["proxy.test"]);
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let asks = |identity, name| {
            let config = asks_client_certificate(identity, version, &[name], false);
            TlsAcceptor::from(Arc::new(config))
        };
        for (acceptor, expected) in [
            (asks(&host, STAFF), Some(vec![STAFF])),
            (host.acceptor(), None),
        ] {
            let server = Server::with(vec![acceptor]).await;
            let mut proxies = Vec::new();
            for tls in [None, Some(own.acceptor()), Some(asks(&own, GUESTS))] {
                let (scheme, name) = match tls {
                    Some(_) => ("https", "proxy.test"),
                    None => ("http", "127.0.0.1"),
                };
                let port = http_proxy(server.addr, tls).await.port();
                proxies.push(format!("{scheme}://{name}:{port}"));
            }
            #[cfg(feature = "socks")]
            proxies.push(format!("socks5h://{}", socks_proxy(server.addr).await));
            for proxy in proxies {
                let client = Client::proxied(proxy.clone());
                let record = client.record(server.url("a.test", "/")).await;
                assert_eq!(record.server_name, "a.test", "{proxy}");
                assert_eq!(authorities(&record), expected, "{proxy}");
            }
        }
    }
}

/// Passes connections on to `target`, whose answers take a while, as they do on a network. What a
/// server says right after the handshake can otherwise get in before the client sends its request.
async fn slow_link(target: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let server = TcpStream::connect(target).await.unwrap();
            let (mut requests, mut client) = client.into_split();
            let (mut answers, mut server) = server.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut requests, &mut server).await });
            tokio::spawn(async move {
                let mut buffer = vec![0; 64 * 1024];
                while let Ok(n @ 1..) = answers.read(&mut buffer).await {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    client.write_all(&buffer[..n]).await.unwrap();
                }
            });
        }
    });
    addr
}

/// TLS 1.2 fails within the handshake: the record is there, and does not blame the certificate.
#[tokio::test]
async fn a_handshake_that_fails_after_the_certificate_has_its_record() {
    let identity = Identity::trusted(&["a.test"]);
    let server = wants_client_certificate(&identity, &rustls::version::TLS12).await;
    let error = Client::direct().tls_error(server.url("a.test", "/")).await;
    assert_eq!(error.kind, TlsErrorKind::Handshake);
    assert_eq!(error.fingerprint, Some(fingerprint(&identity.chain[0])));
    let record = error.record.unwrap();
    assert_eq!(record.chain, identity.sent());
    assert_eq!(record.verdict, TlsVerdict::Trusted);
    assert_eq!(record.version, Some(TlsVersion::Tls12));
    assert_eq!(authorities(&record), Some(vec![STAFF, GUESTS]));
}

/// In TLS 1.3 the client is done before the server is, so it is the request that fails, on a
/// connection that was made. Without the slow link it may fail before it is sent, with less to say.
#[tokio::test]
async fn a_tls13_server_that_ends_the_finished_handshake_leaves_its_record() {
    let identity = Identity::trusted(&["a.test"]);
    let server = wants_client_certificate(&identity, &rustls::version::TLS13).await;
    let link = slow_link(server.addr).await;
    let own = Identity::trusted(&["proxy.test"]);
    let plain = http_proxy(link, None).await;
    let tls = http_proxy(link, Some(own.acceptor())).await;
    for client in [
        Client::direct(),
        Client::proxied(format!("http://{plain}")),
        Client::proxied(format!("https://proxy.test:{}", tls.port())),
    ] {
        let url = Url::parse(&format!("https://a.test:{}/", link.port())).unwrap();
        let error = client.tls_error(url).await;
        assert_eq!(error.kind, TlsErrorKind::Handshake);
        assert!(error.message.contains("CertificateRequired"), "{error}");
        assert_eq!(error.host, "a.test");
        assert_eq!(error.fingerprint, Some(fingerprint(&identity.chain[0])));
        assert_eq!(error.certificate.as_deref(), Some(&identity.chain[0][..]));
        let record = error.record.unwrap();
        assert_eq!(record.chain, identity.sent());
        assert_eq!(record.verdict, TlsVerdict::Trusted);
        assert_eq!(record.version, Some(TlsVersion::Tls13));
        assert_eq!(authorities(&record), Some(vec![STAFF, GUESTS]));
    }
}

/// One that speaks HTTP/2, behind a slow link.
async fn insists_over_http2(identity: &Identity, authorities: &[&[u8]]) -> SocketAddr {
    let version = &rustls::version::TLS13;
    let mut config = asks_client_certificate(identity, version, authorities, true);
    config.alpn_protocols = vec![b"h2".to_vec()];
    let server = Server::with(vec![TlsAcceptor::from(Arc::new(config))]).await;
    slow_link(server.addr).await
}

/// The HTTP/2 client keeps the text of the error only.
#[tokio::test]
async fn over_http2_a_tls13_server_that_ends_the_finished_handshake_is_a_transport_error() {
    let identity = Identity::trusted(&["a.test"]);
    let addr = insists_over_http2(&identity, &[STAFF]).await;
    let own = Identity::trusted(&["proxy.test"]);
    let plain = http_proxy(addr, None).await;
    let tls = http_proxy(addr, Some(own.acceptor())).await;
    // Only pushed to with `socks`.
    #[allow(unused_mut)]
    let mut clients = vec![
        Client::direct(),
        Client::proxied(format!("http://{plain}")),
        Client::proxied(format!("https://proxy.test:{}", tls.port())),
    ];
    #[cfg(feature = "socks")]
    clients.push(Client::proxied(format!(
        "socks5h://{}",
        socks_proxy(addr).await
    )));
    for client in clients {
        let url = Url::parse(&format!("https://a.test:{}/", addr.port())).unwrap();
        let error = client.transport_error(url).await;
        assert!(error.message.contains("CertificateRequired"), "{error}");
        let record = error.tls.expect("a TLS record");
        assert_eq!(record.server_name, "a.test");
        assert_eq!(record.chain, identity.sent());
        assert_eq!(record.verdict, TlsVerdict::Trusted);
        assert_eq!(record.version, Some(TlsVersion::Tls13));
        assert_eq!(authorities(&record), Some(vec![STAFF]));
    }
}

/// The record is of the hop that failed, and a preflight is a request like any other.
#[tokio::test]
async fn a_redirect_or_a_preflight_that_fails_has_the_record_of_its_connection() {
    let (from, to) = (
        Identity::trusted(&["a.test"]),
        Identity::trusted(&["b.test"]),
    );
    let first = Server::new(&from).await;
    let port = insists_over_http2(&to, &[GUESTS]).await.port();
    let target = Url::parse(&format!("https://b.test:{port}/")).unwrap();
    let client = Client::direct();
    let redirected = first.url("a.test", &format!("/to?{target}"));
    let error = client.transport_error(redirected).await;
    assert_eq!(first.requests(), 1);
    assert_eq!(error.tls.unwrap().chain, to.sent());

    let request = FetchRequest::builder(Method::PUT, target)
        .with_origin(first.url("a.test", "/").origin())
        .with_mode(RequestMode::Cors)
        .without_retry()
        .build();
    match client.fetcher.fetch(request).await {
        FetchResult::Error(NetError::Transport(error)) => {
            assert!(error.message.contains("preflight"), "{error}");
            assert_eq!(error.tls.unwrap().chain, to.sent());
        }
        other => panic!("expected a transport error, got {other:?}"),
    }
}

/// The record is that of the handshake made for an earlier request.
#[tokio::test]
async fn a_request_that_fails_on_a_pooled_connection_has_its_record() {
    let identity = Identity::trusted(&["a.test"]);
    for alpn in ["http/1.1", "h2"] {
        let mut config = identity.config(TlsVersion::Tls13, &[]);
        config.alpn_protocols = vec![alpn.into()];
        let server = Server::with(vec![TlsAcceptor::from(Arc::new(config))]).await;
        let client = Client::direct();
        let record = client.record(server.url("a.test", "/")).await;
        let error = client.transport_error(server.url("a.test", "/gone")).await;
        assert_eq!(server.connections(), 1, "{alpn}");
        assert!(Arc::ptr_eq(&record, &error.tls.unwrap()), "{alpn}");
    }
}

/// The certificate of an `https` proxy is the only one on the way to `http`.
#[tokio::test]
async fn a_failed_http_request_has_no_record_but_that_of_an_https_proxy() {
    let addr = http_server().await;
    let direct = Url::parse(&format!("http://a.test:{}/gone", addr.port())).unwrap();
    assert_eq!(Client::direct().transport_error(direct).await.tls, None);

    let url = Url::parse("http://a.test/gone").unwrap();
    let plain = http_proxy(addr, None).await;
    let client = Client::proxied(format!("http://{plain}"));
    assert_eq!(client.transport_error(url.clone()).await.tls, None);
    #[cfg(feature = "socks")]
    {
        let client = Client::proxied(format!("socks5h://{}", socks_proxy(addr).await));
        assert_eq!(client.transport_error(url.clone()).await.tls, None);
    }

    let own = Identity::trusted(&["proxy.test"]);
    let tls = http_proxy(addr, Some(own.acceptor())).await;
    let client = Client::proxied(format!("https://proxy.test:{}", tls.port()));
    let record = client.transport_error(url).await.tls.unwrap();
    assert_eq!(record.server_name, "proxy.test");
    assert_eq!(record.chain, own.sent());
}

/// No connection was made: nothing listens, or the server hangs up in the handshake.
#[tokio::test]
async fn a_failed_connect_has_no_record() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = Url::parse(&format!("https://a.test:{port}/")).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.read_u8().await;
        }
    });
    let unused = TcpSocket::new_v4().unwrap();
    unused.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let port = unused.local_addr().unwrap().port();
    let refused = Url::parse(&format!("https://a.test:{port}/")).unwrap();
    for url in [url, refused] {
        let error = Client::direct().transport_error(url).await;
        assert_eq!(error.kind, TransportErrorKind::Connect);
        assert_eq!(error.tls, None);
    }
}

/// The server picks the names, here more than are kept.
#[tokio::test]
async fn a_transport_error_is_short_and_its_record_bounded() {
    let identity = Identity::trusted(&["a.test"]);
    let addr = insists_over_http2(&identity, &[STAFF; 2000]).await;
    let url = Url::parse(&format!("https://a.test:{}/", addr.port())).unwrap();
    let error = Client::direct().transport_error(url).await;
    let request = error
        .tls
        .as_ref()
        .unwrap()
        .client_certificate_request
        .as_ref()
        .unwrap();
    let kept: usize = request.authorities.iter().map(|name| name.len() + 24).sum();
    assert!(kept <= 32 * 1024, "{kept}");
    assert_eq!(
        request.authorities.len() + request.authorities_omitted,
        2000
    );

    let debug = format!("{error:?}");
    assert!(debug.ends_with("tls: Some(\"a.test\") }"), "{debug}");
    assert!(debug.len() < 500, "{debug}");
    let mut without = error.clone();
    without.tls = None;
    assert_eq!(error.to_string(), without.to_string());
}

/// A server that answers the handshake with something else.
async fn not_tls() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.read_u8().await;
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
        }
    });
    addr
}

#[tokio::test]
async fn a_failure_before_the_certificate_has_no_record() {
    let port = not_tls().await.port();
    let url = Url::parse(&format!("https://a.test:{port}/")).unwrap();
    let error = Client::direct().tls_error(url).await;
    assert_eq!(error.kind, TlsErrorKind::Handshake);
    assert_eq!(error.host, "a.test");
    assert_eq!((error.certificate, error.record), (None, None));
}

#[tokio::test]
async fn a_failure_through_an_https_proxy_names_the_side_that_failed() {
    let host = Identity::trusted(&["a.test"]);
    let server = Server::new(&host).await;

    // The proxy's certificate is refused.
    let own = Identity::untrusted("proxy.test");
    let proxy = http_proxy(server.addr, Some(own.acceptor())).await;
    let client = Client::proxied(format!("https://proxy.test:{}", proxy.port()));
    let error = client.tls_error(server.url("a.test", "/")).await;
    assert_refused(&error, TlsErrorKind::UnknownIssuer, "proxy.test", &own);

    // The host's is.
    let own = Identity::trusted(&["proxy.test"]);
    let refused = Identity::untrusted("a.test");
    let server = Server::new(&refused).await;
    let proxy = http_proxy(server.addr, Some(own.acceptor())).await;
    let client = Client::proxied(format!("https://proxy.test:{}", proxy.port()));
    let error = client.tls_error(server.url("a.test", "/")).await;
    assert_refused(&error, TlsErrorKind::UnknownIssuer, "a.test", &refused);

    // The host's is fine, and the host fails after it.
    let server = wants_client_certificate(&host, &rustls::version::TLS12).await;
    let proxy = http_proxy(server.addr, Some(own.acceptor())).await;
    let client = Client::proxied(format!("https://proxy.test:{}", proxy.port()));
    let error = client.tls_error(server.url("a.test", "/")).await;
    assert_eq!(error.kind, TlsErrorKind::Handshake);
    assert_eq!(error.host, "a.test");
    assert_eq!(error.record.unwrap().chain, host.sent());

    // The host fails without sending one: the proxy's is not taken for it, not even when the
    // two have the same name.
    for name in ["proxy.test", "a.test"] {
        let own = Identity::trusted(&[name]);
        let proxy = http_proxy(not_tls().await, Some(own.acceptor())).await;
        let client = Client::proxied(format!("https://{name}:{}", proxy.port()));
        let error = client.tls_error(server.url("a.test", "/")).await;
        assert_eq!(error.kind, TlsErrorKind::Handshake);
        assert_eq!(error.host, "a.test");
        assert_eq!((error.certificate, error.record), (None, None), "{name}");
    }
}

/// On the way to `http` there is no other certificate than the proxy's.
#[tokio::test]
async fn an_https_proxy_that_fails_after_its_certificate_is_named_for_http() {
    let own = Identity::trusted(&["proxy.test"]);
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let proxy = wants_client_certificate(&own, version).await;
        let link = slow_link(proxy.addr).await;
        let client = Client::proxied(format!("https://proxy.test:{}", link.port()));
        let error = client
            .tls_error(Url::parse("http://a.test/").unwrap())
            .await;
        assert_eq!(error.kind, TlsErrorKind::Handshake);
        assert_eq!(error.host, "proxy.test", "{version:?}");
        let record = error.record.unwrap();
        assert_eq!(record.chain, own.sent());
        assert_eq!(authorities(&record), Some(vec![STAFF, GUESTS]));
    }
}

/// An IPv6 address has brackets in the URL and none in the record.
#[tokio::test]
async fn an_ipv6_host_has_its_record() {
    let identity = Identity::trusted(&["::1"]);
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        eprintln!("no IPv6 loopback, skipped");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let acceptor = identity.acceptor();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let stream = acceptor.accept(stream).await.unwrap();
        serve(stream, &AtomicUsize::new(0)).await;
    });
    let url = Url::parse(&format!("https://[::1]:{port}/")).unwrap();
    let record = Client::direct().record(url).await;
    assert_eq!(record.server_name, "::1");
    assert_eq!(record.chain, identity.sent());
}

/// Accepts every certificate it is asked about, and keeps what it was told.
#[derive(Default)]
struct Accepting(Mutex<Vec<TlsError>>);

impl FetcherContext for Accepting {
    fn observer_for(
        &self,
        _: gosub_sonar::RequestReference,
        _: gosub_sonar::RequestId,
        _: gosub_sonar::ResourceKind,
        _: gosub_sonar::Initiator,
    ) -> Arc<dyn gosub_sonar::NetObserver + Send + Sync> {
        Arc::new(gosub_sonar::net::null_emitter::NullEmitter)
    }
    fn on_ref_active(&self, _: gosub_sonar::RequestReference) {}
    fn on_ref_done(&self, _: gosub_sonar::RequestReference) {}
    fn tls_override(&self, error: &TlsError) -> bool {
        self.0.lock().unwrap().push(error.clone());
        true
    }
}

#[tokio::test]
async fn an_override_shows_in_the_record() {
    let identity = Identity::untrusted("a.test");
    let server = Server::new(&identity).await;
    let ctx = Arc::new(Accepting::default());
    let config = || FetcherConfig {
        tls_overrides: Some(Arc::new(InMemoryTlsOverrideStore::new())),
        ..Default::default()
    };
    let client = Client::with_context(config(), ctx.clone());
    let overridden = TlsVerdict::Overridden(TlsErrorKind::UnknownIssuer);

    // Let through by the hook, then by the store.
    for _ in 0..2 {
        let record = client.record(server.url("a.test", "/")).await;
        assert_eq!(record.chain, identity.sent());
        assert_eq!(record.verdict, overridden);
        assert_eq!(record.version, Some(TlsVersion::Tls13));
        client.fetcher.reset_connections().unwrap();
    }
    assert_eq!(server.connections(), 2);
    let asked = ctx.0.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert_refused(&asked[0], TlsErrorKind::UnknownIssuer, "a.test", &identity);
}

/// Directly, a response is judged by the certificate of its own connection: one the platform
/// trusts is cached, also when the host was let through on another before.
#[tokio::test]
async fn a_trusted_response_is_cached_after_an_override_for_its_host() {
    let (untrusted, trusted) = (
        Identity::untrusted("a.test"),
        Identity::trusted(&["a.test"]),
    );
    let server = Server::with(vec![untrusted.acceptor(), trusted.acceptor()]).await;
    let config = FetcherConfig {
        cache: Some(Arc::new(InMemoryHttpCache::new())),
        tls_overrides: Some(Arc::new(InMemoryTlsOverrideStore::new())),
        ..Default::default()
    };
    let client = Client::with_context(config, Arc::new(Accepting::default()));
    let overridden = TlsVerdict::Overridden(TlsErrorKind::UnknownIssuer);
    for (path, from_cache, verdict) in [
        // The server closes the connection after this one.
        ("/stale", false, overridden),
        ("/x", false, TlsVerdict::Trusted),
        ("/x", true, TlsVerdict::Trusted),
    ] {
        let meta = client.meta(server.url("a.test", path)).await;
        assert_eq!(meta.from_cache, from_cache, "{path}");
        assert_eq!(meta.tls.unwrap().verdict, verdict, "{path}");
    }
}
