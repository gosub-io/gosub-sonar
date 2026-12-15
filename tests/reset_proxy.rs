//! `Fetcher::reset_connections` keeps the proxy routes `Fetcher::new` read, whatever the
//! environment says by the time of the reset. A test binary of its own with a single test, so
//! nothing else runs while the variables are set.

use gosub_sonar::{
    FetchRequest, FetchResult, Fetcher, FetcherConfig, NullContext, ProxyConfig, ProxyRule,
};
use http::Method;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use url::Url;

// `REQUEST_METHOD` too: with it set, as under CGI, the uppercase `HTTP_PROXY` is not read.
const VARS: [&str; 9] = [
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

fn clear() {
    for name in VARS {
        std::env::remove_var(name);
    }
}

/// Answers every request with `200 ok` on a connection of its own, and counts them. Plays the
/// origin server and the proxy alike: a proxy gets the request in absolute form, and answers it.
struct Server {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
}

impl Server {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        Self { addr, accepted }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

/// Which server a request reached: (origin, proxy) connections opened for it.
async fn reached(fetcher: &Fetcher, origin: &Server, proxy: &Server) -> (usize, usize) {
    let (o, p) = (origin.accepted(), proxy.accepted());
    let url = Url::parse(&format!("http://{}/", origin.addr)).unwrap();
    let req = FetchRequest::builder(Method::GET, url).build();
    let result = tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
        .await
        .unwrap();
    assert!(matches!(result, FetchResult::Buffered { .. }), "{result:?}");
    (origin.accepted() - o, proxy.accepted() - p)
}

/// Sets the variables in `at_new` for `Fetcher::new` and those in `at_reset` for the reset,
/// and returns where a request went before and after the reset.
async fn route_across_a_reset(
    proxy_config: ProxyConfig,
    at_new: &[(&str, &str)],
    at_reset: &[(&str, &str)],
    origin: &Server,
    proxy: &Server,
) -> [(usize, usize); 2] {
    let set = |vars: &[(&str, &str)]| {
        clear();
        for (name, value) in vars {
            std::env::set_var(name, value);
        }
    };
    set(at_new);
    let cfg = FetcherConfig {
        proxy: proxy_config,
        retry: None,
        ..FetcherConfig::default()
    };
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
    let shutdown = CancellationToken::new();
    tokio::spawn(fetcher.clone().run(shutdown.clone()));

    let before = reached(&fetcher, origin, proxy).await;
    set(at_reset);
    fetcher.reset_connections().unwrap();
    let after = reached(&fetcher, origin, proxy).await;
    shutdown.cancel();
    clear();
    [before, after]
}

#[tokio::test]
async fn a_reset_keeps_the_proxy_routes_read_at_new() {
    let origin = Server::start().await;
    let proxy = Server::start().await;
    let proxy_url = format!("http://{}", proxy.addr);
    const DIRECT: (usize, usize) = (1, 0);
    const PROXIED: (usize, usize) = (0, 1);

    let proxy_var = [("HTTP_PROXY", proxy_url.as_str())];

    // The system's settings, none at `new`: a proxy named only by the time of the reset is
    // not used. `NO_PROXY` keeps a proxy set in the OS (macOS, Windows) off the origin, and
    // still leaves the routes to the system's matcher: no variable names a proxy.
    let routes = route_across_a_reset(
        ProxyConfig::System,
        &[("NO_PROXY", "127.0.0.1")],
        &proxy_var,
        &origin,
        &proxy,
    )
    .await;
    assert_eq!(routes, [DIRECT, DIRECT], "system, no proxy at new");

    // The system's settings naming a proxy at `new`: it stays in use when the variable is gone.
    let routes = route_across_a_reset(ProxyConfig::System, &proxy_var, &[], &origin, &proxy).await;
    assert_eq!(routes, [PROXIED, PROXIED], "system, proxy at new");

    // Rules and no proxy at all are the configuration's, and the environment never counts.
    let rules = ProxyConfig::Rules(vec![ProxyRule::all(&proxy_url)]);
    let routes = route_across_a_reset(rules, &[], &[], &origin, &proxy).await;
    assert_eq!(routes, [PROXIED, PROXIED], "rules");

    let routes = route_across_a_reset(
        ProxyConfig::Disabled,
        &proxy_var,
        &proxy_var,
        &origin,
        &proxy,
    )
    .await;
    assert_eq!(routes, [DIRECT, DIRECT], "disabled");
}
