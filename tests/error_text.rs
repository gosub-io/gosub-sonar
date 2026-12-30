//! No text of a failed request holds the path or query of a URL: either can carry a token, and
//! errors end up in logs. Requires `--features test-support`.

use futures_util::StreamExt;
use gosub_sonar::net::test_support::{CorsRouteOptions, RouteConfig, TestServer};
use gosub_sonar::{
    DnsFailure, DnsFailureKind, DnsResolver, FetchRequest, FetchRequestBuilder, FetchResult,
    Fetcher, FetcherConfig, FetcherContext, Initiator, MixedContentPolicy, NetEvent, NetObserver,
    ProxyConfig, ProxyRule, RequestId, RequestMode, RequestReference, Resolving, ResourceKind,
    RetryPolicy,
};
use http::Method;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use url::Url;

/// In the path and the query of every URL here, and in no host.
const SECRET: &str = "s3cret";
const TARGET: &str = "/s3cret/page?token=s3cret";

/// Keeps every text the events of a request carry, and refuses the URLs with `refused` in them.
#[derive(Clone, Default)]
struct Texts(Arc<Mutex<Vec<String>>>);

impl Texts {
    fn add(&self, what: &str, text: impl std::fmt::Display) {
        self.0.lock().unwrap().push(format!("{what}: {text}"));
    }

    /// `error` in each way it can be printed, with the errors below it.
    fn add_error(&self, error: &(dyn std::error::Error + 'static)) {
        let mut cur = Some(error);
        while let Some(e) = cur {
            self.add("display", e);
            self.add("debug", format!("{e:?}"));
            cur = e.source();
        }
    }
}

impl NetObserver for Texts {
    fn on_event(&self, ev: NetEvent) {
        match ev {
            NetEvent::Failed { error, .. } => {
                self.add("Failed", format!("{error:#}"));
                self.add("Failed debug", format!("{error:?}"));
                self.add_error(error.as_ref());
            }
            NetEvent::Retrying { reason, .. } => self.add("Retrying", reason),
            NetEvent::Warning { message, .. } | NetEvent::Io { message } => {
                self.add("Warning", message)
            }
            NetEvent::DnsFailed { message, .. } => self.add("DnsFailed", message),
            NetEvent::TlsFailed { error, .. } => self.add_error(&error),
            NetEvent::Blocked { reason, .. } => self.add("Blocked", reason),
            NetEvent::Cancelled { reason, .. } => self.add("Cancelled", reason),
            _ => {}
        }
    }
}

impl FetcherContext for Texts {
    fn observer_for(
        &self,
        _: RequestReference,
        _: RequestId,
        _: ResourceKind,
        _: Initiator,
    ) -> Arc<dyn NetObserver + Send + Sync> {
        Arc::new(self.clone())
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
    fn is_url_allowed(&self, url: &Url) -> bool {
        !url.as_str().contains("refused")
    }
    fn cookie_jar_key(&self, _: RequestReference) -> String {
        String::new()
    }
}

/// Fails every lookup, as the kind it holds.
struct Failing(DnsFailureKind);

impl DnsResolver for Failing {
    fn resolve(&self, _: &str) -> Resolving {
        Box::pin(async { Err("not used".into()) })
    }
    fn lookup(&self, host: &str) -> gosub_sonar::Lookup {
        let failure = DnsFailure::new(self.0, format!("no answer for {host}"));
        Box::pin(async move { Err(failure) })
    }
}

fn config() -> FetcherConfig {
    FetcherConfig {
        proxy: ProxyConfig::Disabled,
        retry: None,
        ..FetcherConfig::default()
    }
}

/// A server that answers each connection with `response` and closes it.
async fn answering(response: &'static [u8]) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let _ = socket.read(&mut [0u8; 4096]).await;
            let _ = socket.write_all(response).await;
        }
    });
    addr
}

/// Fetches `req`, which has to fail, and gives back every text of the failure.
async fn failure(cfg: FetcherConfig, req: FetchRequestBuilder) -> Vec<String> {
    let texts = Texts::default();
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(texts.clone())).unwrap());
    let shutdown = CancellationToken::new();
    tokio::spawn(fetcher.clone().run(shutdown.clone()));
    let error = match fetcher.fetch(req.build()).await {
        FetchResult::Error(e) => e,
        FetchResult::Stream { shared, .. } => {
            let mut body = shared.subscribe_lossless();
            loop {
                match body.next().await {
                    Some(Ok(_)) => {}
                    Some(Err(e)) => break e,
                    None => panic!("the body ended without an error"),
                }
            }
        }
        other => panic!("expected an error, got {other:?}"),
    };
    shutdown.cancel();
    texts.add_error(&error);
    let all = texts.0.lock().unwrap().clone();
    all
}

fn get(url: &str) -> FetchRequestBuilder {
    FetchRequest::builder(Method::GET, Url::parse(url).unwrap())
}

#[tokio::test]
async fn no_text_of_a_failed_request_holds_a_path_or_query() {
    // Hangs up without an answer. A refused connection needs a port nobody holds.
    let hangs_up = format!("http://{}{TARGET}", answering(b"").await);
    let srv = TestServer::new()
        .route("/drop", RouteConfig::drop_mid_body(100, 10_000))
        .route("/drop-late", RouteConfig::drop_mid_body(100_000, 200_000))
        .route("/slow", RouteConfig::delay(Duration::from_secs(5), b"late"))
        .route(
            "/stall",
            RouteConfig::stall_mid_body(100, Duration::from_secs(5)),
        )
        .route(
            "/bad-gzip",
            RouteConfig::ok_with_headers(&[("Content-Encoding", "gzip")], b"not gzip"),
        )
        .route(
            "/bad-location",
            RouteConfig::redirect_absolute(format!("http://[bad{TARGET}")),
        )
        .route(
            "/to-hang-up",
            RouteConfig::redirect_absolute(hangs_up.clone()),
        )
        .route(
            "/to-policy",
            RouteConfig::redirect_to(format!("/refused{TARGET}")),
        )
        .route("/loop", RouteConfig::redirect_self())
        .route("/switch", RouteConfig::status(101, b""))
        .route("/plain", RouteConfig::ok(b"no CORS headers"))
        .route(
            "/no-preflight",
            RouteConfig::cors(CorsRouteOptions {
                allow_origin: "https://page.test".into(),
                allow_credentials: true,
                allow_methods: Some("GET".into()),
                ..CorsRouteOptions::default()
            }),
        )
        .start()
        .await;
    let tls = TestServer::new().tls("localhost").start().await;
    let on = |path: &str| get(srv.url(&format!("{path}?token={SECRET}")).as_str());
    let origin = Url::parse("https://page.test/").unwrap().origin();
    let through = |addr: SocketAddr| FetcherConfig {
        proxy: ProxyConfig::single(format!("http://{addr}/{SECRET}?{SECRET}")),
        ..config()
    };
    let resolver = |kind| FetcherConfig {
        dns_resolver: Some(Arc::new(Failing(kind))),
        ..config()
    };
    let wants_auth = answering(
        b"HTTP/1.1 407 Proxy Authentication Required\r\n\
          Proxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    let refuses = answering(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
    let garbage = answering(b"not http at all\r\n\r\n").await;
    let short = Duration::from_millis(100);

    // What fails, a part of its text, and the request.
    let cases = [
        (
            "no answer",
            "connection closed before message completed",
            config(),
            get(&hangs_up),
        ),
        (
            "proxy refuses the tunnel, retried",
            "Retrying: ",
            through(refuses),
            get(&format!("https://a.test{TARGET}")).with_retry(RetryPolicy {
                max_retries: 1,
                initial_backoff: Duration::from_millis(1),
                ..RetryPolicy::default()
            }),
        ),
        (
            "no answer after a redirect",
            "connection closed before message completed",
            config(),
            on("/to-hang-up"),
        ),
        (
            "name not found",
            "no answer for gone.test",
            resolver(DnsFailureKind::NotFound),
            get(&format!("http://gone.test{TARGET}")),
        ),
        (
            "name refused",
            "refused by DNS policy",
            resolver(DnsFailureKind::Refused),
            get(&format!("http://gone.test{TARGET}")),
        ),
        (
            "address refused",
            "no answer for 127.0.0.1",
            resolver(DnsFailureKind::Other),
            get(&hangs_up),
        ),
        (
            "not http",
            "invalid HTTP version",
            config(),
            get(&format!("http://{garbage}{TARGET}")),
        ),
        (
            "request timeout",
            "operation timed out",
            config(),
            on("/slow").with_req_timeout(short),
        ),
        (
            "streamed, headers timeout",
            "no response headers",
            config(),
            on("/slow").with_streaming(true).with_req_timeout(short),
        ),
        (
            "body idle",
            "read idle timeout",
            config(),
            on("/stall").with_read_idle_timeout(short),
        ),
        ("body cut off", "end of file before", config(), on("/drop")),
        (
            "body cut off after the peek",
            "error reading a body from connection",
            config(),
            on("/drop-late").with_streaming(true),
        ),
        (
            "undecodable body",
            "Invalid gzip header",
            config(),
            on("/bad-gzip"),
        ),
        (
            "invalid Location",
            "invalid IPv6 address",
            config(),
            on("/bad-location"),
        ),
        ("redirect loop", "too many redirects", config(), on("/loop")),
        (
            "unasked 101",
            "101 Switching Protocols",
            config(),
            on("/switch"),
        ),
        (
            "URL the client cannot send",
            "not a valid Uri",
            config(),
            get(&format!("{hangs_up}{}", "x".repeat(70_000))),
        ),
        (
            "URL policy",
            "blocked by URL policy",
            config(),
            on("/refused"),
        ),
        (
            "URL policy after a redirect",
            "blocked by URL policy",
            config(),
            on("/to-policy"),
        ),
        (
            "scheme",
            "unsupported URL scheme",
            config(),
            get(&format!("ftp://files.test{TARGET}")),
        ),
        (
            "scheme without a host",
            "unsupported URL scheme",
            config(),
            get(&format!("data:text/plain,{SECRET}")),
        ),
        (
            "port",
            "bad port",
            config(),
            get(&format!("http://a.test:25{TARGET}")),
        ),
        (
            "mixed content",
            "blocked: mixed content",
            config(),
            get(&format!("http://a.test{TARGET}"))
                .with_origin(origin.clone())
                .with_mixed_content(MixedContentPolicy::Block),
        ),
        (
            "CORS",
            "no Access-Control-Allow-Origin",
            config(),
            on("/plain")
                .with_origin(origin.clone())
                .with_mode(RequestMode::Cors),
        ),
        (
            "preflight refused",
            "method not allowed by preflight",
            config(),
            on("/no-preflight")
                .with_method(Method::DELETE)
                .with_origin(origin.clone())
                .with_mode(RequestMode::Cors),
        ),
        (
            "preflight not sent",
            "CORS preflight request failed",
            config(),
            get(&hangs_up)
                .with_method(Method::DELETE)
                .with_origin(origin.clone())
                .with_mode(RequestMode::Cors),
        ),
        (
            "proxy wants credentials",
            "requires authorization",
            through(wants_auth),
            get(&format!("https://a.test{TARGET}")),
        ),
        (
            "proxy refuses the tunnel",
            "tunnel error",
            through(refuses),
            get(&format!("https://a.test{TARGET}")),
        ),
        (
            "certificate",
            "unknown certificate issuer",
            config(),
            get(tls.url(TARGET).as_str()),
        ),
    ];
    let mut leaks = Vec::new();
    for (case, expected, cfg, req) in cases {
        let texts = failure(cfg, req).await;
        assert!(
            texts.iter().any(|text| text.contains(expected)),
            "{case}: {texts:?}"
        );
        for text in texts {
            let shown: String = text.chars().take(400).collect();
            if text.contains(SECRET) || text.contains("/page") {
                leaks.push(format!("{case} | {shown}"));
            }
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

/// The error names the proxy by its scheme and host, also when its URL does not parse.
#[test]
fn an_unusable_proxy_is_named_without_its_path_or_query() {
    let mut proxies = vec![
        (
            format!("gopher://proxy.test:70{TARGET}"),
            "gopher://proxy.test:70",
        ),
        (format!("http://[bad{TARGET}"), "http://[bad"),
        (format!("http://u:p@[bad{TARGET}"), "http://[bad"),
        (format!("http://[bad?{SECRET}"), "http://[bad"),
        (format!("http://[bad#{SECRET}"), "http://[bad"),
        (format!("[bad{TARGET}"), "[bad"),
        (format!("localhost:99999{TARGET}"), "localhost:99999"),
        (
            format!("proxy.test:70{TARGET}&next=ftp://{SECRET}"),
            "proxy.test:70",
        ),
    ];
    if !cfg!(feature = "socks") {
        proxies.push((
            format!("socks5://proxy.test{TARGET}"),
            "socks5://proxy.test",
        ));
    }
    let mut leaks = Vec::new();
    for (url, named) in proxies {
        for rule in [
            ProxyRule::all(url.as_str()),
            ProxyRule::all(url.as_str()).bypassing("localhost:8080"),
        ] {
            let cfg = FetcherConfig {
                proxy: ProxyConfig::Rules(vec![rule]),
                ..FetcherConfig::default()
            };
            let Err(e) = Fetcher::new(cfg, Arc::new(Texts::default())) else {
                panic!("{url} should be refused");
            };
            for text in [format!("{e:#}"), format!("{e:?}")] {
                if text.contains(SECRET) || !text.contains(&format!("{named}\"")) {
                    leaks.push(text);
                }
            }
        }
    }
    let usable = ProxyRule::all(format!("http://proxy.test:3128{TARGET}"));
    let unfilled = ProxyRule::all(format!("http://${{PROXY_HOST}}:3128{TARGET}"));
    for (rule, expected) in [
        (
            usable.clone().with_custom_auth("a\nb"),
            "proxy \"http://proxy.test:3128\": invalid Proxy-Authorization value",
        ),
        (
            usable.with_basic_auth("u", SECRET.repeat(20_000)),
            "proxy \"http://proxy.test:3128\": the credentials are too long",
        ),
        (
            unfilled,
            "\"http://${PROXY_HOST}:3128\": the HTTP client cannot route through it",
        ),
    ] {
        let cfg = FetcherConfig {
            proxy: ProxyConfig::Rules(vec![rule]),
            ..FetcherConfig::default()
        };
        let e = Fetcher::new(cfg, Arc::new(Texts::default())).err().unwrap();
        for text in [format!("{e:#}"), format!("{e:?}")] {
            if text.contains(SECRET) || !text.contains(expected) {
                leaks.push(text.chars().take(400).collect());
            }
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}
