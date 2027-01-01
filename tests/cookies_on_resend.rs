//! The cookies of a hop that is sent again, after a challenge or a `304` that is not used, seen
//! from a real server: which reach the jar, and which the next send carries. And what other
//! cookies or credentials do to the revalidation of a stored response.

use gosub_sonar::net::fetcher_context::FetcherContext;
use gosub_sonar::{
    AuthChallenge, CacheKey, CookieHop, Credentials, FetchRequest, FetchRequestBuilder,
    FetchResult, Fetcher, FetcherConfig, HttpCache, InMemoryHttpCache, Initiator, NetEvent,
    NetObserver, ProxyConfig, RequestBody, RequestCredentials, RequestId, RequestReference,
    ResourceKind,
};
use http::{header, HeaderMap, Method};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

/// A request as the server got it.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    headers: HeaderMap,
}

impl Seen {
    fn get(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.to_str().unwrap())
    }

    fn conditional(&self) -> bool {
        self.headers.contains_key(header::IF_NONE_MATCH)
            || self.headers.contains_key(header::IF_MODIFIED_SINCE)
    }
}

/// A server that answers each request by its script, given the request and its number from 1:
/// the head of the response without the last line, and its body.
struct Server {
    url: Url,
    seen: Arc<Mutex<Vec<Seen>>>,
}

type Answer = (String, &'static str);

fn answer(head: impl Into<String>, body: &'static str) -> Answer {
    (head.into(), body)
}

impl Server {
    async fn start(script: impl Fn(&Seen, usize) -> Answer + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let mut number = 0;
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (mut head, mut byte) = (Vec::new(), [0; 1]);
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8(head).unwrap();
                let mut lines = head.lines();
                let Some(path) = lines.next().and_then(|l| l.split(' ').nth(1)) else {
                    continue;
                };
                let mut headers = HeaderMap::new();
                for (name, value) in lines.filter_map(|l| l.split_once(": ")) {
                    let name = http::HeaderName::try_from(name).unwrap();
                    headers.append(name, value.parse().unwrap());
                }
                // The bodies here are a few bytes, which fit in one read.
                if headers.contains_key(header::CONTENT_LENGTH) {
                    let _ = stream.read(&mut [0; 64]).await;
                }
                let path = path.to_string();
                let request = Seen { path, headers };
                log.lock().unwrap().push(request.clone());
                number += 1;
                let (head, body) = script(&request, number);
                let length = match head.starts_with("304") {
                    true => String::new(),
                    false => format!("Content-Length: {}\r\n", body.len()),
                };
                let response =
                    format!("HTTP/1.1 {head}\r\n{length}Connection: close\r\n\r\n{body}");
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        Self { url, seen }
    }

    /// Forgets what was sent and received so far.
    fn forget(&self, client: &Client) {
        self.seen.lock().unwrap().clear();
        client.browser.received.lock().unwrap().clear();
    }

    /// The `name` header of each request since the last call, empty where there was none.
    fn sent(&self, name: &str) -> Vec<String> {
        let seen = std::mem::take(&mut *self.seen.lock().unwrap());
        seen.iter().map(|s| s.get(name).to_string()).collect()
    }
}

/// A browser with one cookie jar, which logs in as `user` with password `pass`.
#[derive(Default)]
struct Browser {
    /// What `cookie_jar_key` returns.
    key: &'static str,
    jar: Mutex<Vec<(String, String)>>,
    received: Mutex<Vec<String>>,
    /// The method and path the jar was asked for, and how many URLs came before.
    asked: Mutex<Vec<(Method, String, usize)>>,
    /// Who it logs in as instead.
    login: Mutex<Option<&'static str>>,
    /// Refuses to log in.
    anonymous: bool,
    /// What another request puts in the jar while this one is challenged.
    meanwhile: Option<&'static str>,
    warnings: Arc<Mutex<usize>>,
}

struct CountWarnings(Arc<Mutex<usize>>);

impl NetObserver for CountWarnings {
    fn on_event(&self, event: NetEvent) {
        if matches!(event, NetEvent::Warning { .. }) {
            *self.0.lock().unwrap() += 1;
        }
    }
}

impl Browser {
    fn with(key: &'static str, cookies: &str) -> Self {
        let browser = Self {
            key,
            ..Self::default()
        };
        browser.set(cookies);
        browser
    }

    fn set(&self, cookie: &str) {
        let (pair, attributes) = cookie.split_once(';').unwrap_or((cookie, ""));
        let Some((name, value)) = pair.split_once('=') else {
            return;
        };
        let mut jar = self.jar.lock().unwrap();
        jar.retain(|(n, _)| n != name);
        if !attributes.contains("Max-Age=0") {
            jar.push((name.to_string(), value.to_string()));
        }
    }

    fn received(&self) -> Vec<String> {
        std::mem::take(&mut *self.received.lock().unwrap())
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
        Arc::new(CountWarnings(self.warnings.clone()))
    }
    fn on_ref_active(&self, _: RequestReference) {}
    fn on_ref_done(&self, _: RequestReference) {}
    fn cookie_jar_key(&self, _: RequestReference) -> String {
        self.key.to_string()
    }
    fn cookies_for_hop(&self, _: RequestReference, hop: &CookieHop<'_>) -> Option<String> {
        let path = hop.url.path().to_string();
        let asked = (hop.method.clone(), path, hop.url_list.len());
        self.asked.lock().unwrap().push(asked);
        let jar = self.jar.lock().unwrap();
        let cookies: Vec<_> = jar.iter().map(|(n, v)| format!("{n}={v}")).collect();
        (!cookies.is_empty()).then(|| cookies.join("; "))
    }
    fn on_cookies_received(&self, _: RequestReference, _: &Url, values: &[&str]) {
        for value in values {
            self.set(value);
            self.received.lock().unwrap().push(value.to_string());
        }
    }
    fn on_auth_challenge(&self, challenge: &AuthChallenge) -> Option<Credentials> {
        if let Some(cookie) = self.meanwhile {
            self.set(cookie);
        }
        let user = self.login.lock().unwrap().unwrap_or("user");
        (!self.anonymous && challenge.attempt == 0).then(|| Credentials::basic(user, "pass"))
    }
}

struct Client {
    browser: Arc<Browser>,
    cache: Arc<InMemoryHttpCache>,
    fetcher: Arc<Fetcher>,
    shutdown: CancellationToken,
}

impl Client {
    fn new(browser: Browser) -> Self {
        Self::with(browser, ProxyConfig::Disabled)
    }

    fn with(browser: Browser, proxy: ProxyConfig) -> Self {
        let (browser, cache) = (Arc::new(browser), Arc::new(InMemoryHttpCache::new()));
        let config = FetcherConfig {
            proxy,
            cache: Some(cache.clone()),
            ..FetcherConfig::default()
        };
        let fetcher = Arc::new(Fetcher::new(config, browser.clone()).unwrap());
        let shutdown = CancellationToken::new();
        tokio::spawn(fetcher.clone().run(shutdown.clone()));
        Self {
            browser,
            cache,
            fetcher,
            shutdown,
        }
    }

    /// The status and body of the response, and whether the cache answered.
    async fn send(&self, request: FetchRequestBuilder) -> (u16, String, bool) {
        let result = self.fetcher.fetch(request.build());
        match tokio::time::timeout(Duration::from_secs(20), result).await {
            Ok(FetchResult::Buffered { meta, body }) => {
                let body = String::from_utf8(body.to_vec()).unwrap();
                (meta.status, body, meta.from_cache)
            }
            other => panic!("expected a response, got {other:?}"),
        }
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

fn omit(url: &Url) -> FetchRequestBuilder {
    get(url).with_credentials(RequestCredentials::Omit)
}

const DATED: &str = "Last-Modified: Thu, 01 Jan 2026 00:00:00 GMT\r\nCache-Control: max-age=0";
const CHALLENGE: &str = "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"";
const PROXY_CHALLENGE: &str = "407 Proxy Authentication Required\r\n\
     Proxy-Authenticate: Basic realm=\"p\"";

/// A server whose `401` starts a new session, and that takes no other from then on.
async fn renewing_server(cookie: &'static str, expected: &'static str) -> Server {
    Server::start(move |request, _| {
        if request.get("authorization").is_empty() {
            answer(format!("{CHALLENGE}\r\nSet-Cookie: {cookie}"), "")
        } else if request.get("cookie") == expected {
            answer("200 OK", "in")
        } else {
            answer("403 Forbidden", "old session")
        }
    })
    .await
}

/// The cookies a `401` sets go out with the credentials. A `Cookie` the caller set for this URL
/// stays on every send of it instead; the jar still gets what the `401` set.
#[tokio::test]
async fn an_answered_challenge_goes_out_with_the_cookies_it_set() {
    // The caller's own `Cookie`, the jar, what the `401` sets, and what the two sends carry.
    for (own, jar, set, first, second) in [
        ("", "sid=1", "sid=2; Path=/", "sid=1", "sid=2"),
        ("", "", "sid=2", "", "sid=2"),
        ("", "sid=1", "other=2", "sid=1", "sid=1; other=2"),
        ("", "sid=1", "sid=; Max-Age=0", "sid=1", ""),
        ("own=1", "sid=1", "sid=2", "own=1", "own=1"),
    ] {
        for method in [Method::GET, Method::POST] {
            let server = renewing_server(set, second).await;
            let client = Client::new(Browser::with("jar", jar));
            let mut request = get(&server.url).with_method(method.clone());
            if method == Method::POST {
                request = request.with_body(RequestBody::text("body"));
            }
            if !own.is_empty() {
                let own = HeaderMap::from_iter([(header::COOKIE, own.parse().unwrap())]);
                request = request.with_headers(own);
            }
            let (status, ..) = client.send(request).await;
            assert_eq!(status, 200, "{method} {own:?} {jar:?} {set:?}");
            assert_eq!(server.sent("cookie"), [first, second]);
            assert_eq!(client.browser.received(), [set]);
            // About the same hop each time.
            let asked = client.browser.asked.lock().unwrap();
            let times = if own.is_empty() { 2 } else { 0 };
            assert_eq!(*asked, vec![(method.clone(), "/".to_string(), 0); times]);
        }
    }
}

/// Cookies the client cannot send are left out of the resend, which does not fall back on the
/// ones from before.
#[tokio::test]
async fn cookies_that_became_unusable_are_not_sent() {
    let server = renewing_server("other=2", "").await;
    let client = Client::new(Browser {
        meanwhile: Some("sid=a\u{1}b"),
        ..Browser::with("jar", "sid=1")
    });
    let (status, ..) = client.send(get(&server.url)).await;
    assert_eq!(status, 200);
    assert_eq!(server.sent("cookie"), ["sid=1", ""]);
    assert_eq!(*client.browser.warnings.lock().unwrap(), 1);
}

/// A first response that is stored, and stale at once.
const STALE: &str = "200 OK\r\nETag: \"1\"\r\nCache-Control: max-age=0\r\nSet-Cookie: sid=1";

/// A `304` that names another version is not used, but its cookies are: they reach the jar once,
/// and the request without conditions carries them.
#[tokio::test]
async fn the_cookies_of_a_contradicting_304_are_kept_and_sent() {
    for (mode, sent, received) in [
        (RequestCredentials::Include, ["sid=1", "sid=2"], 1),
        (RequestCredentials::Omit, ["", ""], 0),
    ] {
        let server = Server::start(|request, number| match number {
            1 => answer(STALE, "old"),
            _ if request.conditional() => {
                answer("304 Not Modified\r\nETag: \"2\"\r\nSet-Cookie: sid=2", "")
            }
            _ => answer("200 OK\r\nETag: \"2\"", "new"),
        })
        .await;
        let client = Client::new(Browser::with("jar", "sid=0"));
        let request = || get(&server.url).with_credentials(mode);
        client.send(request()).await;
        server.forget(&client);
        let (status, body, from_cache) = client.send(request()).await;
        assert_eq!((status, &*body, from_cache), (200, "new", false));
        assert_eq!(server.sent("cookie"), sent, "{mode:?}");
        assert_eq!(client.browser.received(), vec!["sid=2"; received]);
    }
}

/// As above, for a `304` whose headers would make the entry too large.
#[tokio::test]
async fn the_cookies_of_an_outgrowing_304_are_kept_and_sent() {
    let server = Server::start(|request, number| match number {
        1 => answer(STALE, "old"),
        _ if request.conditional() => answer(
            "304 Not Modified\r\nETag: \"1\"\r\nX-More: 1\r\nSet-Cookie: sid=2",
            "",
        ),
        _ => answer("200 OK\r\nETag: \"1\"", "new"),
    })
    .await;
    let client = Client::new(Browser::with("jar", ""));
    client.send(get(&server.url)).await;
    server.forget(&client);
    // As many header lines as an entry may have.
    let key = CacheKey::new(&Method::GET, &server.url).in_partition("jar");
    let mut entry = (*client.cache.get(&key)[0]).clone();
    for i in entry.headers.len()..6000 {
        let name = http::HeaderName::try_from(format!("x-{i}")).unwrap();
        entry.headers.insert(name, "v".parse().unwrap());
    }
    client.cache.put(key, Arc::new(entry));

    let (_, body, from_cache) = client.send(get(&server.url)).await;
    assert_eq!((&*body, from_cache), ("new", false));
    assert_eq!(server.sent("cookie"), ["sid=1", "sid=2"]);
    assert_eq!(client.browser.received(), ["sid=2"]);
}

/// A `304` that is not used, then a `401`, then a redirect, each with a cookie.
#[tokio::test]
async fn every_send_of_a_chain_has_the_cookies_set_before_it() {
    let server = Server::start(|request, number| match number {
        1 => answer(STALE, "old"),
        _ if request.path == "/next" => answer("200 OK", "in"),
        _ if request.conditional() => {
            answer("304 Not Modified\r\nETag: \"2\"\r\nSet-Cookie: sid=2", "")
        }
        _ if request.get("authorization").is_empty() => {
            answer(format!("{CHALLENGE}\r\nSet-Cookie: sid=3"), "")
        }
        _ => answer("302 Found\r\nLocation: /next\r\nSet-Cookie: sid=4", ""),
    })
    .await;
    let client = Client::new(Browser::with("jar", ""));
    client.send(get(&server.url)).await;
    server.forget(&client);
    let (_, body, _) = client.send(get(&server.url)).await;
    assert_eq!(body, "in");
    assert_eq!(server.sent("cookie"), ["sid=1", "sid=2", "sid=3", "sid=4"]);
    assert_eq!(client.browser.received(), ["sid=2", "sid=3", "sid=4"]);
}

/// The cookies of a proxy's `407` to an `http` request go in the jar, answered or not, as Fetch has
/// it. The request that follows an answered one has them, and what the jar got meanwhile.
#[tokio::test]
async fn an_answered_proxy_challenge_goes_out_with_the_cookies_it_set() {
    for anonymous in [false, true] {
        let proxy = Server::start(|request, _| {
            if request.get("proxy-authorization").is_empty() {
                answer(format!("{PROXY_CHALLENGE}\r\nSet-Cookie: sid=2"), "")
            } else {
                answer("200 OK\r\nSet-Cookie: own=1", "in")
            }
        })
        .await;
        let browser = Browser {
            anonymous,
            meanwhile: Some("tab=1"),
            ..Browser::with("jar", "sid=1")
        };
        let client = Client::with(browser, ProxyConfig::single(proxy.url.as_str()));
        let (status, ..) = client
            .send(get(&Url::parse("http://site.test/").unwrap()))
            .await;
        if anonymous {
            assert_eq!(status, 407);
            assert_eq!(proxy.sent("cookie"), ["sid=1"]);
            assert_eq!(client.browser.received(), ["sid=2"]);
        } else {
            assert_eq!(status, 200);
            assert_eq!(proxy.sent("cookie"), ["sid=1", "tab=1; sid=2"]);
            assert_eq!(client.browser.received(), ["sid=2", "own=1"]);
        }
    }
}

/// With a jar that has no key, a response that no cookies went out for is stored for everyone.
/// One to the cookies a `304` set is not.
#[tokio::test]
async fn a_response_to_the_new_cookies_is_stored_for_their_jar() {
    let server = Server::start(|request, number| match request.get("cookie") {
        _ if number == 1 => answer("200 OK\r\nETag: \"1\"\r\nCache-Control: max-age=0", "old"),
        "" if request.conditional() => {
            answer("304 Not Modified\r\nETag: \"2\"\r\nSet-Cookie: sid=2", "")
        }
        "" => answer("200 OK\r\nCache-Control: max-age=600", "public"),
        _ => answer("200 OK\r\nCache-Control: max-age=600", "private"),
    })
    .await;
    let client = Client::new(Browser::with("", ""));
    client.send(get(&server.url)).await;
    let (_, body, _) = client.send(get(&server.url)).await;
    assert_eq!(body, "private");
    let (_, body, from_cache) = client.send(omit(&server.url)).await;
    assert_eq!((&*body, from_cache), ("public", false));
    let (_, body, from_cache) = client.send(get(&server.url)).await;
    assert_eq!((&*body, from_cache), ("private", true));
}

/// `Vary: Cookie` selects a stored response by the cookies that went out for it.
#[tokio::test]
async fn vary_cookie_records_the_cookies_of_the_resend() {
    let server = Server::start(|request, _| {
        if request.get("cookie") == "sid=1" && request.get("authorization").is_empty() {
            return answer(format!("{CHALLENGE}\r\nSet-Cookie: sid=2"), "");
        }
        answer("200 OK\r\nCache-Control: max-age=600\r\nVary: Cookie", "in")
    })
    .await;
    let client = Client::new(Browser::with("jar", "sid=1"));
    client.send(get(&server.url)).await;
    let (_, _, from_cache) = client.send(get(&server.url)).await;
    assert!(from_cache, "the same cookies again");
    client.browser.set("sid=1");
    let (_, _, from_cache) = client.send(get(&server.url)).await;
    assert!(!from_cache, "the cookies from before the `401`");
}

/// A response looked up by the cookies from before a proxy's `407` is not revalidated with the ones
/// from after it: its date is the same for every session, so a `304` would hand out the body of the
/// old one. One that does not vary on the cookies still is.
#[tokio::test]
async fn a_resend_with_other_cookies_leaves_the_old_ones_entry() {
    // The jar's key, the `Vary`, the jar before the `407` and after, and what is then answered.
    for (key, vary, before, after, body) in [
        ("jar", "Vary: Cookie\r\n", "sid=1", "sid=2", "sid=2"),
        ("jar", "Vary: Accept\r\n", "sid=1", "sid=2", "sid=1"),
        ("", "", "sid=1", "sid=2", "sid=1"),
        // The same cookies still select it.
        ("jar", "Vary: Cookie\r\n", "sid=1", "sid=1", "sid=1"),
        // Another partition of the cache.
        ("", "", "sid=1", "sid=; Max-Age=0", "none"),
    ] {
        let proxy = Server::start(move |request, number| {
            if number > 1 && request.get("proxy-authorization").is_empty() {
                return answer(format!("{PROXY_CHALLENGE}\r\nSet-Cookie: {after}"), "");
            }
            if request.conditional() {
                return answer(format!("304 Not Modified\r\n{DATED}"), "");
            }
            let body = match request.get("cookie") {
                "sid=1" => "sid=1",
                "sid=2" => "sid=2",
                _ => "none",
            };
            answer(format!("200 OK\r\n{vary}{DATED}"), body)
        })
        .await;
        let config = ProxyConfig::single(proxy.url.as_str());
        let client = Client::with(Browser::with(key, before), config);
        let url = Url::parse("http://site.test/").unwrap();
        client.send(get(&url)).await;
        let (_, got, confirmed) = client.send(get(&url)).await;
        assert_eq!(got, body, "{key:?} {vary:?} {after:?}");
        assert_eq!(confirmed, body == "sid=1", "{key:?} {vary:?} {after:?}");
    }
}

/// A server that compares dates only, and has a page with the same date for each login.
fn by_date(request: &Seen, headers: &str, body: &'static str) -> Answer {
    if request.headers.contains_key(header::IF_MODIFIED_SINCE) {
        return answer(format!("304 Not Modified\r\n{DATED}"), "");
    }
    answer(format!("200 OK\r\n{headers}"), body)
}

/// A response stored for one login, or for none, is not revalidated by its date or a weak `ETag`
/// with the credentials that answer a `401`: that would hand out its body to another login, and
/// store it there. By a strong `ETag` it still is, as that names one body.
#[tokio::test]
async fn a_resend_with_other_credentials_confirms_the_old_entry_by_a_strong_tag_only() {
    const TAG: &str = "ETag: \"1\"";
    const WEAK: &str = "ETag: W/\"1\"";
    const STALE: &str = "Cache-Control: max-age=0";
    const PER_LOGIN: &str = "Vary: Authorization";
    const PER_COOKIE: &str = "Vary: Cookie";
    // Who the caller logs in as, before the browser does as `user`. The headers of the stored
    // response, whether the server compares tags, what the `401` sets, and if the old body is used.
    for (caller, headers, tags, set, kept) in [
        ("", vec![DATED], false, "sid=1", false),
        ("alice", vec![DATED], false, "sid=1", false),
        ("alice", vec![PER_LOGIN, DATED], false, "sid=1", false),
        ("user", vec![DATED], false, "sid=1", true),
        ("", vec![TAG, DATED], false, "sid=1", false),
        ("alice", vec![TAG, DATED], false, "sid=1", false),
        ("", vec![TAG, DATED], true, "sid=1", true),
        ("alice", vec![TAG, DATED], true, "sid=1", true),
        ("alice", vec![TAG, STALE], true, "sid=1", true),
        ("alice", vec![WEAK, DATED], true, "sid=1", false),
        ("alice", vec![WEAK, STALE], true, "sid=1", false),
        ("user", vec![WEAK, STALE], true, "sid=1", true),
        // Other cookies as well, which the response varies on.
        ("alice", vec![TAG, PER_COOKIE, DATED], true, "sid=2", false),
    ] {
        let headers = headers.join("\r\n");
        let case = format!("{caller:?} {headers:?} {tags} {set:?}");
        let server = Server::start(move |request, number| {
            if number == 2 {
                assert!(request.conditional());
                return answer(format!("{CHALLENGE}\r\nSet-Cookie: {set}"), "");
            }
            if tags && !request.get("if-none-match").is_empty() {
                return answer(format!("304 Not Modified\r\n{headers}"), "");
            }
            by_date(request, &headers, if number == 1 { "old" } else { "new" })
        })
        .await;
        let client = Client::new(Browser::with("jar", "sid=1"));
        let request = || {
            let mut own = HeaderMap::new();
            if !caller.is_empty() {
                let value = Credentials::basic(caller, "pass").header_value().unwrap();
                own.insert(header::AUTHORIZATION, value);
            }
            get(&server.url).with_headers(own)
        };
        client.send(request()).await;
        let (status, body, confirmed) = client.send(request()).await;
        let expected = if kept { "old" } else { "new" };
        assert_eq!((status, &*body, confirmed), (200, expected, kept), "{case}");
    }
}

/// The same for credentials the fetcher sent upfront, which the server no longer takes.
#[tokio::test]
async fn another_login_than_the_one_sent_upfront_gets_its_own_response() {
    let value = |user| Credentials::basic(user, "pass").header_value().unwrap();
    let (alice, user) = (value("alice"), value("user"));
    let server =
        Server::start(
            move |request, number| match request.headers.get(header::AUTHORIZATION) {
                Some(sent) if *sent == alice && number == 2 => by_date(request, DATED, "alice"),
                Some(sent) if *sent == user => by_date(request, DATED, "user"),
                _ => answer(CHALLENGE, ""),
            },
        )
        .await;
    let client = Client::new(Browser::with("jar", "sid=1"));
    *client.browser.login.lock().unwrap() = Some("alice");
    let (_, body, _) = client.send(get(&server.url)).await;
    assert_eq!(body, "alice");
    *client.browser.login.lock().unwrap() = None;
    let (status, body, confirmed) = client.send(get(&server.url)).await;
    assert_eq!((status, &*body, confirmed), (200, "user", false));
    let sent = server.sent("authorization");
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[1], sent[2], "upfront");
}
