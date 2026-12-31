//! Programmatic proxy configuration for the [`Fetcher`].
//!
//! Without configuration the fetcher reads the `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` /
//! `NO_PROXY` environment variables -- see [`ProxyConfig::System`]. An embedder that has its own proxy settings (a browser's network
//! preferences, a PAC-derived result, a per-profile override) sets
//! [`FetcherConfig::proxy`] instead, which takes the environment out of the picture entirely.
//!
//! ```no_run
//! use gosub_sonar::{FetcherConfig, ProxyConfig, ProxyRule};
//!
//! let cfg = FetcherConfig {
//!     proxy: ProxyConfig::Rules(vec![
//!         ProxyRule::all("http://proxy.corp:8080")
//!             .with_basic_auth("alice", "hunter2")
//!             .bypassing("localhost, 10.0.0.0/8, .internal.corp"),
//!     ]),
//!     ..FetcherConfig::default()
//! };
//! ```
//!
//! Native-only: on `wasm32` the browser's `fetch()` applies the user's own proxy settings and
//! offers no way to override them, so this module is not compiled there.
//!
//! [`Fetcher`]: crate::net::fetcher::Fetcher
//! [`FetcherConfig::proxy`]: crate::net::fetcher::FetcherConfig::proxy

use crate::net::utils::header_value;
use anyhow::Context;
use hyper_util::client::proxy::matcher as proxy_matcher;
use std::ffi::OsString;
use std::sync::Arc;
use url::Url;

/// Which request URLs a [`ProxyRule`] applies to.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum ProxyScope {
    /// Only `http://` request URLs.
    Http,
    /// Only `https://` request URLs. Requests are tunnelled through the proxy with `CONNECT`.
    Https,
    /// Every request URL, whatever its scheme. The default.
    #[default]
    All,
}

/// Credentials presented to the proxy itself, sent as `Proxy-Authorization`.
///
/// This is separate from any authentication the *origin server* asks for. Credentials embedded
/// in the proxy URL (`http://user:pass@proxy:8080`) work too, but anything needing escaping is
/// easier to get right here.
#[derive(Clone, Eq, PartialEq)]
pub enum ProxyAuth {
    /// `Proxy-Authorization: Basic <base64(username:password)>`.
    Basic {
        /// Username presented to the proxy.
        username: String,
        /// Password presented to the proxy.
        password: String,
    },
    /// A verbatim `Proxy-Authorization` header value, for schemes other than Basic
    /// (e.g. `"Bearer <token>"`). Rejected at [`Fetcher::new`](crate::net::fetcher::Fetcher::new)
    /// if it is not a valid header value.
    Custom(String),
}

/// One proxy: where it lives, which requests go through it, and which hosts bypass it.
#[derive(Clone, Eq, PartialEq)]
pub struct ProxyRule {
    /// Which request URLs this rule applies to.
    pub scope: ProxyScope,
    /// The proxy's own URL, e.g. `http://proxy.corp:8080`. `http` and `https` proxies are always
    /// supported; `socks4`, `socks5`, and `socks5h` need the crate's `socks` feature. A host that
    /// is not ASCII is written as punycode. A URL that does not parse, is unsupported, or that the
    /// HTTP client could not route through is reported by
    /// [`Fetcher::new`](crate::net::fetcher::Fetcher::new).
    pub url: String,
    /// Credentials for the proxy, if it demands any.
    pub auth: Option<ProxyAuth>,
    /// Hosts that bypass this proxy, in `NO_PROXY` syntax: comma-separated entries, each a
    /// domain (matching that domain and its subdomains), an IP address, a CIDR block, or `*` for
    /// everything. An IPv6 address may be in brackets (`[::1]`), a domain may end in a dot, and
    /// an entry may name a port (`localhost:8080`, `[::1]:8080`) to bypass that port only.
    /// `None` sends every in-scope request through the proxy — note that this does
    /// *not* fall back to the `NO_PROXY` environment variable, since configuring a rule
    /// programmatically opts out of the environment entirely.
    pub no_proxy: Option<String>,
}

impl std::fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::Custom(_) => f.write_str("Custom(<redacted>)"),
        }
    }
}

impl std::fmt::Debug for ProxyRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyRule")
            .field("scope", &self.scope)
            .field("url", &without_userinfo(&self.url))
            .field("auth", &self.auth)
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

impl ProxyRule {
    /// A rule routing every request through `url`, whatever the scheme.
    pub fn all(url: impl Into<String>) -> Self {
        Self::new(ProxyScope::All, url)
    }

    /// A rule routing `http://` requests through `url`.
    pub fn http(url: impl Into<String>) -> Self {
        Self::new(ProxyScope::Http, url)
    }

    /// A rule routing `https://` requests through `url`.
    pub fn https(url: impl Into<String>) -> Self {
        Self::new(ProxyScope::Https, url)
    }

    /// A rule with an explicit scope, no credentials, and no bypass list.
    pub fn new(scope: ProxyScope, url: impl Into<String>) -> Self {
        Self {
            scope,
            url: url.into(),
            auth: None,
            no_proxy: None,
        }
    }

    /// Present `username` / `password` to the proxy via `Proxy-Authorization: Basic`.
    #[must_use]
    pub fn with_basic_auth(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.auth = Some(ProxyAuth::Basic {
            username: username.into(),
            password: password.into(),
        });
        self
    }

    /// Present a verbatim `Proxy-Authorization` header value, e.g. `"Bearer <token>"`.
    #[must_use]
    pub fn with_custom_auth(mut self, header_value: impl Into<String>) -> Self {
        self.auth = Some(ProxyAuth::Custom(header_value.into()));
        self
    }

    /// Exempt hosts from this proxy, in `NO_PROXY` syntax — see [`ProxyRule::no_proxy`].
    #[must_use]
    pub fn bypassing(mut self, no_proxy: impl Into<String>) -> Self {
        self.no_proxy = Some(no_proxy.into());
        self
    }

    /// Translate into a `reqwest::Proxy`, failing on an unusable proxy URL or auth header.
    fn to_reqwest(&self) -> anyhow::Result<reqwest::Proxy> {
        // reqwest accepts a socks URL whether or not its own `socks` feature is on, and without
        // it quietly falls back to speaking HTTP at the socks port — a connect-time failure with
        // nothing pointing at the cause. Reject it here, while there is still a URL to name.
        let scheme = proxy_scheme(&self.url);
        let socks = matches!(scheme.as_str(), "socks4" | "socks4a" | "socks5" | "socks5h");
        #[cfg(not(feature = "socks"))]
        anyhow::ensure!(
            !socks,
            "proxy URL {:?} needs the `socks` cargo feature",
            proxy_name(&self.url)
        );
        // reqwest takes any other scheme too, and then never routes through it: `socks://` or a
        // typo would send the rule's traffic direct.
        anyhow::ensure!(
            socks || matches!(scheme.as_str(), "http" | "https"),
            "proxy URL {:?} has an unsupported scheme",
            proxy_name(&self.url)
        );

        let mut proxy_url = self
            .parse_url()
            .with_context(|| format!("unusable proxy URL {:?}", proxy_name(&self.url)))?;
        // The matcher skips a proxy it cannot parse, and the request goes direct. The client and
        // this module each match with one of these two URLs, so it has to take both; the
        // credentials count towards the length it takes.
        anyhow::ensure!(
            matcher_accepts(&proxy_url),
            "unusable proxy URL {:?}: the HTTP client cannot route through it",
            proxy_name(&self.url)
        );
        let credentialed = self.with_credentials(proxy_url.clone());
        anyhow::ensure!(
            credentialed.as_ref().is_some_and(matcher_accepts),
            "proxy {:?}: the credentials are too long",
            proxy_name(&self.url)
        );

        // A bypass entry with a port is beyond the matcher, which only knows hosts: such a rule
        // decides per request itself, with the same answer `intercept_any` gives.
        let mut proxy = if self.port_entries().is_empty() {
            match self.scope {
                ProxyScope::Http => reqwest::Proxy::http(proxy_url),
                ProxyScope::Https => reqwest::Proxy::https(proxy_url),
                ProxyScope::All => reqwest::Proxy::all(proxy_url),
            }
            // Only the cause: the errors around it name the whole URL.
            .map_err(|e| {
                anyhow::anyhow!("{}", anyhow::Error::from(e).root_cause())
                    .context(format!("unusable proxy URL {:?}", proxy_name(&self.url)))
            })?
        } else {
            // The socks connector takes credentials from the proxy URL only, not from the header
            // `basic_auth` keeps for a custom proxy below.
            if proxy_url.scheme().starts_with("socks") {
                if let Some(url) = credentialed {
                    proxy_url = url;
                }
            }
            let rule = self.clone();
            reqwest::Proxy::custom(move |url: &Url| {
                let dst: http::Uri = url.as_str().parse().ok()?;
                rule.intercept_any(proxy_url.clone(), &dst)
                    .map(|_| proxy_url.clone())
            })
        };

        match self.auth {
            // `basic_auth` puts the pair in the proxy URL, which the matcher percent-decodes, so
            // it goes in encoded. A rule with a port entry is matched by a closure instead, and
            // reqwest encodes the pair into the header as given.
            Some(ProxyAuth::Basic {
                ref username,
                ref password,
            }) => {
                proxy = if self.port_entries().is_empty() {
                    proxy.basic_auth(&userinfo_encoded(username), &userinfo_encoded(password))
                } else {
                    proxy.basic_auth(username, password)
                }
            }
            Some(ProxyAuth::Custom(ref value)) => {
                let header = header_value(value).with_context(|| {
                    format!(
                        "proxy {:?}: invalid Proxy-Authorization value",
                        proxy_name(&self.url)
                    )
                })?;
                proxy = proxy.custom_http_auth(header);
            }
            None => {}
        }

        if let Some(list) = self.bypass_list() {
            proxy = proxy.no_proxy(reqwest::NoProxy::from_string(&list));
        }

        Ok(proxy)
    }

    /// The `Proxy-Authorization` this rule would put on a plain-`http` request to `dst`, or
    /// `None` when the rule does not apply to it or carries no credentials.
    ///
    /// Matched with `hyper_util`'s proxy matcher, built exactly as `reqwest::Proxy` builds it,
    /// rather than by re-deciding scope and `no_proxy` here: the answer has to be the client's
    /// answer, and a second implementation of CIDR and domain-suffix matching would be a second
    /// chance to disagree with it. Getting it wrong does not merely misreport a header -- it
    /// sends credentials to a host that was never meant to see them.
    fn non_tunnel_authorization(&self, dst: &http::Uri) -> Option<http::HeaderValue> {
        // Without `auth`, credentials in the rule's URL stay where they are.
        let proxy_url = self.with_credentials(self.proxy_url()?)?;
        let intercept = self.intercept(proxy_url, dst)?;
        match self.auth {
            Some(ProxyAuth::Custom(ref value)) => header_value(value),
            Some(ProxyAuth::Basic { .. }) | None => intercept.basic_auth().cloned(),
        }
    }

    /// `proxy_url` with this rule's `Basic` credentials in it, where `reqwest::Proxy::basic_auth`
    /// puts them, encoded as `to_reqwest` encodes them, so the matcher derives the same header
    /// from the same place. Without `Basic` credentials it is returned as it is.
    fn with_credentials(&self, mut proxy_url: Url) -> Option<Url> {
        if let Some(ProxyAuth::Basic {
            ref username,
            ref password,
        }) = self.auth
        {
            proxy_url.set_username(&userinfo_encoded(username)).ok()?;
            proxy_url
                .set_password(Some(&userinfo_encoded(password)))
                .ok()?;
        }
        Some(proxy_url)
    }

    /// The http(s) proxy this rule routes a plain-`http` request to `dst` through, without
    /// credentials; `None` if the rule does not apply or names a socks proxy.
    fn non_tunnel_proxy(&self, dst: &http::Uri) -> Option<Url> {
        let proxy_url = self.proxy_url()?;
        let intercept = self.intercept(proxy_url, dst)?;
        let mut proxy = Url::parse(&intercept.uri().to_string()).ok()?;
        let _ = proxy.set_username("");
        let _ = proxy.set_password(None);
        Some(proxy)
    }

    /// Match `dst` with `hyper_util`'s matcher, as `reqwest::Proxy` does. Socks proxies are
    /// filtered out: they authenticate in their own handshake and send no header.
    fn intercept(&self, proxy_url: Url, dst: &http::Uri) -> Option<proxy_matcher::Intercept> {
        let intercept = self.intercept_any(proxy_url, dst)?;
        matches!(intercept.uri().scheme_str(), Some("http") | Some("https")).then_some(intercept)
    }

    /// Whether this rule sends a request to `dst` through its proxy, of any kind.
    fn routes(&self, dst: &http::Uri) -> bool {
        self.proxy_url()
            .and_then(|proxy_url| self.intercept_any(proxy_url, dst))
            .is_some()
    }

    /// [`parse_url`](Self::parse_url), or `None` when the URL does not parse.
    fn proxy_url(&self) -> Option<Url> {
        self.parse_url().ok()
    }

    /// The proxy URL as reqwest reads it: one without a host, or that does not parse as
    /// absolute (`127.0.0.1:8080`, `proxy.corp:8080`), is taken as `http://` plus the text, and a
    /// socks URL without a port gets 1080. Parsed any other way, a rule reqwest routes through
    /// would not route here, and the next rule's credentials would go to its proxy.
    ///
    /// On top of that a socks host that is not ASCII is written as punycode, see
    /// [`socks_host_to_ascii`].
    fn parse_url(&self) -> Result<Url, url::ParseError> {
        match Url::parse(&self.url) {
            Ok(mut url) if url.has_host() => {
                if matches!(url.scheme(), "socks4" | "socks4a" | "socks5" | "socks5h") {
                    if url.port().is_none() {
                        let _ = url.set_port(Some(1080));
                    }
                    socks_host_to_ascii(&mut url)?;
                }
                Ok(url)
            }
            Ok(_) | Err(url::ParseError::RelativeUrlWithoutBase) => {
                let url = Url::parse(&format!("http://{}", self.url))?;
                if url.has_host() {
                    Ok(url)
                } else {
                    Err(url::ParseError::EmptyHost)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// [`intercept`](Self::intercept) without the filter: socks proxies match too.
    fn intercept_any(&self, proxy_url: Url, dst: &http::Uri) -> Option<proxy_matcher::Intercept> {
        if self.bypassed_by_port(dst) {
            return None;
        }
        let builder = proxy_matcher::Matcher::builder();
        let builder = match self.scope {
            ProxyScope::Http => builder.http(proxy_url.to_string()),
            ProxyScope::Https => builder.https(proxy_url.to_string()),
            ProxyScope::All => builder.all(proxy_url.to_string()),
        };
        builder
            .no(self.bypass_list().unwrap_or_default())
            .build()
            .intercept(dst)
    }

    /// The bypass list as the matcher is given it, by the client and by this module alike, so
    /// the two cannot disagree. Entries are read the way other tools write them:
    ///
    /// - `*` is spelled out to also cover IP addresses: the matcher checks an IP host against IP
    ///   entries only, so a bare `*` let `http://127.0.0.1/` through the proxy though it is
    ///   documented, and curl's `NO_PROXY` has it, as everything.
    /// - an IPv6 address may come in brackets, as in a URL: `[::1]`.
    /// - a name may end in a dot, and covers the name with or without one.
    /// - an entry with a port (`localhost:8080`, `[::1]:8080`) is left out here and checked by
    ///   [`bypassed_by_port`](Self::bypassed_by_port): it bypasses that port only.
    fn bypass_list(&self) -> Option<String> {
        let list = self.no_proxy.as_ref()?;
        let mut entries: Vec<String> = Vec::new();
        for entry in bypass_entries(list) {
            match entry {
                BypassEntry::Everything => {
                    entries.extend(["*", "0.0.0.0/0", "::/0"].map(String::from))
                }
                BypassEntry::Host { host, port: None } => {
                    if host.parse::<std::net::IpAddr>().is_err() {
                        entries.push(format!("{host}."));
                    }
                    entries.push(host);
                }
                BypassEntry::Host { port: Some(_), .. } => {}
                BypassEntry::Verbatim(entry) => entries.push(entry),
            }
        }
        Some(entries.join(","))
    }

    /// The bypass entries that name a port.
    fn port_entries(&self) -> Vec<(String, u16)> {
        self.no_proxy
            .as_deref()
            .map(bypass_entries)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|entry| match entry {
                BypassEntry::Host {
                    host,
                    port: Some(port),
                } => Some((host, port)),
                _ => None,
            })
            .collect()
    }

    /// Whether `dst` is exempt through an entry with a port: the same address, or the same name
    /// or a subdomain of it, on that port. A request without a port has its scheme's.
    fn bypassed_by_port(&self, dst: &http::Uri) -> bool {
        let Some(host) = dst.host() else {
            return false;
        };
        let host = normalize_host(host);
        let ip = host.parse::<std::net::IpAddr>().ok();
        let port = dst.port_u16().unwrap_or(match dst.scheme_str() {
            Some("https") => 443,
            _ => 80,
        });
        self.port_entries().iter().any(|(entry, entry_port)| {
            *entry_port == port
                && match (entry.parse::<std::net::IpAddr>(), ip) {
                    (Ok(entry), Some(ip)) => entry == ip,
                    (Err(_), None) => {
                        let entry = entry.trim_start_matches('.');
                        host == entry || host.ends_with(&format!(".{entry}"))
                    }
                    _ => false,
                }
        })
    }
}

/// Write the host of a socks URL the way `Url` writes an http one: percent-decoded, and as
/// punycode. For a scheme it does not know, `Url` only percent-encodes what is not ASCII, and the
/// matcher takes no `%` in a host.
fn socks_host_to_ascii(url: &mut Url) -> Result<(), url::ParseError> {
    let Some(host) = url.host_str().filter(|host| host.contains('%')) else {
        return Ok(());
    };
    let host = url::Host::parse(host)?.to_string();
    url.set_host(Some(&host))
}

/// Whether the client would route through `proxy_url`, asked of the matcher it routes by.
fn matcher_accepts(proxy_url: &Url) -> bool {
    proxy_matcher::Matcher::builder()
        .all(proxy_url.to_string())
        .build()
        .intercept(&http::Uri::from_static("http://example.com/"))
        .is_some()
}

/// One entry of a bypass list.
enum BypassEntry {
    /// `*`.
    Everything,
    /// A name or an IP address, without brackets or a trailing dot, perhaps with a port.
    Host { host: String, port: Option<u16> },
    /// Anything else, such as a CIDR block, handed to the matcher as written.
    Verbatim(String),
}

/// Split a `NO_PROXY`-style list into its entries.
fn bypass_entries(list: &str) -> Vec<BypassEntry> {
    list.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|entry| {
            if entry == "*" {
                return BypassEntry::Everything;
            }
            if entry.contains('/') {
                return BypassEntry::Verbatim(entry.to_string());
            }
            // `[v6]` or `[v6]:port`.
            if let Some(rest) = entry.strip_prefix('[') {
                if let Some((host, after)) = rest.split_once(']') {
                    let port = after.strip_prefix(':').and_then(|p| p.parse().ok());
                    return BypassEntry::Host {
                        host: normalize_host(host),
                        port,
                    };
                }
            }
            // `host:port`; a bare IPv6 address has more than one colon and no port.
            if let Some((host, port)) = entry.split_once(':') {
                if !host.contains(':') && !port.contains(':') {
                    if let Ok(port) = port.parse() {
                        return BypassEntry::Host {
                            host: normalize_host(host),
                            port: Some(port),
                        };
                    }
                }
            }
            BypassEntry::Host {
                host: normalize_host(entry),
                port: None,
            }
        })
        .collect()
}

/// `s` percent-encoded for the userinfo of a URL, every byte but the unreserved ones (RFC 3986
/// §2.3), so that decoding it gives `s` back whatever it contains, a `%` included.
fn userinfo_encoded(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A host as entries and requests are compared: lowercase, without IPv6 brackets or a trailing
/// dot.
fn normalize_host(host: &str) -> String {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// How the fetcher chooses a proxy for outgoing requests.
#[derive(Debug, Clone, Eq, PartialEq, Default)]
pub enum ProxyConfig {
    /// Take the proxy from the environment: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and the
    /// `NO_PROXY` bypass list. The default.
    ///
    /// Each is read as the rules of [`ProxyConfig::Rules`] would be written: `HTTP_PROXY` an
    /// [`ProxyRule::http`], `HTTPS_PROXY` an [`ProxyRule::https`], `ALL_PROXY` an
    /// [`ProxyRule::all`] for whatever the other two leave, each bypassing `NO_PROXY` in the
    /// syntax [`ProxyRule::no_proxy`] describes. The uppercase name wins over the lowercase
    /// one, an empty value counts as unset, and a value without a scheme is an `http` proxy. An
    /// unusable value, such as a `socks5h://` URL without the `socks` cargo feature or a
    /// `http://${PROXY_HOST}:3128` nobody filled in, fails
    /// [`Fetcher::new`](crate::net::fetcher::Fetcher::new), a simple request and
    /// [`Fetcher::reload_proxy_settings`](crate::net::fetcher::Fetcher::reload_proxy_settings)
    /// rather than sending its traffic elsewhere.
    ///
    /// Under CGI (`REQUEST_METHOD` is set) `HTTP_PROXY` is ignored: a CGI server passes a
    /// request's `Proxy` header to its program as `HTTP_PROXY`, so the client of that server
    /// would choose it (httpoxy, CVE-2016-5385). The others cannot be set that way and still
    /// count, `http_proxy` included.
    ///
    /// When no variable names a proxy, the operating system's settings are used where there
    /// are any (macOS, Windows), as reqwest reads them. A proxy there that the client cannot use
    /// is skipped without an error.
    ///
    /// All of this is read when the [`Fetcher`](crate::net::fetcher::Fetcher) is built, and again
    /// only by
    /// [`Fetcher::reload_proxy_settings`](crate::net::fetcher::Fetcher::reload_proxy_settings).
    #[default]
    System,
    /// Send every request directly, ignoring the environment variables.
    Disabled,
    /// Use exactly these rules and nothing from the environment. Each request URL is matched
    /// against the rules in order and takes the first whose scope matches and whose bypass list
    /// does not exempt it; an empty list therefore behaves like [`ProxyConfig::Disabled`].
    Rules(Vec<ProxyRule>),
}

impl ProxyConfig {
    /// A single proxy for all schemes, with no bypass list — the common case.
    pub fn single(url: impl Into<String>) -> Self {
        ProxyConfig::Rules(vec![ProxyRule::all(url)])
    }

    /// Apply this configuration to a client builder, reading the environment now for
    /// [`ProxyConfig::System`].
    pub(crate) fn apply(
        &self,
        builder: reqwest::ClientBuilder,
    ) -> anyhow::Result<reqwest::ClientBuilder> {
        ProxyRoutes::resolve(self)?.apply(builder)
    }
}

/// `url` without its userinfo, for `Debug`. Textual, so that a URL that does not parse
/// loses it too; everything up to the last `@` after the scheme counts as userinfo. A URL
/// without a scheme is one reqwest reads as `http://`, so it loses it as well.
fn without_userinfo(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => match rest.rsplit_once('@') {
            Some((_, host)) => format!("{scheme}://{host}"),
            None => url.to_string(),
        },
        None => match url.rsplit_once('@') {
            Some((_, host)) => host.to_string(),
            None => url.to_string(),
        },
    }
}

/// A proxy URL as error messages name it: its scheme, host and port, as they were written.
/// Userinfo, path and query can hold a secret. An `@` behind the first `/`, `\`, `?` or `#` may
/// belong to a password with that character in it or to the path, so then no host is named.
fn proxy_name(url: &str) -> String {
    const END: [char; 4] = ['/', '\\', '?', '#'];
    let is_scheme = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    };
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) if is_scheme(scheme) => (&url[..scheme.len() + 3], rest),
        _ => ("", url),
    };
    let (authority, path) = rest.split_at(rest.find(END).unwrap_or(rest.len()));
    if path.contains('@') {
        return format!("{scheme}...");
    }
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    format!("{scheme}{host}")
}

/// The scheme of a proxy URL, lowercased. Textual, like [`without_userinfo`]: a URL that does
/// not parse is reqwest's to reject. One written without a scheme (`proxy.corp:8080`) is http,
/// as reqwest reads it.
fn proxy_scheme(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, _)) => scheme.to_ascii_lowercase(),
        None => "http".to_string(),
    }
}

/// The rules [`ProxyConfig::System`] reads from the environment through `var`, or `None` when
/// no variable names a proxy. See [`ProxyConfig::System`] for how each is read. Fails on a
/// value that does not make a usable rule, naming the variable and the proxy.
fn env_rules(var: &dyn Fn(&str) -> Option<OsString>) -> anyhow::Result<Option<Vec<ProxyRule>>> {
    let non_empty = |value: String| Some(value.trim().to_string()).filter(|v| !v.is_empty());
    // A value that is not Unicode is an error: read as unset, its traffic would go direct.
    let first = |names: &[&'static str]| -> anyhow::Result<Option<(&'static str, String)>> {
        for &name in names {
            let Some(value) = var(name) else {
                continue;
            };
            let Ok(value) = value.into_string() else {
                anyhow::bail!("unusable proxy in {name}: the value is not Unicode");
            };
            if let Some(value) = non_empty(value) {
                return Ok(Some((name, value)));
            }
        }
        Ok(None)
    };
    let cgi = var("REQUEST_METHOD").is_some();
    let http = if cgi {
        first(&["http_proxy"])?
    } else {
        first(&["HTTP_PROXY", "http_proxy"])?
    };
    let https = first(&["HTTPS_PROXY", "https_proxy"])?;
    let all = first(&["ALL_PROXY", "all_proxy"])?;
    if http.is_none() && https.is_none() && all.is_none() {
        return Ok(None);
    }
    let no_proxy = ["NO_PROXY", "no_proxy"]
        .iter()
        .find_map(|name| non_empty(var(name)?.into_string().ok()?));
    let with_scheme = |url: String| {
        if url.contains("://") {
            url
        } else {
            format!("http://{url}")
        }
    };
    // Skipping an unusable rule would send its traffic direct, or through a looser rule after
    // it: a `socks5h://` Tor proxy in a build without `socks` would silently stop proxying.
    let mut rules = Vec::new();
    for (scope, value) in [
        (ProxyScope::Http, http),
        (ProxyScope::Https, https),
        (ProxyScope::All, all),
    ] {
        let Some((name, url)) = value else {
            continue;
        };
        let rule = ProxyRule {
            no_proxy: no_proxy.clone(),
            ..ProxyRule::new(scope, with_scheme(url))
        };
        rule.to_reqwest()
            .map_err(|e| anyhow::anyhow!("unusable proxy in {name}: {e:#}"))?;
        rules.push(rule);
    }
    Ok(Some(rules))
}

/// The proxy `matcher` sends a request to `url` through, as a URL the client can take back:
/// with the credentials the matcher holds for it in its userinfo.
///
/// The client reads `None` as "go direct", so a proxy that cannot be put in a URL becomes
/// [`UNUSABLE_PROXY`] instead, and the request fails rather than leaving unproxied. That
/// includes some the client reading the system itself would have reached: a link-local IPv6
/// address with a zone id, or a name whose last label is a number (`proxy.123`). A URL also
/// drops an explicit default port and cannot hold empty credentials; for an http(s) proxy
/// those go through [`empty_credentials_proxy`] instead, and a socks proxy loses them.
fn system_proxy(matcher: &proxy_matcher::Matcher, url: &Url) -> Option<Url> {
    let Ok(dst) = url.as_str().parse::<http::Uri>() else {
        return unusable_proxy();
    };
    let intercept = matcher.intercept(&dst)?;
    intercept_url(&intercept).or_else(unusable_proxy)
}

/// `matcher`'s proxy for `url` when it is an http(s) proxy whose credentials are empty
/// (`http://@proxy`, `Basic Og==`): a URL cannot carry them, so the client is given the
/// header next to this proxy instead.
fn empty_credentials_proxy(matcher: &proxy_matcher::Matcher, url: &Url) -> Option<Url> {
    let dst: http::Uri = url.as_str().parse().ok()?;
    let intercept = matcher.intercept(&dst)?;
    if intercept.basic_auth()? != EMPTY_BASIC_CREDENTIALS {
        return None;
    }
    intercept_url(&intercept)
}

/// `Basic` credentials with an empty user and password.
const EMPTY_BASIC_CREDENTIALS: &str = "Basic Og==";

/// A proxy no connection can be made to: nothing listens on port 0.
const UNUSABLE_PROXY: &str = "http://127.0.0.1:0";

/// [`UNUSABLE_PROXY`] as a URL. The constant always parses.
fn unusable_proxy() -> Option<Url> {
    Url::parse(UNUSABLE_PROXY).ok()
}

/// `intercept`'s proxy as a URL, with its credentials in the userinfo, encoded so that the
/// client decodes them back to what they were.
fn intercept_url(intercept: &proxy_matcher::Intercept) -> Option<Url> {
    let mut proxy = Url::parse(&intercept.uri().to_string()).ok()?;
    // An http(s) proxy's credentials are kept only as a `Basic` header; a socks proxy's as
    // they were given.
    let credentials = match intercept.raw_auth() {
        Some((user, password)) => Some((user.to_string(), password.to_string())),
        None => intercept.basic_auth().and_then(basic_credentials),
    };
    if let Some((user, password)) = credentials {
        proxy.set_username(&userinfo_encoded(&user)).ok()?;
        proxy
            .set_password(Some(&userinfo_encoded(&password)))
            .ok()?;
    }
    Some(proxy)
}

/// The user and password in a `Basic` credentials header (RFC 7617).
fn basic_credentials(header: &http::HeaderValue) -> Option<(String, String)> {
    let encoded = header.to_str().ok()?.strip_prefix("Basic ")?.trim();
    let decoded = String::from_utf8(base64_decode(encoded)?).ok()?;
    let (user, password) = decoded.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

/// Standard base64 with optional padding (RFC 4648, section 4); `None` for any other byte.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.trim_end_matches('=').bytes() {
        acc = (acc << 6) | u32::from(value(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// One resolution of a [`ProxyConfig`], with the environment read for [`ProxyConfig::System`].
/// Every client is built from it and requests are judged by it, so the two cannot disagree;
/// asking the environment again, per request or per client, would answer for settings the
/// other never saw.
pub(crate) enum ProxyRoutes {
    /// No variable named a proxy: the operating system's settings, as hyper-util reads them for
    /// reqwest (macOS, Windows; nothing elsewhere).
    System(Arc<proxy_matcher::Matcher>),
    Disabled,
    Rules(Vec<ProxyRule>),
}

impl ProxyRoutes {
    /// Resolve `config`, reading the environment now for [`ProxyConfig::System`]. Fails when
    /// the environment names a proxy that cannot be used.
    pub(crate) fn resolve(config: &ProxyConfig) -> anyhow::Result<Self> {
        Self::resolve_from(config, &|name| std::env::var_os(name))
    }

    /// [`ProxyRoutes::resolve`] with the environment read through `var`.
    fn resolve_from(
        config: &ProxyConfig,
        var: &dyn Fn(&str) -> Option<OsString>,
    ) -> anyhow::Result<Self> {
        Ok(match config {
            ProxyConfig::System => match env_rules(var)? {
                Some(rules) => ProxyRoutes::Rules(rules),
                None => ProxyRoutes::System(Arc::new(proxy_matcher::Matcher::from_system())),
            },
            ProxyConfig::Disabled => ProxyRoutes::Disabled,
            ProxyConfig::Rules(rules) => ProxyRoutes::Rules(rules.clone()),
        })
    }

    /// Apply these routes to a client builder.
    ///
    /// Every variant clears the builder first, so the client never reads the system's
    /// settings itself. [`ProxyRoutes::System`] routes through the matcher read at resolve
    /// instead: a client built later, by `Fetcher::reset_connections`, must route as the
    /// first did and as the requests are judged, whatever the system says by then.
    pub(crate) fn apply(
        &self,
        builder: reqwest::ClientBuilder,
    ) -> anyhow::Result<reqwest::ClientBuilder> {
        match self {
            ProxyRoutes::System(matcher) => {
                // The client takes the first proxy that answers, so the one carrying empty
                // credentials goes first.
                let empty = Arc::clone(matcher);
                let matcher = Arc::clone(matcher);
                Ok(builder
                    .no_proxy()
                    .proxy(
                        reqwest::Proxy::custom(move |url| empty_credentials_proxy(&empty, url))
                            .custom_http_auth(http::HeaderValue::from_static(
                                EMPTY_BASIC_CREDENTIALS,
                            )),
                    )
                    .proxy(reqwest::Proxy::custom(move |url| {
                        system_proxy(&matcher, url)
                    })))
            }
            ProxyRoutes::Disabled => Ok(builder.no_proxy()),
            ProxyRoutes::Rules(rules) => {
                // `no_proxy()` first: with an empty `rules` nothing else would switch the
                // client's own environment lookup off.
                let mut builder = builder.no_proxy();
                for rule in rules {
                    builder = builder.proxy(rule.to_reqwest()?);
                }
                Ok(builder)
            }
        }
    }

    /// The `Proxy-Authorization` the HTTP client will attach to a request for `url`, so that
    /// [`NetEvent::RequestSent`](crate::net::events::NetEvent::RequestSent) reports a header
    /// this crate would otherwise only watch the client add.
    ///
    /// Answers only for an `http` URL, and only for rules, those read from the environment
    /// included:
    ///
    /// - An `https` request is tunnelled, and the client puts the credentials on the `CONNECT`
    ///   request instead. That is a separate exchange no observer sees, and it carries no
    ///   header on the request this reports.
    /// - With the operating system's settings the client attaches the credentials itself,
    ///   and none are reported.
    ///
    /// The rule that answers is the first one that routes the request, the one whose proxy the
    /// client connects through, and its credentials or none at all: credentials belong to the
    /// proxy that demanded them (RFC 9110 §11.7.2), so a later rule's never go to an earlier
    /// rule's proxy. When that first rule is a socks proxy, the next HTTP recipient is the
    /// origin server, and nothing is sent. The header is written into the request before the
    /// client sees it, and the client then leaves it alone ([reqwest `Client::proxy_auth`]), so
    /// this choice is the one that reaches the wire.
    ///
    /// [reqwest `Client::proxy_auth`]: https://docs.rs/reqwest/0.13.5/src/reqwest/async_impl/client.rs.html
    pub(crate) fn proxy_authorization(&self, url: &Url) -> Option<http::HeaderValue> {
        if url.scheme() != "http" {
            return None;
        }
        let ProxyRoutes::Rules(ref rules) = *self else {
            return None;
        };
        let dst: http::Uri = url.as_str().parse().ok()?;
        rules
            .iter()
            .find(|rule| rule.routes(&dst))?
            .non_tunnel_authorization(&dst)
    }

    /// The http(s) proxy a request to `url` goes through, without credentials; `None` when it
    /// goes direct or through a socks proxy. For plain `http` it decides whether a 407 counts
    /// as a proxy challenge; for `https` it names the proxy that refused a tunnel. Only the
    /// first rule that routes the request counts, as for the client: when it is a socks proxy,
    /// a 407 came from the origin server behind it.
    pub(crate) fn http_proxy(&self, url: &Url) -> Option<Url> {
        let dst: http::Uri = url.as_str().parse().ok()?;
        match *self {
            ProxyRoutes::Rules(ref rules) => rules
                .iter()
                .find(|rule| rule.routes(&dst))?
                .non_tunnel_proxy(&dst),
            ProxyRoutes::System(ref matcher) => {
                let intercept = matcher.intercept(&dst)?;
                if !matches!(intercept.uri().scheme_str(), Some("http") | Some("https")) {
                    return None;
                }
                let mut proxy = Url::parse(&intercept.uri().to_string()).ok()?;
                let _ = proxy.set_username("");
                let _ = proxy.set_password(None);
                Some(proxy)
            }
            ProxyRoutes::Disabled => None,
        }
    }

    /// Whether a request to `url` goes through a proxy (http, https or socks) rather than
    /// straight to the host. A URL the matcher cannot take counts as proxied: the answer
    /// decides whether the connection's peer is the host's address, and "unknown" must not
    /// pass for "yes".
    pub(crate) fn routes_through_proxy(&self, url: &Url) -> bool {
        let Ok(dst) = url.as_str().parse::<http::Uri>() else {
            return true;
        };
        match *self {
            ProxyRoutes::Rules(ref rules) => rules.iter().any(|rule| rule.routes(&dst)),
            ProxyRoutes::System(ref matcher) => matcher.intercept(&dst).is_some(),
            ProxyRoutes::Disabled => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every kind of proxy counts, socks included (a local Tor is the case that matters: its
    /// address is loopback whatever the host's is), and a bypassed host does not.
    #[test]
    fn routes_through_proxy_covers_socks_and_honours_the_bypass_list() {
        let url = |s: &str| Url::parse(s).unwrap();
        let socks = ProxyRoutes::Rules(vec![ProxyRule::all("socks5h://127.0.0.1:9050")]);
        assert!(socks.routes_through_proxy(&url("https://example.com/")));
        assert!(socks.routes_through_proxy(&url("http://example.com/")));

        let http_only = ProxyRoutes::Rules(vec![
            ProxyRule::http("http://127.0.0.1:3128").bypassing("intranet.test")
        ]);
        assert!(http_only.routes_through_proxy(&url("http://example.com/")));
        assert!(!http_only.routes_through_proxy(&url("https://example.com/")));
        assert!(!http_only.routes_through_proxy(&url("http://intranet.test/")));

        assert!(!ProxyRoutes::Disabled.routes_through_proxy(&url("http://example.com/")));
        assert!(!ProxyRoutes::Rules(vec![]).routes_through_proxy(&url("http://example.com/")));
    }

    /// `ProxyRule::no_proxy`: `*` is "for everything", as in curl's `NO_PROXY`: IP hosts too, not
    /// just names.
    #[test]
    fn a_star_bypasses_every_host_ip_addresses_included() {
        let url = |s: &str| Url::parse(s).unwrap();
        let routes =
            ProxyRoutes::Rules(vec![ProxyRule::all("http://127.0.0.1:3128").bypassing("*")]);
        for target in [
            "http://example.com/",
            "https://intranet.test/",
            "http://127.0.0.1:8080/",
            "http://10.1.2.3/",
            "http://[::1]/",
            "http://[2001:db8::1]/",
        ] {
            assert!(!routes.routes_through_proxy(&url(target)), "{target}");
        }
    }

    /// Bypass entries as other tools write them: an IPv6 address in brackets, a name with a
    /// trailing dot (and a request to one), and a host with a port, which bypasses that port only.
    #[test]
    fn bypass_entries_in_the_forms_other_tools_use() {
        let url = |s: &str| Url::parse(s).unwrap();
        let routes = |list: &str| {
            ProxyRoutes::Rules(vec![ProxyRule::all("http://127.0.0.1:3128").bypassing(list)])
        };
        let bypassed = |list: &str, target: &str| !routes(list).routes_through_proxy(&url(target));

        assert!(bypassed("[::1]", "http://[::1]/"));
        assert!(bypassed("[::1]", "http://[::1]:8080/"));
        assert!(bypassed("example.com", "http://example.com./"));
        assert!(bypassed("example.com", "http://a.example.com./"));
        assert!(bypassed("example.com.", "http://example.com/"));
        assert!(bypassed("Example.COM", "http://example.com/"));

        // A port bypasses that port only; a URL without one has its scheme's.
        assert!(bypassed("localhost:8080", "http://localhost:8080/"));
        assert!(!bypassed("localhost:8080", "http://localhost:9090/"));
        assert!(!bypassed("localhost:8080", "http://localhost/"));
        assert!(bypassed("intranet.test:443", "https://intranet.test/"));
        assert!(bypassed("intranet.test:443", "https://a.intranet.test/"));
        assert!(!bypassed("intranet.test:443", "http://intranet.test/"));
        assert!(bypassed("[::1]:8080", "http://[::1]:8080/"));
        assert!(!bypassed("[::1]:8080", "http://[::1]:9090/"));
        assert!(bypassed("10.0.0.5:8080", "http://10.0.0.5:8080/"));
        assert!(!bypassed("10.0.0.5:8080", "http://10.0.0.6:8080/"));

        // Still not a match: a name that only ends in the same letters, a CIDR, a bare IPv6.
        assert!(!bypassed("example.com", "http://notexample.com/"));
        assert!(bypassed("10.0.0.0/8", "http://10.9.9.9/"));
        assert!(bypassed("::1", "http://[::1]/"));
    }

    /// An entry with a port that is an address covers that address, however either is written,
    /// and one that is a name covers names only: `2.53` is no parent of `192.0.2.53`.
    #[test]
    fn a_bypass_entry_with_a_port_compares_addresses_as_addresses() {
        let bypassed = |entry: &str, target: &str| {
            let rule = ProxyRule::all("http://127.0.0.1:3128").bypassing(entry);
            !ProxyRoutes::Rules(vec![rule]).routes_through_proxy(&Url::parse(target).unwrap())
        };

        for entry in [
            "[::1]:853",
            "[0:0:0:0:0:0:0:1]:853",
            "[0000::0001]:853",
            "[::0.0.0.1]:853",
        ] {
            assert!(bypassed(entry, "http://[::1]:853/"), "{entry}");
            assert!(!bypassed(entry, "http://[::1]:854/"), "{entry}");
            assert!(!bypassed(entry, "http://[::2]:853/"), "{entry}");
        }
        assert!(bypassed("[2001:DB8::A]:853", "http://[2001:db8::a]:853/"));
        assert!(bypassed("[2001:db8:0::a]:443", "https://[2001:db8::a]/"));
        assert!(bypassed("192.0.2.53:853", "http://192.0.2.53:853/"));
        assert!(bypassed("192.0.2.53.:853", "http://192.0.2.53:853/"));
        assert!(bypassed("[192.0.2.53]:853", "http://192.0.2.53:853/"));

        // An IPv4-mapped address is an IPv6 one, as it is for an entry without a port.
        let mapped = "[::ffff:192.0.2.53]:853";
        assert!(bypassed(mapped, "http://[::ffff:c000:235]:853/"));
        assert!(!bypassed(mapped, "http://192.0.2.53:853/"));

        // The end of an address is not a domain it is in, and a leading dot makes a name.
        for entry in ["2.53:853", ".2.53:853", "0.2.53:853", ".192.0.2.53:853"] {
            assert!(!bypassed(entry, "http://192.0.2.53:853/"), "{entry}");
        }
        // Nor is an address a domain with names in it.
        assert!(!bypassed("192.0.2.53:853", "http://a.test:853/"));

        // Names as before.
        for entry in ["Example.COM:853", ".example.com:853", "example.com.:853"] {
            assert!(bypassed(entry, "http://example.com:853/"), "{entry}");
            assert!(bypassed(entry, "http://a.example.com.:853/"), "{entry}");
            assert!(!bypassed(entry, "http://notexample.com:853/"), "{entry}");
            assert!(!bypassed(entry, "http://192.0.2.53:853/"), "{entry}");
        }
    }

    /// The system routes answer from the matcher they were resolved with, not from whatever
    /// the environment says by the time a request is made.
    #[test]
    fn system_routes_answer_from_their_snapshot() {
        let url = |s: &str| Url::parse(s).unwrap();
        let routes = ProxyRoutes::System(Arc::new(
            proxy_matcher::Matcher::builder()
                .all("http://127.0.0.1:3128".to_string())
                .no("intranet.test".to_string())
                .build(),
        ));
        assert!(routes.routes_through_proxy(&url("https://example.com/")));
        assert!(!routes.routes_through_proxy(&url("http://intranet.test/")));
        assert_eq!(
            routes
                .http_proxy(&url("http://example.com/"))
                .map(|u| u.to_string()),
            Some("http://127.0.0.1:3128/".to_string())
        );

        let direct = ProxyRoutes::System(Arc::new(proxy_matcher::Matcher::builder().build()));
        assert!(!direct.routes_through_proxy(&url("https://example.com/")));
        assert_eq!(direct.http_proxy(&url("http://example.com/")), None);
    }

    /// A client built from the system routes is handed the proxy the matcher read, with its
    /// credentials: an http proxy's come back out of the `Basic` header they are kept as.
    #[test]
    fn system_proxy_hands_over_the_matchers_proxy_and_credentials() {
        let url = |s: &str| Url::parse(s).unwrap();
        let http = proxy_matcher::Matcher::builder()
            .http("http://al%40ice:p%3Ass@127.0.0.1:3128".to_string())
            .no("intranet.test".to_string())
            .build();
        let proxy = system_proxy(&http, &url("http://example.com/")).unwrap();
        assert_eq!(proxy.host_str(), Some("127.0.0.1"));
        assert_eq!(proxy.port(), Some(3128));
        assert_eq!(proxy.username(), "al%40ice");
        assert_eq!(proxy.password(), Some("p%3Ass"));
        assert_eq!(system_proxy(&http, &url("http://intranet.test/")), None);
        assert_eq!(system_proxy(&http, &url("https://example.com/")), None);

        let bare = proxy_matcher::Matcher::builder()
            .all("http://127.0.0.1:3128".to_string())
            .build();
        let proxy = system_proxy(&bare, &url("https://example.com/")).unwrap();
        assert_eq!((proxy.username(), proxy.password()), ("", None));

        let socks = proxy_matcher::Matcher::builder()
            .all("socks5h://bob:pw@127.0.0.1:9050".to_string())
            .build();
        let proxy = system_proxy(&socks, &url("https://example.com/")).unwrap();
        assert_eq!(proxy.scheme(), "socks5h");
        assert_eq!((proxy.username(), proxy.password()), ("bob", Some("pw")));

        // A literal `%xx` in the credentials stays one: the client decodes the userinfo once.
        let literal = proxy_matcher::Matcher::builder()
            .all("socks5h://bo%2540b:p%2541w@127.0.0.1:9050".to_string())
            .build();
        let proxy = system_proxy(&literal, &url("https://example.com/")).unwrap();
        assert_eq!(
            (proxy.username(), proxy.password()),
            ("bo%2540b", Some("p%2541w"))
        );

        // A proxy `Url` cannot hold is not dropped for a direct request.
        let unusable = proxy_matcher::Matcher::builder()
            .all("http://10.0.0.256:3128".to_string())
            .build();
        assert_eq!(
            system_proxy(&unusable, &url("http://example.com/")).map(String::from),
            Some(format!("{UNUSABLE_PROXY}/"))
        );
    }

    /// A client built from system routes sends through the matcher's proxy the very header the
    /// matcher holds, empty credentials included, and fails a request whose proxy it cannot be
    /// given rather than sending it direct.
    #[tokio::test(flavor = "current_thread")]
    async fn a_client_from_system_routes_goes_through_their_proxy() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Answers one request and hands back its head; `None` when none came in time.
        async fn one_request() -> (
            std::net::SocketAddr,
            tokio::task::JoinHandle<Option<String>>,
        ) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let head = tokio::spawn(async move {
                let read = async {
                    let (mut stream, _) = listener.accept().await.ok()?;
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return None,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    Some(String::from_utf8_lossy(&head).into_owned())
                };
                tokio::time::timeout(Duration::from_secs(5), read)
                    .await
                    .ok()
                    .flatten()
            });
            (addr, head)
        }
        // The value of the `Proxy-Authorization` line of `head`, as it was sent.
        fn proxy_authorization(head: &str) -> Option<&str> {
            head.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("proxy-authorization")
                    .then_some(value.trim())
            })
        }
        let client = |matcher: proxy_matcher::Matcher| {
            ProxyRoutes::System(Arc::new(matcher))
                .apply(reqwest::Client::builder())
                .unwrap()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap()
        };
        let held = |matcher: &proxy_matcher::Matcher, url: &str| {
            matcher
                .intercept(&url.parse().unwrap())
                .unwrap()
                .basic_auth()
                .map(|h| h.to_str().unwrap().to_string())
        };

        // Through the proxy, with its `%xx` credentials as the matcher holds them, and with
        // empty ones: on a request sent to the proxy and on a tunnel.
        for (userinfo, target, first_line) in [
            (
                "al%2540ice:p%41ss@",
                "http://192.0.2.1/x",
                "GET http://192.0.2.1/x ",
            ),
            ("@", "http://192.0.2.1/x", "GET http://192.0.2.1/x "),
            (":@", "https://192.0.2.1/x", "CONNECT 192.0.2.1:443 "),
        ] {
            let (proxy, head) = one_request().await;
            let matcher = proxy_matcher::Matcher::builder()
                .all(format!("http://{userinfo}{proxy}"))
                .build();
            let expected = held(&matcher, target);
            assert!(expected.is_some(), "{userinfo}");
            // A tunnel fails after the proxy's answer: nothing speaks TLS behind it.
            let _ = client(matcher).get(target).send().await;
            let head = head.await.unwrap().expect("a request at the proxy");
            assert!(head.starts_with(first_line), "{userinfo}: {head}");
            assert_eq!(
                proxy_authorization(&head),
                expected.as_deref(),
                "{userinfo}: {head}"
            );
        }

        let (origin, head) = one_request().await;
        let unusable = proxy_matcher::Matcher::builder()
            .all("http://10.0.0.256:3128".to_string())
            .build();
        let sent = client(unusable)
            .get(format!("http://{origin}/x"))
            .send()
            .await;
        assert!(sent.is_err(), "{sent:?}");
        head.abort();
        assert!(!matches!(head.await, Ok(Some(_))), "the origin was reached");
    }

    #[test]
    fn basic_credentials_decode_the_header() {
        let header = |s: &'static str| http::HeaderValue::from_static(s);
        // RFC 7617, section 2.
        assert_eq!(
            basic_credentials(&header("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")),
            Some(("Aladdin".to_string(), "open sesame".to_string()))
        );
        // A colon in the password stays in it; an empty password is one.
        assert_eq!(
            basic_credentials(&header("Basic dTpwOnE=")),
            Some(("u".to_string(), "p:q".to_string()))
        );
        assert_eq!(
            basic_credentials(&header("Basic dTo=")),
            Some(("u".to_string(), String::new()))
        );
        assert_eq!(basic_credentials(&header("Basic dQ==")), None, "no colon");
        assert_eq!(basic_credentials(&header("Bearer dTpw")), None);
        assert_eq!(basic_credentials(&header("Basic dT*w")), None);
        assert_eq!(base64_decode("TWFu"), Some(b"Man".to_vec()));
        assert_eq!(base64_decode("TWE="), Some(b"Ma".to_vec()));
        assert_eq!(base64_decode("TQ=="), Some(b"M".to_vec()));
        assert_eq!(base64_decode("+/+/"), Some(vec![0xfb, 0xff, 0xbf]));
    }

    #[test]
    fn builders_set_scope_and_extras() {
        let rule = ProxyRule::https("http://p:8080")
            .with_basic_auth("u", "p")
            .bypassing("localhost");
        assert_eq!(rule.scope, ProxyScope::Https);
        assert_eq!(rule.url, "http://p:8080");
        assert_eq!(
            rule.auth,
            Some(ProxyAuth::Basic {
                username: "u".into(),
                password: "p".into()
            })
        );
        assert_eq!(rule.no_proxy.as_deref(), Some("localhost"));

        assert_eq!(ProxyRule::http("http://p:8080").scope, ProxyScope::Http);
        assert_eq!(ProxyRule::all("http://p:8080").scope, ProxyScope::All);
        assert!(ProxyRule::all("http://p:8080").auth.is_none());
    }

    /// The `Proxy-Authorization` reported for `url` under `cfg`, as a string.
    fn authorization(cfg: &ProxyConfig, url: &str) -> Option<String> {
        ProxyRoutes::resolve(cfg)
            .unwrap()
            .proxy_authorization(&Url::parse(url).unwrap())
            .map(|v| v.to_str().unwrap().to_string())
    }

    fn credentialed(rule: ProxyRule) -> ProxyConfig {
        ProxyConfig::Rules(vec![rule.with_basic_auth("alice", "hunter2")])
    }

    /// The value the client would attach, computed the same way: `Basic base64(user:password)`.
    /// `tests/e2e.rs` holds this to what a proxy actually receives.
    #[test]
    fn basic_credentials_are_reported_for_a_matching_rule() {
        let cfg = credentialed(ProxyRule::all("http://proxy.corp:8080"));
        assert_eq!(
            authorization(&cfg, "http://target.example/page").as_deref(),
            Some("Basic YWxpY2U6aHVudGVyMg==")
        );
    }

    /// An https request is tunnelled with `CONNECT`, and the credentials go on the tunnel --
    /// a separate exchange, carrying nothing on the request reported here. Reporting the
    /// header anyway would claim the origin server was sent proxy credentials.
    #[test]
    fn an_https_target_reports_nothing_because_it_is_tunnelled() {
        let cfg = credentialed(ProxyRule::all("http://proxy.corp:8080"));
        assert_eq!(authorization(&cfg, "https://target.example/page"), None);
    }

    #[test]
    fn a_rule_that_does_not_apply_reports_nothing() {
        // Scope: an https-only rule never sees a plain-http request.
        let scoped = credentialed(ProxyRule::https("http://proxy.corp:8080"));
        assert_eq!(authorization(&scoped, "http://target.example/"), None);

        // Bypass list, in each of its shapes.
        let bypassing = credentialed(
            ProxyRule::all("http://proxy.corp:8080").bypassing("target.example, 10.0.0.0/8"),
        );
        assert_eq!(authorization(&bypassing, "http://target.example/"), None);
        assert_eq!(authorization(&bypassing, "http://10.1.2.3/"), None);
        assert!(authorization(&bypassing, "http://elsewhere.example/").is_some());

        // No credentials to send.
        let bare = ProxyConfig::single("http://proxy.corp:8080");
        assert_eq!(authorization(&bare, "http://target.example/"), None);
    }

    /// A socks proxy authenticates inside its own handshake, so the client sends no header
    /// however the rule was written -- and neither do we.
    #[test]
    fn a_socks_proxy_reports_no_header() {
        let cfg = credentialed(ProxyRule::all("socks5://proxy.corp:1080"));
        assert_eq!(authorization(&cfg, "http://target.example/"), None);
    }

    /// `with_basic_auth` takes the username and password as they are: a `%` in either is a
    /// `%`, not the start of an escape (RFC 7617 §2). Also for a rule with a port entry, which
    /// the client matches by a closure and encodes differently.
    #[test]
    fn basic_credentials_are_taken_verbatim() {
        // base64("al%40ice:p%41ss: x")
        let expected = Some("Basic YWwlNDBpY2U6cCU0MXNzOiB4");
        for rule in [
            ProxyRule::all("http://proxy.corp:8080"),
            ProxyRule::all("http://proxy.corp:8080").bypassing("intranet.test:8080"),
        ] {
            let cfg = ProxyConfig::Rules(vec![rule.with_basic_auth("al%40ice", "p%41ss: x")]);
            assert_eq!(
                authorization(&cfg, "http://target.example/").as_deref(),
                expected
            );
        }
    }

    /// Credentials in the proxy URL are the client's to send as much as those of
    /// `with_basic_auth`, which win over them.
    #[test]
    fn credentials_in_a_rule_s_url_are_reported() {
        let target = "http://target.example/";
        let alice = Some("Basic YWxpY2U6aHVudGVyMg==");
        for (rule, expected) in [
            (
                ProxyRule::all("http://alice:hunter2@proxy.corp:8080"),
                alice,
            ),
            (ProxyRule::all("alice:hunter2@proxy.corp:8080"), alice),
            (
                ProxyRule::all("http://alice:hunter2@proxy.corp:8080").bypassing("x.test:8080"),
                alice,
            ),
            // base64("alice:") and base64("al@ice:p:w")
            (
                ProxyRule::all("http://alice@proxy.corp:8080"),
                Some("Basic YWxpY2U6"),
            ),
            (
                ProxyRule::all("http://al%40ice:p%3Aw@proxy.corp:8080"),
                Some("Basic YWxAaWNlOnA6dw=="),
            ),
            (
                ProxyRule::all("http://bob:other@proxy.corp:8080")
                    .with_basic_auth("alice", "hunter2"),
                alice,
            ),
            (
                ProxyRule::all("http://bob:other@proxy.corp:8080").with_custom_auth("Bearer t"),
                Some("Bearer t"),
            ),
            (
                ProxyRule::all("http://alice:hunter2@proxy.corp:8080").bypassing("target.example"),
                None,
            ),
            (
                ProxyRule::https("http://alice:hunter2@proxy.corp:8080"),
                None,
            ),
            (
                ProxyRule::all("socks5://alice:hunter2@proxy.corp:1080"),
                None,
            ),
        ] {
            let label = format!("{rule:?}");
            let cfg = ProxyConfig::Rules(vec![rule]);
            assert_eq!(authorization(&cfg, target).as_deref(), expected, "{label}");
            assert_eq!(authorization(&cfg, "https://target.example/"), None);
        }
    }

    /// An environment variable has no other place for credentials than its URL.
    #[test]
    fn credentials_in_the_environment_are_reported() {
        let target = Url::parse("http://target.example/").unwrap();
        for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY"] {
            for value in [
                "http://alice:hunter2@proxy.corp:8080",
                "alice:hunter2@proxy.corp:8080",
            ] {
                let routes = env(&[(name, value)]).unwrap();
                assert_eq!(
                    routes.proxy_authorization(&target).unwrap(),
                    "Basic YWxpY2U6aHVudGVyMg==",
                    "{name}"
                );
            }
        }
        // `HTTP_PROXY` takes the request, so the credentials for `ALL_PROXY` stay out of it.
        let routes = env(&[
            ("HTTP_PROXY", "http://proxy.corp:8080"),
            ("ALL_PROXY", "http://alice:hunter2@other.corp:8080"),
        ])
        .unwrap();
        assert_eq!(routes.proxy_authorization(&target), None);
    }

    #[test]
    fn a_custom_authorization_is_reported_verbatim() {
        let cfg = ProxyConfig::Rules(vec![
            ProxyRule::all("http://proxy.corp:8080").with_custom_auth("Bearer token-value")
        ]);
        assert_eq!(
            authorization(&cfg, "http://target.example/").as_deref(),
            Some("Bearer token-value")
        );
    }

    /// A non-ASCII value is sent to the proxy as UTF-8, on a plain request and on a tunnel.
    #[tokio::test(flavor = "current_thread")]
    async fn a_non_ascii_custom_authorization_reaches_the_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const TOKEN: &str = "Bearer t\u{f6}ken";
        for target in ["http://192.0.2.1/x", "https://192.0.2.1/x"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = format!("http://{}", listener.local_addr().unwrap());
            let cfg = ProxyConfig::Rules(vec![ProxyRule::all(proxy).with_custom_auth(TOKEN)]);
            let url = Url::parse(target).unwrap();
            let routes = ProxyRoutes::resolve(&cfg).unwrap();
            let reported = routes.proxy_authorization(&url);
            assert_eq!(
                reported.as_ref().map(|v| v.as_bytes()),
                (url.scheme() == "http").then_some(TOKEN.as_bytes())
            );

            let client = routes
                .apply(reqwest::Client::builder())
                .unwrap()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap();
            let serve = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                stream
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                String::from_utf8(head).unwrap()
            };
            let (head, _) = tokio::join!(serve, client.get(url).send());
            assert!(head.contains(TOKEN), "{target}: {head}");
        }
    }

    /// Credentials belong to the proxy that demanded them (RFC 9110 §11.7.2): the first rule
    /// that routes the request is the proxy the client connects through, so its credentials
    /// answer, or none when it has none. A later rule's credentials are never sent to it.
    #[test]
    fn the_first_routing_rule_answers_with_its_own_credentials() {
        let cfg = ProxyConfig::Rules(vec![
            ProxyRule::all("http://first.corp:8080"),
            ProxyRule::all("http://second.corp:8080").with_basic_auth("alice", "hunter2"),
        ]);
        assert_eq!(authorization(&cfg, "http://target.example/"), None);

        // Bypassed by the first rule, the request goes through the second, with its credentials.
        let cfg = ProxyConfig::Rules(vec![
            ProxyRule::all("http://first.corp:8080").bypassing("target.example"),
            ProxyRule::all("http://second.corp:8080").with_basic_auth("alice", "hunter2"),
        ]);
        assert_eq!(
            authorization(&cfg, "http://target.example/").as_deref(),
            Some("Basic YWxpY2U6aHVudGVyMg==")
        );
    }

    /// A rule without a scheme routes as `http://`, as in reqwest, so it is the first routing
    /// rule and the second one's credentials stay with the second proxy.
    #[test]
    fn a_rule_without_a_scheme_routes_as_http() {
        let target = Url::parse("http://target.example/").unwrap();
        for first in ["127.0.0.1:8080", "proxy.corp:8080"] {
            let cfg = ProxyConfig::Rules(vec![
                ProxyRule::all(first),
                ProxyRule::all("http://127.0.0.1:9").with_basic_auth("alice", "hunter2"),
            ]);
            assert_eq!(
                authorization(&cfg, "http://target.example/"),
                None,
                "{first}"
            );
            let routes = ProxyRoutes::resolve(&cfg).unwrap();
            assert_eq!(
                routes.http_proxy(&target).map(|u| u.to_string()),
                Some(format!("http://{first}/")),
                "{first}"
            );
        }
    }

    /// Behind a socks proxy the next HTTP recipient is the origin server, so an http rule
    /// further down must not put its proxy credentials on the request.
    #[test]
    fn a_socks_rule_first_means_no_proxy_authorization() {
        let cfg = ProxyConfig::Rules(vec![
            ProxyRule::all("socks5h://127.0.0.1:1080"),
            ProxyRule::all("http://proxy.corp:8080").with_basic_auth("alice", "hunter2"),
        ]);
        assert_eq!(authorization(&cfg, "http://target.example/"), None);
    }

    /// With the operating system's settings the client attaches the credentials itself, and a
    /// disabled proxy has no credentials to report.
    #[test]
    fn system_settings_and_disabled_report_nothing() {
        let url = Url::parse("http://target.example/").unwrap();
        let os = ProxyRoutes::System(Arc::new(
            proxy_matcher::Matcher::builder()
                .all("http://alice:hunter2@127.0.0.1:3128".to_string())
                .build(),
        ));
        assert_eq!(os.proxy_authorization(&url), None);
        assert_eq!(ProxyRoutes::Disabled.proxy_authorization(&url), None);
    }

    /// [`ProxyRoutes::resolve`] for `config` with `vars` as the environment.
    fn resolve_env(config: &ProxyConfig, vars: &[(&str, &str)]) -> anyhow::Result<ProxyRoutes> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        ProxyRoutes::resolve_from(config, &|name| {
            vars.iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone().into())
        })
    }

    /// The routes [`env_rules`] makes of `vars`, or `None` when it finds no proxy.
    fn env(vars: &[(&str, &str)]) -> Option<ProxyRoutes> {
        match resolve_env(&ProxyConfig::System, vars).unwrap() {
            ProxyRoutes::System(_) => None,
            routes => Some(routes),
        }
    }

    /// The error [`env_rules`] fails `vars` with, as a string.
    fn env_error(vars: &[(&str, &str)]) -> String {
        match resolve_env(&ProxyConfig::System, vars) {
            Ok(_) => panic!("{vars:?} should not resolve"),
            Err(e) => format!("{e:#}"),
        }
    }

    /// The proxy a plain-http request to `target` goes through under `routes`, as a string.
    fn via(routes: &ProxyRoutes, target: &str) -> Option<String> {
        routes
            .http_proxy(&Url::parse(target).unwrap())
            .map(|u| u.to_string())
    }

    /// `NO_PROXY` from the environment means what `ProxyRule::no_proxy` means: `*` covers IP
    /// hosts too, an IPv6 address may be in brackets, a name may end in a dot.
    #[test]
    fn env_no_proxy_is_read_like_a_rules_bypass_list() {
        let url = |s: &str| Url::parse(s).unwrap();
        let star = env(&[("HTTP_PROXY", "http://127.0.0.1:3128"), ("NO_PROXY", "*")]).unwrap();
        for target in [
            "http://example.com/",
            "http://127.0.0.1:8080/",
            "http://[::1]/",
        ] {
            assert!(!star.routes_through_proxy(&url(target)), "{target}");
        }

        let forms = env(&[
            ("ALL_PROXY", "http://127.0.0.1:3128"),
            ("no_proxy", "[::1], intranet.example."),
        ])
        .unwrap();
        assert!(!forms.routes_through_proxy(&url("http://[::1]/")));
        assert!(!forms.routes_through_proxy(&url("https://intranet.example/")));
        assert!(forms.routes_through_proxy(&url("http://example.com/")));
    }

    /// Each variable covers its own scheme, `ALL_PROXY` whatever is left, and an empty value
    /// counts as unset rather than hiding the lowercase spelling.
    #[test]
    fn env_variables_by_scheme_with_empty_values_unset() {
        let routes = env(&[
            ("HTTP_PROXY", ""),
            ("http_proxy", "http://lower.test:3128"),
            ("ALL_PROXY", "http://all.test:3128"),
        ])
        .unwrap();
        assert_eq!(
            via(&routes, "http://example.com/").as_deref(),
            Some("http://lower.test:3128/")
        );
        assert!(routes.routes_through_proxy(&Url::parse("https://example.com/").unwrap()));

        // Uppercase wins when both are set, as in hyper-util and Go.
        let both = env(&[
            ("HTTP_PROXY", "http://upper.test:3128"),
            ("http_proxy", "http://lower.test:3128"),
        ])
        .unwrap();
        assert_eq!(
            via(&both, "http://example.com/").as_deref(),
            Some("http://upper.test:3128/")
        );
        assert!(!both.routes_through_proxy(&Url::parse("https://example.com/").unwrap()));
    }

    /// A value without a scheme is an http proxy, an unusable one fails, and no proxy variable
    /// at all leaves the choice to the operating system's settings.
    #[test]
    fn env_values_without_a_scheme_unusable_or_absent() {
        let bare = env(&[("HTTP_PROXY", "proxy.test:3128")]).unwrap();
        assert_eq!(
            via(&bare, "http://example.com/").as_deref(),
            Some("http://proxy.test:3128/")
        );

        // Not skipped for the `ALL_PROXY` after it.
        let broken = env_error(&[
            ("HTTP_PROXY", "http://[not-an-address"),
            ("ALL_PROXY", "http://all.test:3128"),
        ]);
        assert!(broken.contains("HTTP_PROXY"), "{broken}");
        assert!(broken.contains("[not-an-address"), "{broken}");

        assert!(env(&[("NO_PROXY", "*")]).is_none());
        assert!(env(&[("HTTP_PROXY", "  ")]).is_none());
    }

    /// A socks proxy in the environment without the `socks` feature fails rather than leaving
    /// every request to go direct.
    #[test]
    fn env_socks_proxy_needs_the_socks_feature() {
        let vars = [("ALL_PROXY", "socks5h://127.0.0.1:9050")];
        if cfg!(feature = "socks") {
            assert!(env(&vars)
                .unwrap()
                .routes_through_proxy(&Url::parse("https://example.com/").unwrap()));
        } else {
            let e = env_error(&vars);
            assert!(e.contains("ALL_PROXY") && e.contains("socks"), "{e}");
        }
    }

    /// The error names the scheme and host at most, both when the URL itself is unusable and when
    /// only its userinfo is.
    #[test]
    fn env_errors_leave_the_credentials_out() {
        let e = env_error(&[("https_proxy", "http://alice:hunter2@[not-an-address")]);
        assert!(e.contains("https_proxy"), "{e}");
        assert!(e.contains("http://[not-an-address"), "{e}");
        assert!(!e.contains("alice") && !e.contains("hunter2"), "{e}");

        // The `/` ends the authority, so `hunter2/x` would be read as a port. It could also be a
        // path, so the host is left out as well.
        let e = env_error(&[("HTTP_PROXY", "http://alice:hunter2/x@proxy.test:3128")]);
        assert!(e.contains("HTTP_PROXY") && e.contains("http://..."), "{e}");
        assert!(!e.contains("alice") && !e.contains("hunter2"), "{e}");
    }

    #[test]
    fn without_userinfo_strips_up_to_the_last_at() {
        assert_eq!(without_userinfo("http://u:p@h:1"), "http://h:1");
        assert_eq!(without_userinfo("http://u:p/w@x@h"), "http://h");
        assert_eq!(without_userinfo("http://h:1/"), "http://h:1/");
        assert_eq!(without_userinfo("u:p@h"), "h");
        assert_eq!(without_userinfo("h:1"), "h:1");
    }

    #[test]
    fn proxy_name_is_the_scheme_host_and_port() {
        for (url, name) in [
            ("http://u:p@h:1/a?b", "http://h:1"),
            ("HTTP://H:80/a", "HTTP://H:80"),
            ("http://h?b/c", "http://h"),
            ("http://h#b", "http://h"),
            ("http://h\\a", "http://h"),
            ("http://[::1]:1/a", "http://[::1]:1"),
            ("http://[h/a?b", "http://[h"),
            ("http://u:p@${HOST}:1", "http://${HOST}:1"),
            ("h:99999/a", "h:99999"),
            ("h:1/a?b=http://c", "h:1"),
            ("u:p@h:1/a?b=http://c", "h:1"),
            ("http://h:1/a@b", "http://..."),
            ("http://h:1/?a=b@c", "http://..."),
            ("http://[h/a@b", "http://..."),
            ("http://u:p/w@h:1", "http://..."),
            ("socks5://u:2024/w@h:1", "socks5://..."),
            ("http://u:123?w@h:1", "http://..."),
            ("u:p://w@h:1", "..."),
            ("10.0.0.1://w/x", "10.0.0.1:"),
        ] {
            assert_eq!(proxy_name(url), name, "{url}");
        }
    }

    /// An `@` in the path is not the end of the userinfo: the client can use such a URL.
    #[test]
    fn an_env_proxy_may_have_an_at_sign_in_its_path() {
        for url in ["http://proxy.test:3128/x@", "http://proxy.test:3128/a@[b"] {
            assert!(
                resolve_env(&ProxyConfig::System, &[("ALL_PROXY", url)]).is_ok(),
                "{url}"
            );
        }
    }

    /// An unusable proxy in the environment is named the same way.
    #[test]
    fn an_env_proxy_error_has_no_path_or_query() {
        for (url, reason) in [
            (
                "http://[not-an-address/s3cret?s3cret",
                "\"http://[not-an-address\"",
            ),
            ("http://u:p@/s3cret?s3cret", "\"http://\""),
            (
                "http://u:p@${PROXY_HOST}:3128/s3cret?s3cret",
                "\"http://${PROXY_HOST}:3128\": the HTTP client cannot route through it",
            ),
            ("gopher://proxy.test/x@s3cret", "\"gopher://...\""),
            ("gopher://proxy.test/?a=b@s3cret", "\"gopher://...\""),
        ] {
            let Err(e) = resolve_env(&ProxyConfig::System, &[("ALL_PROXY", url)]) else {
                panic!("{url} should not resolve");
            };
            let e = format!("{e:#}");
            assert!(e.contains(reason), "{e}");
            assert!(!e.contains("s3cret"), "{e}");
        }
    }

    /// A rule without a scheme still routes in reqwest, so its Debug hides the password too.
    #[test]
    fn debug_hides_the_password_of_a_rule_without_a_scheme() {
        let shown = format!("{:?}", ProxyRule::all("alice:hunter2@proxy.corp:8080"));
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("proxy.corp:8080"), "{shown}");
    }

    /// Only [`ProxyConfig::System`] reads the environment.
    #[test]
    fn only_system_reads_the_environment() {
        let broken = [("ALL_PROXY", "http://[not-an-address")];
        assert!(resolve_env(&ProxyConfig::System, &broken).is_err());
        assert!(resolve_env(&ProxyConfig::Disabled, &broken).is_ok());
        assert!(resolve_env(&ProxyConfig::Rules(vec![]), &broken).is_ok());
    }

    /// httpoxy (CVE-2016-5385): under CGI a request's `Proxy` header arrives as `HTTP_PROXY`,
    /// so that one is ignored. The other variables cannot be set by a request and still count.
    #[test]
    fn under_cgi_only_uppercase_http_proxy_is_ignored() {
        let url = |s: &str| Url::parse(s).unwrap();
        let cgi = env(&[
            ("REQUEST_METHOD", "GET"),
            ("HTTP_PROXY", "http://evil.test:3128"),
            ("HTTPS_PROXY", "http://corp.test:3128"),
        ])
        .unwrap();
        assert!(!cgi.routes_through_proxy(&url("http://example.com/")));
        assert!(cgi.routes_through_proxy(&url("https://example.com/")));

        let lower = env(&[
            ("REQUEST_METHOD", "GET"),
            ("HTTP_PROXY", "http://evil.test:3128"),
            ("http_proxy", "http://corp.test:3128"),
        ])
        .unwrap();
        assert_eq!(
            via(&lower, "http://example.com/").as_deref(),
            Some("http://corp.test:3128/")
        );

        let all = env(&[
            ("REQUEST_METHOD", "GET"),
            ("ALL_PROXY", "http://corp.test:3128"),
        ])
        .unwrap();
        assert_eq!(
            via(&all, "http://example.com/").as_deref(),
            Some("http://corp.test:3128/")
        );
    }

    #[test]
    fn default_is_system() {
        assert_eq!(ProxyConfig::default(), ProxyConfig::System);
    }

    #[test]
    fn single_is_an_all_scheme_rule() {
        assert_eq!(
            ProxyConfig::single("http://p:8080"),
            ProxyConfig::Rules(vec![ProxyRule::all("http://p:8080")])
        );
    }

    #[test]
    fn valid_rules_build() {
        for rule in [
            ProxyRule::all("http://proxy.example:8080"),
            ProxyRule::http("http://user:pass@proxy.example:8080"),
            ProxyRule::https("https://proxy.example:8443").with_basic_auth("u", "p"),
            ProxyRule::all("http://proxy.example:8080").with_custom_auth("Bearer token"),
            ProxyRule::all("http://proxy.example:8080").bypassing("localhost, 10.0.0.0/8"),
        ] {
            assert!(rule.to_reqwest().is_ok(), "should build: {rule:?}");
        }
    }

    /// The `socks` feature is the only thing standing between a `socks5://` URL and a working
    /// proxy, so assert both directions — the docs promise exactly this trade.
    #[test]
    fn socks_urls_need_the_socks_feature() {
        let built = ProxyRule::all("socks5://127.0.0.1:1080")
            .to_reqwest()
            .is_ok();
        assert_eq!(built, cfg!(feature = "socks"));
    }

    /// A scheme the matcher never routes through fails, rather than sending the rule's traffic
    /// direct. A URL without a scheme is http, as reqwest reads it.
    #[test]
    fn unsupported_proxy_schemes_are_reported() {
        for url in [
            "socks://127.0.0.1:9050",
            "htpp://proxy.example:8080",
            "ftp://proxy.example",
            "direct://",
            "pac+http://proxy.example/proxy.pac",
        ] {
            let err = ProxyRule::all(url).to_reqwest().unwrap_err();
            assert!(
                err.to_string().contains("unsupported scheme"),
                "{url}: {err}"
            );
        }
        let err = ProxyRule::all("socks://alice:hunter2@127.0.0.1:9050")
            .to_reqwest()
            .unwrap_err();
        assert!(!err.to_string().contains("hunter2"), "{err}");
        for url in [
            "HTTP://proxy.example:8080",
            "proxy.example:8080",
            "127.0.0.1:3128",
        ] {
            assert!(ProxyRule::all(url).to_reqwest().is_ok(), "{url}");
        }
    }

    /// An unusable variable fails the whole environment, and is not skipped for the rule
    /// after it.
    #[test]
    fn an_env_proxy_with_an_unsupported_scheme_fails() {
        let e = env_error(&[("ALL_PROXY", "socks://127.0.0.1:9050")]);
        assert!(
            e.contains("ALL_PROXY") && e.contains("unsupported scheme"),
            "{e}"
        );
        let e = env_error(&[
            ("HTTP_PROXY", "htpp://first.example:8080"),
            ("ALL_PROXY", "http://all.example:3128"),
        ]);
        assert!(e.contains("HTTP_PROXY"), "{e}");
    }

    #[test]
    fn unusable_proxy_url_is_reported() {
        let err = ProxyRule::all("not a url").to_reqwest().unwrap_err();
        assert!(
            err.to_string().contains("not a url"),
            "error should name the offending URL, got: {err}"
        );
    }

    /// Proxy URLs that parse as a `Url` but not as the `http::Uri` the matcher wants, which
    /// skips such a proxy: every scope refuses them, with and without a bypass entry that names
    /// a port.
    #[test]
    fn a_proxy_the_matcher_would_skip_is_refused() {
        let mut urls = vec![
            "http://${PROXY_HOST}:3128".to_string(),
            "https://${PROXY_HOST}:3128".to_string(),
            "${PROXY_HOST}:3128".to_string(),
            "http://alice:hunter2@${PROXY_HOST}:3128".to_string(),
            "http://a\"b.test".to_string(),
            "http://a`b.test".to_string(),
            "http://a%7Bb.test".to_string(),
            "ftp:proxy.test:3128".to_string(),
            "ws:proxy.test:3128".to_string(),
            format!("http://proxy.test/{}", "x".repeat(65_535)),
        ];
        if cfg!(feature = "socks") {
            urls.extend(
                [
                    "socks5://${PROXY_HOST}:1080",
                    "socks5h://a%22b.test",
                    "socks5h://b\u{fc}cher%7B.test",
                    "socks4://a%25b.test",
                    "socks4a://a%20b.test",
                ]
                .map(String::from),
            );
        }
        for url in &urls {
            for scope in [ProxyScope::Http, ProxyScope::Https, ProxyScope::All] {
                let rule = ProxyRule::new(scope, url);
                for rule in [rule.clone(), rule.bypassing("localhost:8080")] {
                    let shown = &url[..url.len().min(40)];
                    let err = match rule.to_reqwest() {
                        Ok(_) => panic!("{scope:?} {shown} should be refused"),
                        Err(e) => format!("{e:#}"),
                    };
                    assert!(err.contains("unusable proxy URL"), "{shown}: {err}");
                    assert!(!err.contains("hunter2"), "{shown}: {err}");
                }
            }
        }
    }

    /// Credentials count towards the length the matcher takes, those in the URL and those of
    /// `with_basic_auth`, whichever of the two the client is given.
    #[test]
    fn credentials_too_long_for_the_matcher_are_refused() {
        let long = "p".repeat(65_535);
        let schemes: &[&str] = if cfg!(feature = "socks") {
            &["http", "https", "socks5"]
        } else {
            &["http", "https"]
        };
        for scheme in schemes {
            let short = ProxyRule::all(format!("{scheme}://x:y@proxy.test:3128"));
            let in_url = ProxyRule::all(format!("{scheme}://x:{long}@proxy.test:3128"));
            let url_reason = Some("unusable proxy URL");
            for (rule, reason) in [
                (short.clone(), None),
                (short.clone().with_basic_auth("u", "p"), None),
                (short.clone().with_custom_auth("Bearer t"), None),
                (
                    short.with_basic_auth("u", &long),
                    Some("the credentials are too long"),
                ),
                (in_url.clone(), url_reason),
                (in_url.clone().with_basic_auth("u", "p"), url_reason),
                (in_url.with_custom_auth("Bearer t"), url_reason),
            ] {
                for bypass in ["localhost", "localhost:1"] {
                    let built = rule.clone().bypassing(bypass).to_reqwest();
                    assert_eq!(built.is_ok(), reason.is_none(), "{scheme} {bypass}");
                    if let (Err(e), Some(reason)) = (built, reason) {
                        let e = format!("{e:#}");
                        assert!(e.contains(reason) && !e.contains("ppp"), "{bypass}: {e}");
                    }
                }
            }
        }
    }

    /// A variable that is not Unicode is not one that is unset; a replacement character in one
    /// that is Unicode is a character like any other. `NO_PROXY` is still read as unset.
    #[cfg(unix)]
    #[test]
    fn an_env_proxy_that_is_not_unicode_fails() {
        use std::os::unix::ffi::OsStringExt;
        let resolve = |vars: &[(&str, &[u8])]| {
            ProxyRoutes::resolve_from(&ProxyConfig::System, &|name| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| OsString::from_vec(v.to_vec()))
            })
        };
        for name in ["HTTP_PROXY", "https_proxy", "ALL_PROXY"] {
            for value in [
                &b"http://b\xfccher.test:3128"[..],
                &b"http://al\xefce:hunter2@proxy.test:3128"[..],
            ] {
                // The lowercase name does not stand in for an unusable uppercase one.
                let Err(e) = resolve(&[(name, value), ("http_proxy", b"proxy.test:3128")]) else {
                    panic!("{name} should not resolve");
                };
                let e = format!("{e:#}");
                assert!(e.contains(name) && e.contains("not Unicode"), "{e}");
                assert!(!e.contains("hunter2"), "{e}");
            }
        }
        let proxy = &b"http://proxy.test:3128"[..];
        let replaced = "http://us\u{fffd}er:pw@proxy.test:3128".as_bytes();
        for vars in [
            &[("ALL_PROXY", replaced)][..],
            &[("ALL_PROXY", proxy), ("NO_PROXY", b"\xff")],
        ] {
            assert!(resolve(vars)
                .unwrap()
                .routes_through_proxy(&Url::parse("http://example.com/").unwrap()));
        }

        // Any `REQUEST_METHOD` means CGI, where a request can set `HTTP_PROXY`.
        let cgi = resolve(&[("REQUEST_METHOD", b"G\xffT"), ("HTTP_PROXY", proxy)]).unwrap();
        assert!(matches!(cgi, ProxyRoutes::System(_)));
    }

    /// Refused from each variable, and not skipped for the `ALL_PROXY` after it.
    #[test]
    fn an_env_proxy_the_matcher_would_skip_fails() {
        for name in ["HTTP_PROXY", "https_proxy", "ALL_PROXY"] {
            for value in [
                "http://alice:hunter2@${PROXY_HOST}:3128",
                "${PROXY_HOST}:3128",
            ] {
                let e = env_error(&[(name, value), ("all_proxy", "http://all.test:3128")]);
                assert!(e.contains(name) && e.contains("${PROXY_HOST}"), "{e}");
                assert!(!e.contains("hunter2"), "{e}");
            }
        }
        // Also when the variables before it leave `ALL_PROXY` nothing to do.
        let e = env_error(&[
            ("HTTP_PROXY", "http://proxy.test:3128"),
            ("HTTPS_PROXY", "http://proxy.test:3128"),
            ("ALL_PROXY", "http://${PROXY_HOST}:3128"),
        ]);
        assert!(e.contains("ALL_PROXY"), "{e}");
    }

    /// A user name without a password; hyper-util skipped such a proxy before 0.1.18.
    #[test]
    fn a_user_name_without_a_password_is_enough() {
        let cfg = ProxyConfig::single("http://token@proxy.test:3128");
        assert!(cfg.apply(reqwest::Client::builder()).is_ok());
        assert_eq!(
            authorization(&cfg, "http://target.example/").as_deref(),
            Some("Basic dG9rZW46")
        );
    }

    /// A socks host is written as an http one is; one that is plain ASCII stays as given.
    #[test]
    fn a_socks_host_is_written_as_punycode() {
        for (url, expected) in [
            (
                "socks5://b\u{fc}cher.test:1080",
                "socks5://xn--bcher-kva.test:1080",
            ),
            (
                "socks5h://u:p%40@B\u{dc}CHER.test",
                "socks5h://u:p%40@xn--bcher-kva.test:1080",
            ),
            (
                "socks4a://b%C3%BCcher.test:9",
                "socks4a://xn--bcher-kva.test:9",
            ),
            ("socks4://pro%78y.test", "socks4://proxy.test:1080"),
            ("socks5://Proxy.test:1080", "socks5://Proxy.test:1080"),
            ("socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080"),
            ("socks5://[::1]:1080", "socks5://[::1]:1080"),
        ] {
            let rule = ProxyRule::all(url);
            assert_eq!(
                rule.proxy_url().map(String::from).as_deref(),
                Some(expected),
                "{url}"
            );
            assert_eq!(rule.to_reqwest().is_ok(), cfg!(feature = "socks"), "{url}");
            assert!(
                ProxyRoutes::Rules(vec![rule])
                    .routes_through_proxy(&Url::parse("https://example.com/").unwrap()),
                "{url}"
            );
        }
    }

    /// The client connects to the punycode name, also when a bypass entry with a port makes the
    /// rule decide per request.
    #[cfg(feature = "socks")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_client_goes_through_a_socks_host_that_is_not_ascii() {
        use tokio::io::AsyncReadExt;
        for bypass in ["localhost", "localhost:1"] {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let rule = ProxyRule::all(format!("socks5h://b\u{fc}cher.test:{}", addr.port()))
                .bypassing(bypass);
            let client = ProxyConfig::Rules(vec![rule])
                .apply(reqwest::Client::builder())
                .unwrap()
                .resolve("xn--bcher-kva.test", addr)
                .build()
                .unwrap();
            let greeting = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.read_u8().await.unwrap()
            };
            tokio::select! {
                version = greeting => assert_eq!(version, 5),
                r = client.get("http://target.invalid/").send() => {
                    panic!("{bypass}: did not go through the proxy: {r:?}")
                }
            }
        }
    }

    #[test]
    fn invalid_custom_auth_header_is_reported() {
        let err = ProxyRule::all("http://proxy.example:8080")
            .with_custom_auth("bad\nvalue")
            .to_reqwest()
            .unwrap_err();
        assert!(
            err.to_string().contains("Proxy-Authorization"),
            "error should mention the header, got: {err}"
        );
    }

    #[test]
    fn apply_accepts_every_variant() {
        for cfg in [
            ProxyConfig::System,
            ProxyConfig::Disabled,
            ProxyConfig::Rules(vec![]),
            ProxyConfig::single("http://proxy.example:8080"),
        ] {
            assert!(
                cfg.apply(reqwest::Client::builder()).is_ok(),
                "should apply: {cfg:?}"
            );
        }
    }

    #[test]
    fn apply_propagates_rule_errors() {
        let cfg = ProxyConfig::single("not a url");
        assert!(cfg.apply(reqwest::Client::builder()).is_err());
    }

    #[test]
    fn http_proxy_names_the_proxy_without_credentials() {
        let cfg = ProxyRoutes::Rules(vec![
            ProxyRule::all("http://user:pw@proxy.test:3128").bypassing("internal.test")
        ]);
        let proxy = |u: &str| cfg.http_proxy(&Url::parse(u).unwrap());
        assert_eq!(
            proxy("http://example.test/").map(|u| u.to_string()),
            Some("http://proxy.test:3128/".to_string()),
            "credentials are left out"
        );
        assert_eq!(
            proxy("https://example.test/").map(|u| u.to_string()),
            Some("http://proxy.test:3128/".to_string()),
            "an https request tunnels through it"
        );
        assert_eq!(proxy("http://internal.test/"), None, "no_proxy is honoured");

        let socks = ProxyRoutes::Rules(vec![ProxyRule::all("socks5://proxy.test:1080")]);
        assert_eq!(
            socks.http_proxy(&Url::parse("http://example.test/").unwrap()),
            None
        );

        // A socks rule first: the client connects through it, so the http rule after it is
        // not the proxy, and a 407 is the origin's.
        let socks_first = ProxyRoutes::Rules(vec![
            ProxyRule::all("socks5h://proxy.test:1080"),
            ProxyRule::all("http://proxy.test:3128"),
        ]);
        assert_eq!(
            socks_first.http_proxy(&Url::parse("http://example.test/").unwrap()),
            None
        );
        assert_eq!(
            ProxyRoutes::Disabled.http_proxy(&Url::parse("http://example.test/").unwrap()),
            None
        );
    }

    /// Neither `Debug` nor a configuration error shows a proxy password, whether it is in the
    /// rule's credentials or in its URL.
    #[test]
    fn proxy_passwords_stay_out_of_debug_and_errors() {
        let rule =
            ProxyRule::all("http://alice:hunter2@proxy.corp:8080").with_basic_auth("bob", "s3cret");
        let shown = format!("{:?}", ProxyConfig::Rules(vec![rule]));
        assert!(
            !shown.contains("hunter2") && !shown.contains("s3cret"),
            "{shown}"
        );
        assert!(
            shown.contains("proxy.corp:8080") && shown.contains("bob"),
            "{shown}"
        );

        let custom = format!(
            "{:?}",
            ProxyRule::all("http://proxy.corp").with_custom_auth("Bearer t0ken")
        );
        assert!(!custom.contains("t0ken"), "{custom}");

        for url in [
            "http://alice:hunter2@[bad",
            "http://alice:hunter2@proxy corp/",
        ] {
            let err = ProxyRule::all(url).to_reqwest().unwrap_err();
            let err = format!("{err:#}");
            assert!(!err.contains("hunter2"), "{err}");
        }
        let err = ProxyRule::all("http://alice:hunter2@proxy.corp")
            .with_custom_auth("bad\nvalue")
            .to_reqwest()
            .unwrap_err();
        assert!(!format!("{err:#}").contains("hunter2"), "{err:#}");
    }

    /// A socks proxy with `with_basic_auth` offers username/password in its handshake (RFC 1929),
    /// also when a port-bearing bypass entry makes the rule decide per request, and when the URL
    /// has a tab in it, which `Url` drops.
    #[cfg(feature = "socks")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_socks_rule_with_a_port_entry_authenticates() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for scheme in ["socks5://", "socks5:\t//"] {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let proxy = format!("{scheme}{}", listener.local_addr().unwrap());
            let greeting = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = [0u8; 2];
                stream.read_exact(&mut head).await.unwrap();
                let mut methods = vec![0u8; head[1] as usize];
                stream.read_exact(&mut methods).await.unwrap();
                assert!(methods.contains(&0x02), "{methods:?}");
                stream.write_all(&[5, 2]).await.unwrap();
                // RFC 1929: version, then the username and the password, each length-prefixed.
                let mut auth = [0u8; 2];
                stream.read_exact(&mut auth).await.unwrap();
                let mut user = vec![0u8; auth[1] as usize];
                stream.read_exact(&mut user).await.unwrap();
                let mut pass = vec![0u8; stream.read_u8().await.unwrap() as usize];
                stream.read_exact(&mut pass).await.unwrap();
                let pair = (
                    String::from_utf8(user).unwrap(),
                    String::from_utf8(pass).unwrap(),
                );
                // Kept open, so the client does not fail first.
                (pair, stream)
            });
            let cfg = ProxyConfig::Rules(vec![ProxyRule::all(proxy)
                .with_basic_auth("alice", "p@ss:w%rd")
                .bypassing("localhost:1")]);
            let client = cfg
                .apply(reqwest::Client::builder())
                .unwrap()
                .build()
                .unwrap();
            let send = client.get("http://192.0.2.1/").send();
            let (pair, _stream) = tokio::select! {
                biased;
                m = greeting => m.unwrap(),
                r = send => panic!("the client never authenticated: {r:?}"),
            };
            assert_eq!(pair, ("alice".to_string(), "p@ss:w%rd".to_string()));
        }
    }
}
