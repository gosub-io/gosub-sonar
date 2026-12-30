//! Computing the `Origin` header and the `Sec-Fetch-*` fetch metadata headers ([spec]).
//!
//! The `Sec-Fetch-*` headers describe how a request came about: what the resource is for
//! ([`Sec-Fetch-Dest`]), the request mode ([`Sec-Fetch-Mode`]), how the target relates to the
//! initiating site ([`Sec-Fetch-Site`]), and whether a user asked for it ([`Sec-Fetch-User`]).
//! `Origin` names the initiator on requests with side effects (non-GET) and on CORS requests.
//!
//! Set [`FetchRequest::destination`] and [`FetchRequest::mode`] to describe the request;
//! [`FetchRequest::origin`] is the initiating origin behind `Sec-Fetch-Site` and `Origin`.
//! The fetcher owns these headers and overwrites hand-set values, matching the forbidden
//! header name rules in browsers.
//!
//! Like `Referer`, the values are recomputed at every redirect hop. `Sec-Fetch-Site` can only
//! degrade across a chain, and `Origin` becomes the literal `null` once the chain redirects
//! away from an origin the request had already left.
//!
//! `Sec-Fetch-Site: same-site` means same scheme and same registrable domain (eTLD+1, per the
//! public suffix list), so `a.example.com` → `b.example.com` is same-site while
//! `a.github.io` → `b.github.io` is not. Same host on another port is same-site too, since a
//! site has no port.
//!
//! Inert on `wasm32`: these are forbidden header names there, so the browser strips ours and
//! applies its own.
//!
//! [spec]: https://w3c.github.io/webappsec-fetch-metadata/
//! [`Sec-Fetch-Dest`]: RequestDestination
//! [`Sec-Fetch-Mode`]: RequestMode
//! [`Sec-Fetch-Site`]: SecFetchSite
//! [`Sec-Fetch-User`]: crate::net::types::Initiator
//! [`FetchRequest::destination`]: crate::net::types::FetchRequest::destination
//! [`FetchRequest::mode`]: crate::net::types::FetchRequest::mode
//! [`FetchRequest::origin`]: crate::net::types::FetchRequest::origin

use crate::net::mixed_content::is_potentially_trustworthy;
use crate::net::referrer::ReferrerPolicy;
use http::{header, HeaderMap, HeaderValue, Method};
use url::{Host, Origin, Url};

static SEC_FETCH_DEST: header::HeaderName = header::HeaderName::from_static("sec-fetch-dest");
static SEC_FETCH_MODE: header::HeaderName = header::HeaderName::from_static("sec-fetch-mode");
static SEC_FETCH_SITE: header::HeaderName = header::HeaderName::from_static("sec-fetch-site");
static SEC_FETCH_USER: header::HeaderName = header::HeaderName::from_static("sec-fetch-user");

/// What the fetched resource will be used as — the request's *destination* ([Fetch §2.2.5]),
/// sent as `Sec-Fetch-Dest`.
///
/// [Fetch §2.2.5]: https://fetch.spec.whatwg.org/#concept-request-destination
///
/// Non-exhaustive: Fetch adds values (`webidentity`, `webtransport` are ones sonar does not
/// have yet), and adding them here must not break a `match` downstream.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
#[non_exhaustive]
pub enum RequestDestination {
    /// No particular destination (the default — e.g. `fetch()`, beacons, downloads).
    /// Sent as the token `empty`.
    #[default]
    Empty,
    /// `<audio>`
    Audio,
    /// `audioWorklet.addModule()`
    AudioWorklet,
    /// A top-level navigation
    Document,
    /// `<embed>`
    Embed,
    /// `@font-face`
    Font,
    /// `<frame>` navigation
    Frame,
    /// `<iframe>` navigation
    Iframe,
    /// `<img>`, `background-image`, favicon, …
    Image,
    /// JSON module import
    Json,
    /// `<link rel="manifest">`
    Manifest,
    /// `<object>`
    Object,
    /// `CSS.paintWorklet.addModule()`
    PaintWorklet,
    /// CSP or other reporting
    Report,
    /// `<script>`, module imports, `importScripts()`
    Script,
    /// Service worker registration
    ServiceWorker,
    /// `new SharedWorker()`
    SharedWorker,
    /// `<link rel="stylesheet">`, `@import`
    Style,
    /// `<track>`
    Track,
    /// `<video>`
    Video,
    /// `new Worker()`
    Worker,
    /// `<?xml-stylesheet?>` XSLT
    Xslt,
}

impl RequestDestination {
    /// Whether a request to this destination is a navigation request (Fetch §2.2.5):
    /// `document`, `embed`, `frame`, `iframe` or `object`. Only those send `Sec-Fetch-User`.
    pub fn is_navigation(self) -> bool {
        matches!(
            self,
            Self::Document | Self::Embed | Self::Frame | Self::Iframe | Self::Object
        )
    }

    /// The token sent in `Sec-Fetch-Dest`. The empty destination is sent as `empty`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Audio => "audio",
            Self::AudioWorklet => "audioworklet",
            Self::Document => "document",
            Self::Embed => "embed",
            Self::Font => "font",
            Self::Frame => "frame",
            Self::Iframe => "iframe",
            Self::Image => "image",
            Self::Json => "json",
            Self::Manifest => "manifest",
            Self::Object => "object",
            Self::PaintWorklet => "paintworklet",
            Self::Report => "report",
            Self::Script => "script",
            Self::ServiceWorker => "serviceworker",
            Self::SharedWorker => "sharedworker",
            Self::Style => "style",
            Self::Track => "track",
            Self::Video => "video",
            Self::Worker => "worker",
            Self::Xslt => "xslt",
        }
    }
}

/// How the request relates to cross-origin rules — the request's *mode* ([Fetch §2.2.5]),
/// sent as `Sec-Fetch-Mode`.
///
/// This crate does not enforce CORS; the mode only shapes the `Sec-Fetch-Mode` and `Origin`
/// headers so the server sees the same request a browser would send.
///
/// [Fetch §2.2.5]: https://fetch.spec.whatwg.org/#concept-request-mode
///
/// Non-exhaustive: Fetch adds values (`webidentity`, `webtransport` are ones sonar does not
/// have yet), and adding them here must not break a `match` downstream.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
#[non_exhaustive]
pub enum RequestMode {
    /// Cross-origin allowed without the response being readable cross-origin — how browsers
    /// load `<img>`, `<script>`, and most other markup-initiated subresources. The default.
    #[default]
    NoCors,
    /// A CORS request (`fetch()`, `XMLHttpRequest`, `crossorigin` attributes). Sends `Origin`
    /// on cross-origin requests.
    Cors,
    /// Only same-origin fetches make sense for this request.
    SameOrigin,
    /// A navigation (document, frame, or iframe load). Enables `Sec-Fetch-User`.
    Navigate,
    /// A WebSocket handshake. Always sends `Origin`.
    Websocket,
}

impl RequestMode {
    /// The token sent in `Sec-Fetch-Mode`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoCors => "no-cors",
            Self::Cors => "cors",
            Self::SameOrigin => "same-origin",
            Self::Navigate => "navigate",
            Self::Websocket => "websocket",
        }
    }
}

/// The relation between the initiating origin and the request target, sent as `Sec-Fetch-Site`.
///
/// Ordered so that [`min`](Ord::min) degrades correctly across a redirect chain:
/// `same-origin` > `same-site` > `cross-site`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum SecFetchSite {
    /// The request was not triggered by web content at all (no initiating origin — e.g. an
    /// address bar navigation or a bookmark).
    None,
    /// The target belongs to a different site than the initiator.
    CrossSite,
    /// Same site (same scheme and registrable domain), different origin.
    SameSite,
    /// The target is the initiator's own origin.
    SameOrigin,
}

impl SecFetchSite {
    /// The token sent in `Sec-Fetch-Site`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::CrossSite => "cross-site",
            Self::SameSite => "same-site",
            Self::SameOrigin => "same-origin",
        }
    }
}

/// Classify one hop's target against the initiating origin.
///
/// Never returns [`SecFetchSite::None`]; that value means there is no initiating origin at
/// all. Same site is schemeful: same scheme and [`same_site_host`] hosts.
pub(crate) fn classify_site(initiator: &Origin, target: &Url) -> SecFetchSite {
    let target_origin = target.origin();
    if *initiator == target_origin {
        return SecFetchSite::SameOrigin;
    }
    match (initiator, &target_origin) {
        (Origin::Tuple(s1, h1, _), Origin::Tuple(s2, h2, _))
            if s1 == s2 && same_site_host(h1, h2) =>
        {
            SecFetchSite::SameSite
        }
        _ => SecFetchSite::CrossSite,
    }
}

/// Two hosts are same site when they are equal, or both are domains with the same registrable
/// domain (HTML "same site"). IP addresses and hosts without a registrable domain (`localhost`,
/// a bare public suffix) only match themselves.
fn same_site_host(a: &Host, b: &Host) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (Host::Domain(a), Host::Domain(b)) => {
            match (registrable_domain(a), registrable_domain(b)) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn registrable_domain(host: &str) -> Option<&str> {
    psl::domain_str(host)
}

// No public suffix list on wasm32; the browser sets Sec-Fetch-Site itself there anyway.
#[cfg(target_arch = "wasm32")]
fn registrable_domain(_host: &str) -> Option<&str> {
    None
}

/// Set (or clear) the four `Sec-Fetch-*` headers for one hop.
///
/// Per spec these only go to potentially trustworthy targets; a plaintext hop has them
/// removed, including values carried over from an earlier hop. `Sec-Fetch-User` is only ever
/// `?1` on a user-activated navigation request, which Fetch defines by its destination
/// (`document`, `embed`, `frame`, `iframe`, `object`), not its mode; otherwise the header is
/// absent.
pub(crate) fn apply_sec_fetch_headers(
    headers: &mut HeaderMap,
    target: &Url,
    destination: RequestDestination,
    mode: RequestMode,
    site: SecFetchSite,
    user_activated: bool,
) {
    if !is_potentially_trustworthy(target) {
        headers.remove(&SEC_FETCH_DEST);
        headers.remove(&SEC_FETCH_MODE);
        headers.remove(&SEC_FETCH_SITE);
        headers.remove(&SEC_FETCH_USER);
        return;
    }
    headers.insert(
        &SEC_FETCH_DEST,
        HeaderValue::from_static(destination.as_str()),
    );
    headers.insert(&SEC_FETCH_MODE, HeaderValue::from_static(mode.as_str()));
    headers.insert(&SEC_FETCH_SITE, HeaderValue::from_static(site.as_str()));
    if destination.is_navigation() && user_activated {
        headers.insert(&SEC_FETCH_USER, HeaderValue::from_static("?1"));
    } else {
        headers.remove(&SEC_FETCH_USER);
    }
}

/// The `Origin` header value for one hop, or `None` when the header must be omitted
/// (Fetch, *append a request `Origin` header*).
///
/// The header is sent on any method other than GET/HEAD, and on CORS-mode or WebSocket
/// requests that cross an origin. `tainted` is the request's *tainted origin flag*; once set,
/// the value is the literal `null`. On non-CORS requests the referrer policy caps `Origin`
/// the same way it caps `Referer`, so the header cannot leak what the policy just hid.
pub(crate) fn origin_header_value(
    initiator: &Origin,
    tainted: bool,
    method: &Method,
    mode: RequestMode,
    referrer_policy: ReferrerPolicy,
    target: &Url,
) -> Option<String> {
    let cors_like = matches!(mode, RequestMode::Cors | RequestMode::Websocket);
    // Fetch §3.1: a WebSocket handshake always carries it, same-origin too, since that is what
    // the server checks to refuse a handshake from another site. A cors request carries it once
    // its response tainting is cors: when it left its origin, or was redirected away from it.
    let needed = !matches!(*method, Method::GET | Method::HEAD)
        || mode == RequestMode::Websocket
        || (mode == RequestMode::Cors && (tainted || *initiator != target.origin()));
    if !needed {
        return None;
    }
    if tainted {
        return Some("null".to_string());
    }
    // An opaque origin has no serialisation other than `null`.
    let Origin::Tuple(scheme, _, _) = initiator else {
        return Some("null".to_string());
    };
    if !cors_like {
        let cloaked = match referrer_policy {
            ReferrerPolicy::NoReferrer => true,
            ReferrerPolicy::NoReferrerWhenDowngrade
            | ReferrerPolicy::StrictOrigin
            | ReferrerPolicy::StrictOriginWhenCrossOrigin => {
                scheme == "https" && target.scheme() != "https"
            }
            ReferrerPolicy::SameOrigin => *initiator != target.origin(),
            ReferrerPolicy::Origin
            | ReferrerPolicy::OriginWhenCrossOrigin
            | ReferrerPolicy::UnsafeUrl => false,
        };
        if cloaked {
            return Some("null".to_string());
        }
    }
    Some(initiator.ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn o(s: &str) -> Origin {
        u(s).origin()
    }

    #[test]
    fn site_classification() {
        let init = o("https://example.com");
        assert_eq!(
            classify_site(&init, &u("https://example.com/a")),
            SecFetchSite::SameOrigin
        );
        // A site has no port: same scheme and host on another port is still the same site.
        assert_eq!(
            classify_site(&init, &u("https://example.com:8443/a")),
            SecFetchSite::SameSite
        );
        // Schemeful sites: http and https on one host are different sites.
        assert_eq!(
            classify_site(&init, &u("http://example.com/a")),
            SecFetchSite::CrossSite
        );
        assert_eq!(
            classify_site(&init, &u("https://other.com/a")),
            SecFetchSite::CrossSite
        );
    }

    #[test]
    fn site_classification_uses_registrable_domain() {
        let init = o("https://a.example.com");
        // same eTLD+1
        assert_eq!(
            classify_site(&init, &u("https://b.example.com/")),
            SecFetchSite::SameSite
        );
        assert_eq!(
            classify_site(&init, &u("https://example.com/")),
            SecFetchSite::SameSite
        );
        assert_eq!(
            classify_site(&init, &u("https://deep.b.example.com:8443/")),
            SecFetchSite::SameSite
        );
        assert_eq!(
            classify_site(&init, &u("https://example.org/")),
            SecFetchSite::CrossSite
        );
        assert_eq!(
            classify_site(&init, &u("https://notexample.com/")),
            SecFetchSite::CrossSite
        );

        // multi-label public suffixes
        assert_eq!(
            classify_site(
                &o("https://x.example.co.uk"),
                &u("https://y.example.co.uk/")
            ),
            SecFetchSite::SameSite
        );
        assert_eq!(
            classify_site(&o("https://a.co.uk"), &u("https://b.co.uk/")),
            SecFetchSite::CrossSite
        );
        // private-section suffixes: every github.io user is its own site
        assert_eq!(
            classify_site(&o("https://a.github.io"), &u("https://b.github.io/")),
            SecFetchSite::CrossSite
        );

        // hosts without a registrable domain only match themselves
        assert_eq!(
            classify_site(&o("http://localhost:3000"), &u("http://localhost:4000/")),
            SecFetchSite::SameSite
        );
        assert_eq!(
            classify_site(&o("http://a.localhost"), &u("http://b.localhost/")),
            SecFetchSite::CrossSite
        );
        assert_eq!(
            classify_site(&o("http://127.0.0.1"), &u("http://127.0.0.1:8080/")),
            SecFetchSite::SameSite
        );
        assert_eq!(
            classify_site(&o("http://127.0.0.1"), &u("http://127.0.0.2/")),
            SecFetchSite::CrossSite
        );
    }

    /// `min` is how the redirect loop degrades the value across a chain, so the variant order
    /// is load-bearing.
    #[test]
    fn site_ordering_degrades() {
        assert_eq!(
            SecFetchSite::SameOrigin.min(SecFetchSite::CrossSite),
            SecFetchSite::CrossSite
        );
        assert_eq!(
            SecFetchSite::SameSite.min(SecFetchSite::SameOrigin),
            SecFetchSite::SameSite
        );
    }

    #[test]
    fn sec_fetch_headers_are_only_sent_to_trustworthy_targets() {
        let mut headers = HeaderMap::new();
        apply_sec_fetch_headers(
            &mut headers,
            &u("https://example.com/a"),
            RequestDestination::Image,
            RequestMode::NoCors,
            SecFetchSite::SameOrigin,
            false,
        );
        assert_eq!(headers.get("sec-fetch-dest").unwrap(), "image");
        assert_eq!(headers.get("sec-fetch-mode").unwrap(), "no-cors");
        assert_eq!(headers.get("sec-fetch-site").unwrap(), "same-origin");
        assert!(headers.get("sec-fetch-user").is_none());

        // A plaintext hop must clear values carried over from a trustworthy hop.
        apply_sec_fetch_headers(
            &mut headers,
            &u("http://example.com/a"),
            RequestDestination::Image,
            RequestMode::NoCors,
            SecFetchSite::SameOrigin,
            false,
        );
        assert!(headers.get("sec-fetch-dest").is_none());
        assert!(headers.get("sec-fetch-mode").is_none());
        assert!(headers.get("sec-fetch-site").is_none());
    }

    /// Fetch Metadata §2.4: "If r is not a navigation request, or if r's user-activation is
    /// false, return." A navigation request is one by destination: `document`, `embed`,
    /// `frame`, `iframe` or `object`, whatever the mode.
    #[test]
    fn sec_fetch_user_requires_a_user_activated_navigation() {
        let target = u("https://example.com/a");
        let cases = [
            (
                RequestDestination::Document,
                RequestMode::Navigate,
                true,
                Some("?1"),
            ),
            (
                RequestDestination::Document,
                RequestMode::Navigate,
                false,
                None,
            ),
            (
                RequestDestination::Iframe,
                RequestMode::Navigate,
                true,
                Some("?1"),
            ),
            (
                RequestDestination::Embed,
                RequestMode::NoCors,
                true,
                Some("?1"),
            ),
            (
                RequestDestination::Object,
                RequestMode::NoCors,
                true,
                Some("?1"),
            ),
            (RequestDestination::Empty, RequestMode::Navigate, true, None),
            (RequestDestination::Image, RequestMode::NoCors, true, None),
        ];
        for (destination, mode, activated, expected) in cases {
            let mut headers = HeaderMap::new();
            apply_sec_fetch_headers(
                &mut headers,
                &target,
                destination,
                mode,
                SecFetchSite::None,
                activated,
            );
            assert_eq!(
                headers.get("sec-fetch-user").map(|v| v.to_str().unwrap()),
                expected,
                "{destination:?} {mode:?} activated={activated}"
            );
        }
    }

    fn origin_for(
        initiator: &str,
        tainted: bool,
        method: Method,
        mode: RequestMode,
        policy: ReferrerPolicy,
        target: &str,
    ) -> Option<String> {
        origin_header_value(&o(initiator), tainted, &method, mode, policy, &u(target))
    }

    #[test]
    fn origin_is_sent_for_side_effect_methods_and_cors() {
        let policy = ReferrerPolicy::default();
        // A plain no-cors GET carries no Origin.
        assert_eq!(
            origin_for(
                "https://example.com",
                false,
                Method::GET,
                RequestMode::NoCors,
                policy,
                "https://other.com/a"
            ),
            None
        );
        // POST always identifies its sender.
        assert_eq!(
            origin_for(
                "https://example.com",
                false,
                Method::POST,
                RequestMode::NoCors,
                policy,
                "https://other.com/a"
            )
            .as_deref(),
            Some("https://example.com")
        );
        // A CORS GET sends Origin only when it actually crosses one.
        assert_eq!(
            origin_for(
                "https://example.com",
                false,
                Method::GET,
                RequestMode::Cors,
                policy,
                "https://example.com/a"
            ),
            None
        );
        assert_eq!(
            origin_for(
                "https://example.com",
                false,
                Method::GET,
                RequestMode::Cors,
                policy,
                "https://other.com/a"
            )
            .as_deref(),
            Some("https://example.com")
        );
        // A WebSocket handshake always sends it (Fetch §3.1), cross-origin and same-origin alike.
        for target in [
            "wss://other.com/a",
            "wss://example.com/a",
            "https://example.com/a",
        ] {
            assert_eq!(
                origin_for(
                    "https://example.com",
                    false,
                    Method::GET,
                    RequestMode::Websocket,
                    policy,
                    target
                )
                .as_deref(),
                Some("https://example.com"),
                "{target}"
            );
        }
        // A same-origin cors GET does not.
        assert_eq!(
            origin_for(
                "https://example.com",
                false,
                Method::GET,
                RequestMode::Cors,
                policy,
                "https://example.com/a"
            ),
            None
        );
    }

    /// The referrer policy caps Origin on non-CORS requests, exactly as it caps Referer.
    #[test]
    fn origin_is_cloaked_by_the_referrer_policy() {
        // no-referrer hides the origin everywhere.
        assert_eq!(
            origin_for(
                "https://example.com",
                false,
                Method::POST,
                RequestMode::NoCors,
                ReferrerPolicy::NoReferrer,
                "https://example.com/a"
            )
            .as_deref(),
            Some("null")
        );
        // The strict policies hide it on an https → http downgrade.
        assert_eq!(
            origin_for(
                "https://example.com",
                false,
                Method::POST,
                RequestMode::NoCors,
                ReferrerPolicy::default(),
                "http://other.com/a"
            )
            .as_deref(),
            Some("null")
        );
        // same-origin hides it from every other origin.
        assert_eq!(
            origin_for(
                "https://example.com",
                false,
                Method::POST,
                RequestMode::NoCors,
                ReferrerPolicy::SameOrigin,
                "https://other.com/a"
            )
            .as_deref(),
            Some("null")
        );
        // CORS requests are exempt: the protocol requires the true origin.
        assert_eq!(
            origin_for(
                "https://example.com",
                false,
                Method::POST,
                RequestMode::Cors,
                ReferrerPolicy::NoReferrer,
                "https://other.com/a"
            )
            .as_deref(),
            Some("https://example.com")
        );
    }

    #[test]
    fn tainted_and_opaque_origins_serialise_as_null() {
        assert_eq!(
            origin_for(
                "https://example.com",
                true,
                Method::POST,
                RequestMode::NoCors,
                ReferrerPolicy::default(),
                "https://example.com/a"
            )
            .as_deref(),
            Some("null")
        );
        // data: URLs have an opaque origin.
        let opaque = u("data:text/html,hi").origin();
        assert_eq!(
            origin_header_value(
                &opaque,
                false,
                &Method::POST,
                RequestMode::NoCors,
                ReferrerPolicy::default(),
                &u("https://example.com/a")
            )
            .as_deref(),
            Some("null")
        );
    }
}
