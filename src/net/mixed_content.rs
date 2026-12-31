//! Blocking insecure sub-resources loaded by a secure document ([spec]).
//!
//! An `https` page that pulls a script over plain `http` hands anyone on the network the ability
//! to rewrite it, defeating the outer TLS connection.
//!
//! Sonar checks **every redirect hop**, which a caller cannot do for itself: a check made before
//! [`Fetcher::fetch`] cannot see an `https://a` → `http://b` redirect.
//!
//! The default, [`MixedContentPolicy::Block`], is what browsers do (Mixed Content Level 2), by
//! the request's destination: images, audio and video are *upgradeable*, and are fetched over
//! `https` instead, unless the host is an IP address; everything else is blocked; and a
//! top-level navigation (destination `document`) is not mixed content at all. One difference:
//! Fetch also blocks an image requested for `srcset` or `<picture>` (initiator `imageset`),
//! which sonar cannot tell from another image, so it is upgraded too.
//!
//! [`MixedContentPolicy::Upgrade`] is `upgrade-insecure-requests` ([Upgrade Insecure
//! Requests][uir]): every insecure request is upgraded, except a top-level navigation to another
//! host or port than the document's, or than those it inherits from the documents above it, that
//! is not a form submission.
//!
//! The check comes before HSTS, as in Fetch (main fetch steps 6, 7 and 10): what it blocks is
//! blocked for a known HSTS host too, so a page cannot tell whether the user has been there.
//!
//! To wire it up, set [`FetcherConfig::mixed_content`] for the fetcher-wide default and
//! [`FetchRequest::origin`] to the initiating document. Without an origin the check is inert,
//! and so it is for a document opened from a `file:` URL: its origin is opaque, so nothing it
//! loads is mixed content, as in browsers. A nested document with an opaque or insecure origin is
//! protected when a document above it is secure (§4.3); set [`FetchRequest::secure_ancestor`] for
//! that.
//!
//! On `wasm32` the browser follows redirects itself and cannot be asked not to, so only the
//! initial URL is checked; the browser blocks the hops sonar never sees.
//!
//! [spec]: https://w3c.github.io/webappsec-mixed-content/
//! [uir]: https://w3c.github.io/webappsec-upgrade-insecure-requests/
//! [`Fetcher::fetch`]: crate::net::fetcher::Fetcher::fetch
//! [`FetcherConfig::mixed_content`]: crate::net::fetcher::FetcherConfig::mixed_content
//! [`FetchRequest::origin`]: crate::net::types::FetchRequest::origin
//! [`FetchRequest::mixed_content`]: crate::net::types::FetchRequest::mixed_content
//! [`FetchRequest::secure_ancestor`]: crate::net::types::FetchRequest::secure_ancestor

use crate::net::fetch_metadata::RequestDestination;
use http::Method;
use url::{Host, Origin, Url};

/// What to do with an insecure sub-resource requested by a secure document.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum MixedContentPolicy {
    /// Send the request unchanged: the user agent was told to allow mixed content (Mixed
    /// Content §4.4), or the embedder opts out of mixed content handling.
    Allow,
    /// Rewrite the request URL to `https` before sending it, as `upgrade-insecure-requests` does.
    /// There is no fallback to `http` if the upgraded request fails.
    ///
    /// A top-level navigation (destination `document`) is upgraded only when it goes to the host
    /// and port of the requesting origin, or of an origin in
    /// [`FetchRequest::inherited_upgrade_origins`]; to any other it is sent unchanged (Upgrade
    /// Insecure Requests §4.1). A form submission is upgraded wherever it goes: a `POST`, or a
    /// request with [`FetchRequest::form_submission`] set.
    ///
    /// [`FetchRequest::form_submission`]: crate::net::types::FetchRequest::form_submission
    /// [`FetchRequest::inherited_upgrade_origins`]:
    ///     crate::net::types::FetchRequest::inherited_upgrade_origins
    Upgrade,
    /// What browsers do (Mixed Content Level 2), and the default: an image, audio or video
    /// request is upgraded to `https` unless its host is an IP address, any other request is
    /// rejected with [`NetError::Blocked`](crate::net::types::NetError::Blocked), and a top-level
    /// navigation is let through.
    #[default]
    Block,
}

/// The outcome of a mixed content check.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum MixedContentAction {
    /// Not mixed content, or explicitly permitted. Send the request as-is.
    Allow,
    /// Send the request to this `https` URL instead of the original `http` one, or to this `wss`
    /// URL instead of a `ws` one.
    Upgrade(Url),
    /// Refuse to send the request.
    Block,
}

/// Returns `true` if `host` is a loopback address or a `localhost` domain.
///
/// Traffic to these hosts never leaves the machine, so it is trustworthy regardless of scheme
/// (see [secure contexts §3.1][spec]).
///
/// Generic over the domain's string type so it accepts both `Url::host` (`Host<&str>`) and
/// `Origin::Tuple` (`Host<String>`).
///
/// [spec]: https://w3c.github.io/webappsec-secure-contexts/#is-origin-trustworthy
fn is_loopback_host<S: AsRef<str>>(host: &Host<S>) -> bool {
    match host {
        // `Url` lowercases domains during parsing, so an ASCII comparison is enough. The fully
        // qualified forms, with one trailing dot, count too (secure contexts §3.1 step 5).
        Host::Domain(d) => {
            let d = d.as_ref();
            let d = d.strip_suffix('.').unwrap_or(d);
            d == "localhost" || d.ends_with(".localhost")
        }
        // The whole 127.0.0.0/8 block is loopback, not just 127.0.0.1.
        Host::Ipv4(ip) => ip.octets()[0] == 127,
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// Returns `true` if `scheme` is authenticated by construction.
fn is_trustworthy_scheme(scheme: &str) -> bool {
    matches!(scheme, "https" | "wss" | "file")
}

/// Returns `true` if `url` is a *potentially trustworthy URL*.
///
/// `data:`, `blob:`, and `about:blank` are trustworthy per spec but are never fetched over the
/// network, so they are not handled here.
pub fn is_potentially_trustworthy(url: &Url) -> bool {
    is_trustworthy_scheme(url.scheme()) || url.host().is_some_and(|h| is_loopback_host(&h))
}

/// Returns `true` if `origin` is a *potentially trustworthy origin*.
///
/// An opaque (serialised as `"null"`) origin is never trustworthy. That includes the origin of
/// a `file:` URL, which the URL standard makes opaque, even though a `file:` *URL* counts as
/// trustworthy in [`is_potentially_trustworthy`].
pub fn is_origin_potentially_trustworthy(origin: &Origin) -> bool {
    match origin {
        Origin::Opaque(_) => false,
        Origin::Tuple(scheme, host, _) => is_trustworthy_scheme(scheme) || is_loopback_host(host),
    }
}

/// Rewrite an insecure URL to its secure equivalent: `http` to `https`, as the *upgrade a mixed
/// content request* algorithm does, and `ws` to `wss` (Upgrade Insecure Requests §2, "upgraded").
/// Returns `None` for any other scheme.
///
/// An explicit non-default port is preserved: the spec only drops port 80, which `Url` has
/// already normalised away as the default for `http` and `ws`.
fn upgrade(url: &Url) -> Option<Url> {
    let scheme = match url.scheme() {
        "http" => "https",
        "ws" => "wss",
        _ => return None,
    };
    let mut upgraded = url.clone();
    upgraded.set_scheme(scheme).ok()?;
    Some(upgraded)
}

/// Returns `true` if a navigation with this (normalized) method is a form submission. A link is
/// always a `GET`, so a `POST` is a form; for a form sent with `GET` the caller has to say so
/// ([`FetchRequest::form_submission`](crate::net::types::FetchRequest::form_submission)).
pub(crate) fn is_form_submission(method: &Method) -> bool {
    *method == Method::POST
}

/// The host and port of `origin`, `None` for an opaque one. As in a URL, a scheme's default port
/// counts as no port.
pub(crate) fn host_and_port(origin: &Origin) -> Option<(&Host, Option<u16>)> {
    let Origin::Tuple(scheme, host, port) = origin else {
        return None;
    };
    let default_port = match scheme.as_str() {
        "https" | "wss" => 443,
        _ => 80,
    };
    Some((host, (*port != default_port).then_some(*port)))
}

/// Returns `true` if `url` has the host and port of `origin`, so `http://a.test` matches the
/// origin `https://a.test`.
fn is_same_host_and_port(origin: &Origin, url: &Url) -> bool {
    host_and_port(origin)
        .is_some_and(|(host, port)| url.host().is_some_and(|h| h == *host) && url.port() == port)
}

/// The document a request comes from, as far as the mixed content check looks at it.
#[derive(Debug, Copy, Clone, Default)]
pub(crate) struct Requester<'a> {
    /// `None` when no document made the request.
    pub(crate) origin: Option<&'a Origin>,
    /// Whether a document above it has a potentially trustworthy origin.
    pub(crate) secure_ancestor: bool,
    /// The origins it inherits from the documents above it for a navigation under
    /// [`MixedContentPolicy::Upgrade`].
    pub(crate) inherited_upgrade_origins: &'a [Origin],
}

impl Requester<'_> {
    /// Returns `true` if what the document loads can be mixed content (Mixed Content §4.3): its
    /// own origin is potentially trustworthy, or that of a document above it is.
    pub(crate) fn is_protected(&self) -> bool {
        self.origin
            .is_some_and(|o| self.secure_ancestor || is_origin_potentially_trustworthy(o))
    }

    /// Returns `true` if a link to `url` stays on the document's own host and port, or on those
    /// it inherits.
    fn upgrades_link_to(&self, url: &Url) -> bool {
        self.origin
            .into_iter()
            .chain(self.inherited_upgrade_origins)
            .any(|o| is_same_host_and_port(o, url))
    }
}

/// Decide what to do with a request for `url` initiated by a document at `origin`.
///
/// Returns [`MixedContentAction::Allow`] unless *all* of the following hold:
///
/// 1. `origin` is `Some` — there is a document context to protect.
/// 2. That origin is potentially trustworthy — an insecure document has nothing to downgrade.
/// 3. `url` is *not* potentially trustworthy — the sub-resource is the insecure part.
///
/// Only then does `policy` decide between allowing, upgrading, and blocking.
///
/// The request's destination is not known here, so it is judged as a subresource of no
/// particular kind; [`evaluate_for`] takes it into account. Neither knows the documents above the
/// one at `origin`, so it is judged as one that is not embedded.
pub fn evaluate(
    policy: MixedContentPolicy,
    origin: Option<&Origin>,
    url: &Url,
) -> MixedContentAction {
    evaluate_for(policy, origin, url, RequestDestination::Empty)
}

/// [`evaluate`] for a request with this destination.
///
/// A top-level navigation (destination `document`) is never mixed content: following a link
/// from an `https` page to an `http` one leaves the secure page rather than loading something
/// into it (Mixed Content §4.4). Nested documents have their own destinations (`iframe`,
/// `frame`), and are checked like any subresource.
///
/// [`MixedContentPolicy::Upgrade`] does upgrade a navigation to the origin's own host and port.
/// A navigation is judged as a link here, from a document that is not embedded. A form
/// submission, which the fetcher upgrades to any host, is not known, and neither are the origins
/// a nested document inherits.
pub fn evaluate_for(
    policy: MixedContentPolicy,
    origin: Option<&Origin>,
    url: &Url,
    destination: RequestDestination,
) -> MixedContentAction {
    let requester = Requester {
        origin,
        ..Default::default()
    };
    evaluate_request(policy, requester, url, destination, false)
}

/// [`evaluate_for`], for a request that may be a form submission or come from a nested document.
pub(crate) fn evaluate_request(
    policy: MixedContentPolicy,
    requester: Requester<'_>,
    url: &Url,
    destination: RequestDestination,
    form_submission: bool,
) -> MixedContentAction {
    if !requester.is_protected() || is_potentially_trustworthy(url) {
        return MixedContentAction::Allow;
    }
    if destination == RequestDestination::Document {
        let upgraded = policy == MixedContentPolicy::Upgrade
            && (form_submission || requester.upgrades_link_to(url));
        if !upgraded {
            return MixedContentAction::Allow;
        }
    }

    match policy {
        MixedContentPolicy::Allow => MixedContentAction::Allow,
        // A URL we cannot rewrite is one we cannot make safe, so fall through to blocking
        // rather than silently sending the insecure request.
        MixedContentPolicy::Upgrade => upgrade(url).map_or(MixedContentAction::Block, |u| {
            MixedContentAction::Upgrade(u)
        }),
        // Upgradeable content (Mixed Content §4.1): images, audio and video, except on an IP
        // host, where a certificate is unlikely and the upgrade would only trade a mixed load
        // for a failed one. The algorithm upgrades `http` alone.
        MixedContentPolicy::Block
            if matches!(
                destination,
                RequestDestination::Image | RequestDestination::Audio | RequestDestination::Video
            ) && matches!(url.host(), Some(Host::Domain(_)))
                && url.scheme() == "http" =>
        {
            upgrade(url).map_or(MixedContentAction::Block, MixedContentAction::Upgrade)
        }
        MixedContentPolicy::Block => MixedContentAction::Block,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn origin(s: &str) -> Origin {
        url(s).origin()
    }

    #[test]
    fn https_origin_blocks_http_subresource() {
        assert_eq!(
            evaluate(
                MixedContentPolicy::Block,
                Some(&origin("https://example.com")),
                &url("http://cdn.example.com/a.js"),
            ),
            MixedContentAction::Block
        );
    }

    #[test]
    fn https_origin_upgrades_http_subresource() {
        assert_eq!(
            evaluate(
                MixedContentPolicy::Upgrade,
                Some(&origin("https://example.com")),
                &url("http://cdn.example.com:8080/a.js"),
            ),
            MixedContentAction::Upgrade(url("https://cdn.example.com:8080/a.js"))
        );
    }

    #[test]
    fn upgrade_drops_default_http_port() {
        assert_eq!(
            evaluate(
                MixedContentPolicy::Upgrade,
                Some(&origin("https://example.com")),
                &url("http://cdn.example.com:80/a.js"),
            ),
            MixedContentAction::Upgrade(url("https://cdn.example.com/a.js"))
        );
    }

    /// Upgrade Insecure Requests §2: an upgraded URL is `https` or `wss`. A WebSocket stays one.
    #[test]
    fn upgrade_keeps_a_websocket_a_websocket() {
        for (target, upgraded) in [
            (
                "ws://chat.example.com/s?a=1",
                "wss://chat.example.com/s?a=1",
            ),
            ("ws://chat.example.com:80/s", "wss://chat.example.com/s"),
            (
                "ws://chat.example.com:8080/s",
                "wss://chat.example.com:8080/s",
            ),
        ] {
            assert_eq!(
                evaluate(
                    MixedContentPolicy::Upgrade,
                    Some(&origin("https://example.com")),
                    &url(target),
                ),
                MixedContentAction::Upgrade(url(upgraded)),
                "{target}"
            );
        }
    }

    /// Only `http` and `ws` have a secure equivalent. Anything else is blocked, not sent to a URL
    /// nobody asked for.
    #[test]
    fn a_scheme_without_a_secure_equivalent_is_blocked() {
        for target in ["ftp://files.example.com/a", "gopher://example.com/1"] {
            assert_eq!(
                evaluate(
                    MixedContentPolicy::Upgrade,
                    Some(&origin("https://example.com")),
                    &url(target),
                ),
                MixedContentAction::Block,
                "{target}"
            );
        }
    }

    /// Mixed Content §4.1 upgrades an image, audio or video from `http` alone.
    #[test]
    fn media_from_another_scheme_than_http_is_blocked_by_default() {
        for target in ["ws://chat.example.com/s", "ftp://files.example.com/a"] {
            for destination in [
                RequestDestination::Image,
                RequestDestination::Audio,
                RequestDestination::Video,
            ] {
                assert_eq!(
                    evaluate_for(
                        MixedContentPolicy::Block,
                        Some(&origin("https://example.com")),
                        &url(target),
                        destination,
                    ),
                    MixedContentAction::Block,
                    "{destination:?} {target}"
                );
            }
        }
    }

    #[test]
    fn allow_policy_permits_mixed_content() {
        assert_eq!(
            evaluate(
                MixedContentPolicy::Allow,
                Some(&origin("https://example.com")),
                &url("http://cdn.example.com/cat.png"),
            ),
            MixedContentAction::Allow
        );
    }

    #[test]
    fn https_subresource_is_never_mixed_content() {
        assert_eq!(
            evaluate(
                MixedContentPolicy::Block,
                Some(&origin("https://example.com")),
                &url("https://cdn.example.com/a.js"),
            ),
            MixedContentAction::Allow
        );
    }

    #[test]
    fn insecure_origin_is_not_protected() {
        assert_eq!(
            evaluate(
                MixedContentPolicy::Block,
                Some(&origin("http://example.com")),
                &url("http://cdn.example.com/a.js"),
            ),
            MixedContentAction::Allow
        );
    }

    #[test]
    fn absent_origin_is_not_protected() {
        assert_eq!(
            evaluate(MixedContentPolicy::Block, None, &url("http://example.com/")),
            MixedContentAction::Allow
        );
    }

    #[test]
    fn loopback_subresource_is_trustworthy() {
        for target in [
            "http://localhost:3000/a.js",
            "http://dev.localhost/a.js",
            // Secure contexts §3.1 step 5: "localhost." and ".localhost." count as well.
            "http://localhost./a.js",
            "http://dev.localhost./a.js",
            "http://127.0.0.1/a.js",
            "http://127.9.9.9/a.js",
            "http://[::1]:8080/a.js",
        ] {
            assert_eq!(
                evaluate(
                    MixedContentPolicy::Block,
                    Some(&origin("https://example.com")),
                    &url(target),
                ),
                MixedContentAction::Allow,
                "{target} should be potentially trustworthy"
            );
        }
    }

    #[test]
    fn loopback_origin_is_trustworthy() {
        assert_eq!(
            evaluate(
                MixedContentPolicy::Block,
                Some(&origin("http://localhost:3000")),
                &url("http://cdn.example.com/a.js"),
            ),
            MixedContentAction::Block,
            "a loopback document is a secure context and must still block mixed content"
        );
    }

    /// A local page is not protected: its subresources are never mixed content.
    #[test]
    fn file_document_is_not_protected() {
        let doc = Url::parse("file:///home/me/index.html").unwrap().origin();
        assert!(!is_origin_potentially_trustworthy(&doc));
        assert_eq!(
            evaluate(
                MixedContentPolicy::Block,
                Some(&doc),
                &Url::parse("http://cdn.test/app.js").unwrap()
            ),
            MixedContentAction::Allow
        );
        assert!(is_potentially_trustworthy(
            &Url::parse("file:///home/me/index.html").unwrap()
        ));
    }

    /// Mixed Content §4.4: a top-level navigation is not mixed content. An `iframe` is, and so
    /// is a request of unknown destination.
    #[test]
    fn a_top_level_navigation_is_not_mixed_content() {
        let doc = origin("https://example.com");
        let target = url("http://insecure.example.com/");
        let verdict =
            |destination| evaluate_for(MixedContentPolicy::Block, Some(&doc), &target, destination);
        assert_eq!(
            verdict(RequestDestination::Document),
            MixedContentAction::Allow
        );
        assert_eq!(
            verdict(RequestDestination::Iframe),
            MixedContentAction::Block
        );
        assert_eq!(
            verdict(RequestDestination::Script),
            MixedContentAction::Block
        );
        assert_eq!(
            evaluate(MixedContentPolicy::Block, Some(&doc), &target),
            MixedContentAction::Block
        );
    }

    /// Upgrade Insecure Requests §4.1: a top-level navigation is upgraded only to the host and
    /// port of the document it comes from. Everything else is upgraded wherever it goes.
    #[test]
    fn upgrade_leaves_a_navigation_to_another_host_alone() {
        let verdict = |doc: &str, target: &str, destination| {
            evaluate_for(
                MixedContentPolicy::Upgrade,
                Some(&origin(doc)),
                &url(target),
                destination,
            )
        };
        for (doc, target, upgraded) in [
            (
                "https://example.com",
                "http://example.com/a",
                "https://example.com/a",
            ),
            (
                "https://example.com",
                "http://EXAMPLE.com:80/a",
                "https://example.com/a",
            ),
            (
                "https://example.com:8443",
                "http://example.com:8443/a",
                "https://example.com:8443/a",
            ),
            (
                "https://93.184.216.34",
                "http://93.184.216.34/a",
                "https://93.184.216.34/a",
            ),
        ] {
            assert_eq!(
                verdict(doc, target, RequestDestination::Document),
                MixedContentAction::Upgrade(url(upgraded)),
                "{doc} -> {target}"
            );
        }
        for (doc, target) in [
            ("https://example.com", "http://other.example/"),
            ("https://example.com", "http://www.example.com/"),
            ("https://www.example.com", "http://example.com/"),
            ("https://example.com", "http://example.com:8080/"),
            ("https://example.com", "http://example.com:443/"),
            ("https://example.com:8443", "http://example.com/"),
            ("https://example.com", "http://93.184.216.34/"),
            ("http://localhost:3000", "http://example.com/"),
        ] {
            assert_eq!(
                verdict(doc, target, RequestDestination::Document),
                MixedContentAction::Allow,
                "{doc} -> {target}"
            );
            for destination in [
                RequestDestination::Iframe,
                RequestDestination::Frame,
                RequestDestination::Embed,
                RequestDestination::Object,
                RequestDestination::Script,
                RequestDestination::Image,
                RequestDestination::Empty,
            ] {
                assert!(
                    matches!(
                        verdict(doc, target, destination),
                        MixedContentAction::Upgrade(_)
                    ),
                    "{destination:?}: {doc} -> {target}"
                );
            }
        }
    }

    /// Upgrade Insecure Requests §3.3: a nested document inherits the hosts and ports of the
    /// documents above it that asked for the upgrade.
    #[test]
    fn upgrade_covers_a_navigation_to_an_inherited_origin() {
        let verdict = |policy, doc: Option<&str>, inherited: &[&str], target: &str, destination| {
            let inherited: Vec<Origin> = inherited.iter().map(|o| origin(o)).collect();
            evaluate_request(
                policy,
                Requester {
                    origin: doc.map(origin).as_ref(),
                    inherited_upgrade_origins: &inherited,
                    ..Default::default()
                },
                &url(target),
                destination,
                false,
            )
        };
        let widget = Some("https://widget.test");
        let document = RequestDestination::Document;
        for (inherited, target, upgraded) in [
            (
                &["https://example.com"][..],
                "http://example.com/a",
                "https://example.com/a",
            ),
            (
                &["https://example.com"],
                "http://widget.test/",
                "https://widget.test/",
            ),
            (
                &["https://example.com:8443"],
                "http://example.com:8443/",
                "https://example.com:8443/",
            ),
            (
                &["https://middle.test", "https://example.com"],
                "http://example.com/",
                "https://example.com/",
            ),
            (
                &["https://middle.test", "https://example.com"],
                "http://middle.test/",
                "https://middle.test/",
            ),
            // The embedder itself may have been loaded over http.
            (
                &["http://example.com"],
                "http://example.com/",
                "https://example.com/",
            ),
        ] {
            assert_eq!(
                verdict(
                    MixedContentPolicy::Upgrade,
                    widget,
                    inherited,
                    target,
                    document
                ),
                MixedContentAction::Upgrade(url(upgraded)),
                "{inherited:?} -> {target}"
            );
            for policy in [MixedContentPolicy::Block, MixedContentPolicy::Allow] {
                assert_eq!(
                    verdict(policy, widget, inherited, target, document),
                    MixedContentAction::Allow,
                    "{policy:?}"
                );
            }
        }
        for (doc, inherited, target) in [
            (widget, &[][..], "http://example.com/"),
            (widget, &["https://example.com"], "http://other.test/"),
            (widget, &["https://example.com"], "http://www.example.com/"),
            (widget, &["https://example.com:8443"], "http://example.com/"),
            (widget, &["https://example.com"], "http://example.com:443/"),
            // The document in between, https://middle.test, did not ask for the upgrade itself.
            (widget, &["https://example.com"], "http://middle.test/"),
            // An opaque origin has no host.
            (widget, &["data:,x"], "http://example.com/"),
            // The requesting document itself is not secure, or there is none.
            (
                Some("http://widget.test"),
                &["https://example.com"],
                "http://example.com/",
            ),
            (
                Some("data:,x"),
                &["https://example.com"],
                "http://example.com/",
            ),
            (None, &["https://example.com"], "http://example.com/"),
        ] {
            assert_eq!(
                verdict(
                    MixedContentPolicy::Upgrade,
                    doc,
                    inherited,
                    target,
                    document
                ),
                MixedContentAction::Allow,
                "{doc:?}, {inherited:?} -> {target}"
            );
        }
        // The list only counts for a top-level navigation: the rest is upgraded wherever it goes.
        for destination in [RequestDestination::Iframe, RequestDestination::Script] {
            for inherited in [&[][..], &["https://example.com"]] {
                assert_eq!(
                    verdict(
                        MixedContentPolicy::Upgrade,
                        widget,
                        inherited,
                        "http://other.test/",
                        destination
                    ),
                    MixedContentAction::Upgrade(url("https://other.test/")),
                    "{destination:?} {inherited:?}"
                );
            }
        }
    }

    /// Mixed Content §4.3: a document without a secure origin of its own is protected when one
    /// above it has one. Navigations and trustworthy URLs are judged as for a secure document.
    #[test]
    fn a_secure_ancestor_protects_a_document_without_a_secure_origin() {
        use MixedContentPolicy::{Allow, Block, Upgrade};
        use RequestDestination::{Document, Empty, Iframe, Image, Script};
        let (cdn, ip) = ("http://cdn.test/x", "http://93.184.216.34/x");
        let send = MixedContentAction::Allow;
        let block = MixedContentAction::Block;
        let to = |target| MixedContentAction::Upgrade(url(target));
        for doc in ["data:,x", "file:///index.html", "http://frame.test"] {
            let doc = origin(doc);
            let embedder = [origin("https://example.com")];
            let verdict = |secure_ancestor, policy, target, destination, form| {
                let requester = Requester {
                    origin: Some(&doc),
                    secure_ancestor,
                    inherited_upgrade_origins: &embedder,
                };
                evaluate_request(policy, requester, &url(target), destination, form)
            };
            for (policy, target, destination, form, expected) in [
                (Block, cdn, Script, false, block.clone()),
                (Block, cdn, Iframe, false, block.clone()),
                (Block, cdn, Empty, false, block.clone()),
                (Block, cdn, Image, false, to("https://cdn.test/x")),
                (Block, ip, Image, false, block.clone()),
                (Upgrade, cdn, Script, false, to("https://cdn.test/x")),
                (Upgrade, cdn, Iframe, false, to("https://cdn.test/x")),
                (Upgrade, ip, Image, false, to("https://93.184.216.34/x")),
                (Upgrade, cdn, Document, true, to("https://cdn.test/x")),
                (
                    Upgrade,
                    "http://example.com/x",
                    Document,
                    false,
                    to("https://example.com/x"),
                ),
                // These go out as they are, with a secure document above or without.
                (Allow, cdn, Script, false, send.clone()),
                (Allow, cdn, Image, false, send.clone()),
                (Block, cdn, Document, false, send.clone()),
                (Block, cdn, Document, true, send.clone()),
                (Upgrade, cdn, Document, false, send.clone()),
                (Block, "https://cdn.test/x", Script, false, send.clone()),
                (Upgrade, "https://cdn.test/x", Script, false, send.clone()),
                (Block, "http://localhost/x", Script, false, send.clone()),
                (Upgrade, "http://127.0.0.1/x", Script, false, send.clone()),
            ] {
                let case = format!("{doc:?}, {policy:?}, {target}, {destination:?}, form {form}");
                assert_eq!(
                    verdict(true, policy, target, destination, form),
                    expected,
                    "{case}"
                );
                assert_eq!(
                    verdict(false, policy, target, destination, form),
                    send,
                    "no secure ancestor: {case}"
                );
            }
        }
    }

    /// A secure document is protected whatever is above it, and without a document there is
    /// nothing to protect.
    #[test]
    fn a_secure_ancestor_changes_nothing_for_a_secure_document_or_none() {
        for policy in [
            MixedContentPolicy::Allow,
            MixedContentPolicy::Block,
            MixedContentPolicy::Upgrade,
        ] {
            let verdict = |doc: Option<&Origin>, secure_ancestor| {
                let requester = Requester {
                    origin: doc,
                    secure_ancestor,
                    ..Default::default()
                };
                let target = url("http://cdn.test/x.js");
                evaluate_request(
                    policy,
                    requester,
                    &target,
                    RequestDestination::Script,
                    false,
                )
            };
            let secure = origin("https://example.com");
            assert_eq!(verdict(Some(&secure), true), verdict(Some(&secure), false));
            assert_eq!(verdict(None, true), MixedContentAction::Allow);
        }
    }

    /// Under `Block` and `Allow` a navigation goes out unchanged, a form submission too.
    #[test]
    fn a_form_submission_is_upgraded_only_under_upgrade() {
        let target = url("http://other.example/");
        let verdict = |policy| {
            evaluate_request(
                policy,
                Requester {
                    origin: Some(&origin("https://example.com")),
                    ..Default::default()
                },
                &target,
                RequestDestination::Document,
                true,
            )
        };
        assert_eq!(
            verdict(MixedContentPolicy::Upgrade),
            MixedContentAction::Upgrade(url("https://other.example/"))
        );
        assert_eq!(
            verdict(MixedContentPolicy::Block),
            MixedContentAction::Allow
        );
        assert_eq!(
            verdict(MixedContentPolicy::Allow),
            MixedContentAction::Allow
        );
    }

    /// Mixed Content §4.1: images, audio and video are upgradeable. From a secure document they
    /// are fetched over `https` instead of being blocked, except on an IP host; every other
    /// destination is blocked.
    #[test]
    fn images_audio_and_video_are_upgraded_by_default() {
        let doc = origin("https://example.com");
        let verdict = |target: &str, destination| {
            evaluate_for(
                MixedContentPolicy::Block,
                Some(&doc),
                &url(target),
                destination,
            )
        };
        for destination in [
            RequestDestination::Image,
            RequestDestination::Audio,
            RequestDestination::Video,
        ] {
            assert_eq!(
                verdict("http://cdn.example.com:8080/cat.png", destination),
                MixedContentAction::Upgrade(url("https://cdn.example.com:8080/cat.png")),
                "{destination:?}"
            );
            for ip in [
                "http://93.184.216.34/cat.png",
                "http://[2001:db8::1]/cat.png",
            ] {
                assert_eq!(
                    verdict(ip, destination),
                    MixedContentAction::Block,
                    "{destination:?} {ip}"
                );
            }
        }
        for destination in [
            RequestDestination::Script,
            RequestDestination::Style,
            RequestDestination::Font,
            RequestDestination::Iframe,
            RequestDestination::Empty,
        ] {
            assert_eq!(
                verdict("http://cdn.example.com/x", destination),
                MixedContentAction::Block,
                "{destination:?}"
            );
        }
        // `Allow` still lets an image through as it is.
        assert_eq!(
            evaluate_for(
                MixedContentPolicy::Allow,
                Some(&doc),
                &url("http://cdn.example.com/cat.png"),
                RequestDestination::Image
            ),
            MixedContentAction::Allow
        );
    }

    #[test]
    fn opaque_origin_is_not_trustworthy() {
        // `data:` URLs produce an opaque origin.
        assert!(!is_origin_potentially_trustworthy(&origin("data:,hello")));
    }

    #[test]
    fn near_miss_hosts_are_not_loopback() {
        for target in [
            "http://notlocalhost/a.js",
            "http://localhost.evil.com/a.js",
            "http://localhost../a.js",
            "http://128.0.0.1/a.js",
            "http://[::2]/a.js",
        ] {
            assert!(
                !is_potentially_trustworthy(&url(target)),
                "{target} must not be treated as loopback"
            );
        }
    }
}
