//! HTTP authentication challenges (RFC 9110 §11).
//!
//! Parses the [`WWW-Authenticate`] and [`Proxy-Authenticate`] challenges of a `401` or `407`
//! response into [`AuthChallenge`]s. The fetch stack re-sends the hop once credentials for one of
//! them are found, so the caller gets the authenticated response instead of the challenge.
//!
//! Credentials are looked up in two places, in this order:
//!
//! 1. [`FetcherConfig::credentials`], a [`CredentialStore`] keyed by [`ProtectionSpace`]
//!    (target + scheme + origin + realm), so a realm is only asked about once.
//! 2. [`FetcherContext::on_auth_challenge`], called for each challenge in the order the server
//!    listed them until one returns [`Credentials`]. What it returns is written to the store when
//!    the retry succeeds and removed again when the server rejects it.
//!
//! The hook is synchronous, like [`FetcherContext::tls_override`], so it must not block on a
//! password dialog. Return `None`, show the dialog, and then either put the answer in the store
//! or re-submit the fetch.
//!
//! Only [`AuthScheme::Basic`] is computed here. Other schemes (`Digest`, `Bearer`, `Negotiate`)
//! use [`Credentials::Raw`], a verbatim header value; the challenge's parsed parameters (`nonce`,
//! `qop`, `realm`) are what the embedder needs to build one.
//!
//! [`FetcherConfig::credentials`]: crate::net::fetcher::FetcherConfig::credentials
//! [`FetcherContext::on_auth_challenge`]: crate::net::fetcher_context::FetcherContext::on_auth_challenge
//! [`FetcherContext::tls_override`]: crate::net::fetcher_context::FetcherContext::tls_override
//! [`WWW-Authenticate`]: http::header::WWW_AUTHENTICATE
//! [`Proxy-Authenticate`]: http::header::PROXY_AUTHENTICATE

use crate::net::utils::{header_value, split_outside_quotes};
use http::{header, HeaderMap, HeaderValue};
use std::fmt;
use url::Url;

/// How many times a single hop may be re-sent with credentials before the `401`/`407` is
/// returned to the caller.
///
/// Enough for a stale stored password followed by a fresh one, and low enough to terminate when
/// an embedder keeps returning credentials the server refuses.
pub const MAX_AUTH_ATTEMPTS: u32 = 3;

/// Who is asking for credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthTarget {
    /// The origin server: `401` + `WWW-Authenticate`, answered with `Authorization`.
    Server,
    /// A proxy: `407` + `Proxy-Authenticate`, answered with `Proxy-Authorization`.
    Proxy,
}

impl AuthTarget {
    /// The target a status code demands credentials for, or `None` if it isn't a challenge.
    pub fn for_status(status: u16) -> Option<Self> {
        match status {
            401 => Some(Self::Server),
            407 => Some(Self::Proxy),
            _ => None,
        }
    }

    /// The response header carrying this target's challenges.
    pub fn challenge_header(self) -> header::HeaderName {
        match self {
            Self::Server => header::WWW_AUTHENTICATE,
            Self::Proxy => header::PROXY_AUTHENTICATE,
        }
    }

    /// The request header carrying this target's credentials.
    pub fn credentials_header(self) -> header::HeaderName {
        match self {
            Self::Server => header::AUTHORIZATION,
            Self::Proxy => header::PROXY_AUTHORIZATION,
        }
    }
}

/// The authentication scheme of a challenge, matched case-insensitively (RFC 9110 §11.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthScheme {
    /// `Basic` (RFC 7617). The only scheme this crate can answer by itself.
    Basic,
    /// `Digest` (RFC 7616).
    Digest,
    /// `Bearer` (RFC 6750).
    Bearer,
    /// SPNEGO/Kerberos (RFC 4559).
    Negotiate,
    /// Microsoft NTLM.
    Ntlm,
    /// Anything else, holding the scheme name as the server spelled it.
    Other(String),
}

impl AuthScheme {
    /// Classify a scheme name.
    pub fn parse(name: &str) -> Self {
        if name.eq_ignore_ascii_case("basic") {
            Self::Basic
        } else if name.eq_ignore_ascii_case("digest") {
            Self::Digest
        } else if name.eq_ignore_ascii_case("bearer") {
            Self::Bearer
        } else if name.eq_ignore_ascii_case("negotiate") {
            Self::Negotiate
        } else if name.eq_ignore_ascii_case("ntlm") {
            Self::Ntlm
        } else {
            Self::Other(name.to_string())
        }
    }

    /// The scheme name as it goes into the credentials header.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Basic => "Basic",
            Self::Digest => "Digest",
            Self::Bearer => "Bearer",
            Self::Negotiate => "Negotiate",
            Self::Ntlm => "NTLM",
            Self::Other(name) => name,
        }
    }
}

impl fmt::Display for AuthScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One challenge from a `401`/`407` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChallenge {
    /// The hop that was challenged.
    pub url: Url,
    /// Whether the origin server or a proxy is asking.
    pub target: AuthTarget,
    /// The scheme the server offers.
    pub scheme: AuthScheme,
    /// The `realm` parameter, when present: the name of the protection space, meant to be shown
    /// to the user.
    pub realm: Option<String>,
    /// Every auth-param of the challenge, names lowercased and values unquoted, in the order
    /// they appeared. `realm` is included here too. Digest reads `nonce`, `qop`, `algorithm`,
    /// and `opaque` from this.
    pub params: Vec<(String, String)>,
    /// The token68 form of the challenge (`Negotiate <base64>`), for schemes that use it instead
    /// of parameters.
    pub token68: Option<String>,
    /// How many times this hop was already re-sent with credentials. `0` on the first challenge;
    /// a higher value means the credentials given last time were rejected.
    pub attempt: u32,
    /// The proxy that sent a `407`; `None` for a server challenge.
    pub proxy: Option<Url>,
}

impl AuthChallenge {
    /// The value of an auth-param, matched case-insensitively.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The protection space this challenge belongs to, i.e. the key credentials for it are
    /// stored under.
    ///
    /// Scheme names are case-insensitive (RFC 9110 §11.1), so an unknown scheme is keyed in
    /// lowercase: `Newauth` and `NEWAUTH` are one space. The challenge keeps the server's
    /// spelling for the header.
    pub fn protection_space(&self) -> ProtectionSpace {
        let scheme = match &self.scheme {
            AuthScheme::Other(name) => AuthScheme::Other(name.to_ascii_lowercase()),
            known => known.clone(),
        };
        ProtectionSpace {
            target: self.target,
            scheme,
            origin: match self.target {
                AuthTarget::Server => Some(self.url.origin().ascii_serialization()),
                AuthTarget::Proxy => self
                    .proxy
                    .as_ref()
                    .map(|p| p.origin().ascii_serialization()),
            },
            realm: self.realm.clone().unwrap_or_default(),
        }
    }
}

/// The set of requests one set of credentials covers (RFC 9110 §11.5).
///
/// For a server challenge that is the challenged origin plus the realm — credentials for
/// `https://example.com` never travel to `http://example.com` or to a sibling host. For a proxy
/// challenge it is the proxy's origin plus the realm.
///
/// The scheme is part of the key: a password encoded for `Basic` is not an answer to a `Digest`
/// challenge of the same realm.
///
/// A challenge without a `realm` parameter maps to the empty realm.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProtectionSpace {
    /// Server or proxy credentials.
    pub target: AuthTarget,
    /// The scheme the credentials answer.
    pub scheme: AuthScheme,
    /// Serialized origin of the challenging server or proxy (`https://example.com:8443`);
    /// `None` for a proxy challenge with no known proxy.
    pub origin: Option<String>,
    /// The challenge's realm, or the empty string when it named none.
    pub realm: String,
}

/// Credentials to answer a challenge with.
///
/// The `Debug` implementation redacts the secret, so these can be logged.
#[derive(Clone, PartialEq, Eq)]
pub enum Credentials {
    /// Username and password, sent as `Basic base64(username:password)` (RFC 7617). The username
    /// may not contain a colon; such credentials are dropped instead of sent ambiguously.
    Basic {
        /// User name, UTF-8 encoded on the wire.
        username: String,
        /// Password, UTF-8 encoded on the wire.
        password: String,
    },
    /// A verbatim credentials header value, e.g. `"Bearer eyJ..."` or a computed
    /// `"Digest username=..., response=..."`. Non-ASCII characters are sent as UTF-8. Dropped if
    /// it is not a valid header value, and on wasm32 also if it is not ASCII.
    Raw(String),
}

impl Credentials {
    /// [`Credentials::Basic`] from anything string-shaped.
    ///
    /// The user-id and password are sent as given, as UTF-8. A server whose challenge says
    /// `charset="UTF-8"` expects them in Unicode normalization form C (RFC 7617 §2.1), so a
    /// password typed as `e` plus a combining accent may not match one stored as `é`. Normalizing
    /// is left to whoever collects the password, where it covers every use of it, not just this
    /// one.
    pub fn basic(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::Basic {
            username: username.into(),
            password: password.into(),
        }
    }

    /// The `Authorization`/`Proxy-Authorization` value for these credentials, marked sensitive
    /// so it stays out of logs. `None` when they cannot be expressed as a header value.
    pub fn header_value(&self) -> Option<HeaderValue> {
        let mut value = match self {
            Self::Basic { username, password } => {
                // RFC 7617 §2: the user-id is everything before the first colon, so a colon in
                // the name would move the password boundary; and neither part may contain a
                // control character.
                if username.contains(':')
                    || username
                        .chars()
                        .chain(password.chars())
                        .any(char::is_control)
                {
                    return None;
                }
                let encoded = base64_encode(format!("{username}:{password}").as_bytes());
                HeaderValue::from_str(&format!("Basic {encoded}")).ok()?
            }
            Self::Raw(value) => header_value(value)?,
        };
        value.set_sensitive(true);
        Some(value)
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::Raw(_) => f.write_str("Raw(<redacted>)"),
        }
    }
}

/// Credentials remembered per [`ProtectionSpace`], so a realm is only asked about once.
///
/// The in-memory default is not persisted. Implement this to back it with a keychain.
/// [`credentials_for`](Self::credentials_for) is called on the request path and must not block on
/// user interaction.
pub trait CredentialStore: Send + Sync {
    /// Credentials to try for `space`, if any are known.
    fn credentials_for(&self, space: &ProtectionSpace) -> Option<Credentials>;
    /// Remember `credentials` for `space`, after a retry with them succeeded.
    ///
    /// Only called for [`Credentials::Basic`]. A [`Credentials::Raw`] answer was computed for one
    /// challenge (a Digest nonce, a Negotiate token) and is not replayed; pre-seed the store
    /// yourself for a scheme whose value is stable, such as a bearer token.
    fn store(&self, space: ProtectionSpace, credentials: Credentials);
    /// Drop what is known about `space`. Called when the server rejects the stored credentials,
    /// so that the next challenge reaches [`FetcherContext::on_auth_challenge`] again.
    ///
    /// [`FetcherContext::on_auth_challenge`]: crate::net::fetcher_context::FetcherContext::on_auth_challenge
    fn forget(&self, space: &ProtectionSpace);

    /// Note that the credentials stored for `space` were accepted for a request to `url`, right
    /// after [`store`](Self::store). What [`upfront_for`](Self::upfront_for) answers from. The
    /// default remembers nothing.
    fn accepted_at(&self, _space: &ProtectionSpace, _url: &Url) {}

    /// Credentials to send with a request to `url` before any challenge, as a browser does for a
    /// site it has logged in to (Fetch's authentication entry). The realm is not known before the
    /// server answers, so this goes by where credentials were accepted. The default sends nothing
    /// upfront, and every protected request first draws a `401`.
    fn upfront_for(&self, _url: &Url) -> Option<(ProtectionSpace, Credentials)> {
        None
    }
}

/// The directory of `url`'s path, up to and including its last `/`: the part of the path a
/// protection space is assumed to cover (RFC 7617 §2.2, "all paths at or deeper than the depth
/// of the last symbolic element in the path field").
fn directory_of(url: &Url) -> &str {
    let path = url.path();
    path.rfind('/').map_or("/", |end| &path[..=end])
}

/// Most directories an [`InMemoryCredentialStore`] remembers per protection space for sending
/// credentials upfront.
const MAX_UPFRONT_DIRECTORIES: usize = 8;

/// Most protection spaces an [`InMemoryCredentialStore`] remembers.
pub const MAX_CREDENTIAL_ENTRIES: usize = 256;

/// In-memory [`CredentialStore`]. Past [`MAX_CREDENTIAL_ENTRIES`] the space stored longest
/// ago is forgotten.
///
/// Sends `Basic` server credentials upfront ([`CredentialStore::upfront_for`]) to the origin
/// they were accepted on, for paths at or below a directory where they were accepted (RFC 7617
/// §2.2). Nothing else is sent before a challenge: not to another origin, not to a proxy, and
/// no other scheme, since only a `Basic` value does not depend on the challenge.
#[derive(Default)]
pub struct InMemoryCredentialStore {
    entries: parking_lot::Mutex<std::collections::HashMap<ProtectionSpace, StoredCredentials>>,
    clock: std::sync::atomic::AtomicU64,
}

/// What an [`InMemoryCredentialStore`] keeps for one protection space.
struct StoredCredentials {
    credentials: Credentials,
    /// When it was stored, for evicting the oldest.
    stamp: u64,
    /// Directories they were accepted in, none covering another.
    directories: Vec<String>,
}

impl InMemoryCredentialStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of protection spaces with credentials.
    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    /// True when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }

    /// Forget everything, e.g. when the user logs out or clears their session.
    pub fn clear(&self) {
        self.entries.lock().clear();
    }
}

impl CredentialStore for InMemoryCredentialStore {
    fn credentials_for(&self, space: &ProtectionSpace) -> Option<Credentials> {
        self.entries
            .lock()
            .get(space)
            .map(|stored| stored.credentials.clone())
    }

    fn store(&self, space: ProtectionSpace, credentials: Credentials) {
        let stamp = self
            .clock
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut entries = self.entries.lock();
        if entries.len() >= MAX_CREDENTIAL_ENTRIES && !entries.contains_key(&space) {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, stored)| stored.stamp)
                .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest);
            }
        }
        // New credentials for a space keep the directories the old ones were accepted in only
        // if they are the same credentials.
        let directories = entries
            .remove(&space)
            .filter(|old| old.credentials == credentials)
            .map(|old| old.directories)
            .unwrap_or_default();
        entries.insert(
            space,
            StoredCredentials {
                credentials,
                stamp,
                directories,
            },
        );
    }

    fn forget(&self, space: &ProtectionSpace) {
        self.entries.lock().remove(space);
    }

    fn accepted_at(&self, space: &ProtectionSpace, url: &Url) {
        if space.target != AuthTarget::Server || space.scheme != AuthScheme::Basic {
            return;
        }
        let directory = directory_of(url);
        let mut entries = self.entries.lock();
        let Some(stored) = entries.get_mut(space) else {
            return;
        };
        if stored
            .directories
            .iter()
            .any(|known| directory.starts_with(known.as_str()))
        {
            return;
        }
        stored
            .directories
            .retain(|known| !known.starts_with(directory));
        if stored.directories.len() >= MAX_UPFRONT_DIRECTORIES {
            stored.directories.remove(0);
        }
        stored.directories.push(directory.to_string());
    }

    fn upfront_for(&self, url: &Url) -> Option<(ProtectionSpace, Credentials)> {
        let origin = url.origin().ascii_serialization();
        let path = url.path();
        let entries = self.entries.lock();
        // The deepest directory that covers the path: the most specific space wins.
        entries
            .iter()
            .filter(|(space, stored)| {
                space.target == AuthTarget::Server
                    && space.scheme == AuthScheme::Basic
                    && space.origin.as_deref() == Some(origin.as_str())
                    && matches!(stored.credentials, Credentials::Basic { .. })
            })
            .filter_map(|(space, stored)| {
                stored
                    .directories
                    .iter()
                    .filter(|directory| path.starts_with(directory.as_str()))
                    .map(String::len)
                    .max()
                    .map(|depth| (depth, space, &stored.credentials))
            })
            .max_by_key(|(depth, _, _)| *depth)
            .map(|(_, space, credentials)| (space.clone(), credentials.clone()))
    }
}

/// Most challenges [`parse_challenges`] reads from one response. Each carries a copy of the URL
/// and is put to the credential store and the context, so a header listing thousands is cut
/// off here. Servers offer two or three.
pub const MAX_CHALLENGES: usize = 16;

/// Parse every challenge a `401`/`407` response offers, in the order the server listed them,
/// up to [`MAX_CHALLENGES`].
///
/// Reads all field lines of the target's challenge header. Unparsable challenges are skipped
/// instead of failing the response, since a malformed header still leaves a usable `401` for the
/// caller. Returns an empty vector when nothing could be parsed.
pub fn parse_challenges(
    headers: &HeaderMap,
    target: AuthTarget,
    url: &Url,
    attempt: u32,
    proxy: Option<&Url>,
) -> Vec<AuthChallenge> {
    headers
        .get_all(target.challenge_header())
        .iter()
        // A realm may carry bytes above 0x7F (RFC 9110 §5.5: obs-text, "opaque data"), which
        // the strict `to_str` refuses; that would drop the whole challenge and make logging in
        // impossible. UTF-8 is what servers mean by them in practice.
        .flat_map(|v| parse_challenge_list(&String::from_utf8_lossy(v.as_bytes())))
        .take(MAX_CHALLENGES)
        .map(|raw| AuthChallenge {
            url: url.clone(),
            target,
            scheme: AuthScheme::parse(&raw.scheme),
            realm: raw
                .params
                .iter()
                .find(|(n, _)| n == "realm")
                .map(|(_, v)| v.clone()),
            params: raw.params,
            token68: raw.token68,
            attempt,
            proxy: proxy.cloned(),
        })
        .collect()
}

/// One challenge, still as spelled by the server.
struct RawChallenge {
    scheme: String,
    params: Vec<(String, String)>,
    token68: Option<String>,
}

/// Split a challenge header value into challenges.
///
/// The grammar is ambiguous: a comma separates both the challenges in the list and the
/// auth-params within one challenge. This walks the comma-separated elements and decides per
/// element. An element that is `name=value` (a bare token before the `=`) continues the current
/// challenge; anything else starts a new one whose first word is the scheme. Browsers resolve it
/// the same way. That covers `Basic realm="x"`, `Digest realm="x", qop="auth", nonce="..."`,
/// `Negotiate`, `Negotiate <token68>`, and several challenges side by side.
fn parse_challenge_list(value: &str) -> Vec<RawChallenge> {
    let mut out: Vec<RawChallenge> = Vec::new();

    for element in split_outside_quotes(value) {
        let element = element.trim();
        if element.is_empty() {
            continue;
        }

        // `name=value` continues the challenge before it. Without one it is a stray parameter
        // from a malformed header, with nothing to attach it to.
        if let Some((name, val)) = as_param(element) {
            if let Some(current) = out.last_mut() {
                current.params.push((name, val));
            }
            continue;
        }

        // Otherwise: `scheme`, `scheme token68`, or `scheme first-param`. None past the cap.
        if out.len() == MAX_CHALLENGES {
            break;
        }
        let (scheme, rest) = match element.find(char::is_whitespace) {
            Some(i) => (&element[..i], element[i..].trim()),
            None => (element, ""),
        };
        let mut challenge = RawChallenge {
            scheme: scheme.to_string(),
            params: Vec::new(),
            token68: None,
        };
        if !rest.is_empty() {
            match as_param(rest) {
                Some((name, val)) => challenge.params.push((name, val)),
                None => challenge.token68 = Some(rest.to_string()),
            }
        }
        out.push(challenge);
    }

    out
}

/// Read `name=value`, with optional whitespace around the `=` and a quoted or token value.
/// `None` when the text is not one, including `Basic realm="x"`, where the text before the `=`
/// is two words and so cannot be a parameter name.
fn as_param(text: &str) -> Option<(String, String)> {
    let eq = text.find('=')?;
    let name = text[..eq].trim();
    if name.is_empty() || !name.chars().all(is_token_char) {
        return None;
    }
    let raw = text[eq + 1..].trim();
    let value = if let Some(quoted) = raw.strip_prefix('"') {
        let inner = quoted.strip_suffix('"')?;
        unquote(inner)
    } else if raw.is_empty() || !raw.chars().all(is_token_char) {
        // An empty or non-token value means this is token68 padding (`Negotiate YII=`), not a
        // parameter.
        return None;
    } else {
        raw.to_string()
    };
    Some((name.to_ascii_lowercase(), value))
}

/// Resolve the `\c` escapes of a quoted-string body (RFC 9110 §5.6.4).
fn unquote(inner: &str) -> String {
    if !inner.contains('\\') {
        return inner.to_string();
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            c => out.push(c),
        }
    }
    out
}

/// tchar (RFC 9110 §5.6.2).
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

/// Standard base64 with padding (RFC 4648 §4). The only thing this crate encodes is a
/// `user:password` pair, which does not warrant a dependency.
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let bits = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(bits >> 18 & 0x3f) as usize] as char);
        out.push(ALPHABET[(bits >> 12 & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(bits >> 6 & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(bits & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_credential_store_is_bounded() {
        let store = InMemoryCredentialStore::new();
        let space = |i: usize| ProtectionSpace {
            target: AuthTarget::Server,
            scheme: AuthScheme::Basic,
            origin: Some(format!("https://h{i}.test")),
            realm: "r".into(),
        };
        for i in 0..=MAX_CREDENTIAL_ENTRIES {
            store.store(space(i), Credentials::basic("u", "p"));
        }
        assert_eq!(store.len(), MAX_CREDENTIAL_ENTRIES);
        assert!(
            store.credentials_for(&space(0)).is_none(),
            "oldest forgotten"
        );
        assert!(store
            .credentials_for(&space(MAX_CREDENTIAL_ENTRIES))
            .is_some());
    }

    fn url() -> Url {
        Url::parse("https://example.com/protected").unwrap()
    }

    fn challenges(header: &str) -> Vec<AuthChallenge> {
        let mut headers = HeaderMap::new();
        headers.append(header::WWW_AUTHENTICATE, header.parse().unwrap());
        parse_challenges(&headers, AuthTarget::Server, &url(), 0, None)
    }

    #[test]
    fn parses_a_basic_challenge() {
        let c = challenges(r#"Basic realm="Secure Area""#);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].scheme, AuthScheme::Basic);
        assert_eq!(c[0].realm.as_deref(), Some("Secure Area"));
        assert_eq!(c[0].param("REALM"), Some("Secure Area"));
        assert_eq!(c[0].attempt, 0);
        assert!(c[0].token68.is_none());
    }

    #[test]
    fn parses_a_digest_challenge_with_all_parameters() {
        let c = challenges(
            r#"Digest realm="test", qop="auth,auth-int", nonce="abc123", opaque="xyz", algorithm=SHA-256"#,
        );
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].scheme, AuthScheme::Digest);
        assert_eq!(c[0].param("qop"), Some("auth,auth-int"));
        assert_eq!(c[0].param("nonce"), Some("abc123"));
        assert_eq!(c[0].param("opaque"), Some("xyz"));
        // unquoted token value
        assert_eq!(c[0].param("algorithm"), Some("SHA-256"));
    }

    #[test]
    fn parses_several_challenges_side_by_side() {
        let c = challenges(r#"Digest realm="d", nonce="n", Basic realm="b""#);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].scheme, AuthScheme::Digest);
        assert_eq!(c[0].param("nonce"), Some("n"));
        assert_eq!(c[1].scheme, AuthScheme::Basic);
        assert_eq!(c[1].realm.as_deref(), Some("b"));
    }

    #[test]
    fn parses_schemes_without_parameters_and_with_token68() {
        let c = challenges("Negotiate, NTLM");
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].scheme, AuthScheme::Negotiate);
        assert!(c[0].params.is_empty());
        assert_eq!(c[1].scheme, AuthScheme::Ntlm);

        let c = challenges("Negotiate YIIFxAYGKwYBBQUCoIIFuDCCBbSg==");
        assert_eq!(c.len(), 1);
        assert_eq!(
            c[0].token68.as_deref(),
            Some("YIIFxAYGKwYBBQUCoIIFuDCCBbSg==")
        );
        assert!(c[0].params.is_empty());
    }

    #[test]
    fn a_comma_inside_a_quoted_realm_does_not_split_the_challenge() {
        let c = challenges(r#"Basic realm="one, two""#);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].realm.as_deref(), Some("one, two"));
    }

    #[test]
    fn quoted_escapes_are_resolved() {
        let c = challenges(r#"Basic realm="say \"hi\"""#);
        assert_eq!(c[0].realm.as_deref(), Some(r#"say "hi""#));
    }

    #[test]
    fn whitespace_around_the_equals_sign_is_allowed() {
        let c = challenges(r#"Digest realm = "test" , qop = auth"#);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].realm.as_deref(), Some("test"));
        assert_eq!(c[0].param("qop"), Some("auth"));
    }

    #[test]
    fn scheme_names_are_case_insensitive_but_unknown_ones_are_kept_verbatim() {
        assert_eq!(
            challenges(r#"bAsIc realm="x""#)[0].scheme,
            AuthScheme::Basic
        );
        let c = challenges("Mutual-v1 sid=1");
        assert_eq!(c[0].scheme, AuthScheme::Other("Mutual-v1".into()));
        assert_eq!(c[0].scheme.as_str(), "Mutual-v1");
    }

    /// RFC 9110 §5.5: obs-text in a quoted-string is opaque data, not a reason to drop the field.
    /// A realm in UTF-8 still makes a challenge, with the realm as written.
    #[test]
    fn a_realm_with_bytes_above_0x7f_is_still_a_challenge() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_bytes("Basic realm=\"Café\"".as_bytes()).unwrap(),
        );
        let c = parse_challenges(&headers, AuthTarget::Server, &url(), 0, None);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].scheme, AuthScheme::Basic);
        assert_eq!(c[0].realm.as_deref(), Some("Café"));
    }

    /// RFC 9110 §11.1: "It uses a case-insensitive token to identify the authentication scheme".
    /// One unknown scheme in two spellings is one protection space; the challenge keeps the
    /// spelling the server sent.
    #[test]
    fn an_unknown_scheme_is_one_protection_space_in_any_case() {
        let lower = challenges(r#"Newauth realm="x""#);
        let upper = challenges(r#"NEWAUTH realm="x""#);
        assert_eq!(lower[0].protection_space(), upper[0].protection_space());
        assert_eq!(upper[0].scheme.as_str(), "NEWAUTH");
        assert_ne!(
            lower[0].protection_space(),
            challenges(r#"Otherauth realm="x""#)[0].protection_space()
        );
    }

    #[test]
    fn challenges_from_separate_field_lines_are_all_returned() {
        let mut headers = HeaderMap::new();
        headers.append(header::WWW_AUTHENTICATE, "Negotiate".parse().unwrap());
        headers.append(
            header::WWW_AUTHENTICATE,
            r#"Basic realm="x""#.parse().unwrap(),
        );
        let c = parse_challenges(&headers, AuthTarget::Server, &url(), 1, None);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].scheme, AuthScheme::Negotiate);
        assert_eq!(c[1].scheme, AuthScheme::Basic);
        assert!(c.iter().all(|c| c.attempt == 1));
    }

    /// A header listing thousands of challenges yields the first `MAX_CHALLENGES`, on one field
    /// line or spread over several.
    #[test]
    fn challenges_past_the_cap_are_dropped() {
        let many = ["a"; 10_000].join(",");
        let c = challenges(&many);
        assert_eq!(c.len(), MAX_CHALLENGES);
        assert!(c.iter().all(|c| c.scheme == AuthScheme::Other("a".into())));

        let mut headers = HeaderMap::new();
        for _ in 0..MAX_CHALLENGES {
            headers.append(header::WWW_AUTHENTICATE, "Negotiate".parse().unwrap());
        }
        headers.append(
            header::WWW_AUTHENTICATE,
            r#"Basic realm="x""#.parse().unwrap(),
        );
        let c = parse_challenges(&headers, AuthTarget::Server, &url(), 0, None);
        assert_eq!(c.len(), MAX_CHALLENGES);
        assert!(c.iter().all(|c| c.scheme == AuthScheme::Negotiate));

        let c = challenges(r#"Basic realm="x", charset="UTF-8""#);
        assert_eq!(c[0].param("charset"), Some("UTF-8"));
    }

    #[test]
    fn a_response_without_a_challenge_header_yields_nothing() {
        assert!(
            parse_challenges(&HeaderMap::new(), AuthTarget::Server, &url(), 0, None).is_empty()
        );
        // A stray parameter has no challenge to belong to.
        assert!(challenges(r#"realm="x""#).is_empty());
    }

    #[test]
    fn proxy_challenges_come_from_the_proxy_authenticate_header() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::PROXY_AUTHENTICATE,
            r#"Basic realm="corp""#.parse().unwrap(),
        );
        assert!(parse_challenges(&headers, AuthTarget::Server, &url(), 0, None).is_empty());
        let c = parse_challenges(&headers, AuthTarget::Proxy, &url(), 0, None);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].target, AuthTarget::Proxy);
    }

    #[test]
    fn protection_space_is_per_origin_for_a_server_and_shared_for_a_proxy() {
        let server = challenges(r#"Basic realm="Secure Area""#)[0].protection_space();
        assert_eq!(
            server,
            ProtectionSpace {
                target: AuthTarget::Server,
                scheme: AuthScheme::Basic,
                origin: Some("https://example.com".into()),
                realm: "Secure Area".into(),
            }
        );

        // Same realm, other scheme: a different space.
        let digest = challenges(r#"Digest realm="Secure Area", nonce="n""#)[0].protection_space();
        assert_ne!(digest, server);

        // Same host over plain http is a different space.
        let insecure = AuthChallenge {
            url: Url::parse("http://example.com/protected").unwrap(),
            ..challenges(r#"Basic realm="Secure Area""#).remove(0)
        };
        assert_ne!(insecure.protection_space(), server);

        let mut headers = HeaderMap::new();
        headers.append(header::PROXY_AUTHENTICATE, "Basic".parse().unwrap());
        let proxy =
            parse_challenges(&headers, AuthTarget::Proxy, &url(), 0, None)[0].protection_space();
        assert_eq!(proxy.origin, None);
        assert_eq!(proxy.realm, "");
    }

    #[test]
    fn target_maps_status_codes_and_headers() {
        assert_eq!(AuthTarget::for_status(401), Some(AuthTarget::Server));
        assert_eq!(AuthTarget::for_status(407), Some(AuthTarget::Proxy));
        assert_eq!(AuthTarget::for_status(403), None);
        assert_eq!(AuthTarget::for_status(200), None);
        assert_eq!(
            AuthTarget::Proxy.credentials_header(),
            header::PROXY_AUTHORIZATION
        );
        assert_eq!(
            AuthTarget::Server.credentials_header(),
            header::AUTHORIZATION
        );
    }

    #[test]
    fn basic_credentials_are_base64_of_user_colon_password() {
        // RFC 7617 §2 example.
        let value = Credentials::basic("Aladdin", "open sesame")
            .header_value()
            .unwrap();
        assert_eq!(value, "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        assert!(value.is_sensitive());
    }

    #[test]
    fn base64_matches_the_rfc4648_test_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(input.as_bytes()), expected, "{input}");
        }
        // Non-ASCII passwords go out as UTF-8.
        assert_eq!(base64_encode("é".as_bytes()), "w6k=");
    }

    #[test]
    fn credentials_that_cannot_be_a_header_value_are_dropped() {
        // A colon in the user-id would move the password boundary.
        assert!(Credentials::basic("a:b", "pw").header_value().is_none());
        // RFC 7617 §2: "The user-id and password MUST NOT contain any control characters".
        for (user, password) in [
            ("a\tb", "pw"),
            ("ab", "p\0w"),
            ("ab", "p\u{7f}"),
            ("a\u{85}", "pw"),
        ] {
            assert!(
                Credentials::basic(user, password).header_value().is_none(),
                "{user:?} {password:?}"
            );
        }
        // A colon in the password is fine.
        assert!(Credentials::basic("ab", "p:w").header_value().is_some());
        assert!(Credentials::Raw("Bearer bad\nvalue".into())
            .header_value()
            .is_none());
        assert_eq!(
            Credentials::Raw("Bearer token".into())
                .header_value()
                .unwrap(),
            "Bearer token"
        );
        let raw = Credentials::Raw("Bearer t\u{f6}ken".into())
            .header_value()
            .unwrap();
        assert_eq!(raw.as_bytes(), "Bearer t\u{f6}ken".as_bytes());
        assert!(raw.is_sensitive());
    }

    #[test]
    fn debug_does_not_leak_the_secret() {
        let debug = format!("{:?}", Credentials::basic("alice", "hunter2"));
        assert!(debug.contains("alice"), "{debug}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(!format!("{:?}", Credentials::Raw("Bearer s3cret".into())).contains("s3cret"));
    }

    #[test]
    fn the_in_memory_store_round_trips_and_forgets() {
        let store = InMemoryCredentialStore::new();
        let space = challenges(r#"Basic realm="x""#)[0].protection_space();
        assert!(store.is_empty());
        assert!(store.credentials_for(&space).is_none());

        store.store(space.clone(), Credentials::basic("u", "p"));
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.credentials_for(&space),
            Some(Credentials::basic("u", "p"))
        );

        store.forget(&space);
        assert!(store.credentials_for(&space).is_none());
        store.store(space, Credentials::basic("u", "p"));
        store.clear();
        assert!(store.is_empty());
    }

    /// RFC 7617 §2.2: a client may assume that all paths at or deeper than the last symbolic
    /// element of an accepted request's path are in the same protection space. Basic server
    /// credentials accepted at `/area/page` go upfront to the same origin under `/area/`, and
    /// nowhere else.
    #[test]
    fn basic_credentials_go_upfront_below_where_they_were_accepted() {
        let store = InMemoryCredentialStore::new();
        let at = |s: &str| Url::parse(s).unwrap();
        let space = challenges(r#"Basic realm="x""#)[0].protection_space();
        store.store(space.clone(), Credentials::basic("u", "p"));
        assert!(store
            .upfront_for(&at("https://example.com/area/x"))
            .is_none());

        store.accepted_at(&space, &at("https://example.com/area/page?q=1"));
        for covered in [
            "https://example.com/area/",
            "https://example.com/area/other",
            "https://example.com/area/deeper/page",
        ] {
            assert_eq!(
                store.upfront_for(&at(covered)),
                Some((space.clone(), Credentials::basic("u", "p"))),
                "{covered}"
            );
        }
        for outside in [
            "https://example.com/areas",
            "https://example.com/other/area/",
            "https://example.com/",
            "http://example.com/area/x",
            "https://other.example/area/x",
        ] {
            assert!(store.upfront_for(&at(outside)).is_none(), "{outside}");
        }

        // Forgotten credentials go nowhere; replaced ones start over.
        store.store(space.clone(), Credentials::basic("u", "new"));
        assert!(store
            .upfront_for(&at("https://example.com/area/x"))
            .is_none());
        store.accepted_at(&space, &at("https://example.com/area/page"));
        store.forget(&space);
        assert!(store
            .upfront_for(&at("https://example.com/area/x"))
            .is_none());
    }

    /// Only a `Basic` server password goes upfront: not a proxy's, and not a value computed for
    /// one challenge.
    #[test]
    fn nothing_else_goes_upfront() {
        let store = InMemoryCredentialStore::new();
        let url = Url::parse("https://example.com/area/page").unwrap();
        let digest = challenges(r#"Digest realm="x", nonce="n""#)[0].protection_space();
        store.store(digest.clone(), Credentials::Raw("Digest x".into()));
        store.accepted_at(&digest, &url);
        let mut proxy = challenges(r#"Basic realm="x""#)[0].protection_space();
        proxy.target = AuthTarget::Proxy;
        store.store(proxy.clone(), Credentials::basic("u", "p"));
        store.accepted_at(&proxy, &url);
        assert!(store.upfront_for(&url).is_none());
    }
}
