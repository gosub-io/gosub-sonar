//! TLS errors and certificate overrides.
//!
//! reqwest reports a failed handshake as a chain of wrapped errors with a `rustls::Error` at
//! the bottom. [`TlsError`] extracts the useful part (expired, unknown issuer, wrong host name,
//! ...) so a caller can show a proper certificate warning. Returned as
//! [`NetError::Tls`](crate::net::types::NetError::Tls).
//!
//! Set [`FetcherConfig::tls_overrides`] to a [`TlsOverrideStore`] to allow "proceed anyway"
//! on certificate errors. Verification then goes through our own verifier (wrapping the
//! platform one). On failure it checks the store for an accepted (host, certificate) pair and
//! then asks [`FetcherContext::tls_override`]. The [`TlsError`] from this path includes the
//! certificate and its fingerprint, so the embedder can show it and call
//! [`TlsOverrideStore::accept`] when the user clicks through, then retry. Overrides are per
//! (host, certificate); the port is not part of it, since the verifier only sees the server
//! name, so an override for `host:8443` also covers `host:443` for the same certificate. Not
//! allowed for HSTS hosts (RFC 6797 §12.1), for a revoked certificate, or for handshake failures
//! that aren't about the certificate.
//!
//! Every handshake's certificate chain and what the verifier made of it is kept as a
//! [`TlsRecord`]: on a response as
//! [`FetchResultMeta::tls`](crate::net::types::FetchResultMeta::tls), on a failure as
//! [`TlsError::record`], or as [`TransportError::tls`](crate::net::transport::TransportError::tls)
//! when the handshake was done and the request then failed.
//!
//! Native only. On wasm32 the browser does TLS and we never see the error details.
//!
//! [`FetcherConfig::tls_overrides`]: crate::net::fetcher::FetcherConfig::tls_overrides
//! [`FetcherContext::tls_override`]: crate::net::fetcher_context::FetcherContext::tls_override

use std::fmt;
use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod capture;
mod record;

pub use record::{ClientCertificateRequest, TlsRecord, TlsVerdict, TlsVersion};

/// Why the TLS handshake failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsErrorKind {
    /// Certificate has expired.
    Expired,
    /// Certificate is not valid yet.
    NotYetValid,
    /// Chain does not lead to a trusted root (includes self-signed certificates).
    UnknownIssuer,
    /// Certificate is not valid for the host name we connected to.
    HostnameMismatch,
    /// Certificate has been revoked.
    Revoked,
    /// Certificate is invalid for another reason (bad encoding, bad signature, unsupported
    /// algorithm, wrong purpose, ...).
    InvalidCertificate,
    /// Handshake failed without a certificate problem: alert from the peer, no common
    /// protocol version or cipher suite, malformed messages.
    Handshake,
    /// Anything else.
    Other,
}

impl TlsErrorKind {
    /// True for certificate verification failures; false for protocol-level handshake failures.
    ///
    /// Not all of them can be overridden, see [`is_overridable`](Self::is_overridable).
    pub fn is_certificate_error(self) -> bool {
        matches!(
            self,
            Self::Expired
                | Self::NotYetValid
                | Self::UnknownIssuer
                | Self::HostnameMismatch
                | Self::Revoked
                | Self::InvalidCertificate
        )
    }

    /// Whether an override can let this error through: every certificate error except
    /// [`Revoked`](Self::Revoked). Check this before offering "proceed anyway".
    ///
    /// Only looks at the kind. A known HSTS host is refused whatever the kind is.
    pub fn is_overridable(self) -> bool {
        self.is_certificate_error() && self != Self::Revoked
    }
}

impl fmt::Display for TlsErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Expired => "certificate expired",
            Self::NotYetValid => "certificate not yet valid",
            Self::UnknownIssuer => "unknown certificate issuer",
            Self::HostnameMismatch => "certificate not valid for host name",
            Self::Revoked => "certificate revoked",
            Self::InvalidCertificate => "invalid certificate",
            Self::Handshake => "handshake failed",
            Self::Other => "TLS error",
        })
    }
}

/// SHA-256 over a certificate's DER encoding.
pub type Fingerprint = [u8; 32];

/// A failed TLS handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsError {
    /// Why it failed.
    pub kind: TlsErrorKind,
    /// Host name the certificate was checked against: the URL's, or that of an `https` proxy
    /// when the handshake with the proxy is known to be what failed. An IPv6 address has no
    /// brackets, as in the host a [`TlsOverrideStore`] is asked for.
    pub host: String,
    /// The underlying rustls error message.
    pub message: String,
    /// The server's certificate (DER). `None` when the server sent none, and where it cannot
    /// be told which one it sent: when an `https` proxy's certificate was fine and the handshake
    /// failed with no other seen, and when the connection ends right after the handshake,
    /// before the request is on it. Being set does not mean that the certificate is what failed:
    /// see `kind`.
    pub certificate: Option<Vec<u8>>,
    /// Fingerprint of `certificate`, to pass to [`TlsOverrideStore::accept`].
    pub fingerprint: Option<Fingerprint>,
    /// The handshake as far as it got, with the whole chain `certificate` is the first of.
    /// `None` when `certificate` is.
    ///
    /// When the server wanted a client certificate, `client_certificate_request` in it says so. A
    /// TLS 1.3 server that insists on one ends the connection only once the handshake is done.
    /// Over HTTP/2, and often over HTTP/1.1, that is a
    /// [`NetError::Transport`](crate::net::types::NetError::Transport) with the record in
    /// [`TransportError::tls`](crate::net::transport::TransportError::tls), so look in both. A
    /// server close by may end an HTTP/1.1 connection before the request is on it, and then this
    /// error can be without a record; only `message` says that a certificate was required.
    pub record: Option<Arc<TlsRecord>>,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.kind, self.host, self.message)
    }
}

impl std::error::Error for TlsError {}

/// Certificates the user accepted despite a verification error, keyed by (host, fingerprint);
/// the port is not part of the key (see the [module docs](self)).
///
/// The in-memory default is not persisted; implement this to remember overrides across
/// restarts. Revoking only affects new connections, an already verified pooled connection stays
/// open. No TLS session is resumed, so every new connection verifies.
pub trait TlsOverrideStore: Send + Sync {
    /// Whether `fingerprint` is accepted for `host`.
    fn is_accepted(&self, host: &str, fingerprint: &Fingerprint) -> bool;
    /// Accept `fingerprint` for `host`. Has no effect on a certificate that is revoked: the
    /// store is not asked about those.
    fn accept(&self, host: &str, fingerprint: Fingerprint);
    /// Forget all overrides for `host`.
    fn revoke(&self, host: &str);
}

/// Most (host, fingerprint) pairs an [`InMemoryTlsOverrideStore`] holds.
pub const MAX_TLS_OVERRIDES: usize = 256;

/// In-memory [`TlsOverrideStore`]. Past [`MAX_TLS_OVERRIDES`] the pair accepted longest ago
/// is dropped.
#[derive(Default)]
pub struct InMemoryTlsOverrideStore {
    accepted: parking_lot::Mutex<std::collections::HashMap<(String, Fingerprint), u64>>,
    clock: std::sync::atomic::AtomicU64,
}

impl InMemoryTlsOverrideStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of accepted (host, fingerprint) pairs.
    pub fn len(&self) -> usize {
        self.accepted.lock().len()
    }

    /// True when nothing is accepted.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl TlsOverrideStore for InMemoryTlsOverrideStore {
    fn is_accepted(&self, host: &str, fingerprint: &Fingerprint) -> bool {
        self.accepted
            .lock()
            .contains_key(&(host.to_ascii_lowercase(), *fingerprint))
    }

    fn accept(&self, host: &str, fingerprint: Fingerprint) {
        let stamp = self
            .clock
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let key = (host.to_ascii_lowercase(), fingerprint);
        let mut accepted = self.accepted.lock();
        if accepted.len() >= MAX_TLS_OVERRIDES && !accepted.contains_key(&key) {
            if let Some(oldest) = accepted
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| k.clone())
            {
                accepted.remove(&oldest);
            }
        }
        accepted.insert(key, stamp);
    }

    fn revoke(&self, host: &str) {
        let host = host.to_ascii_lowercase();
        self.accepted.lock().retain(|(h, _), _| *h != host);
    }
}

/// Most hosts a [`HostsLetThrough`] holds.
#[cfg(not(target_arch = "wasm32"))]
const MAX_HOSTS_LET_THROUGH: usize = 256;

/// The hosts an [`OverridableVerifier`] let through on an override. A host stays in it: a
/// connection from before a [`revoke`](TlsOverrideStore::revoke) can still be open.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) struct HostsLetThrough(parking_lot::Mutex<std::collections::HashSet<String>>);

#[cfg(not(target_arch = "wasm32"))]
impl HostsLetThrough {
    pub(crate) fn add(&self, host: &str) {
        let mut hosts = self.0.lock();
        if hosts.len() < MAX_HOSTS_LET_THROUGH {
            hosts.insert(host.to_ascii_lowercase());
        }
    }

    /// Yes for every host once the set is full: the next one is not added.
    pub(crate) fn may_contain(&self, host: &str) -> bool {
        let hosts = self.0.lock();
        hosts.len() >= MAX_HOSTS_LET_THROUGH || hosts.contains(&host.to_ascii_lowercase())
    }
}

/// SHA-256 fingerprint of a DER certificate.
#[cfg(not(target_arch = "wasm32"))]
pub fn fingerprint(der: &[u8]) -> Fingerprint {
    use sha2::Digest;
    sha2::Sha256::digest(der).into()
}

/// The process's crypto provider, or the one reqwest falls back to.
#[cfg(not(target_arch = "wasm32"))]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

/// The platform's verifier, wrapped in [`OverridableVerifier`] when there is a store for
/// overrides. Reads the platform's trust store, which is the slow part of building a client.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn server_verifier(
    overrides: Option<Arc<dyn TlsOverrideStore>>,
    let_through: Arc<HostsLetThrough>,
    ctx: Arc<dyn crate::net::fetcher_context::FetcherContext>,
    hsts: Option<Arc<dyn crate::net::hsts::HstsStore>>,
) -> anyhow::Result<Arc<dyn rustls::client::danger::ServerCertVerifier>> {
    let inner = Arc::new(rustls_platform_verifier::Verifier::new(crypto_provider())?);
    Ok(match overrides {
        Some(store) => Arc::new(OverridableVerifier {
            inner,
            store,
            let_through,
            ctx,
            hsts,
        }),
        None => inner,
    })
}

/// rustls client config with reqwest's usual setup (default provider and versions, h2 +
/// http/1.1 ALPN), but with `verifier`, whose handshakes are recorded for
/// [`capture::TlsRecordLayer`]. No client certificate is sent; that a server asked is recorded.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn client_config(
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
) -> anyhow::Result<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(capture::RecordingVerifier::new(verifier)))
        .with_client_cert_resolver(Arc::new(capture::RecordingResolver));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // A resumed session skips certificate verification, so a revoked override (or a newly
    // armed HSTS entry) would not apply until the ticket expired, and its responses would have
    // no `TlsRecord`. Every connection verifies.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// Wraps the platform verifier and lets accepted certificates through. See module docs.
#[cfg(not(target_arch = "wasm32"))]
struct OverridableVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    store: Arc<dyn TlsOverrideStore>,
    let_through: Arc<HostsLetThrough>,
    ctx: Arc<dyn crate::net::fetcher_context::FetcherContext>,
    hsts: Option<Arc<dyn crate::net::hsts::HstsStore>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl fmt::Debug for OverridableVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverridableVerifier")
            .finish_non_exhaustive()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl rustls::client::danger::ServerCertVerifier for OverridableVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let err = match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(ok) => return Ok(ok),
            Err(err) => err,
        };

        let host = server_name.to_str().into_owned();
        let kind = kind_of(&err);
        capture::judged(TlsVerdict::Rejected(kind));
        let tls = TlsError {
            kind,
            host: host.clone(),
            message: err.to_string(),
            certificate: Some(end_entity.to_vec()),
            fingerprint: Some(fingerprint(end_entity)),
            record: capture::current(),
        };
        // stash our TlsError (with the cert) in the rustls error so classify() can find it
        let denied = rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
            rustls::OtherError(Arc::new(tls.clone())),
        ));

        // not about the certificate, or revoked: neither the store nor the hook is asked
        if !tls.kind.is_overridable() {
            return Err(denied);
        }
        // no click-through on HSTS hosts (RFC 6797 §12.1)
        if let Some(store) = &self.hsts {
            if crate::net::hsts::is_known_host(
                store.as_ref(),
                &host,
                time::OffsetDateTime::now_utc(),
            ) {
                return Err(denied);
            }
        }
        let fp = fingerprint(end_entity);
        if self.store.is_accepted(&host, &fp) {
            self.let_through.add(&host);
            capture::judged(TlsVerdict::Overridden(kind));
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        if self.ctx.tls_override(&tls) {
            self.store.accept(&host, fp);
            self.let_through.add(&host);
            capture::judged(TlsVerdict::Overridden(kind));
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        Err(denied)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Find the `rustls::Error` behind a request error, if there is one.
///
/// `via_tls_proxy` is whether the request to `url` goes through an `https` proxy. `finished` is the
/// handshake of the connection the request failed on, if one was made.
///
/// Walks the source chain, io errors' payloads included; that's where hyper puts the rustls
/// error.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn classify(
    err: &(dyn std::error::Error + 'static),
    url: &url::Url,
    via_tls_proxy: bool,
    finished: Option<Arc<TlsRecord>>,
) -> Option<TlsError> {
    let mut failed: Option<&capture::HandshakeError> = None;
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        failed = failed.or_else(|| e.downcast_ref());
        if let Some(tls) = e.downcast_ref::<rustls::Error>() {
            // stashed by OverridableVerifier
            if let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) = tls {
                if let Some(ours) = other.0.downcast_ref::<TlsError>() {
                    return Some(ours.clone());
                }
            }
            let record = failed
                .filter(|failed| failed.is_of_the_failure(url, via_tls_proxy))
                .map(|failed| &failed.record)
                .or(finished.as_ref());
            let host = match record {
                Some(record) => record.server_name.clone(),
                None => host_name(url),
            };
            return Some(TlsError {
                kind: kind_of(tls),
                host,
                message: tls.to_string(),
                certificate: record.and_then(|r| r.leaf()).map(<[u8]>::to_vec),
                fingerprint: record.and_then(|r| r.fingerprint()),
                record: record.cloned(),
            });
        }
        cur = source_of(e);
    }
    None
}

/// The error below `e`. An io error's own payload counts, which its `source()` skips.
#[cfg(not(target_arch = "wasm32"))]
fn source_of<'a>(
    e: &'a (dyn std::error::Error + 'static),
) -> Option<&'a (dyn std::error::Error + 'static)> {
    match e.downcast_ref::<std::io::Error>() {
        Some(io) => io
            .get_ref()
            .map(|inner| inner as &(dyn std::error::Error + 'static)),
        None => e.source(),
    }
}

/// The host of `url` as the verifier names it: `host_str` has brackets around an IPv6 address,
/// the verifier's name has none.
#[cfg(not(target_arch = "wasm32"))]
fn host_name(url: &url::Url) -> String {
    match url.host() {
        Some(url::Host::Ipv6(addr)) => addr.to_string(),
        _ => url.host_str().unwrap_or("").to_string(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn kind_of(err: &rustls::Error) -> TlsErrorKind {
    use rustls::CertificateError as C;
    use rustls::Error as E;
    match err {
        E::InvalidCertificate(c) => match c {
            C::Expired | C::ExpiredContext { .. } => TlsErrorKind::Expired,
            C::NotValidYet | C::NotValidYetContext { .. } => TlsErrorKind::NotYetValid,
            C::UnknownIssuer => TlsErrorKind::UnknownIssuer,
            C::NotValidForName | C::NotValidForNameContext { .. } => TlsErrorKind::HostnameMismatch,
            C::Revoked => TlsErrorKind::Revoked,
            C::Other(other) => {
                apple_kind(&other.to_string()).unwrap_or(TlsErrorKind::InvalidCertificate)
            }
            _ => TlsErrorKind::InvalidCertificate,
        },
        E::InvalidCertRevocationList(_) => TlsErrorKind::InvalidCertificate,
        E::AlertReceived(_)
        | E::PeerIncompatible(_)
        | E::PeerMisbehaved(_)
        | E::NoCertificatesPresented
        | E::InvalidMessage(_)
        | E::InappropriateMessage { .. }
        | E::InappropriateHandshakeMessage { .. }
        | E::DecryptError
        | E::EncryptError => TlsErrorKind::Handshake,
        _ => TlsErrorKind::Other,
    }
}

/// On macOS the platform verifier only maps a few Security.framework codes to rustls variants
/// and passes the rest through as `CertificateError::Other("<description>: <OSStatus>")`. Pick
/// out the ones we care about by their code.
#[cfg(not(target_arch = "wasm32"))]
fn apple_kind(msg: &str) -> Option<TlsErrorKind> {
    let code: i32 = msg
        .rsplit(": ")
        .next()?
        .trim_end_matches('"')
        .parse()
        .ok()?;
    match code {
        -67843 => Some(TlsErrorKind::UnknownIssuer), // errSecNotTrusted
        -67818 => Some(TlsErrorKind::Expired),       // errSecCertificateExpired
        -67819 => Some(TlsErrorKind::NotYetValid),   // errSecCertificateNotValidYet
        -67820 => Some(TlsErrorKind::Revoked),       // errSecCertificateRevoked
        _ => None,
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use rustls::{AlertDescription, CertificateError};
    use url::Url;

    #[test]
    fn the_override_store_is_bounded() {
        let store = InMemoryTlsOverrideStore::new();
        let fp = |i: usize| fingerprint(&i.to_le_bytes());
        for i in 0..=MAX_TLS_OVERRIDES {
            store.accept("x.test", fp(i));
        }
        assert_eq!(store.len(), MAX_TLS_OVERRIDES);
        assert!(!store.is_accepted("x.test", &fp(0)), "oldest dropped");
        assert!(store.is_accepted("x.test", &fp(MAX_TLS_OVERRIDES)));
    }

    // Same nesting as hyper/reqwest produce: io::Error(Other) > io::Error(InvalidData) > rustls
    fn wrapped(e: rustls::Error) -> anyhow::Error {
        let inner = std::io::Error::new(std::io::ErrorKind::InvalidData, e);
        let outer = std::io::Error::other(inner);
        anyhow::Error::from(outer).context("request failed")
    }

    fn classify_wrapped(e: rustls::Error) -> TlsError {
        let url = Url::parse("https://example.test:8443/x").unwrap();
        classify(wrapped(e).as_ref(), &url, false, None).unwrap()
    }

    #[test]
    fn classifies_certificate_errors() {
        let cases = [
            (CertificateError::Expired, TlsErrorKind::Expired),
            (CertificateError::NotValidYet, TlsErrorKind::NotYetValid),
            (CertificateError::UnknownIssuer, TlsErrorKind::UnknownIssuer),
            (
                CertificateError::NotValidForName,
                TlsErrorKind::HostnameMismatch,
            ),
            (CertificateError::Revoked, TlsErrorKind::Revoked),
            (
                CertificateError::BadEncoding,
                TlsErrorKind::InvalidCertificate,
            ),
            (
                CertificateError::BadSignature,
                TlsErrorKind::InvalidCertificate,
            ),
        ];
        for (cert_err, kind) in cases {
            let e = classify_wrapped(rustls::Error::InvalidCertificate(cert_err));
            assert_eq!(e.kind, kind, "{e}");
            assert!(e.kind.is_certificate_error());
            assert_eq!(e.host, "example.test");
            assert!(e.certificate.is_none());
        }
    }

    /// The host is spelled as the verifier spells it, and overrides are kept under that name.
    #[test]
    fn the_host_is_spelled_as_the_verifier_spells_it() {
        for (url, name) in [
            ("https://[::1]:8443/x", "::1"),
            ("https://[2001:db8::1]/", "2001:db8::1"),
            ("https://[::ffff:127.0.0.1]/", "::ffff:127.0.0.1"),
            ("https://127.0.0.1/", "127.0.0.1"),
            ("https://example.test./", "example.test."),
        ] {
            let err = rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer);
            let e = classify(
                wrapped(err).as_ref(),
                &Url::parse(url).unwrap(),
                false,
                None,
            )
            .unwrap();
            let verified = rustls::pki_types::ServerName::try_from(name).unwrap();
            assert_eq!(e.host, verified.to_str(), "{url}");
        }
    }

    #[test]
    fn classifies_unmapped_macos_codes() {
        // What rustls-platform-verifier produces on macOS for a self-signed certificate.
        let e = classify_wrapped(rustls::Error::InvalidCertificate(CertificateError::Other(
            rustls::OtherError(Arc::from(Box::<dyn std::error::Error + Send + Sync>::from(
                "“rcgen self signed cert” certificate is not trusted: -67843",
            ))),
        )));
        assert_eq!(e.kind, TlsErrorKind::UnknownIssuer);

        let e = classify_wrapped(rustls::Error::InvalidCertificate(CertificateError::Other(
            rustls::OtherError(Arc::from(Box::<dyn std::error::Error + Send + Sync>::from(
                "“x” certificate is expired: -67818",
            ))),
        )));
        assert_eq!(e.kind, TlsErrorKind::Expired);

        let e = classify_wrapped(rustls::Error::InvalidCertificate(CertificateError::Other(
            rustls::OtherError(Arc::from(Box::<dyn std::error::Error + Send + Sync>::from(
                "something else entirely",
            ))),
        )));
        assert_eq!(e.kind, TlsErrorKind::InvalidCertificate);
    }

    #[test]
    fn classifies_handshake_errors() {
        let e = classify_wrapped(rustls::Error::AlertReceived(
            AlertDescription::HandshakeFailure,
        ));
        assert_eq!(e.kind, TlsErrorKind::Handshake);
        assert!(!e.kind.is_certificate_error());
        assert!(e.message.contains("HandshakeFailure"), "{}", e.message);
    }

    #[test]
    fn non_tls_errors_are_not_classified() {
        let url = Url::parse("https://example.test/").unwrap();
        let e = anyhow::Error::from(std::io::Error::other("connection refused"));
        assert!(classify(e.as_ref(), &url, false, None).is_none());
    }

    #[test]
    fn stashed_error_from_our_verifier_is_returned_as_is() {
        let ours = TlsError {
            kind: TlsErrorKind::UnknownIssuer,
            host: "example.test".into(),
            message: "nope".into(),
            certificate: Some(vec![1, 2, 3]),
            fingerprint: Some(fingerprint(&[1, 2, 3])),
            record: None,
        };
        let e = classify_wrapped(rustls::Error::InvalidCertificate(CertificateError::Other(
            rustls::OtherError(Arc::new(ours.clone())),
        )));
        assert_eq!(e, ours);
    }

    /// Fails every certificate with the given error.
    #[derive(Debug)]
    struct FailWith(rustls::Error);

    impl rustls::client::danger::ServerCertVerifier for FailWith {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Err(self.0.clone())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            unreachable!("only the certificate is verified")
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            unreachable!("only the certificate is verified")
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            Vec::new()
        }
    }

    /// Store and hook in one, counting how often each is asked.
    #[derive(Default)]
    struct Overrides {
        store: InMemoryTlsOverrideStore,
        hook_accepts: bool,
        store_asked: std::sync::atomic::AtomicUsize,
        hook_asked: std::sync::atomic::AtomicUsize,
    }

    impl Overrides {
        /// (store, hook)
        fn asked(&self) -> (usize, usize) {
            let relaxed = std::sync::atomic::Ordering::Relaxed;
            (
                self.store_asked.load(relaxed),
                self.hook_asked.load(relaxed),
            )
        }
    }

    impl TlsOverrideStore for Overrides {
        fn is_accepted(&self, host: &str, fingerprint: &Fingerprint) -> bool {
            self.store_asked
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.store.is_accepted(host, fingerprint)
        }
        fn accept(&self, host: &str, fingerprint: Fingerprint) {
            self.store.accept(host, fingerprint);
        }
        fn revoke(&self, host: &str) {
            self.store.revoke(host);
        }
    }

    impl crate::net::fetcher_context::FetcherContext for Overrides {
        fn observer_for(
            &self,
            _: crate::RequestReference,
            _: crate::types::RequestId,
            _: crate::net::types::ResourceKind,
            _: crate::net::types::Initiator,
        ) -> Arc<dyn crate::net::observer::NetObserver + Send + Sync> {
            Arc::new(crate::net::null_emitter::NullEmitter)
        }
        fn on_ref_active(&self, _: crate::RequestReference) {}
        fn on_ref_done(&self, _: crate::RequestReference) {}
        fn tls_override(&self, _: &TlsError) -> bool {
            self.hook_asked
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.hook_accepts
        }
    }

    const CERT: &[u8] = b"certificate";

    /// What the verifier makes of [`CERT`] on `host` when the platform verifier says `err`.
    fn verify(err: rustls::Error, host: &str, overrides: &Arc<Overrides>) -> Result<(), TlsError> {
        use rustls::client::danger::ServerCertVerifier;
        let verifier = OverridableVerifier {
            inner: Arc::new(FailWith(err)),
            store: overrides.clone(),
            let_through: Arc::default(),
            ctx: overrides.clone(),
            hsts: None,
        };
        verifier
            .verify_server_cert(
                &rustls::pki_types::CertificateDer::from(CERT),
                &[],
                &rustls::pki_types::ServerName::try_from(host).unwrap(),
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .map(|_| ())
            .map_err(classify_wrapped)
    }

    fn platform_error(msg: &str) -> rustls::Error {
        rustls::Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::from(
            Box::<dyn std::error::Error + Send + Sync>::from(msg),
        ))))
    }

    #[test]
    fn a_revoked_certificate_is_refused_without_asking_store_or_hook() {
        let errors = [
            rustls::Error::InvalidCertificate(CertificateError::Revoked),
            platform_error("\u{201c}x\u{201d} certificate is revoked: -67820"),
        ];
        for err in errors {
            for host in ["example.test", "127.0.0.1", "::1"] {
                for (stored, hook_accepts) in
                    [(true, false), (false, true), (true, true), (false, false)]
                {
                    let overrides = Arc::new(Overrides {
                        hook_accepts,
                        ..Default::default()
                    });
                    if stored {
                        overrides.accept(host, fingerprint(CERT));
                    }
                    let case = format!("{err:?}, {host}, stored {stored}, hook {hook_accepts}");

                    let tls = verify(err.clone(), host, &overrides).expect_err(&case);
                    assert_eq!(tls.kind, TlsErrorKind::Revoked, "{case}");
                    assert_eq!(tls.host, host, "{case}");
                    assert_eq!(tls.fingerprint, Some(fingerprint(CERT)), "{case}");
                    assert_eq!(overrides.asked(), (0, 0), "{case}");
                    assert_eq!(overrides.store.len(), usize::from(stored), "{case}");
                }
            }
        }
    }

    /// An override given for another error does not cover the certificate once it is revoked.
    #[test]
    fn an_accepted_certificate_is_refused_once_revoked() {
        let overrides = Arc::new(Overrides {
            hook_accepts: true,
            ..Default::default()
        });
        let expired = rustls::Error::InvalidCertificate(CertificateError::Expired);
        let revoked = rustls::Error::InvalidCertificate(CertificateError::Revoked);
        assert!(verify(expired.clone(), "example.test", &overrides).is_ok());
        assert_eq!(overrides.asked(), (1, 1));
        assert!(verify(expired, "example.test", &overrides).is_ok());
        assert_eq!(overrides.asked(), (2, 1), "accepted from the store");

        let tls = verify(revoked, "example.test", &overrides).unwrap_err();
        assert_eq!(tls.kind, TlsErrorKind::Revoked);
        assert_eq!(overrides.asked(), (2, 1), "not asked again");
    }

    /// `is_overridable` tells an embedder what the verifier does.
    #[test]
    fn the_verifier_overrides_what_is_overridable() {
        use rustls::Error::InvalidCertificate as Cert;
        let cases = [
            (Cert(CertificateError::Expired), true),
            (Cert(CertificateError::NotValidYet), true),
            (Cert(CertificateError::UnknownIssuer), true),
            (Cert(CertificateError::NotValidForName), true),
            (Cert(CertificateError::BadSignature), true),
            (platform_error("something else entirely"), true),
            (Cert(CertificateError::Revoked), false),
            (rustls::Error::DecryptError, false),
            (rustls::Error::General("x".into()), false),
        ];
        for (err, overridable) in cases {
            assert_eq!(kind_of(&err).is_overridable(), overridable, "{err:?}");
            for stored in [true, false] {
                let overrides = Arc::new(Overrides {
                    hook_accepts: !stored,
                    ..Default::default()
                });
                if stored {
                    overrides.accept("example.test", fingerprint(CERT));
                }
                let result = verify(err.clone(), "example.test", &overrides);
                assert_eq!(result.is_ok(), overridable, "{err:?}, stored {stored}");
            }
        }
    }

    /// Only what an override let through counts, under the verifier's name for the host, and it
    /// still counts once revoked.
    #[test]
    fn the_verifier_keeps_track_of_the_hosts_it_let_through() {
        use rustls::client::danger::ServerCertVerifier;
        for host in ["example.test", "127.0.0.1", "::1"] {
            for (stored, hook_accepts) in [(true, false), (false, true), (false, false)] {
                let overrides = Arc::new(Overrides {
                    hook_accepts,
                    ..Default::default()
                });
                if stored {
                    overrides.accept(host, fingerprint(CERT));
                }
                let hosts = Arc::new(HostsLetThrough::default());
                let verifier = OverridableVerifier {
                    inner: Arc::new(FailWith(rustls::Error::InvalidCertificate(
                        CertificateError::Expired,
                    ))),
                    store: overrides.clone(),
                    let_through: hosts.clone(),
                    ctx: overrides.clone(),
                    hsts: None,
                };
                let case = format!("{host}, stored {stored}, hook {hook_accepts}");
                assert!(!hosts.may_contain(host), "{case}");
                let let_through = verifier
                    .verify_server_cert(
                        &rustls::pki_types::CertificateDer::from(CERT),
                        &[],
                        &rustls::pki_types::ServerName::try_from(host).unwrap(),
                        &[],
                        rustls::pki_types::UnixTime::now(),
                    )
                    .is_ok();
                assert_eq!(let_through, stored || hook_accepts, "{case}");
                overrides.revoke(host);
                assert_eq!(hosts.may_contain(host), let_through, "{case}");
                assert!(!hosts.may_contain("other.test"), "{case}");
            }
        }
    }

    /// Hosts past the limit are not remembered, so then the answer is yes for any host.
    #[test]
    fn a_full_set_of_hosts_let_through_covers_every_host() {
        let hosts = HostsLetThrough::default();
        for i in 1..MAX_HOSTS_LET_THROUGH {
            hosts.add(&format!("Host{i}.test"));
        }
        assert!(hosts.may_contain("host1.test"));
        assert!(!hosts.may_contain("other.test"));
        hosts.add("last.test");
        hosts.add("one-more.test");
        assert!(hosts.may_contain("one-more.test"));
        assert!(hosts.may_contain("other.test"));
        assert_eq!(hosts.0.lock().len(), MAX_HOSTS_LET_THROUGH);
    }

    #[test]
    fn in_memory_store_is_per_host_and_certificate() {
        let store = InMemoryTlsOverrideStore::new();
        let a = fingerprint(b"a");
        let b = fingerprint(b"b");
        assert!(!store.is_accepted("x.test", &a));
        store.accept("X.test", a);
        assert!(store.is_accepted("x.test", &a));
        assert!(!store.is_accepted("x.test", &b));
        assert!(!store.is_accepted("y.test", &a));
        store.accept("x.test", b);
        assert_eq!(store.len(), 2);
        store.revoke("x.test");
        assert!(store.is_empty());
    }
}
