use super::TlsErrorKind;
use std::fmt;
use time::OffsetDateTime;

/// What one TLS handshake showed: the server's certificate chain and what came of verifying it.
///
/// Non-exhaustive: start from [`TlsRecord::new`] and assign the other fields, to pass on a
/// record that came from another process, say.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TlsRecord {
    /// The certificates (DER) as the server sent them, its own first. This is not the chain the
    /// verifier built: the root is usually missing, and a server can send too few, too many or
    /// the wrong ones.
    pub chain: Vec<Vec<u8>>,
    /// The name the certificate was checked against. An IPv6 address has no brackets.
    pub server_name: String,
    /// The OCSP response the server stapled (DER), empty when it stapled none.
    pub ocsp_response: Vec<u8>,
    /// Protocol version. `None` when the handshake failed before it was known.
    pub version: Option<TlsVersion>,
    /// What the server signed the handshake with, as its number in the IANA "TLS
    /// SignatureScheme" registry (`0x0403` is `ecdsa_secp256r1_sha256`). `None` when the
    /// handshake failed before that.
    pub signature_scheme: Option<u16>,
    /// What came of verifying the certificate.
    pub verdict: TlsVerdict,
    /// The time the certificate was checked at.
    pub verified_at: OffsetDateTime,
}

impl TlsRecord {
    /// A record with no stapled OCSP response, protocol version or signature scheme.
    #[must_use]
    pub fn new(
        chain: Vec<Vec<u8>>,
        server_name: impl Into<String>,
        verdict: TlsVerdict,
        verified_at: OffsetDateTime,
    ) -> Self {
        Self {
            chain,
            server_name: server_name.into(),
            ocsp_response: Vec::new(),
            version: None,
            signature_scheme: None,
            verdict,
            verified_at,
        }
    }

    /// The server's own certificate (DER).
    pub fn leaf(&self) -> Option<&[u8]> {
        self.chain.first().map(Vec::as_slice)
    }

    /// Fingerprint of [`leaf`](Self::leaf).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn fingerprint(&self) -> Option<super::Fingerprint> {
        self.leaf().map(super::fingerprint)
    }

    /// Bytes this record occupies.
    pub(crate) fn size(&self) -> usize {
        let chain: usize = self
            .chain
            .iter()
            .map(|cert| cert.len() + std::mem::size_of::<Vec<u8>>())
            .sum();
        std::mem::size_of::<Self>() + chain + self.server_name.len() + self.ocsp_response.len()
    }
}

/// The certificates and the OCSP response are given by their length.
impl fmt::Debug for TlsRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let chain: Vec<usize> = self.chain.iter().map(Vec::len).collect();
        f.debug_struct("TlsRecord")
            .field("chain", &chain)
            .field("server_name", &self.server_name)
            .field("ocsp_response", &self.ocsp_response.len())
            .field("version", &self.version)
            .field("signature_scheme", &self.signature_scheme)
            .field("verdict", &self.verdict)
            .field("verified_at", &self.verified_at)
            .finish()
    }
}

/// What came of verifying a server's certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsVerdict {
    /// The platform trusts it for the name.
    Trusted,
    /// It failed for this reason, and an override let it through; see
    /// [`TlsOverrideStore`](super::TlsOverrideStore).
    Overridden(TlsErrorKind),
    /// It failed for this reason, and so did the handshake.
    Rejected(TlsErrorKind),
}

/// TLS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsVersion {
    /// TLS 1.2 (RFC 5246).
    Tls12,
    /// TLS 1.3 (RFC 8446).
    Tls13,
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        })
    }
}
