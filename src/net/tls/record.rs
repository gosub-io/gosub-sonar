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
    /// What the server said when it asked for a client certificate, which it does not get: none is
    /// ever sent. `None` when it did not ask during the handshake; one that asks later, for some
    /// of its pages say, is not seen.
    pub client_certificate_request: Option<ClientCertificateRequest>,
    /// What came of verifying the certificate.
    pub verdict: TlsVerdict,
    /// The time the certificate was checked at.
    pub verified_at: OffsetDateTime,
}

impl TlsRecord {
    /// A record with no stapled OCSP response, protocol version, signature scheme or request
    /// for a client certificate.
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
            client_certificate_request: None,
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
        let request = self.client_certificate_request.as_ref();
        std::mem::size_of::<Self>()
            + chain
            + self.server_name.len()
            + self.ocsp_response.len()
            + request.map_or(0, ClientCertificateRequest::heap_size)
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
            .field(
                "client_certificate_request",
                &self.client_certificate_request,
            )
            .field("verdict", &self.verdict)
            .field("verified_at", &self.verified_at)
            .finish()
    }
}

/// A server's request for a client certificate (the `CertificateRequest` message).
///
/// Non-exhaustive: build one with [`ClientCertificateRequest::new`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientCertificateRequest {
    /// The CAs the server accepts certificates from, in its order: the subject name of each, as a
    /// DER-encoded X.501 `Name` (RFC 5280 section 4.1.2.4). They are passed on as the server sent
    /// them and may not even be DER. Empty when it named none.
    pub authorities: Vec<Vec<u8>>,
    /// How many more CAs the server named than `authorities` has. A fetcher keeps the first
    /// 32 KiB of a list, some 250 names.
    pub authorities_omitted: usize,
    /// The signature schemes it accepts, as numbers like [`TlsRecord::signature_scheme`]. Those
    /// that rustls does not know, or does not allow in the protocol version, are left out.
    pub signature_schemes: Vec<u16>,
}

impl ClientCertificateRequest {
    /// A request with no authorities omitted.
    #[must_use]
    pub fn new(authorities: Vec<Vec<u8>>, signature_schemes: Vec<u16>) -> Self {
        Self {
            authorities,
            authorities_omitted: 0,
            signature_schemes,
        }
    }

    /// Bytes this request occupies beyond its own fields.
    fn heap_size(&self) -> usize {
        let authorities: usize = self
            .authorities
            .iter()
            .map(|name| name.len() + std::mem::size_of::<Vec<u8>>())
            .sum();
        authorities + std::mem::size_of_val(&self.signature_schemes[..])
    }
}

/// The authorities are given by their number.
impl fmt::Debug for ClientCertificateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCertificateRequest")
            .field("authorities", &self.authorities.len())
            .field("authorities_omitted", &self.authorities_omitted)
            .field("signature_schemes", &self.signature_schemes)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn record(request: Option<ClientCertificateRequest>) -> TlsRecord {
        let mut record = TlsRecord::new(
            Vec::new(),
            "a.test",
            TlsVerdict::Trusted,
            OffsetDateTime::UNIX_EPOCH,
        );
        record.client_certificate_request = request;
        record
    }

    #[test]
    fn a_request_for_a_client_certificate_is_charged() {
        let request = ClientCertificateRequest::new(vec![vec![0; 1000], vec![0; 500]], vec![1, 2]);
        let names = 1500 + 2 * std::mem::size_of::<Vec<u8>>();
        assert_eq!(
            record(Some(request)).size(),
            record(None).size() + names + 4
        );
    }

    /// A server picks the names, and may send thousands.
    #[test]
    fn debug_gives_the_number_of_authorities() {
        let request = ClientCertificateRequest::new(vec![vec![0xab; 90], vec![1]], vec![0x0403]);
        let debug = format!("{:?}", record(Some(request)));
        assert!(debug.contains("authorities: 2,"), "{debug}");
        assert!(!debug.contains("171"), "{debug}");
    }
}
