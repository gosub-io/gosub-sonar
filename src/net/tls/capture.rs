//! How a [`TlsRecord`] gets from the verifier to the response.
//!
//! reqwest gives a response the server's own certificate at most, and not even that through a
//! proxy. So the verifier writes down what it is shown. It runs inside the connector's future,
//! which [`TlsRecordLayer`] wraps with a place to write to, and once the connection is made the
//! layer files the record under the connection's two addresses. A response names the same two
//! ([`HttpInfo`]), whether its connection is new, reused or shared over HTTP/2.

use super::{
    host_name, kind_of, source_of, ClientCertificateRequest, TlsRecord, TlsVerdict, TlsVersion,
};
use hyper_util::client::legacy::{
    self,
    connect::{Connection, HttpInfo},
};
use parking_lot::Mutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ResolvesClientCert;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use time::OffsetDateTime;
use tower_layer::Layer;
use tower_service::Service;
use url::Url;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

tokio::task_local! {
    /// The handshakes of the connection being made on this task.
    static HANDSHAKE: Arc<Mutex<Handshakes>>;
}

/// The handshakes that got to a certificate while one connection was made. To `https` through
/// an `https` proxy there are two, the host's after the proxy's.
#[derive(Default)]
struct Handshakes {
    last: Option<Arc<TlsRecord>>,
    count: usize,
    /// The request for a client certificate of a handshake that has no record yet: rustls handles
    /// it before it verifies the server's certificate, in TLS 1.2 too.
    asked: Option<ClientCertificateRequest>,
}

/// The handshake under way, as recorded so far. `None` outside a [`TlsRecordLayer`].
pub(super) fn current() -> Option<Arc<TlsRecord>> {
    HANDSHAKE.try_with(|slot| slot.lock().last.clone()).ok()?
}

/// Records what came of verifying the certificate of the handshake under way.
pub(super) fn judged(verdict: TlsVerdict) {
    update(|record| record.verdict = verdict);
}

fn update(change: impl FnOnce(&mut TlsRecord)) {
    let _ = HANDSHAKE.try_with(|slot| {
        if let Some(record) = slot.lock().last.as_mut() {
            change(Arc::make_mut(record));
        }
    });
}

/// Records what `inner` is asked to verify and what it says, and changes nothing about it.
#[derive(Debug)]
pub(super) struct RecordingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
}

impl RecordingVerifier {
    pub(super) fn new(inner: Arc<dyn ServerCertVerifier>) -> Self {
        Self { inner }
    }

    fn signed(
        version: TlsVersion,
        dss: &DigitallySignedStruct,
        result: Result<HandshakeSignatureValid, rustls::Error>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        update(|record| {
            record.version = Some(version);
            record.signature_scheme = Some(dss.scheme.into());
            if let Err(err) = &result {
                record.verdict = TlsVerdict::Rejected(kind_of(err));
            }
        });
        result
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let _ = HANDSHAKE.try_with(|slot| {
            let chain = std::iter::once(end_entity)
                .chain(intermediates)
                .map(|cert| cert.to_vec())
                .collect();
            let at = i64::try_from(now.as_secs())
                .ok()
                .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
                .unwrap_or_else(OffsetDateTime::now_utc);
            let mut record = TlsRecord::new(chain, server_name.to_str(), TlsVerdict::Trusted, at);
            record.ocsp_response = ocsp_response.to_vec();
            let mut handshakes = slot.lock();
            record.client_certificate_request = handshakes.asked.take();
            handshakes.last = Some(Arc::new(record));
            handshakes.count += 1;
        });
        let result = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Err(err) = &result {
            update(|record| {
                // Not when `inner` did, which knows the kind behind the error it returns.
                if record.verdict == TlsVerdict::Trusted {
                    record.verdict = TlsVerdict::Rejected(kind_of(err));
                }
            });
        }
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let result = self.inner.verify_tls12_signature(message, cert, dss);
        Self::signed(TlsVersion::Tls12, dss, result)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let result = self.inner.verify_tls13_signature(message, cert, dss);
        Self::signed(TlsVersion::Tls13, dss, result)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Most bytes kept of the CA names in a request for a client certificate, each name's `Vec`
/// included. A server that names every public CA needs less than half of it.
const MAX_AUTHORITIES_BYTES: usize = 32 * 1024;

/// Answers a server's request for a client certificate with none, and records the request.
#[derive(Debug)]
pub(super) struct RecordingResolver;

impl ResolvesClientCert for RecordingResolver {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let _ = HANDSHAKE.try_with(|slot| {
            slot.lock().asked = Some(request(root_hint_subjects, sigschemes));
        });
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// The request as it is recorded, within bounds whatever the server sent.
fn request(names: &[&[u8]], schemes: &[SignatureScheme]) -> ClientCertificateRequest {
    let mut bytes = 0;
    let authorities: Vec<_> = names
        .iter()
        .take_while(|name| {
            bytes += name.len() + std::mem::size_of::<Vec<u8>>();
            bytes <= MAX_AUTHORITIES_BYTES
        })
        .map(|name| name.to_vec())
        .collect();
    // A server can send thousands, made up or repeated.
    let mut signature_schemes = Vec::new();
    for scheme in schemes {
        let number = u16::from(*scheme);
        if !matches!(scheme, SignatureScheme::Unknown(_)) && !signature_schemes.contains(&number) {
            signature_schemes.push(number);
        }
    }
    let mut request = ClientCertificateRequest::new(authorities, signature_schemes);
    request.authorities_omitted = names.len() - request.authorities.len();
    request
}

/// Most bytes of records a [`TlsRecords`] holds, some hundreds of connections with the usual
/// chain of a few kilobytes.
const MAX_RECORD_BYTES: usize = 2 * 1024 * 1024;

/// A connection's own address and its peer's. No two open connections share both.
type Addresses = (SocketAddr, SocketAddr);

/// The handshakes of a client's connections. A closed connection is not reported, so its record
/// stays until a connection with the same addresses replaces it or, past [`MAX_RECORD_BYTES`],
/// until it is the one used longest ago.
#[derive(Default)]
pub(crate) struct TlsRecords(Mutex<Contents>);

#[derive(Default)]
struct Contents {
    /// Each record with the `clock` of its last use.
    records: HashMap<Addresses, (Arc<TlsRecord>, u64)>,
    bytes: usize,
    clock: u64,
}

impl Contents {
    fn remove(&mut self, connection: &Addresses) {
        if let Some((old, _)) = self.records.remove(connection) {
            self.bytes -= old.size();
        }
    }
}

impl TlsRecords {
    /// Files `record` for a new connection, in place of what an earlier one with the same
    /// addresses left.
    fn set(&self, connection: Addresses, record: Option<Arc<TlsRecord>>) {
        let mut contents = self.0.lock();
        contents.remove(&connection);
        let Some(record) = record else { return };
        contents.clock += 1;
        let used = contents.clock;
        contents.bytes += record.size();
        contents.records.insert(connection, (record, used));
        while contents.bytes > MAX_RECORD_BYTES {
            let oldest = contents.records.iter().min_by_key(|(_, (_, used))| *used);
            let Some(oldest) = oldest.map(|(connection, _)| *connection) else {
                break;
            };
            contents.remove(&oldest);
        }
    }

    fn get(&self, connection: &Addresses) -> Option<Arc<TlsRecord>> {
        let mut contents = self.0.lock();
        contents.clock += 1;
        let now = contents.clock;
        let (record, used) = contents.records.get_mut(connection)?;
        *used = now;
        Some(record.clone())
    }

    /// The handshake with the host of `url` behind `resp`. `None` for `http`, also when an
    /// `https` proxy passed it on.
    pub(crate) fn of_response(
        &self,
        resp: &reqwest::Response,
        url: &Url,
    ) -> Option<Arc<TlsRecord>> {
        if url.scheme() != "https" {
            return None;
        }
        let info = resp.extensions().get::<HttpInfo>()?;
        self.get(&(info.local_addr(), info.remote_addr()))
            // The connection may be closed by now and its addresses in use for another host. For
            // the same host that goes unseen: reqwest lets a connector add nothing to a response
            // that tells one connection from the next.
            .filter(|record| record.server_name == host_name(url))
    }

    /// The handshake with `server` of the connection a request failed on with `err`, when the
    /// client says which one that was: not when the connection could not be made.
    pub(crate) fn of_failure(&self, err: &reqwest::Error, server: &Url) -> Option<Arc<TlsRecord>> {
        let err: &(dyn std::error::Error + 'static) = err;
        let mut extras = http::Extensions::new();
        std::iter::successors(Some(err), |e| source_of(*e))
            .find_map(|e| e.downcast_ref::<legacy::Error>())?
            .connect_info()?
            .get_extras(&mut extras);
        let info = extras.get::<HttpInfo>()?;
        self.get(&(info.local_addr(), info.remote_addr()))
            // As in `of_response`.
            .filter(|record| record.server_name == host_name(server))
    }
}

/// Wraps reqwest's connector so the handshake of each connection made ends up in
/// [`TlsRecords`], and that of a failed one in the error.
#[derive(Clone)]
pub(crate) struct TlsRecordLayer {
    records: Arc<TlsRecords>,
}

impl TlsRecordLayer {
    pub(crate) fn new(records: Arc<TlsRecords>) -> Self {
        Self { records }
    }
}

impl<S> Layer<S> for TlsRecordLayer {
    type Service = TlsRecorder<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TlsRecorder {
            inner,
            records: self.records.clone(),
        }
    }
}

/// The service half of [`TlsRecordLayer`].
#[derive(Clone)]
pub(crate) struct TlsRecorder<S> {
    inner: S,
    records: Arc<TlsRecords>,
}

impl<S, Req> Service<Req> for TlsRecorder<S>
where
    S: Service<Req, Error = BoxError>,
    S::Future: Send + 'static,
    S::Response: Connection + Send + 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Req) -> Self::Future {
        let fut = self.inner.call(req);
        let records = self.records.clone();
        let slot = Arc::new(Mutex::new(Handshakes::default()));

        Box::pin(async move {
            let result = HANDSHAKE.scope(slot.clone(), fut).await;
            let Handshakes { last, count, .. } = std::mem::take(&mut *slot.lock());
            match result {
                Ok(connection) => {
                    let mut extras = http::Extensions::new();
                    connection.connected().get_extras(&mut extras);
                    if let Some(info) = extras.get::<HttpInfo>() {
                        records.set((info.local_addr(), info.remote_addr()), last);
                    }
                    Ok(connection)
                }
                Err(source) => Err(match last {
                    Some(record) if is_tls(source.as_ref()) => Box::new(HandshakeError {
                        record,
                        count,
                        source,
                    }),
                    _ => source,
                }),
            }
        })
    }
}

fn is_tls(err: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(err), |e| source_of(*e)).any(|e| e.is::<rustls::Error>())
}

/// A connector's TLS error with the last handshake that got to a certificate, for
/// [`classify`](super::classify).
#[derive(Debug)]
pub(super) struct HandshakeError {
    pub(super) record: Arc<TlsRecord>,
    /// How many did.
    count: usize,
    source: BoxError,
}

impl HandshakeError {
    /// Whether `record` is of the handshake that failed. With one certificate seen on the way
    /// to `https` through an `https` proxy, it is the proxy's. If that was refused, it is what
    /// failed. If not, the host may have failed before it sent its own, or the proxy after.
    pub(super) fn is_of_the_failure(&self, url: &Url, via_tls_proxy: bool) -> bool {
        !via_tls_proxy
            || url.scheme() != "https"
            || self.count > 1
            || matches!(self.record.verdict, TlsVerdict::Rejected(_))
    }
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}

impl std::error::Error for HandshakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::tls::TlsErrorKind;

    fn connection(port: u16) -> Addresses {
        let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
        (addr(port), addr(443))
    }

    fn record(cert_len: usize) -> Arc<TlsRecord> {
        Arc::new(TlsRecord::new(
            vec![vec![0; cert_len]],
            "a.test",
            TlsVerdict::Trusted,
            OffsetDateTime::UNIX_EPOCH,
        ))
    }

    #[test]
    fn a_connection_replaces_the_record_of_one_with_its_addresses() {
        let records = TlsRecords::default();
        let (old, new) = (record(1), record(2));
        records.set(connection(1), Some(old.clone()));
        assert!(Arc::ptr_eq(&records.get(&connection(1)).unwrap(), &old));
        assert!(records.get(&connection(2)).is_none());
        records.set(connection(1), Some(new.clone()));
        assert!(Arc::ptr_eq(&records.get(&connection(1)).unwrap(), &new));
        assert_eq!(records.0.lock().bytes, new.size());
        // One that made no handshake leaves nothing of it.
        records.set(connection(1), None);
        assert!(records.get(&connection(1)).is_none());
        assert_eq!(records.0.lock().bytes, 0);
    }

    #[test]
    fn records_are_bounded_by_size_and_the_one_used_last_stays() {
        let records = TlsRecords::default();
        let big = record(MAX_RECORD_BYTES / 4);
        for port in 1..=3 {
            records.set(connection(port), Some(big.clone()));
        }
        records.get(&connection(1)).unwrap();
        records.set(connection(4), Some(big.clone()));
        assert!(records.get(&connection(2)).is_none(), "used longest ago");
        for port in [1, 3, 4] {
            assert!(records.get(&connection(port)).is_some(), "{port}");
        }
        assert!(records.0.lock().bytes <= MAX_RECORD_BYTES);
        // Too big on its own: not kept, and nothing is counted for it.
        let records = TlsRecords::default();
        records.set(connection(1), Some(record(MAX_RECORD_BYTES)));
        assert!(records.get(&connection(1)).is_none());
        assert_eq!(records.0.lock().bytes, 0);
    }

    #[test]
    fn what_is_kept_of_a_request_is_bounded() {
        let known = [
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ];
        let short: &[u8] = &[1, 2, 3];
        let kept = request(&[short, &[]], &known);
        assert_eq!(kept.authorities, [short, &[]]);
        assert_eq!(kept.authorities_omitted, 0);
        assert_eq!(kept.signature_schemes, [0x0807, 0x0403]);

        let every: Vec<_> = (0..=u16::MAX).map(SignatureScheme::from).collect();
        let kept = request(&[], &every).signature_schemes;
        assert!(kept.contains(&0x0403) && kept.len() < 50, "{kept:x?}");

        // As many as fit in the largest message rustls takes.
        for len in [1, 90, 60_000] {
            let name = vec![0; len];
            let names = vec![&name[..]; 0xffff / (len + 2)];
            let kept = request(&names, &known.repeat(10_000));
            let bytes = kept.authorities.len() * (len + std::mem::size_of::<Vec<u8>>());
            assert!(bytes <= MAX_AUTHORITIES_BYTES, "{len}: {bytes}");
            assert_eq!(
                kept.authorities.len() + kept.authorities_omitted,
                names.len()
            );
            assert_eq!(kept.authorities.is_empty(), len == 60_000);
            assert_eq!(kept.signature_schemes, [0x0807, 0x0403]);
        }
    }

    /// Accepts every certificate, and no signature.
    #[derive(Debug)]
    struct BadSignature;

    impl ServerCertVerifier for BadSignature {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::CertificateError::BadSignature.into())
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.verify_tls12_signature(message, cert, dss)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    /// The connection was closed after its response, and another got its addresses before the
    /// record was looked up.
    #[tokio::test]
    async fn a_response_does_not_get_the_record_of_another_host() {
        use crate::net::test_support::{RouteConfig, TestServer};
        let server = TestServer::new()
            .tls("localhost")
            .route("/", RouteConfig::ok(b"x".to_vec()))
            .start()
            .await;
        let cert = reqwest::Certificate::from_pem(server.cert_pem().unwrap()).unwrap();
        let url = server.url("/");
        let resp = reqwest::Client::builder()
            .no_proxy()
            .tls_certs_only([cert])
            .resolve("localhost", server.socket_addr())
            .build()
            .unwrap()
            .get(url.clone())
            .send()
            .await
            .unwrap();
        let info = resp.extensions().get::<HttpInfo>().unwrap();
        let connection = (info.local_addr(), info.remote_addr());
        let records = TlsRecords::default();
        records.set(connection, Some(record(1)));
        assert_eq!(records.of_response(&resp, &url), None);
        let mut own = TlsRecord::clone(&record(1));
        own.server_name = "localhost".into();
        records.set(connection, Some(Arc::new(own)));
        assert!(records.of_response(&resp, &url).is_some());
    }

    /// The same for a request that failed.
    #[tokio::test]
    async fn a_failure_does_not_get_the_record_of_another_host() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (sent, accepted) =
            tokio::join!(client.get(format!("http://{remote}/")).send(), async {
                let (mut stream, local) = listener.accept().await.unwrap();
                // Closes once the request is there, so it does not fail before it is sent.
                tokio::io::AsyncReadExt::read_u8(&mut stream).await.unwrap();
                local
            });
        let err = sent.unwrap_err();
        let records = TlsRecords::default();
        records.set((accepted, remote), Some(record(1)));
        let of = |url| records.of_failure(&err, &Url::parse(url).unwrap());
        assert!(of("https://a.test/").is_some());
        assert_eq!(of("https://b.test/"), None);
        records.set((accepted, remote), None);
        assert_eq!(of("https://a.test/"), None);
    }

    /// A server that does not have the key of the certificate it sent.
    #[tokio::test]
    async fn a_bad_handshake_signature_rejects_the_certificate() {
        let own_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let own = rcgen::CertificateParams::new(vec!["a.test".to_string()])
            .unwrap()
            .self_signed(&own_key)
            .unwrap();
        let provider = crate::net::tls::crypto_provider();
        let key = own_key.serialize_der().try_into().unwrap();
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![own.der().clone()], key)
            .unwrap();
        let client = crate::net::tls::client_config(Arc::new(BadSignature)).unwrap();
        let (near, far) = tokio::io::duplex(16 * 1024);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let slot = Arc::new(Mutex::new(Handshakes::default()));
        let (connected, _) = tokio::join!(
            HANDSHAKE.scope(
                slot.clone(),
                connector.connect("a.test".try_into().unwrap(), near)
            ),
            acceptor.accept(far),
        );
        assert!(connected.is_err());
        let record = slot.lock().last.take().unwrap();
        assert_eq!(record.leaf(), Some(&own.der()[..]));
        assert_eq!(record.version, Some(TlsVersion::Tls13));
        assert_eq!(
            record.verdict,
            TlsVerdict::Rejected(TlsErrorKind::InvalidCertificate)
        );
    }
}
