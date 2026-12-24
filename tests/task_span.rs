//! The tracing span of a fetch task names the URL without its credentials. A test binary of its
//! own with a single test, so the subscriber can be the process-wide one: it sees the spans of
//! every thread, from the first on.

use gosub_sonar::{FetchRequest, FetchResult, Fetcher, FetcherConfig, NullContext, ProxyConfig};
use http::Method;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use url::Url;

/// Keeps the fields of every span as `field=value`, whatever its level or crate.
#[derive(Clone, Default)]
struct SpanFields(Arc<Mutex<Vec<String>>>);

impl Visit for SpanFields {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.0.lock().unwrap().push(format!("{field}={value:?}"));
    }
}

impl Subscriber for SpanFields {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        span.record(&mut self.clone());
        // Nothing looks a span up again, so they can share an id.
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, values: &Record<'_>) {
        values.record(&mut self.clone());
    }

    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[tokio::test]
async fn url_credentials_reach_no_span() {
    let spans = SpanFields::default();
    tracing::subscriber::set_global_default(spans.clone()).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = socket.read(&mut [0u8; 4096]).await;
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
    });

    let cfg = FetcherConfig {
        proxy: ProxyConfig::Disabled,
        ..FetcherConfig::default()
    };
    let fetcher = Arc::new(Fetcher::new(cfg, Arc::new(NullContext)).unwrap());
    let shutdown = CancellationToken::new();
    tokio::spawn(fetcher.clone().run(shutdown.clone()));

    let url = Url::parse(&format!("http://alice:hunter2@{addr}/")).unwrap();
    let req = FetchRequest::builder(Method::GET, url).build();
    let result = tokio::time::timeout(Duration::from_secs(5), fetcher.fetch(req))
        .await
        .unwrap();
    shutdown.cancel();
    assert!(matches!(result, FetchResult::Buffered { .. }), "{result:?}");

    let fields = spans.0.lock().unwrap();
    assert!(
        !fields
            .iter()
            .any(|f| f.contains("alice") || f.contains("hunter2")),
        "{fields:#?}"
    );
    // Holds for no spans at all too, so the task's own must be among them.
    let task = format!("name=Fetcher: http://{addr}/");
    assert!(fields.contains(&task), "{fields:#?}");
}
