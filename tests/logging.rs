#![cfg(feature = "http3")]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use htrio::logging::{LogLevel, LogRecord, Logger};
use http::{HeaderValue, Response, StatusCode};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Debug)]
struct CapturedRecord {
    level: LogLevel,
    target: String,
    event: String,
    rendered: String,
}

struct RecordingLogger {
    max_level: Mutex<LogLevel>,
    records: Mutex<Vec<CapturedRecord>>,
}

impl RecordingLogger {
    fn new(max_level: LogLevel) -> Arc<Self> {
        Arc::new(Self {
            max_level: Mutex::new(max_level),
            records: Mutex::new(Vec::new()),
        })
    }

    fn snapshot(&self) -> Vec<CapturedRecord> {
        self.records.lock().unwrap().clone()
    }
}

impl Logger for RecordingLogger {
    fn enabled(&self, level: LogLevel, _target: &str) -> bool {
        level <= *self.max_level.lock().unwrap()
    }

    fn log(&self, record: &LogRecord<'_>) {
        self.records.lock().unwrap().push(CapturedRecord {
            level: record.level(),
            target: record.target().to_owned(),
            event: record.event().to_owned(),
            rendered: record.to_string(),
        });
    }
}

fn make_cert() -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let identity = rcgen::generate_simple_self_signed(vec!["origin.test".to_string()]).unwrap();
    let cert = identity.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
        identity.signing_key.serialize_der(),
    ));
    (cert, key)
}

fn spawn_h3_server(
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    status: StatusCode,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    let endpoint = quinn::Endpoint::server(quic, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) =
                    h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((_, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let _ = stream
                            .send_response(Response::builder().status(status).body(()).unwrap())
                            .await;
                        let _ = stream.send_data(Bytes::from_static(b"h3")).await;
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });
    (addr, handle)
}

async fn spawn_tcp_server(
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    alt_svc_header: String,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let alt = alt_svc_header.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |_req| {
                    let alt = alt.clone();
                    async move {
                        let mut resp = Response::new(Full::new(Bytes::from_static(b"tcp")));
                        resp.headers_mut()
                            .insert("alt-svc", HeaderValue::from_str(&alt).unwrap());
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn normal_requests_stay_quiet_at_info_and_warn_and_never_leak_secrets() {
    let (cert, key) = make_cert();
    let (h3_addr, h3_task) = spawn_h3_server(cert.clone(), key.clone_key(), StatusCode::OK);
    let (tcp_addr, tcp_task) = spawn_tcp_server(
        cert.clone(),
        key,
        format!("h3=\":{}\"; ma=3600", h3_addr.port()),
    )
    .await;

    let logger = RecordingLogger::new(LogLevel::Trace);
    let client = htrio::Client::builder()
        .no_proxy()
        .logger(logger.clone())
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .resolve("origin.test", tcp_addr)
        .build()
        .unwrap();

    let url = format!(
        "https://origin.test:{}/secret-path?api_key=query-secret&user=alice",
        tcp_addr.port()
    );

    // 1. TCP request learns Alt-Svc; 2. H3 upgrade; 3. H3 pooled reuse.
    for expected_h3 in [false, true, true] {
        let resp = client
            .get(&url)
            .header("authorization", "Bearer super-secret-token")
            .header("cookie", "session=top-secret")
            .header("x-nmem-api-key", "mem-secret-key")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version() == htrio::Version::HTTP_3, expected_h3);
        let _ = resp.bytes().await.unwrap();
    }

    let records = logger.snapshot();

    // Normal mode guarantee: ZERO Error, Warn, or Info records on healthy traffic.
    let noisy: Vec<_> = records
        .iter()
        .filter(|rec| rec.level <= LogLevel::Info)
        .collect();
    assert!(
        noisy.is_empty(),
        "healthy requests must not emit Info/Warn/Error logs, got: {noisy:?}"
    );

    // Debug diagnostics must be emitted and routed into the injected logger.
    assert!(
        records.iter().any(|rec| rec.level == LogLevel::Debug
            && rec.event == "transport_selected"
            && rec.rendered.contains("protocol=h3")),
        "expected transport_selected debug event with protocol=h3, got: {records:?}"
    );

    // Strict redaction: no secrets, headers, paths, or query parameters anywhere in logs.
    for rec in &records {
        for forbidden in [
            "super-secret-token",
            "top-secret",
            "mem-secret-key",
            "query-secret",
            "secret-path",
        ] {
            assert!(
                !rec.rendered.contains(forbidden) && !rec.target.contains(forbidden),
                "log record leaked sensitive value `{forbidden}`: {rec:?}"
            );
        }
    }

    h3_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn log_fn_captures_warn_events_for_421_and_broken_route_and_filters_debug() {
    let (cert, key) = make_cert();
    let (misdirected_h3_addr, misdirected_task) = spawn_h3_server(
        cert.clone(),
        key.clone_key(),
        StatusCode::MISDIRECTED_REQUEST,
    );
    let (tcp_addr, tcp_task) = spawn_tcp_server(
        cert.clone(),
        key.clone_key(),
        format!("h3=\":{}\"; ma=3600", misdirected_h3_addr.port()),
    )
    .await;

    let captured = Arc::new(Mutex::new(Vec::<(LogLevel, String)>::new()));
    let captured_cb = Arc::clone(&captured);
    let client = htrio::Client::builder()
        .no_proxy()
        .log_fn(LogLevel::Warn, move |record| {
            captured_cb
                .lock()
                .unwrap()
                .push((record.level(), record.event().to_owned()));
        })
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .resolve("origin.test", tcp_addr)
        .build()
        .unwrap();

    let url = format!("https://origin.test:{}/check", tcp_addr.port());
    // Req 1 (TCP): learns Alt-Svc
    let _ = client
        .get(&url)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    // Req 2 (H3): receives 421 Misdirected Request -> evicted and retried on TCP
    let _ = client
        .get(&url)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();

    // Also trigger a broken-route confirmation using a blackholed UDP port.
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tcp2_addr, tcp2_task) = spawn_tcp_server(
        cert.clone(),
        key,
        format!(
            "h3=\":{}\"; ma=3600",
            blackhole.local_addr().unwrap().port()
        ),
    )
    .await;
    let client2 = htrio::Client::builder()
        .no_proxy()
        .http3_connect_timeout(Duration::from_millis(80))
        .log_fn(LogLevel::Warn, {
            let captured = Arc::clone(&captured);
            move |record| {
                captured
                    .lock()
                    .unwrap()
                    .push((record.level(), record.event().to_owned()));
            }
        })
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .resolve("origin.test", tcp2_addr)
        .build()
        .unwrap();
    let url2 = format!("https://origin.test:{}/broken", tcp2_addr.port());
    let _ = client2
        .get(&url2)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let _ = client2
        .get(&url2)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();

    // Wait briefly if probe_after_tcp confirms broken asynchronously.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let has_both = {
                let events = captured.lock().unwrap();
                events.iter().any(|(_, e)| e == "h3_misdirected")
                    && events.iter().any(|(_, e)| e == "h3_route_broken")
            };
            if has_both {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected both h3_misdirected and h3_route_broken warn events");

    let events = captured.lock().unwrap().clone();
    assert!(
        events.iter().all(|(lvl, _)| *lvl <= LogLevel::Warn),
        "log_fn(Warn) must filter out Info/Debug/Trace events, got: {events:?}"
    );

    misdirected_task.abort();
    tcp_task.abort();
    tcp2_task.abort();
}

#[tokio::test]
async fn network_changed_emits_debug_event_to_injected_logger() {
    let events = Arc::new(Mutex::new(Vec::<(LogLevel, String)>::new()));
    let events_cb = Arc::clone(&events);
    let client = htrio::Client::builder()
        .no_proxy()
        .log_fn(LogLevel::Debug, move |record| {
            events_cb
                .lock()
                .unwrap()
                .push((record.level(), record.event().to_owned()));
        })
        .build()
        .unwrap();

    client.network_changed();

    let recorded = events.lock().unwrap().clone();
    assert!(
        recorded
            .iter()
            .any(|(lvl, ev)| *lvl == LogLevel::Debug && ev == "network_changed"),
        "expected network_changed debug event, got: {recorded:?}"
    );
}

#[tokio::test]
async fn resolver_error_strings_never_leak_into_prepare_or_socks_logs() {
    const SENTINEL_URL: &str =
        "https://alice:secret-pass@mem.internal/sync?token=sentinel-leak-999";

    struct SentinelResolver {
        origin_addr: std::net::SocketAddr,
    }

    impl htrio::dns::Resolve for SentinelResolver {
        fn resolve(&self, name: htrio::dns::Name) -> htrio::dns::Resolving {
            if name.as_str() == "origin.test" {
                let addrs: htrio::dns::Addrs = Box::new([self.origin_addr].into_iter());
                return Box::pin(std::future::ready(Ok(addrs)));
            }
            // Return an io::Error whose message carries the credential/query sentinel
            // for `alt-io.test`, and an opaque string error for other failing hosts.
            let err: Box<dyn std::error::Error + Send + Sync> = if name.as_str() == "alt-io.test" {
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    format!("dns lookup failed via {SENTINEL_URL}"),
                ))
            } else {
                format!("resolver backend error for {SENTINEL_URL}").into()
            };
            Box::pin(std::future::ready(Err(err)))
        }
    }

    let (cert, key) = make_cert();
    let (tcp_addr, tcp_task) = spawn_tcp_server(
        cert.clone(),
        key,
        "h3=\"alt-opaque.test:8443\"; ma=3600, h3=\"alt-io.test:8443\"; ma=3600".to_owned(),
    )
    .await;

    let logger = RecordingLogger::new(LogLevel::Trace);
    let client = htrio::Client::builder()
        .no_proxy()
        .logger(logger.clone())
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .dns_resolver(Arc::new(SentinelResolver {
            origin_addr: tcp_addr,
        }))
        .build()
        .unwrap();

    let url = format!("https://origin.test:{}/sync", tcp_addr.port());
    // Request 1 learns both Alt-Svc alternatives via TCP.
    let _ = client
        .get(&url)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    // Request 2 attempts both H3 candidates, hitting resolver errors on both and falling back to TCP.
    let resp = client.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.bytes().await.unwrap();

    // Also exercise the SOCKS5 warning path (`h3_socks_failed`) when the `socks` feature is enabled.
    #[cfg(feature = "socks")]
    {
        let socks_client = htrio::Client::builder()
            .logger(logger.clone())
            .proxy(htrio::Proxy::all("socks5://proxy-secret.test:1080").unwrap())
            .http3_prior_knowledge()
            .dns_resolver(Arc::new(SentinelResolver {
                origin_addr: tcp_addr,
            }))
            .build()
            .unwrap();
        let socks_res = socks_client.get(&url).send().await;
        assert!(
            socks_res.is_err(),
            "SOCKS5 proxy DNS failure must fail explicit HTTP/3 request"
        );
    }

    let records = logger.snapshot();

    assert!(
        records.iter().any(|rec| rec.level == LogLevel::Debug
            && rec.event == "h3_prepare_failed"
            && rec.rendered.contains("reason=other")),
        "expected h3_prepare_failed with bounded reason=other, got: {records:?}"
    );
    assert!(
        records.iter().any(|rec| rec.level == LogLevel::Debug
            && rec.event == "h3_prepare_failed"
            && rec.rendered.contains("reason=connection_refused")),
        "expected h3_prepare_failed with bounded reason=connection_refused, got: {records:?}"
    );

    #[cfg(feature = "socks")]
    assert!(
        records.iter().any(|rec| rec.level == LogLevel::Warn
            && rec.event == "h3_socks_failed"
            && rec.rendered.contains("reason=other")),
        "expected h3_socks_failed warn event with bounded reason=other, got: {records:?}"
    );

    for rec in &records {
        for forbidden in ["sentinel-leak-999", "secret-pass", "mem.internal", "alice"] {
            assert!(
                !rec.rendered.contains(forbidden) && !rec.target.contains(forbidden),
                "log record leaked resolver error sentinel `{forbidden}`: {rec:?}"
            );
        }
    }

    tcp_task.abort();
}

#[tokio::test]
async fn from_log_adapter_integrates_existing_log_backend_per_client() {
    struct CaptureLog {
        entries: Mutex<Vec<(log::Level, String, String)>>,
    }

    impl log::Log for CaptureLog {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.level() <= log::Level::Debug
        }

        fn log(&self, record: &log::Record<'_>) {
            if self.enabled(record.metadata()) {
                self.entries.lock().unwrap().push((
                    record.level(),
                    record.target().to_owned(),
                    record.args().to_string(),
                ));
            }
        }

        fn flush(&self) {}
    }

    let backend = Arc::new(CaptureLog {
        entries: Mutex::new(Vec::new()),
    });
    let client = htrio::Client::builder()
        .no_proxy()
        .logger(htrio::logging::from_log(backend.clone()))
        .build()
        .unwrap();

    client.network_changed();

    let entries = backend.entries.lock().unwrap().clone();
    assert!(
        entries.iter().any(|(lvl, target, msg)| {
            *lvl == log::Level::Debug
                && target == "htrio::transport"
                && msg.contains("[network_changed]")
        }),
        "expected from_log backend to receive network_changed record, got: {entries:?}"
    );
}
