#![cfg(feature = "http3")]

#[path = "support/delayed_udp.rs"]
mod delayed_udp;
#[path = "support/h3_server.rs"]
mod h3_server;

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3_server::Server;
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use tokio::sync::oneshot;

#[test]
fn typed_congestion_control_algorithms_build() {
    use htrio::http3::CongestionControl::{self, Bbr1, Bbr3, Cubic};

    assert_eq!(CongestionControl::default(), Bbr3);

    for algorithm in [Cubic, Bbr1, Bbr3] {
        htrio::Client::builder()
            .http3_congestion_control(algorithm)
            .build()
            .unwrap();
    }
}

#[tokio::test]
async fn default_bbr3_congestion_controller_transfers_multi_packet_response_and_upload() {
    const BODY_LEN: usize = 512 * 1024;
    let server = Server::new(|req, mut stream| async move {
        if req.method() == http::Method::POST {
            let mut received = 0;
            let mut valid = true;
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                let chunk = data.copy_to_bytes(data.remaining());
                received += chunk.len();
                valid &= chunk.iter().all(|byte| *byte == 0x5a);
            }
            assert!(valid);
            stream.send_response(Response::new(())).await.unwrap();
            stream
                .send_data(Bytes::from(received.to_string()))
                .await
                .unwrap();
        } else {
            stream.send_response(Response::new(())).await.unwrap();
            stream
                .send_data(Bytes::from(vec![0x5a; BODY_LEN]))
                .await
                .unwrap();
        }
        stream.finish().await.unwrap();
    })
    .await;

    let client = server
        .client_builder()
        .http3_keep_alive_interval(Some(Duration::from_secs(5)))
        .build()
        .unwrap();

    let body = client
        .get(server.url("/"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(body.len(), BODY_LEN);
    assert!(body.iter().all(|byte| *byte == 0x5a));

    let response = client
        .post(server.url("/"))
        .body(vec![0x5a; BODY_LEN])
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), BODY_LEN.to_string());
}

#[tokio::test]
async fn bbr3_congestion_controller_transfers_a_multi_packet_response() {
    const BODY_LEN: usize = 512 * 1024;
    let server = Server::new(|_, mut stream| async move {
        stream.send_response(Response::new(())).await.unwrap();
        stream
            .send_data(Bytes::from(vec![0x5a; BODY_LEN]))
            .await
            .unwrap();
        stream.finish().await.unwrap();
    })
    .await;

    let body = server
        .client_builder()
        .http3_congestion_bbr()
        .build()
        .unwrap()
        .get(server.url("/"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();

    assert_eq!(body.len(), BODY_LEN);
    assert!(body.iter().all(|byte| *byte == 0x5a));
}

#[tokio::test]
async fn bbr3_congestion_controller_transfers_a_multi_packet_upload() {
    const BODY_LEN: usize = 512 * 1024;
    let server = Server::new(|_, mut stream| async move {
        let mut received = 0;
        let mut valid = true;
        while let Some(mut data) = stream.recv_data().await.unwrap() {
            let chunk = data.copy_to_bytes(data.remaining());
            received += chunk.len();
            valid &= chunk.iter().all(|byte| *byte == 0x5a);
        }
        assert!(valid);
        stream.send_response(Response::new(())).await.unwrap();
        stream
            .send_data(Bytes::from(received.to_string()))
            .await
            .unwrap();
        stream.finish().await.unwrap();
    })
    .await;

    let response = server
        .client_builder()
        .http3_congestion_bbr()
        .build()
        .unwrap()
        .post(server.url("/"))
        .body(vec![0x5a; BODY_LEN])
        .send()
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap(), BODY_LEN.to_string());
}

#[tokio::test]
async fn informational_responses_precede_final_response() {
    let server = Server::new(|_, mut stream| async move {
        for status in [100, 103, 200] {
            stream
                .send_response(Response::builder().status(status).body(()).unwrap())
                .await
                .unwrap();
        }
        stream
            .send_data(Bytes::from_static(b"final"))
            .await
            .unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let response = server
        .client_builder()
        .build()
        .unwrap()
        .get(server.url("/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "final");
}

#[tokio::test]
async fn switching_protocols_is_forbidden() {
    let server = Server::new(|_, mut stream| async move {
        let _ = stream
            .send_response(Response::builder().status(101).body(()).unwrap())
            .await;
        let _ = stream.finish().await;
    })
    .await;
    assert!(
        server
            .client_builder()
            .build()
            .unwrap()
            .get(server.url("/"))
            .send()
            .await
            .is_err()
    );
}

#[tokio::test]
async fn request_and_response_trailers_survive_body_adaptation() {
    let server = Server::new(|_, mut stream| async move {
        let mut bytes = Vec::new();
        while let Some(mut data) = stream.recv_data().await.unwrap() {
            bytes.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        assert_eq!(bytes, b"payload");
        let trailers = stream.recv_trailers().await.unwrap().unwrap();
        assert_eq!(trailers["upload-checksum"], "verified");
        stream.send_response(Response::new(())).await.unwrap();
        stream
            .send_data(Bytes::from_static(b"response"))
            .await
            .unwrap();
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        stream.send_trailers(trailers).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let mut trailers = HeaderMap::new();
    trailers.insert("upload-checksum", HeaderValue::from_static("verified"));
    let frames = futures_util::stream::iter([
        Ok::<_, std::io::Error>(http_body::Frame::data(Bytes::from_static(b"payload"))),
        Ok(http_body::Frame::trailers(trailers)),
    ]);
    let response = server
        .client_builder()
        .build()
        .unwrap()
        .post(server.url("/"))
        .body(htrio::Body::wrap(StreamBody::new(frames)))
        .send()
        .await
        .unwrap();
    let response: http::Response<htrio::Body> = response.into();
    let collected = response.into_body().collect().await.unwrap();
    assert_eq!(collected.trailers().unwrap()["grpc-status"], "0");
    assert_eq!(collected.to_bytes(), "response");
}

#[tokio::test]
async fn short_and_long_response_bodies_fail_content_length_validation() {
    for body in [b"abc".as_slice(), b"abcdef".as_slice()] {
        let body = Bytes::copy_from_slice(body);
        let server = Server::new(move |_, mut stream| {
            let body = body.clone();
            async move {
                stream
                    .send_response(
                        Response::builder()
                            .header("content-length", "5")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let _ = stream.send_data(body).await;
                let _ = stream.finish().await;
            }
        })
        .await;
        let response = server
            .client_builder()
            .build()
            .unwrap()
            .get(server.url("/"))
            .send()
            .await
            .unwrap();
        assert!(response.bytes().await.is_err());
    }
}

#[tokio::test]
async fn head_preserves_nonzero_content_length_without_requiring_a_body() {
    let server = Server::new(|_, mut stream| async move {
        stream
            .send_response(
                Response::builder()
                    .header("content-length", "123")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let response = server
        .client_builder()
        .build()
        .unwrap()
        .head(server.url("/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["content-length"], "123");
    assert!(response.bytes().await.unwrap().is_empty());
}

struct PendingBody(Option<oneshot::Sender<()>>);

impl Drop for PendingBody {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

impl http_body::Body for PendingBody {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn request_timeout_cancels_a_pending_upload_source() {
    let server = Server::new(|_, mut stream| async move {
        let _ = stream.recv_data().await;
    })
    .await;
    let (tx, rx) = oneshot::channel();
    let response = server
        .client_builder()
        .build()
        .unwrap()
        .post(server.url("/"))
        .timeout(Duration::from_millis(100))
        .body(htrio::Body::wrap(PendingBody(Some(tx))))
        .send()
        .await;
    assert!(response.unwrap_err().is_timeout());
    tokio::time::timeout(Duration::from_secs(2), rx)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn dropping_a_response_cancels_pending_upload_and_receive_halves() {
    let observed = Arc::new(Mutex::new(None));
    let (tx, rx) = oneshot::channel();
    *observed.lock().unwrap() = Some(tx);
    let server = Server::new(move |_, mut stream| {
        let observed = observed.clone();
        async move {
            stream.send_response(Response::new(())).await.unwrap();
            let error = match stream.recv_data().await {
                Err(error) => error,
                Ok(_) => panic!("cancelled upload unexpectedly ended successfully"),
            };
            if let Some(tx) = observed.lock().unwrap().take() {
                let _ = tx.send(format!("{error:?}"));
            }
        }
    })
    .await;
    let (tx, body_dropped) = oneshot::channel();
    let client = server.client_builder().build().unwrap();
    let response = client
        .post(server.url("/"))
        .body(htrio::Body::wrap(PendingBody(Some(tx))))
        .send()
        .await
        .unwrap();
    drop(response);
    tokio::time::timeout(Duration::from_secs(2), body_dropped)
        .await
        .unwrap()
        .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), rx)
        .await
        .unwrap()
        .unwrap();
    assert!(error.contains("H3_REQUEST_CANCELLED"), "{error}");
}

#[tokio::test]
async fn peer_stop_sending_releases_a_pending_source_before_response_eof() {
    let (release, wait) = tokio::sync::watch::channel(false);
    let server = Server::new(move |_, mut stream| {
        let mut wait = wait.clone();
        async move {
            stream.stop_sending(h3::error::Code::H3_NO_ERROR);
            stream.send_response(Response::new(())).await.unwrap();
            wait.wait_for(|released| *released).await.unwrap();
            stream.finish().await.unwrap();
        }
    })
    .await;
    let (tx, dropped) = oneshot::channel();
    let response = server
        .client_builder()
        .build()
        .unwrap()
        .post(server.url("/"))
        .body(htrio::Body::wrap(PendingBody(Some(tx))))
        .send()
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), dropped)
        .await
        .unwrap()
        .unwrap();
    release.send(true).unwrap();
    assert!(response.bytes().await.unwrap().is_empty());
}

#[tokio::test]
async fn goaway_retires_the_connection_before_reusing_it() {
    use std::sync::atomic::Ordering;
    let server = Server::new(|_, mut stream| async move {
        while stream.recv_data().await.unwrap().is_some() {}
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let client = server.client_builder().build().unwrap();
    client
        .get(server.url("/first"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    server.goaway().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.http3_pool_stats().available != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let body = futures_util::stream::once(async {
        Ok::<_, std::io::Error>(Bytes::from_static(b"single dispatch"))
    });
    client
        .post(server.url("/after-goaway"))
        .body(htrio::Body::wrap_stream(body))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn informational_response_count_is_bounded() {
    let server = Server::new(|_, mut stream| async move {
        for _ in 0..65 {
            if stream
                .send_response(Response::builder().status(103).body(()).unwrap())
                .await
                .is_err()
            {
                return;
            }
        }
        let _ = stream.finish().await;
    })
    .await;
    let error = server
        .client_builder()
        .build()
        .unwrap()
        .get(server.url("/"))
        .send()
        .await
        .unwrap_err();
    assert!(format!("{error:?}").contains("too many HTTP/3 informational"));
}

#[tokio::test]
async fn preconnect_rebind_and_network_change_preserve_protocol_boundaries() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let server = Server::new(move |_, mut stream| {
        let calls = observed.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            stream.send_response(Response::new(())).await.unwrap();
            stream.finish().await.unwrap();
        }
    })
    .await;
    let client = server.client_builder().tls_info(true).build().unwrap();
    let outside_runtime = client.clone();
    std::thread::spawn(move || {
        outside_runtime.http3_rebind(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
    })
    .join()
    .unwrap()
    .unwrap();
    client.preconnect(server.url("/")).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(client.http3_pool_stats().available, 1);
    let response = client.get(server.url("/first")).send().await.unwrap();
    assert_eq!(response.remote_addr(), Some(server.address));
    let leaf = response
        .extensions()
        .get::<htrio::tls::TlsInfo>()
        .unwrap()
        .clone();
    assert!(
        response
            .extensions()
            .get::<htrio::tls::TlsInfo>()
            .unwrap()
            .peer_certificate()
            .is_some()
    );
    let info = response
        .extensions()
        .get::<htrio::http3::ConnectionInfo>()
        .unwrap()
        .clone();
    assert!(info.stats().udp_rx.datagrams > 0);
    assert!(!info.is_reused());
    let transport = response
        .extensions()
        .get::<htrio::http3::TransportInfo>()
        .unwrap();
    assert_eq!(
        transport.selection,
        htrio::http3::TransportSelection::ExplicitHttp3
    );
    assert_eq!(transport.protocol, http::Version::HTTP_3);
    assert_eq!(transport.recovery, None);
    response.bytes().await.unwrap();
    let outside_runtime = client.clone();
    std::thread::spawn(move || {
        outside_runtime.http3_rebind(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
    })
    .join()
    .unwrap()
    .unwrap();
    let response = client.get(server.url("/migrated")).send().await.unwrap();
    let reused = response.extensions().get::<htrio::tls::TlsInfo>().unwrap();
    assert!(std::ptr::eq(
        leaf.peer_certificate().unwrap(),
        reused.peer_certificate().unwrap()
    ));
    assert!(
        response
            .extensions()
            .get::<htrio::http3::ConnectionInfo>()
            .unwrap()
            .is_reused()
    );
    assert_eq!(
        response
            .extensions()
            .get::<htrio::http3::ConnectionInfo>()
            .unwrap()
            .id(),
        info.id()
    );
    response.bytes().await.unwrap();
    client.network_changed();
    assert_eq!(client.http3_pool_stats().available, 0);
    let response = client.get(server.url("/new-network")).send().await.unwrap();
    assert_ne!(
        response
            .extensions()
            .get::<htrio::http3::ConnectionInfo>()
            .unwrap()
            .id(),
        info.id()
    );
    response.bytes().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[test]
fn resolver_cache_invalidation_can_inspect_client_statistics() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Resolver {
        client: std::sync::Weak<Mutex<Option<htrio::Client>>>,
        calls: Arc<AtomicUsize>,
    }
    impl htrio::dns::Resolve for Resolver {
        fn resolve(&self, _: htrio::dns::Name) -> htrio::dns::Resolving {
            unreachable!("this regression does not send requests")
        }
        fn clear_cache(&self) {
            self.client
                .upgrade()
                .unwrap()
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .http3_pool_stats();
            self.calls.fetch_add(1, Ordering::SeqCst);
        }
    }
    let holder = Arc::new(Mutex::new(None));
    let calls = Arc::new(AtomicUsize::new(0));
    let client = htrio::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(Resolver {
            client: Arc::downgrade(&holder),
            calls: calls.clone(),
        }))
        .build()
        .unwrap();
    *holder.lock().unwrap() = Some(client.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        client.network_changed();
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(2))
        .expect("resolver hook must not deadlock on route health");
    thread.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn resolved_addresses_race_past_a_silent_first_candidate() {
    let server = Server::new(|_, mut stream| async move {
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = server
        .client_builder()
        .resolve_to_addrs(
            "origin.test",
            &[silent.local_addr().unwrap(), server.address],
        )
        .build()
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        client.get("https://origin.test/").send(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.remote_addr(), Some(server.address));
    response.bytes().await.unwrap();
}

#[tokio::test]
async fn happy_eyeballs_fails_fast_past_refused_first_candidate() {
    let bad_identity = rcgen::generate_simple_self_signed(vec!["origin.test".to_string()]).unwrap();
    let bad_cert = bad_identity.cert.der().clone();
    let bad_key = rustls::pki_types::PrivateKeyDer::from(
        rustls::pki_types::PrivatePkcs8KeyDer::from(bad_identity.signing_key.serialize_der()),
    );
    let mut bad_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![bad_cert], bad_key)
    .unwrap();
    bad_tls.alpn_protocols = vec![b"h3".to_vec()];
    let bad_quic = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(bad_tls).unwrap(),
    ));
    let bad_endpoint = quinn::Endpoint::server(bad_quic, "127.0.0.1:0".parse().unwrap()).unwrap();
    let bad_addr = bad_endpoint.local_addr().unwrap();
    let bad_task = tokio::spawn(async move {
        while let Some(incoming) = bad_endpoint.accept().await {
            incoming.refuse();
        }
    });

    let server = Server::new(|_, mut stream| async move {
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let client = server
        .client_builder()
        .resolve_to_addrs("origin.test", &[bad_addr, server.address])
        .build()
        .unwrap();
    let response = client.get("https://origin.test/").send().await.unwrap();
    assert_eq!(response.remote_addr(), Some(server.address));
    response.bytes().await.unwrap();
    bad_task.abort();
}

#[tokio::test]
async fn inflight_h3_response_after_network_changed_does_not_shorten_tcp_race_delay() {
    use http_body_util::Full;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let identity = rcgen::generate_simple_self_signed(vec!["origin.test".to_string()]).unwrap();
    let cert = identity.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
        identity.signing_key.serialize_der(),
    ));

    let mut quic_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key.clone_key())
    .unwrap();
    quic_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(quic_tls).unwrap(),
    ));
    let h3_endpoint = quinn::Endpoint::server(quic_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let h3_port = h3_endpoint.local_addr().unwrap().port();

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
    let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
    let alt_header = format!("h3=\":{h3_port}\"; ma=3600; persist=1");
    let h3_alt = alt_header.clone();

    let h3_task = tokio::spawn(async move {
        let mut conn_idx = 0usize;
        while let Some(incoming) = h3_endpoint.accept().await {
            let idx = conn_idx;
            conn_idx += 1;
            let entered_tx = entered_tx.clone();
            let release_rx = release_rx.clone();
            let h3_alt = h3_alt.clone();
            tokio::spawn(async move {
                // On the new network generation's connection, delay the healthy QUIC handshake
                // by 140 ms (between the 75 ms adaptive floor and the 250 ms unmeasured ceiling).
                if idx >= 1 {
                    tokio::time::sleep(Duration::from_millis(140)).await;
                }
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) =
                    h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let entered_tx = entered_tx.clone();
                    let release_rx = release_rx.clone();
                    let h3_alt = h3_alt.clone();
                    tokio::spawn(async move {
                        let Ok((_, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        if idx == 0 {
                            let tx = entered_tx.lock().unwrap().take();
                            if let Some(tx) = tx {
                                let _ = tx.send(());
                            }
                            let rx = release_rx.lock().unwrap().take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                        }
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("alt-svc", h3_alt)
                            .body(())
                            .unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.send_data(Bytes::from_static(b"h3")).await;
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    let mut tcp_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key)
    .unwrap();
    tcp_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tcp_tls));
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_alt = alt_header.clone();
    let tcp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = tcp_listener.accept().await {
            let acceptor = acceptor.clone();
            let tcp_alt = tcp_alt.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |_req| {
                    let tcp_alt = tcp_alt.clone();
                    async move {
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("alt-svc", tcp_alt)
                            .body(Full::new(Bytes::from_static(b"tcp")))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    let client = htrio::Client::builder()
        .no_proxy()
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .resolve("origin.test", tcp_addr)
        .build()
        .unwrap();
    let url = format!("https://origin.test:{}/", tcp_addr.port());

    // Request 1 (TCP): learns persistent Alt-Svc entry.
    let r1 = client.get(&url).send().await.unwrap();
    assert_ne!(r1.version(), htrio::Version::HTTP_3);
    r1.bytes().await.unwrap();

    // Request 2 (H3): connects fast on generation 0, then pauses inside the handler.
    let inflight_client = client.clone();
    let inflight_url = url.clone();
    let inflight = tokio::spawn(async move {
        let resp = inflight_client.get(&inflight_url).send().await.unwrap();
        assert_eq!(resp.version(), htrio::Version::HTTP_3);
        resp.bytes().await.unwrap();
    });

    tokio::time::timeout(Duration::from_secs(2), entered_rx)
        .await
        .expect("in-flight H3 request should reach handler")
        .unwrap();

    // Network changes while Request 2 is still in flight; then Request 2 finishes.
    client.network_changed();
    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), inflight)
        .await
        .expect("in-flight H3 request should complete after network_changed")
        .unwrap();

    // Request 3 on the unmeasured new network: healthy H3 takes 140 ms while TCP is ~1 ms.
    // Because Request 2's stale setup time was rejected, the TCP race delay stays at 250 ms
    // and H3 wins instead of losing to a premature 75 ms TCP race.
    let r3 = client.get(&url).send().await.unwrap();
    assert_eq!(
        r3.version(),
        htrio::Version::HTTP_3,
        "stale post-network_changed H3 response must not tighten race delay below 250 ms"
    );
    r3.bytes().await.unwrap();

    h3_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn priority_headers_and_live_updates_keep_the_response_stream_usable() {
    let server = Server::new(|request, mut stream| async move {
        assert_eq!(request.headers()["priority"], "u=1, i");
        stream.send_response(Response::new(())).await.unwrap();
        stream
            .send_data(Bytes::from_static(b"priority"))
            .await
            .unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let client = server.client_builder().build().unwrap();
    let response = client
        .get(server.url("/"))
        .priority(htrio::http3::Priority::new(1, true).unwrap())
        .send()
        .await
        .unwrap();
    let handle = response
        .extensions()
        .get::<htrio::http3::RequestPriority>()
        .unwrap();
    assert!(handle.update(htrio::http3::Priority::new(0, false).unwrap()));
    assert_eq!(response.text().await.unwrap(), "priority");
}

struct ServiceResolver {
    address: std::net::SocketAddr,
    ech: bool,
    ttl: Duration,
}
impl htrio::dns::Resolve for ServiceResolver {
    fn resolve(&self, _: htrio::dns::Name) -> htrio::dns::Resolving {
        let addresses: htrio::dns::Addrs = Box::new([self.address].into_iter());
        Box::pin(std::future::ready(Ok(addresses)))
    }
    fn resolve_service(&self, name: htrio::dns::Name, _: u16) -> htrio::dns::ServiceResolving {
        assert_eq!(name.as_str(), "origin.test");
        let mut endpoint = htrio::dns::ServiceEndpoint::http3("service.test", self.address.port());
        endpoint.ttl = self.ttl;
        if self.ech {
            endpoint.ech_config_list = Some(vec![0, 0]);
        }
        Box::pin(std::future::ready(Ok(vec![endpoint])))
    }
}

#[tokio::test]
async fn custom_https_metadata_selects_h3_without_alt_svc_and_keeps_origin_identity() {
    let server = Server::new(|request, mut stream| async move {
        assert_eq!(request.uri().host(), Some("origin.test"));
        assert!(!request.headers().contains_key("alt-used"));
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let client = htrio::Client::builder()
        .no_proxy()
        .tls_certs_only([htrio::Certificate::from_der(server.certificate.as_ref()).unwrap()])
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .dns_resolver(Arc::new(ServiceResolver {
            address: server.address,
            ech: false,
            ttl: Duration::from_secs(60),
        }))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let response = client.get("https://origin.test/").send().await.unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
    assert_eq!(response.remote_addr(), Some(server.address));
    response.bytes().await.unwrap();
}

#[tokio::test]
async fn invalid_dns_ech_never_falls_back_to_a_plaintext_sni_connection() {
    let server =
        Server::new(|_, _| async { panic!("invalid ECH must not dispatch a request") }).await;
    let client = htrio::Client::builder()
        .no_proxy()
        .tls_certs_only([htrio::Certificate::from_der(server.certificate.as_ref()).unwrap()])
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .dns_resolver(Arc::new(ServiceResolver {
            address: server.address,
            ech: true,
            ttl: Duration::from_secs(60),
        }))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let error = client.get("https://origin.test/").send().await.unwrap_err();
    assert!(format!("{error:?}").contains("EncryptedClientHello"));
    assert_eq!(
        server.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn expired_ech_metadata_cannot_downgrade_an_already_selected_route() {
    let server = Server::new(|_, mut stream| async move {
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    for forced in [false, true] {
        let mut builder = htrio::Client::builder()
            .no_proxy()
            .tls_certs_only([htrio::Certificate::from_der(server.certificate.as_ref()).unwrap()])
            .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            .dns_resolver(Arc::new(ServiceResolver {
                address: server.address,
                ech: true,
                ttl: Duration::from_nanos(1),
            }))
            .timeout(Duration::from_secs(5));
        if forced {
            builder = builder.http3_prior_knowledge();
        }
        let client = builder.build().unwrap();
        let error = client.get("https://origin.test/").send().await.unwrap_err();
        assert!(format!("{error:?}").contains("ECH route no longer has usable service metadata"));
        assert!(client.preconnect("https://origin.test/").await.is_err());
    }
    assert_eq!(
        server.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn dynamic_qpack_headers_and_trailers_share_bounded_connection_state() {
    let server = Server::new(|request, mut stream| async move {
        assert_eq!(
            request.headers()["x-compressible"],
            "repeated-request-metadata"
        );
        stream
            .send_response(
                Response::builder()
                    .header("x-compressible", "repeated-response-metadata")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut trailers = HeaderMap::new();
        trailers.insert(
            "x-compressible-trailer",
            HeaderValue::from_static("repeated-trailer-metadata"),
        );
        stream.send_trailers(trailers).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let client = server
        .client_builder()
        .http3_qpack(4096, 16)
        .build()
        .unwrap();
    let mut info = None;
    for _ in 0..4 {
        let response = client
            .get(server.url("/qpack"))
            .header("x-compressible", "repeated-request-metadata")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.headers()["x-compressible"],
            "repeated-response-metadata"
        );
        info = response
            .extensions()
            .get::<htrio::http3::ConnectionInfo>()
            .cloned();
        let response: http::Response<htrio::Body> = response.into();
        let collected = response.into_body().collect().await.unwrap();
        assert_eq!(
            collected.trailers().unwrap()["x-compressible-trailer"],
            "repeated-trailer-metadata"
        );
    }
    let stats = info.unwrap().qpack_stats();
    assert!(stats.encoded_inserts > 0);
    assert!(stats.decoded_inserts > 0);
    assert_eq!(stats.blocked_sections, 0);
}

async fn prime_resumption(client: &htrio::Client) -> htrio::http3::ConnectionInfo {
    let response = client.get("https://origin.test/seed").send().await.unwrap();
    let info = response
        .extensions()
        .get::<htrio::http3::ConnectionInfo>()
        .unwrap()
        .clone();
    assert_eq!(
        info.early_data_status(),
        htrio::http3::EarlyDataStatus::NotAttempted
    );
    response.bytes().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let stats = info.session_stats();
            if stats.cached_tickets > 0 && stats.settings_cached {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    info
}

#[tokio::test]
async fn opt_in_early_data_dispatches_a_safe_request_before_confirmation() {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let requests = observed.clone();
    let server = Server::new(move |request, mut stream| {
        let requests = requests.clone();
        async move {
            requests
                .lock()
                .unwrap()
                .push(request.headers().contains_key("early-data"));
            stream.send_response(Response::new(())).await.unwrap();
            stream.finish().await.unwrap();
        }
    })
    .await;
    let relay = delayed_udp::Relay::new(server.address, Duration::from_millis(75)).await;
    let client = server
        .client_builder()
        .resolve("origin.test", relay.address)
        .tls_early_data(true)
        .connect_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let first = prime_resumption(&client).await;
    client.network_changed();
    let response = client
        .get("https://origin.test/early")
        .send()
        .await
        .unwrap();
    let info = response
        .extensions()
        .get::<htrio::http3::ConnectionInfo>()
        .unwrap();
    assert_ne!(info.id(), first.id());
    assert_eq!(
        info.early_data_status(),
        htrio::http3::EarlyDataStatus::Accepted
    );
    assert!(info.used_early_data());
    assert_eq!(info.session_stats().early_attempts, 1);
    response.bytes().await.unwrap();
    assert_eq!(*observed.lock().unwrap(), [false, true]);
}

#[tokio::test]
async fn rejected_early_data_recovers_once_without_replaying_an_executed_request() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let server = Server::new(move |request, mut stream| {
        let calls = observed.clone();
        async move {
            assert!(!request.headers().contains_key("early-data"));
            calls.fetch_add(1, Ordering::SeqCst);
            stream.send_response(Response::new(())).await.unwrap();
            stream.finish().await.unwrap();
        }
    })
    .await;
    let relay = delayed_udp::Relay::new(server.address, Duration::from_millis(75)).await;
    let client = server
        .client_builder()
        .resolve("origin.test", relay.address)
        .tls_early_data(true)
        .connect_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let _first = prime_resumption(&client).await;
    server.reject_early_data();
    client.network_changed();
    let response = client
        .get("https://origin.test/rejected")
        .send()
        .await
        .unwrap();
    let info = response
        .extensions()
        .get::<htrio::http3::ConnectionInfo>()
        .unwrap();
    assert!(!info.used_early_data());
    assert_eq!(info.session_stats().early_attempts, 1);
    assert_eq!(info.session_stats().early_rejections, 1);
    assert_eq!(
        response
            .extensions()
            .get::<htrio::http3::TransportInfo>()
            .unwrap()
            .recovery,
        Some(htrio::http3::RecoveryReason::EarlyDataRejected)
    );
    response.bytes().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn too_early_status_retries_once_after_a_confirmed_handshake() {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let requests = observed.clone();
    let server = Server::new(move |request, mut stream| {
        let requests = requests.clone();
        async move {
            let early = request.headers().contains_key("early-data");
            requests.lock().unwrap().push(early);
            stream
                .send_response(
                    Response::builder()
                        .status(if early { 425 } else { 200 })
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.finish().await.unwrap();
        }
    })
    .await;
    let relay = delayed_udp::Relay::new(server.address, Duration::from_millis(75)).await;
    let client = server
        .client_builder()
        .resolve("origin.test", relay.address)
        .tls_early_data(true)
        .connect_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let _first = prime_resumption(&client).await;
    client.network_changed();
    let response = client.get("https://origin.test/425").send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .extensions()
            .get::<htrio::http3::TransportInfo>()
            .unwrap()
            .recovery,
        Some(htrio::http3::RecoveryReason::EarlyDataRejected)
    );
    assert!(
        !response
            .extensions()
            .get::<htrio::http3::ConnectionInfo>()
            .unwrap()
            .used_early_data()
    );
    response.bytes().await.unwrap();
    assert_eq!(*observed.lock().unwrap(), [false, true, false]);
}

#[cfg(feature = "blocking")]
#[tokio::test]
async fn blocking_http3_maintenance_uses_its_owned_runtime() {
    let server = Server::new(|request, mut stream| async move {
        assert_eq!(request.headers()["priority"], "u=1, i");
        stream.send_response(Response::new(())).await.unwrap();
        stream
            .send_data(Bytes::from_static(b"blocking h3"))
            .await
            .unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let certificate = htrio::Certificate::from_der(server.certificate.as_ref()).unwrap();
    let address = server.address;
    let url = server.url("/blocking");
    tokio::task::spawn_blocking(move || {
        let client = htrio::blocking::Client::builder()
            .no_proxy()
            .http3_prior_knowledge()
            .tls_certs_only([certificate])
            .resolve("origin.test", address)
            .tls_early_data(false)
            .http3_coalescing(false)
            .http3_max_frame_size(65536)
            .http3_qpack(0, 0)
            .http3_transport_config(Default::default())
            .http3_keep_alive_interval(Some(Duration::from_secs(1)))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        client
            .http3_rebind(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .unwrap();
        client.preconnect(&url).unwrap();
        assert_eq!(client.http3_pool_stats().available, 1);
        let response = client
            .get(&url)
            .priority(htrio::http3::Priority::new(1, true).unwrap())
            .send()
            .unwrap();
        let info = response
            .extensions()
            .get::<htrio::http3::ConnectionInfo>()
            .unwrap()
            .clone();
        assert_eq!(response.text().unwrap(), "blocking h3");
        client
            .http3_rebind(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .unwrap();
        let response = client
            .get(&url)
            .priority(htrio::http3::Priority::new(1, true).unwrap())
            .send()
            .unwrap();
        assert_eq!(
            response
                .extensions()
                .get::<htrio::http3::ConnectionInfo>()
                .unwrap()
                .id(),
            info.id()
        );
        assert_eq!(response.text().unwrap(), "blocking h3");
        client.network_changed();
        assert_eq!(client.http3_pool_stats().available, 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn uploads_and_credentials_use_confirmed_handshakes_even_when_early_data_is_enabled() {
    let server = Server::new(|request, mut stream| async move {
        assert!(!request.headers().contains_key("early-data"));
        while stream.recv_data().await.unwrap().is_some() {}
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
    })
    .await;
    let relay = delayed_udp::Relay::new(server.address, Duration::from_millis(75)).await;
    let client = server
        .client_builder()
        .resolve("origin.test", relay.address)
        .tls_early_data(true)
        .connect_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let _first = prime_resumption(&client).await;
    for method in [http::Method::POST, http::Method::GET] {
        client.network_changed();
        let response = client
            .request(method, "https://origin.test/confirmed")
            .bearer_auth("credential")
            .body("upload")
            .send()
            .await
            .unwrap();
        let info = response
            .extensions()
            .get::<htrio::http3::ConnectionInfo>()
            .unwrap();
        assert!(!info.used_early_data());
        assert_eq!(info.session_stats().early_attempts, 0);
        response.bytes().await.unwrap();
    }
}

#[tokio::test]
async fn accepted_early_data_rejects_reduced_server_settings() {
    let server = Server::new(|_, mut stream| async move {
        let _ = stream.send_response(Response::new(())).await;
        let _ = stream.finish().await;
    })
    .await;
    let relay = delayed_udp::Relay::new(server.address, Duration::from_millis(75)).await;
    let client = server
        .client_builder()
        .resolve("origin.test", relay.address)
        .tls_early_data(true)
        .connect_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let _first = prime_resumption(&client).await;
    server.set_qpack_capacity(0);
    client.network_changed();
    let error = client
        .get("https://origin.test/reduced-settings")
        .send()
        .await
        .unwrap_err();
    assert!(
        format!("{error:?}").contains("H3_SETTINGS_ERROR"),
        "{error:?}"
    );
}
