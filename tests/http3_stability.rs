#![cfg(feature = "http3")]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Response, StatusCode};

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

fn make_h3_endpoint(
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> quinn::Endpoint {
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
    quinn::Endpoint::server(quic, "127.0.0.1:0".parse().unwrap()).unwrap()
}

/// When Request A holds the pool's `ConnectingLock` and is cancelled mid-handshake,
/// concurrent Request B waiting on `ConnectingWaiter` must cleanly take over the lock
/// and establish the HTTP/3 connection rather than failing spuriously.
#[tokio::test]
async fn cancelled_connecting_request_does_not_fail_concurrent_waiter() {
    let (cert, key) = make_cert();
    let endpoint = make_h3_endpoint(cert.clone(), key);
    let addr = endpoint.local_addr().unwrap();

    let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let first_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_seen_tx)));

    let server_task = tokio::spawn(async move {
        let mut conn_idx = 0usize;
        while let Some(incoming) = endpoint.accept().await {
            let idx = conn_idx;
            conn_idx += 1;
            let first_seen_tx = first_seen_tx.clone();
            tokio::spawn(async move {
                if idx == 0 {
                    // Signal that Request A's handshake reached the server, then stall it
                    // until Request A is cancelled by the client.
                    if let Some(tx) = first_seen_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                }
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
                            .send_response(
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                            )
                            .await;
                        let _ = stream.send_data(Bytes::from_static(b"recovered")).await;
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    let client = htrio::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .resolve("origin.test", addr)
        .build()
        .unwrap();
    let url = format!("https://origin.test:{}/test", addr.port());

    // Start Request A (acquires ConnectingLock).
    let client_a = client.clone();
    let url_a = url.clone();
    let req_a = tokio::spawn(async move { client_a.get(&url_a).send().await });

    tokio::time::timeout(Duration::from_secs(2), first_seen_rx)
        .await
        .expect("Request A handshake should reach server")
        .unwrap();

    // Start Request B while Request A still holds ConnectingLock (subscribes as ConnectingWaiter).
    let client_b = client.clone();
    let url_b = url.clone();
    let req_b = tokio::spawn(async move { client_b.get(&url_b).send().await });

    // Give Request B a brief turn to subscribe to the connecting watch channel.
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Cancel Request A mid-handshake.
    req_a.abort();
    let _ = req_a.await;

    // Request B must take over and succeed cleanly.
    let resp = tokio::time::timeout(Duration::from_secs(3), req_b)
        .await
        .expect("Request B should complete after taking over from cancelled Request A")
        .expect("Request B task must not panic")
        .expect("Request B must succeed after Request A was cancelled");
    assert_eq!(resp.version(), htrio::Version::HTTP_3);
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "recovered");

    server_task.abort();
}

/// Stress-tests concurrent HTTP/3 requests under simultaneous `network_changed()` calls,
/// mid-flight task cancellations, and periodic server `GOAWAY` shutdowns, verifying zero
/// panics/lock poisoning and clean recovery afterward.
#[tokio::test]
async fn concurrent_h3_requests_survive_network_changed_and_goaway_storm() {
    let (cert, key) = make_cert();
    let endpoint = make_h3_endpoint(cert.clone(), key);
    let addr = endpoint.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) =
                    h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                let handled = Arc::new(AtomicUsize::new(0));
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let count = handled.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::spawn(async move {
                        let Ok((_, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let _ = stream
                            .send_response(
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                            )
                            .await;
                        let _ = stream.send_data(Bytes::from_static(b"ok")).await;
                        let _ = stream.finish().await;
                    });
                    if count == 4 {
                        let _ = h3_conn.shutdown(0).await;
                    }
                }
            });
        }
    });

    let client = htrio::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .resolve("origin.test", addr)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let url = format!("https://origin.test:{}/storm", addr.port());

    let mut handles = Vec::new();
    for i in 0..24usize {
        let c = client.clone();
        let u = url.clone();
        handles.push(tokio::spawn(async move {
            let res = c.get(&u).send().await;
            if let Ok(resp) = res {
                let _ = resp.bytes().await;
            }
            i
        }));
    }

    // Cancel a few in-flight requests and trigger network_changed() concurrently.
    tokio::time::sleep(Duration::from_millis(8)).await;
    for handle in handles.iter().take(4) {
        handle.abort();
    }
    client.network_changed();
    tokio::time::sleep(Duration::from_millis(12)).await;
    client.network_changed();

    for (idx, handle) in handles.into_iter().enumerate() {
        let joined = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("storm task must not hang");
        if idx >= 4 {
            joined.expect("non-cancelled storm task must not panic");
        }
    }

    // After the storm, the shared client must remain completely healthy.
    for _ in 0..6 {
        let resp = tokio::time::timeout(Duration::from_secs(3), client.get(&url).send())
            .await
            .expect("post-storm request must not stall")
            .expect("post-storm request must succeed");
        assert_eq!(resp.version(), htrio::Version::HTTP_3);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "ok");
    }

    server_task.abort();
}
