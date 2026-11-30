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

/// Returns a per-client Trace logger and a oneshot barrier that resolves once a concurrent
/// request has subscribed to the in-progress `ConnectingWaiter` for `expected_alternative` on
/// `expected_generation`.
fn waiter_barrier(
    expected_alternative: String,
    expected_generation: u64,
) -> (
    Arc<dyn htrio::logging::Logger>,
    tokio::sync::oneshot::Receiver<()>,
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let tx = Arc::new(std::sync::Mutex::new(Some(tx)));
    let expected_gen = expected_generation.to_string();
    let logger = htrio::logging::fn_logger(htrio::logging::LogLevel::Trace, move |record| {
        if record.event() == "h3_connecting_wait"
            && record
                .fields()
                .contains(&("alternative", expected_alternative.as_str()))
            && record
                .fields()
                .contains(&("generation", expected_gen.as_str()))
        {
            if let Some(tx) = tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }
    });
    (logger, rx)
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

    let (logger, waiter_rx) = waiter_barrier(format!("origin.test:{}", addr.port()), 0);
    let client = htrio::Client::builder()
        .no_proxy()
        .logger(logger)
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

    // Confirm Request B has subscribed to Request A's ConnectingWaiter before aborting A.
    tokio::time::timeout(Duration::from_secs(2), waiter_rx)
        .await
        .expect("Request B must subscribe to Request A's ConnectingWaiter")
        .unwrap();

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

/// When Request B is waiting behind Request A on a non-persistent Alt-Svc alternative
/// (no `persist=1`) and `network_changed()` fires, Request B must NOT retry connecting
/// to the evicted Alt-Svc alternative on the new network; it must fall back cleanly to TCP.
#[tokio::test]
async fn waiter_invalidated_by_network_change_cannot_use_evicted_non_persistent_alt_svc() {
    use http::HeaderValue;
    use http_body_util::Full;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let (cert, key) = make_cert();
    let h3_endpoint = make_h3_endpoint(cert.clone(), key.clone_key());
    let h3_port = h3_endpoint.local_addr().unwrap().port();

    let h3_accepts = Arc::new(AtomicUsize::new(0));
    let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let first_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_seen_tx)));
    let h3_accepts_srv = Arc::clone(&h3_accepts);

    let h3_task = tokio::spawn(async move {
        while let Some(incoming) = h3_endpoint.accept().await {
            let idx = h3_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let first_seen_tx = Arc::clone(&first_seen_tx);
            tokio::spawn(async move {
                if idx == 0 {
                    // Stall Request A's handshake so Request B waits on ConnectingWaiter.
                    if let Some(tx) = first_seen_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                }
                // Any second QUIC attempt would immediately succeed if B wrongly retried the
                // evicted non-persistent alternative!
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
                        let _ = stream.send_data(Bytes::from_static(b"stale-h3")).await;
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    // TCP server advertises a non-persistent Alt-Svc only on the first request.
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
    let tcp_req_count = Arc::new(AtomicUsize::new(0));
    let alt_header = format!("h3=\":{h3_port}\"; ma=3600");
    let tcp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = tcp_listener.accept().await {
            let acceptor = acceptor.clone();
            let alt = alt_header.clone();
            let count = Arc::clone(&tcp_req_count);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |_req| {
                    let alt = alt.clone();
                    let n = count.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let mut resp = Response::new(Full::new(Bytes::from_static(b"tcp")));
                        if n == 0 {
                            resp.headers_mut()
                                .insert("alt-svc", HeaderValue::from_str(&alt).unwrap());
                        }
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    let (logger, waiter_rx) = waiter_barrier(format!("origin.test:{h3_port}"), 0);
    let client = htrio::Client::builder()
        .no_proxy()
        .logger(logger)
        .http3_connect_timeout(Duration::from_secs(5))
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .resolve("origin.test", tcp_addr)
        .build()
        .unwrap();
    let url = format!("https://origin.test:{}/check", tcp_addr.port());

    // Request 0 (TCP): caches non-persistent Alt-Svc entry.
    let r0 = client.get(&url).send().await.unwrap();
    assert_ne!(r0.version(), htrio::Version::HTTP_3);
    let _ = r0.bytes().await.unwrap();

    // Request A acquires ConnectingLock on h3_port and stalls on server handshake.
    let req_a = tokio::spawn({
        let c = client.clone();
        let u = url.clone();
        async move { c.get(&u).send().await }
    });
    tokio::time::timeout(Duration::from_secs(2), first_seen_rx)
        .await
        .expect("Request A must reach H3 server")
        .unwrap();

    // Request B starts while Request A holds ConnectingLock, subscribing as ConnectingWaiter
    // before the 250 ms TCP race timer fires.
    let req_b = tokio::spawn({
        let c = client.clone();
        let u = url.clone();
        async move { c.get(&u).send().await }
    });
    tokio::time::timeout(Duration::from_secs(2), waiter_rx)
        .await
        .expect("Request B must subscribe to Request A's ConnectingWaiter on generation 0")
        .unwrap();

    // Network changes: evicts the non-persistent Alt-Svc entry and invalidates Request B's waiter.
    client.network_changed();

    let resp_b = tokio::time::timeout(Duration::from_secs(2), req_b)
        .await
        .expect("Request B should complete cleanly via TCP fallback")
        .expect("Request B task must not panic")
        .expect("Request B should succeed over TCP");
    assert_ne!(
        resp_b.version(),
        htrio::Version::HTTP_3,
        "Request B must not connect using the evicted non-persistent Alt-Svc route"
    );
    assert_eq!(resp_b.text().await.unwrap(), "tcp");
    assert_eq!(
        h3_accepts.load(Ordering::SeqCst),
        1,
        "no second QUIC attempt should be made to the evicted non-persistent alternative"
    );

    req_a.abort();
    h3_task.abort();
    tcp_task.abort();
}

/// When Request B is waiting behind Request A on a clear (non-ECH) explicit HTTP/3 route and
/// `network_changed()` fires while discovery on the new network now requires ECH, Request B
/// must re-consult discovery on the new network and enforce the new ECH requirement instead of
/// retrying the old plaintext-SNI route.
#[tokio::test]
async fn waiter_invalidated_by_network_change_reconsults_ech_discovery() {
    use std::sync::atomic::AtomicBool;

    struct SwitchingEchResolver {
        address: std::net::SocketAddr,
        require_ech: Arc<AtomicBool>,
    }

    impl htrio::dns::Resolve for SwitchingEchResolver {
        fn resolve(&self, _name: htrio::dns::Name) -> htrio::dns::Resolving {
            let addrs: htrio::dns::Addrs = Box::new([self.address].into_iter());
            Box::pin(std::future::ready(Ok(addrs)))
        }

        fn resolve_service(
            &self,
            _name: htrio::dns::Name,
            _port: u16,
        ) -> htrio::dns::ServiceResolving {
            let mut ep = htrio::dns::ServiceEndpoint::http3("origin.test", self.address.port());
            ep.ttl = Duration::from_secs(60);
            if self.require_ech.load(Ordering::SeqCst) {
                // Invalid ECH config list: enforces that ECH is required and must never fall
                // back to a plaintext-SNI connection.
                ep.ech_config_list = Some(vec![0, 0]);
            }
            Box::pin(std::future::ready(Ok(vec![ep])))
        }
    }

    let (cert, key) = make_cert();
    let h3_endpoint = make_h3_endpoint(cert.clone(), key);
    let h3_addr = h3_endpoint.local_addr().unwrap();

    let clear_accepts = Arc::new(AtomicUsize::new(0));
    let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let first_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_seen_tx)));
    let clear_accepts_srv = Arc::clone(&clear_accepts);

    let h3_task = tokio::spawn(async move {
        while let Some(incoming) = h3_endpoint.accept().await {
            let idx = clear_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let first_seen_tx = Arc::clone(&first_seen_tx);
            tokio::spawn(async move {
                if idx == 0 {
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
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    let require_ech = Arc::new(AtomicBool::new(false));
    let (logger, waiter_rx) = waiter_barrier(format!("origin.test:{}", h3_addr.port()), 0);
    let client = htrio::Client::builder()
        .no_proxy()
        .logger(logger)
        .http3_prior_knowledge()
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .dns_resolver(Arc::new(SwitchingEchResolver {
            address: h3_addr,
            require_ech: Arc::clone(&require_ech),
        }))
        .build()
        .unwrap();
    let url = format!("https://origin.test:{}/ech-check", h3_addr.port());

    // Request A starts on generation 0 (clear SNI allowed) and stalls holding ConnectingLock.
    let req_a = tokio::spawn({
        let c = client.clone();
        let u = url.clone();
        async move { c.get(&u).send().await }
    });
    tokio::time::timeout(Duration::from_secs(2), first_seen_rx)
        .await
        .expect("Request A must reach H3 server on generation 0")
        .unwrap();

    // Request B blocks behind Request A on generation 0.
    let req_b = tokio::spawn({
        let c = client.clone();
        let u = url.clone();
        async move { c.get(&u).send().await }
    });
    tokio::time::timeout(Duration::from_secs(2), waiter_rx)
        .await
        .expect("Request B must subscribe to Request A's ConnectingWaiter on generation 0")
        .unwrap();

    // Network changes to generation 1 where discovery now mandates ECH.
    require_ech.store(true, Ordering::SeqCst);
    client.network_changed();

    // Request B must re-consult discovery on generation 1 and reject plaintext-SNI fallback.
    let res_b = tokio::time::timeout(Duration::from_secs(2), req_b)
        .await
        .expect("Request B must complete promptly after invalidation")
        .expect("Request B task must not panic");
    assert!(
        res_b.is_err(),
        "Request B must enforce new network's ECH requirement rather than connecting in plaintext SNI: {res_b:?}"
    );
    assert_eq!(
        clear_accepts.load(Ordering::SeqCst),
        1,
        "Request B must never initiate a second plaintext-SNI connection to the old clear endpoint"
    );

    req_a.abort();
    h3_task.abort();
}

/// When a request snapshots two non-persistent Alt-Svc alternatives `[A, B]` on network 0 and
/// waits behind another attempt to `A`, calling `network_changed()` must invalidate the entire
/// candidate snapshot so the request neither retries `A` nor advances to stale alternative `B`,
/// falling back cleanly to TCP when network 1 has no Alt-Svc or ECH policy.
#[tokio::test]
async fn waiter_invalidated_by_network_change_discards_all_stale_non_persistent_alternatives() {
    use http::HeaderValue;
    use http_body_util::Full;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let (cert, key) = make_cert();
    let h3_a_endpoint = make_h3_endpoint(cert.clone(), key.clone_key());
    let h3_a_port = h3_a_endpoint.local_addr().unwrap().port();
    let h3_b_endpoint = make_h3_endpoint(cert.clone(), key.clone_key());
    let h3_b_port = h3_b_endpoint.local_addr().unwrap().port();

    let h3_a_accepts = Arc::new(AtomicUsize::new(0));
    let h3_b_accepts = Arc::new(AtomicUsize::new(0));
    let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let first_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_seen_tx)));

    let h3_a_task = tokio::spawn({
        let accepts = Arc::clone(&h3_a_accepts);
        let first_seen_tx = Arc::clone(&first_seen_tx);
        async move {
            while let Some(incoming) = h3_a_endpoint.accept().await {
                let idx = accepts.fetch_add(1, Ordering::SeqCst);
                let first_seen_tx = Arc::clone(&first_seen_tx);
                tokio::spawn(async move {
                    if idx == 0 {
                        if let Some(tx) = first_seen_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        std::future::pending::<()>().await;
                    }
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut h3_conn) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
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
                            let _ = stream.send_data(Bytes::from_static(b"stale-a")).await;
                            let _ = stream.finish().await;
                        });
                    }
                });
            }
        }
    });

    // Alternative B is live and immediately responds if mistakenly contacted after network_changed.
    let h3_b_task = tokio::spawn({
        let accepts = Arc::clone(&h3_b_accepts);
        async move {
            while let Some(incoming) = h3_b_endpoint.accept().await {
                accepts.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut h3_conn) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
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
                            let _ = stream.send_data(Bytes::from_static(b"stale-b")).await;
                            let _ = stream.finish().await;
                        });
                    }
                });
            }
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
    let tcp_req_count = Arc::new(AtomicUsize::new(0));
    let alt_header = format!("h3=\":{h3_a_port}\"; ma=3600, h3=\":{h3_b_port}\"; ma=3600");
    let tcp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = tcp_listener.accept().await {
            let acceptor = acceptor.clone();
            let alt = alt_header.clone();
            let count = Arc::clone(&tcp_req_count);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |_req| {
                    let alt = alt.clone();
                    let n = count.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let mut resp = Response::new(Full::new(Bytes::from_static(b"tcp")));
                        if n == 0 {
                            resp.headers_mut()
                                .insert("alt-svc", HeaderValue::from_str(&alt).unwrap());
                        }
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    let (logger, waiter_rx) = waiter_barrier(format!("origin.test:{h3_a_port}"), 0);
    let client = htrio::Client::builder()
        .no_proxy()
        .logger(logger)
        .http3_connect_timeout(Duration::from_secs(5))
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .resolve("origin.test", tcp_addr)
        .build()
        .unwrap();
    let url = format!("https://origin.test:{}/multi-alt", tcp_addr.port());

    // Request 0 (TCP): caches both non-persistent alternatives A and B.
    let r0 = client.get(&url).send().await.unwrap();
    assert_ne!(r0.version(), htrio::Version::HTTP_3);
    let _ = r0.bytes().await.unwrap();

    // Request A stalls on alternative A holding ConnectingLock.
    let req_a = tokio::spawn({
        let c = client.clone();
        let u = url.clone();
        async move { c.get(&u).send().await }
    });
    tokio::time::timeout(Duration::from_secs(2), first_seen_rx)
        .await
        .expect("Request A must reach H3 alternative A")
        .unwrap();

    // Request B snapshots [A, B] on generation 0 and waits behind Request A on A.
    let req_b = tokio::spawn({
        let c = client.clone();
        let u = url.clone();
        async move { c.get(&u).send().await }
    });
    tokio::time::timeout(Duration::from_secs(2), waiter_rx)
        .await
        .expect("Request B must subscribe to alternative A's ConnectingWaiter on generation 0")
        .unwrap();

    // Network changes: evicts both A and B and invalidates Request B's entire snapshot.
    client.network_changed();

    let resp_b = tokio::time::timeout(Duration::from_secs(2), req_b)
        .await
        .expect("Request B should complete cleanly via TCP fallback")
        .expect("Request B task must not panic")
        .expect("Request B should succeed over TCP");
    assert_ne!(
        resp_b.version(),
        htrio::Version::HTTP_3,
        "Request B must not use any evicted non-persistent Alt-Svc alternative"
    );
    assert_eq!(resp_b.text().await.unwrap(), "tcp");
    assert_eq!(
        h3_a_accepts.load(Ordering::SeqCst),
        1,
        "Request B must not retry evicted alternative A"
    );
    assert_eq!(
        h3_b_accepts.load(Ordering::SeqCst),
        0,
        "Request B must not advance to evicted alternative B after network_changed()"
    );

    req_a.abort();
    h3_a_task.abort();
    h3_b_task.abort();
    tcp_task.abort();
}

/// When a request snapshots two non-persistent Alt-Svc alternatives `[A, B]` (with `requires_ech
/// = false`) on network 0 and waits behind an attempt to `A`, switching to network 1 where DNS
/// HTTPS discovery now requires ECH must discard the entire stale snapshot and recompute the ECH
/// policy: neither stale alternative `B` nor a plaintext-SNI TCP fallback may be used.
#[tokio::test]
async fn waiter_invalidated_by_network_change_recomputes_ech_policy_across_multiple_alternatives() {
    use http::HeaderValue;
    use http_body_util::Full;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto;
    use std::sync::atomic::AtomicBool;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    struct SwitchingPolicyResolver {
        tcp_addr: std::net::SocketAddr,
        ech_port: u16,
        require_ech: Arc<AtomicBool>,
        service_lookups: Arc<AtomicUsize>,
    }

    impl htrio::dns::Resolve for SwitchingPolicyResolver {
        fn resolve(&self, _name: htrio::dns::Name) -> htrio::dns::Resolving {
            let addrs: htrio::dns::Addrs = Box::new([self.tcp_addr].into_iter());
            Box::pin(std::future::ready(Ok(addrs)))
        }

        fn resolve_service(
            &self,
            _name: htrio::dns::Name,
            _port: u16,
        ) -> htrio::dns::ServiceResolving {
            self.service_lookups.fetch_add(1, Ordering::SeqCst);
            if self.require_ech.load(Ordering::SeqCst) {
                let mut ep = htrio::dns::ServiceEndpoint::http3("origin.test", self.ech_port);
                ep.ttl = Duration::from_secs(60);
                // Invalid ECH config list: enforces fail-closed ECH policy on network 1 so
                // neither clear QUIC nor plaintext-SNI TCP fallback is permitted.
                ep.ech_config_list = Some(vec![0, 0]);
                Box::pin(std::future::ready(Ok(vec![ep])))
            } else {
                Box::pin(std::future::ready(Ok(Vec::new())))
            }
        }
    }

    let (cert, key) = make_cert();
    let h3_a_endpoint = make_h3_endpoint(cert.clone(), key.clone_key());
    let h3_a_port = h3_a_endpoint.local_addr().unwrap().port();
    let h3_b_endpoint = make_h3_endpoint(cert.clone(), key.clone_key());
    let h3_b_port = h3_b_endpoint.local_addr().unwrap().port();

    let h3_a_accepts = Arc::new(AtomicUsize::new(0));
    let h3_b_accepts = Arc::new(AtomicUsize::new(0));
    let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let first_seen_tx = Arc::new(std::sync::Mutex::new(Some(first_seen_tx)));

    let h3_a_task = tokio::spawn({
        let accepts = Arc::clone(&h3_a_accepts);
        let first_seen_tx = Arc::clone(&first_seen_tx);
        async move {
            while let Some(incoming) = h3_a_endpoint.accept().await {
                let idx = accepts.fetch_add(1, Ordering::SeqCst);
                let first_seen_tx = Arc::clone(&first_seen_tx);
                tokio::spawn(async move {
                    if idx == 0 {
                        if let Some(tx) = first_seen_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        std::future::pending::<()>().await;
                    }
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut h3_conn) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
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
                            let _ = stream.send_data(Bytes::from_static(b"stale-a")).await;
                            let _ = stream.finish().await;
                        });
                    }
                });
            }
        }
    });

    let h3_b_task = tokio::spawn({
        let accepts = Arc::clone(&h3_b_accepts);
        async move {
            while let Some(incoming) = h3_b_endpoint.accept().await {
                accepts.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut h3_conn) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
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
                            let _ = stream.send_data(Bytes::from_static(b"stale-b")).await;
                            let _ = stream.finish().await;
                        });
                    }
                });
            }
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
    let tcp_req_count = Arc::new(AtomicUsize::new(0));
    let alt_header = format!("h3=\":{h3_a_port}\"; ma=3600, h3=\":{h3_b_port}\"; ma=3600");
    let tcp_task = tokio::spawn({
        let tcp_req_count = Arc::clone(&tcp_req_count);
        async move {
            while let Ok((stream, _)) = tcp_listener.accept().await {
                let acceptor = acceptor.clone();
                let alt = alt_header.clone();
                let count = Arc::clone(&tcp_req_count);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(move |_req| {
                        let alt = alt.clone();
                        let n = count.fetch_add(1, Ordering::SeqCst);
                        async move {
                            let mut resp = Response::new(Full::new(Bytes::from_static(b"tcp")));
                            if n == 0 {
                                resp.headers_mut()
                                    .insert("alt-svc", HeaderValue::from_str(&alt).unwrap());
                            }
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        }
    });

    let require_ech = Arc::new(AtomicBool::new(false));
    let service_lookups = Arc::new(AtomicUsize::new(0));
    let (logger, waiter_rx) = waiter_barrier(format!("origin.test:{h3_a_port}"), 0);
    let client = htrio::Client::builder()
        .no_proxy()
        .logger(logger)
        .http3_connect_timeout(Duration::from_secs(5))
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .dns_resolver(Arc::new(SwitchingPolicyResolver {
            tcp_addr,
            ech_port: h3_b_port,
            require_ech: Arc::clone(&require_ech),
            service_lookups: Arc::clone(&service_lookups),
        }))
        .build()
        .unwrap();
    let url = format!("https://origin.test:{}/multi-alt-ech", tcp_addr.port());

    // Request 0 (TCP): caches both non-persistent alternatives A and B.
    let r0 = client.get(&url).send().await.unwrap();
    assert_ne!(r0.version(), htrio::Version::HTTP_3);
    let _ = r0.bytes().await.unwrap();
    assert_eq!(tcp_req_count.load(Ordering::SeqCst), 1);

    // Request A snapshots [A, B] on generation 0 and stalls on alternative A holding ConnectingLock.
    let req_a = tokio::spawn({
        let c = client.clone();
        let u = url.clone();
        async move { c.get(&u).send().await }
    });
    tokio::time::timeout(Duration::from_secs(2), first_seen_rx)
        .await
        .expect("Request A must reach H3 alternative A")
        .unwrap();

    // Request B snapshots [A, B] on generation 0 and subscribes as ConnectingWaiter on A.
    let req_b = tokio::spawn({
        let c = client.clone();
        let u = url.clone();
        async move { c.get(&u).send().await }
    });
    tokio::time::timeout(Duration::from_secs(2), waiter_rx)
        .await
        .expect("Request B must subscribe to alternative A's ConnectingWaiter on generation 0")
        .unwrap();
    let lookups_before_switch = service_lookups.load(Ordering::SeqCst);

    // Switch to network 1 where DNS discovery mandates ECH and both A & B are evicted.
    require_ech.store(true, Ordering::SeqCst);
    client.network_changed();

    // Request B must recompute the candidate set and ECH policy on network 1 and fail closed:
    // no connection to stale alternative B and no plaintext-SNI TCP fallback.
    let res_b = tokio::time::timeout(Duration::from_secs(2), req_b)
        .await
        .expect("Request B must finish promptly after network change")
        .expect("Request B task must not panic");
    assert!(
        res_b.is_err(),
        "Request B must fail closed under network 1's ECH policy instead of using stale B or plaintext TCP: {res_b:?}"
    );
    assert!(
        service_lookups.load(Ordering::SeqCst) > lookups_before_switch,
        "Request B must re-consult DNS HTTPS service discovery on network 1"
    );
    assert_eq!(
        h3_a_accepts.load(Ordering::SeqCst),
        1,
        "Request B must not retry stale alternative A"
    );
    assert_eq!(
        h3_b_accepts.load(Ordering::SeqCst),
        0,
        "Request B must never connect to stale alternative B in plaintext SNI"
    );
    assert_eq!(
        tcp_req_count.load(Ordering::SeqCst),
        1,
        "Request B must never fall back to plaintext-SNI TCP contrary to network 1's ECH policy"
    );

    req_a.abort();
    h3_a_task.abort();
    h3_b_task.abort();
    tcp_task.abort();
}

/// Helper that creates an H3 server with an optional custom stream receive window to
/// deterministically exercise QUIC flow-control backpressure on small reusable POST bodies.
fn make_h3_endpoint_with_window(
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    stream_receive_window: Option<u32>,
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
    let mut quic = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    if let Some(window) = stream_receive_window {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(quinn::VarInt::from_u32(window));
        quic.transport_config(Arc::new(transport));
    }
    quinn::Endpoint::server(quic, "127.0.0.1:0".parse().unwrap()).unwrap()
}

/// Verifies BOTH the inline single-chunk reusable POST fast path (small JSON payload) AND the
/// flow-control-blocked fallback (`try_send_data_and_finish -> Ok(false)` -> `finish_pending_send`)
/// under a tiny 256-byte peer stream receive window with full-duplex early response headers.
#[tokio::test]
async fn reusable_post_body_inline_and_flow_control_fallback_preserve_full_duplex_echo() {
    use bytes::Buf as _;

    let (cert, key) = make_cert();
    let endpoint = make_h3_endpoint_with_window(cert.clone(), key, Some(256));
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
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let tag = req
                            .headers()
                            .get("x-req-tag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        // Send 200 OK headers BEFORE reading the request body (full-duplex!).
                        let _ = stream
                            .send_response(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("x-echo-tag", tag)
                                    .body(())
                                    .unwrap(),
                            )
                            .await;
                        let mut received = Vec::new();
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            while chunk.has_remaining() {
                                let slice = chunk.chunk();
                                received.extend_from_slice(slice);
                                let len = slice.len();
                                chunk.advance(len);
                            }
                        }
                        let _ = stream.send_data(Bytes::from(received)).await;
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
    let url = format!("https://origin.test:{}/echo", addr.port());

    // 1. Tiny reusable body (fits in the 256-byte window -> synchronous inline fast path).
    let small_payload = br#"{"op":"ping","ok":true}"#.to_vec();
    let resp_small = client
        .post(&url)
        .header("x-req-tag", "small-inline")
        .body(small_payload.clone())
        .send()
        .await
        .expect("small inline POST must succeed");
    assert_eq!(resp_small.version(), htrio::Version::HTTP_3);
    assert_eq!(resp_small.status(), StatusCode::OK);
    assert_eq!(
        resp_small.headers().get("x-echo-tag").unwrap(),
        "small-inline"
    );
    assert_eq!(resp_small.bytes().await.unwrap().as_ref(), small_payload);

    // 2. 32 KiB reusable body (<= 64 KiB inline threshold, but >> 256-byte stream window ->
    //    deterministically triggers Ok(false) fallback to finish_pending_send while the server
    //    sends 200 OK headers early before draining the request body).
    let medium_payload: Vec<u8> = (0..(32 * 1024)).map(|i| (i % 251) as u8).collect();
    let resp_medium = tokio::time::timeout(
        Duration::from_secs(5),
        client
            .post(&url)
            .header("x-req-tag", "window-fallback")
            .body(medium_payload.clone())
            .send(),
    )
    .await
    .expect("flow-control fallback POST must not stall")
    .expect("flow-control fallback POST must succeed");
    assert_eq!(resp_medium.version(), htrio::Version::HTTP_3);
    assert_eq!(resp_medium.status(), StatusCode::OK);
    assert_eq!(
        resp_medium.headers().get("x-echo-tag").unwrap(),
        "window-fallback"
    );
    let echoed = tokio::time::timeout(Duration::from_secs(5), resp_medium.bytes())
        .await
        .expect("echoed body read must complete")
        .expect("echoed body must succeed");
    assert_eq!(echoed.as_ref(), medium_payload.as_slice());

    server_task.abort();
}

/// When a server with a tiny receive window rejects a reusable POST body with `STOP_SENDING`
/// and sends `413 Payload Too Large` without reading the body, the client must cleanly surface
/// the `413` response instead of failing the request.
#[tokio::test]
async fn reusable_post_body_under_tiny_window_handles_peer_stop_sending_and_error_response() {
    let (cert, key) = make_cert();
    let endpoint = make_h3_endpoint_with_window(cert.clone(), key, Some(256));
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
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((_, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        stream.stop_sending(h3::error::Code::H3_NO_ERROR);
                        let _ = stream
                            .send_response(
                                Response::builder()
                                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                                    .body(())
                                    .unwrap(),
                            )
                            .await;
                        let _ = stream.send_data(Bytes::from_static(b"too-large")).await;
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
    let url = format!("https://origin.test:{}/reject", addr.port());

    let payload = vec![b'x'; 32 * 1024];
    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        client.post(&url).body(payload).send(),
    )
    .await
    .expect("rejected POST must not stall")
    .expect("STOP_SENDING + 413 must surface HTTP response cleanly");
    assert_eq!(resp.version(), htrio::Version::HTTP_3);
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp.text().await.unwrap(), "too-large");

    server_task.abort();
}

/// Verifies that `send_request_or_return` (zero-preclone recovery) returns the intact request
/// method, URI/query, custom headers, observable `Priority` extension, and reusable body when
/// a pooled connection hits `RequestNotSent` during stream opening (post-open GOAWAY check),
/// and that `Http3Transport::dispatch` recovers with `RecoveryReason::ConnectionRetired`.
#[tokio::test]
async fn goaway_recovery_without_precloning_preserves_custom_headers_and_reusable_body() {
    use bytes::Buf as _;

    let (cert, key) = make_cert();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key)
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut quic = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    // Restrict connection 1 to a single concurrent bidi stream so Request 2 selects the
    // still-valid pooled connection 1, blocks inside `poll_open_bidi`, and then hits the
    // post-open GOAWAY check when stream 1 finishes after `shutdown(0)`.
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
    quic.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(quic, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    let (stream1_held_tx, stream1_held_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_stream1_tx, release_stream1_rx) = tokio::sync::oneshot::channel::<()>();
    let stream1_held_tx = Arc::new(std::sync::Mutex::new(Some(stream1_held_tx)));
    let release_stream1_rx = Arc::new(std::sync::Mutex::new(Some(release_stream1_rx)));

    let conn_count = Arc::new(AtomicUsize::new(0));
    let server_task = tokio::spawn({
        let conn_count = Arc::clone(&conn_count);
        async move {
            while let Some(incoming) = endpoint.accept().await {
                let conn_id = conn_count.fetch_add(1, Ordering::SeqCst) + 1;
                let stream1_held_tx = Arc::clone(&stream1_held_tx);
                let release_stream1_rx = Arc::clone(&release_stream1_rx);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut h3_conn) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3_conn.accept().await {
                        if conn_id == 1 {
                            let Ok((_, mut stream1)) = resolver.resolve_request().await else {
                                return;
                            };
                            if let Some(tx) = stream1_held_tx.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            let rx = release_stream1_rx.lock().unwrap().take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                            // Send GOAWAY while Request 2 is blocked in `poll_open_bidi`, then
                            // drain + finish + drop stream 1 so Quinn opens the stream into the
                            // post-open GOAWAY check.
                            let _ = h3_conn.shutdown(0).await;
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            while let Ok(Some(_)) = stream1.recv_data().await {}
                            let _ = stream1
                                .send_response(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("x-conn-id", "1")
                                        .body(())
                                        .unwrap(),
                                )
                                .await;
                            let _ = stream1.finish().await;
                            drop(stream1);
                            continue;
                        }
                        tokio::spawn(async move {
                            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let method = req.method().as_str().to_owned();
                            let path_and_query = req
                                .uri()
                                .path_and_query()
                                .map(|pq| pq.as_str())
                                .unwrap_or("")
                                .to_owned();
                            let trace = req
                                .headers()
                                .get("x-trace-id")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let priority = req
                                .headers()
                                .get("priority")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let mut body = Vec::new();
                            while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                while chunk.has_remaining() {
                                    let s = chunk.chunk();
                                    body.extend_from_slice(s);
                                    let len = s.len();
                                    chunk.advance(len);
                                }
                            }
                            let _ = stream
                                .send_response(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("x-conn-id", conn_id.to_string())
                                        .header("x-method-echo", method)
                                        .header("x-pq-echo", path_and_query)
                                        .header("x-trace-echo", trace)
                                        .header("x-priority-echo", priority)
                                        .body(())
                                        .unwrap(),
                                )
                                .await;
                            let _ = stream.send_data(Bytes::from(body)).await;
                            let _ = stream.finish().await;
                        });
                    }
                });
            }
        }
    });

    let (pool_hit_tx, pool_hit_rx) = tokio::sync::oneshot::channel::<()>();
    let pool_hit_tx = Arc::new(std::sync::Mutex::new(Some(pool_hit_tx)));
    let logger = htrio::logging::fn_logger(htrio::logging::LogLevel::Trace, move |record| {
        if record.event() == "h3_pool_hit" {
            if let Some(tx) = pool_hit_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }
    });

    let client = htrio::Client::builder()
        .no_proxy()
        .logger(logger)
        .http3_prior_knowledge()
        .tls_certs_only([htrio::Certificate::from_der(cert.as_ref()).unwrap()])
        .resolve("origin.test", addr)
        .build()
        .unwrap();
    let hold_url = format!("https://origin.test:{}/hold", addr.port());
    let post_url = format!("https://origin.test:{}/goaway-post?keep=1", addr.port());

    // Request 1 establishes connection #1 and holds its sole concurrent bidi stream open.
    let req1 = tokio::spawn({
        let c = client.clone();
        async move { c.get(&hold_url).send().await }
    });
    tokio::time::timeout(Duration::from_secs(2), stream1_held_rx)
        .await
        .expect("Request 1 must open and hold stream 1 on connection 1")
        .unwrap();

    // Request 2 reuses the still-valid connection #1 (`h3_pool_hit`), then blocks inside
    // `send_request_or_return`'s `poll_open_bidi`.
    let req2 = tokio::spawn({
        let c = client.clone();
        async move {
            c.post(&post_url)
                .header("x-trace-id", "trace-zero-clone-42")
                .priority(htrio::http3::Priority::new(2, true).unwrap())
                .body("payload-survives-goaway")
                .send()
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(2), pool_hit_rx)
        .await
        .expect("Request 2 must select pooled connection 1 before GOAWAY")
        .unwrap();
    // Yield so Request 2 advances from `prepare` into `send_request_or_return`'s `poll_open_bidi`.
    tokio::time::sleep(Duration::from_millis(15)).await;

    // Trigger GOAWAY + finish stream 1 so Request 2 hits `RequestNotSent` on connection 1,
    // reconstructs `Some(wire)` + reusable body, and retries on connection 2.
    let _ = release_stream1_tx.send(());

    let r1 = tokio::time::timeout(Duration::from_secs(2), req1)
        .await
        .expect("Request 1 must finish")
        .unwrap()
        .unwrap();
    assert_eq!(r1.headers().get("x-conn-id").unwrap(), "1");

    let r2 = tokio::time::timeout(Duration::from_secs(3), req2)
        .await
        .expect("Request 2 must recover cleanly after GOAWAY")
        .unwrap()
        .expect("POST after GOAWAY must succeed via ConnectionRetired recovery");
    assert_eq!(r2.version(), htrio::Version::HTTP_3);
    assert_eq!(r2.status(), StatusCode::OK);
    let transport_info = r2
        .extensions()
        .get::<htrio::http3::TransportInfo>()
        .expect("response must include TransportInfo");
    assert_eq!(
        transport_info.recovery,
        Some(htrio::http3::RecoveryReason::ConnectionRetired),
        "Request 2 must actually hit RequestNotSent on connection 1 and recover via ConnectionRetired"
    );
    assert_eq!(r2.headers().get("x-conn-id").unwrap(), "2");
    assert_eq!(r2.headers().get("x-method-echo").unwrap(), "POST");
    assert_eq!(
        r2.headers().get("x-pq-echo").unwrap(),
        "/goaway-post?keep=1"
    );
    assert_eq!(
        r2.headers().get("x-trace-echo").unwrap(),
        "trace-zero-clone-42"
    );
    assert_eq!(r2.headers().get("x-priority-echo").unwrap(), "u=2, i");
    assert_eq!(r2.text().await.unwrap(), "payload-survives-goaway");

    server_task.abort();
}
