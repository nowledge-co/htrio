#![cfg(feature = "http3")]
#![cfg(not(target_arch = "wasm32"))]

mod support;

use http::header::CONTENT_LENGTH;
use support::server;

fn assert_send_sync<T: Send + Sync>(_: &T) {}

#[tokio::test]
async fn http3_request_full() {
    use http_body_util::BodyExt;

    let server = server::Http3::new().build(move |req| async move {
        assert_eq!(req.headers()[CONTENT_LENGTH], "5");
        let reqb = req.collect().await.unwrap().to_bytes();
        assert_eq!(reqb, "hello");
        http::Response::default()
    });

    let url = format!("https://{}/content-length", server.addr());
    let res_fut = htrio::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder")
        .post(url)
        .version(http::Version::HTTP_3)
        .body("hello")
        .send();

    assert_send_sync(&res_fut);
    let res = res_fut.await.expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), htrio::StatusCode::OK);
}

async fn find_free_tcp_addr() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    listener.local_addr().unwrap()
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_test_failed_connection() {
    let addr = find_free_tcp_addr().await;
    let port = addr.port();

    let url = format!("https://[::1]:{port}/");
    let client = htrio::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .http3_max_idle_timeout(std::time::Duration::from_millis(20))
        .build()
        .expect("client builder");

    let err = client
        .get(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();

    let err = support::error::source_chain(&err)
        .find_map(|error| error.downcast_ref::<quinn::ConnectionError>())
        .expect("QUIC timeout must remain visible in the source chain");
    assert_eq!(*err, quinn::ConnectionError::TimedOut);

    let err = client
        .get(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();

    let err = support::error::source_chain(&err)
        .find_map(|error| error.downcast_ref::<quinn::ConnectionError>())
        .expect("QUIC timeout must remain visible in the source chain");
    assert_eq!(*err, quinn::ConnectionError::TimedOut);

    let server = server::Http3::new()
        .with_addr(addr)
        .build(|_| async { http::Response::default() });

    let res = client
        .post(&url)
        .version(http::Version::HTTP_3)
        .body("hello")
        .send()
        .await
        .expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), htrio::StatusCode::OK);
    drop(server);
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_test_concurrent_request() {
    let server = server::Http3::new().build(|req| async move {
        let mut res = http::Response::default();
        *res.body_mut() = htrio::Body::from(format!("hello {}", req.uri().path()));
        res
    });
    let addr = server.addr();

    let client = htrio::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .http3_max_idle_timeout(std::time::Duration::from_millis(20))
        .build()
        .expect("client builder");

    let mut tasks = vec![];
    for i in 0..10 {
        let client = client.clone();
        tasks.push(async move {
            let url = format!("https://{}/{}", addr, i);

            client
                .post(&url)
                .version(http::Version::HTTP_3)
                .send()
                .await
                .expect("request")
        });
    }

    let handlers = tasks.into_iter().map(tokio::spawn).collect::<Vec<_>>();

    for (i, handler) in handlers.into_iter().enumerate() {
        let result = handler.await.unwrap();

        assert_eq!(result.version(), http::Version::HTTP_3);
        assert_eq!(result.status(), htrio::StatusCode::OK);

        let body = result.text().await.unwrap();
        assert_eq!(body, format!("hello /{}", i));
    }

    drop(server);
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_test_h3_stop_sending_before_response_no_error() {
    // Order of payloads:
    // 1. Server: Response headers
    // 2. Server: STOP_SENDING
    // 3. Server: Response body chunk, ensures following happens after STOP_SENDING
    // 4. Client: Request close
    // 5. Server: Response body chunk and close

    let (response_tx, response_rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
    let response_rx = std::sync::Arc::new(std::sync::Mutex::new(Some(response_rx)));
    let server_response_rx = response_rx.clone();

    let server = server::Http3::new().build_with_stop_sending_before_response(
        move |_| {
            let server_response_rx = server_response_rx.clone();
            async move {
                let response_rx = server_response_rx.lock().unwrap().take().unwrap();
                let response_stream =
                    futures_util::stream::unfold(response_rx, |mut rx| async move {
                        rx.recv().await.map(|chunk| {
                            (
                                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk)),
                                rx,
                            )
                        })
                    });
                let response_body =
                    htrio::Body::wrap(http_body_util::StreamBody::new(response_stream));
                http::Response::new(response_body)
            }
        },
        h3::error::Code::H3_NO_ERROR,
    );

    let (request_tx, request_rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
    let request_stream = futures_util::stream::unfold(request_rx, |mut rx| async move {
        rx.recv().await.map(|chunk| {
            (
                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk)),
                rx,
            )
        })
    });
    let request_body = htrio::Body::wrap(http_body_util::StreamBody::new(request_stream));

    let url = format!("https://{}/", server.addr());
    let client = htrio::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder");

    let mut res = client
        .post(&url)
        .version(http::Version::HTTP_3)
        .body(request_body)
        .send()
        .await
        .expect("response");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), htrio::StatusCode::OK);

    response_tx
        .send(bytes::Bytes::from_static(b"first"))
        .unwrap();
    let first = res
        .chunk()
        .await
        .ok()
        .flatten()
        .expect("missing first response chunk");
    assert_eq!(first, bytes::Bytes::from_static(b"first"));

    drop(request_tx);

    response_tx
        .send(bytes::Bytes::from_static(b"second"))
        .unwrap();
    drop(response_tx);

    let second = res
        .chunk()
        .await
        .ok()
        .flatten()
        .expect("missing second response chunk");
    assert_eq!(second, bytes::Bytes::from_static(b"second"));
    assert!(res.chunk().await.expect("read response eof").is_none());
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_test_h3_stop_sending_before_response_no_error_request_body() {
    // Order of payloads:
    // 1. Server: Response headers
    // 2. Server: STOP_SENDING
    // 3. Server: Response body chunk, ensures following happens after STOP_SENDING
    // 4. Client: Request body chunk and close
    // 5. Server: Response body chunk and close

    let (response_tx, response_rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
    let response_rx = std::sync::Arc::new(std::sync::Mutex::new(Some(response_rx)));
    let server_response_rx = response_rx.clone();

    let server = server::Http3::new().build_with_stop_sending_before_response(
        move |_| {
            let server_response_rx = server_response_rx.clone();
            async move {
                let response_rx = server_response_rx.lock().unwrap().take().unwrap();
                let response_stream =
                    futures_util::stream::unfold(response_rx, |mut rx| async move {
                        rx.recv().await.map(|chunk| {
                            (
                                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk)),
                                rx,
                            )
                        })
                    });
                let response_body =
                    htrio::Body::wrap(http_body_util::StreamBody::new(response_stream));
                http::Response::new(response_body)
            }
        },
        h3::error::Code::H3_NO_ERROR,
    );

    let (request_tx, request_rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
    let request_stream = futures_util::stream::unfold(request_rx, |mut rx| async move {
        rx.recv().await.map(|chunk| {
            (
                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk)),
                rx,
            )
        })
    });
    let request_body = htrio::Body::wrap(http_body_util::StreamBody::new(request_stream));

    let url = format!("https://{}/", server.addr());
    let client = htrio::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder");

    let mut res = client
        .post(&url)
        .version(http::Version::HTTP_3)
        .body(request_body)
        .send()
        .await
        .expect("response");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), htrio::StatusCode::OK);

    response_tx
        .send(bytes::Bytes::from_static(b"first"))
        .unwrap();
    let first = res
        .chunk()
        .await
        .ok()
        .flatten()
        .expect("missing first response chunk");
    assert_eq!(first, bytes::Bytes::from_static(b"first"));

    tokio::time::timeout(std::time::Duration::from_secs(2), request_tx.closed())
        .await
        .unwrap();
    assert!(
        request_tx
            .send(bytes::Bytes::from_static(b"late request chunk"))
            .is_err()
    );
    drop(request_tx);

    response_tx
        .send(bytes::Bytes::from_static(b"second"))
        .unwrap();
    drop(response_tx);

    let second = res
        .chunk()
        .await
        .ok()
        .flatten()
        .expect("missing second response chunk");
    assert_eq!(second, bytes::Bytes::from_static(b"second"));
    assert!(res.chunk().await.expect("read response eof").is_none());
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_test_h3_stop_sending_before_response_internal_error() {
    // Order of payloads:
    // 1. Server: Response headers
    // 2. Server: STOP_SENDING with error
    // 3. Server: Response body chunk, ensures following happens after STOP_SENDING
    // 4. Client: Request close - returns error

    let (response_tx, response_rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
    let response_rx = std::sync::Arc::new(std::sync::Mutex::new(Some(response_rx)));
    let server_response_rx = response_rx.clone();

    let server = server::Http3::new().build_with_stop_sending_before_response(
        move |_| {
            let server_response_rx = server_response_rx.clone();
            async move {
                let response_rx = server_response_rx.lock().unwrap().take().unwrap();
                let response_stream =
                    futures_util::stream::unfold(response_rx, |mut rx| async move {
                        rx.recv().await.map(|chunk| {
                            (
                                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk)),
                                rx,
                            )
                        })
                    });
                let response_body =
                    htrio::Body::wrap(http_body_util::StreamBody::new(response_stream));
                http::Response::new(response_body)
            }
        },
        h3::error::Code::H3_INTERNAL_ERROR,
    );

    let (request_tx, request_rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
    let request_stream = futures_util::stream::unfold(request_rx, |mut rx| async move {
        rx.recv().await.map(|chunk| {
            (
                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk)),
                rx,
            )
        })
    });
    let request_body = htrio::Body::wrap(http_body_util::StreamBody::new(request_stream));

    let url = format!("https://{}/", server.addr());
    let client = htrio::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder");

    let result = client
        .post(&url)
        .version(http::Version::HTTP_3)
        .body(request_body)
        .send()
        .await;
    let error = match result {
        Err(error) => error,
        Ok(mut response) => response.chunk().await.unwrap_err(),
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), request_tx.closed())
        .await
        .unwrap();
    drop(request_tx);
    // The stop is observed even when the source has never produced a frame.
    let _ = response_tx.send(bytes::Bytes::from_static(b"finish"));
    drop(response_tx);
    let source = support::error::source_chain(&error)
        .find_map(|source| source.downcast_ref::<h3::error::StreamError>())
        .expect("typed HTTP/3 stop error");
    assert!(matches!(
        source,
        h3::error::StreamError::RemoteTerminate {
            code: h3::error::Code::H3_INTERNAL_ERROR,
            ..
        }
    ));
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_test_reconnection() {
    use h3::error::StreamError;

    let server = server::Http3::new().build(|_| async { http::Response::default() });
    let addr = server.addr();

    let url = format!("https://{}/", addr);
    let client = htrio::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .http3_max_idle_timeout(std::time::Duration::from_millis(20))
        .build()
        .expect("client builder");

    let res = client
        .post(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), htrio::StatusCode::OK);
    drop(server);

    let err = client
        .get(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();

    let err = support::error::source_chain(&err)
        .find_map(|error| error.downcast_ref::<StreamError>())
        .expect("stream failure must remain visible in the source chain");

    assert!(err.is_timeout());

    let server = server::Http3::new()
        .with_addr(addr)
        .build(|_| async { http::Response::default() });

    let res = client
        .post(&url)
        .version(http::Version::HTTP_3)
        .body("hello")
        .send()
        .await
        .expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), htrio::StatusCode::OK);
    drop(server);
}

#[cfg(all(feature = "http3", feature = "stream"))]
#[tokio::test]
async fn http3_request_stream() {
    use http_body_util::BodyExt;

    let server = server::Http3::new().build(move |req| async move {
        let reqb = req.collect().await.unwrap().to_bytes();
        assert_eq!(reqb, "hello world");
        http::Response::default()
    });

    let url = format!("https://{}", server.addr());
    let body = htrio::Body::wrap_stream(futures_util::stream::iter(vec![
        Ok::<_, std::convert::Infallible>("hello"),
        Ok::<_, std::convert::Infallible>(" "),
        Ok::<_, std::convert::Infallible>("world"),
    ]));

    let res = htrio::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder")
        .post(url)
        .version(http::Version::HTTP_3)
        .body(body)
        .send()
        .await
        .expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), htrio::StatusCode::OK);
}

#[cfg(all(feature = "http3", feature = "stream"))]
#[tokio::test]
async fn http3_request_stream_error() {
    use http_body_util::BodyExt;

    let server = server::Http3::new().build(move |req| async move {
        // HTTP/3 response can start and finish before the entire request body has been received.
        // To avoid prematurely terminating the session, collect full request body before responding.
        let _ = req.collect().await;

        http::Response::default()
    });

    let url = format!("https://{}", server.addr());
    let body = htrio::Body::wrap_stream(futures_util::stream::iter(vec![
        Ok::<_, std::io::Error>("first chunk"),
        Err::<_, std::io::Error>(std::io::Error::other("oh no!")),
    ]));

    let res = htrio::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder")
        .post(url)
        .version(http::Version::HTTP_3)
        .body(body)
        .send()
        .await;

    let err = res.unwrap_err();
    assert!(err.is_request());
    let err = support::error::source_chain(&err)
        .find_map(|error| {
            error
                .downcast_ref::<htrio::Error>()
                .filter(|error| error.is_body())
        })
        .expect("upload failure must remain visible in the source chain");
    assert!(err.is_body());
}

#[cfg(feature = "http3")]
fn make_tiny_window_h3_server(stream_window: u32) -> (quinn::Endpoint, std::net::SocketAddr) {
    use quinn::crypto::rustls::QuicServerConfig;
    use std::sync::Arc;

    let cert = std::fs::read("tests/support/server.cert").unwrap().into();
    let key = std::fs::read("tests/support/server.key")
        .unwrap()
        .try_into()
        .unwrap();
    let mut tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    tls_config.alpn_protocols = vec![b"h3".into()];

    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(quinn::VarInt::from_u32(stream_window));

    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_config).unwrap()));
    server_config.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    (endpoint, addr)
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_empty_body_receives_early_response_when_grease_finish_is_flow_controlled() {
    // Give just enough stream window for the request HEADERS frame (~56 bytes)
    // while leaving fewer than 8 bytes for the default GREASE frame sent by `finish()`.
    let (endpoint, addr) = make_tiny_window_h3_server(64);
    let server_task = tokio::spawn(async move {
        let incoming = endpoint.accept().await.expect("incoming quic conn");
        let conn = incoming.await.expect("quic handshake");

        // Send minimal HTTP/3 server control stream (type 0x00, empty SETTINGS frame 0x04 0x00).
        let mut ctrl = conn.open_uni().await.expect("open control stream");
        ctrl.write_all(&[0x00, 0x04, 0x00])
            .await
            .expect("write server settings");

        // Accept the request stream without reading from `recv` (so Quinn never grants
        // additional MAX_STREAM_DATA credit) and without sending STOP_SENDING.
        let (mut send, _recv) = conn.accept_bi().await.expect("accept request stream");

        // Wait deterministically until the client's GREASE frame in `finish()` blocks on flow control.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while conn.stats().frame_rx.stream_data_blocked == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("client finish() should block on GREASE frame with zero remaining credit");

        // Send an early final 200 OK response + body without granting upload credit.
        // HEADERS frame (0x01, len 3): QPACK prefix (0x00, 0x00), static :status=200 (0xd9).
        // DATA frame (0x00, len 8): "early ok".
        send.write_all(&[0x01, 0x03, 0x00, 0x00, 0xd9])
            .await
            .expect("write response headers");
        send.write_all(b"\x00\x08early ok")
            .await
            .expect("write response data");
        send.finish().expect("finish response stream");

        // Keep control stream and connection alive briefly until client finishes reading.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), conn.closed()).await;
        drop(ctrl);
    });

    let url = format!("https://{addr}/");
    let client = htrio::Client::builder()
        .http3_prior_knowledge()
        .http3_send_grease(true)
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder");

    // Pad headers so the HEADERS frame fits within 64 bytes while leaving < 8 bytes for GREASE.
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client
            .get(&url)
            .version(http::Version::HTTP_3)
            .header("x-pad", "a".repeat(26))
            .send(),
    )
    .await
    .expect("empty-body request must not deadlock waiting on GREASE finish")
    .expect("early response should succeed");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), htrio::StatusCode::OK);
    let body = tokio::time::timeout(std::time::Duration::from_secs(2), res.text())
        .await
        .expect("reading early response body should not stall")
        .expect("response body");
    assert_eq!(body, "early ok");

    drop(client);
    let _ = server_task.await;
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_empty_body_cancellation_while_grease_finish_is_blocked_resets_stream() {
    let (endpoint, addr) = make_tiny_window_h3_server(64);
    let (blocked_tx, blocked_rx) = tokio::sync::oneshot::channel();

    let server_task = tokio::spawn(async move {
        let incoming = endpoint.accept().await.expect("incoming quic conn");
        let conn = incoming.await.expect("quic handshake");

        let mut ctrl = conn.open_uni().await.expect("open control stream");
        ctrl.write_all(&[0x00, 0x04, 0x00])
            .await
            .expect("write server settings");

        let (_send, mut recv) = conn.accept_bi().await.expect("accept request stream");

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while conn.stats().frame_rx.stream_data_blocked == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("client finish() should block on GREASE frame");

        let _ = blocked_tx.send(());

        // Once the client drops its request future, SendGuard must reset the stream with
        // H3_REQUEST_CANCELLED (0x10c).
        let err = tokio::time::timeout(std::time::Duration::from_secs(2), recv.read_to_end(1024))
            .await
            .expect("stream reset should arrive promptly")
            .expect_err("cancelled unfinished request stream should be reset");
        assert_eq!(
            err,
            quinn::ReadToEndError::Read(quinn::ReadError::Reset(
                h3::error::Code::H3_REQUEST_CANCELLED
                    .value()
                    .try_into()
                    .unwrap()
            ))
        );
        drop(ctrl);
    });

    let url = format!("https://{addr}/");
    let client = htrio::Client::builder()
        .http3_prior_knowledge()
        .http3_send_grease(true)
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder");

    let req_fut = client
        .get(&url)
        .version(http::Version::HTTP_3)
        .header("x-pad", "a".repeat(26))
        .send();

    tokio::select! {
        res = req_fut => panic!("request unexpectedly completed before cancellation: {res:?}"),
        _ = blocked_rx => {
            // Dropping `req_fut` here cancels the request while `finish()` is still pending.
        }
    }

    server_task.await.expect("server verified stream reset");
}
