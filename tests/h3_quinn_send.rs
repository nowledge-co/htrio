#![cfg(feature = "http3")]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};

fn make_cert_pair() -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = identity.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
        identity.signing_key.serialize_der(),
    ));
    (cert, key)
}

async fn make_tiny_window_pair(
    stream_window: u32,
    conn_window: u32,
) -> (
    quinn::Connection,
    quinn::Connection,
    quinn::Endpoint,
    quinn::Endpoint,
) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let (cert, key) = make_cert_pair();

    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];

    let mut server_transport = quinn::TransportConfig::default();
    server_transport.stream_receive_window(quinn::VarInt::from_u32(stream_window));
    server_transport.receive_window(quinn::VarInt::from_u32(conn_window));

    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap()));
    server_config.transport_config(Arc::new(server_transport));

    let server_ep = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];

    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap()));
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_ep.set_default_client_config(client_config);

    let (client_conn, server_conn) = tokio::join!(
        async {
            client_ep
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap()
        },
        async { server_ep.accept().await.unwrap().await.unwrap() }
    );

    (client_conn, server_conn, client_ep, server_ep)
}

async fn run_backpressure_case(stream_window: u32, conn_window: u32, frame_sizes: &[usize]) {
    let (client_conn, server_conn, _client_ep, _server_ep) =
        make_tiny_window_pair(stream_window, conn_window).await;

    let mut expected = Vec::new();
    let frames: Vec<Bytes> = frame_sizes
        .iter()
        .enumerate()
        .map(|(frame_idx, &len)| {
            let data: Vec<u8> = (0..len)
                .map(|i| ((i.wrapping_mul(31)).wrapping_add(frame_idx.wrapping_mul(17))) as u8)
                .collect();
            expected.extend_from_slice(&data);
            Bytes::from(data)
        })
        .collect();

    let (blocked_tx, blocked_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let server_conn_stats = server_conn.clone();

    let server_task = tokio::spawn(async move {
        let mut h3_server: h3::server::Connection<_, Bytes> =
            h3::server::Connection::new(h3_quinn::Connection::new(server_conn))
                .await
                .unwrap();

        // Wait until the client has actually stalled on flow control before accepting/draining,
        // proving `poll_ready` hit `Poll::Pending` and woke up when credit was released.
        tokio::time::timeout(Duration::from_secs(3), async {
            while server_conn_stats.stats().frame_rx.stream_data_blocked == 0
                && server_conn_stats.stats().frame_rx.data_blocked == 0
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("client SendStream must hit flow-control backpressure");
        let _ = blocked_tx.send(());

        let resolver = h3_server.accept().await.unwrap().unwrap();
        let (_req, mut stream) = resolver.resolve_request().await.unwrap();

        let mut received = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                received.extend_from_slice(slice);
                let len = slice.len();
                chunk.advance(len);
            }
        }

        stream
            .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
            .await
            .unwrap();
        stream.finish().await.unwrap();
        let _ = done_rx.await;
        drop(h3_server);
        received
    });

    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(client_conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = Request::builder()
        .method("POST")
        .uri("https://localhost/backpressure")
        .body(())
        .unwrap();
    let send_task = tokio::spawn(async move {
        let stream = send_request.send_request(req).await.unwrap();
        let (mut send, mut recv) = stream.split();
        for chunk in frames {
            send.send_data(chunk).await.unwrap();
        }
        send.finish().await.unwrap();
        let resp = recv.recv_response().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = done_tx.send(());
    });

    tokio::time::timeout(Duration::from_secs(3), blocked_rx)
        .await
        .expect("expected flow-control backpressure to trigger")
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), send_task)
        .await
        .expect("send_task must complete once credit is released")
        .unwrap();

    let received = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server_task must complete")
        .unwrap();
    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);

    driver_task.abort();
}

/// 2-byte stream window (smaller than a 3-byte DATA frame header) + 16-byte connection window:
/// forces partial header writes (`written.chunks == 0`), `Poll::Pending`, and wakeups across
/// multiple frames, verifying exact byte-for-byte delivery.
#[tokio::test]
async fn h3_quinn_send_stream_handles_partial_header_and_backpressure_exact_bytes() {
    run_backpressure_case(2, 16, &[1, 3, 7, 64, 257, 1024]).await;
}

/// 5-byte stream window (larger than 2-3 byte DATA frame header, smaller than header + payload):
/// forces `written.chunks == 1` with `pending_len == 2` (`pending_chunks.swap(0, 1)`), partial
/// payload writes, `Poll::Pending`, and exact byte-for-byte reassembly across multiple frames.
#[tokio::test]
async fn h3_quinn_send_stream_handles_header_complete_partial_payload_swap_exact_bytes() {
    run_backpressure_case(5, 64, &[10, 64, 128, 513, 2048]).await;
}

/// Multi-chunk payload (`Chain<Bytes, Bytes>`) on top of the frame header (3 chunks total in a
/// single `WriteBuf`), exercising multiple `[Bytes; 2]` refill iterations in `poll_ready` under a
/// 5-byte stream window.
#[tokio::test]
async fn h3_quinn_send_stream_handles_multi_chunk_buf_under_backpressure() {
    let (client_conn, server_conn, _client_ep, _server_ep) = make_tiny_window_pair(5, 64).await;

    let part_a = Bytes::from((0..150).map(|i| (i * 7 + 3) as u8).collect::<Vec<_>>());
    let part_b = Bytes::from((0..210).map(|i| (i * 13 + 5) as u8).collect::<Vec<_>>());
    let mut expected = Vec::with_capacity(part_a.len() + part_b.len());
    expected.extend_from_slice(&part_a);
    expected.extend_from_slice(&part_b);

    let (blocked_tx, blocked_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let server_conn_stats = server_conn.clone();

    let server_task = tokio::spawn(async move {
        let mut h3_server: h3::server::Connection<_, Bytes> =
            h3::server::Connection::new(h3_quinn::Connection::new(server_conn))
                .await
                .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while server_conn_stats.stats().frame_rx.stream_data_blocked == 0
                && server_conn_stats.stats().frame_rx.data_blocked == 0
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("multi-chunk SendStream must hit flow-control backpressure");
        let _ = blocked_tx.send(());

        let resolver = h3_server.accept().await.unwrap().unwrap();
        let (_req, mut stream) = resolver.resolve_request().await.unwrap();
        let mut received = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                received.extend_from_slice(slice);
                let len = slice.len();
                chunk.advance(len);
            }
        }
        stream
            .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
            .await
            .unwrap();
        stream.finish().await.unwrap();
        let _ = done_rx.await;
        drop(h3_server);
        received
    });

    type ChainBuf = bytes::buf::Chain<Bytes, Bytes>;
    let (mut driver, mut send_request) = h3::client::builder()
        .build::<_, _, ChainBuf>(h3_quinn::Connection::new(client_conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = Request::builder()
        .method("POST")
        .uri("https://localhost/chain")
        .body(())
        .unwrap();
    let send_task = tokio::spawn(async move {
        let stream = send_request.send_request(req).await.unwrap();
        let (mut send, mut recv) = stream.split();
        send.send_data(part_a.chain(part_b)).await.unwrap();
        send.finish().await.unwrap();
        let resp = recv.recv_response().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = done_tx.send(());
    });

    tokio::time::timeout(Duration::from_secs(3), blocked_rx)
        .await
        .expect("expected backpressure")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), send_task)
        .await
        .expect("send_task must complete")
        .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server_task must complete")
        .unwrap();
    assert_eq!(received, expected);

    driver_task.abort();
}
