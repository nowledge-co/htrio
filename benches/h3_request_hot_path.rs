//! Measure HTTP/3 pooled POST, cached HTTPS service discovery, and concurrent
//! AltSvcCache generation reads.

#[path = "../tests/support/local_tls.rs"]
mod local_tls;

#[allow(dead_code)]
#[path = "../src/alt_svc.rs"]
mod alt_svc;

use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use alt_svc::AltSvcCache;
use htrio::dns::{Addrs, Name, Resolve, Resolving, ServiceEndpoint, ServiceResolving};
use htrio::{Client, Url};
use local_tls::LocalServer;

struct DiscoveryResolver {
    address: SocketAddr,
    with_service: bool,
}

impl Resolve for DiscoveryResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        let addresses: Addrs = Box::new(std::iter::once(self.address));
        Box::pin(std::future::ready(Ok(addresses)))
    }

    fn resolve_service(&self, _name: Name, _port: u16) -> ServiceResolving {
        if !self.with_service {
            return Box::pin(std::future::ready(Ok(Vec::new())));
        }
        let mut endpoint = ServiceEndpoint::http3("origin0.bench.invalid", self.address.port());
        endpoint.ttl = Duration::from_secs(300);
        endpoint.addresses = vec![self.address];
        Box::pin(std::future::ready(Ok(vec![endpoint])))
    }
}

fn build_json_payload(len: usize) -> bytes::Bytes {
    let mut buf = String::with_capacity(len);
    buf.push_str(r#"{"op":"sync","payload":""#);
    while buf.len() + 2 < len {
        buf.push('a');
    }
    buf.push_str("\"}");
    bytes::Bytes::from(buf)
}

async fn run_post_case(
    server: &LocalServer,
    case: &'static str,
    body_len: usize,
    iterations: usize,
    samples: usize,
) {
    let resolver = Arc::new(DiscoveryResolver {
        address: server.quic_addr,
        with_service: true,
    });
    let client = server
        .client_builder()
        .pool_idle_timeout(None)
        .dns_resolver(resolver)
        .build()
        .unwrap();
    let url = format!(
        "https://origin0.bench.invalid:{}/api/v1/sync",
        server.quic_addr.port()
    );
    let payload = build_json_payload(body_len);

    // Warm up connection pool and discovery cache.
    for _ in 0..32 {
        let resp = send_post(&client, &url, payload.clone()).await;
        assert_eq!(resp.version(), htrio::Version::HTTP_3);
        let _ = resp.bytes().await.unwrap();
    }

    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let started = Instant::now();
        for _ in 0..iterations {
            let resp = send_post(&client, &url, payload.clone()).await;
            black_box(resp.bytes().await.unwrap());
        }
        times.push(started.elapsed().as_secs_f64() * 1e6 / iterations as f64);
    }
    times.sort_by(f64::total_cmp);
    println!(
        "{{\"case\":\"{}\",\"body_bytes\":{},\"iterations\":{},\"samples\":{},\"median_us_per_req\":{:.2},\"us_per_req_samples\":{:?}}}",
        case,
        payload.len(),
        iterations,
        samples,
        times[samples / 2],
        times
    );
}

async fn send_post(client: &Client, url: &str, payload: bytes::Bytes) -> htrio::Response {
    client
        .post(url)
        .header("content-type", "application/json")
        .header("x-request-id", "req-bench-0001")
        .header("x-client-name", "htrio-bench")
        .header("x-client-version", "0.6.0")
        .header(
            "x-trace-parent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .header("accept", "application/json")
        .body(payload)
        .send()
        .await
        .unwrap()
}

async fn run_discover_hit_case(server: &LocalServer, iterations: usize, samples: usize) {
    let resolver = Arc::new(DiscoveryResolver {
        address: server.quic_addr,
        with_service: true,
    });
    let client = server
        .client_builder()
        .pool_idle_timeout(None)
        .dns_resolver(resolver)
        .build()
        .unwrap();
    let origin = Url::parse(&format!(
        "https://origin0.bench.invalid:{}/",
        server.quic_addr.port()
    ))
    .unwrap();
    client.preconnect(origin.clone()).await.unwrap();
    assert_eq!(client.http3_pool_stats().available, 1);

    for _ in 0..1_000 {
        client.preconnect(origin.clone()).await.unwrap();
    }
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let started = Instant::now();
        for _ in 0..iterations {
            let res = black_box(client.preconnect(black_box(origin.clone())).await);
            assert!(res.is_ok());
        }
        times.push(started.elapsed().as_secs_f64() * 1e9 / iterations as f64);
    }
    times.sort_by(f64::total_cmp);
    println!(
        "{{\"case\":\"discover_service_hit\",\"iterations\":{},\"samples\":{},\"median_ns_per_prepare\":{:.2},\"ns_per_prepare_samples\":{:?}}}",
        iterations,
        samples,
        times[samples / 2],
        times
    );
}

fn run_generation_latency_1t(iterations: usize, samples: usize) {
    let cache = AltSvcCache::new();
    let mut ns_per_read = Vec::with_capacity(samples);
    for _ in 0..samples {
        let started = Instant::now();
        let mut acc = 0u64;
        for _ in 0..iterations {
            acc = acc.wrapping_add(black_box(cache.generation()));
        }
        black_box(acc);
        ns_per_read.push(started.elapsed().as_secs_f64() * 1e9 / iterations as f64);
    }
    ns_per_read.sort_by(f64::total_cmp);
    println!(
        "{{\"case\":\"generation_1t_latency\",\"threads\":1,\"iterations\":{},\"samples\":{},\"median_ns_per_read\":{:.2},\"ns_per_read_samples\":{:?}}}",
        iterations,
        samples,
        ns_per_read[samples / 2],
        ns_per_read
    );
}

fn run_generation_throughput(threads: usize, iterations: usize, samples: usize) {
    let cache = AltSvcCache::new();
    let mut mops_per_sec = Vec::with_capacity(samples);
    for _ in 0..samples {
        let elapsed = std::thread::scope(|scope| {
            let ready = Arc::new(Barrier::new(threads + 1));
            let start = Arc::new(Barrier::new(threads + 1));
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    let cache = cache.clone();
                    let ready = Arc::clone(&ready);
                    let start = Arc::clone(&start);
                    scope.spawn(move || {
                        ready.wait();
                        start.wait();
                        let mut acc = 0u64;
                        for _ in 0..iterations {
                            acc = acc.wrapping_add(black_box(cache.generation()));
                        }
                        black_box(acc);
                    })
                })
                .collect();
            ready.wait();
            let started = Instant::now();
            start.wait();
            for worker in workers {
                worker.join().unwrap();
            }
            started.elapsed()
        });
        mops_per_sec.push((iterations * threads) as f64 / elapsed.as_secs_f64() / 1e6);
    }
    mops_per_sec.sort_by(f64::total_cmp);
    println!(
        "{{\"case\":\"generation_{}t_throughput\",\"threads\":{},\"iterations_per_thread\":{},\"samples\":{},\"median_mops_per_sec\":{:.2},\"mops_per_sec_samples\":{:?}}}",
        threads,
        threads,
        iterations,
        samples,
        mops_per_sec[samples / 2],
        mops_per_sec
    );
}

fn main() {
    let mut post_iterations = 1_000usize;
    let mut discover_iterations = 20_000usize;
    let mut gen_iterations = 200_000usize;
    let mut samples = 7usize;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--post-iterations" => post_iterations = args.next().unwrap().parse().unwrap(),
            "--discover-iterations" => discover_iterations = args.next().unwrap().parse().unwrap(),
            "--gen-iterations" => gen_iterations = args.next().unwrap().parse().unwrap(),
            "--samples" => samples = args.next().unwrap().parse().unwrap(),
            "--bench" => {}
            _ => panic!("unknown argument: {arg}"),
        }
    }

    run_generation_latency_1t(gen_iterations, samples);
    run_generation_throughput(4, gen_iterations, samples);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let server =
            LocalServer::with_names(&["origin0.bench.invalid"], |_, _| http::Response::default())
                .await;
        run_discover_hit_case(&server, discover_iterations, samples).await;
        run_post_case(
            &server,
            "post_json_512b_pooled",
            512,
            post_iterations,
            samples,
        )
        .await;
        run_post_case(
            &server,
            "post_json_4k_pooled",
            4096,
            post_iterations,
            samples,
        )
        .await;
    });
}
