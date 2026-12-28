# Changelog

## 0.7.3 - 2026-12-28

- Honor `NoProxy` exclusions for custom proxies on HTTP and HTTPS requests.
  ([#83])

## 0.7.2 - 2026-12-23

### Fixes

- Apply receive-window shrink debt as application data is read so QUIC flow
  control does not over-credit streams after lowering their receive window.
  ([#76])
- Refuse already-queued incoming QUIC connections after their endpoint closes.
  ([#77])
- Escape multipart `Content-Disposition` name and filename parameters to prevent
  malformed or injected fields. ([#74])
- Strip proxy-only headers when a request resolves to a local transport instead
  of an HTTP proxy. ([#75])
- Send at most one HTTP/3 GREASE frame across pooled request handles. ([#69])

### Performance

- Reduce HTTP/3 header and QPACK allocations, and bound reusable QUIC and SOCKS
  buffers. ([#69])

### Maintenance and dependencies

- Publish the changed protocol and adapter crates as `htrio-quinn-proto`
  `0.11.29`, `htrio-quinn` `0.11.22`, `htrio-h3` `0.0.13`,
  `htrio-h3-datagram` `0.0.7`, `htrio-h3-quinn` `0.0.15`, and `htrio` `0.7.2`.
- Refresh the BBR lab base images and GitHub Actions tooling. ([#60], [#71],
  [#72])

## 0.7.1 - 2026-12-17

- Skip truncated UDP control messages on Unix and Windows before reading
  their payloads. ([#66])
- Wake blocked QUIC stream openers when peer transport parameters grant
  stream credit. ([#66])

## 0.7.0 - 2026-12-14

### Features

- Add `Error::proxy_url()` to report redacted HTTP proxy URLs on proxy
  connection failures, and add `ClientBuilder::tcp_linger()` to both async and
  blocking clients. ([#61])
- Add `Connection::ping()`, `RecvStream::set_window()`, and `RttEstimator`
  re-exports in `htrio-quinn`. ([#61])

### Fixes

- Fix QUIC receive timestamping to capture fresh per-batch UDP timestamps
  instead of reusing stale instants (preventing zero RTT samples and BBRv3
  window collapse), buffer client pre-key packets, skip empty `STREAM` frames
  on zero-byte writes, set the default `AckFrequencyConfig` reordering
  threshold to `3`, and bound local CID collision retries. ([#56])
- Harden HTTP/3 framing and header parsing: return `UnexpectedEnd` on truncated
  `DATA` frames, drain buffered `DATA` under backpressure, enforce
  connection-wide ignored-frame budgets with yielding, require `SETTINGS` first
  on peer control streams, use fallible `HeaderMap` allocation, and reject
  pseudo-headers appearing after regular fields. ([#56])

### Performance

- Cache the remaining byte count in `htrio-h3`'s `BufList` so `remaining()`
  runs in O(1) instead of scanning queued chunks. ([#61])

### Maintenance and dependencies

- Migrate all seven workspace crates and the `fuzz` crate to Rust edition 2024;
  the minimum supported Rust version remains 1.89. ([#58])
- Require `hyper-util >= 0.1.22`, refresh `UPSTREAM.lock` reviewed upstream
  heads, and update the workspace lockfile from yanked `serde` `1.0.229` to
  `1.0.230`. ([#61])
- Update GitHub Actions workflow pins (`actions/checkout`, `actions/cache`,
  `taiki-e/install-action`). ([#35], [#59])
- Bump all seven workspace crates so registry consumers receive the edition
  2024 metadata, QUIC/HTTP/3 fixes, and new APIs: `htrio-quinn-udp` `0.5.18`,
  `htrio-quinn-proto` `0.11.27`, `htrio-quinn` `0.11.20`, `htrio-h3` `0.0.12`,
  `htrio-h3-datagram` `0.0.6`, `htrio-h3-quinn` `0.0.14`, and `htrio` `0.7.0`.

## 0.6.2 - 2026-12-07

- Require `serde_json >= 1.0.157` to address RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650 for consumers using the JSON feature.
- Require `pin-project-lite >= 0.2.19` and update the workspace and fuzz
  lockfiles to avoid the yanked 0.2.18 release.
- Move macOS regression validation from hosted GitHub Actions to local review.

## 0.6.1 - 2026-12-07

- Reject malformed HTTP/3 frame payloads and duplicate pseudo-headers or Host fields.
- Reject duplicate QUIC extension transport parameters.
- Initialize UDP receive address storage before passing it to the operating system.
- Update workspace package versions and dependency requirements so registry consumers
  receive these fixes.

## 0.6.0 - 2026-12-01

### Features

- Enable BBRv3 congestion control by default for HTTP/3 QUIC connections while
  retaining `CongestionControl::{Cubic, Bbr1, Bbr3}` overrides via
  `ClientBuilder::http3_congestion_control`. ([#33])
- Add injectable per-client structured logging via `htrio::logging`
  (`LogLevel`, `LogRecord`, `Logger`, `fn_logger`, `from_log`) and
  `ClientBuilder::{logger, log_fn}` on both async and blocking clients, keeping
  healthy requests silent at `INFO`/`WARN`, redacting secrets and arbitrary
  error strings into bounded static reason labels, and exposing opt-in
  `http3-log` / `http3-tracing` features. ([#43])
- Expose the opt-in `http3-apple-fast-datapath` feature (backed by
  `htrio-quinn`'s `apple-fast-datapath`) for high-throughput UDP datapaths on
  Apple platforms. ([#40])

### Fixes

- Harden HTTP/3 stability under contention and network transitions: recover
  gracefully from poisoned internal mutexes, distinguish `ConnectingWaiter`
  cancellation from connection failure and network-generation invalidation,
  bind candidate snapshots and ECH policy to their selection generation so
  network changes discard and recompute stale alternatives, and proactively
  prune idle/closed pool entries. ([#42])
- Fix `Security/audit` workflow permissions on pushes and stabilize `alt_svc`
  rotation timing tests. ([#32])

### Performance

- Implement fail-fast Happy Eyeballs candidate racing and adaptive TCP race
  delay bounded per network generation. ([#37])
- Avoid spawning upload tasks for empty HTTP/3 request bodies and streamline
  pool lookup. ([#38])
- Add a zero-copy `Bytes` send path across `htrio-quinn`, `htrio-h3`, and
  `htrio-h3-quinn` via `poll_write_chunks`. ([#39])
- Optimize BBRv3 ACK processing with O(1) in-order lookup and immediate queue
  prefix pruning. ([#41])
- Streamline the HTTP/3 request hot path: inline small reusable POST/PUT bodies
  (`<= 64 KiB`) with flow-control fallback, eliminate per-request header/URI
  pre-cloning via `SendRequest::send_request_or_return`, move
  `AltSvcCache::generation()` to a lock-free `AtomicU64`, and cache pre-parsed
  HTTPS service discovery alternatives with zero-allocation lookups. ([#44])

### Qualification and maintenance

- Add `tests/http3_stability.rs`, `tests/logging.rs`, and
  `benches/h3_request_hot_path.rs` covering waiter cancellation/invalidation,
  multi-alternative ECH recomputation, resolver-error redaction, tiny-window
  full-duplex POST fallback, and pre/post-open GOAWAY recovery. ([#42], [#43],
  [#44])
- Update the Docker BBR network lab Rust toolchain version. ([#36])

### Dependencies

- Require `htrio-quinn >= 0.11.18` (which requires
  `htrio-quinn-proto >= 0.11.25`), `htrio-h3 = 0.0.10`, and
  `htrio-h3-quinn = 0.0.12`; `htrio-h3-datagram` bumps to `0.0.4` so registry
  consumers share the same HTTP/3 protocol types.
- `htrio-quinn-udp` (`0.5.16`) and the minimum supported Rust version (1.89)
  remain unchanged.

## 0.5.1 - 2026-11-29

### Fixes

- Require `cookie >= 0.18.3` for `RUSTSEC-2026-0594`, document security reporting
  in `SECURITY.md`, and extend Dependabot coverage to the fuzz workspace. ([#20])
- Reject `STREAM` `FIN` offsets below the stream's received high-water mark with
  `FINAL_SIZE_ERROR`, and avoid double-counting connection flow-control credit on
  repeated `RESET_STREAM` frames. ([#26])
- Replace the incomplete 0-RTT frame deny-list with an exhaustive RFC 9000
  allow-list, allow `CONNECTION_CLOSE` frames in 0-RTT packets, and record the
  offending frame type on `PROTOCOL_VIOLATION`. ([#27])
- Run post-packet state transitions after processing a server's first `Initial`
  packet so an immediate `CONNECTION_CLOSE` arms the close timer and drains the
  connection. ([#28])

### Performance

- Cache the last lookup position in QUIC `SendBuffer` so sequential packetization
  avoids rescanning `unacked_segments` from the front. ([#29])
- Fast-path in-order QUIC `SendBuffer` acknowledgements when no out-of-order ACK
  range is pending, bypassing `RangeSet` bookkeeping. ([#30])

### Qualification and maintenance

- Add BBRv3 sampler and path-validation regression tests along with a portable
  Docker `netem` BBR network lab. ([#24], [#25])
- Update GitHub Actions workflow pins and development dependencies (`env_logger`,
  `criterion`). ([#21], [#22], [#23])

### Dependencies

- Require `htrio-quinn >= 0.11.17`, which requires
  `htrio-quinn-proto >= 0.11.24`, so registry consumers receive the QUIC protocol
  fixes and send-buffer optimizations.
- Update `base64` to 0.23. ([#16])
- The HTTP/3 packages (`htrio-h3` 0.0.9, `htrio-h3-datagram` 0.0.3,
  `htrio-h3-quinn` 0.0.11), `htrio-quinn-udp` (0.5.16), and the minimum supported
  Rust version (1.89) remain unchanged.

## 0.5.0 - 2026-11-23

### Features

- Add typed HTTP/3 congestion control selection through
  `CongestionControl::{Cubic, Bbr1, Bbr3}` to async and blocking clients. Preserve
  `http3_congestion_bbr()` as a BBRv3 shortcut and CUBIC as the default. ([#12])
- Expose timeout classification helpers on HTTP/3 connection and stream errors.
  ([#12])

### Qualification and maintenance

- Add deterministic shared-bottleneck congestion tests, protocol fuzz targets,
  and certificate-pinned HTTP/3 interoperability checks against Caddy. The
  BBRv3/BBRv1 result remains a known weak coexistence baseline. ([#12])
- Add dependency-ordered trusted publishing from immutable release tags,
  supply-chain checks, API compatibility checks, and weekly upstream drift
  monitoring with execution failures propagated to CI. ([#12])

### Dependencies

- Require `htrio-quinn >= 0.11.16` and `htrio-quinn-proto >= 0.11.23` for the
  updated transport source.
- Require `htrio-h3 = 0.0.9` and `htrio-h3-quinn = 0.0.11`; the adapter's
  optional DATAGRAM feature uses `htrio-h3-datagram 0.0.3` with the same H3
  protocol types.
- Update the locked `url` dependency to 2.5.9. The UDP package remains 0.5.16,
  and the minimum supported Rust version remains 1.89.

## 0.4.0 - 2026-11-18

### Features

- Add experimental BBRv3 congestion control for QUIC. The
  `http3_congestion_bbr()` client option now selects BBRv3, while CUBIC remains
  the default and callers can still select BBRv1 through a custom transport
  configuration. ([#10])
- Feed congestion controllers per-packet send, ACK, loss, ECN and cwnd-limited
  events, and allow controllers to drive pacing rate and GSO send quantum.
  ([#10])

### Fixes

- Finalize delivery-rate samples before updating the BBRv3 model, retain cwnd
  credit for reordered ACK frames, and keep loss accounting synchronized with
  bytes in flight. ([#10])
- Complete ProbeStopping after one feedback round and use byte-consistent
  ProbeBW_UP growth accounting. ([#10])

### Regression coverage

- Cover ACK-frame publication, reordered ACK credit, probe completion, timer
  loss accounting, and a 512 KiB HTTP/3 upload with BBRv3 on the bulk sender.
  ([#10])

### Dependencies

- Require `htrio-quinn >= 0.11.15`, which requires
  `htrio-quinn-proto >= 0.11.22`, so registry consumers receive BBRv3 and its
  controller integration.
- The minimum supported Rust version remains 1.89.

## 0.3.0 - 2026-11-16

### Fixes

- Apply the configured retry policy to automatic HTTP/3 421 recovery, including
  disabled retries, host scopes, classifiers, request limits and budgets.
  Rejected alternatives are still evicted when replay is refused. ([#6])
- Reject RETIRE_CONNECTION_ID sequence numbers at or beyond the next unissued
  CID with PROTOCOL_VIOLATION, including the first invalid sequence immediately
  after handshake or subsequent issuance. ([#8])

### Regression coverage

- Verify HTTP/3 priority propagation to the Quinn send scheduler and the peer's
  control stream, including queue saturation and coalescing. ([#7], [#8])
- Cover asymmetric zero-length CIDs, peer and local issuance limits, repeated
  port/IP migrations, and duplicate CID retirements. ([#7], [#8])

### Dependencies

- Require `htrio-quinn >= 0.11.14`, which requires
  `htrio-quinn-proto >= 0.11.21`, so registry consumers receive the CID fix.
- The minimum supported Rust version remains 1.89.

## 0.2.0 - 2026-11-14

### Performance

- Prune only the requested Alt-Svc origin during candidate lookup, avoiding a
  scan of the entire cache while holding its mutex. Full expiry cleanup remains
  on insertion and cache observation operations. ([#2])
- Skip HTTP/3 coalescing candidate scans and route-health locking when
  cross-origin reuse is disabled or the selected route requires ECH. Existing
  certificate and connection-isolation checks remain in place. ([#3])
- Add reproducible Alt-Svc cache and HTTP/3 connection-preparation benchmarks.
  Measurements, raw samples, and limitations are recorded in [#2] and [#3].

### Fixes

- Reject ACK Frequency delays at or above the exclusive 2^14 millisecond bound,
  clamp generated delays below that bound, and reject ACK_FREQUENCY and
  IMMEDIATE_ACK frames in 0-RTT packets. ([#1])
- Grow QUIC receive buffers when rebinding to a socket with greater GRO
  capacity, and retain the high-water capacity while previous sockets can still
  deliver aggregated datagrams. ([#1])

### Dependencies

- Require `htrio-quinn >= 0.11.13`, which requires
  `htrio-quinn-proto >= 0.11.20`, to include the transport fixes for registry
  consumers. Other local dependency packages retain their existing versions.
- The minimum supported Rust version remains 1.89.

[#1]: https://github.com/nowledge-co/htrio/pull/1
[#2]: https://github.com/nowledge-co/htrio/pull/2
[#3]: https://github.com/nowledge-co/htrio/pull/3
[#6]: https://github.com/nowledge-co/htrio/pull/6
[#7]: https://github.com/nowledge-co/htrio/pull/7
[#8]: https://github.com/nowledge-co/htrio/pull/8
[#10]: https://github.com/nowledge-co/htrio/pull/10
[#12]: https://github.com/nowledge-co/htrio/pull/12
[#16]: https://github.com/nowledge-co/htrio/pull/16
[#20]: https://github.com/nowledge-co/htrio/pull/20
[#21]: https://github.com/nowledge-co/htrio/pull/21
[#22]: https://github.com/nowledge-co/htrio/pull/22
[#23]: https://github.com/nowledge-co/htrio/pull/23
[#24]: https://github.com/nowledge-co/htrio/pull/24
[#25]: https://github.com/nowledge-co/htrio/pull/25
[#26]: https://github.com/nowledge-co/htrio/pull/26
[#27]: https://github.com/nowledge-co/htrio/pull/27
[#28]: https://github.com/nowledge-co/htrio/pull/28
[#29]: https://github.com/nowledge-co/htrio/pull/29
[#30]: https://github.com/nowledge-co/htrio/pull/30
[#32]: https://github.com/nowledge-co/htrio/pull/32
[#33]: https://github.com/nowledge-co/htrio/pull/33
[#35]: https://github.com/nowledge-co/htrio/pull/35
[#36]: https://github.com/nowledge-co/htrio/pull/36
[#37]: https://github.com/nowledge-co/htrio/pull/37
[#38]: https://github.com/nowledge-co/htrio/pull/38
[#39]: https://github.com/nowledge-co/htrio/pull/39
[#40]: https://github.com/nowledge-co/htrio/pull/40
[#41]: https://github.com/nowledge-co/htrio/pull/41
[#42]: https://github.com/nowledge-co/htrio/pull/42
[#43]: https://github.com/nowledge-co/htrio/pull/43
[#44]: https://github.com/nowledge-co/htrio/pull/44
[#56]: https://github.com/nowledge-co/htrio/pull/56
[#58]: https://github.com/nowledge-co/htrio/pull/58
[#59]: https://github.com/nowledge-co/htrio/pull/59
[#61]: https://github.com/nowledge-co/htrio/pull/61
[#66]: https://github.com/nowledge-co/htrio/pull/66
[#69]: https://github.com/nowledge-co/htrio/pull/69
[#71]: https://github.com/nowledge-co/htrio/pull/71
[#72]: https://github.com/nowledge-co/htrio/pull/72
[#74]: https://github.com/nowledge-co/htrio/pull/74
[#75]: https://github.com/nowledge-co/htrio/pull/75
[#76]: https://github.com/nowledge-co/htrio/pull/76
[#77]: https://github.com/nowledge-co/htrio/pull/77
[#83]: https://github.com/nowledge-co/htrio/pull/83

## 0.1.0 - 2026-11-11

- Publish the native HTTP/1, HTTP/2, and HTTP/3 client and its six local protocol
  and transport dependencies on crates.io.
