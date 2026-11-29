# Changelog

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

## 0.1.0 - 2026-11-11

- Publish the native HTTP/1, HTTP/2, and HTTP/3 client and its six local protocol
  and transport dependencies on crates.io.
