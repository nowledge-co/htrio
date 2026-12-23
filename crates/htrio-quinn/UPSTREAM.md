# Upstream provenance

Derived from quinn-rs/quinn, package `quinn` version `0.11.12`.
The upstream MIT and Apache-2.0 licenses are preserved.

```json
{
  "git": {
    "sha1": "eaec0db4bcb698f76df736d89938743c88a2ad5f"
  },
  "path_in_vcs": "quinn"
}
```

## Local maintenance

The package is named `htrio-quinn`; its Rust library name is unchanged.
Sibling path dependencies keep protocol and UDP types consistent for downstream
Git/path consumers. Changes are maintained and pushed with htrio.

- Expose connection handshake state and stream priority updates for HTTP/3
  early-data policy and request reprioritization.
- Grow receive buffers when rebinding to a socket with a larger GRO capacity,
  retaining the largest allocation across rebinds so the previous socket can
  continue delivering complete GRO trains.
- Stamp each received UDP batch with its own `runtime.now()` receive time so
  concurrent sends cannot produce stale timestamps and zero RTT samples.
- Expose `Connection::ping`, `RecvStream::set_window`, and re-export
  `RttEstimator`.
- Adapt Quinn [3f9b5102](https://github.com/quinn-rs/quinn/commit/3f9b51029a7964b4dcf58aa195c9250ec58ab00b)
  and [60ea3b53](https://github.com/quinn-rs/quinn/commit/60ea3b53078a9285d645ca65d677fa91da139061)
  so closing an endpoint refuses queued incoming connection attempts before
  waking acceptors.
