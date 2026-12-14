# Upstream provenance

Vendored from hyperium/h3, package `h3` version `0.0.8`.
The original MIT license is preserved. Upstream source metadata:

```json
{
  "git": {
    "sha1": "22c1aa3f44d1463cd7644c8f654fffc9a6da305c"
  },
  "path_in_vcs": "h3"
}
```

Local changes are tracked in this repository and shipped with htrio.

## Local changes

- Rename the Cargo package to `htrio-h3`, retaining the `h3` library name.
- Point adapter-backed upstream tests at the sibling `htrio-h3-quinn` source.
  No QUIC transport implementation is vendored into this crate.

- Bound decoded field sections and buffered frames; skip unknown payloads incrementally.
- Expose connection availability after GOAWAY and peer upload-stop polling.
- Keep request stream receive ownership intact across pending polls.

Run the inherited protocol suite with `cargo test -p htrio-h3 --all-features
--lib -- --test-threads=2`. The inherited tests use the optional backend
inspection feature; htrio's runtime dependency does not require it.

- Integrate bounded connection QPACK tables, encoder/decoder instruction streams,
  blocked section wakeups, acknowledgements, and cancellation. Keep sensitive
  sections stateless. Check insert increments and track only referenced sections.
- Add priority update queues and preserve pending response headers when a
  future is cancelled while waiting for QPACK instructions.
- Verify request priorities against the Quinn send scheduler and decode queued
  PRIORITY_UPDATE frames on the peer's control stream in regression tests.

When enabling dynamic compression in a low-level server, continue polling the
connection while request resolver futures await encoder instructions.

- Restore authenticated peer SETTINGS for accepted 0-RTT connections, reject
  reductions, and provide bounded waiters for fresh peer settings. Compression
  tables and stream identifiers always start fresh.
- Report truncated DATA frames as `UnexpectedEnd`, drain buffered DATA before
  polling the transport for backpressure, enforce connection-wide ignored-frame
  budgets and cooperative yielding, require SETTINGS as the first control-stream
  frame before skipping unknown frames, use fallible `HeaderMap` capacity
  operations, reject pseudo-headers after regular header fields, and cache the
  remaining byte count in `BufList`.
