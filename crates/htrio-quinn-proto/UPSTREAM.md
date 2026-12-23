# Upstream provenance

Derived from quinn-rs/quinn, package `quinn-proto` version `0.11.19`.
The upstream MIT and Apache-2.0 licenses are preserved.

```json
{
  "git": {
    "sha1": "8192ed399a26a6e8f0aba43d10ec8badaa5b905e"
  },
  "path_in_vcs": "quinn-proto"
}
```

## Local maintenance

The package is named `htrio-quinn-proto`; its Rust library name is unchanged.
Sibling path dependencies keep protocol and UDP types consistent for downstream
Git/path consumers. Changes are maintained and pushed with htrio.

- Enforce the ACK Frequency draft-14 delay bound on received and generated
  frames, and reject ACK_FREQUENCY and IMMEDIATE_ACK in 0-RTT packets. The
  frame types and wire encoding remain unchanged.
- Cover asymmetric zero-length CIDs, peer-advertised and local issuance limits,
  and consecutive migrations that cannot receive replacement CIDs between moves.
- Reject RETIRE_CONNECTION_ID sequence numbers at or beyond the next unissued
  ID, including after handshake and preferred-address IDs. Verify encrypted
  client/server rejection and single replenishment for duplicate retirements.
- Add the experimental BBRv3 controller from Glassyiris/quinn commit
  `af9eca9926d6bb0faa3484854120bf2b00ad1e8d`, retaining the IETF 2% loss
  threshold. Feed it per-packet send, ACK, loss, and ECN events, and let it
  control pacing rate and GSO send quantum.
- Buffer up to 4 client packets arriving before their encryption keys, skip
  empty `STREAM` frames on zero-byte writes, default `AckFrequencyConfig`
  `reordering_threshold` to 3 (matching `packet_threshold`), bound local
  connection ID collision retries with graceful `CidsExhausted` handling, and
  support per-stream receive window overrides via `RecvStream::set_window`.
- Adapt Quinn [5b7fa3d5](https://github.com/quinn-rs/quinn/commit/5b7fa3d57b5c9a1ac7b199a48962c2ea637b1bab)
  to wake blocked stream openers when transport parameters grant credit. A
  per-direction flag suffices because this branch does not send STREAMS_BLOCKED.
- Adapt Quinn [48ce7bba](https://github.com/quinn-rs/quinn/commit/48ce7bba367f15082a99c066cf911a4cc115b35f)
  so receive-window growth pays outstanding shrink debt before granting new
  connection-level flow-control credit.
