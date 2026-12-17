# Upstream provenance

Derived from quinn-rs/quinn, package `quinn-udp` version `0.5.16`.
The upstream MIT and Apache-2.0 licenses are preserved.

```json
{
  "git": {
    "sha1": "8192ed399a26a6e8f0aba43d10ec8badaa5b905e"
  },
  "path_in_vcs": "quinn-udp"
}
```

## Local maintenance

The package is named `htrio-quinn-udp`; its Rust library name is unchanged.
Sibling path dependencies keep protocol and UDP types consistent for downstream
Git/path consumers. Changes are maintained and pushed with htrio.

Adapt Quinn [1e8062d9](https://github.com/quinn-rs/quinn/commit/1e8062d974c22b1af6357934a3679b606ae7228e)
to skip truncated control messages on Unix and Windows before reading the payload.
