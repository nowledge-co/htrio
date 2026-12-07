# Repository review and macOS validation

GitHub Actions does not run the macOS native job while hosted macOS capacity is
limited. For every code review, validate the exact pull request head locally on
macOS before approving. Record the reviewed commit, macOS version, commands,
and results in the review. Report failures or unavailable macOS access and do
not claim macOS coverage without it. If the head changes, validate it again.

Run the native regression suites sequentially, with bounded parallelism:

```sh
cargo test --locked -j 2 --features blocking,socks,hickory-dns,native-tls -- --test-threads=2
cargo test --locked -j 2 --no-default-features --features native-tls,http2,json,query,form,cookies,multipart,stream,blocking -- --test-threads=2
```

For changes affecting QUIC or UDP, also run the relevant workspace tests on
macOS, including both the default and `fast-apple-datapath` UDP paths when
receive or send behavior changes. Diagnose failures rather than silently
skipping tests. If a failure also occurs on the target branch, record that
evidence separately from the pull request result.

Run these checks one at a time; do not run multiple large test suites in
parallel.

If a host system proxy intercepts loopback requests, configure the test
process to bypass that proxy for `localhost`, `127.0.0.1`, and `::1`, record the
environment used, and preserve separate coverage for proxy behavior. Do not
change the machine's proxy settings for the test run.
