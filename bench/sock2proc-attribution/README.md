# Linux socket-to-process attribution benchmark

This standalone loopback benchmark measures connected TCP/UDP, unconnected UDP
`send_to`, missing-tuple lookup, and parallel UDP lookup throughput. It does
not send packets outside `127.0.0.1` and does not measure end-to-end TUN
throughput.

Run from the repository root:

```sh
cargo run --release --manifest-path bench/sock2proc-attribution/Cargo.toml -- \
  --calls 100 --rounds 7 --threads 1,4,8,16
```

To measure sensitivity to the local UDP socket-table size, run both the exact
baseline and candidate with the same noise count, for example `--threads 1
--noise-sockets 512`, then repeat with `2048` or `4096` if the file-descriptor
limit allows. These idle sockets are bound to `127.0.0.1` and stay open during
measurement; they generate no traffic. This is a loopback diagnostic, not a
multi-process server or TUN load test.

The latency statistics are the median and nearest-rank 95th percentile of
per-round mean latency. With the default seven rounds, the 95th percentile is
the maximum of those seven round means. Results depend on `/proc` size, kernel,
CPU, and container permissions.
