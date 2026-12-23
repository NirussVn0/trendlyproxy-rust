# Isolated A/B: the optional traffic counters

This is a smoke measurement of a **combined test process** (real UDP loopback peer, client-side WireGuard engine, local SOCKS5 TCP client), not provider, manager, WAN, or 10-proxy performance. No configuration files or credentials are needed. Both executables used upstream’s identical test harness and the same driver; only the engine code varied. No peer-side meter instrumentation in this benchmark.

Debian 13 x86_64, kernel 6.18.64, Rust 1.98.1, native release with upstream Cargo.lock, 9 visible logical CPUs, 100 process ticks/s, 4096-byte pages. Each process establishes a fresh loopback tunnel; 1.5 seconds of idle sampling; 256 serial 1 KiB TCP echoes, polling the real health endpoint every 32 exchanges. CPU covers all threads in that process; RSS is one process snapshot, not peak memory. p50/p95 are **complete echo round-trip** latencies, not connect/TTFB. [Raw rows](bench-engine-overlay.tsv) retain run order.

| Median of five runs | Stock | With counters |
|---|---:|---:|
| Idle CPU, % of one core | 3.332 | 3.332 |
| Idle CPU, % of 9 visible CPUs | 0.370 | 0.370 |
| Loaded CPU, % of one core | 11.035 | 6.121 |
| Loaded CPU, % of 9 visible CPUs | 1.226 | 0.680 |
| RSS, MiB | 2.859 | 2.816 |
| Echo p50 / p95, ms | 4.371 / 6.184 | 4.324 / 5.539 |
| App data both directions, MiB/s | 0.415 | 0.437 |

The normalized percentages are process CPU divided by nine, **not a measurement of all host activity**. This was a shared runner with concurrent build activity; short samples and kernel tick granularity are noisy. No measurable p95 regression in this sample is not a general speedup or production acceptance.

## Reproduce on Linux x64

Set `REPO` to the absolute TrendProxy checkout, `CRATE` to the official wgproxyrs 0.3.0 archive, and use an empty scratch directory with dependencies or registry access. The Cargo toolchain and release configurations must match in both variants.

```sh
set -eu
test "$(sha256sum "$CRATE" | cut -c1-64)" = dce8c3e45b22d565947d8ab0e45f1f83f6febaa721663fd245dc00fa1754b6d0
for v in stock overlay; do
    mkdir "$v"
    tar -xzf "$CRATE" --strip-components=1 -C "$v"
done
(cd overlay && git apply --no-index --check "$REPO/packaging/engine-metrics.patch" &&
    git apply --no-index "$REPO/packaging/engine-metrics.patch")
# The benchmark needs the IDENTICAL stock harness, not the overlay correctness oracle.
cp stock/tests/e2e.rs overlay/tests/e2e.rs
for v in stock overlay; do
    cat "$REPO/scripts/bench-engine-overlay.rs" >> "$v/tests/e2e.rs"
    (cd "$v" && cargo +1.98.1 test --release --locked --test e2e --no-run)
    # Use fresh independent target dirs so there is exactly one e2e executable.
    set -- "$v"/target/release/deps/e2e-*
    for f do if test -x "$f" && test -f "$f"; then cp "$f" "$v-bench"; fi; done
    test -x "$v-bench"
done
for v in stock overlay overlay stock stock overlay overlay stock stock overlay; do
    ./"$v-bench" --exact trendproxy_inner_ip_ab --nocapture
done
```

Each `AB` result has the seven numeric fields in the TSV's header. Calculate one-core CPU % as `100 × ticks ÷ CLK_TCK ÷ seconds`, and duplex application throughput from `2 × 256 × 1024 ÷ seconds` bytes/s. Compare medians of each metric, not ratios averaged after mixing runs.
