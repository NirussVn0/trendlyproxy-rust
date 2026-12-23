# TrendProxy engineering guide

TrendProxy v0.2.0 is a Linux/Windows x64 candidate, local-only Rust manager for independent userspace WireGuard proxy instances and group upstreams. No root, host routing changes, public API, or secret logging. Test with isolated fixtures before real VPN profiles.

- Build: `cargo build --locked`; tests: `cargo test --locked`; format: `cargo fmt --check`; lint: `cargo clippy --locked --all-targets -- -D warnings`.
- Use the pinned Rust toolchain and Cargo.lock. Preserve contracts, private state and desired stopped state. Tests exercise the real CLI/socket and report fixture versus native evidence separately.
- Keep configs and keys out of Git, stdout/stderr, screenshots and shared logs. Never enable services, modify routing, or deploy without explicit authorization.
- See [architecture](docs/ARCHITECTURE.md), [benchmarks](docs/BENCHMARK.md), and [operations](docs/OPERATIONS.md).
- Use scoped local branches, small verified commits, independent review and explicit rollback. Keep private planning, task lists, handoff journals and coordination checklists outside Git; publish only code and public-facing technical documentation. No PR until the agreed acceptance gate and actual TUI captures.

- Linux native installer: `./install.sh --metrics`; Windows native build/install: `.\scripts\build-windows.ps1 -Metrics -Install`. Explicit opt-in fixtures and native matrix are required; cross-target lint/check is not runtime acceptance.

- See [group routing/provider safety](docs/GROUPS.md). Group admission is read-only; only daemon-owned maintenance/control may persist policy. Never store live credentials in an IPC request, stdout, stderr, logs or a screenshot. Keep project plans/task lists/journals outside Git.
