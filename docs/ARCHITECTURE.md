# Architecture

TrendProxy is one Linux manager binary with a native CLI/TUI client and private Unix control socket or owner-only Windows named pipe. The stock engine remains external; an optional pinned, small metrics overlay adds inner-IP counters without embedding or replacing its network stack.

| Module | Responsibility |
| --- | --- |
| `registry` | Private TOML catalog; strict literal-endpoint import; atomic copy/publish, metadata, preview binding, desired state and retired IDs |
| `engine` | Pinned external wgproxyrs 0.3.0, exact argv, bounded child-owned ready record, local handshake health, Linux parent-death guard / Windows kill-on-close job |
| `daemon` | Private IPC, per-ID lifecycle/intent fences, bounded concurrent launches, health, recovery, truthful process RSS/CPU |
| `event_log` | Owner-only bounded sanitized events, 30 UTC days, one background writer |
| `probe` | Optional owner-selected HTTPS plain-IP probe, SOCKS5 hostname resolution only, no direct fallback |
| `tui` | Ratatui/Crossterm dashboard; responsive layout, asynchronous requests, stable selection, synthetic offline demo |

## Boundaries and decisions

- External foreground engine process gives a narrower lifecycle and permission boundary than embedding. Source is pinned and its existing loopback/in-memory suite exercised; the product does not copy upstream code.
- Only the daemon owns child handles. Each instance gets three distinct reserved loopback TCP ports; the engine proves it bound its own sockets before process readiness. Up means a WireGuard handshake, not Internet.
- IPC grants the owner only, with bounded frames, 32 concurrent clients, up to 4 concurrent starts/recoveries. Older admitted operations cannot override a more recent Stop/Delete. Explicit Stop writes desired false before cancellation and reaping; a corrupt catalog does not prevent emergency stop of a known child.
- Start/stop desired state is persisted, not PID. Automatic attempts reserve a per-profile durable rolling five-per-15-minute budget before spawning; manual commands do not erase budget. In-process scheduling uses monotonic time, restart history uses wall epoch seconds, and clock rollback defers further attempts. A verified down local link delays automatic retries without spending budget; available carrier is **not** proof of Internet.
- 30s health checks distinguish child/process, local listener response, handshake and optional HTTPS endpoint probe; backoff 5–300s. The optional probe is off unless the operator supplies an HTTPS URL and system curl; it checks through the assigned SOCKS5h listener, at most every 5 minutes during scheduled checks.
- A preview retains one bounded private in-memory ticket for up to five minutes. Confirmation requires the same folder, group, exact config bytes and planned ports; changed batches must be previewed again. Deleted IDs are retired (1024 cap) so stale selections cannot target a replacement profile.
- The manager bounds state to 128 active profiles and 64KiB per input profile. Logs are static manager-defined messages only (no raw engine output), 8KiB/profile/day, max 100 recent records. The bounded writer reports lost/failed writes. Linux config copies are owned 0600 under private directories; Windows uses protected current-user/SYSTEM DACLs on fixed local NTFS; interruption may leave an unpublished orphan, never auto-overwritten.
- Stock traffic is unknown. Optional metrics overlay reports inner-IP RX/TX counters; rates require two monotonic samples and reset on restart. RSS/CPU use tracked process metrics, not network namespace counters; CPU is percentage of one logical core summed for engines, not host CPU share. Windows uses local named pipes, first-instance ownership, verified peer identity, private state locking and a kill-on-close job; native tests remain required. Exit IP and latency stay unknown without a successful configured endpoint probe.

## v0.2 local group layer

The independent v1 registry remains the owner of WireGuard instance intent. A versioned group sidecar stores policies separately; a provider sidecar labels standard .conf profiles and stores private custom upstream metadata and separate credentials. A group listener accepts only local TCP SOCKS5 CONNECT/HTTP CONNECT. The supervisor commits selection on its own maintenance/control path, never from a cancellable client handshake. Each admitted stream has an exact-generation health lease and a single upstream; no direct destination DNS/connection path or replay. WG process identity is pinned around upstream connect on supported Linux/Windows; no assertion of protection against hostile local privileged software. See [group operation and limits](GROUPS.md).
