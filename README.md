# TrendProxy

**Local WireGuard and custom proxy fleet management, in native Rust.**

TrendProxy keeps independent userspace WireGuard proxy processes behind a private Linux Unix socket or Windows named pipe. Manage a fleet from a responsive terminal dashboard or scriptable CLI, without changing host routes or requiring root.

> **v0.2.0 development candidate.** Linux local tests include three connected encrypted lab peers. The v0.2 base passed [native Ubuntu and Windows stock/metrics CI](https://github.com/NirussVn0/trendlyproxy-rust/actions/runs/51458447961). Ubuntu/CachyOS services, provider traffic and 72-hour soak are not yet accepted. See [benchmark and limits](docs/BENCHMARK.md).

## v0.2 highlights

- Standard WireGuard imports labeled Surfshark, Mullvad, Proton VPN or custom;
  an explicit HTTPS probe verifies custom HTTP CONNECT/SOCKS5 before saving.
- Stable group endpoints, manual/interval/daily/healthy failover, no direct
  fallback, bounded retry and durable Stop.
- Guided first-run Setup (**W**), five organized Settings tabs (**6**),
  keyboard and mouse.

See [group routes, provider configs, safety and rollback](docs/GROUPS.md).
No provider-specific API integration is claimed.

## Dashboard

![TrendProxy dashboard, synthetic demo data in a real 120×32 terminal capture](docs/assets/dashboard-120x32.png)

![TrendProxy instance detail, synthetic demo data in a real wide terminal capture](docs/assets/detail-160x45.png)

[Compact 80×24](docs/assets/dashboard-80x24.png) · [Wide 160×45](docs/assets/dashboard-160x45.png)

[First-run Setup, 80×24](docs/assets/setup-80x24.png) · [Provider Settings, 120×32](docs/assets/providers-120x32.png) · [Group Settings, 160×45](docs/assets/settings-160x45.png)

Screenshots are from the actual CLI's `tui --demo` mode. Demo data is clearly labeled, never contacts a daemon or starts a tunnel, and unknown metrics remain unknown.

## Quickstart · Linux x64 (Ubuntu / CachyOS / Arch)

Install Rust **1.98.1**, a C build toolchain, GNU coreutils and util-linux. On Ubuntu use your distribution's build-essential packages; CachyOS/Arch use base-devel. From a clean checkout:

```sh
./install.sh --metrics
"$HOME/.local/bin/trendproxy" doctor
"$HOME/.local/bin/trendproxy" tui --demo
```

Omit `--metrics` for the stock [wgproxyrs 0.3.0](https://github.com/yukiproz/wgproxyrs/tree/d9a042b431b46c78c4f35782f5f4ec14de28e4e1) (MIT). Both variants verify the exact upstream archive SHA-256 and use locked builds; the metrics overlay is separately versioned. For offline installation use `./install.sh --offline MANAGER WGPROXYRS --manager-sha256 HASH --engine-sha256 HASH` with independently verified hashes. `--service` stages a user unit only; no service starts automatically. See [operations](docs/OPERATIONS.md).

## Quickstart · Windows x64 (native candidate)

Install Rust **1.98.1**, Git and MSVC x64 Build Tools. From a clean checkout in 64-bit PowerShell:

```powershell
.\scripts\build-windows.ps1 -Metrics -Install
$tp = "$env:LOCALAPPDATA\Programs\TrendProxy\trendproxy.ps1"
& $tp doctor
& $tp tui --demo
.\scripts\windows-daemon.ps1 -Mode Start
& $tp
```

Per-user installation, no administrator elevation, execution-policy bypass, firewall or PATH changes. Offline artifacts can be installed with `install.ps1` and trusted SHA-256 values. Stop/disable startup explicitly before uninstall. Native Windows CI has exercised simulated IPC/lifecycle and installer paths; actual provider connectivity on Windows is not verified.

## Run on Linux

In one terminal, launch the manager explicitly:

```sh
"$HOME/.local/bin/trendproxy" daemon
```

In another terminal, open the dashboard (Q detaches without stopping the daemon):

```sh
"$HOME/.local/bin/trendproxy"
```

Or use the CLI with a directory of your own trusted plain WireGuard profiles:

```sh
trendproxy preview-import /absolute/path/to/profiles --group lab
# Use the token from the preview JSON to confirm the exact batch:
trendproxy import /absolute/path/to/profiles --group lab --token PREVIEW_TOKEN
trendproxy list
trendproxy start --group lab
trendproxy test --group lab
trendproxy logs --group lab
trendproxy stop --group lab
```

Use `~/.local/bin/trendproxy` instead of the short command if your PATH omits the install directory. Literal peer IPs work directly. For a hostname endpoint (such as Surfshark), use the explicit provider preview/import pin workflow below. Unsupported wg-quick directives remain refused; no hidden host DNS or routing changes. Never commit provider profiles or private keys.

### Surfshark with a hostname endpoint

Download the WireGuard profile from your own Surfshark account. Obtain the
server's IP from a trusted provider source; do not send private keys in chat.
For each hostname endpoint, replace the example host and IP below with your
verified pair (repeat the flag for multiple hostnames):

```sh
trendproxy provider preview surfshark /private/profiles --group ai \
  --endpoint-ip HOST=IP
trendproxy provider import surfshark /private/profiles --group ai \
  --endpoint-ip HOST=IP --token PREVIEW_TOKEN
trendproxy start --group ai
trendproxy list
trendproxy test --group ai
```

The source stays untouched; the managed copy uses the pinned IP. The exact
source and pins are checked again on confirmation. No automatic host DNS,
provider API or password login. See [provider safety](docs/GROUPS.md).

## Operator workflow

| Action | Keyboard |
| --- | --- |
| Fleet / details / logs / health / help / Settings | 1–6, Enter |
| First-run setup (reopen anytime) | W |
| Move / select / select visible | ↑ ↓ or j/k, Space, A |
| Preview/import, edit, delete | N, E, D (confirm) |
| Start, stop, restart, test | S, X, R, T |
| Endpoint to copy, filter, logs | C, /, L |
| Close dialog / detach | Esc / Q |

Mouse clicks and scroll work with the painted selection controls. No network awaits occur in the render loop. The view follows stable IDs across layout/filter changes.

Every instance has its own three literal loopback listener ports. `list` distinguishes desired state, process, handshake and Internet probe; a successful CLI receipt is not proof of Internet access. An explicit `daemon --probe-url https://YOUR-TRUSTED-IP-ENDPOINT/ip` enables an optional HTTPS plain-IP/TTFB check through SOCKS5 hostname resolution only; system curl is required for this optional mode. No default external probe. With stock wgproxyrs traffic is unknown. The opt-in metrics engine exposes inner-IP RX/TX bytes and measured rates; these include protocol overhead and are not application payload or remote delivery acknowledgements. Dashboard CPU %/core uses one logical core as denominator (can exceed 100%); it is not total host utilization.

## Architecture and safety

- Single manager binary, private TOML registry, owner-only Unix socket or locally authenticated Windows named pipe. One foreground external pinned engine per instance. Bounded concurrent starts and recovery; explicit Stop persists even when clients disconnect.
- Private configs and logs, no raw engine diagnostics, no credentials in UI or JSON. A preview expires/rejects changed files or allocations; delete only a stopped instance. Retired IDs are not reused to avoid stale selections targeting another profile.
- Only localhost listeners. On multi-user hosts, loopback proxy ports are still host-wide; use a trusted single-user machine. No root service, public web API, routing changes or automatic SSH/Tailscale setup.
- No native compatibility, throughput, leak-free provider session or target performance claims without actual evidence.

## Verify a real connection

Start with one trusted test profile rather than deploying a whole fleet. Keep
profiles on your own machine outside Git, and use an HTTPS IP-check endpoint
you own or are authorized to use. The isolated Linux smoke test checks both
SOCKS5h and HTTP CONNECT, process recovery and durable Stop:

```sh
python3 scripts/accept-native.py --count 1 --manager /path/to/trendproxy \
  --engine /path/to/wgproxyrs --profiles /private/one-test-profile \
  --probe-url https://your-owned-host.example/ip
```

For an original hostname-based Surfshark profile, append `--provider surfshark --endpoint-ip HOST=IP` with the verified host and IP. One profile cannot demonstrate independence between peers. The default
three-profile acceptance remains the minimum multi-instance check. See
[operations](docs/OPERATIONS.md) for exit-IP comparison and safety limits.

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Native IPC and actual-engine fixtures are explicit opt-in checks. v0.2 adds bounded TCP relay/policy/sidecar and authenticated-probe fixtures; no real provider or target soak is implied. See [architecture](docs/ARCHITECTURE.md), [benchmark protocol and limits](docs/BENCHMARK.md), [operations](docs/OPERATIONS.md) and [AGENTS.md](AGENTS.md).
