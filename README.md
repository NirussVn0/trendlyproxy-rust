<h1 align="center">TrendProxy</h1>

<p align="center"><strong>Manage WireGuard tunnels and upstream proxies from one terminal.</strong></p>

<p align="center">
  <a href="https://github.com/NirussVn0/trendlyproxy-rust/actions/workflows/linux.yml"><img alt="Native x64 verification" src="https://github.com/NirussVn0/trendlyproxy-rust/actions/workflows/linux.yml/badge.svg?branch=main"></a>
  <a href="rust-toolchain.toml"><img alt="Rust 1.98.1" src="https://img.shields.io/badge/Rust-1.98.1-B7410E?style=flat-square&amp;logo=rust"></a>
  <a href="#quickstart"><img alt="Linux and Windows x64" src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20x64-176B87?style=flat-square"></a>
  <a href="#verification"><img alt="v0.2.0 development candidate" src="https://img.shields.io/badge/Status-v0.2.0%20candidate-6750A4?style=flat-square"></a>
</p>

<p align="center"><a href="#quickstart">Quickstart</a> · <a href="#connect-a-proxy">Connect a proxy</a> · <a href="#verification">Verification</a> · <a href="#documentation">Documentation</a></p>

<p align="center">
  <a href="docs/assets/dashboard-120x32.png"><img src="docs/assets/dashboard-120x32.png" alt="TrendProxy terminal dashboard with fleet status and localhost proxy ports" width="840"></a>
  <br><sub>Actual 120×32 terminal capture from <code>trendproxy tui --demo</code>. Synthetic data, no daemon or network.</sub>
</p>

- **Run independently.** Each WireGuard instance uses a pinned userspace engine. Manage it with the TUI or scriptable CLI, without changing host routes.
- **Keep a stable client URL.** Expose a group's SOCKS5h and HTTP CONNECT endpoints on localhost; select a member manually or opt into rotation or healthy failover.
- **Fail closed.** Unverified routes are refused instead of falling back to the host network. Explicit Stop persists across daemon restarts.

## Quickstart

Install **Rust 1.98.1** and a native C toolchain. The installers are per-user and do not start services or edit `PATH`.

### Linux x64

From a trusted checkout, with CA certificates, curl, GNU tar/coreutils/diffutils and util-linux available:

```sh
rustup toolchain install 1.98.1 --profile minimal
./install.sh --metrics
"$HOME/.local/bin/trendproxy" doctor
"$HOME/.local/bin/trendproxy" tui --demo
```

Omit `--metrics` for stock [wgproxyrs 0.3.0](https://github.com/yukiproz/wgproxyrs/tree/d9a042b431b46c78c4f35782f5f4ec14de28e4e1). In the commands below, use `"$HOME/.local/bin/trendproxy"` if that directory is not on your `PATH`.

<details>
<summary><strong>Windows x64 · PowerShell</strong></summary>

Use 64-bit PowerShell with Git and MSVC x64 Build Tools:

```powershell
rustup toolchain install 1.98.1 --profile minimal
.\scripts\build-windows.ps1 -Metrics -Install
$tp = "$env:LOCALAPPDATA\Programs\TrendProxy\trendproxy.ps1"
& $tp doctor
& $tp tui --demo
```

Use `& $tp` in place of `trendproxy` below and substitute your Windows paths. Set `$tp` again in each new PowerShell session.

</details>

When ready to connect, start the foreground daemon in one terminal. Replace the example URL with a trusted HTTPS endpoint you own or are authorized to use; it must return one plain IP and contain no credentials. The probe is optional for basic imports, but required for verified custom upstreams and group routing.

```sh
trendproxy daemon --probe-url 'https://your-owned-host.example/ip'
```

In another terminal, run `trendproxy` for the dashboard. **W** opens setup for literal-IP profiles, **6** opens settings, **C** shows endpoints and **Q** detaches without stopping the daemon. For rollback, offline installs or background services, see [Operations](docs/OPERATIONS.md).

## Connect a proxy

### WireGuard · Surfshark hostname example

Keep your [manual WireGuard export](docs/GROUPS.md#surfshark-export-with-a-hostname-endpoint) in a private directory outside Git. Replace the example hostname/IP with the exact hostname and its verified IP, and `PREVIEW_TOKEN` with the token from preview. Repeat `--endpoint-ip` for multiple hostnames; literal-IP profiles need no pin.

```sh
trendproxy provider preview surfshark /private/profiles --group work --endpoint-ip gateway.example.invalid=192.0.2.42
trendproxy provider import surfshark /private/profiles --group work --endpoint-ip gateway.example.invalid=192.0.2.42 --token PREVIEW_TOKEN
trendproxy start --group work
trendproxy test --group work
trendproxy list
```

The original profile stays untouched. The private managed copy uses the explicit IP, with no automatic host DNS for the WireGuard endpoint. Provider labels do not imply API integration or provider acceptance.

### Custom upstream · SOCKS5 or HTTP CONNECT

With the probe enabled, create an owner-only TOML file using the [upstream template](docs/GROUPS.md#custom-upstream-router). This example assumes its ID is `office`, its group is `work`, and ports `22000`/`22001` are free.

```sh
trendproxy provider upstream-import /private/upstream-office.toml
trendproxy provider upstream-start office
trendproxy group set work --socks-port 22000 --http-port 22001 --preferred upstream:office
trendproxy provider list
trendproxy group list
```

For WireGuard instances, copy `socks_url` or `http_connect_url` from `list`. For groups, copy them from `group list`, for example **`socks5h://127.0.0.1:22000`** or **`http://127.0.0.1:22001`**. Wait for the intended member to be reachable and selected, then test through the actual client; an assigned URL or a handshake alone is not proof of egress. Group listeners are TCP-only and usable by other users on the same host, so use a trusted machine and keep the ports private.

## Verification

**v0.2.0 is a development candidate, not a 1.0 release.** [Native CI on main](https://github.com/NirussVn0/trendlyproxy-rust/actions/runs/53077033514) covers Ubuntu and Windows x64 stock/metrics fixtures. Linux lab tests include three connected WireGuard peers and local HTTPS over authenticated upstreams. Live provider egress, host-wide DNS leak checks, target-machine acceptance and a 72-hour soak remain unverified. Use [native provider acceptance](docs/OPERATIONS.md#native-provider-acceptance-linux) to test an authorized profile on your Linux host.

## Documentation

| Guide | Covers |
| --- | --- |
| [Operations](docs/OPERATIONS.md) | Installation, service lifecycle, rollback and troubleshooting |
| [Providers & groups](docs/GROUPS.md) | Profile pins, custom upstreams, client checks and rotation |
| [Architecture](docs/ARCHITECTURE.md) | Process model and safety boundaries |
| [Benchmarks](docs/BENCHMARK.md) | Measured lab results, performance targets and open gates |

For development, see [AGENTS.md](AGENTS.md). More TUI captures: [compact dashboard](docs/assets/dashboard-80x24.png) · [setup](docs/assets/setup-80x24.png) · [provider settings](docs/assets/providers-120x32.png).
