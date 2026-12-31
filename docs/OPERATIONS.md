# Operations

## Install from trusted sources (Linux)

Required: Rust 1.98.1, a C toolchain for Cargo dependencies, GNU coreutils and util-linux (`flock`). Python 3 is only for integration tests. The upstream userspace engine is [wgproxyrs 0.3.0 (MIT)](https://github.com/yukiproz/wgproxyrs/tree/d9a042b431b46c78c4f35782f5f4ec14de28e4e1). Build the manager with the checked-in lockfile and engine with its own lockfile:

```sh
cargo build --locked --release
cargo install wgproxyrs --version '=0.3.0' --locked --root "$HOME/.cache/trendproxy-engine"
./scripts/install.sh --service target/release/trendproxy "$HOME/.cache/trendproxy-engine/bin/wgproxyrs"
"$HOME/.local/bin/trendproxy" --engine "$HOME/.local/lib/trendproxy/current/wgproxyrs" doctor
```

The installer accepts trusted local ELF artifacts, executes their version checks, reports SHA-256 and installs a versioned binary pair; the version check does **not** establish authenticity. A different existing CLI link or customized service is refused. No root, PATH modification, download, service start, route changes or lingering. The user service file is optional. `--prefix /absolute/path` installs binaries only in a chosen prefix; `--service` requires the default prefix.

## Start and stop

Foreground local daemon (with an existing trusted engine):
```sh
"$HOME/.local/bin/trendproxy" --engine "$HOME/.local/lib/trendproxy/current/wgproxyrs" daemon
```

For a user systemd service, after inspecting the installed unit:

```sh
systemctl --user daemon-reload
systemctl --user enable --now trendproxy.service
systemctl --user status trendproxy.service
```

These commands are operator actions. The user service unit is not installed automatically unless requested and is never enabled by the installer. Daemon ownership persists until the admission socket/pipe closes, child cleanup and admitted jobs/clients drain. A child is tracked even during readiness; cancellation or unconfirmed cleanup cannot silently discard its ownership. On unconfirmed shutdown, a private `shutdown-unconfirmed` marker in the state directory prevents automatic restore by the next daemon. Do not remove it automatically: stop the associated service, verify all earlier owned manager/engine processes are gone, preserve state and verify the marker path before manual removal. A failed marker write may leave the daemon quarantined (IPC closed, ownership retained) until it can confirm cleanup or persist the marker. Forced OS termination and Windows power-loss ordering are not proven. Keeping a user service across logout may require administrator-approved lingering; check separately with `loginctl show-user "$USER" -p Linger`. Do not enable lingering or modify host network configuration automatically.

## Upgrade, rollback and uninstall

Stop or restart the running service explicitly when switching versions. Rebuild trusted binaries and run the same installer; old releases remain available. `./scripts/install.sh --rollback` switches the binary pointer to the previous pair and keeps the current release as another rollback target. Verify the version and engine via doctor, then restart the user service yourself.

To uninstall without a service, run `./install.sh --uninstall`. If the managed service is installed, the default command refuses rather than leave an active or enabled unit behind. Explicitly choose `./install.sh --uninstall --remove-service` to stop, disable and remove only the verified installed user unit and managed CLI/current pointer. A customized/shadowed unit, missing managed-install identity, unresolved service state or failed operation is not silently treated as success. Private state, keys and release backups are preserved. No automatic data deletion.

## Security and troubleshooting

- The management socket is owner-only; loopback TCP proxy listeners are accessible to other local users on a shared machine. Use a trusted single-user host; do not expose proxy ports publicly. Use Tailscale SSH or the owner's approved SSH route for administration; the app does not create such access.
- Import only plain WireGuard profiles from a trusted, owner-controlled directory. Literal peer endpoint IP addresses or explicitly pinned provider hostname imports are required (no hidden host DNS), rejects duplicate peer identities and fixed UDP ListenPort collisions, and rejects unsupported wg-quick directives. Do not edit managed copies directly. Never place keys, real configs, logs or private IPs in the repository.
- Process running or handshake up is not proof of Internet access. Missing metrics must remain unknown. A down tunnel must not proxy over the host connection.
- Inspect `trendproxy doctor`, `trendproxy list`, `trendproxy test ID`, `trendproxy logs ID`. If an import is interrupted, a private orphan copy can remain; do not overwrite or delete it automatically. Inspect the selected registry state and back up the file outside Git before any recovery.
- To connect a local client (such as OmniRoute/Orca), choose the instance's displayed SOCKS5 or HTTP CONNECT loopback port in that client. Resolve destination names through the proxy (SOCKS5 hostname mode) if DNS privacy is required. Do not assume the client implements this correctly; validate before production use. No live provider or client integration verified yet.

The packaged service uses `$HOME/.local/state/trendproxy` explicitly. If you normally set a different `XDG_STATE_HOME`, pass `--state-dir "$HOME/.local/state/trendproxy"` to every client for this service, or customize the unit deliberately.

Release pointers are renamed individually; an interruption between pointer updates can leave both pointing to the same release. All versioned artifacts are preserved, and rollback refuses ambiguous or corrupt pointers instead of claiming success. The installer does not claim power-loss-atomic installation of the user service and binary pair.

### Preview, deletion and upgrade compatibility

A preview token is single-use, expires after five minutes, and binds to exact validated configuration bytes, metadata and allocations. If a file is edited or added before confirmation, preview again. Deleted IDs are retired permanently in this registry version; use a new source filename when importing a replacement profile. This protects stale commands and selections from affecting another profile. Registry state is bounded; migration is needed if the retired-ID limit is reached.

The manager records automatic recovery attempts durably across daemon restarts. A backward wall-clock change defers additional attempts; unverified host Internet reachability is not inferred from local link state. Downgrading to an older development build with a strict catalog parser may reject new fields such as metadata, retired IDs and restart history. Preserve a verified private state backup separately before such a downgrade; never roll an older state snapshot over newer manual Stop decisions without inspecting it.

### Optional egress check

Start a daemon with `--probe-url https://your-trusted-endpoint.example/ip` only if you own or authorize the endpoint. It must return a single plain IP, HTTP 200, and use valid HTTPS. Requires `/usr/bin/curl` (not needed otherwise). The check always uses the instance's literal loopback SOCKS5h address; proxy failure never falls back to direct host traffic. An endpoint failure is not proof that the entire Internet is down; TTFB is not WireGuard RTT. Do not use a URL containing credentials. No external test is performed by default.

### Native test commands

On the target Linux machine, with dependencies installed and no production service modifications:

```sh
cargo test --locked
cargo test --locked --test cli native_cli_lifecycle_with_three_loopback_fixture_instances -- --ignored --exact
TRENDPROXY_TEST_ENGINE="$HOME/.cache/trendproxy-engine/bin/wgproxyrs" \
  cargo test --locked daemon::tests::real_engine_three_processes_no_peer_fail_closed -- --ignored --exact
scripts/test-install.sh target/debug/trendproxy "$HOME/.cache/trendproxy-engine/bin/wgproxyrs"
```

The native CLI fixture uses synthetic profiles and loopback only. The actual-engine opt-in fixture deliberately uses no responding peer; it does not prove provider connectivity. Use separately authorized test profiles for connected tunnel and soak verification.

### Cross-platform source and offline installation

Linux x64: `./install.sh --metrics` verifies the pinned crate archive and builds the locked pair. Omit `--metrics` for stock. `./install.sh --doctor`, `--rollback`, and `--uninstall` preserve state. `--service` only stages the optional systemd user unit. Ubuntu and CachyOS/Arch need their respective compiler packages; no package manager is run automatically.

Windows x64 candidate: from a clean checkout with Rust 1.98.1 and MSVC x64 tools, run `.\scripts\build-windows.ps1 -Metrics -Install`. Build emits a versioned pair, provenance and SHA256SUMS; `-Offline -LocalCrate PATH` requires cached Cargo dependencies. For a trusted prebuilt pair use `.\install.ps1 -ManagerExe PATH -ManagerSha256 HASH -EngineExe PATH -EngineSha256 HASH`. The per-user launcher is `%LOCALAPPDATA%\Programs\TrendProxy\trendproxy.ps1`. Use `.\scripts\windows-daemon.ps1 -Mode Start` / `Stop` / `Status`; `EnableStartup` explicitly schedules the current user's interactive logon, not boot before logon. `DisableStartup` removes only its verified task; `Uninstall` refuses live processes or configured startup. No automatic elevation or policy bypass. The v0.2 base passed Windows native IPC/lifecycle and installer CI with isolated fixtures. Real provider connectivity and long-running startup on the target host remain unverified.

### Native provider acceptance (Linux)

Place three authorized profiles in a private local directory and use an owned HTTPS plain-IP endpoint. For a first connection smoke test, use a directory containing exactly one profile and add `--count 1`. Single-profile mode does not claim peer isolation; do not substitute it for the three-tunnel gate. Never send profiles or keys through chat. Run:

```sh
python3 scripts/accept-native.py --manager /path/to/trendproxy --engine /path/to/wgproxyrs --profiles /private/profiles --probe-url https://your-owned-host.example/ip
```

For an original hostname-based profile, add `--provider surfshark --endpoint-ip HOST=IP` (repeat pins for multiple hostnames). The harness uses the same pins for preview and confirmation. The harness has preflight, isolated state, cleanup and redacted results. A successful SOCKS5h hostname request proves delegation to the proxy, not a host-wide DNS leak test. Pass `--host-ip` with a separately known host egress IP for comparison; without it, exit-IP contrast is unverified. Killing a process and losing a peer while its process remains alive are distinct tests. Provider DNS capture/peer-outage recovery require separately authorized native evidence. Use `--fixture` for local simulation (one or three synthetic profiles); optional fleet count/soak parameters require adequate resources and approval. Real provider egress, CachyOS and target Ubuntu/Windows operation, and 72h soak are outstanding.
