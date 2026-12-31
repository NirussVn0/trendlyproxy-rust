# Providers, group endpoints and safe rotation

## Quick start

1. Start TrendProxy with an explicit trusted HTTPS endpoint that returns one
   plain IP address. Never put credentials in the probe URL. There is no
   default public probe or direct-Internet fallback.

   ```sh
   trendproxy daemon --probe-url https://YOUR-TRUSTED-IP-ENDPOINT/ip
   ```

2. Open `trendproxy` and press **W** for Setup. Select the provider,
   preview the directory, confirm the exact import, explicitly start one
   instance and test it. Copy its local endpoint after observed reachable
   Internet. A syntactically valid profile or a running process is not proof
   of Internet access. Skip is stored privately; W opens Setup again.

3. Open **6** for Settings. The tabs are General, Providers, Groups &
   Rotation, Health & Safety, Advanced. Use Tab, arrows, Enter or the mouse.
   Custom proxy files are selected by path rather than entering secrets in
   the dashboard. See the following CLI equivalents.

## Standard WireGuard profiles

The same plain WireGuard parser and pinned userspace engine are used for
Surfshark, Mullvad, Proton VPN and custom profiles. Provider is a display label,
not a cloud API integration and not a guarantee that a given commercial
subscription works. Use only authorized owner-provided configurations.
wg-quick hooks, routing changes and unsupported directives are refused.
Literal peer endpoint IPs work as-is. For hostname peer endpoints use the
explicit pin workflow below; TrendProxy never resolves these names itself.

```sh
trendproxy provider preview mullvad /path/to/private/profiles --group work
trendproxy provider import mullvad /path/to/private/profiles --group work --token PREVIEW_TOKEN
trendproxy start --group work
trendproxy test --group work
trendproxy provider list
```

Use `surfshark`, `mullvad`, `proton` or `custom` as the provider label.
The import receipt requires the same provider, group, path and preview token.
If the independent label write fails after import, the receipt explicitly
reports imported profiles; don't import the same IDs again. Repair the display
label with `trendproxy provider label mullvad alpha beta` using the actual
imported IDs.

### Surfshark export with a hostname endpoint

Get a manual WireGuard profile from your own Surfshark account using
[Surfshark's official guide](https://support.surfshark.com/hc/en-us/articles/19262406140306-How-to-set-up-a-manual-WireGuard-connection-on-Linux).
If its `Endpoint` has a hostname and port, get a current, verified IP for
that exact hostname from the provider or via an independent DNS lookup
you explicitly authorize. That lookup is outside the tunnel at this
bootstrap stage. Do not copy keys or the entire profile into a command,
terminal transcript, Slack, or Git.

Pass `--endpoint-ip HOST=IP` to **both** provider commands. The following
hostname and IP are documentation placeholders; substitute your verified
values and the preview's token:

```sh
trendproxy provider preview surfshark /path/to/private/profiles --group work \
  --endpoint-ip gateway.example.invalid=192.0.2.42
trendproxy provider import surfshark /path/to/private/profiles --group work \
  --endpoint-ip gateway.example.invalid=192.0.2.42 --token PREVIEW_TOKEN
trendproxy start --group work
trendproxy test --group work
```

Repeat the flag for each distinct hostname in the batch. Names must be
fully qualified ASCII DNS hostnames; case and a final dot are normalized.
Supply IPv6 IPs without brackets in the flag; TrendProxy brackets them
when writing the managed endpoint with its unchanged original port. The
source is untouched; the preview binds the exact batch and pins, and the
private copy stores the resulting literal socket address for the pinned
engine. Preview and confirm do not start a tunnel. A missing, duplicate,
unused or changed pin is rejected. If the provider rotates the IP, obtain
a fresh verified pin. Two instances cannot share the same local key and
peer. To replace in parallel, use a separately issued identity, test it,
then switch the group. To reuse an identity, keep the original source
privately, stop and delete the old managed instance, and import under a
new filename/ID before updating the group. Schedule a maintenance window
if there is no other eligible route. No automatic relookup or overwrite is
attempted. This is the CLI flow; Setup accepts literal-IP profiles only.
A successful import is not commercial-provider acceptance.

## Custom upstream router

Use an existing SOCKS5 TCP or HTTP CONNECT proxy on an owner-authorized
network. Save a private TOML file outside the Git checkout. Example
addresses/values are placeholders; no live secrets are included:

```toml
id = "office"
name = "Office proxy"
group = "work"
protocol = "socks5"
host = "192.0.2.20"
port = 1080
# For a hostname, supply an explicitly verified bootstrap_ip instead of
# letting the manager resolve the upstream automatically.
# username = "LOCAL-PRIVATE-PLACEHOLDER"
# password = "LOCAL-PRIVATE-PLACEHOLDER"
```

Use `protocol = "http_connect"` for HTTP CONNECT. If using credentials,
supply both fields. The local input must be owner-only (0600 on Linux,
protected owner/SYSTEM ACL on supported Windows NTFS); no symlink, reparse
or hardlink input. On Linux use `chmod 600 /private/upstream-office.toml`.
On Windows use the secure local owner directory/ACL, not a shared downloads
location. The ordinary SOCKS5 username/password and HTTP Basic hops do not
encrypt the upstream credentials, so use a trusted or protected network.
The group endpoints themselves are host-local, not per-client authenticated.

```sh
trendproxy provider upstream-import /private/upstream-office.toml
trendproxy provider upstream-start office
trendproxy group set work --socks-port 22000 --http-port 22001 --preferred upstream:office
trendproxy provider list
trendproxy group list
```

The import performs an HTTPS IP probe through the **exact** draft using a
random authenticated local one-shot relay. It saves only a successful
draft, initially stopped, with credentials in a separate private file.
Start enables fresh health checks; only a current successful probe makes
the custom upstream eligible for a group. Stop revokes sessions and the
durable intent, without changing credentials. Repeating Start on a healthy
already-enabled upstream does not reset the stream. Custom upstreams are
immutable by ID in this candidate; add a new ID to replace configuration.
Use a group endpoint to access a custom upstream. Wait for `provider list`
to report `internet: "reachable"` for the intended member and for
`group list` to show it as `selected` before testing the local ports.
Missing or corrupt credentials block that member, not a healthy independent
alternative.

## Stable group endpoint

Each group has two independent, fixed localhost TCP ports in 22000–22999
(separate from instance ports). The same endpoint can serve either a
WireGuard member or custom upstream; destination hostnames stay in the
upstream handshake, never locally resolved as a fallback. Group ingress
supports SOCKS5 CONNECT and HTTP CONNECT, not UDP ASSOCIATE or non-CONNECT
HTTP requests. Existing WireGuard instance ports remain unchanged.

```sh
# Default: only explicitly chosen verified member, fail closed.
trendproxy group set work --socks-port 22000 --http-port 22001 --preferred alpha

# Opt in to automatic healthy same-group fallback.
trendproxy group set work --socks-port 22000 --http-port 22001 \
  --preferred alpha --mode healthy-failover

# Rotate among already running, freshly verified members every 15 minutes.
trendproxy group set work --socks-port 22000 --http-port 22001 \
  --preferred alpha --mode schedule --interval-secs 900 --allow-failover

# Local daily rotation at 09:00 (timezone is the daemon host's local timezone).
trendproxy group set work --socks-port 22000 --http-port 22001 \
  --preferred upstream:office --mode schedule --daily 09:00

trendproxy group list
trendproxy group rollback work
# Removing a group closes its listener and streams; it does not delete profiles.
trendproxy group remove work --yes
```

Add `--paused` to the complete current group policy to pause automatic
switching; liveness is still required. Settings offers the same controls.
Existing ports cannot be silently changed: explicitly remove/recreate the
group to change ports. WireGuard IDs and custom IDs are distinct:
`upstream:office` addresses the custom proxy with ID office.

Copy `socks_url` or `http_connect_url` from the `group set` or `group list`
JSON (for example, `socks5h://127.0.0.1:22000` and
`http://127.0.0.1:22001`). `list` returns the equivalent URLs for individual
WireGuard instances. These are loopback addresses on the daemon machine.
An assigned URL is not an open or verified connection: check
`listener_active` and the last `selected`/status before testing through the
actual client. In particular, a group with bound ports may reject all
requests until a current egress check succeeds.

For example, on the daemon machine use an HTTPS destination you control
(the example IP endpoint from the first step can also be used). Curlrc and
`NO_PROXY` cannot bypass the explicitly chosen local proxy in these examples:

```sh
curl --disable --noproxy "" --fail --max-time 8 --proxy socks5h://127.0.0.1:22000 https://YOUR-TRUSTED-IP-ENDPOINT/ip
curl --disable --noproxy "" --fail --max-time 8 --proxy http://127.0.0.1:22001 https://YOUR-TRUSTED-IP-ENDPOINT/ip
```

If all eligible proxies fail, the group refuses
new requests, never tries the destination on the host. HTTP CONNECT headers
are limited to 8192 bytes; for oversized headers, the relay attempts 400 and
closes promptly without consuming the remainder. A TCP reset or EOF may
be observed instead of the complete response. A client itself must
also be configured not to fallback to its own direct path.

## Safety and behavior

- Fresh through-proxy success is separate from process or WireGuard handshake.
  No positive sample after daemon restart means no group route. Samples expire
  after 75s, including existing streams. The daemon checks enabled members
  approximately every 30s for desired-running group members; unrelated
  WireGuard profiles retain the slower existing probe interval. Probe subprocess
  concurrency is bounded; custom failure retries back off with bounded jitter.
- Group routing never starts an instance. Manual Stop revokes leases promptly
  and persists desired stopped; an automatic timer cannot re-enable it.
  Repeating Start is idempotent for an already enabled custom member.
  A failed custom Stop still fences the known member in this daemon; if
  the bounded record inventory is unreadable, group endpoints remain
  blocked until restart. An unsaved Stop is not durable across restart.
  Resolve the storage failure and verify desired state before restarting.
- A committed choice is pinned per new connection. Ordinary rotation preserves
  healthy existing streams; failed/expired/stopped leases close, never replay
  application bytes on a replacement. Rollback is a selection operation, not a
  rollback of durable Stop. The prior member must independently be eligible.
- Automatic rotation has a minimum hold-down and skips missed intervals rather
  than replaying a burst after restart. Daily uses the daemon's civil date;
  a skipped DST minute is skipped and a repeated minute does not cause replay.
  If all members are unavailable, the endpoint stays blocked.
- The running WireGuard child is pinned by Linux pidfd or a cloned Windows
  process handle; it is checked around connection and handshake to reduce
  accidental local port reuse. This is not a cryptographic socket-owner check.
  Use a trusted machine: same-user/local-admin processes and client-side
  direct fallbacks are outside the trust boundary.
- Custom upstream credentials are held privately; no credential in IPC, args,
  public metadata, dashboard or logs. Per-group metadata uses a versioned
  separate sidecar and old v1 registry remains intact. Unknown/corrupt state
  does not authorize a route. A group publication write failure blocks routing
  until explicit restart/recovery.
- Local proof: pure policy, actual loopback proxy protocols, synthetic verified
  health through manager group listener, and isolated HTTPS traffic from
  curl through both group ports via authenticated SOCKS5 and HTTP CONNECT
  upstreams (wrong authentication refuses save, valid import, Start/probe,
  eligible backup selection, duplicate Start, durable Stop and port restore).
  TLS trust in the test uses only a generated fixture certificate.
  Native IPC smoke only where available. Windows CI also exercises provider
  label persistence, scheduled group restoration, durable Stop, both local
  protocols refusing an unverified route and removal of group endpoints.
  This does not claim commercial provider DNS/leak proof, native Windows
  execution, production throughput, TUI responsiveness under 50 live proxies,
  or target-mini-PC soak/CPU acceptance.

## Rollback

Stop the daemon before switching to the prior installed release. Keep the
private state directory and both old/new software releases; do not remove
provider keys or sidecars by hand. v0.1 ignores group-specific sidecars
and does not provide the v0.2 group endpoint, so update client endpoints back
to independent instance ports before reverting. A v0.2 restart restores
group policy, not previously trusted health. Never auto-merge/deploy.
