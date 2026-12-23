# Acceptance gates

Base: `68647b24317edd1a38414af4c0eff9771d85d0e1` (README-only).

- [x] G1 local/simulation: pinned engine, private registry, profile import/ports and independent process lifecycle; real pinned no-peer 3-process loopback tests and upstream peer fixtures.
- [ ] G1 native: actual user daemon Unix socket and provider exit-IP/DNS evidence. Three real encrypted lab tunnels verified independently at manager core, not via native IPC. Cloud AF_UNIX EPERM blocks native manager IPC. No Surfshark credentials or live target machine available.
- [x] G2 code/local: bounded concurrent lifecycle, durable Stop, local link-aware recovery, log retention, preview/CRUD, TUI keyboard/mouse and real demo PTY captures at 80x24/120x32/160x45.
- [ ] G2 native: actual end-to-end TUI/IPC control, user service, logout/reboot and live health/probe.
- [x] G3 preflight: reversible nonprivileged installer, unit syntax check, CI definition, isolated actual engine scaling samples (3/10/20/50 no-peer), routing digest unchanged in local no-peer test.
- [ ] G3 target: Ubuntu mini PC, real connected traffic/latency/IP/DNS, manager idle/RSS, total CPU, native service recovery and 72h soak. Optional pinned engine overlay now measures inner-IP RX/TX; stock remains unknown.
- [x] G3 local cross-platform implementation: Linux source/offline installers, Windows private NTFS/pipe/job, per-user installer and explicit startup helper, CI definitions.
- [ ] G3 native platform matrix: Windows x64, Ubuntu and CachyOS/Arch x64 installer, daemon IPC, recovery, service/startup, update/rollback/uninstall. Cross-static checks are not native runtime.
- [ ] PR gate: native evidence and remaining scope acceptance, reviewer clearance and GitHub write access. Never auto-merge or deploy.

See [journal](NHAT_KY.md) for exact local commits and [benchmark](BENCHMARK.md) for limitations. Local test success is not native acceptance, push, or deployment.

## Independent review of d03f87f (2026-12-23)
- [x] L1 local code/regression: daemon ownership retained through admission close, child reap attempts, jobs/client/log drain; fail-closed marker on unconfirmed reap.
- [ ] L1 native competing-start test, including Windows IPC and service lifecycle (fixture exists; AF_UNIX EPERM here).
- [x] L1 Linux uninstall safety: active/enabled/custom and unowned unit refusal, explicit managed removal preserving private data and release backups; fake systemctl regression.
- [x] L1 ETXTBSY fixture RCA and regression stress; no retry of whole suite.
- [x] L1 Encrypted lab peer outage with live engine, surviving traffic and canary; provider DNS/leak not claimed; explicit inner-IP and CPU/core labels.
- Native OS lifecycle, provider leak/recovery, and target soak/performance are separate open gates. No PR/push until authorized.
