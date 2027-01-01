#!/usr/bin/env python3
"""Unit and process-boundary regressions for accept-native.py (no provider credentials)."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

path = Path(__file__).with_name("accept-native.py")
spec = importlib.util.spec_from_file_location("trendproxy_accept", path)
assert spec and spec.loader
accept = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = accept
spec.loader.exec_module(accept)


class AcceptanceChecks(unittest.TestCase):
    def test_single_profile_fixture_does_not_claim_survivor_isolation(self):
        with tempfile.TemporaryDirectory(prefix="tp-one-") as temp:
            _, profiles = accept.fixture_profiles(Path(temp), count=1)
            self.assertEqual(len(list(profiles.glob("*.conf"))), 1)
        self.assertEqual(accept.survivor_evidence(1, True),
                         "not tested (single profile)")
        self.assertEqual(accept.survivor_evidence(3, True),
                         "pass (2 live proxy paths)")
        self.assertEqual(accept.survivor_evidence(3, False),
                         "pass (2 fixture listeners)")

    def test_provider_import_commands_bind_same_explicit_pins(self):
        profile = Path("/private/profiles")
        args = accept.argparse.Namespace(provider="surfshark",
                                         endpoint_ip=["vpn.example=192.0.2.1"])
        preview, confirm = accept.import_commands(args, profile, 123)
        self.assertEqual(preview, ["provider", "preview", "surfshark", str(profile),
                                   "--group", "acceptance", "--endpoint-ip",
                                   "vpn.example=192.0.2.1"])
        self.assertEqual(confirm, ["provider", "import", "surfshark", str(profile),
                                   "--group", "acceptance", "--endpoint-ip",
                                   "vpn.example=192.0.2.1", "--token", "123"])
        args.provider, args.endpoint_ip = None, []
        preview, confirm = accept.import_commands(args, profile, 123)
        self.assertEqual(preview[0], "preview-import")
        self.assertEqual(confirm[0], "import")
        self.assertNotIn("--endpoint-ip", confirm)

    def test_single_profile_cli_options_are_explicit(self):
        with patch.object(sys, "argv", ["accept-native.py", "--fixture", "--count", "1"]):
            args = accept.parse_args()
            self.assertEqual(args.count, 1)
            self.assertTrue(args.fixture)
        with patch.object(sys, "argv", ["accept-native.py", "--fixture", "--count", "10"]):
            with self.assertRaises(SystemExit), patch("sys.stderr", io.StringIO()):
                accept.parse_args()

    def test_success_status_is_for_checks_run_not_full_provider_gate(self):
        for fixture in (False, True):
            report = accept.acceptance_report(fixture)
            report["status"] = "passed"  # main sets this after successful checks
            self.assertEqual(report["status_scope"], "performed_checks_only")
            self.assertIs(report["provider_gate_complete"], False)
            self.assertTrue(report["checks"]["host_dns_leak_capture"].startswith("not tested"))
            self.assertTrue(report["checks"]["provider_peer_traffic_recovery"].startswith("not tested"))

    def test_https_probe_requires_explicit_hostname_and_no_secrets(self):
        self.assertEqual(accept.checked_url("https://test.example/ip"), "https://test.example/ip")
        for url in (
            "http://test.example/ip",
            "https://user:secret@test.example/ip",
            "https://test.example/ip?token=dont-print",
            "https://test.example/#fragment",
            "https://127.0.0.1/ip",
            "https://test.example\\@other.example/ip",
            "https://test.example/\nip",
        ):
            with self.subTest(url=url), self.assertRaises(accept.Failed):
                accept.checked_url(url)

    def test_requests_pin_the_local_proxy_and_disable_host_bypass(self):
        for scheme, prefix in (("socks5h", "socks5h"), ("connect", "http")):
            cmd = accept.curl_argv(Path("/usr/bin/curl"), scheme, 20000, "https://test.example/ip")
            self.assertEqual(cmd[:2], ["/usr/bin/curl", "--disable"])
            self.assertEqual(cmd[cmd.index("--proxy") + 1], f"{prefix}://127.0.0.1:20000")
            self.assertEqual(cmd[cmd.index("--noproxy") + 1], "")
            self.assertEqual(cmd[cmd.index("--proto") + 1], "=https")
            self.assertNotIn("--location", cmd)
            self.assertNotIn("--insecure", cmd)
            self.assertEqual("--proxytunnel" in cmd, scheme == "connect")

    def test_probe_receipt_requires_proxy_connection_and_plain_ip(self):
        verdict = accept.parse_probe(b"2001:db8::3\n200 200 127.0.0.1 20000 0.022\n", "connect", 20000)
        self.assertEqual(str(verdict.ip), "2001:db8::3")
        self.assertAlmostEqual(verdict.ttfb_ms, 22.0)
        for data, scheme in (
            (b"192.0.2.3\n200 000 127.0.0.1 20000 0.015\n", "connect"),
            (b"192.0.2.3\n200 000 198.51.100.2 443 0.015\n", "socks5h"),
            (b"192.0.2.3\n302 000 127.0.0.1 20000 0.015\n", "socks5h"),
            (b"not an ip\n200 000 127.0.0.1 20000 0.015\n", "socks5h"),
            (b"192.0.2.3\n200 000 127.0.0.1 20000 nan\n", "socks5h"),
        ):
            with self.subTest(scheme=scheme, data=data), self.assertRaises(accept.Failed):
                accept.parse_probe(data, scheme, 20000)

    def test_dns_peer_loss_and_crash_recovery_have_distinct_evidence(self):
        checks = accept.provider_gate_defaults(fixture=False)
        self.assertEqual(checks["proxy_delegated_hostname_resolution"], "not tested")
        self.assertEqual(checks["host_dns_leak_capture"], "not tested (no host DNS capture)")
        self.assertEqual(checks["provider_peer_loss_while_engine_alive"], "not tested")
        self.assertEqual(checks["provider_peer_traffic_recovery"], "not tested")
        self.assertEqual(checks["engine_crash_proxy_traffic_recovery"], "not tested")
        report = {"checks": checks}
        probe = accept.Probe(ipaddress.ip_address("192.0.2.3"), 15.0)
        accept.record_provider_probes(report, [probe], [probe], host_ip=None)
        self.assertEqual(checks["distinct_exit_ip_count"], 1)
        self.assertEqual(checks["proxy_delegated_hostname_resolution"],
                         "pass (SOCKS5h and CONNECT hostnames)")
        self.assertEqual(checks["supplied_host_ip_contrast"], "not tested (no host IP supplied)")
        self.assertEqual(checks["host_dns_leak_capture"], "not tested (no host DNS capture)")
        self.assertEqual(checks["provider_peer_loss_while_engine_alive"], "not tested")
        self.assertEqual(checks["engine_crash_proxy_traffic_recovery"], "not tested")
        self.assertNotIn("192.0.2.3", json.dumps(report))

    def test_host_ip_contrast_requires_matching_address_family(self):
        v4 = ipaddress.ip_address("192.0.2.11")
        v6 = ipaddress.ip_address("2001:db8::11")
        direct = ipaddress.ip_address("192.0.2.42")
        self.assertEqual(accept.host_ip_contrast({v6}, direct),
                         "not tested (no same-family comparison)")
        self.assertEqual(accept.host_ip_contrast({v4, v6}, direct),
                         "partial (same-family replies only)")
        self.assertEqual(accept.host_ip_contrast({v4}, direct), "pass")
        with self.assertRaises(accept.Failed) as caught:
            accept.host_ip_contrast({v4, direct, v6}, direct)
        self.assertNotIn(str(direct), str(caught.exception))

    def test_crash_traffic_recovery_requires_both_proxy_protocols(self):
        row = accept.Row("alpha", 20000, 20001, 20002, "running", True)
        curl, url = Path("/usr/bin/curl"), "https://test.example/ip"
        probe = accept.Probe(ipaddress.ip_address("192.0.2.3"), 15.0)
        checks = accept.provider_gate_defaults(fixture=False)
        with patch.object(accept, "probe_one", side_effect=[probe, accept.Failed("connect failed")]):
            with self.assertRaises(accept.Failed):
                accept.verify_engine_crash_traffic_recovery(checks, curl, url, row, host_ip=None)
        self.assertEqual(checks["engine_crash_proxy_traffic_recovery"], "not tested")
        with patch.object(accept, "probe_one", return_value=probe) as request:
            accept.verify_engine_crash_traffic_recovery(checks, curl, url, row, host_ip=None)
        self.assertEqual([call.args[2] for call in request.call_args_list], ["socks5h", "connect"])
        self.assertTrue(checks["engine_crash_proxy_traffic_recovery"].startswith("pass"))
        self.assertEqual(checks["provider_peer_traffic_recovery"], "not tested")

    def test_route_comparison_ignores_only_live_timer_counters(self):
        a = [{"dst": "default", "gateway": "192.0.2.1", "expires": 8}, {"dst": "192.0.2.0/24", "dev": "eth0"}]
        b = [{"dev": "eth0", "dst": "192.0.2.0/24"}, {"expires": 3, "gateway": "192.0.2.1", "dst": "default"}]
        self.assertEqual(accept.route_records(json.dumps(a).encode()), accept.route_records(json.dumps(b).encode()))
        b[1]["gateway"] = "192.0.2.2"
        self.assertNotEqual(accept.route_records(json.dumps(a).encode()), accept.route_records(json.dumps(b).encode()))

    def test_pid_identity_requires_exact_parent_executable_config_and_ports(self):
        root = Path("/tmp/accept-unit")
        row = accept.Row("alpha", 20000, 20001, 20002, "running", True)
        engine = root / "wgproxyrs"
        expected = [
            str(engine), "--config", str(root / "state/configs/alpha.conf"), "--bind", "127.0.0.1:20000",
            "--http-bind", "127.0.0.1:20001", "--info-bind", "127.0.0.1:20002",
        ]
        self.assertTrue(accept.matches_child(7, 7, engine, expected, engine, root / "state", row, False))
        self.assertFalse(accept.matches_child(8, 7, engine, expected, engine, root / "state", row, False))
        self.assertFalse(accept.matches_child(7, 7, Path("/bin/sleep"), expected, engine, root / "state", row, False))
        wrong = expected[:]
        wrong[2] = str(root / "other/configs/alpha.conf")
        self.assertFalse(accept.matches_child(7, 7, engine, wrong, engine, root / "state", row, False))
        wrong = expected[:]
        wrong[4] = "127.0.0.1:20003"
        self.assertFalse(accept.matches_child(7, 7, engine, wrong, engine, root / "state", row, False))

    def test_direct_child_inventory_includes_omitted_sibling_despite_expected_length(self):
        def entries(path):
            if path == Path("/proc/7/task"):
                return iter([Path("/proc/7/task/7")])
            self.assertEqual(path, Path("/proc"))
            return iter(Path("/proc") / str(pid) for pid in (7, 10, 11, 12, 13))

        def children(path, mode):
            self.assertEqual(path, Path("/proc/7/task/7/children"))
            self.assertEqual(mode, "rb")
            # Looks sufficient for two expected children, but a third owned
            # child was omitted from this non-atomic fast inventory.
            return io.BytesIO(b"10 11")

        def fields(pid):
            return (7 if pid != 13 else 8, 123, 0, 1)

        with patch.object(Path, "iterdir", entries), patch.object(Path, "open", children), \
                patch.object(accept, "proc_fields", side_effect=fields):
            self.assertEqual(accept.direct_children(7), {10, 11, 12})

    def test_pending_inventory_never_allows_duplicate_or_missing_survivor(self):
        root = Path("/tmp/accept-unit")
        engine = root / "wgproxyrs"
        fleet = accept.Fleet(root, root / "trendproxy", engine, None, False)
        fleet.process = Mock(pid=7)
        fleet.process.poll.return_value = None
        rows = [
            accept.Row("alpha", 20000, 20001, 20002, "running", True),
            accept.Row("beta", 20003, 20004, 20005, "running", True),
        ]

        def args(row):
            return engine, [
                str(engine), "--config", str(fleet.state / "configs" / (row.id + ".conf")),
                "--bind", f"127.0.0.1:{row.socks}", "--http-bind", f"127.0.0.1:{row.http}",
                "--info-bind", f"127.0.0.1:{row.info}",
            ]

        argv = {10: args(rows[0]), 11: args(rows[1]), 12: args(rows[0])}
        with patch.object(accept, "proc_fields", side_effect=lambda pid: (7, pid, 0, 1)), \
                patch.object(accept, "child_argv", side_effect=argv.__getitem__), \
                patch.object(accept.os, "pidfd_open", side_effect=lambda pid: pid + 100), \
                patch.object(accept.os, "close"), patch.object(accept, "exited", return_value=False):
            with patch.object(accept, "direct_children", return_value=[11]):
                with fleet.engines(rows, pending="alpha") as owned:
                    self.assertEqual(set(owned), {"beta"})
                with self.assertRaisesRegex(accept.Failed, "could not prove"):
                    with fleet.engines(rows):
                        self.fail("normal inventory must not accept missing alpha")
            with patch.object(accept, "direct_children", return_value=[10]):
                with self.assertRaisesRegex(accept.Failed, "could not prove"):
                    with fleet.engines(rows, pending="alpha"):
                        self.fail("missing beta must never pend")
            with patch.object(accept, "direct_children", return_value=[10, 11, 12]):
                with self.assertRaisesRegex(accept.Failed, "more than one"):
                    with fleet.engines(rows, pending="alpha"):
                        self.fail("duplicate alpha must never pend")

            # An additional engine using alpha's config but different ports
            # must not be hidden just because it fails the exact argv match.
            argv[12][1][4] = "127.0.0.1:20006"
            with patch.object(accept, "direct_children", return_value=[10, 11, 12]):
                with self.assertRaisesRegex(accept.Failed, "unexpected owned engine"):
                    with fleet.engines(rows, pending="alpha"):
                        self.fail("unexpected extra engine must never be ignored")
            # A short config validator legitimately belongs to the daemon.
            argv[12] = (engine, [str(engine), "--config",
                                str(fleet.state / "configs/alpha.conf"), "--check"])
            with patch.object(accept, "direct_children", return_value=[10, 11, 12]):
                with fleet.engines(rows) as owned:
                    self.assertEqual(owned, {"alpha": (10, 110), "beta": (11, 111)})
            argv[12] = None
            with patch.object(accept, "direct_children", return_value=[10, 11, 12]):
                with self.assertRaisesRegex(accept.Failed, "cannot identify live owned child"):
                    with fleet.engines(rows):
                        self.fail("an unidentifiable live child cannot rule out duplicates")
                # A transient child that has actually exited need not prevent
                # proving the two remaining identities; poll its pidfd, not a delay.
                with patch.object(accept, "exited", side_effect=lambda fd, *_: fd == 112):
                    with fleet.engines(rows) as owned:
                        self.assertEqual(set(owned), {"alpha", "beta"})

    def test_recovery_rejects_survivor_replacement_and_hard_inventory_error_without_retry(self):
        rows = [
            accept.Row("alpha", 20000, 20001, 20002, "running", True),
            accept.Row("beta", 20003, 20004, 20005, "running", True),
        ]
        original = {"alpha": (10, 110), "beta": (11, 111)}

        @contextmanager
        def unrelated_replacement(_rows, pending):
            self.assertEqual(pending, "alpha")
            yield {"beta": (22, 122)}

        @contextmanager
        def duplicate(_rows, pending):
            raise accept.Failed("more than one owned process for an instance")
            yield

        for inventory, message in (
            (unrelated_replacement, "surviving engine changed identity"),
            (duplicate, "more than one"),
        ):
            fleet = Mock()
            fleet.rows.return_value = rows
            fleet.engines.side_effect = inventory
            with patch.object(accept, "exited", side_effect=lambda fd: fd == 110), \
                    patch.object(accept.time, "sleep") as sleep:
                with self.assertRaisesRegex(accept.Failed, message) as caught:
                    with accept.wait_recovered(fleet, rows, rows[0], original):
                        self.fail("recovery may not accept a replaced survivor or a duplicate")
                self.assertNotIsInstance(caught.exception, accept.RecoveryTimeout)
                fleet.engines.assert_called_once()
                sleep.assert_not_called()

    def test_real_engine_replacement_must_have_all_listeners_before_ready(self):
        rows = [
            accept.Row("alpha", 20000, 20001, 20002, "running", True, "up"),
            accept.Row("beta", 20003, 20004, 20005, "running", True, "up"),
        ]
        original = {"alpha": (10, 110), "beta": (11, 111)}
        replacement = {"alpha": (12, 112), "beta": (11, 111)}
        @contextmanager
        def inventory(_rows, pending):
            self.assertEqual(pending, "alpha")
            yield replacement
        fleet = Mock()
        fleet.fixture = False
        fleet.rows.return_value = rows
        fleet.engines.side_effect = inventory
        with patch.object(accept, "exited", side_effect=lambda fd: fd == 110), \
                patch.object(accept, "tcp_open", side_effect=[True, True, False, True, True, True]) as tcp, \
                patch.object(accept.time, "sleep") as sleep:
            with accept.wait_recovered(fleet, rows, rows[0], original, tunnel=True) as (_, owned):
                self.assertEqual(owned, replacement)
                self.assertEqual(fleet.rows.call_count, 2)
                self.assertEqual([call.args[0] for call in tcp.call_args_list],
                                 [20000, 20001, 20002, 20000, 20001, 20002])
                sleep.assert_called_once()

    def test_manual_fixture_fallback_requires_explicit_waiting_host_link(self):
        rows = [
            accept.Row("alpha", 20000, 20001, 20002, "running", True),
            accept.Row("beta", 20003, 20004, 20005, "running", True),
        ]
        original = {"alpha": (10, 110), "beta": (11, 111)}

        @contextmanager
        def missing_target(_rows, pending):
            self.assertEqual(pending, "alpha")
            yield {"beta": (11, 111)}

        for status, link, recovery, permit in (
            ("running", "down", "waiting_host_link", False),
            ("stopped", "unknown", "scheduled", False),
            ("stopped", "down", "rate_limited", False),
            ("stopped", "down", "waiting_host_link", True),
        ):
            with self.subTest(status=status, link=link, recovery=recovery):
                fleet = Mock()
                fleet.rows.return_value = [replace(rows[0], process=status, host_link=link,
                                                  recovery=recovery), rows[1]]
                fleet.engines.side_effect = missing_target
                now = 100.0

                def advance(duration):
                    nonlocal now
                    now += duration

                with patch.object(accept, "exited", side_effect=lambda fd: fd == 110), \
                        patch.object(accept.time, "monotonic", side_effect=lambda: now), \
                        patch.object(accept.time, "sleep", side_effect=advance):
                    with self.assertRaises(accept.RecoveryTimeout) as caught:
                        with accept.wait_recovered(fleet, rows, rows[0], original, seconds=1):
                            self.fail("missing target cannot be a successful recovery")
                    self.assertIs(caught.exception.waiting_host_link, permit)

    def test_bounded_subprocess_does_not_echo_captured_output(self):
        code = 'import sys; sys.stdout.write("PRIVATE-CANARY" * 10000); sys.stderr.write("PRIVATE-CANARY")'
        with self.assertRaises(accept.Failed) as cm:
            accept.capture([sys.executable, "-c", code], timeout=4, limit=1024)
        self.assertNotIn("PRIVATE-CANARY", str(cm.exception))

    def test_preflight_permission_denial_is_blocked_not_pass(self):
        with patch.object(socket, "socket", side_effect=PermissionError(1, "fixture denial")):
            with self.assertRaises(accept.Blocked):
                accept.unix_socket_preflight(Path("/tmp/accept-nonexistent-unit"))

    def test_three_owned_local_children_and_one_pidfd_crash(self):
        if not hasattr(accept.os, "pidfd_open") or not hasattr(accept.signal, "pidfd_send_signal"):
            self.skipTest("Linux pidfd unavailable")
        with tempfile.TemporaryDirectory(prefix="tp-unit-") as temp:
            root = Path(temp)
            engine, profiles = accept.fixture_profiles(root)
            state = root / "state"
            (state / "configs").mkdir(parents=True)
            rows = []
            with ExitStack() as stack:
                # Reserve distinct ephemeral ports while building the fixture.
                for index in (11, 12, 13):
                    profile = f"fixture-{index}"
                    shutil.copyfile(profiles / f"{profile}.conf", state / "configs" / f"{profile}.conf")
                    ports = []
                    for _ in range(3):
                        listener = stack.enter_context(socket.socket())
                        listener.bind(("127.0.0.1", 0))
                        ports.append(listener.getsockname()[1])
                    rows.append(accept.Row(profile, *ports, "running", True))

            wrapper = """
import json, pathlib, signal, subprocess, sys, time
stop = False
def shutdown(_signum, _frame):
    global stop
    stop = True
signal.signal(signal.SIGTERM, shutdown)
children = []
commands = json.loads(sys.argv[1])
allow_replacement = pathlib.Path(sys.argv[2])
replaced = False
try:
    for args in commands:
        children.append(subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    while not stop:
        for proc in children: proc.poll()
        if not replaced and children[0].poll() is not None and allow_replacement.exists():
            children.append(subprocess.Popen(commands[0], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            replaced = True
        time.sleep(0.02)
finally:
    for proc in children:
        if proc.poll() is None: proc.terminate()
    for proc in children: proc.wait(timeout=5)
"""
            commands = [
                [str(engine), "--config", str(state / "configs" / (row.id + ".conf")),
                 "--bind", f"127.0.0.1:{row.socks}", "--http-bind", f"127.0.0.1:{row.http}",
                 "--info-bind", f"127.0.0.1:{row.info}"]
                for row in rows
            ]
            fleet = accept.Fleet(root, Path(sys.executable), engine, None, True)
            permission = root / "allow-replacement"
            fleet.process = subprocess.Popen(
                [sys.executable, "-c", wrapper, json.dumps(commands), str(permission)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                preexec_fn=accept.detach_guard(),
            )
            try:
                deadline = time.monotonic() + 6
                while not all(accept.tcp_open(row.info) for row in rows):
                    self.assertIsNone(fleet.process.poll())
                    self.assertLess(time.monotonic(), deadline, "fixture failed to bind")
                    time.sleep(0.04)
                with fleet.engines(rows) as processes:
                    self.assertEqual(len(processes), 3)
                    crashed, pid = accept.crash_isolation(fleet, rows, None, None, processes)
                    self.assertEqual(crashed.id, rows[0].id)
                    self.assertEqual(pid, processes[crashed.id][0])
                    self.assertTrue(accept.exited(processes[crashed.id][1]))
                    self.assertTrue(all(not accept.exited(processes[row.id][1]) for row in rows[1:]))
                    observations = 0
                    def cached_rows():
                        nonlocal observations
                        observations += 1
                        # The daemon List can still show the pre-crash "running"
                        # view. Keep the replacement impossible on the first list.
                        if observations == 2:
                            permission.touch()
                        return rows
                    with patch.object(fleet, "rows", side_effect=cached_rows):
                        with accept.wait_recovered(fleet, rows, crashed, processes, seconds=6) as (recovered, replacement):
                            self.assertEqual(recovered, rows)
                            self.assertGreaterEqual(observations, 2)
                            self.assertNotEqual(replacement[crashed.id][0], pid)
                            self.assertEqual(
                                [replacement[r.id][0] for r in rows[1:]],
                                [processes[r.id][0] for r in rows[1:]],
                            )
            finally:
                fleet.shutdown(strict=False)

    def test_cli_rejects_duplicate_ports_before_any_process_management(self):
        rows = [
            {"id": "alpha", "socks_port": 20000, "http_port": 20001, "info_port": 20002,
             "process": "stopped", "desired_running": False},
            {"id": "beta", "socks_port": 20003, "http_port": 20004, "info_port": 20002,
             "process": "stopped", "desired_running": False},
        ]
        with self.assertRaises(accept.Failed):
            accept.parse_rows(rows)


if __name__ == "__main__":
    unittest.main()
