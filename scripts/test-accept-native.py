#!/usr/bin/env python3
"""Unit and process-boundary regressions for accept-native.py (no provider credentials)."""
from __future__ import annotations

from contextlib import ExitStack
import importlib.util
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
from unittest.mock import patch

path = Path(__file__).with_name("accept-native.py")
spec = importlib.util.spec_from_file_location("trendproxy_accept", path)
assert spec and spec.loader
accept = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = accept
spec.loader.exec_module(accept)


class AcceptanceChecks(unittest.TestCase):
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
import json, signal, subprocess, sys, time
stop = False
def shutdown(_signum, _frame):
    global stop
    stop = True
signal.signal(signal.SIGTERM, shutdown)
children = []
try:
    for args in json.loads(sys.argv[1]):
        children.append(subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    while not stop:
        for proc in children: proc.poll()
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
            fleet.process = subprocess.Popen(
                [sys.executable, "-c", wrapper, json.dumps(commands)],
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
                    crashed, pid = accept.crash_isolation(fleet, rows, None, None)
                    self.assertEqual(crashed.id, rows[0].id)
                    self.assertEqual(pid, processes[crashed.id][0])
                    self.assertTrue(accept.exited(processes[crashed.id][1]))
                    self.assertTrue(all(not accept.exited(processes[row.id][1]) for row in rows[1:]))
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
