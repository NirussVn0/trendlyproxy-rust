#!/usr/bin/env python3
"""One-command TrendProxy Linux x64 acceptance; prints only redacted JSON.

Live mode needs authorized .conf profiles and an HTTPS hostname you control
that returns a single plain IP. Fixture mode tests native daemon/IPC/processes
without VPN or provider traffic. No service install, sudo, or route writes.
Live HTTPS and engine-crash results do not prove host DNS capture or recovery
from an upstream peer outage while its local engine stays alive.
Exit zero means the performed checks passed, not that the provider gate closed.
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import dataclass
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import pty
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import termios
import time
from urllib.parse import urlsplit


class Failed(Exception):
    """A check ran and failed. Messages must be fixed/redacted."""


class Blocked(Exception):
    """A prerequisite prevented the requested acceptance run."""


class RecoveryTimeout(Failed):
    """Only an incomplete expected replacement (not an identity mismatch)."""

    def __init__(self, waiting_host_link):
        super().__init__("replacement engine did not become ready and exclusively owned before timeout")
        self.waiting_host_link = waiting_host_link


ENGINE_VERSIONS = (b"wgproxyrs 0.3.0", b"wgproxyrs 0.3.0+trendproxy.metrics.1")
FRAME_LIMIT = 1 << 20
ENV = {"LC_ALL": "C", "PATH": os.defpath}
ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
CANARY = b"TRENDPROXY_FIXTURE_ONLY_SECRET_CANARY"
SECRET_MARKERS = (CANARY, b"PrivateKey", b"PresharedKey", b"[Interface]")
FIXTURE = Path(__file__).resolve().parent.parent / "tests/fixtures/mock_engine.py"


def check(ok, reason):
    if not ok:
        raise Failed(reason)


def capture(argv, *, timeout=15, limit=FRAME_LIMIT):
    """No stdout/stderr from child commands is emitted by this runner."""
    try:
        child = subprocess.Popen(
            argv, env=ENV, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
    except OSError:
        raise Failed("could not start required subprocess") from None
    deadline = time.monotonic() + timeout
    output = bytearray()
    try:
        assert child.stdout is not None
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([child.stdout], [], [], left)[0]:
                raise Failed("subprocess timed out")
            chunk = os.read(child.stdout.fileno(), min(8192, limit + 1 - len(output)))
            if not chunk:
                break
            output.extend(chunk)
            check(len(output) <= limit, "subprocess output exceeded bound")
        try:
            rc = child.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise Failed("subprocess timed out") from None
        return rc, bytes(output)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        if child.stdout is not None:
            child.stdout.close()


def absolute_executable(value, default):
    candidate = value or shutil.which(default)
    if candidate is None:
        raise Blocked("required executable not found; provide the artifact path")
    try:
        resolved = Path(candidate).resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise Blocked("required artifact is not an executable regular file")
        return resolved
    except OSError:
        raise Blocked("required artifact unavailable") from None


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as reader:
        for chunk in iter(lambda: reader.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def unix_socket_preflight(root):
    path = root / "probe.sock"
    try:
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            listener.listen()
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(1)
                client.connect(str(path))
                with listener.accept()[0]:
                    pass
    except OSError as error:
        raise Blocked(f"private Unix socket unavailable (errno {error.errno})") from None
    finally:
        path.unlink(missing_ok=True)


def kernel_preflight():
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        raise Blocked("this acceptance runner requires Linux x64")
    if os.geteuid() == 0:
        raise Blocked("run as a non-root desktop user")
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise Blocked("Python and Linux kernel with pidfd support required (no PID fallback)")
    try:
        os.close(os.pidfd_open(os.getpid()))
    except OSError as error:
        raise Blocked(f"pidfd unavailable (errno {error.errno}); no PID fallback") from None


def json_data(raw):
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError):
        raise Failed("invalid JSON receipt") from None


def route_records(raw, *, preserve_order=False):
    records = json_data(raw)
    check(isinstance(records, list), "unrecognized route snapshot")
    # Volatile timers/counters do not change the effective route. Keep all
    # static route/policy fields and preserve nested multipath ordering.
    keys = {"expires", "used", "lastuse", "users", "refcnt"}

    def clean(value):
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items() if k not in keys}
        if isinstance(value, list):
            return [clean(v) for v in value]
        return value

    normalized = [json.dumps(clean(row), sort_keys=True, separators=(",", ":")) for row in records]
    return normalized if preserve_order else sorted(normalized)


def routes_snapshot(ip):
    records = []
    for family in ("-4", "-6"):
        for command in (("route", "show", "table", "all"), ("rule", "show")):
            rc, output = capture([str(ip), "-j", family, *command], timeout=5)
            if rc:
                raise Blocked("cannot read IPv4/IPv6 route and rule snapshots")
            records.append(route_records(output, preserve_order=command[0] == "rule"))
    return records


def checked_url(value):
    # Avoid credentials, shell/curl option injection and unintentional
    # URL expansion. A DNS name is required to exercise delegation.
    check(isinstance(value, str) and 0 < len(value) <= 2048
          and all(33 <= ord(c) <= 126 for c in value) and "\\" not in value,
          "probe URL must be an authorized HTTPS hostname without credentials/query")
    try:
        target = urlsplit(value)
        host = target.hostname or ""
        port = target.port
    except ValueError:
        raise Failed("invalid probe URL") from None
    labels = host.rstrip(".").split(".")
    check(target.scheme == "https" and len(labels) >= 2
          and not any(c in value for c in "#?@")
          and not target.username and not target.password
          and all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                  for label in labels)
          and not all(label.isdigit() for label in labels)
          and (port is None or 1 <= port <= 65535),
          "probe URL must be an authorized HTTPS hostname without credentials/query")
    return value


def curl_argv(curl, scheme, port, url, offline_timeout=False):
    check(scheme in ("socks5h", "connect") and 1 <= port <= 65535, "invalid probe selection")
    proxy = "socks5h" if scheme == "socks5h" else "http"
    return [
        str(curl), "--disable", "--globoff", "--silent", "--fail",
        "--proxy", f"{proxy}://127.0.0.1:{port}", "--noproxy", "",
        "--proto", "=https", "--connect-timeout", "2" if offline_timeout else "5",
        "--max-time", "3" if offline_timeout else "12", "--max-filesize", "128",
        "--write-out", "\n%{http_code} %{http_connect} %{remote_ip} %{remote_port} %{time_starttransfer}\n",
        *(["--proxytunnel"] if scheme == "connect" else []), "--url", url,
    ]


@dataclass(frozen=True)
class Probe:
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    ttfb_ms: float


def parse_probe(output, scheme, port):
    try:
        body, meta = output.strip().rsplit(b"\n", 1)
        status, connect, remote, proxy_port, ttfb = meta.decode("ascii").split()
        result = Probe(ipaddress.ip_address(body.strip().decode("ascii")), float(ttfb) * 1000)
    except (ValueError, UnicodeError):
        raise Failed("probe endpoint did not return a plain IP and valid receipt") from None
    check(status == "200" and connect == ("200" if scheme == "connect" else "000")
          and remote == "127.0.0.1" and proxy_port == str(port)
          and math.isfinite(result.ttfb_ms) and 0 <= result.ttfb_ms <= 12_000,
          "probe did not prove successful HTTPS on the assigned local proxy")
    return result


@dataclass(frozen=True)
class Row:
    id: str
    socks: int
    http: int
    info: int
    process: str
    desired: bool
    tunnel: str = "unknown"
    host_link: str = "unknown"
    recovery: str | None = None


def parse_rows(value):
    check(isinstance(value, list) and len(value) <= 128, "invalid registry rows")
    rows = []
    ids = set()
    ports = set()
    for row in value:
        check(isinstance(row, dict), "invalid registry row")
        key = row.get("id")
        assigned = [row.get(field) for field in ("socks_port", "http_port", "info_port")]
        check(isinstance(key, str) and ID.fullmatch(key) and key not in ids
              and all(type(p) is int and 1 <= p <= 65535 for p in assigned)
              and len(set(assigned)) == 3 and not any(p in ports for p in assigned)
              and type(row.get("desired_running")) is bool,
              "invalid registry identity, desired state or overlapping ports")
        ids.add(key)
        ports.update(assigned)
        rows.append(Row(key, *assigned, row.get("process"), row["desired_running"],
                        row.get("tunnel", "unknown"), row.get("host_link", "unknown"),
                        row.get("recovery")))
    return sorted(rows, key=lambda row: row.id)


def proc_fields(pid):
    try:
        with (Path("/proc") / str(pid) / "stat").open("rb") as handle:
            fields = handle.read(4096).rsplit(b") ", 1)[-1].split()
        return int(fields[1]), int(fields[19]), int(fields[11]) + int(fields[12]), int(fields[21])
    except (IndexError, ValueError, OSError):
        return None


def matches_child(ppid, parent_pid, binary, argv, engine, state, row, fixture):
    if ppid != parent_pid or not argv:
        return False
    expected = [
        str(engine), "--config", str(state / "configs" / (row.id + ".conf")),
        "--bind", f"127.0.0.1:{row.socks}", "--http-bind", f"127.0.0.1:{row.http}",
        "--info-bind", f"127.0.0.1:{row.info}",
    ]
    if fixture:
        return binary == Path("/usr/bin/python3").resolve() and argv[1:] == expected
    return binary == engine and argv == expected


def known_engine_options(binary, argv, engine, fixture):
    """None is not this engine; empty options means malformed engine argv."""
    if fixture:
        if binary == Path("/usr/bin/python3").resolve() and argv[1:2] == [str(engine)]:
            return argv[2:]
        return None
    if binary != engine:
        return None
    return argv[1:] if argv[:1] == [str(engine)] else []


def child_argv(pid):
    path = Path("/proc") / str(pid)
    try:
        with (path / "cmdline").open("rb") as handle:
            raw = handle.read(8193)
        if len(raw) > 8192:
            return None
        exe = (path / "exe").readlink()
        return exe, [os.fsdecode(arg) for arg in raw.rstrip(b"\x00").split(b"\x00")]
    except OSError:
        return None


def direct_children(parent_pid):
    pids = set()
    try:
        for task in (Path("/proc") / str(parent_pid) / "task").iterdir():
            try:
                with (task / "children").open("rb") as handle:
                    data = handle.read(16385)
                check(len(data) <= 16384, "child inventory exceeded bound")
                pids.update(int(pid) for pid in data.split())
            except FileNotFoundError:
                continue
    except (OSError, ValueError):
        # Some kernels omit or virtualize task/*/children. Fall back to
        # numeric kernel PPID only; never inspect an unrelated cmdline.
        pids.clear()
    # task/*/children is not an atomic inventory and can omit live siblings
    # when a child exits. Even a list of the expected LENGTH may omit an
    # additional matching child. Always union with the bounded PPID scan.
    try:
        examined = 0
        for entry in Path("/proc").iterdir():
            if not entry.name.isascii() or not entry.name.isdecimal():
                continue
            examined += 1
            check(examined <= 8192, "process inventory exceeded bound")
            pid = int(entry.name)
            if pid == parent_pid:
                continue
            fields = proc_fields(pid)
            if fields is not None and fields[0] == parent_pid:
                pids.add(pid)
    except OSError:
        raise Failed("cannot verify private daemon child membership") from None
    return pids


def exited(fd, milliseconds=0):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    return bool(poll.poll(milliseconds))


def verify_unreadable_child_exited(pid):
    # /proc exe/cmdline can disappear slightly before pidfd exit readiness.
    # Accept only verified disappearance, not a still-live unknown child
    # that could hide an extra engine. The bounded poll observes exit itself.
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        check(exited(fd, 100), "cannot identify live owned child")
    finally:
        os.close(fd)


def detach_guard():
    # Linux only. Parent is the one harness main thread, never a pool worker.
    # A harness crash must not leave its temporary daemon behind.
    parent = os.getpid()
    prctl = ctypes.CDLL(None).prctl
    prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    prctl.restype = ctypes.c_int

    def configure():
        if prctl(1, signal.SIGTERM, 0, 0, 0) or os.getppid() != parent:  # PR_SET_PDEATHSIG
            os._exit(125)

    return configure


class Fleet:
    def __init__(self, root, manager, engine, url, fixture):
        self.base = [str(manager), "--state-dir", str(root / "state"), "--engine", str(engine)]
        self.state = root / "state"
        self.engine = engine
        self.url = url
        self.fixture = fixture
        self.process = None

    def call(self, *args, timeout=12):
        code, raw = capture([*self.base, *args], timeout=timeout)
        check(not any(mark in raw for mark in SECRET_MARKERS), "secret marker in manager receipt")
        check(code == 0, "manager command failed (raw output withheld)")
        envelope = json_data(raw)
        check(isinstance(envelope, dict) and envelope.get("ok") is True,
              "manager returned a failing receipt")
        return envelope.get("data")

    def rows(self):
        return parse_rows(self.call("list", timeout=4))

    def start(self):
        check(self.process is None, "test daemon already exists")
        command = [*self.base, "daemon"]
        if self.url:
            command.extend(["--probe-url", self.url])
        self.process = subprocess.Popen(
            command, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True, preexec_fn=detach_guard(),
        )
        control = self.state / "control.sock"
        end = time.monotonic() + 10
        while time.monotonic() < end:
            check(self.process.poll() is None, "private daemon exited during startup")
            if control.is_socket():
                meta = control.lstat()
                check(stat.S_ISSOCK(meta.st_mode) and not (meta.st_mode & 0o077)
                      and meta.st_uid == os.geteuid(), "control socket not owner-only")
                # bind precedes chmod; allow the initial private umask mode
                # to settle, but never send a request to an unsafe path.
                if stat.S_IMODE(meta.st_mode) == 0o600:
                    check(stat.S_IMODE(self.state.stat().st_mode) == 0o700
                          and self.state.stat().st_uid == os.geteuid(), "state directory not private")
                    self.rows()
                    return
            time.sleep(0.05)
        raise Failed("private daemon readiness timeout")

    def shutdown(self, strict=True):
        child = self.process
        if child is None:
            return True
        clean = True
        if child.poll() is None:
            child.terminate()
            try:
                clean = child.wait(timeout=30) == 0
            except subprocess.TimeoutExpired:
                clean = False
                child.kill()
                child.wait(timeout=5)
        else:
            clean = False
        self.process = None
        clean = clean and not (self.state / "control.sock").exists()
        if strict:
            check(clean, "daemon did not shut down cleanly or remove its socket")
        return clean

    @contextmanager
    def engines(self, rows, *, pending=None):
        check(self.process is not None and self.process.poll() is None, "test daemon not running")
        parent = self.process.pid
        expected = {row.id for row in rows}
        check(len(expected) == len(rows) and (pending is None or pending in expected),
              "invalid child inventory selection")
        handles = {}
        try:
            for pid in direct_children(parent):
                fields = proc_fields(pid)
                if fields is None:
                    verify_unreadable_child_exited(pid)
                    continue
                if fields[0] != parent:
                    continue
                argv = child_argv(pid)
                if argv is None:
                    verify_unreadable_child_exited(pid)
                    continue
                matched = next(
                    (row for row in rows if matches_child(fields[0], parent, *argv, self.engine,
                                                           self.state, row, self.fixture)), None,
                )
                if matched is None:
                    options = known_engine_options(*argv, self.engine, self.fixture)
                    # Only the engine's bounded non-forwarding subprocesses
                    # may be omitted. Extra engines, including an engine using
                    # a selected config but different ports, are hard defects.
                    check(options is None or options == ["--version"]
                          or (len(options) == 3 and options[0] == "--config" and options[2] == "--check"),
                          "unexpected owned engine invocation")
                    continue
                try:
                    fd = os.pidfd_open(pid)
                except ProcessLookupError:
                    raise Failed("engine identity changed while acquiring pidfd") from None
                # Reverify after opening the stable process handle.
                after = proc_fields(pid)
                verify_argv = child_argv(pid)
                if after is None or after[:2] != fields[:2] or verify_argv != argv or exited(fd):
                    os.close(fd)
                    raise Failed("engine identity changed while acquiring pidfd")
                if matched.id in handles:
                    os.close(fd)
                    raise Failed("more than one owned process for an instance")
                handles[matched.id] = (pid, fd)
            missing = expected - handles.keys()
            # Pending is used solely while waiting for the one deliberately
            # killed instance to be replaced. Every other instance must be
            # present and unique even while that replacement is absent.
            check(not missing or missing == {pending}, "could not prove one owned engine per selected instance")
            check(not any(exited(fd) for _, fd in handles.values()),
                  "engine exited during ownership inventory")
            yield handles
        finally:
            for _, fd in handles.values():
                os.close(fd)


def verify_tui(fleet):
    fd, tty = pty.openpty()
    process = None
    try:
        initial = termios.tcgetattr(tty)
        fcntl.ioctl(tty, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 120, 0, 0))

        def controlling_terminal():
            os.setsid()
            fcntl.ioctl(tty, termios.TIOCSCTTY, 0)

        process = subprocess.Popen(
            [*fleet.base, "tui"], env={**ENV, "TERM": "xterm-256color"},
            stdin=tty, stdout=tty, stderr=tty, preexec_fn=controlling_terminal,
        )
        output = bytearray()
        deadline = time.monotonic() + 8
        while b"DAEMON CONNECTED" not in output or b"Q Detach" not in output:
            check(process.poll() is None and time.monotonic() < deadline, "native dashboard did not connect")
            if select.select([fd], [], [], 0.1)[0]:
                output.extend(os.read(fd, 65536))
            check(len(output) <= FRAME_LIMIT, "native dashboard transcript exceeded bound")
        os.write(fd, b"q")
        try:
            check(process.wait(timeout=5) == 0, "dashboard exited unsuccessfully")
        except subprocess.TimeoutExpired:
            raise Failed("dashboard detach timed out") from None
        check(termios.tcgetattr(tty) == initial and fleet.process.poll() is None,
              "dashboard detach did not restore terminal or preserve daemon")
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(fd)
        os.close(tty)


def tcp_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.4):
            return True
    except OSError:
        return False


def probe_one(curl, url, scheme, row, expect_closed=False):
    port = row.socks if scheme == "socks5h" else row.http
    code, raw = capture(curl_argv(curl, scheme, port, url, expect_closed), timeout=14, limit=1024)
    if expect_closed:
        check(code == 7, "crashed/stopped proxy did not refuse local TCP connection")
        return None
    check(code == 0, "authorized HTTPS request through a proxy failed")
    return parse_probe(raw, scheme, port)


def wave(curl, url, rows, scheme):
    with ThreadPoolExecutor(max_workers=len(rows)) as workers:
        return list(workers.map(lambda row: probe_one(curl, url, scheme, row), rows))


def provider_gate_defaults(fixture):
    not_tested = "not tested (fixture)" if fixture else "not tested"
    return {
        "provider_exit_ip_observation": not_tested,
        "proxy_delegated_hostname_resolution": not_tested,
        "host_dns_leak_capture": "not tested (no host DNS capture)",
        "supplied_host_ip_contrast": not_tested,
        "provider_peer_loss_while_engine_alive": not_tested,
        "provider_peer_traffic_recovery": not_tested,
        "engine_crash_proxy_traffic_recovery": not_tested,
    }


def acceptance_report(fixture):
    return {
        "schema": 1, "mode": "native_fixture" if fixture else "authorized_live_profiles",
        "platform": {"os": platform.system(), "arch": platform.machine(), "kernel": platform.release()},
        "checks": provider_gate_defaults(fixture), "status": "failed",
        "status_scope": "performed_checks_only", "provider_gate_complete": False,
    }


def host_ip_contrast(observed, host_ip):
    if host_ip is None:
        return "not tested (no host IP supplied)"
    same_family = {address for address in observed if address.version == host_ip.version}
    if not same_family:
        return "not tested (no same-family comparison)"
    check(host_ip not in same_family, "probe returned the supplied direct-host IP")
    return "pass" if same_family == observed else "partial (same-family replies only)"


def record_provider_probes(report, socks, http, host_ip):
    check(bool(socks) and len(socks) == len(http), "missing HTTPS probe samples")
    combined = socks + http
    observed = {item.ip for item in combined}
    contrast = host_ip_contrast(observed, host_ip)
    report["checks"].update(
        simultaneous_socks5h_https_requests=len(socks),
        simultaneous_http_connect_https_requests=len(http),
        proxy_delegated_hostname_resolution="pass (SOCKS5h and CONNECT hostnames)",
        provider_exit_ip_observation="pass (via the authorized HTTPS endpoint)",
        distinct_exit_ip_count=len(observed),
        supplied_host_ip_contrast=contrast,
    )
    report["probe_ttfb_ms"] = {
        "samples": len(combined), "p50": percentile([p.ttfb_ms for p in combined], 0.5),
        "p95": percentile([p.ttfb_ms for p in combined], 0.95),
    }


def verify_engine_crash_traffic_recovery(checks, curl, url, row, host_ip):
    probes = [probe_one(curl, url, scheme, row) for scheme in ("socks5h", "connect")]
    contrast = host_ip_contrast({probe.ip for probe in probes}, host_ip)
    checks["engine_crash_proxy_traffic_recovery"] = "pass (SOCKS5h and CONNECT via the replacement engine)"
    checks["engine_crash_recovered_host_ip_contrast"] = contrast


def crash_isolation(fleet, rows, curl, url, children=None):
    if children is None:
        with fleet.engines(rows) as owned:
            return crash_isolation(fleet, rows, curl, url, owned)
    target = rows[0]
    pid, fd = children[target.id]
    signal.pidfd_send_signal(fd, signal.SIGKILL)
    check(exited(fd, 3000), "the verified engine did not exit after SIGKILL")
    check(not tcp_open(target.socks) and not tcp_open(target.http),
          "a crashed instance still accepted loopback connections")
    if url:
        # Test both negative paths before normal recovery backoff expires,
        # at the same time as two independently identified survivors.
        with ThreadPoolExecutor(max_workers=6) as workers:
            jobs = [
                workers.submit(probe_one, curl, url, scheme, row, row.id == target.id)
                for scheme in ("socks5h", "connect") for row in rows[:3]
            ]
            for job in jobs:
                job.result()
    else:
        check(all(tcp_open(row.socks) and tcp_open(row.http) for row in rows[1:3]),
              "fixture peer listeners did not survive independent child exit")
    check(all(not exited(fd) for key, (_, fd) in children.items() if key != target.id),
          "another engine exited when one isolated process was killed")
    return target, pid


@contextmanager
def wait_recovered(fleet, rows, target, before, *, tunnel=False, seconds=45):
    """Combine the daemon view with kernel identity before returning ready.

    List is intentionally a cached dashboard view; immediately after SIGKILL
    its old "running" value is not recovery evidence. Only the killed instance
    may be absent; any survivor exit/identity change or duplicate is a failure,
    never something to retry until the count happens to match.
    """
    expected = {r.id: (r.socks, r.http, r.info) for r in rows}
    check(len(expected) == len(rows) and expected.keys() == before.keys()
          and target.id in before and exited(before[target.id][1]),
          "invalid pre-crash engine identity evidence")
    survivors = expected.keys() - {target.id}
    deadline = time.monotonic() + seconds
    waiting_host_link = False
    while time.monotonic() < deadline:
        check(all(not exited(before[key][1]) for key in survivors),
              "a surviving engine exited during replacement")
        current = fleet.rows()
        check({r.id: (r.socks, r.http, r.info) for r in current} == expected
              and all(r.desired for r in current),
              "instance identities or desired state changed during replacement")
        with fleet.engines(current, pending=target.id) as owned:
            check(all(owned[key][0] == before[key][0] and not exited(before[key][1])
                      for key in survivors),
                  "a surviving engine changed identity during replacement")
            row = next(r for r in current if r.id == target.id)
            waiting_host_link = (target.id not in owned and row.process == "stopped"
                                 and row.host_link == "down" and row.recovery == "waiting_host_link")
            if target.id in owned:
                check(owned[target.id][0] != before[target.id][0],
                      "crashed process did not get a new identity")
                ready = all(r.process == "running" and (not tunnel or r.tunnel == "up")
                            for r in current)
                if ready:
                    ready = all(tcp_open(port) for port in expected[target.id])
                if ready:
                    check(all(not exited(fd) for _, fd in owned.values()),
                          "an engine exited during replacement verification")
                    yield current, owned
                    return
        time.sleep(max(0, min(0.5, deadline - time.monotonic())))
    raise RecoveryTimeout(waiting_host_link)


def wait_rows(fleet, running, parked=frozenset(), tunnel=False, seconds=85):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        last = {r.id: r for r in fleet.rows()}
        check(parked <= last.keys() and all(
            not last[key].desired and last[key].process == "stopped" for key in parked
        ), "a manually stopped instance did not stay stopped")
        if running <= last.keys() and all(
            last[key].desired and last[key].process == "running"
            and (not tunnel or last[key].tunnel == "up") for key in running
        ):
            return [last[key] for key in sorted(running)]
        time.sleep(0.5)
    raise Failed("expected processes or handshakes did not become ready before timeout")


def percentile(numbers, quantile):
    return round(sorted(numbers)[max(0, math.ceil(len(numbers) * quantile) - 1)], 3)


def host_cpu_ticks():
    try:
        with Path("/proc/stat").open("rb") as handle:
            fields = handle.readline(512).split()
        values = [int(value) for value in fields[1:9]]
        if fields[0] == b"cpu" and len(values) == 8:
            # guest times are already included in user/nice; do not add twice.
            return sum(values), values[3] + values[4]
    except (OSError, ValueError, IndexError):
        pass
    return None


def process_sample(fleet, rows, seconds=5):
    with fleet.engines(rows) as children:
        pids = [fleet.process.pid, *(p[0] for p in children.values())]
        start = time.monotonic()
        before = [proc_fields(pid) for pid in pids]
        host_before = host_cpu_ticks()
        time.sleep(seconds)
        elapsed = time.monotonic() - start
        after = [proc_fields(pid) for pid in pids]
        host_after = host_cpu_ticks()
        check(all(a is not None and b is not None and a[1] == b[1] and b[2] >= a[2]
                  for a, b in zip(before, after))
              and not any(exited(fd) for _, fd in children.values()),
              "process identity changed during the CPU/RSS sample")
        tick = os.sysconf("SC_CLK_TCK")
        page = os.sysconf("SC_PAGE_SIZE")
        cores = os.cpu_count() or 1
        ticks = sum(b[2] - a[2] for a, b in zip(before, after))
        one_core = 100 * ticks / tick / elapsed
        host_busy = None
        if host_before is not None and host_after is not None:
            host_total = host_after[0] - host_before[0]
            idle = host_after[1] - host_before[1]
            if host_total > 0 and 0 <= idle <= host_total:
                host_busy = round(100 * (host_total - idle) / host_total, 3)
        return {
            "seconds": round(elapsed, 3), "engine_count": len(rows),
            "cpu_pct_one_logical_core": round(one_core, 3),
            "cpu_pct_all_visible_logical_cores": round(one_core / cores, 3),
            "host_busy_pct_all_processes": host_busy,
            "visible_logical_cores": cores,
            "affinity_cpus": len(os.sched_getaffinity(0)),
            "manager_rss_bytes": after[0][3] * page,
            "combined_engine_rss_bytes": sum(stat[3] for stat in after[1:]) * page,
            "rss_note": "sum includes shared pages; no traffic benchmark implied",
        }


def fixture_profiles(root, count=3):
    check(count in (1, 3), "fixture supports one or three synthetic profiles")
    engine = root / "mock-engine"
    engine.write_bytes(FIXTURE.read_bytes())
    engine.chmod(0o700)
    profiles = root / "input"
    profiles.mkdir(mode=0o700)

    def key(byte):
        return base64.b64encode(bytes([byte] * 32)).decode("ascii")

    for index in range(11, 11 + count):
        # Reserved documentation endpoint, valid only in this non-forwarding fixture.
        path = profiles / f"fixture-{index}.conf"
        path.write_text(
            f"[Interface]\nPrivateKey = {key(index)}\nAddress = 10.108.0.{index}/32\n"
            f"[Peer]\nPublicKey = {key(200)}\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n",
            encoding="ascii",
        )
    return engine, profiles


def preflight_profiles(value, count):
    folder = Path(os.path.abspath(value))
    try:
        found = 0
        with os.scandir(folder) as entries:
            for examined, entry in enumerate(entries, 1):
                check(examined <= 4096, "profile directory exceeds scan bound")
                if entry.name.endswith(".conf"):
                    found += 1
                    check(found <= count and entry.is_file(follow_symlinks=False),
                          "input directory must have exactly the selected count of regular .conf files")
        check(found == count, "input directory must have exactly the selected count of .conf files")
    except OSError:
        raise Blocked("the supplied private profile directory is not accessible") from None
    return folder


def survivor_evidence(count, live):
    if count == 1:
        return "not tested (single profile)"
    return "pass (2 live proxy paths)" if live else "pass (2 fixture listeners)"


def import_commands(args, profiles, token):
    common = [str(profiles), "--group", "acceptance"]
    if args.provider:
        for pin in args.endpoint_ip:
            common.extend(["--endpoint-ip", pin])
        preview = ["provider", "preview", args.provider, *common]
        confirm = ["provider", "import", args.provider, *common, "--token", str(token)]
    else:
        preview = ["preview-import", *common]
        confirm = ["import", *common, "--token", str(token)]
    return preview, confirm


def run_checks(args, report, fleet, profiles, curl, host_ip):
    checks = report["checks"]
    fleet.start()
    checks["owner_only_unix_ipc"] = "pass"

    preview, _ = import_commands(args, profiles, 0)
    data = fleet.call(*preview, timeout=25)
    check(isinstance(data, dict) and type(data.get("token")) is int
          and len(parse_rows(fleet.call("list"))) == 0, "preview failed or wrote state")
    preview_rows = data.get("rows")
    check(isinstance(preview_rows, list) and len(preview_rows) == args.count, "preview count mismatch")
    _, confirm = import_commands(args, profiles, data["token"])
    fleet.call(*confirm, timeout=25)
    stopped = fleet.rows()
    check(len(stopped) == args.count and all(not r.desired and r.process == "stopped" for r in stopped),
          "import count or initial parked state mismatch")
    for row in stopped:
        check(not any(tcp_open(p) for p in (row.socks, row.http, row.info)),
              "assigned loopback ports already occupied; no other manager was stopped")
    checks["exact_preview_import_stopped"] = "pass"

    active = {row.id for row in stopped}
    fleet.call("start", "--all", timeout=190)
    rows = wait_rows(fleet, active, tunnel=not args.fixture)
    with fleet.engines(rows):
        pass
    checks["owned_processes"] = len(rows)

    if not args.fixture:
        record_provider_probes(
            report, wave(curl, fleet.url, rows, "socks5h"),
            wave(curl, fleet.url, rows, "connect"), host_ip,
        )
    else:
        checks["provider_traffic_dns_exit_ip"] = "not tested (fixture)"
        check(all(tcp_open(r.socks) and tcp_open(r.http) for r in rows),
              "fixture listeners not actually open")

    # Public CLI test receipts are separate from the direct proxy probes.
    # Check the exact fields without retaining egress IPs or event content.
    receipts = fleet.call("test", "--all", timeout=185)
    check(isinstance(receipts, list) and len(receipts) == len(rows),
          "wrong number of CLI test receipts")
    seen = set()
    for receipt in receipts:
        check(isinstance(receipt, dict) and receipt.get("ok") is True
              and receipt.get("id") in active and isinstance(receipt.get("data"), dict),
              "invalid CLI test receipt")
        data = receipt["data"]
        check(data.get("process") == "running"
              and data.get("tunnel") == ("down" if args.fixture else "up")
              and data.get("internet") == ("unknown" if args.fixture else "reachable"),
              "CLI test did not report the expected process/tunnel/probe states")
        seen.add(receipt["id"])
    check(seen == active, "CLI health did not cover all the selected profiles")
    checks["cli_test_health_receipts"] = "pass"

    report["idle_sample"] = process_sample(fleet, rows)
    verify_tui(fleet)
    checks["tui_native_connect_detach_and_restore"] = "pass"

    # Keep the original pidfds open through recovery, so a new survivor with
    # the same arguments cannot stand in for a process that died as collateral.
    with fleet.engines(rows) as original, ExitStack() as recovery:
        target, _ = crash_isolation(fleet, rows, curl, fleet.url, original)
        checks["isolated_engine_exit_survivors"] = survivor_evidence(len(rows), bool(fleet.url))
        checks["closed_proxy_refusal"] = "pass (SOCKS5h/CONNECT after engine exit)" if fleet.url else "pass (fixture ports)"

        automatic = True
        try:
            recovered, children = recovery.enter_context(
                wait_recovered(fleet, rows, target, original, tunnel=not args.fixture))
        except RecoveryTimeout as error:
            # An identity/duplicate/inventory failure is never eligible for
            # manual fallback. Only a verified down host link reflected in
            # the daemon's waiting state can postpone expected fixture recovery.
            if not args.fixture or not error.waiting_host_link:
                raise
            fleet.call("restart", target.id, timeout=35)
            recovered, children = recovery.enter_context(
                wait_recovered(fleet, rows, target, original, seconds=20))
            automatic = False
        checks["automatic_process_recovery"] = (
            ("pass (new engine identity, original survivors unchanged)" if len(rows) > 1
             else "pass (new engine identity; no survivor comparison)") if automatic
            else "not proven (fixture used manual restart with verified down host link)"
        )
        if fleet.url:
            recovered_row = next(row for row in recovered if row.id == target.id)
            verify_engine_crash_traffic_recovery(checks, curl, fleet.url, recovered_row, host_ip)
        check(all(not exited(fd) for _, fd in children.values())
              and all(not exited(fd) for key, (_, fd) in original.items() if key != target.id),
              "an engine exited during recovery verification")

    parked = {target.id}
    active -= parked
    fleet.call("stop", target.id, timeout=35)
    survivors = wait_rows(fleet, active, parked, tunnel=not args.fixture)
    fleet.call("logs", "--all")
    with fleet.engines(survivors) as children:
        fleet.shutdown()
        check(all(exited(fd, 2000) for _, fd in children.values()), "old daemon left an owned engine alive")
    fleet.start()
    restored = wait_rows(fleet, active, parked, tunnel=not args.fixture)
    verify_tui(fleet)
    if fleet.url:
        if restored:
            wave(curl, fleet.url, restored, "socks5h")
            wave(curl, fleet.url, restored, "connect")
        probe_one(curl, fleet.url, "socks5h", target, expect_closed=True)
        probe_one(curl, fleet.url, "connect", target, expect_closed=True)
    else:
        check(all(tcp_open(r.socks) and tcp_open(r.http) for r in restored)
              and not tcp_open(target.socks) and not tcp_open(target.http),
              "fixture listener state did not survive daemon restart")
    checks["manual_stop_restart_and_tui_reconnect"] = "pass"

    if args.soak_hours:
        # Explicitly re-enable the parked *test* profile only after the
        # durable Stop observation. No service or background job is installed.
        fleet.call("start", target.id, timeout=35)
        active |= parked
        deadline = time.monotonic() + args.soak_hours * 3600
        intervals = 0
        while time.monotonic() < deadline:
            live = wait_rows(fleet, active, tunnel=True)
            wave(curl, fleet.url, live, "socks5h")
            intervals += 1
            time.sleep(max(0, min(300, deadline - time.monotonic())))
        checks["soak"] = {"completed_hours": args.soak_hours, "periodic_waves": intervals}
    else:
        checks["soak"] = "not requested"
    # Final cleanup verifies every expected owned process disappeared.
    return wait_rows(fleet, active, parked if not args.soak_hours else frozenset(),
                     tunnel=not args.fixture)


def cleanup(fleet, rows, checks):
    if fleet is None or fleet.process is None:
        return
    if rows is None:
        checks["owned_daemon_cleanup"] = (
            "graceful (no full child inventory)" if fleet.shutdown(strict=False)
            else "forced or daemon already exited (no full child inventory)"
        )
        return
    try:
        with fleet.engines(rows) as children:
            fleet.shutdown()
            check(all(exited(fd, 2000) for _, fd in children.values()),
                  "final daemon shutdown left an owned engine alive")
        checks["owned_daemon_cleanup"] = "pass (daemon reaped, identified pidfds exited)"
    finally:
        if fleet.process is not None:
            fleet.shutdown(strict=False)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manager", help="trusted trendproxy executable (default: PATH)")
    parser.add_argument("--engine", help="pinned wgproxyrs executable (default: sibling or PATH)")
    parser.add_argument("--profiles", help="private directory with exactly --count .conf profiles")
    parser.add_argument("--probe-url", help="owner-controlled HTTPS hostname returning one IP")
    parser.add_argument("--provider", choices=("surfshark", "mullvad", "proton", "custom"),
                        help="explicit provider tag for profile import")
    parser.add_argument("--endpoint-ip", action="append", default=[],
                        help="repeat verified HOST=IP pin for provider import; no lookup")
    parser.add_argument("--host-ip", help="optional known host egress IP to compare, never fetched directly")
    parser.add_argument("--count", type=int, choices=(1, 3, 10, 20, 50), default=3)
    parser.add_argument("--soak-hours", type=int, choices=range(1, 73), metavar="1..72")
    parser.add_argument("--fixture", action="store_true", help="native IPC/lifecycle, no provider traffic")
    args = parser.parse_args()
    if args.fixture:
        if args.count not in (1, 3) or any((args.engine, args.profiles, args.probe_url, args.host_ip, args.soak_hours, args.provider, args.endpoint_ip)):
            parser.error("--fixture uses one or three synthetic profiles and accepts no live inputs")
    elif args.endpoint_ip and not args.provider:
        parser.error("--endpoint-ip requires explicit --provider")
    elif not args.profiles or not args.probe_url:
        parser.error("live mode requires --profiles and --probe-url; use --fixture otherwise")
    return args


def main():
    args = parse_args()
    os.umask(0o077)
    report = acceptance_report(args.fixture)
    status = 1
    fleet = None
    final_rows = None
    before = None
    ip = None

    def interrupt(_signum, _frame):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, interrupt)
    try:
        kernel_preflight()
        with tempfile.TemporaryDirectory(prefix="tp-acpt-", dir="/tmp") as temp:
            root = Path(temp)
            try:
                unix_socket_preflight(root)
                ip = absolute_executable(None, "ip")
                before = routes_snapshot(ip)
                manager = absolute_executable(args.manager, "trendproxy")
                code, version = capture([str(manager), "--version"], timeout=5, limit=128)
                check(code == 0 and version.strip() == b"trendproxy 0.2.0", "unexpected manager version")
                report["manager"] = {"version": "0.2.0", "sha256": sha256_file(manager)}
                url, curl, host_ip = None, None, None
                if args.fixture:
                    engine, profiles = fixture_profiles(root, args.count)
                else:
                    url = checked_url(args.probe_url)
                    try:
                        host_ip = ipaddress.ip_address(args.host_ip) if args.host_ip else None
                    except ValueError:
                        raise Failed("invalid supplied host IP") from None
                    curl = absolute_executable("/usr/bin/curl", "curl")
                    profiles = preflight_profiles(args.profiles, args.count)
                    sibling = manager.with_name("wgproxyrs")
                    engine = absolute_executable(args.engine or (sibling if sibling.is_file() else None), "wgproxyrs")
                code, version = capture([str(engine), "--version"], timeout=5, limit=128)
                check(code == 0 and version.strip() in ENGINE_VERSIONS, "pinned wgproxyrs 0.3.0 required")
                report["engine"] = {
                    "version": version.strip().decode("ascii"), "fixture": args.fixture, "sha256": sha256_file(engine),
                }
                fleet = Fleet(root, manager, engine, url, args.fixture)
                rc, receipt = capture([*fleet.base, "doctor"], timeout=8, limit=4096)
                data = json_data(receipt)
                check(rc == 0 and isinstance(data, dict) and data.get("engine_compatible") is True,
                      "doctor did not verify the pinned engine")
                report["checks"]["doctor_engine_compatible"] = "pass"
                final_rows = run_checks(args, report, fleet, profiles, curl, host_ip)
                report["status"] = "passed"
                status = 0
            finally:
                try:
                    cleanup(fleet, final_rows, report["checks"])
                finally:
                    if before is not None:
                        try:
                            same = routes_snapshot(ip) == before
                            report["checks"]["ipv4_ipv6_routes_and_rules_unchanged"] = same
                            if status == 0:
                                check(same, "IPv4/IPv6 routes or rules changed during the run")
                        except Blocked:
                            report["checks"]["ipv4_ipv6_routes_and_rules_unchanged"] = "snapshot unavailable"
                            if status == 0:
                                raise
    except Blocked as error:
        report.update(status="blocked", reason=str(error))
        status = 77
    except Failed as error:
        report.update(status="failed", reason=str(error))
        status = 1
    except KeyboardInterrupt:
        report.update(status="interrupted", reason="acceptance interrupted")
        status = 130
    except (OSError, ValueError, subprocess.SubprocessError):
        report.update(status="failed", reason="unexpected local I/O or process error (details withheld)")
        status = 1
    print(json.dumps(report, sort_keys=True))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
