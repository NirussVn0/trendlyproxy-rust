#!/usr/bin/env python3
"""Measure pinned *engine-only* idle cost with no peers, isolated loopback.

No credentials, Internet, routing changes, provider traffic, or throughput claims.
RSS includes shared pages and CPU is percentage of one logical core.
"""
import argparse
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import threading
import time


def port_lease():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    return listener


def read_ready(process, expected):
    deadline = time.monotonic() + 5
    line = bytearray()
    fd = process.stdout.fileno()
    while b"\n" not in line:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise RuntimeError("engine readiness timeout")
        data = os.read(fd, 4096)
        if not data:
            raise RuntimeError("engine exited before readiness")
        line.extend(data)
        if len(line) > 4096:
            raise RuntimeError("engine readiness line exceeds limit")
    if not line.startswith(expected.encode()):
        raise RuntimeError("unexpected child readiness prefix")

    def drain():
        while process.stdout.read(4096):
            pass

    thread = threading.Thread(target=drain, daemon=True)
    thread.start()
    return thread


def sample(process):
    if process.poll() is not None:
        raise RuntimeError("engine exited during sample")
    base = Path("/proc") / str(process.pid)
    fields = (base / "stat").read_text().rsplit(")", 1)[1].split()
    return (
        int(fields[11]) + int(fields[12]),
        int(fields[21]) * os.sysconf("SC_PAGE_SIZE"),
        int(fields[17]),
        len(list((base / "fd").iterdir())),
    )


def host_sample():
    lines=Path("/proc/stat").read_text().splitlines()
    values=[int(v) for v in lines[0].split()[1:9]]
    logical=sum(1 for line in lines if line.startswith("cpu") and line[3:4].isdigit())
    total=sum(values)
    idle=values[3]+values[4]
    return total,idle,logical


def run(binary, count, seconds, workers, version):
    children = []
    drains = []
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.bind(("127.0.0.1", 0))
    endpoint = sink.getsockname()[1]
    env = {} if workers is None else {"TOKIO_WORKER_THREADS": str(workers)}
    try:
        with tempfile.TemporaryDirectory(prefix="trendproxy-bench-") as tmp:
            root = Path(tmp)
            for ix in range(count):
                # All byte strings are generated test-only keys, never live credentials.
                import base64
                secret = base64.b64encode((ix + 1).to_bytes(32, "big")).decode()
                peer = base64.b64encode(bytes([4] * 32)).decode()
                cfg = root / f"fixture-{ix}.conf"
                with opener(cfg) as f:
                    f.write(
                        f"[Interface]\nPrivateKey = {secret}\nAddress = 192.0.2.5/32\n"
                        f"DNS = 192.0.2.53\n[Peer]\nPublicKey = {peer}\n"
                        f"Endpoint = 127.0.0.1:{endpoint}\nAllowedIPs = 0.0.0.0/0\n"
                    )
                leases = [port_lease() for _ in range(3)]
                ports = [lease.getsockname()[1] for lease in leases]
                for lease in leases:
                    lease.close()
                socks, http, info = ports
                process = subprocess.Popen(
                    [str(binary), "--config", str(cfg), "--bind", f"127.0.0.1:{socks}",
                     "--http-bind", f"127.0.0.1:{http}", "--info-bind", f"127.0.0.1:{info}"],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                )
                children.append(process)
                prefix = f"{version} ready: socks5://127.0.0.1:{socks} http://127.0.0.1:{http} info://127.0.0.1:{info} "
                drains.append(read_ready(process, prefix))
            time.sleep(1)
            start = time.monotonic()
            before = [sample(p) for p in children]
            host_before=host_sample()
            time.sleep(seconds)
            after = [sample(p) for p in children]
            host_after=host_sample()
            elapsed = time.monotonic() - start
            hz = os.sysconf("SC_CLK_TCK")
            cpu = sum(b[0] - a[0] for a, b in zip(before, after)) / hz / elapsed * 100
            delta_total=host_after[0]-host_before[0]
            delta_idle=host_after[1]-host_before[1]
            logical=host_after[2]
            affinity=len(os.sched_getaffinity(0))
            host_busy=(100*(delta_total-delta_idle)/delta_total) if delta_total>0 else None
            return {
                "logical_cores_proc_stat":logical,
                "logical_cores_process_affinity":affinity,
                "engine_cpu_percent_visible_host":round(cpu/affinity,3),
                "host_cpu_total_busy_percent":round(host_busy,3) if host_busy is not None else None,
                "mode": "engine-only loopback no peer; no traffic",
                "instances": count, "worker_threads_override": workers,
                "seconds": round(elapsed, 3), "cpu_percent_one_core": round(cpu, 3),
                "rss_sum_mib": round(sum(x[1] for x in after) / 1048576, 3),
                "thread_count": sum(x[2] for x in after),
                "fd_count": sum(x[3] for x in after),
            }
    finally:
        for process in children:
            if process.poll() is None:
                process.kill()
        for process in children:
            process.wait(timeout=5)
        for thread in drains:
            thread.join(timeout=1)
        for process in children:
            process.stdout.close()
        sink.close()


def opener(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    parser.add_argument("--count", type=int, default=3)
    parser.add_argument("--seconds", type=float, default=5)
    parser.add_argument("--workers", type=int, choices=[1, 2, 4])
    args = parser.parse_args()
    if not 1 <= args.count <= 50 or not 1 <= args.seconds <= 300:
        parser.error("count must be 1..50; seconds 1..300")
    binary = args.engine.resolve(strict=True)
    version = subprocess.run([str(binary), "--version"], env={}, capture_output=True, timeout=2, check=True)
    observed=version.stdout.strip().decode("ascii")
    if observed not in ("wgproxyrs 0.3.0","wgproxyrs 0.3.0+trendproxy.metrics.1"):
        parser.error("expected supported pinned wgproxyrs build")
    result=run(binary,args.count,args.seconds,args.workers,observed)
    result["engine_version"]=observed
    print(json.dumps(result,sort_keys=True))


if __name__ == "__main__":
    main()
