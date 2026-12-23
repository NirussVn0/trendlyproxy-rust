#!/usr/bin/python3
"""G1 test engine only: loopback readiness, no proxying and no tunnel."""
import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import socket
import sys
import time


BASE = Path(__file__).resolve().parent
CANARY = "TRENDPROXY_FIXTURE_ONLY_SECRET_CANARY"
HEALTH = (
    b'{"status":"down","handshake_age_secs":null,'
    b'"endpoint":"127.0.0.1:51820","per_peer":[]}'
)


def loopback(value):
    host, _, raw_port = value.rpartition(":")
    if host != "127.0.0.1" or not raw_port.isdecimal():
        raise argparse.ArgumentTypeError("expected a literal loopback endpoint")
    port = int(raw_port)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("invalid port")
    return host, port


class InfoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(HEALTH)))
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self.wfile.write(HEALTH)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--version", action="version", version="wgproxyrs 0.3.0")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--bind", type=loopback)
    parser.add_argument("--http-bind", type=loopback)
    parser.add_argument("--info-bind", type=loopback)
    args = parser.parse_args()
    config = args.config.resolve(strict=True)
    if not config.is_relative_to(BASE):
        parser.error("config escaped the fixture directory")
    if args.check:
        # Emulate an upstream config check that incorrectly echoes a secret.
        # The contents are synthetic, but must not reach any manager output.
        with config.open(encoding="utf-8") as source:
            snippet = source.read(16_384)
        if "10.108.0.99/32" in snippet:
            (BASE / "rejections").touch()
            print(CANARY, file=sys.stderr)
            return 7
        return 0

    addrs = [args.bind, args.http_bind, args.info_bind]
    if None in addrs or len(set(addrs)) != 3:
        parser.error("expected three distinct loopback listeners")
    # SOCKS/HTTP sockets only hold the ports. No traffic is forwarded.
    with contextlib.ExitStack() as stack:
        for addr in addrs[:2]:
            listener = stack.enter_context(socket.socket())
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(addr)
            listener.listen(16)
        info = stack.enter_context(HTTPServer(args.info_bind, InfoHandler))
        info.timeout = 0.05
        port = args.info_bind[1]
        stop = BASE / f"exit-{port}"
        with (BASE / "launches").open("a", encoding="ascii") as record:
            record.write(f"{os.getpid()} {port}\n")
        # Only the shutdown-race test gates readiness of a specific owned
        # process. The real manager's readiness deadline is still enforced.
        pause = BASE / f"hold-ready-{port}"
        ready_deadline = time.monotonic() + 6
        while pause.exists() and time.monotonic() < ready_deadline:
            time.sleep(0.01)
        print(
            f"wgproxyrs 0.3.0 ready: socks5://127.0.0.1:{args.bind[1]} "
            f"http://127.0.0.1:{args.http_bind[1]} info://127.0.0.1:{port} "
            "mtu=1420 peers=fixture tunnel=down",
            flush=True,
        )
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if stop.exists():
                return 41
            info.handle_request()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
