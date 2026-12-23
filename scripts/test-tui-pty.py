#!/usr/bin/env python3
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path
import pyte

if len(sys.argv) != 2:
    raise SystemExit("usage: test-tui-pty.py /path/to/trendproxy")
binary = str(Path(sys.argv[1]).resolve(strict=True))
args = ["tui", "--demo"]

def run(width, height, sequence, name, extra_env=None):
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    def resize(w, h):
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", h, w, 0, 0))
    resize(width, height)
    def init_child():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    env = dict(os.environ, TERM="xterm-256color")
    if extra_env:
        env.update(extra_env)
    if not extra_env or "NO_COLOR" not in extra_env:
        env.pop("NO_COLOR", None)
    screen = pyte.Screen(width, height)
    stream = pyte.ByteStream(screen)
    start = time.monotonic()
    child = subprocess.Popen([binary, *args], stdin=slave, stdout=slave, stderr=slave,
                             env=env, preexec_fn=init_child)
    buf = bytearray()
    def receive(timeout):
        if select.select([master], [], [], timeout)[0]:
            chunk = os.read(master, 65536)
            buf.extend(chunk)
            stream.feed(chunk)
    def read_until(pattern, after=0, timeout=2):
        end = time.monotonic() + timeout
        def matches():
            if pattern.startswith(b"\x1b"):
                return buf.find(pattern, after) >= 0
            display="\n".join(screen.display)
            if pattern.startswith(b"!"):
                return len(buf)>after and pattern[1:].decode() not in display
            return len(buf)>after and pattern.decode() in display
        while not matches() and time.monotonic() < end:
            receive(0.03)
        if not matches():
            raise AssertionError((name, pattern, "\n".join(screen.display)))
    first = 0.0
    try:
        read_until(b"TRENDPROXY")
        first = (time.monotonic() - start) * 1000
        read_until(b"DEMO / SYNTHETIC")
        read_until(b"Q Detach")
        read_until(b"\x1b[?1006h")
        for action, expected in sequence:
            at = len(buf)
            if isinstance(action, tuple):
                resize(*action)
                screen.resize(lines=action[1],columns=action[0])
                child.send_signal(signal.SIGWINCH)
            elif isinstance(action, int):
                child.send_signal(action)
            else:
                os.write(master, action)
            if expected is not None:
                read_until(expected, at)
            else:
                receive(0.08)
        child.wait(timeout=3)
        while select.select([master], [], [], 0)[0]:
            buf.extend(os.read(master, 65536))
        assert child.returncode == 0
        assert termios.tcgetattr(slave) == before
        assert b"\x1b[?1006l" in buf and b"\x1b[?1049l" in buf
        assert b"\x1b]52;" not in buf
        print(f"{name}: ok; mode restore, {len(buf)} bytes; TTY first header {first:.1f} ms (cloud host, not target benchmark)")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=3)
        os.close(master)
        os.close(slave)

run(80, 24, [(b"2",b"INSTANCE DETAIL"),(b"c",b"PROXY ENDPOINTS"),(b"\x1b",b"!PROXY ENDPOINTS"),
             (b"3",b"EVENT LOG"),(b"1",b"INSTANCES"),(b"3",b"EVENT LOG"),(b"q",None)], "pty_80")
run(120,32, [(b"n",b"IMPORT DIRECTORY"),(b"/nonexistent-demo",None),(b"\r",b"IMPORT PREVIEW"),
            (b"\r",b"demo-import-01"),(b"a",b"checked"),(b"s",b"acknowledged"),
            (b"t",b"Health checked"),(b"c",b"PROXY ENDPOINTS"),(b"\x03",None)], "pty_120")
run(160,45, [(b"\x1b[<0;3;14M",b"1 checked"),(b"d",b"Remove"),((24,8),b"Q detach"),
            (b"\r",None),((80,24),b"au-coral"),(b"q",None)], "pty_160_resize",
            {"NO_COLOR":"1"})
run(120,32, [(signal.SIGINT,None)], "pty_signal")

def click(x, y):
    # SGR mouse coordinates are one-based.
    return f"\x1b[<0;{x};{y}M".encode()

run(80, 24, [(b"w", b"FIRST-RUN SETUP"), (b"\x1b", b"!FIRST-RUN SETUP"),
             (b"6", b"SETTINGS"), (b"\t", b"WireGuard profiles"),
             (b"\t", b"Fail-closed: no verified member"), (b"\t", b"Manual Stop is durable"),
             (b"\t", b"Diagnostics:"), (b"q", None)], "pty_80_setup_skip_settings")
run(120, 32, [(b"w", b"FIRST-RUN SETUP"), (b"\x1b[B", b"> Mullvad"),
              (b"\r", b"Preview profiles"), (b"\r", b"IMPORT DIRECTORY"),
              (b"/nonexistent-onboarding-demo", None), (b"\r", b"IMPORT PREVIEW"),
              (b"\r", b"Start one instance"), (b"\r", b"Test proxy"),
              (b"\r", b"Demo only: no actual probe"), (b"\x1b", b"!FIRST-RUN SETUP"),
              (b"\x03", None)], "pty_120_setup_demo_cannot_pass_probe")
run(160, 45, [(click(60, 7), b"SETTINGS"), (b"w", b"FIRST-RUN SETUP"),
              (click(5, 11), b"> Mullvad"),
              ((80, 24), b"> Mullvad"), (b"q", None)], "pty_160_settings_mouse_resize")
