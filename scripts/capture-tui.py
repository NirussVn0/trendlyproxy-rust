#!/usr/bin/env python3
"""Capture actual demo-mode TrendProxy terminal cells from a Linux PTY.

Optional development dependencies: pyte==0.8.2, Pillow. No runtime dependency.
All output comes from the real binary; demo data must be clearly labeled.
"""
import argparse
import fcntl
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import termios
import time

import pyte
from PIL import Image, ImageDraw, ImageFont


PALETTE = {
    "black": "#000000", "red": "#e06c75", "green": "#98c379",
    "brown": "#e5c07b", "blue": "#61afef", "magenta": "#c678dd",
    "cyan": "#56b6c2", "white": "#abb2bf", "brightblack": "#5c6370",
    "brightred": "#ff7b86", "brightgreen": "#a5e075", "brightbrown": "#ffe099",
    "brightblue": "#74c7ff", "brightmagenta": "#d78ee9",
    "brightcyan": "#80e4ec", "brightwhite": "#f5f5f5",
}


def color(value, fallback):
    if value in PALETTE:
        return PALETTE[value]
    if len(value) == 6 and all(c in "0123456789abcdefABCDEF" for c in value):
        return "#" + value
    return fallback


def capture(binary, width, height, key, dest, font_path):
    master, slave = pty.openpty()
    winsize = struct.pack("HHHH", height, width, 0, 0)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, winsize)
    before = termios.tcgetattr(slave)
    env = dict(os.environ)
    env.update(TERM="xterm-256color", COLORTERM="truecolor")
    env.pop("NO_COLOR", None)
    def init_child():
        os.setsid()
        fcntl.ioctl(slave,termios.TIOCSCTTY,0)
    process = subprocess.Popen(
        [str(binary), "tui", "--demo"], stdin=slave, stdout=slave, stderr=slave,
        env=env, close_fds=True,preexec_fn=init_child,
    )
    screen = pyte.Screen(width, height)
    stream = pyte.ByteStream(screen)
    raw = bytearray()

    def read_until_quiet(max_wait=5):
        deadline = time.monotonic() + max_wait
        last = time.monotonic()
        seen = False
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                data = os.read(master, 65536)
                if not data:
                    return
                raw.extend(data)
                if len(raw) > 2_000_000:
                    raise RuntimeError("unexpectedly large terminal output")
                stream.feed(data)
                last = time.monotonic()
                seen = True
            elif seen and time.monotonic() - last > 0.25:
                return

    try:
        start = time.monotonic()
        read_until_quiet()
        first_frame_seconds = time.monotonic() - start
        if key:
            os.write(master, key.encode())
            read_until_quiet()
        if process.poll() is not None:
            raise RuntimeError("TUI quit before capture")
        text = "\n".join(screen.display)
        if "DEMO" not in text.upper() or "TRENDPROXY" not in text.upper():
            raise RuntimeError("actual terminal frame missing TrendProxy/demo label")
        dest.parent.mkdir(parents=True, exist_ok=True)
        font = ImageFont.truetype(font_path, 16)
        cw = max(9, round(font.getlength("M")))
        ch = 21
        image = Image.new("RGB", (width * cw + 24, height * ch + 24), "#10151d")
        draw = ImageDraw.Draw(image)
        for y in range(height):
            for x in range(width):
                cell = screen.buffer[y][x]
                fg = color(cell.fg, "#e3e8ef")
                bg = color(cell.bg, "#10151d")
                if cell.reverse:
                    fg, bg = bg, fg
                xx, yy = 12 + cw * x, 12 + ch * y
                draw.rectangle((xx, yy, xx + cw - 1, yy + ch - 1), fill=bg)
                if cell.data.strip():
                    draw.text((xx, yy), cell.data, font=font, fill=fg)
        image.save(dest)
        print(f"{width}x{height}: {dest} (PTY transcript through terminal emulator; first frame + quiet {first_frame_seconds:.3f}s)")
        os.write(master, b"q")
        process.wait(timeout=5)
        if process.returncode or termios.tcgetattr(slave) != before:
            raise RuntimeError("TUI did not restore terminal or exit cleanly")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(master)
        os.close(slave)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--size", default="120x32")
    parser.add_argument("--key", default="")
    parser.add_argument("--font", default="/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf")
    args = parser.parse_args()
    width, height = map(int, args.size.split("x"))
    if not 40 <= width <= 200 or not 12 <= height <= 60:
        parser.error("unsupported capture dimensions")
    capture(args.binary.resolve(strict=True), width, height, args.key, args.output, args.font)


if __name__ == "__main__":
    main()
