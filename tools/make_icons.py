# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Draw the home screen icons (src/claritynet/web/icon-*.png, apple-touch-icon.png) from the app icon,
tools/installer/icon.svg. Run it again after the icon changes, and commit the PNG files.

Usage: python tools/make_icons.py [--browser PATH]
Standard library only, no download: a Chromium browser that is already installed (Edge, Chrome or Chromium) draws
the SVG in headless mode and saves a screenshot at the exact size."""

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools" / "installer" / "icon.svg"
WEB = ROOT / "src" / "claritynet" / "web"
TILE = re.compile(r'<rect x="8" y="8" width="240" height="240" rx="58" fill="url\(#tile\)"/>')
# name -> (size in pixels, full square tile, scale of the radar and star). A maskable icon keeps what matters inside
# the middle 80% circle (the system cuts its own shape); iOS rounds the corners of a square itself.
ICONS = {
    "icon-192.png": (192, False, 1.0),
    "icon-512.png": (512, False, 1.0),
    "icon-maskable.png": (512, True, 0.8),
    "apple-touch-icon.png": (180, True, 0.92),
}
BROWSERS = ("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
            "C:/Program Files/Google/Chrome/Application/chrome.exe",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


def variant(svg, full, scale):
    """The icon as drawn for one use: the tile as a full square or as it is, the rest scaled around the middle."""
    tile = TILE.search(svg)
    if tile is None:
        sys.exit(f"The tile in {SOURCE} changed; update TILE in {Path(__file__).name}.")
    head, rest = svg[:tile.start()], svg[tile.end():].rsplit("</svg>", 1)[0]
    square = '<rect width="256" height="256" fill="url(#tile)"/>' if full else tile.group(0)
    return f'{head}{square}<g transform="translate(128 128) scale({scale}) translate(-128 -128)">{rest}</g></svg>'


def find_browser(given):
    for name in (given, *BROWSERS, shutil.which("msedge"), shutil.which("google-chrome"), shutil.which("chromium")):
        if name and os.path.isfile(name):
            return name
    sys.exit("No Edge, Chrome or Chromium found. Give one with --browser PATH.")


def draw(browser, svg, size, out, work):
    """One PNG. Edge on Windows may hand the work to another process and return first: wait for the file."""
    page, shot = Path(work) / "icon.html", Path(work) / f"shot-{size}-{out.name}"
    page.write_text(f'<!doctype html><style>html,body{{margin:0;background:transparent}}svg{{display:block;width:{size}px;'
                    f'height:{size}px}}</style>{svg}', encoding="utf-8")
    subprocess.run([browser, "--headless", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                    "--default-background-color=00000000", f"--user-data-dir={Path(work) / 'profile'}",
                    f"--window-size={size},{size}", f"--screenshot={shot}", page.as_uri()],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    deadline = time.monotonic() + 30
    while not (shot.is_file() and shot.stat().st_size) and time.monotonic() < deadline:
        time.sleep(0.2)
    time.sleep(0.5)                               # the browser may still be writing it
    if not shot.is_file():
        sys.exit(f"{browser} drew nothing for {out.name}.")
    out.write_bytes(squeeze(shot.read_bytes()))


def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def squeeze(png):
    """The same picture, smaller: the browser packs it fast, this packs it once more at zlib's best level (and keeps
    only the header and the pixels)."""
    at, header, pixels = 8, b"", b""
    while at < len(png):
        size, kind = struct.unpack(">I4s", png[at:at + 8])
        body, at = png[at + 8:at + 8 + size], at + 12 + size
        if kind == b"IHDR":
            header = body
        elif kind == b"IDAT":
            pixels += body
    return png[:8] + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(zlib.decompress(pixels), 9)) + chunk(b"IEND", b"")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--browser", help="a Chromium browser (Edge, Chrome, Chromium)")
    browser = find_browser(parser.parse_args().browser)
    svg = SOURCE.read_text(encoding="utf-8")
    work = tempfile.mkdtemp(prefix="claritynet-icons-")
    try:
        for name, (size, full, scale) in ICONS.items():
            draw(browser, variant(svg, full, scale), size, WEB / name, work)
            print(f"Drew {name} ({size}x{size}, {(WEB / name).stat().st_size // 1024} KB)")
    finally:
        shutil.rmtree(work, ignore_errors=True)   # the browser may still hold its profile for a moment


if __name__ == "__main__":
    main()
