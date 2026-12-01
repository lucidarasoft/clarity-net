# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Makers, from the first half of the hardware address (the public Nmap prefix list, cached)."""

import os
import re
import subprocess
import urllib.request
from http.client import HTTPException
from pathlib import Path

from .system import SYSTEM, ScanError

VENDOR_URL = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes"


def cache_dir():
    """The per-user folder for the maker list and devices.json."""
    if SYSTEM == "Windows":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    elif SYSTEM == "Darwin":
        base = Path.home() / "Library" / "Caches"
    else:
        base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "claritynet"


VENDOR_FILE = cache_dir() / "mac-prefixes.txt"
VENDORS = {}                                      # "B827EB" -> "Raspberry Pi Foundation"


def load_vendors():
    """Read the maker list if it has been downloaded. Lines look like 'B827EB Raspberry Pi Foundation'."""
    table = {}
    try:
        with open(VENDOR_FILE, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                prefix, _, name = line.strip().partition(" ")
                if name and not prefix.startswith("#"):
                    table[prefix.upper()] = name.strip()
    except OSError:
        pass
    VENDORS.clear()
    VENDORS.update(table)
    return len(table)


def download_vendors():
    """Fetch the public list of hardware-address prefixes (about 1.4 MB) and keep it for next time."""
    data = b""
    try:
        request = urllib.request.Request(VENDOR_URL, headers={"User-Agent": "claritynet"})
        with urllib.request.urlopen(request, timeout=25) as response:
            data = response.read()
    except (OSError, ValueError, HTTPException):  # e.g. Python on macOS without its certificates set up
        try:
            data = subprocess.run(["curl", "-fsSL", "--max-time", "25", VENDOR_URL],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30).stdout
        except (OSError, subprocess.SubprocessError):
            pass
    if len(data) < 200_000 or not re.search(rb"^[0-9A-F]{6} \S", data, re.M):
        raise ScanError("The maker list didn't download. Check the internet connection and try again.")
    try:
        VENDOR_FILE.parent.mkdir(parents=True, exist_ok=True)
        VENDOR_FILE.write_bytes(data)
    except OSError as problem:
        raise ScanError(f"The maker list downloaded but couldn't be saved to {VENDOR_FILE} ({problem.strerror}).") from None
    return load_vendors()


def vendor_of(mac):
    """The maker of a hardware address, longest known prefix first (36, 28, then 24 bits)."""
    digits = mac.replace(":", "").upper()
    return next((VENDORS[digits[:size]] for size in (9, 7, 6) if digits[:size] in VENDORS), "")
