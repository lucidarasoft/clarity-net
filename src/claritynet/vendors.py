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


def default_dir():
    """The usual per-user data folder (Windows %LOCALAPPDATA%, macOS ~/Library/Caches, Linux ~/.cache)."""
    if SYSTEM == "Windows":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    elif SYSTEM == "Darwin":
        base = Path.home() / "Library" / "Caches"
    else:
        base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "claritynet"


_data_dir = None                                  # --data (or CLARITYNET_DATA), set once by cli.main before any file is read


def set_data_dir(path):
    """Keep every ClarityNet file in this folder from now on (None: the usual one)."""
    global _data_dir
    _data_dir = path


def cache_dir():
    """The data folder: devices.json, the maker list, running.json, updates/ and the rest. Read late, never at import,
    so --data applies to every file."""
    return _data_dir or default_dir()


def vendor_file():
    return cache_dir() / "mac-prefixes.txt"


VENDORS = {}                                      # "B827EB" -> "Raspberry Pi Foundation"


def load_vendors():
    """Read the maker list if it has been downloaded. Lines look like 'B827EB Raspberry Pi Foundation'."""
    table = {}
    try:
        with open(vendor_file(), encoding="utf-8", errors="replace") as handle:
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
    target = vendor_file()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    except OSError as problem:
        raise ScanError(f"The maker list downloaded but couldn't be saved to {target} ({problem.strerror}).") from None
    return load_vendors()


def vendor_of(mac):
    """The maker of a hardware address, longest known prefix first (36, 28, then 24 bits)."""
    digits = mac.replace(":", "").upper()
    return next((VENDORS[digits[:size]] for size in (9, 7, 6) if digits[:size] in VENDORS), "")
