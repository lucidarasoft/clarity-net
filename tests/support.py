# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Shared set-up for the tests. Import it before claritynet.

It puts src/ on the path and points every user folder (data, cache, sign-in entries, home) and the
data folder (vendors.set_data_dir) at a throw-away folder, so no test can touch the real devices.json, maker list or Startup folder.
No test uses the network: scans run on fakes."""

import atexit
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path

SANDBOX = Path(tempfile.mkdtemp(prefix="claritynet-tests-"))
atexit.register(shutil.rmtree, SANDBOX, True)
for _name in ("LOCALAPPDATA", "APPDATA", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "HOME", "USERPROFILE"):
    os.environ[_name] = str(SANDBOX / _name.lower())

ROOT = Path(__file__).resolve().parents[1]         # the checkout
sys.path.insert(0, str(ROOT / "src"))

from claritynet import names, vendors  # noqa: E402  (needs the path above)

vendors.set_data_dir(SANDBOX / "data")            # and the data folder itself, whatever the variables above say

DAY = 86400
NET = "192.168.1.0/24"


def raw_device(**fields):
    """One scan result, as Scanner._scan makes it."""
    device = {"ip": "192.168.1.50", "mac": "00:11:32:d4:90:6a", "host": "", "vendor": "", "ms": 1.0, "ttl": 64,
              "via": "ping", "responding": True, "ports": [], "self": False, "gateway": False, "link": ""}
    device.update(fields)
    return device


def found(mac, ip="192.168.1.9", **fields):
    """A device as Store.seen receives it."""
    return raw_device(mac=mac, ip=ip, ms=2.0, **fields)


def dns_name(name):
    return names.dns_question(name)[:-4]


def dns_reply(*answers):
    """A DNS reply holding the given (name, type, rdata) answers."""
    body = b"".join(dns_name(name) + struct.pack(">HHIH", kind, 1, 120, len(data)) + data for name, kind, data in answers)
    return struct.pack(">HHHHHH", 0, 0x8400, 0, len(answers), 0, 0) + body


def local_epoch(year, month, day, hour, minute=0):
    """The epoch of a time on this computer's clock (its own time zone)."""
    return time.mktime((year, month, day, hour, minute, 0, 0, 0, -1))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class FakeThread:
    """Runs the target at once, so background work can be checked in the same test."""

    def __init__(self, target, args=(), kwargs=None, daemon=None):
        self.target, self.args, self.kwargs = target, args, kwargs or {}

    def start(self):
        self.target(*self.args, **self.kwargs)
