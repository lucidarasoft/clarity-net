# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""What the dashboard remembers between runs (devices.json in the cache folder)."""

import ipaddress
import json
import os
import threading
import time

from .names import short_name
from .system import ScanError, is_private_mac
from .vendors import cache_dir

STORE_FILE = cache_dir() / "devices.json"
HISTORY = 40                                      # answer times kept per device, one per scan
KEEP_DAYS = (1, 7, 30)                            # choices for how long devices that left stay listed
PASSER_BY = 15 * 60                               # unnamed visits shorter than this go a day after they leave
SAVE_EVERY = 120                                  # scan results reach the file at most this often (seconds)
EVENTS = 300                                      # activity log entries kept (joined, back, left)
SESSION_GAP = 20 * 60                             # scans closer than this count as one unbroken stay
SESSION_DAYS = 8                                  # presence history kept per device
INTERVALS = (0, 60, 300, 900)                     # background scan choices in seconds (0 = off)
INTERNET_NAMES = {"cloudflare": "1.1.1.1", "google": "8.8.8.8"}   # short names for the internet check
KIND_NAMES = ("router", "computer", "phone", "tv", "speaker", "printer", "console", "plug", "unknown")


def _words(limit):
    return lambda value: " ".join(str(value or "").split())[:limit]


CLEAN = {    # what a person may change, and how each value is tidied; an empty result removes the setting
    "label": _words(60),
    "group": _words(30),
    "note": lambda value: str(value or "").strip()[:500],
    "kind": lambda value: value if value in KIND_NAMES else "",
    "link": lambda value: value if value in ("wifi", "cable") else "",
    "watch": bool,
    "known": bool,
}


def internet_target(value):
    """Who the internet check pings: "" (off) or a public IPv4 address. "off", "cloudflare" and "google" are
    names for those. Anything else raises ValueError, so nothing odd ever reaches the ping command."""
    if not isinstance(value, str):
        raise ValueError(value)
    value = value.strip().lower()
    if value in ("", "off"):
        return ""
    address = ipaddress.IPv4Address(INTERNET_NAMES.get(value, value))     # AddressValueError is a ValueError
    if not address.is_global or address.is_multicast:
        raise ValueError(value)
    return str(address)


class Store:
    """What the dashboard remembers between runs, in devices.json: the names, types and "known"
    marks people set, when each device was first and last seen, and its recent answer times.
    Devices are keyed by hardware address (or by IP address when that isn't known)."""

    def __init__(self, path=STORE_FILE):
        self.path, self.lock, self.devices, self.events = path, threading.RLock(), {}, []
        self.settings, self._fresh = {"every": 0, "notify": False, "keep": 30, "asked": False, "internet": ""}, []   # asked: "Keep watching" was answered
        self._saved, self._dirty = float("-inf"), False   # _saved: time.monotonic() of the last write (never yet)
        self._introduced = {}                       # mac -> (name, system) heard from devices not seen yet

    def load(self):
        data = {}
        if self.path:
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass
        if not isinstance(data, dict):
            data = {}
        devices, events, settings = data.get("devices"), data.get("events"), data.get("settings")
        if isinstance(devices, dict):
            self.devices = {str(k): v for k, v in devices.items() if isinstance(v, dict)}
        if isinstance(events, list):
            self.events = [e for e in events if isinstance(e, list) and len(e) == 3][-EVENTS:]
        if isinstance(settings, dict):
            self.settings.update({k: v for k, v in settings.items() if k in self.settings})
        try:
            self.settings["internet"] = internet_target(self.settings["internet"])
        except ValueError:                        # a hand-edited file: the check stays off
            self.settings["internet"] = ""
        return self

    def save(self):
        """Write devices.json now. The lock is held to the end, so two threads never write the temp file at once."""
        if not self.path:
            return
        with self.lock:
            text = json.dumps({"version": 1, "settings": self.settings, "devices": self.devices, "events": self.events},
                              indent=1, ensure_ascii=False)
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                temp = self.path.with_suffix(".tmp")
                temp.write_text(text, encoding="utf-8")
                os.replace(temp, self.path)
            except OSError as problem:
                raise ScanError(f"Couldn't save to {self.path} ({problem.strerror}).") from None
            self._saved, self._dirty = time.monotonic(), False

    def flush(self, older_than=0):
        """Write pending scan results now, or once the last write is older than `older_than` seconds.
        Changes people make are written at once; scan results wait, so the file isn't rewritten every minute."""
        if self._dirty and time.monotonic() - self._saved >= older_than:
            try:
                self.save()
            except ScanError as problem:
                print(f"\n  {problem}")

    def get(self, key):
        with self.lock:
            rec = self.devices.get(key, {})
            return dict(rec, history=list(rec.get("history", [])))

    def heard(self, mac, name, system):
        """A device said its name and system while joining (DHCP). Kept as "dhcp" and "os"; a device no
        scan has found yet keeps them waiting (in memory, at most 64) until one does.
        Returns True when the last scan already found the device here (nothing new to scan for)."""
        with self.lock:
            rec = self.devices.get(mac)
            if rec is None:
                self._introduced.pop(mac, None)
                self._introduced[mac] = (name, system)
                while len(self._introduced) > 64:
                    del self._introduced[next(iter(self._introduced))]
                return False
            self._introduce(rec, name, system)
            return bool(rec.get("present"))

    def _introduce(self, rec, name, system):
        for field, value in (("dhcp", name), ("os", system)):
            if value and rec.get(field) != value:
                rec[field], self._dirty = value, True

    def seen(self, found, now, net):
        """Record one finished scan. A device never seen before is "new" (except on the very first scan)."""
        with self.lock:
            self._fresh = []
            first_run = not any("first_seen" in rec for rec in self.devices.values())
            present = set()
            for device in found:
                key = device["mac"] or device["ip"]
                present.add(key)
                rec = self.devices.setdefault(key, {})
                device["joined"] = not first_run and "first_seen" not in rec
                if device["joined"]:
                    rec["new"] = True
                    self._log(now, key, "joined")
                elif rec.get("present") is False and not device["self"]:
                    self._log(now, key, "back")
                rec["present"] = True
                rec.setdefault("first_seen", round(now))
                rec.update(last_seen=round(now), ip=device["ip"], mac=device["mac"], net=net)
                for field in ("host", "vendor", "model"):
                    if device.get(field):
                        rec[field] = device[field]
                if key in self._introduced:
                    self._introduce(rec, *self._introduced.pop(key))
                if device["self"] or device["gateway"]:
                    rec["known"] = True
                    rec.pop("new", None)
                if device["self"]:
                    rec["self"] = True
                answer = device["ms"] if device["responding"] and not device["self"] else None
                rec.setdefault("history", []).append([round(now), answer])
                del rec["history"][:-HISTORY]
                sessions = rec.setdefault("sessions", [])
                if sessions and now - sessions[-1][1] <= SESSION_GAP:
                    sessions[-1][1] = round(now)
                else:
                    sessions.append([round(now), round(now)])
                rec["sessions"] = [stay for stay in sessions if stay[1] >= now - SESSION_DAYS * 86400]
            for key, _ in self.away(present, now, net):
                rec = self.devices[key]
                if rec.get("present"):
                    self._log(now, key, "left")
                rec["present"] = False
                if now - rec.get("last_seen", now) < 86400:      # a gap in the answer times, for the first day only
                    rec.setdefault("history", []).append([round(now), None])
                    del rec["history"][:-HISTORY]
            keep = self.settings.get("keep", 30) * 86400
            for key in [k for k, rec in self.devices.items() if self._expired(rec, now, keep)]:
                del self.devices[key]
            fresh = list(self._fresh)
            self._dirty = True
        self.flush(SAVE_EVERY)
        return fresh

    @staticmethod
    def _expired(rec, now, keep):
        """Devices nobody set up: gone longer than the keep time, or visitors gone a day. A visitor is a device
        that made up its address (guest phones in a cafe get a new one per visit) or stayed only a few
        minutes, and wasn't seen on 3 or more days. Anything a person named, typed, grouped or marked stays."""
        if rec.get("self") or "first_seen" not in rec or any(rec.get(field) for field in CLEAN):
            return False
        gone = now - rec.get("last_seen", now)
        if gone > keep:
            return True
        if rec.get("present") is not False or gone <= 86400:
            return False
        stays = rec.get("sessions", [])
        regular = len({time.strftime("%Y%m%d", time.localtime(a)) for a, _ in stays}) >= 3
        stayed = sum(max(b - a, 60) for a, b in stays)
        return not regular and (is_private_mac(rec.get("mac", "")) or stayed < PASSER_BY)

    def _log(self, now, key, what):
        entry = [round(now), key, what]
        self.events.append(entry)
        self._fresh.append(entry)
        del self.events[:-EVENTS]

    def name(self, key):
        rec = self.devices.get(key, {})
        return (rec.get("label") or short_name(rec.get("host", ""))
                or (f"{rec['vendor']} device" if rec.get("vendor") else f"Unnamed device ({rec.get('ip') or key})"))

    def configure(self, changes):
        """Settings from the dashboard: background scan interval, desktop alerts, how long to keep devices,
        whether the "Keep watching" offer was answered (choosing a background scan answers it too), and who the
        internet check pings. A bad internet target raises ValueError before anything changes."""
        target = internet_target(changes["internet"]) if "internet" in changes else None
        with self.lock:
            if changes.get("every") in INTERVALS and isinstance(changes.get("every"), int):
                self.settings["every"], self.settings["asked"] = changes["every"], True
            if changes.get("asked") is True:
                self.settings["asked"] = True
            if "notify" in changes:
                self.settings["notify"] = bool(changes["notify"])
            if changes.get("keep") in KEEP_DAYS and isinstance(changes.get("keep"), int):
                self.settings["keep"] = changes["keep"]
            if target is not None:
                self.settings["internet"] = target
        self.save()

    def recent(self, limit=EVENTS):
        """The newest activity first, with each device's current name."""
        with self.lock:
            return [{"t": at, "key": key, "what": what, "name": self.name(key)}
                    for at, key, what in reversed(self.events[-limit:])]

    def away(self, present, now, net):
        """[(key, record)] of devices seen on this network before but not in this scan."""
        with self.lock:
            return [(key, dict(rec)) for key, rec in self.devices.items()
                    if key not in present and "first_seen" in rec and not rec.get("self") and rec.get("net") == net
                    and rec.get("last_seen", 0) > now - self.settings.get("keep", 30) * 86400]

    def update(self, key, changes):
        """Apply what a person changed (the fields of CLEAN). Empty values remove the setting.
        "seen" (the row was opened), naming, typing, grouping, noting or marking known clears "new"."""
        with self.lock:
            rec = self.devices.setdefault(key, {})
            if changes.get("seen") or any(changes.get(field) for field in ("label", "kind", "group", "note", "known")):
                rec.pop("new", None)
            for field, clean in CLEAN.items():
                if field in changes:
                    value = clean(changes[field])
                    if value:
                        rec[field] = value
                    else:
                        rec.pop(field, None)
        self.save()

    def clear(self, what, key=None):
        """Delete remembered data. what: "history" (answer times), "sessions" (presence), "events" (activity),
        "away" (devices not found in the last scan), "all" (every device and event; settings stay),
        or "device" (one device's answer times, presence and activity, given its key)."""
        with self.lock:
            if what == "all":
                self.devices, self.events = {}, []
            elif what == "away":
                for gone in [k for k, rec in self.devices.items() if rec.get("present") is False and not rec.get("self")]:
                    del self.devices[gone]
            elif what == "events":
                self.events = []
            elif what in ("history", "sessions"):
                for rec in self.devices.values():
                    rec.pop(what, None)
            elif what == "device" and key in self.devices:
                for field in ("history", "sessions"):
                    self.devices[key].pop(field, None)
                self.events = [e for e in self.events if e[1] != key]
            else:
                raise ValueError
        self.save()

    def facts(self):
        """Counts for the settings panel."""
        with self.lock:
            size = 0
            try:
                size = self.path.stat().st_size if self.path else 0
            except OSError:
                pass
            return {"path": str(self.path or ""), "bytes": size, "devices": len(self.devices), "events": len(self.events),
                    "answers": sum(len(rec.get("history", [])) for rec in self.devices.values()),
                    "stays": sum(len(rec.get("sessions", [])) for rec in self.devices.values())}

    def forget(self, key):
        with self.lock:
            self.devices.pop(key, None)
        self.save()
