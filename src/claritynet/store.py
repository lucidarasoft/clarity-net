# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""What the dashboard remembers between runs (devices.json in the cache folder)."""

import bisect
import ipaddress
import json
import os
import threading
import time

from .alerts import QUIET, SUMMARY, timing
from .log import say
from .names import short_name
from .system import ScanError, is_private_mac
from .vendors import cache_dir

HISTORY = 40                                      # answer times kept per device, one per scan
KEEP_DAYS = (1, 7, 30)                            # choices for how long devices that left stay listed
PASSER_BY = 15 * 60                               # unnamed visits shorter than this go a day after they leave
SAVE_EVERY = 120                                  # scan results reach the file at most this often (seconds)
EVENTS = 300                                      # activity log entries kept: joined, back, left; offline, online (important
                                                  # devices); internet_down/_back, scans_failing/_ok (key "": note())
SESSION_DAYS = 8                                  # presence history kept per device, at least (or the keep time)
INTERVALS = (0, 60, 300, 900)                     # background scan choices in seconds (0 = off)
GONE_AFTER = (5, 10, 20, 30)                      # choices for how long a missing device may stay missing (minutes)
PORT_RECHECK = 86400                              # on a network with port checks on, a device is checked again after this
NEW_NET = ("ask", "on", "off")                    # alerts for a network joined later: ask, send them, or stay quiet
UPDATE_FIELDS = {"update_checked": 0,             # what the updater remembers (update.py): when it last checked,
                 "update_later": None,            # a "Later" choice {"version", "until", "skip"},
                 "update_tries": None,            # automatic installs tried {"version", "count"},
                 "update_slot": None,             # this copy's place in a staged rollout (seconds, see update.policy),
                 "updated_to": "",                # the version just installed, until the page has shown it,
                 "update_alerted": ""}            # and the newest version an alert was considered for (once each)
ALERT_FIELDS = ("places",                         # alert places (alerts.py), without their secrets (secrets.json),
                "alert_link")                     # and the dashboard address alerts link to ("": the first one it prints)
RULES = {"new": True,                             # what sends an alert, and whether it starts on: a new device joins,
         "watch": True,                           # a watched device comes or goes,
         "important": True,                       # an important device is offline longer than its time (and back),
         "internet": True,                        # the internet check stops answering (and answers again),
         "scans": None,                           # scans keep failing (and work again); None: on in server mode,
         "address": False,                        # a known device gets a new address,
         "signin": False,                         # someone signs in from a new device (server mode),
         "update": False}                         # a new ClarityNet version (a security fix alerts anyway)
IMPORTANT = (5, 15, 60)                           # an important device may be offline this many minutes before an alert
INTERNET_NAMES = {"cloudflare": "1.1.1.1", "google": "8.8.8.8"}   # short names for the internet check
KIND_NAMES = ("router", "computer", "phone", "tv", "speaker", "printer", "console", "plug", "unknown")


def store_file():
    """devices.json in the data folder of this run."""
    return cache_dir() / "devices.json"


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
    "important": lambda value: value if type(value) is int and value in IMPORTANT else 0,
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


def set_up(rec):
    """A person named, typed, grouped, noted or marked this device."""
    return any(rec.get(field) for field in CLEAN)


def _stay(sessions, now, days, gap):
    """Add a scan at `now` to a list of [start, end] stays and drop the ones older than `days`.
    A scan at most `gap` seconds after the last stay ends makes that stay longer; a later one starts a new stay."""
    if sessions and now - sessions[-1][1] <= gap:
        sessions[-1][1] = round(now)
    else:
        sessions.append([round(now), round(now)])
    return [stay for stay in sessions if stay[1] >= now - days * 86400]


class Store:
    """What the dashboard remembers between runs, in devices.json: the names, types and "known"
    marks people set, when each device was first and last seen, and its recent answer times.
    Each network (known by its router's hardware address, or its range when that isn't known) keeps its
    own devices and activity; `devices` and `events` are those of the network of the last scan.
    Devices are keyed by hardware address (or by IP address when that isn't known)."""

    def __init__(self, path):
        self.path, self.lock = path, threading.RLock()
        self.networks, self.current = {}, ""        # id -> network (see _enter); current: the last scan's network
        self._loose = {"devices": {}, "events": []}   # devices before the first scan (and a 1.0 file's set-up ones)
        self.settings, self._fresh = {"every": 0, "notify": False, "keep": 30, "asked": False, "internet": "", "new_net": "ask",   # asked: "Keep watching" was answered
                                      "gone": 10, "updates": True, **UPDATE_FIELDS, "places": [], "alert_link": "",
                                      "rules": {}, "quiet": dict(QUIET), "summary": dict(SUMMARY)}, []   # rules: the owner's choices only (RULES has the rest)
        self._saved, self._dirty = float("-inf"), False   # _saved: time.monotonic() of the last write (never yet)
        self._introduced = {}                       # mac -> (name, system) heard from devices not seen yet

    def _part(self):
        return self.networks.get(self.current) or self._loose

    @property
    def devices(self):
        return self._part()["devices"]

    @devices.setter
    def devices(self, value):
        self._part()["devices"] = value

    @property
    def events(self):
        return self._part()["events"]

    @events.setter
    def events(self, value):
        self._part()["events"] = value

    def _days(self):
        return max(SESSION_DAYS, self.settings.get("keep", 30))

    def grace(self):
        """Seconds a device may be missing before it counts as gone: the "gone" setting, but at least two scan
        intervals, so one skipped scan never decides. Scans further apart than this also end a stay."""
        return max(self.settings["gone"] * 60, 2 * (self.settings.get("every") or 0))

    def load(self):
        data = {}
        if self.path:
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass
        if not isinstance(data, dict):
            data = {}
        networks, settings = data.get("networks"), data.get("settings")
        if isinstance(networks, dict):
            self.networks = {str(k): self._tidy(v) for k, v in networks.items() if isinstance(v, dict)}
            self.current = data.get("current") if data.get("current") in self.networks else ""
        if isinstance(data.get("devices"), dict):    # a 1.0 file, or no scan yet: they join the first network (see _carried)
            self._loose = self._tidy({"devices": data["devices"], "events": data.get("events")})
        if isinstance(settings, dict):
            self.settings.update({k: v for k, v in settings.items() if k in self.settings})
        try:
            self.settings["internet"] = internet_target(self.settings["internet"])
        except ValueError:                        # a hand-edited file: the check stays off
            self.settings["internet"] = ""
        for name, kind in (("update_later", dict), ("update_tries", dict), ("updated_to", str), ("update_alerted", str),
                           ("update_checked", (int, float)), ("update_slot", int)):
            if not isinstance(self.settings[name], kind):                 # a hand-edited file: forget it
                self.settings[name] = UPDATE_FIELDS[name]
        self.settings["updates"] = self.settings["updates"] is not False
        rules = self.settings["rules"]
        self.settings["rules"] = {k: v for k, v in rules.items() if k in RULES and isinstance(v, bool)} if isinstance(rules, dict) else {}
        if not isinstance(self.settings["places"], list):                 # a hand-edited file: forget it
            self.settings["places"] = []
        if not isinstance(self.settings["alert_link"], str):
            self.settings["alert_link"] = ""
        if not isinstance(self.settings["gone"], int) or self.settings["gone"] not in GONE_AFTER:   # a hand-edited file
            self.settings["gone"] = 10
        for name, usual in (("quiet", QUIET), ("summary", SUMMARY)):
            saved, self.settings[name] = self.settings[name], dict(usual)
            try:
                self.settings.update(timing({name: {k: v for k, v in saved.items() if k != "since"}}, self.settings, 0))
            except (ValueError, AttributeError):  # a hand-edited file: the default
                continue
            if name == "summary" and isinstance(saved.get("since"), (int, float)):
                self.settings[name]["since"] = saved["since"]
        return self

    @staticmethod
    def _tidy(network):
        devices, events = network.get("devices"), network.get("events")
        network["devices"] = {str(k): v for k, v in devices.items() if isinstance(v, dict)} if isinstance(devices, dict) else {}
        network["events"] = [e for e in events if isinstance(e, list) and len(e) == 3][-EVENTS:] if isinstance(events, list) else []
        return network

    def save(self):
        """Write devices.json now. The lock is held to the end, so two threads never write the temp file at once."""
        if not self.path:
            return
        with self.lock:
            data = {"version": 2, "settings": self.settings, "current": self.current, "networks": self.networks}
            if self._loose["devices"]:
                data.update(self._loose)
            text = json.dumps(data, indent=1, ensure_ascii=False)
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
                say(str(problem), "ERROR")

    def get(self, key):
        with self.lock:
            rec = self.devices.get(key, {})
            return dict(rec, history=list(rec.get("history", [])))

    def heard(self, mac, name, system):
        """A device said its name and system while joining (DHCP). Kept as "dhcp" and "os"; a device no
        scan has found yet keeps them waiting (in memory, at most 64) until one does.
        Returns True when the last scan found the device here (nothing new to scan for); one only missing from the
        last scans is coming back, so that is worth a scan."""
        with self.lock:
            rec = self.devices.get(mac)
            if rec is None:
                self._introduced.pop(mac, None)
                self._introduced[mac] = (name, system)
                while len(self._introduced) > 64:
                    del self._introduced[next(iter(self._introduced))]
                return False
            self._introduce(rec, name, system)
            return bool(rec.get("present")) and not rec.get("missed")

    def _introduce(self, rec, name, system):
        for field, value in (("dhcp", name), ("os", system)):
            if value and rec.get(field) != value:
                rec[field], self._dirty = value, True

    def enter(self, net, cidr, now):
        """Make `net` the current network, creating it when it is new. Returns True for a network never seen.
        The first network ever is watched with alerts (the global setting decides); a later new one follows
        the "new_net" setting: ask first, alerts on, or quiet.
        A network first known only by its range takes its router's id once a scan learns it."""
        with self.lock:
            return self._enter(net, cidr, now)

    def _enter(self, net, cidr, now):
        fresh = net not in self.networks
        if fresh and cidr != net and self.networks.get(cidr, {}).get("router") == "":
            self.networks[net], fresh = self.networks.pop(cidr), False
        if fresh:
            first, choice = not self.networks, self.settings["new_net"]
            if first:
                self._loose["devices"] = self._carried(self._loose["devices"], cidr)
            self.networks[net] = dict(self._loose if first else {"devices": {}, "events": []},
                                      name=f"Network {len(self.networks) + 1}", named=False, cidr=cidr, router="",
                                      host="", first_seen=round(now), watched=[],
                                      alerts=first or choice == "on", asked=first or choice != "ask",
                                      ports=first)     # port checks: the first network is usually home; others start quiet
            if first:
                self._loose = {"devices": {}, "events": []}
        self.current = net
        network = self.networks[net]
        network.update(cidr=cidr, last_seen=round(now), watched=_stay(network.setdefault("watched", []), now, self._days(), self.grace()))
        return fresh

    @staticmethod
    def _carried(devices, cidr):
        """Devices from before the first scan that join the first network: what a person set up, and, from a 1.0
        file (which kept every network in one list, each device with its range in "net"), every device seen on
        this range, so the names it heard, first seen and history stay. Devices of other ranges are left out."""
        kept = {}
        for key, rec in devices.items():
            if set_up(rec) or rec.get("known") or rec.get("net") == cidr:
                rec.pop("net", None)               # 1.1 knows a device's network by where it is kept
                kept[key] = rec
        return kept

    def seen(self, found, now, net, cidr=""):
        """Record one finished scan of network `net` (its id; `cidr` its range, when that differs).
        A device never seen before is "new", except on the first scan of a network.
        A device missing from a scan is not gone at once (phones sleep and skip scans): it stays here as missing
        ("missed": scans missed in a row) until it has been missing for grace() and 2 scans, then it "left" at the
        time it was last seen. After a long time with no scans (ClarityNet not running) one missed scan is enough.
        Back while missing: nothing happened, and its stay goes on unbroken."""
        with self.lock:
            self._fresh = []
            grace = self.grace()
            first_run = self.enter(net, cidr or net, now)
            network = self.networks[net]
            present = set()
            for device in found:
                key = device["mac"] or device["ip"]
                present.add(key)
                rec = self.devices.setdefault(key, {})
                missed, gap = rec.pop("missed", 0), now - rec.get("last_seen", now)
                device["joined"] = not first_run and "first_seen" not in rec
                if device["joined"]:
                    rec["new"] = True
                    self._log(now, key, "joined")
                elif (rec.get("present") is False or (missed and gap > 2 * grace)) and not device["self"]:
                    if rec.get("present") is not False:   # missing over a long time with no scans: it left meanwhile
                        self._log(rec["last_seen"], key, "left")
                    self._log(now, key, "back")
                if rec.get("known") and device["mac"] and rec.get("ip") and rec["ip"] != device["ip"] and not device["self"]:
                    self._fresh.append([round(now), key, "address", rec["ip"]])    # an alert only, not activity
                rec["present"] = True
                rec.setdefault("first_seen", round(now))
                rec.update(last_seen=round(now), ip=device["ip"], mac=device["mac"])
                for field in ("host", "vendor", "model"):
                    if device.get(field):
                        rec[field] = device[field]
                if key in self._introduced:
                    self._introduce(rec, *self._introduced.pop(key))
                if device["self"] or device["gateway"]:
                    rec["known"] = True
                    rec.pop("new", None)
                if device["gateway"]:
                    rec["router"] = True
                    network.update(router=device["mac"], host=device.get("host") or network.get("host", ""))
                    if not network["named"] and short_name(network["host"]):
                        network["name"] = short_name(network["host"])
                if device["self"]:
                    rec["self"] = True
                answer = device["ms"] if device["responding"] and not device["self"] else None
                rec.setdefault("history", []).append([round(now), answer])
                del rec["history"][:-HISTORY]
                rec["sessions"] = _stay(rec.setdefault("sessions", []), now, self._days(), 2 * grace if missed else grace)
            for key, _ in self.away(present, now):
                rec = self.devices[key]
                gone = now - rec.get("last_seen", now)
                if rec.get("present"):
                    rec["missed"] = rec.get("missed", 0) + 1
                    if gone >= grace and (rec["missed"] >= 2 or gone > 2 * grace):
                        self._log(rec.get("last_seen", now), key, "left")
                        rec.pop("missed")
                        rec["present"] = False
                else:
                    rec["present"] = False
                if gone < 86400:                                 # a gap in the answer times, for the first day only
                    rec.setdefault("history", []).append([round(now), None])
                    del rec["history"][:-HISTORY]
            keep = self.settings.get("keep", 30) * 86400
            for some in self.networks.values():
                for key in [k for k, rec in some["devices"].items() if self._expired(rec, now, keep)]:
                    del some["devices"][key]
            for gone in [k for k, some in self.networks.items()
                         if k != net and not some["devices"] and now - some.get("last_seen", now) > keep]:
                del self.networks[gone]
            fresh = list(self._fresh)
            self._dirty = True
        self.flush(SAVE_EVERY)
        return fresh

    @staticmethod
    def _expired(rec, now, keep):
        """Devices nobody set up: gone longer than the keep time, or visitors gone a day. A visitor is a device
        that made up its address (guest phones in a cafe get a new one per visit) or stayed only a few
        minutes, and wasn't seen on 3 or more days. Anything a person named, typed, grouped or marked stays."""
        if rec.get("self") or "first_seen" not in rec or set_up(rec):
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

    def _log(self, at, key, what):
        """Add an event, in time order ("left" is logged later, at the time the device was last seen)."""
        entry = [round(at), key, what]
        bisect.insort(self.events, entry)
        self._fresh.append(entry)
        del self.events[:-EVENTS]

    def note(self, at, what):
        """A network event in the activity log (key ""): the internet check or the scans stopped or work again."""
        with self.lock:
            self._log(at, "", what)
            self._dirty = True

    def day(self, since, until):
        """What the daily summary tells about this network between `since` and `until`: devices seen, the names of new
        ones, [name, seconds] of each important device's outage and [times, seconds] the internet was down (both cut
        to the time asked; one still going counts to `until`)."""
        with self.lock:
            seen = sum(1 for rec in self.devices.values() if not rec.get("self")
                       and any(b >= since and a <= until for a, b in rec.get("sessions", [])))
            new = [self.name(key) for at, key, what in self.events if what == "joined" and since <= at <= until]
            outages = [[self.name(key), gone] for key, gone in self._downs("offline", "online", since, until)]
            internet = [gone for _, gone in self._downs("internet_down", "internet_back", since, until)]
            return {"seen": seen, "new": new, "outages": outages, "internet": [len(internet), sum(internet)]}

    def _downs(self, down, up, since, until):
        """[(key, seconds)] of the times between a `down` event and the next `up` one of the same key, cut to
        since..until."""
        found, start = [], {}
        for at, key, what in self.events:
            if what == down:
                start.setdefault(key, at)
            elif what == up and key in start:
                found.append((key, start.pop(key), at))
        found += [(key, at, until) for key, at in start.items()]
        return [(key, round(min(b, until) - max(a, since))) for key, a, b in found if b >= since and a <= until]

    def name(self, key):
        rec = self.devices.get(key, {})
        return (rec.get("label") or short_name(rec.get("host", ""))
                or (f"{rec['vendor']} device" if rec.get("vendor") else f"Unnamed device ({rec.get('ip') or key})"))

    def configure(self, changes):
        """Settings from the dashboard: background scan interval, desktop alerts, how long to keep devices,
        whether the "Keep watching" offer was answered (choosing a background scan answers it too), who the
        internet check pings, the alerts of networks joined later (NEW_NET), automatic updates (on or off), and how
        long a device may be missing before it counts as gone (GONE_AFTER, minutes), which events send alerts
        ({"rules": {name: bool}}, RULES; the ones not sent stay as they are), quiet hours and the daily summary
        (alerts.timing). A bad internet target, rule or time raises ValueError before anything changes (quiet hours
        that start when they end: alerts.Invalid, which says so)."""
        target = internet_target(changes["internet"]) if "internet" in changes else None
        rules = changes.get("rules", {})
        if not isinstance(rules, dict) or any(name not in RULES or not isinstance(on, bool) for name, on in rules.items()):
            raise ValueError(rules)
        with self.lock:
            self.settings.update(timing(changes, self.settings, time.time()))
            self.settings["rules"] = dict(self.settings["rules"], **rules)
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
            if changes.get("new_net") in NEW_NET:
                self.settings["new_net"] = changes["new_net"]
            if isinstance(changes.get("updates"), bool):
                self.settings["updates"] = changes["updates"]
            if changes.get("gone") in GONE_AFTER and isinstance(changes.get("gone"), int):
                self.settings["gone"] = changes["gone"]
        self.save()

    def set_update(self, **fields):
        """What the updater remembers (UPDATE_FIELDS): the last check, a "Later" choice, automatic tries, "updated to"."""
        with self.lock:
            self.settings.update({k: v for k, v in fields.items() if k in UPDATE_FIELDS})
            self.save()

    def set_alerting(self, **fields):
        """The alert places (checked by alerts.Alerts) or the address alerts link to (ALERT_FIELDS), saved at once."""
        with self.lock:
            self.settings.update({k: v for k, v in fields.items() if k in ALERT_FIELDS})
            self.save()

    def recent(self, limit=EVENTS):
        """The newest activity first, with each device's current name."""
        with self.lock:
            return [{"t": at, "key": key, "what": what, "name": self.name(key) if key else ""}
                    for at, key, what in reversed(self.events[-limit:])]

    def away(self, present, now):
        """[(key, record)] of devices seen on this network before but not in this scan."""
        with self.lock:
            return [(key, dict(rec)) for key, rec in self.devices.items()
                    if key not in present and "first_seen" in rec and not rec.get("self")
                    and rec.get("last_seen", 0) > now - self.settings.get("keep", 30) * 86400]

    def devices_of(self, net):
        """[(key, record)] of another network's devices (all away from here), newest first."""
        with self.lock:
            found = self.networks.get(net, {}).get("devices", {})
            return sorted(((key, dict(rec)) for key, rec in found.items() if "first_seen" in rec and not rec.get("self")),
                          key=lambda item: -item[1].get("last_seen", 0))

    def networks_list(self):
        """Every network this computer was on, the current one first, then the most recently seen."""
        with self.lock:
            rows = [{"id": key, "name": n["name"], "cidr": n.get("cidr", ""), "router": n.get("router", ""),
                     "connected": key == self.current, "first_seen": n.get("first_seen"), "last_seen": n.get("last_seen"),
                     "devices": sum(1 for rec in n["devices"].values() if not rec.get("self")),
                     "alerts": bool(n.get("alerts")), "asked": bool(n.get("asked")), "ports": bool(n.get("ports")),
                     "limited": n.get("limited")}
                    for key, n in self.networks.items()]
            return sorted(rows, key=lambda row: (not row["connected"], -(row["last_seen"] or 0)))

    def watched(self, net):
        """When this computer was on network `net`: [[start, end], ...]."""
        with self.lock:
            return [list(stay) for stay in self.networks.get(net, {}).get("watched", [])]

    def rules(self, server):
        """Every rule (RULES) as it stands: the owner's choice, else its default. `server`: server mode."""
        with self.lock:
            chosen = self.settings["rules"]
            return {name: chosen.get(name, server if usual is None else usual) for name, usual in RULES.items()}

    def rule(self, name, server):
        return self.rules(server)[name]

    def important(self, present, now):
        """Important devices of this network (CLEAN "important", minutes) after a scan that found `present` (keys):
        [(key, "offline", last seen)] for one missing longer than its time, once, and [(key, "online", last seen before)]
        for one back after that. A device back within its time gives nothing. The mark ("down": when it was last seen)
        is kept in the record, so a restart neither repeats an alert nor loses the one for coming back; a gap while
        ClarityNet was off counts from the last time it was seen."""
        found = []
        with self.lock:
            for key, rec in self.devices.items():
                if not rec.get("important") or rec.get("self"):
                    continue
                if key in present and "down" in rec:
                    found.append((key, "online", rec.pop("down")))
                elif key not in present and "down" not in rec and now - rec.get("last_seen", now) >= rec["important"] * 60:
                    rec["down"] = rec["last_seen"]
                    found.append((key, "offline", rec["down"]))
            for key, what, at in found:           # in the activity log: offline at the time last seen, back now
                self._log(at if what == "offline" else now, key, what)
            self._dirty = self._dirty or bool(found)
        if found:
            self.flush()                          # at once: an alert went out on the strength of this mark
        return found

    def alerts_on(self):
        """Desktop alerts may come from the current network. With one network there is nothing to choose:
        the global setting alone decides."""
        with self.lock:
            return len(self.networks) <= 1 or bool(self.networks.get(self.current, {}).get("alerts"))

    def set_networks(self, ids, changes):
        """A person renamed a network, chose the alerts, port checks or limited data of some, or forgot some (never
        the current one). Every id is checked first, so a bad list changes nothing: an unknown network, forgetting
        the current one, one name for several networks, or a limited data value other than true, false or null
        raises ValueError."""
        bad_limited = "limited" in changes and not (changes["limited"] is None or isinstance(changes["limited"], bool))
        with self.lock:
            if (not ids or any(net not in self.networks for net in ids) or ("name" in changes and len(ids) > 1)
                    or (changes.get("forget") and self.current in ids) or bad_limited):
                raise ValueError(ids)
            for net in dict.fromkeys(ids):       # an id sent twice counts once
                network = self.networks[net]
                if changes.get("forget"):
                    del self.networks[net]
                if "name" in changes:
                    name = CLEAN["label"](changes["name"])
                    network.update(name=name or short_name(network.get("host", "")) or network["name"], named=bool(name))
                if "alerts" in changes:
                    network.update(alerts=bool(changes["alerts"]), asked=True)
                if "ports" in changes:
                    network["ports"] = bool(changes["ports"])
                if "limited" in changes:                     # None: follow what the system says
                    network["limited"] = changes["limited"]
        self.save()

    def limited_choice(self):
        """Limited data as the person set it for the current network: True, False, or None (follow the system)."""
        with self.lock:
            return self.networks.get(self.current, {}).get("limited")

    def port_checks(self, net):
        """Port checks run on their own on network `net` (a person's choice per network)."""
        with self.lock:
            return bool(self.networks.get(net, {}).get("ports"))

    def due(self, keys, now):
        """The keys of this network's devices whose last port check is a day old, or that were never checked."""
        with self.lock:
            return [key for key in keys if now - self.devices.get(key, {}).get("ports_at", 0) >= PORT_RECHECK]

    def checked(self, net, key, ports, now):
        """Remember what a port check of device `key` on network `net` found."""
        with self.lock:
            rec = self.networks.get(net, {}).get("devices", {}).get(key)
            if rec is not None:
                rec.update(ports=sorted(ports), ports_at=round(now))
                self._dirty = True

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
            if not rec.get("important"):
                rec.pop("down", None)             # no longer important: no "back online" alert waits for it
        self.save()

    def clear(self, what, key=None):
        """Delete remembered data. what: "history" (answer times), "sessions" (presence and activity),
        "away" (devices not found in the last scan), "all" (every device and event; settings stay),
        or "device" (one device's answer times, presence and activity, given its key)."""
        with self.lock:
            if what == "all":
                self.networks = {key: dict(n, devices={}, events=[]) for key, n in self.networks.items() if key == self.current}
                self._loose = {"devices": {}, "events": []}
            elif what == "away":
                for gone in [k for k, rec in self.devices.items() if rec.get("present") is False and not rec.get("self")]:
                    del self.devices[gone]
            elif what in ("history", "sessions"):
                for rec in self.devices.values():
                    rec.pop(what, None)
                if what == "sessions":                # activity is built from presence
                    self.events = []
                    self._part()["watched"] = []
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
            parts = list(self.networks.values()) or [self._loose]
            every = [rec for part in parts for rec in part["devices"].values()]
            return {"path": str(self.path or ""), "bytes": size, "devices": len(every),
                    "events": sum(len(part["events"]) for part in parts), "networks": len(self.networks),
                    "answers": sum(len(rec.get("history", [])) for rec in every),
                    "stays": sum(len(rec.get("sessions", [])) for rec in every)}

    def forget(self, key):
        with self.lock:
            self.devices.pop(key, None)
        self.save()
