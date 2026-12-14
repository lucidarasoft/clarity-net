# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""The scan itself, run in the background, plus the made-up devices of --demo."""

import ipaddress
import random
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout, as_completed
from functools import partial

from . import __build__, __version__
from .actions import startup_enabled
from .alerts import device_link
from .devices import away_device, describe
from .names import DhcpListener, NameLookups
from .log import say
from .store import KIND_NAMES, OWN_STATE, SAVE_EVERY, Store, uptime
from .system import (MAX_ADDRESSES, MORE_SERVICES, PORT_GAP, QUICK_PORTS, SERVICES, SYSTEM, ScanError, default_gateways, in_docker_bridge,
                     interface_details, knock, link_type, local_ip, neighbours, nudge, online, ping, worker_count)
from .vendors import VENDORS

FIND_FOR = 120          # a "Find it" watch ends after this many seconds
FIND_EVERY = 2          # and checks the devices this often
FIND_MISSES = 2         # checks in a row with no answer before a device counts as gone
JOIN_SCAN_GAP = 60      # a device that joins starts a scan, at most once in this many seconds
ROUND_MOST = 60         # the schedule looks again at least this often (seconds); with nothing due it sleeps that long
TRAY_WAIT_MOST = 60     # /api/tray: the tray icon's question waits at most this long for a change (seconds)
INTERNET_WAIT = 3       # at the end of a scan, the internet answers get at most this many more seconds
CHECK_WORKERS = 32      # devices whose ports are checked at the same time (each one slowly, see PORT_GAP)
DEMO_GAP = 0.35         # the demo's port checks: quicker, so the progress is easy to see
STALE_SCANS = 3         # health: no scan for this many intervals is a problem,
STALE_MIN = 900         # and never sooner than this (seconds)
SCAN_FAILS = 3          # failed scans in a row before a "scans keep failing" alert
INTERNET_FAILS = 2      # internet checks in a row with no answer before an "internet stopped answering" alert
DOCKER_BRIDGE = ("ClarityNet runs inside Docker's own network and can't see your devices. "
                 "Start it with --network host (in compose.yaml: network_mode: host).")


def note_round(state, targets, replies, seen, misses):
    """One "Find it" check. A device that answered before and then misses FIND_MISSES checks in a row is
    "gone"; a gone device that answers again is "back"."""
    for key in targets:
        if key in replies:
            if key in state["gone"] and key not in state["back"]:
                state["back"].append(key)
            seen.add(key)
            misses[key] = 0
        elif key in seen:
            misses[key] = misses.get(key, 0) + 1
            if misses[key] >= FIND_MISSES and key not in state["gone"]:
                state["gone"].append(key)


def answer(job):
    """The result of a side job of the scan, or None when it isn't there in time (or wasn't started)."""
    try:
        return job.result(timeout=INTERNET_WAIT) if job else None
    except FuturesTimeout:
        return None


def find_network(chosen=None):
    """Work out which range to scan and who the router is."""
    me = local_ip()
    prefix, mac, adapter = interface_details(me) if me else (None, "", "")
    trimmed = False
    if chosen:                                    # also the way out if a container's network is taken for Docker's own
        net = chosen
    elif in_docker_bridge():
        raise ScanError(DOCKER_BRIDGE)
    elif not me:
        raise ScanError("This computer isn't connected to a network. Join your Wi-Fi, then scan again.")
    else:
        net = ipaddress.ip_network(f"{me}/{prefix or 24}", strict=False)
        if not net.is_private:
            raise ScanError(f"This computer has a public address ({me}), so there is no home network around it "
                            "to scan. If that's wrong, start the script with --subnet, "
                            "for example --subnet 192.168.1.0/24.")
        if net.num_addresses > MAX_ADDRESSES:     # a big office network: stay close to home
            net, trimmed = ipaddress.ip_network(f"{me}/24", strict=False), True
    gateway = next((gw for gw in default_gateways() if ipaddress.ip_address(gw) in net), "")
    return {"net": net, "me": me or "", "mac": mac, "gateway": gateway, "trimmed": trimmed, "link": link_type(adapter)}


class Scanner:
    """Runs scans in the background and keeps the latest result for the dashboard."""

    def __init__(self, subnet=None, demo=False, on_done=None, store=None, updater=None, server=False, env=(), alerts=None, mqtt=None,
                 switch=None):
        self.subnet, self.demo, self.on_done, self.updater = subnet, demo, on_done, updater
        self.alerts = alerts                                      # the alert channels (alerts.Alerts), or None (--save, tests)
        self.mqtt = mqtt                                          # Home Assistant presence (mqtt.Mqtt, server mode), or None
        self.switch = switch                                      # Settings > General > Server mode (actions.ServerSwitch), or None
        self.server, self.address = server, ""                    # server mode (--server), and its address on this computer
        self.addresses = []                                       # server mode: where other devices open it (DashboardServer.urls)
        self.env = list(env)                                      # options set by CLARITYNET_ variables: names only, never values
        self.store = store or Store(None)
        self.lock = threading.Lock()
        self.workers = worker_count()
        self.scanning, self.progress, self.phase = False, 0.0, ""
        self.scans, self.finished, self.error = 0, None, ""     # finished: wall clock, for the page
        self._done_at = 0.0                                       # monotonic, for the schedule
        self.network, self.devices = {}, []
        self.internet = {"online": None, "target": "", "ms": None}   # see _scan
        self.hearing = False                                      # listening for devices that join
        self.started = round(time.time())                         # when this program started, for "Running since"
        self.counts = None                                        # (devices here, online, new) after a scan: the tray's
        self.tray_rev, self.tray_news = 0, threading.Condition()  # counts or the icon option changed (tray_changed)
        self._began = time.monotonic()                            # the same, for health()
        self.finding, self._find_stop = None, threading.Event()   # the "Find it" watch, see find()
        self.checking = {}                                        # key -> [ports knocked, of how many]: port checks running
        self.paused = False                                       # an update is about to restart the program: no new scans
        self.idle = threading.Event()                             # set while no scan runs
        self.idle.set()
        self.failing = {"scans": [0, 0.0, False], "internet": [0, 0.0, False]}   # in a row, since, alert sent
        self.wake = threading.Event()                             # set: the schedule's next round runs now (a setting changed)
        self.took, self.failed = None, 0                          # the last scan's seconds, failed scans since start (/metrics)

    def listen(self):
        """Hear the names devices give themselves as they join (not in the demo)."""
        if not self.demo:
            self.hearing = DhcpListener(self._heard).start()

    def _heard(self, mac, name, system):
        """A device said its name while joining. One the last scan didn't find here starts a scan, so it
        shows up (with its name, and a "joined" or "back" alert) within seconds, background scans or not."""
        here = self.store.heard(mac, name, system)
        with self.lock:
            if self.finding and not self.finding["over"] and mac not in self.finding["heard"]:
                self.finding["heard"].append(mac)
            due = not here and self.scans and time.monotonic() - self._done_at >= JOIN_SCAN_GAP
        if due:
            self.start()

    def find(self, on):
        """Start or stop "Find it": check the devices that are here every few seconds, to spot the one a
        person turns off and on again. Scheduled scans wait meanwhile, so that is not logged as leaving."""
        with self.lock:
            self._find_stop.set()                 # ends a watch that is still running
            self.finding = None
            if not on:
                self.wake.set()                   # background scans waited for the watch: look again now
                return
            stop = self._find_stop = threading.Event()
            targets = {device["mac"] or device["ip"]: device["ip"] for device in self.devices
                       if not device["self"] and not device["gateway"] and device["ip"]}
            state = self.finding = {"until": round(time.time()) + FIND_FOR, "watching": len(targets),
                                    "gone": [], "back": [], "heard": [], "over": False}
        threading.Thread(target=self._watch, args=(stop, state, targets), daemon=True).start()

    def _watch(self, stop, state, targets):
        deadline, seen, misses, step = time.monotonic() + FIND_FOR, set(), {}, 0
        while time.monotonic() < deadline:
            replies = self._find_round(targets, step)
            with self.lock:
                if stop.is_set():
                    return
                note_round(state, targets, replies, seen, misses)
            step += 1
            if stop.wait(max(0.0, min(FIND_EVERY, deadline - time.monotonic()))):
                return
        with self.lock:
            state["over"] = True
        self.wake.set()                           # background scans waited for the watch: look again now

    def _find_round(self, targets, step):
        """The keys of the devices that answer a ping right now."""
        if self.demo:                             # the demo plays it out: one device goes, comes back and says its name
            if step == 6:
                self._heard(DEMO_FIND, "Galaxy-Tab-S9", "Android 14")
            return set(targets) - ({DEMO_FIND} if 2 <= step <= 5 else set())
        if not targets:
            return set()
        with ThreadPoolExecutor(max_workers=min(self.workers, len(targets))) as pool:
            return {key for key, reply in zip(targets, pool.map(ping, targets.values())) if reply}

    def start(self):
        """Begin a scan unless one is already running."""
        with self.lock:
            if self.scanning or self.paused:
                return False
            self.scanning, self.progress, self.phase = True, 0.0, "Getting ready"
            self.idle.clear()
        threading.Thread(target=self.run, daemon=True).start()
        return True

    def run(self):
        """One complete scan. Never raises; problems end up in `self.error`."""
        self.scanning = True
        found, error, alerts, began = None, "", [], time.monotonic()
        try:
            found = self._demo_scan() if self.demo else self._scan()
        except ScanError as problem:
            error = str(problem)
        except Exception as problem:              # keep the dashboard alive whatever happens
            error = f"Something unexpected stopped the scan ({type(problem).__name__}: {problem})."
        with self.lock:
            now = time.time()
            if found is not None:
                if self.demo and not self.scans:
                    self._demo_seed(found, now)
                fresh = self.store.seen(found, now, self.network.get("id", ""), self.network.get("cidr", ""))
                self._known_ports(found)
                self.devices = found
                alerts = self._alert(fresh, self.store.important({d["mac"] or d["ip"] for d in found}, now), now)
            alerts += self._alert_health(error, found is not None, now)
            self.error, self.finished, self.progress = error, now, 1.0
            self.took, self.failed = round(time.monotonic() - began, 3), self.failed + bool(error)
            self._done_at = time.monotonic()
            self.scans += 1
            self.scanning = False
            self.idle.set()
        if alerts and self.alerts:                # planned and handed out outside the lock (alerts.plan)
            self.alerts.send(alerts, self.link_base())
        if found is not None:
            self.plan_checks()
        self.share()
        self.wake.set()                           # the schedule counts the next background scan from now
        if self.on_done:
            self.on_done(self)

    # ---- port checks: what each device offers, found slowly so it never looks like an attack ----

    def _known_ports(self, found):
        """What earlier port checks found joins each device (a scan itself knocks only QUICK_PORTS)."""
        for device in found:
            known = self.store.get(device["mac"] or device["ip"]).get("ports", [])
            device["ports"] = sorted(set(device["ports"]) | set(known))

    def plan_checks(self):
        """On a network with port checks on, check the devices not checked in the last day."""
        with self.lock:
            net = self.network.get("id", "")
            keys = [device["mac"] or device["ip"] for device in self.devices if not device["self"] and device["ip"]]
        if self.store.port_checks(net):
            self.check_services(self.store.due(keys, time.time()))

    def check_services(self, keys, deep=False):
        """Check what these present devices offer, in the background: each one gets one knock per well-known
        port (SERVICES; `deep`: MORE_SERVICES, only when a person asks), PORT_GAP apart. A device being checked
        already is skipped. A key that is not a present device (or this computer) raises ValueError."""
        ports = tuple(MORE_SERVICES if deep else SERVICES)
        with self.lock:
            here = {device["mac"] or device["ip"]: device["ip"] for device in self.devices
                    if not device["self"] and not device.get("away") and device["ip"]}
            if any(key not in here for key in keys):
                raise ValueError(keys)
            jobs = [key for key in dict.fromkeys(keys) if key not in self.checking]
            for key in jobs:
                self.checking[key] = [0, len(ports)]
            net = self.network.get("id", "")
        if jobs:
            threading.Thread(target=self._check_all, args=(net, {key: here[key] for key in jobs}, ports), daemon=True).start()

    def _check_all(self, net, jobs, ports):
        with ThreadPoolExecutor(max_workers=min(CHECK_WORKERS, len(jobs))) as pool:
            list(pool.map(partial(self._check_one, net, ports=ports), list(jobs), list(jobs.values())))

    def _here(self, key):
        """The device is still on the network (the last scan found it)."""
        with self.lock:
            return any((device["mac"] or device["ip"]) == key for device in self.devices)

    def _check_one(self, net, key, ip, ports):
        """Knock `ports` on one device, one at a time. A device that leaves meanwhile ends its check early;
        what was found so far is kept, and the ports not knocked keep what an earlier check found."""
        knocking = self._demo_knock if self.demo else partial(knock, timeout=1.5)      # unhurried: one port at a time
        gap, found, knocked = DEMO_GAP if self.demo else PORT_GAP, [], []
        try:
            for count, port in enumerate(ports, 1):
                if count > 1:
                    time.sleep(gap)
                    if not self._here(key):
                        break
                state, _ = knocking(ip, port)
                knocked.append(port)
                if state == "open":
                    found.append(port)
                with self.lock:
                    self.checking[key][0] = count
            ports_now = self.store.checked(net, key, found, knocked, time.time())
            with self.lock:
                for device in self.devices:
                    if (device["mac"] or device["ip"]) == key:
                        device["ports"] = ports_now
        finally:
            with self.lock:
                self.checking.pop(key, None)

    def _alert(self, fresh, important=(), now=0.0):
        """The alerts about devices from one scan, each only while its rule is on (store.RULES), never in the demo, and
        only from a network whose alerts are on: new devices, devices someone watches, known devices with a new address,
        and important devices offline longer than their time or back (store.important, `now` the scan's time). They go
        out together (alerts.plan)."""
        if self.demo or not self.store.alerts_on():
            return []
        rule = partial(self.store.rule, server=self.server)
        base = self.link_base()

        def about(key, **fields):
            return dict(fields, device=self.alert_device(key), link=device_link(base, key))
        alerts = [about(e[1], event="joined", time=e[0], rule="new", level="normal") for e in fresh if e[2] == "joined"] if rule("new") else []
        alerts += [about(e[1], event=e[2], time=e[0], rule="watch", level="normal") for e in fresh
                   if e[2] in ("back", "left") and self.store.get(e[1]).get("watch")] if rule("watch") else []
        alerts += [about(e[1], event="address", time=e[0], was=e[3], rule="address", level="normal")
                   for e in fresh if e[2] == "address"] if rule("address") else []
        alerts += [about(key, event=what, time=now, since=at, rule="important", level="important",
                         **({"gone": round(now - at)} if what == "online" else {})) for key, what, at in important] if rule("important") else []
        return alerts

    def _alert_health(self, error, scanned, now):
        """Scans that keep failing (SCAN_FAILS in a row) and the internet check not answering (INTERNET_FAILS checks in
        a row, only while it is on), each said once, then once more when it works again, and logged in the activity.
        Counted always, so turning a rule on later sends no old news; the alerts only while the rule is on, never in
        the demo."""
        alerts, scans, net = [], self.failing["scans"], self.failing["internet"]
        if self._streak(scans, bool(error), SCAN_FAILS, now):
            alerts.append({"event": "scans_failing", "time": now, "since": scans[1], "text": error, "rule": "scans"})
        elif not error:
            if scans[2]:
                alerts.append({"event": "scans_ok", "time": now, "gone": round(now - scans[1]), "rule": "scans"})
            scans[:] = [0, 0.0, False]
        if not self.store.settings["internet"]:
            net[:] = [0, 0.0, False]              # the check is off: nothing to say about it
        elif scanned and self.internet["target"]:
            missed = self.internet["ms"] is None
            if self._streak(net, missed, INTERNET_FAILS, now):
                alerts.append({"event": "internet_down", "time": now, "since": net[1], "target": self.internet["target"], "rule": "internet"})
            elif not missed:
                if net[2]:
                    alerts.append({"event": "internet_back", "time": now, "gone": round(now - net[1]), "rule": "internet"})
                net[:] = [0, 0.0, False]
        for alert in alerts:                      # going down at its first failure, back now
            self.store.note(alert.get("since", now), alert["event"])
        if self.demo:
            return []
        base = self.link_base()
        for alert in alerts:
            alert.update(device=None, link=base, level="important")
        return [a for a in alerts if self.store.rule(a["rule"], self.server)]

    @staticmethod
    def _streak(state, bad, limit, now):
        """Count one more check in a streak [in a row, since, said]: True when it has just reached `limit`."""
        if not bad:
            return False
        state[0] += 1
        state[1] = state[1] or now
        if state[0] >= limit and not state[2]:
            state[2] = True
            return True
        return False

    def new_version(self, latest):
        """The updater found a new version (once each): an alert when the "update" rule is on, and always for a
        security fix. To the alert channels only (the updater gives the desktop its own notice)."""
        critical = latest["level"] == "critical"
        if self.demo or not (critical or self.store.rule("update", self.server)) or not self.alerts:
            return
        self.alerts.send([{"event": "update", "time": time.time(), "device": None, "version": latest["version"],
                           "reason": latest.get("reason", ""), "link": self.link_base(),
                           "level": "important" if critical else "normal", "rule": None if critical else "update"}], self.link_base())

    def alert_device(self, key):
        """What an alert tells about one device, as the page names it."""
        rec = self.store.get(key)
        raw = next((d for d in self.devices if (d["mac"] or d["ip"]) == key), None) or away_device(rec)
        shown = describe(raw, rec)
        return {"key": key, "name": shown["name"], "ip": shown["ip"], "mac": shown["mac"], "maker": shown["vendor"], "kind": shown["kind"]}

    def share(self):
        """Home Assistant presence (mqtt.Mqtt): the new facts after a scan or a change on the page; only once a scan
        worked (before it every watched device would look away)."""
        if self.mqtt and self.finished and not self.error:
            self.mqtt.sync(self.snapshot(), self.link_base())

    def link_base(self):
        """The dashboard address alerts link to: the owner's choice, else the first address this copy prints."""
        chosen = self.store.settings.get("alert_link")
        return chosen or ((self.addresses[0] if self.server and self.addresses else self.address) or "").rstrip("/")

    def counters(self):
        """What /metrics counts beyond the snapshot (metrics.render)."""
        with self.lock:
            took, failed = self.took, self.failed
        return {"scan_seconds": took, "scans_failed": failed, "alerts": self.alerts.counts() if self.alerts else {}}

    def busy(self):
        """A scan or a "Find it" watch runs (an automatic update waits for it)."""
        return self.scanning or (self.finding is not None and not self.finding["over"])

    def health(self):
        """(ok, why) for /healthz: not ok when the last scan failed, or when no scan finished for STALE_SCANS
        intervals (at least STALE_MIN seconds). Never about the devices. A "Find it" watch or an update on its way
        stays well inside that, and with background scans off only a failed scan counts."""
        with self.lock:
            if self.paused:                       # an update restarts the program in a moment
                return True, ""
            if self.error:
                return False, "The last scan failed"
            every = self.store.settings.get("every") or 0
            quiet = time.monotonic() - (self._done_at if self.scans else self._began)
        if every and quiet >= max(STALE_SCANS * every, STALE_MIN):
            return False, f"No scan for {int(quiet // 60)} minutes"
        return True, ""

    def schedule(self):
        """Scan in the background every few minutes when that is turned on, so alerts arrive with no page open. Each
        round (when work is due, see next_round, or at once when `wake` is set) also ticks the alerts: the end of quiet
        hours and the daily summary don't wait for a scan. Between rounds the thread sleeps, which saves power."""
        while True:
            self.wake.wait(self.next_round())
            self.wake.clear()
            self.store.flush(SAVE_EVERY)
            if self.alerts and not self.demo:
                try:
                    self.alerts.tick(self.link_base())
                except Exception as problem:      # the top of this thread's work: scheduled scans must go on
                    say(f"Alerts stopped for a moment ({type(problem).__name__}: {problem}).", "ERROR")
            every = self.store.settings.get("every") or 0
            finding = self.finding is not None and not self.finding["over"]
            if every and not self.scanning and not finding and self.scans and time.monotonic() - self._done_at >= every:
                self.start()

    def tray_changed(self):
        """The tray icon's counts or its option changed: a waiting tray_state() answers now."""
        with self.tray_news:
            self.tray_rev += 1
            self.tray_news.notify_all()

    def tray_state(self, after=None, wait=0.0):
        """What the tray icon of a server at boot shows (/api/tray, tray.Companion). When `after` is the revision the icon
        has, wait up to `wait` seconds (at most TRAY_WAIT_MOST) for a change first, so the icon asks once a minute,
        not every few seconds."""
        deadline = time.monotonic() + min(wait, TRAY_WAIT_MOST)
        with self.tray_news:
            while self.tray_rev == after and self.tray_news.wait(max(0.0, deadline - time.monotonic())):
                pass
            rev = self.tray_rev
        return {"counts": self.counts, "started": self.started, "tray": self.store.settings["tray"], "rev": rev}

    def next_round(self):
        """Seconds until the schedule has work: the next background scan, just after the next minute begins when alerts
        are on (quiet hours and the daily summary are set in minutes), else ROUND_MOST. The end of a scan or of
        "Find it", and a setting change, wake it sooner (`wake`)."""
        wait = ROUND_MOST
        if self.alerts and not self.demo:
            wait = 60.5 - time.localtime().tm_sec    # the clock's minute, so not time.monotonic()
        every = self.store.settings.get("every") or 0
        with self.lock:
            waiting = self.scanning or self.paused or not self.scans or (self.finding is not None and not self.finding["over"])
            since = time.monotonic() - self._done_at
        if every and not waiting:
            wait = min(wait, every - since)
        return max(1.0, wait)

    def snapshot(self, net=""):
        """Everything the dashboard needs, as plain data. `net`: the id of another network to show
        (its devices, all away, and its history); empty or unknown shows the network of the last scan."""
        with self.lock:
            store = self.store
            here = store.current
            viewing = net if net and net != here and net in store.networks else here
            if viewing != here:
                devices = [describe(away_device(rec), rec) for _, rec in store.devices_of(viewing)]
            else:
                devices = [dict(describe(device, store.get(device["mac"] or device["ip"])),
                                checking=self.checking.get(device["mac"] or device["ip"])) for device in self.devices]
                if self.finished:
                    present = {device["key"] for device in devices}
                    devices += [describe(away_device(rec, bool(rec.get("missed"))), rec) for _, rec in store.away(present, time.time())]
            watched = store.watched(viewing)
            if watched:                           # important devices: their uptime up to the last scan (the same until the next)
                for device in devices:
                    if device["important"] and not device["self"]:
                        device["uptime"] = uptime(device["sessions"], watched, device["first_seen"], watched[-1][1], store.grace())
            internet, target = dict(self.internet), store.settings["internet"]
            if internet["target"] != target:      # the check was turned off or changed since the last scan
                internet.update(target=target, ms=None)
            return {
                "scanning": self.scanning, "progress": round(self.progress, 3), "phase": self.phase,
                "scan": self.scans, "finished": self.finished, "error": self.error,
                "network": dict(self.network), "internet": internet, "vendors": bool(VENDORS) or self.demo, "demo": self.demo, "hearing": self.hearing, "started": self.started,
                "server": self.server, **({"listen": self.address, "addresses": list(self.addresses)} if self.server else {}), "env": list(self.env),
                "find": None if self.finding is None else {k: list(v) if isinstance(v, list) else v for k, v in self.finding.items()},
                "kinds": list(KIND_NAMES), "devices": devices, "events": store.recent() if viewing == here else [],
                "networks": store.networks_list(), "viewing": viewing, "watched": watched,
                "settings": {k: v for k, v in store.settings.items() if k not in OWN_STATE}, "platform": SYSTEM,
                "alerts": {"channels": self.alerts.state() if self.alerts else [], "link": store.settings["alert_link"],
                           "auto": "" if store.settings["alert_link"] else self.link_base(), "rules": store.rules(self.server)},
                "startup": None if self.demo or self.server else startup_enabled(), "data": store.facts(),
                "boot": self.switch.state() if self.switch else None,
                "version": self.updater.shown_version if self.updater else __version__,
                "build": __build__,                                   # saved reports record which build made them
                **({"update": self.updater.state()} if self.updater else {}),
                **({"mqtt": self.mqtt.state()} if self.mqtt else {}),
            }

    def _step(self, progress, phase=None):
        self.progress = progress
        if phase:
            self.phase = phase

    def _scan(self):
        self._step(0.02, "Finding your network")
        found = find_network(self.subnet)
        net, me, gateway = found["net"], found["me"], found["gateway"]
        hosts = [str(host) for host in net.hosts()]
        self.network = {"cidr": str(net), "self": me, "gateway": gateway,
                        "hosts": len(hosts), "trimmed": found["trimmed"], "link": found["link"]}

        # Meanwhile: is the internet there (the system's own check, which sends nothing), and, only when the
        # person turned the internet check on, how fast the address they chose answers a ping.
        target = self.store.settings["internet"]
        side = ThreadPoolExecutor(max_workers=2)
        said, reply = side.submit(online), side.submit(ping, target) if target else None
        side.shutdown(wait=False)

        # 1. Ping everything. Devices that answer are "responding"; the rest may still show up
        #    below, because trying to reach them makes the system learn their hardware address.
        nudge(hosts)
        self._step(0.05, f"Pinging {len(hosts)} addresses")
        replies = {}
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            for count, (ip, took) in enumerate(zip(hosts, pool.map(ping, hosts)), 1):
                if took is not None:
                    replies[ip] = took
                self._step(0.05 + 0.6 * count / len(hosts))

        # 2. Sleeping phones can take a second or two to show up, so knock once more and wait.
        self._step(0.67, "Waiting for quiet devices")
        nudge(hosts)
        lookups = NameLookups()
        lookups.browse(hosts, me)
        early = neighbours(net)
        lookups.start((set(early) | set(replies)) - {me})
        for beat in range(1, 9):
            time.sleep(0.25)
            self._step(0.67 + 0.02 * beat)
        table = neighbours(net) or early

        # 3. Names, and for devices that ignore ping, a knock on two doors phones and web pages answer.
        #    (What every device offers is found later and slowly, by port checks.)
        self._step(0.85, "Asking devices what they are")
        others = (set(table) | set(replies)) - {me}
        lookups.start(others)
        began = time.monotonic()
        doors = self._knock(others - set(replies))
        names = lookups.wait(max(0.3, 2.5 - (time.monotonic() - began)))
        table.update(neighbours(net))             # devices that only answered multicast DNS or UPnP
        heard = {ip for ip in set(lookups.bonjour) | set(lookups.upnp) if ipaddress.ip_address(ip) in net}

        addresses = set(table) | set(replies) | heard
        if me and ipaddress.ip_address(me) in net:
            addresses.add(me)
        router_mac = table.get(gateway, "")
        self.network.update(router=router_mac, id=router_mac or str(net))   # a network is known by its router
        devices = []
        for ip in sorted(addresses, key=ipaddress.ip_address):
            mac = found["mac"] if ip == me else table.get(ip, "")
            via = ("ping" if ip in replies else "tcp" if ip in doors
                   else "mdns" if ip in lookups.mdns or ip in heard else "")
            if mac and mac == router_mac and ip not in (gateway, me) and not via:
                continue                          # the router speaking for an address nobody uses
            took, ttl = replies.get(ip) or (doors[ip]["ms"] if ip in doors else None, 0)
            devices.append({
                "ip": ip, "mac": mac, "host": socket.gethostname() if ip == me else names.get(ip, ""),
                "model": lookups.upnp.get(ip, {}).get("model", ""),
                "ms": took, "ttl": ttl, "via": via, "responding": bool(via) or ip == me,
                "ports": sorted(doors.get(ip, {}).get("open", [])),
                "self": ip == me, "gateway": ip == gateway, "link": found["link"] if ip == me else "",
            })
        pinged = answer(reply)
        self.internet = {"online": True if pinged else answer(said), "target": target, "ms": pinged[0] if pinged else None}
        return devices

    def _knock(self, addresses):
        """Who answers a knock on QUICK_PORTS: {ip: {"open": [ports], "ms": fastest answer}}.
        An address only appears if it answered at all, even just to say no."""
        doors = {}
        jobs = [(ip, port) for port in QUICK_PORTS for ip in sorted(addresses)]
        if not jobs:
            return doors
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {pool.submit(knock, ip, port): (ip, port) for ip, port in jobs}
            try:
                for count, future in enumerate(as_completed(futures, timeout=8), 1):
                    ip, port = futures[future]
                    state, took = future.result()
                    if state:
                        door = doors.setdefault(ip, {"open": [], "ms": took})
                        door["ms"] = min(door["ms"], took)
                        if state == "open":
                            door["open"].append(port)
                    self._step(0.85 + 0.13 * count / len(jobs))
            except FuturesTimeout:                     # a very busy network: keep what we have
                for future in futures:
                    future.cancel()
        return doors

    def _demo_seed(self, found, now):
        """Give the demo a past: answer-time history, some devices marked known, one that left, and a visit
        to a cafe earlier (a second network, while home was not watched)."""
        rng = random.Random(7)
        self.store.enter(DEMO[0][1], "192.168.1.0/24", now)
        for device in found:
            rec = self.store.devices.setdefault(device["mac"], {})
            if device["ip"].endswith((".27", ".50", ".52")):
                rec["link"] = "cable"                   # set by hand: the scanner can't see cables
            rec.update(first_seen=round(now - rng.randint(2, 40) * 86400), net="192.168.1.0/24",
                       known=not device["ip"].endswith((".60", ".71")))
            if not rec["known"]:
                rec.update(new=True, first_seen=round(now - 3600))
            rec.update(ports=DEMO_PORTS.get(device["mac"], []), ports_at=round(now - rng.uniform(1, 20) * 3600))
            base = device["ms"]
            rec["history"] = [[round(now - (30 - i) * 60),
                               None if (base is None and rng.random() < .8) or rng.random() < .06
                               else round((base or 20) * rng.lognormvariate(0, .35), 1)] for i in range(30)]
        for field in ("ports", "ports_at"):
            self.store.devices[DEMO_UNCHECKED].pop(field)
        self.store.devices["4e:11:9c:20:aa:01"] = {
            "first_seen": round(now - 9 * 86400), "last_seen": round(now - 3 * 3600), "ip": "192.168.1.88",
            "mac": "4e:11:9c:20:aa:01", "host": "Old-Laptop.local", "net": "192.168.1.0/24", "known": True,
            "history": [[round(now - (30 - i) * 60), None] for i in range(30)]}
        self.store.devices["f6:1b:2c:9d:40:7e"].update(watch=True, note="Sam's phone")
        groups = {".24": "Living room", ".27": "Living room", ".80": "Living room", ".63": "Bedroom", ".40": "Kitchen",
                  ".41": "Kitchen", ".45": "Office", ".50": "Office", ".52": "Office", ".31": "Family", ".34": "Family"}
        clock = time.localtime(now)
        midnight = now - (clock.tm_hour * 3600 + clock.tm_min * 60 + clock.tm_sec)
        for device in found:
            rec = self.store.devices[device["mac"]]
            ending = "." + device["ip"].rsplit(".", 1)[1]
            if ending in groups:
                rec["group"] = groups[ending]
            if ending in (".31", ".34", ".60"):           # people's things come and go
                stays = []
                for day in range(7, -1, -1):
                    base = midnight - day * 86400
                    windows = ((6.5, 8.7), (17.4, 23.4)) if ending != ".60" else ((19, 21.5),) if day in (1, 4) else ()
                    for start, end in windows:
                        a = base + (start + rng.uniform(-.4, .4)) * 3600
                        b = min(now, base + (end + rng.uniform(-.4, .4)) * 3600)
                        if b > a:
                            stays.append([round(a), round(b)])
                if ending != ".60":                       # here now: the last stay runs to now
                    if stays and stays[-1][1] >= now - 2400:
                        stays[-1][1] = round(now)
                    else:
                        stays.append([round(now - 2400), round(now)])
                rec["sessions"] = stays
            elif ending == ".71":
                rec["sessions"] = [[round(now - 3600), round(now)]]
            else:
                rec["sessions"] = [[round(now - 7 * 86400), round(now)]]
        self.store.devices["4e:11:9c:20:aa:01"]["sessions"] = [
            [round(midnight - day * 86400 + 9 * 3600), round(min(now - 3 * 3600, midnight - day * 86400 + 17 * 3600))]
            for day in range(6, -1, -1) if midnight - day * 86400 + 9 * 3600 < now - 3 * 3600]
        self.store.devices["4e:11:9c:20:aa:01"]["group"] = "Office"
        self._demo_cafe(now, rng)
        self._demo_trips(midnight, rng)
        self.store.events = [[round(now - 2 * 86400), "f6:1b:2c:9d:40:7e", "left"],
                             [round(now - 2 * 86400 + 5400), "f6:1b:2c:9d:40:7e", "back"],
                             [round(now - 3 * 3600), "4e:11:9c:20:aa:01", "left"],
                             [round(now - 3600), "00:09:bf:3e:52:c7", "joined"],
                             [round(now - 3600), "9a:be:07:c3:11:f0", "joined"],
                             [round(now - 1500), "ce:44:19:a0:5b:22", "left"],
                             [round(now - 600), "ce:44:19:a0:5b:22", "back"]]
        self.store.events += [[round(midnight - 20 * 3600), "00:11:32:d4:90:6a", "offline"],   # yesterday the NAS rebooted
                              [round(midnight - 20 * 3600 + 1500), "00:11:32:d4:90:6a", "online"],     # for an update,
                              [round(midnight - 3 * 3600), "", "internet_down"],               # and the internet dropped
                              [round(midnight - 3 * 3600 + 420), "", "internet_back"]]
        # Important devices and their uptime: the NAS rebooted yesterday and once before; the Pi lost power twice.
        reboot, pi_out = round(midnight - 20 * 3600), [(round(now - 4.6 * 86400), 2400), (round(now - 1.3 * 86400), 1080)]
        self.store.devices["00:11:32:d4:90:6a"].update(important=15, first_seen=round(now - 40 * 86400), sessions=[
            [round(now - 7 * 86400), reboot - 3 * 86400], [reboot - 3 * 86400 + 720, reboot], [reboot + 1500, round(now)]])
        self.store.devices["d8:3a:dd:05:e7:41"].update(important=5, first_seen=round(now - 40 * 86400), sessions=[
            [round(now - 7 * 86400), pi_out[0][0]], [sum(pi_out[0]), pi_out[1][0]], [sum(pi_out[1]), round(now)]])
        self.store.events += [[at, "d8:3a:dd:05:e7:41", "offline"] for at, _ in pi_out] + \
                             [[at + took, "d8:3a:dd:05:e7:41", "online"] for at, took in pi_out]
        self.store.events.sort()

    def _demo_cafe(self, now, rng):
        """From 20 to 14 hours ago this computer was at a cafe: home has a gap, the cafe has its own devices.
        (Within a day, so the cafe's visitors are not dropped yet and the 24-hour chart shows the gap.)"""
        start = now - 20.5 * 3600
        left, back = start - 0.3 * 3600, start + 5.8 * 3600
        home = self.store.networks[DEMO[0][1]]
        home.update(name="Home", named=True)
        home["watched"] = [[round(now - 7 * 86400), round(now)]]
        self._demo_away(left, back)
        arrive, depart = start, start + 5.83 * 3600
        devices = {}
        for mac, host, maker, (begin, end), extra in DEMO_CAFE:
            a, b = start + (begin - 15.5) * 3600, start + (end - 15.5) * 3600
            ip = "192.168.1.1" if extra.get("router") else f"192.168.1.{rng.randint(2, 250)}"
            devices[mac] = dict(first_seen=round(a), last_seen=round(b), ip=ip, mac=mac,
                                host=host, vendor=maker, present=False, sessions=[[round(a), round(b)]], **extra)
        self.store.networks[DEMO_CAFE[0][0]] = {
            "name": "Cafe", "named": True, "cidr": "192.168.1.0/24", "router": DEMO_CAFE[0][0], "host": "HG7.bbrouter",
            "first_seen": round(arrive), "last_seen": round(depart), "watched": [[round(arrive), round(depart)]],
            "alerts": False, "asked": True, "devices": devices, "events": []}

    def _demo_away(self, left, back):
        """This computer was away from home from `left` to `back`: home was not watched, nothing was seen there."""
        home = self.store.networks[DEMO[0][1]]
        for rec in [home] + list(home["devices"].values()):
            field = "watched" if rec is home else "sessions"
            stays = []
            for a, b in rec.get(field, []):
                stays += [[a, round(left)], [round(back), b]] if a < left and b > back else [[a, b]]
            rec[field] = stays

    def _demo_trips(self, midnight, rng):
        """The places this laptop went over three months (DEMO_TRIPS), each its own network with a router,
        a few devices and one visit, so the network menu and Settings > Networks have something to show."""
        for number, (name, days, hours, count, alerts) in enumerate(DEMO_TRIPS):
            arrive = midnight - days * 86400 + hours[0] * 3600
            depart = midnight - days * 86400 + hours[1] * 3600
            if days < 7:
                self._demo_away(arrive, depart)
            router = "02:5e:%02x:%02x:%02x:01" % (number, rng.randrange(256), rng.randrange(256))
            devices = {router: dict(first_seen=round(arrive), last_seen=round(depart), ip="10.0.0.1", mac=router,
                                    host="gateway.lan", present=False, router=True, known=True, sessions=[[round(arrive), round(depart)]]),
                       DEMO[1][1]: dict(first_seen=round(arrive), last_seen=round(depart), ip="10.0.0.23", mac=DEMO[1][1],
                                        host=DEMO[1][2], vendor=DEMO[1][3], present=False, self=True, sessions=[[round(arrive), round(depart)]])}
            for _ in range(count - 1):
                a = rng.uniform(arrive, depart - 600)
                b = rng.uniform(a + 300, depart)
                mac = "%02x:%02x:%02x:%02x:%02x:%02x" % (rng.choice((0x3a, 0x00, 0x8e, 0xa4)), *(rng.randrange(256) for _ in range(5)))
                host, maker = rng.choice(DEMO_GUESTS)
                devices[mac] = dict(first_seen=round(a), last_seen=round(b), ip=f"10.0.0.{rng.randint(30, 250)}", mac=mac,
                                    host=host, vendor=maker, present=False, sessions=[[round(a), round(b)]],
                                    known=rng.random() < .6)     # the rest are visitors: the first scan drops them, as it would
            self.store.networks[router] = {
                "name": name or f"Network {number + 3}", "named": bool(name), "cidr": "10.0.0.0/24", "router": router,
                "host": "gateway.lan", "first_seen": round(arrive), "last_seen": round(depart),
                "watched": [[round(arrive), round(depart)]], "alerts": alerts, "asked": True, "devices": devices, "events": [],
                "ports": alerts}                          # places trusted enough for alerts get port checks too

    @staticmethod
    def _demo_knock(ip, port):
        """The demo's port check: the made-up devices answer from DEMO_PORTS (nothing is sent)."""
        mac = next((mac for last, mac, *_ in DEMO + DEMO_VISITOR if ip == f"192.168.1.{last}"), "")
        return ("open" if port in DEMO_PORTS.get(mac, []) + DEMO_MORE.get(mac, []) else "closed"), 1.0

    def _demo_scan(self):
        """Made-up devices, for trying out the dashboard without touching the network."""
        self.network = {"cidr": "192.168.1.0/24", "self": "192.168.1.23", "gateway": "192.168.1.1",
                        "hosts": 254, "trimmed": False, "router": DEMO[0][1], "id": DEMO[0][1]}
        for phase, start, end in (("Pinging 254 addresses", 0.05, 0.65), ("Waiting for quiet devices", 0.67, 0.83),
                                  ("Asking devices what they are", 0.85, 0.99)):
            for beat in range(8):
                self._step(start + (end - start) * beat / 7, phase)
                time.sleep(0.16)
        target = self.store.settings["internet"]
        self.internet = {"online": True, "target": target, "ms": round(random.uniform(11, 19), 1) if target else None}
        rows = DEMO + (DEMO_VISITOR if self.scans % 2 else [])
        return [{"ip": f"192.168.1.{last}", "mac": mac, "host": host, "vendor": maker, "ms": took, "ttl": ttl,
                 "via": "" if took is None else "ping" if ttl else "tcp", "ports": [],
                 "responding": took is not None or last == 23, "self": last == 23, "gateway": last == 1,
                 "link": "wifi" if last == 23 else "", "model": DEMO_MODELS.get(last, "")}
                for last, mac, host, maker, took, ttl, ports in sorted(rows)]


DEMO = [    # address ending, hardware address, name, maker, answer time (None = quiet), ping TTL, open ports
    (1,  "00:04:0e:5a:1c:90", "fritz.box",                "AVM GmbH",               1.8,   64,  [80, 443]),
    (23, "a4:83:e7:3b:77:10", "studio-macbook.local",     "Apple",                  None,  0,   []),
    (24, "00:0e:58:a2:6f:04", "Sonos-Living-Room.local",  "Sonos",                  4.2,   64,  [1400]),
    (27, "b0:a7:37:c1:08:5d", "roku-ultra.lan",           "Roku",                   6.1,   64,  [8060]),
    (31, "f6:1b:2c:9d:40:7e", "Sams-iPhone.local",       "",                       12.4,  0,   [62078]),
    (34, "ce:44:19:a0:5b:22", "Pixel-8.lan",              "",                       None,  0,   []),
    (40, "00:17:88:6b:e3:19", "hue-bridge.lan",           "Philips Lighting BV",    2.2,   64,  [80, 443]),
    (41, "24:0a:c4:7d:10:b8", "shelly-plug-kitchen.lan",  "Espressif",              9.7,   255, [80]),
    (45, "3c:2a:f4:1a:2b:3c", "BRW3C2AF41A2B3C.lan",      "Brother Industries",     140.0, 255, [80, 631, 9100]),
    (50, "00:11:32:d4:90:6a", "nas.lan",                  "Synology Incorporated",  0.9,   64,  [22, 80, 443, 445]),
    (52, "d8:3a:dd:05:e7:41", "raspberrypi.lan",          "Raspberry Pi Trading",   1.4,   64,  [22]),
    (60, "00:09:bf:3e:52:c7", "",                         "Nintendo",               None,  0,   []),
    (63, "44:65:0d:b9:27:e0", "echo-dot-bedroom.lan",     "Amazon Technologies",    5.5,   64,  []),
    (71, "9a:be:07:c3:11:f0", "",                         "",                       None,  0,   []),
    (80, "3c:5a:b4:66:0c:9f", "Chromecast-Ultra.local",   "Google",                 3.3,   64,  [8009]),
]
DEMO_FIND = "9a:be:07:c3:11:f0"   # the unnamed device the demo's "Find it" finds
DEMO_UNCHECKED = "3c:2a:f4:1a:2b:3c"   # the printer: not checked yet when the demo starts, so its check shows
DEMO_MODELS = {1: "AVM FRITZ!Box 7590", 24: "Sonos One", 27: "Roku Ultra", 50: "Synology DS220+"}   # what UPnP told
DEMO_VISITOR = [(96, "ea:52:7b:08:d1:36", "Guest-iPad.local", "", 8.0, 0, [62078])]
DEMO_PORTS = {mac: ports for _, mac, _, _, _, _, ports in DEMO + DEMO_VISITOR}   # what a port check finds
DEMO_MORE = {"00:11:32:d4:90:6a": [5000, 5001], "d8:3a:dd:05:e7:41": [1883, 8123]}   # and what only "Check more ports" finds
DEMO_CAFE = [    # the cafe: hardware address, name, maker, (arrived, left) as hours on a 15:30 to 21:20 clock, more fields
    ("b4:0f:3b:03:a5:a0", "HG7.bbrouter", "Huawei Technologies", (15.5, 21.33), {"router": True, "known": True}),
    ("a4:83:e7:3b:77:10", "studio-macbook.local", "Apple", (15.5, 21.33), {"self": True}),
    ("3e:91:0a:55:c2:18", "", "", (15.6, 16.4), {}),
    ("d2:44:7b:19:e0:6c", "Galaxy-S23.lan", "", (16.1, 19.8), {}),
    ("66:0f:c3:a8:12:9e", "", "", (17.0, 17.3), {}),
    ("00:1a:11:f2:b8:41", "", "Google", (15.5, 21.33), {}),
    ("8a:3d:5e:70:aa:02", "iPhone.local", "", (18.2, 20.9), {}),
    ("7e:20:b1:4c:09:d3", "", "", (19.1, 19.5), {}),         # a group of guests coming and going
    ("ba:61:0e:93:5f:27", "", "", (19.3, 19.9), {}),
    ("12:c8:44:a7:3e:b0", "", "", (19.6, 20.2), {}),
]
DEMO_TRIPS = [    # the demo's other networks: name ("" = never named), days ago, (from, to) hour of that day, devices, alerts
    ("Office", 2, (9, 17.5), 38, True),
    ("Co-working space", 3, (10, 15), 22, True),
    ("Client: Harbor Clinic", 4, (13, 16), 17, False),
    ("Airport lounge, gate B", 5, (6, 8), 31, False),
    ("Parents' house", 6, (12, 20), 9, True),
    ("Hotel Marina, room 412", 9, (15, 23.5), 14, False),
    ("Train Wi-Fi", 10, (7, 9.5), 26, False),
    ("Conference hall A", 12, (9, 18), 64, False),
    ("Client: Riverside Logistics, 3rd floor meeting room", 14, (10, 12), 19, False),
    ("Library", 16, (14, 18), 12, False),
    ("Sister's flat", 18, (11, 21), 7, False),
    ("Hotel Coral Bay", 21, (16, 23), 11, False),
    ("Gym", 23, (6.5, 8), 6, False),
    ("Bookshop cafe", 27, (15, 17), 10, False),
    ("Client: Summit Engineering, lab", 33, (9, 16), 28, False),
    ("Hospital waiting room", 38, (8, 11), 15, False),
    ("Holiday villa", 45, (12, 22), 5, False),
    ("Client: Greenfield School", 52, (8, 14), 44, False),
    ("Bus station", 58, (17, 18), 9, False),
    ("Old office", 64, (9, 17), 33, False),
    ("Hotel Sunrise, lobby", 71, (19, 21), 13, False),
    ("Workshop, test bench", 79, (10, 13), 8, False),
    ("", 85, (12, 13), 4, False),
    ("", 88, (18, 19), 6, False),
]
DEMO_GUESTS = [("", ""), ("", ""), ("iPhone.local", ""), ("Galaxy-S24.lan", ""), ("", "Intel Corporate"), ("LAPTOP-8F2KQ.lan", "Dell Inc."),
               ("", "Espressif"), ("printer.lan", "HP Inc."), ("Pixel-7.lan", ""), ("", "Apple"), ("ap-ceiling-2.lan", "Ubiquiti Inc"), ("", "")]
