# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Alerts sent to places the owner adds: ntfy (an app that shows them on a phone) and webhooks. These are the only
requests ClarityNet sends on its own. One worker thread sends them, so scans and the page never wait. Tokens,
webhook secrets and webhook addresses live in secrets.json (only this user may read it), never in the page."""

import hashlib
import hmac
import http.client
import json
import queue
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

from . import __version__
from .auth import private_write
from . import log as logs
from .log import log, plain, say
from .system import ScanError

KINDS = ("ntfy", "webhook")
MOST_PLACES = 10                                  # alert places at most
TIMEOUT = 10                                      # seconds one try may take
WAITS = (2, 8)                                    # seconds before the 2nd and 3rd try (network errors and 5xx only)
TEST_WAIT = 11                                    # "Send a test" answers within this, whatever the network does
WAITING_MOST = 200                                # alerts waiting to be sent at most (a place down for long)
GROUP_OVER = 3                                    # more new devices than this in one scan: one alert for all
NTFY = "https://ntfy.sh"
SECRET_FIELDS = {"ntfy": ("token",), "webhook": ("url", "secret")}
MASK = "•" * 4                               # "••••" before the last 4 characters of a secret
TOPIC = re.compile(r"[-_A-Za-z0-9]{1,64}")        # what ntfy accepts as a topic
TOKEN = re.compile(r"[\x21-\x7e]{1,200}")         # an access token or secret: printable ASCII (it goes in a header)
ADDRESS_EXAMPLE = {"server": "Type a full address, like https://ntfy.sh.", "url": "Type a full address, like https://example.com/hook.",
                   "link": "Type the address you open ClarityNet with, like http://192.168.1.20:8765."}


class Invalid(ValueError):
    """A field the owner typed can't be used (400): the message for the person and the field it is about."""

    def __init__(self, text, field=""):
        super().__init__(text)
        self.field = field


class SendError(Exception):
    """A send that did not work, with the reason for the person. `again`: worth another try (network, 5xx)."""

    def __init__(self, text, again=False):
        super().__init__(text)
        self.again = again


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):            # a 3xx is an answer, never a move to another (maybe http://) address
        return None


OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def web_address(text, field, most=300):
    """A typed http(s) address, tidied: https:// when no scheme is typed (plain http:// only when typed), no
    fragment, no final slash. Raises Invalid, about `field`."""
    text = str(text or "").strip()
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        parts.port                                # a port that is no number raises ValueError
    except ValueError:
        parts = None
    if (not parts or parts.scheme.lower() not in ("http", "https") or not parts.hostname or len(text) > most
            or any(c.isspace() or ord(c) < 32 for c in text)):
        raise Invalid(ADDRESS_EXAMPLE[field], field)
    return text.split("#", 1)[0].rstrip("/")


def host_of(url):
    """The host of an address, for messages and the log (never its path, which may hold a secret)."""
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def site_of(url):
    """scheme://host[:port] of an address, without user name, path or query: how a webhook shows in the page."""
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.hostname}" + (f":{parts.port}" if parts.port else "")
    except ValueError:
        return ""


def mask(value):
    return MASK + value[-4:] if value else ""


def device_link(base, key):
    """The page address that opens one device (`#device=<key>`, read by the page at start)."""
    return f"{base}/#device={quote(key, safe=':')}" if base and key else base


def words(alert):
    """(title, message) of an alert as a person reads it. Device names are made plain (no line breaks or controls)."""
    device, event = alert.get("device") or {}, alert["event"]
    name = plain(device.get("name", ""))
    detail = " · ".join(plain(part) for part in (device.get("ip"), device.get("maker")) if part)
    if event == "test":
        return "ClarityNet test", "Alerts from ClarityNet reach you here."
    if event == "signin":
        who = alert["signin"]
        return "New sign-in to ClarityNet", f"{plain(who['device'])} · {plain(who['address'])}"
    if alert.get("count", 1) > 1:
        names = [plain(d["name"]) for d in alert["devices"]]
        more = len(names) - 10
        return f"{alert['count']} new devices on your network", ", ".join(names[:10]) + (f" and {more} more" if more > 0 else "")
    if event == "joined":
        return "New device on your network", f"{name}\n{detail}" if detail else name
    return f"{name} {'came online' if event == 'back' else 'went away'}", detail or name


def iso(at):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))


def post(url, body, headers, who):
    """Send one request (POST, JSON) and read the answer. Certificates are checked; redirects are not followed.
    Raises SendError with the reason ("ntfy answered 403: check the access token", "Can't reach ntfy.example.com")."""
    host = host_of(url)
    request = urllib.request.Request(url, data=body, method="POST", headers=dict(
        headers, **{"Content-Type": "application/json", "User-Agent": f"ClarityNet/{__version__}"}))
    try:
        with OPENER.open(request, timeout=TIMEOUT) as answer:
            answer.read(65536)
    except urllib.error.HTTPError as problem:
        problem.close()
        hint = who.hint(problem.code)
        raise SendError(f"{who.name()} answered {problem.code}" + (f": {hint}" if hint else ""), again=problem.code >= 500) from None
    except urllib.error.URLError as problem:
        if isinstance(problem.reason, ssl.SSLCertVerificationError):
            raise SendError(f"{host} has a certificate this computer doesn't trust. Use http:// on your home network, "
                            "or a real certificate.") from None
        if isinstance(problem.reason, socket.timeout):
            raise SendError(f"{host} did not answer in {TIMEOUT} seconds", again=True) from None
        raise SendError(f"Can't reach {host}", again=True) from None
    except socket.timeout:
        raise SendError(f"{host} did not answer in {TIMEOUT} seconds", again=True) from None
    except (OSError, http.client.HTTPException):
        raise SendError(f"Can't reach {host}", again=True) from None


class Ntfy:
    """An ntfy topic: JSON to the server's root (so names in any language arrive whole), Markdown off."""

    def __init__(self, config, secret):
        self.config, self.secret = config, secret

    def name(self):
        return "ntfy"

    @staticmethod
    def hint(code):
        return {401: "check the access token", 403: "check the access token", 404: "check the server address",
                429: "too many alerts, it takes more later"}.get(code, "the server has a problem" if code >= 500 else "")

    def send(self, alert):
        title, message = words(alert)
        data = {"topic": self.config["topic"], "title": title, "message": message,
                "priority": self.config.get("priority", 3), "markdown": False}
        if alert.get("link"):
            data["click"] = alert["link"]
        token = self.secret.get("token")
        post(self.config["server"] + "/", json.dumps(data).encode("utf-8"), {"Authorization": f"Bearer {token}"} if token else {}, self)


class Webhook:
    """Any address that takes JSON. With a secret, X-ClarityNet-Signature: sha256=<HMAC-SHA256 of the body>."""

    def __init__(self, config, secret):
        self.config, self.secret = config, secret

    def name(self):
        return host_of(self.secret.get("url", "")) or "The webhook"

    @staticmethod
    def hint(code):
        return {401: "check the secret", 403: "check the secret", 404: "check the address", 405: "check the address"}.get(code, "")

    def send(self, alert):
        if not self.secret.get("url"):
            raise SendError("Type the webhook address again")
        data = {"event": alert["event"], "time": iso(alert["time"]), "device": alert.get("device"), "link": alert.get("link", "")}
        if alert.get("count", 1) > 1:
            data.update(devices=alert["devices"], count=alert["count"])
        if alert.get("signin"):
            data["signin"] = alert["signin"]
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        key = self.secret.get("secret")
        signed = {"X-ClarityNet-Signature": "sha256=" + hmac.new(key.encode("utf-8"), body, hashlib.sha256).hexdigest()} if key else {}
        post(self.secret["url"], body, signed, self)


PLACES = {"ntfy": Ntfy, "webhook": Webhook}


def label(config):
    """How a place is named in the log: its kind and host, never a topic or a path."""
    return f"{config['kind']} ({host_of(config.get('server') or config.get('site') or '')})"


class Secrets:
    """secrets.json in the data folder: each place's token, secret or webhook address, by place id. Kept in memory
    and written at once on a change (only this user may read the file). `path` None keeps them in memory only."""

    def __init__(self, path):
        self.path, self.lock, self.data = path, threading.Lock(), {}
        try:
            saved = json.loads(path.read_text(encoding="utf-8")) if path else {}
        except (OSError, ValueError):             # missing or broken: places then ask for their secrets again
            saved = {}
        places = saved.get("places") if isinstance(saved, dict) else None
        if isinstance(places, dict):
            self.data = {str(k): {f: v for f, v in s.items() if isinstance(v, str)} for k, s in places.items() if isinstance(s, dict)}

    def get(self, pid):
        with self.lock:
            return dict(self.data.get(pid, {}))

    def put(self, pid, values):
        with self.lock:
            kept = {k: v for k, v in values.items() if v}
            if kept == self.data.get(pid, {}):
                return
            if kept:
                self.data[pid] = kept
            else:
                self.data.pop(pid, None)
            self._save()

    def drop(self, pid):
        with self.lock:
            if self.data.pop(pid, None) is not None:
                self._save()

    def _save(self):
        if not self.path:
            return
        try:
            private_write(self.path, json.dumps({"version": 1, "places": self.data}, indent=1))
        except OSError as problem:
            raise ScanError(f"Couldn't save {self.path} ({problem.strerror}).") from None


class Alerts:
    """The alert places. Their settings (no secrets) live in the store, settings["places"]; their secrets in
    Secrets. send() queues alerts for every place; one worker thread sends them, each up to 3 tries with growing
    waits for network errors and 5xx, and keeps the last result of each place for the page."""

    def __init__(self, store, secrets_path=None):
        self.store, self.secrets = store, Secrets(secrets_path)
        self.waiting = queue.Queue(WAITING_MOST)
        self.results = {}                         # place id -> {"ok", "at", "text"} of the last real send
        self.stop = threading.Event()             # set: a wait between tries ends at once, with no more tries
        self.lock = threading.Lock()
        self.worker = None

    # ---- places, as the page sees them ----

    def places(self):
        with self.store.lock:
            return [dict(p) for p in self.store.settings.get("places") or []
                    if isinstance(p, dict) and p.get("kind") in KINDS and isinstance(p.get("id"), str)]

    def place(self, pid):
        found = next((p for p in self.places() if p["id"] == pid), None)
        if found is None:
            raise Invalid("That alert place is gone. Close the form and look again.")
        return found

    def state(self):
        """The places for the page: secrets only as "••••" and their last 4 characters, and each one's last send."""
        shown = []
        for config in self.places():
            secret = self.secrets.get(config["id"])
            shown.append(dict(config, **{field: mask(secret.get(field, "")) for field in SECRET_FIELDS[config["kind"]]},
                              last=self.results.get(config["id"])))
        return shown

    def act(self, data, link, told=None):
        """/api/places: {"action": "add" | "edit" | "remove" | "test" | "link", ...}. Test returns {"ok", "text"};
        the others return None (the page gets the new state). `link`: the dashboard address alerts open.
        `told(what, config)`: called after a place is added, changed or removed (the security log)."""
        action = data.get("action")
        if action == "link":
            value = data.get("link")
            if not isinstance(value, str):
                raise ValueError
            self._keep(alert_link=web_address(value, "link") if value.strip() else "")
            return None
        if action == "remove":
            config = self.place(data.get("id"))
            self._keep(places=[p for p in self.places() if p["id"] != config["id"]])
            self.secrets.drop(config["id"])
            self.results.pop(config["id"], None)
            self._told("removed", config, told)
            return None
        old = self.place(data["id"]) if action in ("edit", "test") and data.get("id") else None
        if action not in ("add", "edit", "test") or (action == "edit" and old is None):
            raise ValueError
        config, secret = self.clean(data, old)
        if action == "test":
            return self.test(config, secret, link)
        if action == "add":
            if len(self.places()) >= MOST_PLACES:
                raise Invalid(f"{MOST_PLACES} alert places at most. Remove one first.")
            config["id"] = secrets.token_hex(4)
            self.secrets.put(config["id"], secret)
            self._keep(places=self.places() + [config])
        else:
            self.secrets.put(config["id"], secret)
            self._keep(places=[config if p["id"] == config["id"] else p for p in self.places()])
            self.results.pop(config["id"], None)  # a changed place starts fresh
        self._told("added" if action == "add" else "changed", config, told)
        return None

    def _keep(self, **changes):
        self.store.set_alerting(**changes)

    @staticmethod
    def _told(what, config, told):
        if logs.server:                           # server mode's log; the desktop terminal keeps to the device list
            log("INFO", f"Alert place {what}: {label(config)}")
        if told:
            told(what, config)

    def clean(self, data, old):
        """(settings, secrets) of a place from what the page sent, checked; secret fields not sent keep their saved
        value (the page never has it), an empty one removes it. Raises Invalid or ValueError."""
        kind = old["kind"] if old else data.get("kind")
        if kind not in KINDS:
            raise ValueError
        secret = self.secrets.get(old["id"]) if old else {}
        for field in SECRET_FIELDS[kind]:
            if field in data:
                value = data[field]
                if not isinstance(value, str):
                    raise ValueError
                secret[field] = value.strip()
        name = data.get("name", old.get("name", "") if old else "")
        config = {"id": old["id"] if old else "", "kind": kind, "name": " ".join(str(name or "").split())[:40]}
        if kind == "ntfy":
            topic = str(data.get("topic", old.get("topic", "") if old else "")).strip()
            if not TOPIC.fullmatch(topic):
                raise Invalid("Type a topic: letters, numbers, - and _ only, at most 64.", "topic")
            priority = data.get("priority", old.get("priority", 3) if old else 3)
            if type(priority) is not int or not 1 <= priority <= 5:
                raise ValueError
            config.update(server=web_address(data.get("server", old["server"] if old else NTFY) or NTFY, "server"),
                          topic=topic, priority=priority)
            if secret.get("token") and not TOKEN.fullmatch(secret["token"]):
                raise Invalid("That token has letters ntfy doesn't use. Copy it again.", "token")
        else:
            if not secret.get("url"):
                raise Invalid("Type the address that takes the alerts.", "url")
            secret["url"] = web_address(secret["url"], "url", most=2000)
            if secret.get("secret") and not TOKEN.fullmatch(secret["secret"]):
                raise Invalid("Use letters, numbers and signs only, no spaces, at most 200.", "secret")
            config["site"] = site_of(secret["url"])
        return config, secret

    # ---- sending ----

    def test(self, config, secret, link):
        """Send a test alert now, with what the form holds: {"ok", "text"} within TEST_WAIT seconds."""
        place, result = PLACES[config["kind"]](config, secret), {}

        def run():
            try:
                place.send({"event": "test", "time": time.time(), "device": None, "link": link})
                result.update(ok=True, text="Sent")
            except SendError as problem:
                result.update(ok=False, text=str(problem))
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(TEST_WAIT)
        host = host_of(config.get("server") or secret.get("url", ""))
        return dict(result) or {"ok": False, "text": f"{host} did not answer in {TIMEOUT} seconds"}

    def send(self, alerts):
        """Queue alerts for every place. Never waits: when the queue is full (places down for long), the rest are dropped."""
        places = self.places()
        if not places or not alerts:
            return
        with self.lock:
            if self.worker is None:
                self.worker = threading.Thread(target=self._work, daemon=True)
                self.worker.start()
        for alert in alerts:
            for config in places:
                try:
                    self.waiting.put_nowait((config["id"], alert))
                except queue.Full:
                    return

    def _work(self):
        while True:
            self.deliver(*self.waiting.get())

    def deliver(self, pid, alert):
        """Send one alert to one place: up to 3 tries, waiting WAITS between them, for problems worth another try.
        A place removed meanwhile gets nothing."""
        for tried in range(len(WAITS) + 1):
            config = next((p for p in self.places() if p["id"] == pid), None)
            if config is None:
                return
            try:
                PLACES[config["kind"]](config, self.secrets.get(pid)).send(alert)
                return self._note(config, {"ok": True, "at": round(time.time()), "text": "Sent"})
            except SendError as problem:
                if not problem.again or tried == len(WAITS) or self.stop.wait(WAITS[tried]):
                    return self._note(config, {"ok": False, "at": round(time.time()), "text": str(problem)})

    def _note(self, config, result):
        """Keep a place's last result; the log says when sending to it stops or starts working again."""
        before = self.results.get(config["id"])
        self.results[config["id"]] = result
        if not result["ok"] and (before is None or before["ok"]):
            say(f"Alert to {label(config)} failed: {result['text']}", "WARN")
        elif result["ok"] and before is not None and not before["ok"]:
            say(f"Alerts to {label(config)} work again")
