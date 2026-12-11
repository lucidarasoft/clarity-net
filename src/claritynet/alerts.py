# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Alerts sent to places the owner adds: phone apps (ntfy, Pushover, Gotify, Telegram), chats (Discord, Slack,
Microsoft Teams), email and webhooks. These are the only requests ClarityNet sends on its own. One worker thread sends
them, so scans and the page never wait. Tokens, passwords and webhook addresses live in secrets.json (only this user
may read it), never in the page. Each place class only formats and posts one alert; sending, tries and the test button
are shared."""

import hashlib
import hmac
import html
import http.client
import json
import queue
import re
import secrets
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import quote, urlsplit

from . import __version__
from .auth import private_write
from . import log as logs
from .log import log, plain, say
from .system import ScanError

KINDS = ("ntfy", "pushover", "gotify", "telegram", "discord", "slack", "teams", "email", "webhook")
MOST_PLACES = 10                                  # alert places at most
TIMEOUT = 10                                      # seconds one try may take
WAITS = (2, 8)                                    # seconds before the 2nd and 3rd try (network errors and 5xx only)
TEST_WAIT = 11                                    # "Send a test" answers within this, whatever the network does
WAITING_MOST = 200                                # alerts waiting to be sent at most (a place down for long)
GROUP_OVER = 3                                    # more new devices than this in one scan: one alert for all
NTFY = "https://ntfy.sh"
TELEGRAM = "https://api.telegram.org"
PUSHOVER = "https://api.pushover.net"
SECRET_FIELDS = {"ntfy": ("token",), "webhook": ("url", "secret"), "gotify": ("token",), "discord": ("url",), "slack": ("url",),
                 "teams": ("url",), "telegram": ("token",), "pushover": ("user", "token"), "email": ("password",)}
HOOKS = ("webhook", "discord", "slack", "teams")  # places known only by a secret address (shown as its site)
PRIORITIES = {"ntfy": (3, (1, 2, 3, 4, 5)),       # kind -> (usual priority, the ones the page offers)
              "gotify": (5, (2, 5, 8)), "pushover": (0, (-1, 0, 1))}
SENDS = ("all", "important")                      # a place gets every alert, or only the important ones (offline, internet, scans)
SECURITY = {"starttls": 587, "ssl": 465, "none": 25}   # email security -> its usual port
MASK = "•" * 4                               # "••••" before the last 4 characters of a secret
TOPIC = re.compile(r"[-_A-Za-z0-9]{1,64}")        # what ntfy accepts as a topic
TOKEN = re.compile(r"[\x21-\x7e]{1,200}")         # an access token or secret: printable ASCII (it goes in a header)
BOT_TOKEN = re.compile(r"[0-9]{3,20}:[-_A-Za-z0-9]{20,80}")     # a Telegram bot token: 123456789:AA...
CHAT = re.compile(r"-?[0-9]{1,20}|@[A-Za-z][_A-Za-z0-9]{3,31}")  # a Telegram chat ID, or a public channel's @name
PUSHOVER_KEY = re.compile(r"[A-Za-z0-9]{30}")     # Pushover user keys and app tokens
MAIL_HOST = re.compile(r"[A-Za-z0-9](?:[-.A-Za-z0-9]{0,251}[A-Za-z0-9])?")
MAIL = re.compile(r"[^@\s<>,;:\"()\[\]\\]{1,64}@[-A-Za-z0-9]+(?:\.[-A-Za-z0-9]+)+")   # one plain email address
MAIL_TEXT = re.compile(r"[^\x00-\x1f\x7f]{1,200}")   # an email user or password: one line
DISCORD_MARKS = re.compile(r"([\\`*_~|>#\[\]()<])")    # what Discord would read as Markdown
MOST_TO = 5                                       # email: addresses in To at most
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


def web_address(text, field, most=300, example=""):
    """A typed http(s) address, tidied: https:// when no scheme is typed (plain http:// only when typed), no
    fragment, no final slash. Raises Invalid, about `field`, saying `example` (or the usual one for that field)."""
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
        raise Invalid(example or ADDRESS_EXAMPLE[field], field)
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


def span(seconds):
    """How long, as a person says it: "1 min", "25 min", "2 h 5 min", "3 days"."""
    minutes = max(1, round(seconds / 60))
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h" + (f" {minutes} min" if minutes else "")
    return f"{hours // 24} days"


def since(at):
    """A past moment in this computer's time: "02:10" today, "Mon 02:10" this week, else "3 Dec 02:10"."""
    then, now = time.localtime(at), time.localtime()
    if then[:3] == now[:3]:
        return time.strftime("%H:%M", then)
    return time.strftime("%a %H:%M" if time.time() - at < 6 * 86400 else "%d %b %H:%M", then).lstrip("0")


def words(alert):
    """(title, message) of an alert as a person reads it. Device names are made plain (no line breaks or controls)."""
    device, event = alert.get("device") or {}, alert["event"]
    name = plain(device.get("name", ""))
    detail = " · ".join(plain(part) for part in (device.get("ip"), device.get("maker")) if part)
    more = f"\n{detail}" if detail else ""
    if event == "test":
        return "ClarityNet test", "Alerts from ClarityNet reach you here."
    if event == "signin":
        who = alert["signin"]
        return "New sign-in to ClarityNet", f"{plain(who['device'])} · {plain(who['address'])}"
    if event == "offline":
        return f"{name} is offline", f"Not seen since {since(alert['since'])}{more}"
    if event == "online":
        return f"{name} is back online", f"Gone {span(alert['gone'])}{more}"
    if event == "address":
        return f"{name} has a new address", f"{plain(device.get('ip', ''))} (was {plain(alert['was'])})"
    if event == "internet_down":
        return "The internet stopped answering", f"{alert['target']} has not answered since {since(alert['since'])}"
    if event == "internet_back":
        return "The internet is back", f"It was down for {span(alert['gone'])}"
    if event == "scans_failing":
        return "ClarityNet scans keep failing", plain(alert["text"])
    if event == "scans_ok":
        return "Scans work again", f"ClarityNet sees your network again, after {span(alert['gone'])}"
    if event == "update":
        if alert.get("level") == "important":
            return f"ClarityNet {alert['version']} fixes a security problem", plain(alert.get("reason") or "Please update ClarityNet.")
        return f"ClarityNet {alert['version']} is available", plain(alert.get("reason") or "Open Settings > About and updates to get it.")
    if alert.get("count", 1) > 1:
        names = [plain(d["name"]) for d in alert["devices"]]
        more = len(names) - 10
        return f"{alert['count']} new devices on your network", ", ".join(names[:10]) + (f" and {more} more" if more > 0 else "")
    if event == "joined":
        return "New device on your network", f"{name}{more}" if detail else name
    return f"{name} {'came online' if event == 'back' else 'went away'}", detail or name


def text_of(alert):
    """An alert as plain text: title, message and link, one per line (chats, Telegram and email)."""
    title, message = words(alert)
    return "\n".join([title, message] + ([alert["link"]] if alert.get("link") else []))


def subject(alert):
    """An email's subject: "ClarityNet: new device Galaxy-Tab"."""
    title, message = words(alert)
    if alert["event"] == "joined" and alert.get("count", 1) == 1:
        return f"ClarityNet: new device {message.splitlines()[0]}"
    return "ClarityNet: test alert" if alert["event"] == "test" else f"ClarityNet: {title}"


def iso(at):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))


def post(url, body, headers, who):
    """Send one request (POST, JSON) and read the answer. Certificates are checked; redirects are not followed.
    Raises SendError with the reason ("ntfy answered 403: check the access token", "Can't reach ntfy.example.com").
    Only the host ever reaches a message: a path may hold a secret (Telegram's bot token, a webhook's key)."""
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
            raise untrusted(host) from None
        if isinstance(problem.reason, socket.timeout):
            raise SendError(f"{host} did not answer in {TIMEOUT} seconds", again=True) from None
        raise SendError(f"Can't reach {host}", again=True) from None
    except socket.timeout:
        raise SendError(f"{host} did not answer in {TIMEOUT} seconds", again=True) from None
    except (OSError, http.client.HTTPException):
        raise SendError(f"Can't reach {host}", again=True) from None


def untrusted(host):
    return SendError(f"{host} has a certificate this computer doesn't trust. Use http:// on your home network, or a real certificate.")


def as_json(data):
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


class Place:
    """One place an alert goes: `config` its settings, `secret` its secrets. A subclass formats and posts (send)."""
    title = ""                                    # how answers name the service ("Pushover answered 400: ...")
    hints = {}                                    # HTTP status -> what to check

    def __init__(self, config, secret):
        self.config, self.secret = config, secret

    def name(self):
        return self.title

    def hint(self, code):
        return self.hints.get(code, "the server has a problem" if code >= 500 else "")


class Ntfy(Place):
    """An ntfy topic: JSON to the server's root (so names in any language arrive whole), Markdown off."""
    title = "ntfy"
    hints = {401: "check the access token", 403: "check the access token", 404: "check the server address",
             429: "too many alerts, it takes more later"}

    def send(self, alert):
        title, message = words(alert)
        data = {"topic": self.config["topic"], "title": title, "message": message,
                "priority": self.config.get("priority", 3), "markdown": False}
        if alert.get("link"):
            data["click"] = alert["link"]
        token = self.secret.get("token")
        post(self.config["server"] + "/", json.dumps(data).encode("utf-8"), {"Authorization": f"Bearer {token}"} if token else {}, self)


class Pushover(Place):
    """Pushover: the app token and the user key with each message (plain text, HTML off)."""
    title = "Pushover"
    hints = {400: "check the user key and the app token", 401: "check the app token", 429: "this month's messages are used up"}

    def send(self, alert):
        title, message = words(alert)
        data = {"token": self.secret.get("token", ""), "user": self.secret.get("user", ""), "title": title[:250],
                "message": message[:1024], "priority": self.config.get("priority", 0)}
        if alert.get("link"):
            data.update(url=alert["link"], url_title="Open ClarityNet")
        post(PUSHOVER + "/1/messages.json", as_json(data), {}, self)


class Gotify(Place):
    """A Gotify server: its app token in a header (never in the address), shown as plain text, a tap opens the link."""
    title = "Gotify"
    hints = {400: "check the app token", 401: "check the app token", 403: "check the app token", 404: "check the server address"}

    def send(self, alert):
        title, message = words(alert)
        extras = {"client::display": {"contentType": "text/plain"}}
        if alert.get("link"):
            extras["client::notification"] = {"click": {"url": alert["link"]}}
        data = {"title": title, "message": message, "priority": self.config.get("priority", 5), "extras": extras}
        post(self.config["server"] + "/message", as_json(data), {"X-Gotify-Key": self.secret.get("token", "")}, self)


class Telegram(Place):
    """A Telegram bot writes to a chat: sendMessage with no parse mode, so names show as typed. The bot token is part
    of the address, which never reaches a message or the log."""
    title = "Telegram"
    hints = {400: "check the chat ID, and send your bot a message first", 401: "check the bot token",
             403: "the bot can't write there: start it, or add it to the group", 404: "check the bot token",
             429: "too many alerts, it takes more later"}

    def send(self, alert):
        chat = self.config["chat"]
        data = {"chat_id": int(chat) if chat.lstrip("-").isdigit() else chat, "text": text_of(alert)[:4096],
                "link_preview_options": {"is_disabled": True}}
        post(f"{TELEGRAM}/bot{self.secret.get('token', '')}/sendMessage", as_json(data), {}, self)


class Hook(Place):
    """A place known by a secret address (webhooks and chats): named by its host, never by the address."""

    def name(self):
        return host_of(self.secret.get("url", "")) or self.title

    def url(self):
        if not self.secret.get("url"):
            raise SendError("Type the webhook address again")
        return self.secret["url"]


class Discord(Hook):
    """A Discord channel webhook. Mentions are off (a device named @everyone pings nobody), Markdown is escaped."""
    title = "Discord"
    hints = {401: "check the webhook address", 403: "check the webhook address", 404: "the webhook was deleted: make a new one",
             429: "too many alerts, it takes more later"}

    def send(self, alert):
        title, message = (DISCORD_MARKS.sub(r"\\\1", part) for part in words(alert))
        lines = [f"**{title}**", message] + ([f"<{alert['link']}>"] if alert.get("link") else [])
        post(self.url(), as_json({"content": "\n".join(lines)[:2000], "username": "ClarityNet", "allowed_mentions": {"parse": []}}), {}, self)


class Slack(Hook):
    """A Slack incoming webhook: plain text (mrkdwn off), with the three characters Slack reserves escaped."""
    title = "Slack"
    hints = {400: "check the webhook address", 403: "check the webhook address", 404: "the webhook was removed: make a new one",
             410: "the channel was archived"}

    def send(self, alert):
        text = text_of(alert).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        post(self.url(), as_json({"text": text, "mrkdwn": False}), {}, self)


class Teams(Hook):
    """A Microsoft Teams workflow webhook: an Adaptive Card. Text runs are never read as Markdown, so names stay plain."""
    title = "Teams"
    hints = {400: "check the workflow address", 401: "check the workflow address", 403: "check the workflow address",
             404: "the workflow was deleted or turned off"}

    def send(self, alert):
        title, message = words(alert)
        card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
                "body": [{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": title, "weight": "Bolder", "size": "Medium"}]},
                         {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": message}]}]}
        if alert.get("link"):
            card["actions"] = [{"type": "Action.OpenUrl", "title": "Open ClarityNet", "url": alert["link"]}]
        data = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}
        post(self.url(), as_json(data), {}, self)


class Webhook(Hook):
    """Any address that takes JSON. With a secret, X-ClarityNet-Signature: sha256=<HMAC-SHA256 of the body>."""
    title = "The webhook"
    hints = {401: "check the secret", 403: "check the secret", 404: "check the address", 405: "check the address"}

    def hint(self, code):
        return self.hints.get(code, "")

    def send(self, alert):
        url = self.url()
        data = {"event": alert["event"], "time": iso(alert["time"]), "level": alert.get("level", "normal"),
                "device": alert.get("device"), "link": alert.get("link", "")}
        if alert.get("count", 1) > 1:
            data.update(devices=alert["devices"], count=alert["count"])
        for field in ("signin", "gone", "was", "text", "target", "version", "reason"):
            if field in alert:
                data[field] = alert[field]
        if "since" in alert:
            data["since"] = iso(alert["since"])
        body = as_json(data)
        key = self.secret.get("secret")
        signed = {"X-ClarityNet-Signature": "sha256=" + hmac.new(key.encode("utf-8"), body, hashlib.sha256).hexdigest()} if key else {}
        post(url, body, signed, self)


class Email(Place):
    """Email by SMTP: STARTTLS or SSL with the server's certificate checked (or, chosen on purpose, none). Plain text plus
    a simple HTML part with the same words, every name escaped."""

    def name(self):
        return self.config["host"]

    def send(self, alert):
        title, message = words(alert)
        mail = EmailMessage()
        mail["Subject"], mail["From"], mail["To"] = subject(alert), self.config["from"], self.config["to"]
        mail["Date"], mail["Message-ID"] = formatdate(localtime=True), make_msgid(domain="claritynet.local")
        mail.set_content(text_of(alert))
        link = alert.get("link")
        mail.add_alternative(
            '<div style="font-family:system-ui,sans-serif;font-size:15px;line-height:1.5;color:#1d1d1f">'
            f'<p style="font-size:18px;font-weight:600;margin:0 0 6px">{html.escape(title)}</p>'
            f'<p style="margin:0 0 14px">{html.escape(message).replace(chr(10), "<br>")}</p>'
            + (f'<p style="margin:0 0 14px"><a href="{html.escape(link)}">Open ClarityNet</a></p>' if link else "")
            + '<p style="margin:0;color:#86868b;font-size:12px">Sent by ClarityNet</p></div>', subtype="html")
        self.deliver(mail)

    def deliver(self, mail):
        host, port, security = self.config["host"], self.config["port"], self.config["security"]
        context, step = ssl.create_default_context(), "connect"
        try:
            server = (smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=context) if security == "ssl"
                      else smtplib.SMTP(host, port, timeout=TIMEOUT))
            with server:
                if security == "starttls":
                    step = "starttls"
                    server.starttls(context=context)
                if self.config.get("user"):
                    step = "login"
                    server.login(self.config["user"], self.secret.get("password", ""))
                step = "send"
                server.send_message(mail)
        except smtplib.SMTPAuthenticationError:
            raise SendError(f"{host} refused the user or password. Gmail and Outlook need an app password.") from None
        except smtplib.SMTPSenderRefused:
            raise SendError(f"{host} refused the From address. Use the address of this mail account.") from None
        except smtplib.SMTPRecipientsRefused:
            raise SendError(f"{host} refused the To address. Check it.") from None
        except smtplib.SMTPNotSupportedError:
            if step == "starttls":
                raise SendError(f"{host} doesn't offer STARTTLS. Choose SSL (usually port 465).") from None
            raise SendError(f"{host} doesn't take a user here. Leave User empty, or choose STARTTLS or SSL.") from None
        except smtplib.SMTPResponseException as problem:
            raise SendError(f"{host} answered {problem.smtp_code}", again=problem.smtp_code < 500) from None
        except ssl.SSLCertVerificationError:
            raise untrusted(host) from None
        except ssl.SSLError:
            raise SendError(f"No secure connection with {host}. Check the port: STARTTLS uses 587, SSL uses 465.") from None
        except socket.timeout:
            raise SendError(f"{host} did not answer in {TIMEOUT} seconds", again=True) from None
        except OSError:                           # refused, unknown host, closed early (smtplib errors are OSErrors too)
            raise SendError(f"Can't reach {host}" + (f" on port {port}" if step == "connect" else ""), again=True) from None


def takes(config, alert):
    """A place takes this alert: it takes all of them, or only important ones and this is one."""
    return config.get("send", "all") == "all" or alert.get("level") == "important"


PLACES = {"ntfy": Ntfy, "pushover": Pushover, "gotify": Gotify, "telegram": Telegram, "discord": Discord, "slack": Slack,
          "teams": Teams, "email": Email, "webhook": Webhook}


def where(config):
    """The host a place sends to, for the page, messages and the log: never a topic, a path or a token."""
    kind = config["kind"]
    if kind == "email":
        return config.get("host", "")
    return host_of({"telegram": TELEGRAM, "pushover": PUSHOVER}.get(kind) or config.get("server") or config.get("site") or "")


def label(config):
    """How a place is named in the log: its kind and host."""
    return f"{config['kind']} ({where(config)})"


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
    Secrets. send() queues alerts for every place that takes them (all, or only important ones); one worker thread
    sends them, each up to 3 tries with growing waits for network errors and 5xx, and keeps the last result of each
    place for the page. An alert whose rule (store.RULES) is turned off meanwhile is dropped. `server`: server mode,
    where the scan-problem rule starts on."""

    def __init__(self, store, secrets_path=None, server=False):
        self.store, self.secrets, self.server = store, Secrets(secrets_path), server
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
                              where=where(config), last=self.results.get(config["id"])))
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

        def typed(field, usual=""):               # what the page sent, else what is saved, else `usual`
            return data[field] if field in data else old.get(field, usual) if old else usual
        send = typed("send", "all")
        if send not in SENDS:
            raise ValueError
        config = {"id": old["id"] if old else "", "kind": kind, "name": " ".join(str(typed("name") or "").split())[:40], "send": send}
        if kind in PRIORITIES:
            usual, offered = PRIORITIES[kind]
            priority = typed("priority", usual)
            if type(priority) is not int or priority not in offered:
                raise ValueError
            config["priority"] = priority
        getattr(self, "_clean_" + ("hook" if kind in HOOKS else kind))(config, secret, typed)
        return config, secret

    @staticmethod
    def _text(typed, field):
        value = typed(field)
        if not isinstance(value, str):
            raise ValueError
        return value.strip()

    @staticmethod
    def _needs(secret, field, pattern, text):
        if not pattern.fullmatch(secret.get(field, "")):
            raise Invalid(text, field)

    def _clean_ntfy(self, config, secret, typed):
        topic = self._text(typed, "topic")
        if not TOPIC.fullmatch(topic):
            raise Invalid("Type a topic: letters, numbers, - and _ only, at most 64.", "topic")
        config.update(server=web_address(typed("server", NTFY) or NTFY, "server"), topic=topic)
        if secret.get("token") and not TOKEN.fullmatch(secret["token"]):
            raise Invalid("That token has letters ntfy doesn't use. Copy it again.", "token")

    def _clean_hook(self, config, secret, typed):
        names = {"webhook": "the address that takes the alerts", "discord": "the webhook address from Discord",
                 "slack": "the webhook address from Slack", "teams": "the workflow address from Teams"}
        if not secret.get("url"):
            raise Invalid(("Type " if config["kind"] == "webhook" else "Paste ") + names[config["kind"]] + ".", "url")
        secret["url"] = web_address(secret["url"], "url", most=2000)
        if secret.get("secret") and not TOKEN.fullmatch(secret["secret"]):
            raise Invalid("Use letters, numbers and signs only, no spaces, at most 200.", "secret")
        config["site"] = site_of(secret["url"])

    def _clean_gotify(self, config, secret, typed):
        config["server"] = web_address(self._text(typed, "server"), "server", example="Type your Gotify address, like http://192.168.1.20:8080.")
        self._needs(secret, "token", TOKEN, "Paste the app token from Gotify (Apps > Create application).")

    def _clean_telegram(self, config, secret, typed):
        self._needs(secret, "token", BOT_TOKEN, "Paste the token BotFather gave you, like 123456789:AAH...")
        chat = self._text(typed, "chat")
        if not CHAT.fullmatch(chat):
            raise Invalid("Type the chat ID: a number like 123456789 (a group: -100...).", "chat")
        config["chat"] = chat

    def _clean_pushover(self, config, secret, typed):
        self._needs(secret, "user", PUSHOVER_KEY, "Paste your user key: 30 letters and numbers, on the Pushover home page.")
        self._needs(secret, "token", PUSHOVER_KEY, "Paste the app token: 30 letters and numbers, from Create an Application.")

    def _clean_email(self, config, secret, typed):
        host = self._text(typed, "host").lower()
        if not MAIL_HOST.fullmatch(host):
            raise Invalid("Type the mail server, like smtp.gmail.com.", "host")
        security = typed("security", "starttls")
        if security not in SECURITY:
            raise ValueError
        port = typed("port", SECURITY[security])
        if type(port) is not int or not 0 < port < 65536:
            raise Invalid("Type a port from 1 to 65535: 587 for STARTTLS, 465 for SSL.", "port")
        user = self._text(typed, "user")
        if user and not MAIL_TEXT.fullmatch(user):
            raise Invalid("Type the user on one line, at most 200 characters.", "user")
        if secret.get("password") and not MAIL_TEXT.fullmatch(secret["password"]):
            raise Invalid("Type the password on one line, at most 200 characters.", "password")
        sender = self._text(typed, "from") or (user if MAIL.fullmatch(user) else "")
        if not MAIL.fullmatch(sender):
            raise Invalid("Type the address alerts come from, like you@example.com.", "from")
        to = [part for part in re.split(r"[\s,;]+", self._text(typed, "to")) if part]
        if not to or len(to) > MOST_TO or not all(MAIL.fullmatch(part) for part in to):
            raise Invalid(f"Type the address alerts go to (at most {MOST_TO}, with commas between).", "to")
        config.update(host=host, port=port, security=security, user=user, **{"from": sender, "to": ", ".join(to)})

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
        host = host_of(secret.get("url", "")) or where(config)
        return dict(result) or {"ok": False, "text": f"{host} did not answer in {TIMEOUT} seconds"}

    def send(self, alerts):
        """Queue alerts for every place that takes them. Never waits: when the queue is full (places down for long), the
        rest are dropped."""
        places = self.places()
        alerts = [alert for alert in alerts if self.wanted(alert)]
        if not places or not alerts:
            return
        with self.lock:
            if self.worker is None:
                self.worker = threading.Thread(target=self._work, daemon=True)
                self.worker.start()
        for alert in alerts:
            for config in (p for p in places if takes(p, alert)):
                try:
                    self.waiting.put_nowait((config["id"], alert))
                except queue.Full:
                    return

    def _work(self):
        while True:
            self.deliver(*self.waiting.get())

    def wanted(self, alert):
        """The alert's rule is still on (a test, or an alert with no rule, always is)."""
        return not alert.get("rule") or self.store.rule(alert["rule"], self.server)

    def deliver(self, pid, alert):
        """Send one alert to one place: up to 3 tries, waiting WAITS between them, for problems worth another try.
        A place removed meanwhile, or one now set to take only important alerts, gets nothing; nor does an alert whose
        rule was turned off meanwhile."""
        for tried in range(len(WAITS) + 1):
            config = next((p for p in self.places() if p["id"] == pid), None)
            if config is None or not takes(config, alert) or not self.wanted(alert):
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
