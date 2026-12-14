# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Alerts sent to channels the owner adds: phone apps (ntfy, Pushover, Gotify, Telegram), chats (Discord, Slack,
Microsoft Teams), email and webhooks. These are the only requests ClarityNet sends on its own. One worker thread sends
them, so scans and the page never wait. Tokens, passwords and webhook addresses live in secrets.json (only this user
may read it), never in the page. Each channel class only formats and posts one alert; sending, tries and the test button
are shared. When alerts go out is planned by plan(): one message per scan, at most HOUR_MOST an hour per channel, quiet
hours and a daily summary."""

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
from .actions import desktop_notify
from .auth import ActionCodes, private_write
from . import log as logs
from .log import log, plain, say
from .system import ScanError

KINDS = ("ntfy", "pushover", "gotify", "telegram", "discord", "slack", "teams", "email", "webhook")
MOST_CHANNELS = 10                                  # alert channels at most
TIMEOUT = 10                                      # seconds one try may take
WAITS = (2, 8)                                    # seconds before the 2nd and 3rd try (network errors and 5xx only)
TEST_WAIT = 11                                    # "Send a test" answers within this, whatever the network does
WAITING_MOST = 200                                # alerts waiting to be sent at most (a channel down for long)
HOUR_MOST = 10                                    # messages per channel in one local clock hour (summaries don't count)
HELD_MOST = 200                                   # alerts kept for the end of quiet hours at most (the rest are counted)
LATE_MOST = 3 * 3600                              # a daily summary missed while ClarityNet was off is sent up to this late
MESSAGE_MOST = 4000                               # bytes of text in one message at most (ntfy takes 4 KB)
HELD_BACK = "More alerts held back. Open the dashboard to see them."
QUIET = {"on": False, "from": "23:00", "to": "07:00", "new_break": False}   # quiet hours (local clock times)
SUMMARY = {"on": False, "at": "08:00", "since": 0}                          # daily summary; since: when it was set
CLOCK = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")                      # a time of day, "07:30"
DESKTOP = {"id": "desktop", "kind": "desktop", "send": "all"}               # this computer's desktop notices, as a channel
NTFY = "https://ntfy.sh"
TELEGRAM = "https://api.telegram.org"
PUSHOVER = "https://api.pushover.net"
SECRET_FIELDS = {"ntfy": ("token",), "webhook": ("url", "secret"), "gotify": ("token",), "discord": ("url",), "slack": ("url",),
                 "teams": ("url",), "telegram": ("token",), "pushover": ("user", "token"), "email": ("password",)}
HOOKS = ("webhook", "discord", "slack", "teams")  # channels known only by a secret address (shown as its site)
PRIORITIES = {"ntfy": (3, (1, 2, 3, 4, 5)),       # kind -> (usual priority, the ones the page offers)
              "gotify": (5, (2, 5, 8)), "pushover": (0, (-1, 0, 1))}
SENDS = ("all", "important")                      # a channel gets every alert, or only the important ones (offline, internet, scans)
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
        parts.port  # noqa: B018                  # a port that is no number raises ValueError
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


def new_link(base):
    """The page address that opens the list on its New filter (`#filter=new`), where "Mark all known" is."""
    return f"{base}/#filter=new" if base else base


def sessions_link(base):
    """The page address that opens Settings > Security > Signed-in devices (`#settings/security/devices`), where a
    new sign-in that was not you can be signed out."""
    return f"{base}/#settings/security/devices" if base else base


def page_of(link):
    """The dashboard address of a link made by device_link, new_link or sessions_link (what comes before "/#")."""
    return link.split("#", 1)[0].rstrip("/")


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
    if event == "group":
        return f"{len(alert['alerts'])} alerts from your network", fit(lines_of(alert["alerts"]))
    if event == "summary":
        return alert["title"], alert["text"]
    if event == "held_back":
        return "ClarityNet", HELD_BACK
    if alert.get("count", 1) > 1:
        return f"{alert['count']} new devices on your network", names_of([d["name"] for d in alert["devices"]])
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


def hook_data(alert):
    """An alert as a webhook's JSON. A message about several alerts carries each one in "alerts"."""
    data = {"event": alert["event"], "time": iso(alert["time"]), "level": alert.get("level", "normal"),
            "device": alert.get("device"), "link": alert.get("link", "")}
    if alert.get("count", 1) > 1:
        data.update(devices=alert["devices"], count=alert["count"])
    for field in ("signin", "gone", "was", "text", "target", "version", "reason", "title", "day", "more"):
        if field in alert:
            data[field] = alert[field]
    if "since" in alert:
        data["since"] = iso(alert["since"])
    if "alerts" in alert:
        data["alerts"] = [hook_data(part) for part in alert["alerts"]]
    return data


# ---- when alerts go out: one message per scan, the hourly limit, quiet hours and the daily summary ----

def utf8(text):
    return len(text.encode("utf-8"))


def plural(n, one, many):
    return f"{n} {one if n == 1 else many}"


def names_of(names, room=MESSAGE_MOST):
    """Device names on one line of at most about `room` bytes: "Galaxy-Tab, iPhone and 47 more"."""
    names, shown, used = [plain(name) for name in names], [], 0
    for name in names:
        if shown and used + utf8(name) + 20 > room:
            break
        shown.append(name)
        used += utf8(name) + 2
    more = len(names) - len(shown)
    return ", ".join(shown) + (f" and {more} more" if more else "")


def lines_of(alerts, times=False):
    """One line per alert, new devices together on one: "3 new devices: Galaxy-Tab, iPhone and 1 more", "NAS is
    offline". `times`: each line starts with its time ("02:10 NAS is offline"), for a summary."""
    joined = [device for alert in alerts if alert["event"] == "joined" for device in alert.get("devices") or [alert["device"]]]
    lines = []
    if joined:
        lines.append(f"New device: {plain(joined[0]['name'])}" if len(joined) == 1
                     else f"{len(joined)} new devices: " + names_of([d["name"] for d in joined], MESSAGE_MOST // 2))
    for alert in alerts:
        if alert["event"] != "joined":
            title = words(alert)[0]
            lines.append(f"{since(alert['time'])} {title}" if times else title)
    return lines


def fit(lines, more=0, room=MESSAGE_MOST):
    """Lines as one message of at most `room` bytes; the lines that don't fit, and `more` not shown, end it as
    "and 12 more"."""
    kept, used = [], 0
    for line in lines:
        if used + utf8(line) + 20 > room:
            break
        kept.append(line)
        used += utf8(line) + 1
    more += len(lines) - len(kept)
    return "\n".join(kept + ([f"and {more} more"] if more else []))


def level_of(alerts):
    return "important" if any(alert.get("level") == "important" for alert in alerts) else "normal"


def one(alerts, link):
    """One message for one channel about the alerts of one scan: the alert itself, new devices together, or a group."""
    if len(alerts) == 1:
        return alerts[0]
    level, at = level_of(alerts), max(alert["time"] for alert in alerts)
    if all(alert["event"] == "joined" for alert in alerts):
        devices = [alert["device"] for alert in alerts]
        return {"event": "joined", "time": at, "device": devices[0], "devices": devices, "count": len(devices), "link": new_link(link),
                "rule": "new", "level": level}
    return {"event": "group", "time": at, "device": None, "alerts": alerts, "link": link, "level": level}


def minutes(clock):
    """ "07:30" -> 450, minutes after midnight."""
    return int(clock[:2]) * 60 + int(clock[3:])


def in_quiet(quiet, minute):
    """Quiet hours are on at this minute of the day (local clock), also across midnight. On a daylight saving night
    the window is simply an hour shorter or longer, as the clock shows it."""
    if not quiet["on"]:
        return False
    start, end = minutes(quiet["from"]), minutes(quiet["to"])
    return start <= minute < end if start <= end else minute >= start or minute < end


def summary_due(summary, quiet, done, now, local):
    """(moment, late) of the daily summary due now, else (None, False). `moment`: the epoch of the latest summary time
    at or before now, when it was not handled yet (`done`: the moment last handled) and the summary was already set
    then. `late`: more than LATE_MOST after it, counted from the end of quiet hours when the time falls in them or on
    their end (it then comes with the end-of-quiet summary)."""
    if not summary["on"]:
        return None, False
    at = minutes(summary["at"])
    moment = now - (local.tm_hour * 3600 + local.tm_min * 60 + local.tm_sec) + at * 60
    if moment > now:
        moment -= 86400
    if moment < summary.get("since", 0) or moment - done < 12 * 3600:
        return None, False
    end = minutes(quiet["to"])
    wait = (end - at) % 1440 * 60 if quiet["on"] and (in_quiet(quiet, at) or at == end) else 0
    return moment, now > moment + wait + LATE_MOST


def daily_lines(day):
    """The daily summary as lines: devices seen, new devices, outages of important devices and internet downtime."""
    lines = [f"Devices seen: {day['seen']}"]
    if day["new"]:
        lines.append("New devices: " + names_of(day["new"], 1000))
    for name, gone in day["outages"][:5]:
        lines.append(f"{plain(name)} was offline for {span(gone)}")
    if len(day["outages"]) > 5:
        lines.append(f"and {plural(len(day['outages']) - 5, 'more outage', 'more outages')}")
    count, gone = day["internet"]
    if count:
        lines.append(f"Internet down {plural(count, 'time', 'times')}, {span(gone)} in all")
    if not (day["new"] or day["outages"] or count):
        lines.insert(0, "A quiet day: no new devices, no outages.")
    return lines


def summary(channel, held, more, sent, day, now, link):
    """The message that ends quiet hours for one channel (the held alerts it takes, and how many were sent meanwhile),
    with the daily summary in it when `day` is given (to "All alerts" channels only); or the daily summary alone. None:
    nothing to tell this channel."""
    everything = channel.get("send", "all") == "all"
    part = [alert for alert in held if takes(channel, alert)]
    more = more if everything else 0
    daily = daily_lines(day) if day is not None and everything else []
    count = len(part) + more
    if not count and not daily:
        return None
    daily_text = "\n".join(daily)
    text = fit(lines_of(part, times=True), more, MESSAGE_MOST - utf8(daily_text) - 80) if count else ""
    if count and sent:
        text += f"\n{plural(sent[0], 'alert', 'alerts')} already sent {'at' if sent[0] == 1 else 'since'} {since(sent[1])}"
    alerts = plural(count, "alert", "alerts")
    title = (f"Daily summary and {alerts} from quiet hours" if count and daily else f"{alerts} during quiet hours" if count
             else "Your daily summary")
    message = {"event": "summary", "time": now, "device": None, "title": title, "text": "\n\n".join(t for t in (text, daily_text) if t),
               "link": link, "level": level_of(part) if count and not daily else "normal"}
    if part:
        message["alerts"] = part
    if more:
        message["more"] = more
    if daily:
        message["day"] = day
    return message


def _count(hours, pid, hour):
    """One more message to channel `pid` in this hour: "send", "notice" (the first one over the limit) or "" (no more)."""
    count = hours.setdefault(pid, [hour, 0, False])
    if count[1] < HOUR_MOST:
        count[1] += 1
        return "send"
    if not count[2]:
        count[2] = True
        return "notice"
    return ""


def allowed(alert, rules):
    """The alert's rule is on (an alert with no rule, like a security fix, always is)."""
    return not alert.get("rule") or rules.get(alert["rule"], True)


def plan(batch, state, settings, rules, channels, now, local, day, link=""):
    """What goes out now, and where: ([(channel id, message)], the new state). Pure, so every case is a plain test: `now`
    is the time (epoch seconds) and `local` the matching time.localtime(now). `batch`: the alerts of one scan, or none
    (the clock tick, every 2 seconds). `state`: what calm_state() keeps (alerts.json). `settings`: {"quiet", "summary"}.
    `channels`: the channels' settings (the desktop as DESKTOP). `day(since, until)`: what the daily summary tells
    (store.Store.day), asked only when one is due. `link`: the dashboard address.
    - One message per scan and channel: the alerts that channel takes (all, or only important ones) together.
    - At most HOUR_MOST messages per channel in one local clock hour; the next one is HELD_BACK, then nothing until the
      hour ends. Alerts over the limit are never sent later (they stay in Activity and in the daily summary).
    - Quiet hours: nothing is pushed (new devices are, when "new_break" is on; they count to the limit). The rest is
      held, and when quiet hours end each channel gets one summary (it does not count to the limit).
    - The daily summary, once a day, to "All alerts" channels; inside quiet hours (or on their end) it joins the
      end-of-quiet summary. Missed while ClarityNet was off: sent up to LATE_MOST late, else skipped.
    - An alert whose rule is off is dropped, held ones too."""
    state = {"held": list(state["held"]), "more": state["more"], "sent": {pid: list(v) for pid, v in state["sent"].items()},
             "hours": {pid: list(v) for pid, v in state["hours"].items()}, "summary": state["summary"]}   # a copy
    hour = now - (local.tm_min * 60 + local.tm_sec)  # the epoch of this local hour's start (+05:30 and DST hours too)
    ids = {channel["id"] for channel in channels}
    state["hours"] = {pid: count for pid, count in state["hours"].items() if pid in ids and count[0] == hour}
    state["sent"] = {pid: sent for pid, sent in state["sent"].items() if pid in ids}
    state["held"] = [alert for alert in state["held"] if allowed(alert, rules)]
    quiet = settings["quiet"]
    hush = in_quiet(quiet, local.tm_hour * 60 + local.tm_min)
    batch = [alert for alert in batch if allowed(alert, rules)]
    loud = [alert for alert in batch if not hush or (quiet["new_break"] and alert["event"] == "joined")]
    out = []
    for channel in channels:
        part = [alert for alert in loud if takes(channel, alert)]
        what = _count(state["hours"], channel["id"], hour) if part else ""
        if what == "send":
            out.append((channel["id"], one(part, link)))
            if hush:
                state["sent"].setdefault(channel["id"], [0, now])[0] += 1
        elif what == "notice":
            out.append((channel["id"], {"event": "held_back", "time": now, "device": None, "link": link, "level": level_of(part)}))
    if hush:
        pushed = {id(alert) for alert in loud}
        kept = [alert for alert in batch if id(alert) not in pushed]
        room = max(0, HELD_MOST - len(state["held"]))
        state["held"] += kept[:room]
        state["more"] += len(kept[room:])
    moment, late = summary_due(settings["summary"], quiet, state["summary"], now, local)
    if moment is not None and late:
        state["summary"], moment = moment, None   # ClarityNet was off at that time: that day is skipped
    if hush:
        moment = None                             # it comes with the end-of-quiet summary
    ending = not hush and bool(state["held"] or state["more"])
    if ending or moment is not None:
        facts = day(now - 86400, now) if moment is not None else None
        for channel in channels:
            message = summary(channel, state["held"] if ending else [], state["more"] if ending else 0,
                              state["sent"].get(channel["id"]), facts, now, link)
            if message:
                out.append((channel["id"], message))
        if moment is not None:
            state["summary"] = moment
    if not hush:
        state.update(held=[], more=0, sent={})
    return out, state


def calm_state(saved=None):
    """The timing state (alerts.json), every field there and tidied: "held" alerts waiting for the end of
    quiet hours (and "more" not kept), "sent" during quiet hours per channel [count, first], "hours" per channel
    [hour start, messages, notice sent] and "summary" (the moment of the last daily summary handled). A missing or
    hand-edited file starts fresh."""
    saved = saved if isinstance(saved, dict) else {}

    def number(value):
        return isinstance(value, (int, float)) and not isinstance(value, bool)

    def readable(alert):                          # words() can read it (a hand-edited alert can't break the plan)
        try:
            return isinstance(alert, dict) and number(alert.get("time")) and bool(words(alert)[0])
        except (KeyError, TypeError, AttributeError, ValueError, IndexError):
            return False
    held, sent, hours = saved.get("held"), saved.get("sent"), saved.get("hours")
    return {"held": [dict(a) for a in held if readable(a)][:HELD_MOST] if isinstance(held, list) else [],
            "more": saved["more"] if type(saved.get("more")) is int and saved["more"] > 0 else 0,
            "sent": {str(k): [v[0], v[1]] for k, v in sent.items() if isinstance(v, list) and len(v) == 2
                     and type(v[0]) is int and number(v[1])} if isinstance(sent, dict) else {},
            "hours": {str(k): [v[0], v[1], v[2]] for k, v in hours.items() if isinstance(v, list) and len(v) == 3
                      and number(v[0]) and type(v[1]) is int and isinstance(v[2], bool)} if isinstance(hours, dict) else {},
            "summary": saved["summary"] if number(saved.get("summary")) else 0}


def timing(changes, current, now):
    """The quiet hours and daily summary settings after `changes` ({"quiet": {...}, "summary": {...}}, either one, any
    of their fields): only the ones sent, checked. A daily summary turned on or moved notes `now` ("since"), so a time
    already past today waits for tomorrow. Raises Invalid for quiet hours that start when they end, ValueError for
    anything else odd."""
    out = {}
    for name, fields in (("quiet", ("on", "from", "to", "new_break")), ("summary", ("on", "at"))):
        if name not in changes:
            continue
        sent = changes[name]
        if not isinstance(sent, dict) or any(field not in fields for field in sent):
            raise ValueError(name)
        value = dict(current[name], **sent)
        for field in fields:
            good = CLOCK.fullmatch(value[field]) if field in ("from", "to", "at") and isinstance(value[field], str) else isinstance(value[field], bool)
            if not good:
                raise ValueError(field)
        if name == "quiet" and value["from"] == value["to"]:
            raise Invalid("Pick two different times.", "quiet")
        if name == "summary" and (value["on"], value["at"]) != (current[name]["on"], current[name]["at"]):
            value["since"] = round(now)
        out[name] = value
    return out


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


class Channel:
    """One channel an alert goes: `config` its settings, `secret` its secrets. A subclass formats and posts (send)."""
    title = ""                                    # how answers name the service ("Pushover answered 400: ...")
    hints = {}                                    # HTTP status -> what to check

    def __init__(self, config, secret):
        self.config, self.secret = config, secret

    def name(self):
        return self.title

    def hint(self, code):
        return self.hints.get(code, "the server has a problem" if code >= 500 else "")


def one_device(alert):
    """The key of the one new device an alert is about (it may get an "It's mine" button), else ''."""
    device = alert.get("device") or {}
    return device.get("key", "") if alert["event"] == "joined" and alert.get("count", 1) == 1 else ""


class Ntfy(Channel):
    """An ntfy topic: JSON to the server's root (so names in any language arrive whole), Markdown off. A message with
    a link has an "Open" button; one about a single new device also "It's mine" when it carries a one-time code
    ("code", Alerts.deliver): the phone's ntfy app posts it to /api/alert-action, which marks that device known."""
    title = "ntfy"
    hints = {401: "check the access token", 403: "check the access token", 404: "check the server address",
             429: "too many alerts, it takes more later"}

    def send(self, alert):
        title, message = words(alert)
        data = {"topic": self.config["topic"], "title": title, "message": message,
                "priority": self.config.get("priority", 3), "markdown": False}
        if alert.get("link"):
            data["click"] = alert["link"]
            data["actions"] = [{"action": "view", "label": "Open", "url": alert["link"], "clear": True}]
            if alert.get("code"):
                data["actions"].append({"action": "http", "label": "It's mine", "url": page_of(alert["link"]) + "/api/alert-action",
                                        "method": "POST", "headers": {"X-ClarityNet": "1", "Content-Type": "application/json"},
                                        "body": json.dumps({"code": alert["code"]}), "clear": True})
        token = self.secret.get("token")
        post(self.config["server"] + "/", json.dumps(data).encode("utf-8"), {"Authorization": f"Bearer {token}"} if token else {}, self)


class Pushover(Channel):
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


class Gotify(Channel):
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


class Telegram(Channel):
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


class Hook(Channel):
    """A channel known by a secret address (webhooks and chats): named by its host, never by the address."""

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
        body = as_json(hook_data(alert))
        key = self.secret.get("secret")
        signed = {"X-ClarityNet-Signature": "sha256=" + hmac.new(key.encode("utf-8"), body, hashlib.sha256).hexdigest()} if key else {}
        post(url, body, signed, self)


class Email(Channel):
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
    """A channel takes this alert: it takes all of them, or only important ones and this is one. The desktop never takes
    a new version (the updater shows its own notice there)."""
    if config["kind"] == "desktop" and alert["event"] == "update":
        return False
    return config.get("send", "all") == "all" or alert.get("level") == "important"


CHANNELS = {"ntfy": Ntfy, "pushover": Pushover, "gotify": Gotify, "telegram": Telegram, "discord": Discord, "slack": Slack,
          "teams": Teams, "email": Email, "webhook": Webhook}


def where(config):
    """The host a channel sends to, for the page, messages and the log: never a topic, a path or a token."""
    kind = config["kind"]
    if kind == "email":
        return config.get("host", "")
    return host_of({"telegram": TELEGRAM, "pushover": PUSHOVER}.get(kind) or config.get("server") or config.get("site") or "")


def label(config):
    """How a channel is named in the log: its kind and host."""
    return f"{config['kind']} ({where(config)})"


class Secrets:
    """secrets.json in the data folder: each channel's token, secret or webhook address, by channel id. Kept in memory
    and written at once on a change (only this user may read the file). `path` None keeps them in memory only."""

    def __init__(self, path):
        self.path, self.lock, self.data = path, threading.Lock(), {}
        try:
            saved = json.loads(path.read_text(encoding="utf-8")) if path else {}
        except (OSError, ValueError):             # missing or broken: channels then ask for their secrets again
            saved = {}
        channels = saved.get("channels") if isinstance(saved, dict) else None
        if isinstance(channels, dict):
            self.data = {str(k): {f: v for f, v in s.items() if isinstance(v, str)} for k, s in channels.items() if isinstance(s, dict)}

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
            private_write(self.path, json.dumps({"version": 1, "channels": self.data}, indent=1))
        except OSError as problem:
            raise ScanError(f"Couldn't save {self.path} ({problem.strerror}).") from None


class Alerts:
    """The alert channels. Their settings (no secrets) live in the store, settings["channels"]; their secrets in
    Secrets. send() plans when alerts go out (plan()) and queues the messages for the channels (all alerts, or only
    important ones) and this computer's desktop notices; one worker thread sends them, each up to 3 tries with growing
    waits for network errors and 5xx, and keeps the last result of each channel for the page. An alert whose rule
    (store.RULES) is turned off meanwhile is dropped. `server`: server mode, where the scan-problem rule starts on and
    there is no desktop. `state_path`: alerts.json, the timing state and the alert buttons' codes (None keeps them in
    memory only)."""

    def __init__(self, store, secrets_path=None, server=False, state_path=None):
        self.store, self.secrets, self.server = store, Secrets(secrets_path), server
        self.state_path, self.calm_lock, saved = state_path, threading.Lock(), None
        try:
            saved = json.loads(state_path.read_text(encoding="utf-8")) if state_path else None
        except (OSError, ValueError):             # missing or broken: start fresh
            pass
        self.calm = calm_state(saved)
        self.codes = ActionCodes(saved.get("codes") if isinstance(saved, dict) else None)    # "It's mine" buttons
        self.waiting = queue.Queue(WAITING_MOST)
        self.results = {}                         # channel id -> {"ok", "at", "text"} of the last real send
        self.sent = {}                            # (channel kind, "sent" | "failed") -> alerts since start (/metrics)
        self.stop = threading.Event()             # set: a wait between tries ends at once, with no more tries
        self.lock = threading.Lock()
        self.worker = None

    # ---- channels, as the page sees them ----

    def channels(self):
        with self.store.lock:
            return [dict(p) for p in self.store.settings.get("channels") or []
                    if isinstance(p, dict) and p.get("kind") in KINDS and isinstance(p.get("id"), str)]

    def channel(self, pid):
        found = next((p for p in self.channels() if p["id"] == pid), None)
        if found is None:
            raise Invalid("That alert channel is gone. Close the form and look again.")
        return found

    def state(self):
        """The channels for the page: secrets only as "••••" and their last 4 characters, and each one's last send."""
        shown = []
        for config in self.channels():
            secret = self.secrets.get(config["id"])
            shown.append(dict(config, **{field: mask(secret.get(field, "")) for field in SECRET_FIELDS[config["kind"]]},
                              where=where(config), last=self.results.get(config["id"])))
        return shown

    def act(self, data, link, told=None):
        """/api/channels: {"action": "add" | "edit" | "remove" | "test" | "link", ...}. Test returns {"ok", "text"};
        the others return None (the page gets the new state). `link`: the dashboard address alerts open.
        `told(what, config)`: called after a channel is added, changed or removed (the security log)."""
        action = data.get("action")
        if action == "link":
            value = data.get("link")
            if not isinstance(value, str):
                raise ValueError
            self._keep(alert_link=web_address(value, "link") if value.strip() else "")
            return None
        if action == "remove":
            config = self.channel(data.get("id"))
            self._keep(channels=[p for p in self.channels() if p["id"] != config["id"]])
            self.secrets.drop(config["id"])
            self.results.pop(config["id"], None)
            self._told("removed", config, told)
            return None
        old = self.channel(data["id"]) if action in ("edit", "test") and data.get("id") else None
        if action not in ("add", "edit", "test") or (action == "edit" and old is None):
            raise ValueError
        config, secret = self.clean(data, old)
        if action == "test":
            return self.test(config, secret, link)
        if action == "add":
            if len(self.channels()) >= MOST_CHANNELS:
                raise Invalid(f"{MOST_CHANNELS} alert channels at most. Remove one first.")
            config["id"] = secrets.token_hex(4)
            self.secrets.put(config["id"], secret)
            self._keep(channels=self.channels() + [config])
        else:
            self.secrets.put(config["id"], secret)
            self._keep(channels=[config if p["id"] == config["id"] else p for p in self.channels()])
            self.results.pop(config["id"], None)  # a changed channel starts fresh
        self._told("added" if action == "add" else "changed", config, told)
        return None

    def _keep(self, **changes):
        self.store.set_alerting(**changes)

    @staticmethod
    def _told(what, config, told):
        if logs.server:                           # server mode's log; the desktop terminal keeps to the device list
            log("INFO", f"Alert channel {what}: {label(config)}")
        if told:
            told(what, config)

    def clean(self, data, old):
        """(settings, secrets) of a channel from what the page sent, checked; secret fields not sent keep their saved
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
            raise Invalid("Type a topic. Use only letters, numbers, - and _, at most 64 characters.", "topic")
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
        channel, result = CHANNELS[config["kind"]](config, secret), {}

        def run():
            try:
                channel.send({"event": "test", "time": time.time(), "device": None, "link": link})
                result.update(ok=True, text="Sent")
            except SendError as problem:
                result.update(ok=False, text=str(problem))
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(TEST_WAIT)
        host = host_of(secret.get("url", "")) or where(config)
        return dict(result) or {"ok": False, "text": f"{host} did not answer in {TIMEOUT} seconds"}

    def targets(self):
        """Every channel an alert may go: the alert channels, and this computer's desktop notices when they are on."""
        channels = self.channels()
        with self.store.lock:
            desktop = not self.server and self.store.settings.get("notify")
        return channels + [DESKTOP] if desktop else channels

    def send(self, alerts=(), link="", now=None):
        """Plan the alerts of one scan (or none: the clock tick, Scanner.schedule) with plan(), keep the timing state
        (alerts.json, written at once when it changes) and hand out the messages due now. `link`: the dashboard
        address. Never waits: the desktop notice runs in the background and channels get the worker's queue (when that
        is full, channels down for long, the rest is dropped)."""
        now = time.time() if now is None else now
        with self.calm_lock:
            with self.store.lock:
                settings = {name: dict(self.store.settings[name]) for name in ("quiet", "summary")}
            messages, state = plan(list(alerts), self.calm, settings, self.store.rules(self.server), self.targets(),
                                   now, time.localtime(now), self.store.day, link)
            if state != self.calm:
                self.calm = state
                self._keep_state()
        for pid, message in messages:
            if pid == DESKTOP["id"]:
                desktop_notify(*words(message))
                continue
            with self.lock:
                if self.worker is None:
                    self.worker = threading.Thread(target=self._work, daemon=True)
                    self.worker.start()
            try:
                self.waiting.put_nowait((pid, message))
            except queue.Full:
                return

    def tick(self, link=""):
        """The clock tick: the end of quiet hours and the daily summary don't wait for a scan."""
        self.send((), link)

    def forget(self):
        """Reset (Settings > Data and backup > Everything, a restore that replaces everything): held alerts and alert buttons
        name devices too. The hourly counts and the date of the last daily summary stay, so nothing is sent twice."""
        with self.calm_lock:
            self.calm.update(held=[], more=0, sent={})
            self.codes.clear()
            self._keep_state()

    def use_code(self, code):
        """An alert button was tapped: (device key, action) of its one-time code, now used up (alerts.json written at
        once). Refused (410) when it was used, is too old or is unknown (auth.ActionCodes.use)."""
        with self.calm_lock:
            try:
                return self.codes.use(code)
            finally:
                self._keep_state()

    def _code_for(self, key):
        """A new one-time "It's mine" code for device `key`, kept in alerts.json at once."""
        with self.calm_lock:
            code = self.codes.make(key)
            self._keep_state()
        return code

    def _keep_state(self):
        """Holding calm_lock: write alerts.json now (a temp file, then a rename), so a restart keeps held alerts, the
        hourly counts and the alert buttons' codes (their hashes)."""
        if not self.state_path:
            return
        try:
            private_write(self.state_path, json.dumps(dict(self.calm, codes=self.codes.saved(), version=1), ensure_ascii=False))
        except OSError as problem:
            say(f"Couldn't save {self.state_path} ({problem.strerror}).", "ERROR")

    def _work(self):
        while True:
            self.deliver(*self.waiting.get())

    def wanted(self, alert):
        """The alert's rule is still on (a test, or an alert with no rule, always is)."""
        return not alert.get("rule") or self.store.rule(alert["rule"], self.server)

    def deliver(self, pid, alert):
        """Send one alert to one channel: up to 3 tries, waiting WAITS between them, for problems worth another try.
        A channel removed meanwhile, or one now set to take only important alerts, gets nothing; nor does an alert whose
        rule was turned off meanwhile. In server mode an ntfy message about one new device gets its "It's mine" code
        now, as the message goes out (one code for all its tries)."""
        for tried in range(len(WAITS) + 1):
            config = next((p for p in self.channels() if p["id"] == pid), None)
            if config is None or not takes(config, alert) or not self.wanted(alert):
                return
            if not tried and self.server and config["kind"] == "ntfy" and one_device(alert) and alert.get("link"):
                alert = dict(alert, code=self._code_for(one_device(alert)))
            try:
                CHANNELS[config["kind"]](config, self.secrets.get(pid)).send(alert)
                return self._note(config, {"ok": True, "at": round(time.time()), "text": "Sent"})
            except SendError as problem:
                if not problem.again or tried == len(WAITS) or self.stop.wait(WAITS[tried]):
                    return self._note(config, {"ok": False, "at": round(time.time()), "text": str(problem)})

    def counts(self):
        """Alerts handed to the channels since start, by kind and result (metrics.render)."""
        with self.lock:
            return dict(self.sent)

    def _note(self, config, result):
        """Keep a channel's last result and count it; the log says when sending to it stops or starts working again."""
        before = self.results.get(config["id"])
        self.results[config["id"]] = result
        with self.lock:
            key = (config["kind"], "sent" if result["ok"] else "failed")
            self.sent[key] = self.sent.get(key, 0) + 1
        if not result["ok"] and (before is None or before["ok"]):
            say(f"Alert to {label(config)} failed: {result['text']}", "WARN")
        elif result["ok"] and before is not None and not before["ok"]:
            say(f"Alerts to {label(config)} work again")
