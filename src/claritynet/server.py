# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""The local web server behind the dashboard, the page itself (from web/), and the terminal list."""

import base64
import errno
import functools
import hashlib
import hmac
import ipaddress
import json
import math
import os
import random
import re
import secrets
import socket
import socketserver
import ssl
import threading
import time
from collections import OrderedDict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__
from . import auth as signin
from . import metrics
from .actions import desktop_notify, open_on_computer, probe, set_startup, set_tray, sign_in_start_off, start_tray, startup_file, wake
from .alerts import Invalid, label, sessions_link
from .log import log, plain
from .store import BACKUP_MOST, CLEAN
from .system import MAC, SYSTEM, ScanError, local_addresses
from .update import note_groups
from .vendors import download_vendors

WEB = Path(__file__).with_name("web")
CSS_FILES = ("base.css", "hero.css", "list.css", "views.css", "settings.css", "updates.css", "who.css", "auth.css", "extras.css", "mobile.css")
JS_FILES = ("signin.js", "core.js", "bar.js", "list.js", "views.js", "detail.js", "radar.js", "qr.js", "settings.js", "alerts.js", "security.js", "updates.js", "who.js", "controls.js")    # one scope, in this order
AUTH_CSS, AUTH_JS = ("base.css", "auth.css"), ("signin.js", "auth.js")         # the setup and sign-in page (server mode)
PAGES = ("/", "/index.html")
OPEN = ("/api/setup", "/api/login", "/api/login/code", "/api/logout",  # server mode: the only routes that need no session
        "/api/alert-action")                      # (an alert button carries a one-time code instead)
SESSION_ONLY = ("/api/password", "/api/passphrase", "/api/sessions", "/api/sessions/end",    # the owner's own, never a token
                "/api/security-log", "/api/tokens", "/api/tokens/new", "/api/tokens/remove", "/api/viewer", "/api/two-step")
VIEWER_OK = ("/api/ping",)                        # all a family (viewer) session may change: every other route is 403
VIEWER_HIDDEN = ("alerts", "update", "env", "data", "startup", "mqtt", "boot")   # state a family session never gets (alert channels, files)
VIEWING_ONLY = "Viewing only."
OWNER = OPEN + SESSION_ONLY                       # server mode only
NO_TOKEN = SESSION_ONLY + ("/api/restore", "/api/update", "/api/service")   # never with an access token, whatever it may do (desktop mode too)
V1 = ("/api/v1/devices", "/api/v1/events")       # the stable read API for other programs (docs/api.md)
FORWARDED = ("X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "Forwarded", "X-Real-IP")   # set by reverse proxies
TLS_LOOK_EVERY = 300                              # replaced certificate files are noticed within this (seconds)
MAX_BODY = 16 * 1024                              # the biggest request the dashboard sends is far smaller (a backup: BACKUP_MOST)
MAX_READ = 1024 * 1024                            # bigger bodies are still read (and refused with 413), up to this
LIVE_ONLY = ("update", "server", "listen", "addresses", "env", "alerts", "mqtt", "boot")   # state a saved report leaves out
PRESENCE = ("/api/device", "/api/forget", "/api/known", "/api/clear", "/api/restore", "/api/settings", "/api/integrations")
                                                  # changes Home Assistant may need to hear about (Scanner.share)
HOME = tuple(ipaddress.ip_network(net) for net in (          # server mode answers these sources (--allow-from replaces it)
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7", "fe80::/10"))
LOCAL_NAMES = frozenset(("localhost", "127.0.0.1", "::1"))
INGRESS_PATH = re.compile(r"(?:/[A-Za-z0-9._~-]+)+")     # Home Assistant's panel path, like /api/hassio_ingress/<token>
UNKNOWN_HOST = "Unknown address. Start ClarityNet with --host-name <name> to allow it."
NOT_ALLOWED = "Not allowed. ClarityNet answers only devices on your home network."
REFUSED_LOG_EVERY, MOST_REFUSED = 3600, 1000      # a refused address is logged once an hour; this many are remembered
# The phone home screen (Add to Home Screen, Install app): the manifest and icons open without sign-in, so they say
# nothing about the network. The icons are drawn from tools/installer/icon.svg by tools/make_icons.py.
ICONS = ("/icon-192.png", "/icon-512.png", "/icon-maskable.png", "/apple-touch-icon.png")
LIGHT, DARK = "#F2F3F6", "#11141A"                # the page background (--bg in base.css), also the phone's bar colour
MANIFEST = json.dumps({
    "name": "ClarityNet", "short_name": "ClarityNet", "description": "See every device on your network.",
    "id": "/", "start_url": "/", "scope": "/", "display": "standalone", "background_color": LIGHT, "theme_color": LIGHT,
    "user_preferences": {"color_scheme_dark": {"background_color": DARK, "theme_color": DARK}},   # browsers that know it
    "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
              {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
              {"src": "/icon-maskable.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}]})
HOME_TAGS = ('<link rel="manifest" href="/manifest.webmanifest">\n<link rel="apple-touch-icon" href="/apple-touch-icon.png">\n'
             f'<meta name="theme-color" content="{LIGHT}" media="(prefers-color-scheme: light)" data-auto="{LIGHT}">\n'
             f'<meta name="theme-color" content="{DARK}" media="(prefers-color-scheme: dark)" data-auto="{DARK}">\n'
             '<meta name="mobile-web-app-capable" content="yes">\n<meta name="apple-mobile-web-app-capable" content="yes">\n'
             '<meta name="apple-mobile-web-app-title" content="ClarityNet">\n<meta name="apple-mobile-web-app-status-bar-style" content="default">')


def security_headers(nonce=None, trusted=True, framed=False):
    """Headers on every answer. The CSP lets only scripts with this page's nonce run (none on other answers), so a
    device name that holds code can never run it; styles may be inline (the page sets some in style attributes).
    `trusted`: the page is opened as localhost or over HTTPS. Elsewhere browsers ignore the opener policy and print
    an error about it, so it is left out there. No HSTS: the owner's certificate may go away, and the dashboard must
    then still open over HTTP. `framed`: Home Assistant's panel, which shows the page in a frame of its own page (the
    same site); no other site may frame it."""
    script, frames = f"'nonce-{nonce}'" if nonce else "'none'", "'self'" if framed else "'none'"
    return (
        ("Content-Security-Policy", f"default-src 'none'; script-src {script}; style-src 'self' 'unsafe-inline'; "
         "img-src 'self' data:; font-src data:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; "
         f"form-action 'self'; frame-ancestors {frames}"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("X-Frame-Options", "SAMEORIGIN" if framed else "DENY"),
        *((("Cross-Origin-Opener-Policy", "same-origin"),) if trusted else ()),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
        ("Cache-Control", "no-store"),
    )


def with_nonce(page, nonce):
    """The page's own <script> tags (before any script is put inside) carry the nonce. None: a saved report, which
    opens as a file with no CSP."""
    return page.replace("<script>", f'<script nonce="{nonce}">') if nonce else page


class Forbidden(Exception):
    """The action is not allowed here (403), with a message for the person."""


class Accepted(dict):
    """An action's answer sent with 202: the work goes on in the background."""


class TlsError(Exception):
    """The certificate or key can't be used, with the reason for the person."""


def tls_context(cert, key):
    """The TLS settings for the owner's certificate and key (PEM): TLS 1.2 or newer, Python's safe defaults.
    Raises TlsError with the reason."""
    for name in (cert, key):
        try:
            with open(name, "rb"):
                pass
        except OSError as problem:
            raise TlsError(f"Can't read {name} ({(problem.strerror or 'not a file').lower()}).") from None
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(cert, key, password=lambda: b"")    # a key with a password fails here, never asks
    except (ssl.SSLError, ValueError):
        raise TlsError(f"The certificate {cert} and the key {key} don't belong together, or one of them is not "
                       "a PEM file (a key with a password can't be used).") from None
    return context


def tls_stamp(cert, key):
    """What changes when the certificate files are replaced (modified time and size), or None when one is missing."""
    try:
        return tuple((stat.st_mtime_ns, stat.st_size) for stat in (os.stat(cert), os.stat(key)))
    except OSError:
        return None


def web_file(name):
    """One file from web/, as bytes. `__loader__` also works inside claritynet.pyz, where there is no folder."""
    return __loader__.get_data(str(WEB / name))


def read_web(name):
    return web_file(name).decode("utf-8")


@functools.lru_cache(maxsize=1)
def font_face():
    """Inter (SIL Open Font License, web/fonts/OFL.txt), Latin letters, weights 400 to 600, inside the
    page itself: no request to any other site, and saved reports look the same offline."""
    data = base64.b64encode(web_file("fonts/inter-latin.woff2")).decode("ascii")
    return ("@font-face{font-family:Inter;font-style:normal;font-weight:400 600;font-display:swap;"
            f"src:url(data:font/woff2;base64,{data}) format('woff2');"
            "unicode-range:U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,"
            "U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD}")


@functools.lru_cache(maxsize=1)
def release_notes():
    """The release notes of this version, in groups (Settings > About and updates > Release notes): web/release-notes.json,
    written by the release build (tools/version.py --notes). A source checkout has none ([]), and a file left from
    another version is not shown."""
    try:
        data = json.loads(web_file("release-notes.json"))
    except (OSError, ValueError):
        return []
    notes = data.get("notes") if isinstance(data, dict) and data.get("version") == __version__ else None
    if not isinstance(notes, list):
        return []
    return note_groups(data.get("sections"), [str(line)[:300] for line in notes[:40]])


def page_for(snapshot=None, nonce=None, base=""):
    """The dashboard as one self-contained page: web/index.html with the styles and scripts put inside.
    With a snapshot baked in it works as a standalone file, no server needed. Read fresh each time,
    so page edits show on reload. A saved report leaves out the update offers and how the program runs (LIVE_ONLY).
    `nonce`: the live page's script nonce (see security_headers). `base`: the path before every address the page asks
    for (Home Assistant's panel, Handler.ingress_path; BASE in signin.js). Only the live page opened straight links the
    home screen manifest."""
    page = (with_nonce(read_web("index.html"), nonce)
            .replace("<!--HOME-->", HOME_TAGS if snapshot is None and not base else "", 1)
            .replace("/*APP_CSS*/", "\n".join([font_face(), *map(read_web, CSS_FILES)]), 1)
            .replace("/*APP_JS*/", "\n".join(map(read_web, JS_FILES)).replace('/*BASE*/""', json.dumps(base), 1)
                         .replace("/*NOTES*/[]", json.dumps(release_notes()).replace("<", "\\u003c"), 1), 1))
    report = None if snapshot is None else {k: v for k, v in snapshot.items() if k not in LIVE_ONLY}
    baked = "null" if report is None else json.dumps(report).replace("<", "\\u003c")
    return page.replace("/*SNAPSHOT*/null", baked, 1)


@functools.lru_cache(maxsize=1)
def words():
    """The passphrase words (web/words.txt, the EFF short word list): one per line, under a # header."""
    return [line for line in read_web("words.txt").splitlines() if line and not line.startswith("#")]


def page_for_auth(kind, code=False, plain_http=False, nonce=None):
    """Server mode's own small page, before the dashboard: "setup" (choose the owner password; `code`: ask for the
    setup code) or "signin". `plain_http`: opened without HTTPS from another device (the page says "Not encrypted").
    It holds no device data, no snapshot and no app script. `nonce`: as for page_for."""
    state = {"kind": kind, "code": code, "plain": plain_http}
    script = "\n".join(map(read_web, AUTH_JS)).replace("/*AUTH*/null", json.dumps(state), 1)
    if kind == "setup":
        script = script.replace("/*WORDS*/[]", json.dumps(words()), 1)
    return (with_nonce(read_web("auth.html"), nonce)
            .replace("<!--HOME-->", HOME_TAGS, 1)                 # added to the home screen from here, it opens the dashboard
            .replace("/*AUTH_CSS*/", "\n".join([font_face(), *map(read_web, AUTH_CSS)]), 1)
            .replace("/*AUTH_JS*/", script, 1))


def valid_key(key):
    return isinstance(key, str) and 0 < len(key) <= 64


def plain_ip(text):
    """An address as it is compared and shown: no zone (%eth0), and an IPv4 address that came over IPv6
    (::ffff:192.168.1.5, when listening on ::) as IPv4. None when the text is no address."""
    try:
        ip = ipaddress.ip_address(str(text).split("%", 1)[0])
    except ValueError:
        return None
    return (ip.ipv4_mapped or ip) if ip.version == 6 else ip


def host_name(header):
    """The name or address in a Host header: lower case, without the port, brackets, zone or final dot."""
    host = (header or "").strip().lower()
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.rstrip(".")
    ip = plain_ip(host)
    return str(ip) if ip else host


class Handler(BaseHTTPRequestHandler):
    """The dashboard's API. The running Scanner is `server.scanner` (see DashboardServer)."""
    server_version = "claritynet"
    timeout = 30                                  # a connection that sends nothing for this long is closed
    cookies = ()                                  # Set-Cookie values for this answer (a list per request)
    nonce = None                                  # the script nonce of the page in this answer
    too_big = False                               # the request body was over MAX_BODY
    seen = None                                   # this request's (address, https, host): see client()
    who, rights = "owner", "owner"                # who made this request (security log) and what it may do: "owner",
                                                  # "viewer" (family view) or a token's "read" or "change"
    refusal = None                                # a token check that must wait (signed_in): answered 429
    base = ""                                     # Home Assistant's panel path (ingress_path), '' for every other request

    def log_message(self, *args):                 # keep the terminal for the device list
        pass

    def version_string(self):                     # "Server: claritynet", no Python version
        return self.server_version

    def send_error(self, code, message=None, explain=None):
        """Errors http.server finds itself (a broken request, a method it doesn't know): short JSON, same headers."""
        self.close_connection = True
        self.send_json(code, {"error": message or HTTPStatus(code).phrase})

    @property
    def scanner(self):
        return self.server.scanner

    def reply(self, status, body, kind="application/json", headers=()):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", kind if kind.startswith("image/") else f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_json(self, status, value):
        self.reply(status, json.dumps(value))

    def send_state(self):
        """The snapshot, with a tag of its content. When the page says it already has that state
        (X-ClarityNet-Have), answer 204 with no body: an idle dashboard then parses and redraws nothing.
        X-ClarityNet-Net names the network the page shows (another one than this computer is on)."""
        if self.scanner.updater:                  # someone is looking: automatic updates wait for a calm moment
            self.scanner.updater.viewed()
        data = json.dumps(self.state()).encode("utf-8")
        tag = hashlib.blake2b(data, digest_size=8).hexdigest()
        if self.headers.get("X-ClarityNet-Have") == tag:
            self.send_response(204)
            self.end_headers()
        else:
            self.reply(200, data, headers=[("X-ClarityNet-Tag", tag)])

    def state(self):
        """The snapshot for this request. Server mode adds "role"; a family session gets no alert channels, update
        offers or file paths (VIEWER_HIDDEN), and the owner also gets family view and two-step status."""
        shot = self.scanner.snapshot(self.shown())
        auth = self.server.auth
        if auth and self.rights == "viewer":
            shot = {key: value for key, value in shot.items() if key not in VIEWER_HIDDEN}
            shot["role"] = "viewer"
        elif auth and self.rights == "owner":
            shot.update(role="owner", **auth.status())
            if self.base:                         # Home Assistant's panel: no sign-in here, maybe no password yet
                shot.update(ingress=True, password=not auth.needed())
        return shot

    def shown(self):
        net = self.headers.get("X-ClarityNet-Net") or ""
        return net if valid_key(net) else ""

    def parse_request(self):
        """Before any route, on every path: the source address (server mode: home networks or --allow-from, this
        computer always; desktop mode: this computer only), then the Host header (host_ok). Refused: a short plain
        text answer (403 or 400), and the connection closes."""
        if not super().parse_request():
            return False
        self.cookies, self.nonce, self.seen, self.refusal = [], None, None, None   # this request's own (a connection can carry several)
        self.who, self.rights = "owner", "owner"
        self.base = self.ingress_path()
        if self.base:                             # Home Assistant checked who it is: from any name and address
            return True
        self.server.proxy_hint(self)
        allowed = self.server.allowed(self.client_ip())
        if allowed and self.host_ok():
            return True
        self.read_body()
        self.close_connection = True
        if allowed:
            self.reply(400, UNKNOWN_HOST + "\n", "text/plain")
        else:
            self.server.refused(self.client_ip())
            self.reply(403, NOT_ALLOWED + "\n", "text/plain")
        return False

    def ingress_path(self):
        """Home Assistant's panel (the add-on's ingress): the path before every address of the page (X-Ingress-Path),
        only on a request from the Supervisor's own address (DashboardServer.ingress); else ''. Home Assistant signed
        the person in (an administrator: the panel shows only to them), so such a request counts as the owner's."""
        path = self.headers.get("X-Ingress-Path") or ""
        if not path or self.server.ingress is None or plain_ip(self.client_address[0]) != self.server.ingress:
            return ""
        return path if INGRESS_PATH.fullmatch(path) else ""

    def host_ok(self):
        """The page was opened by a name this server knows (an exact list, so another website's name that points
        here, DNS rebinding, gets nothing): localhost, the server's names and --host-name names, or the very address
        the browser connected to."""
        host = host_name(self.client()[2])
        return host in self.server.names or host == str(plain_ip(self.connection.getsockname()[0]))

    def api_ok(self):
        """A data request carries the header the dashboard sends (which other websites cannot add) and comes from
        this page (same_origin)."""
        return self.headers.get("X-ClarityNet") == "1" and self.same_origin()

    def same_origin(self):
        """The page that sent this request, when the browser names it (Origin, else Referer), is this server, by the
        same name and port as the Host header. "null" (a sandboxed frame) is refused. With neither header (curl, the
        command line) the header and the session or key decide. In Home Assistant's panel the browser's name may come as
        Host or as X-Forwarded-Host (Home Assistant's own proxy)."""
        origin = self.headers.get("Origin")
        if origin is None:
            origin = self.headers.get("Referer")
        if origin is None:
            return True
        try:
            parts = urlsplit(origin)
        except ValueError:
            return False
        names = {self.client()[2], *((self.headers.get("Host") or "", self.last_value("X-Forwarded-Host")) if self.base else ())}
        return parts.scheme in ("http", "https") and parts.netloc.lower() in {name.lower() for name in names if name}

    def read_body(self):
        """Read the whole request body before any reply. Closing a connection that still holds unread
        data resets it, and the reset can destroy the reply before the browser reads it. A body over MAX_BODY (a
        backup to restore: BACKUP_MOST, that route only) is read and dropped (up to MAX_READ more), and the request
        gets 413."""
        try:
            size = max(0, int(self.headers.get("Content-Length") or 0))
        except ValueError:
            size = 0
        most = BACKUP_MOST if self.command == "POST" and self.path == "/api/restore" else MAX_BODY
        self.too_big = size > most
        self.raw_body = b"" if self.too_big else self.rfile.read(size)
        left = min(size, most + MAX_READ) if self.too_big else 0
        while left > 0:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                break
            left -= len(chunk)

    def body(self):
        """The request body as a JSON object; ValueError when it is missing or not an object."""
        try:
            data = json.loads(self.raw_body) if self.raw_body else None
        except RecursionError:                    # thousands of nested brackets
            raise ValueError from None
        if not isinstance(data, dict):
            raise ValueError
        return data

    def ip_of(self, key):
        """The current address of a device found in the last scan (or only missing from the last scans), or ''."""
        found = next((d["ip"] for d in self.scanner.devices if (d["mac"] or d["ip"]) == key), "")
        rec = {} if found or not valid_key(key) else self.scanner.store.get(key)
        return found or (rec.get("ip", "") if rec.get("missed") else "")

    def client(self):
        """(address, https, host) of the browser behind this request, for every check that needs one: source
        address, Host, Origin, throttle, logs and cookie. X-Forwarded-For, -Proto and -Host count only from a
        --trusted-proxy address: the address is then the right-most one in X-Forwarded-For that is not a trusted
        proxy (each proxy adds the one it got the request from), the scheme and name the last ones given. From
        anyone else they change nothing."""
        if self.seen is None:
            ip, https, host = plain_ip(self.client_address[0]), self.server.context is not None, self.headers.get("Host") or ""
            if self.server.proxied(ip):
                hops = [hop.strip() for hop in ",".join(self.headers.get_all("X-Forwarded-For") or ()).split(",") if hop.strip()]
                for hop in reversed(hops):
                    hop = plain_ip(hop)
                    if hop is None:               # unreadable: stop at the last trusted one
                        break
                    ip = hop
                    if not self.server.proxied(hop):
                        break
                proto, forwarded_host = (self.last_value("X-Forwarded-" + name) for name in ("Proto", "Host"))
                https = https or proto.lower() == "https"
                host = forwarded_host or host
            self.seen = (ip, https, host)
        return self.seen

    def last_value(self, name):
        """The last value of a header a proxy may send as a list ("a, b"), or ''."""
        values = ",".join(self.headers.get_all(name) or ()).split(",")
        return values[-1].strip()

    def forwarded(self):
        """The request carries a header that reverse proxies add."""
        return any(name in self.headers for name in FORWARDED)

    def client_ip(self):
        """Where the request comes from (see client())."""
        return self.client()[0]

    def loopback(self):
        """The connection comes from this computer itself (a program, a browser, or a reverse proxy on it)."""
        ip = plain_ip(self.client_address[0])
        return bool(ip) and ip.is_loopback

    def local(self):
        """A browser on this computer itself, straight: it needs no setup code. A reverse proxy on this computer also
        connects from here, so a --trusted-proxy address, proxy headers or another name than localhost don't count."""
        return (self.loopback() and not self.server.proxied(plain_ip(self.client_address[0])) and not self.forwarded()
                and host_name(self.headers.get("Host")) in LOCAL_NAMES)

    def from_command_line(self):
        """The request comes from the command line on this computer (`claritynet --quit`, a second start): a
        loopback address and the key the running copy wrote in running.json (only this user can read it)."""
        key = self.server.key
        given = (self.headers.get("X-ClarityNet-Key") or "").encode("utf-8")
        return bool(key) and self.loopback() and hmac.compare_digest(given, key.encode("utf-8"))

    def bearer(self):
        """The access token in an `Authorization: Bearer` header (server mode), or None."""
        kind, _, value = (self.headers.get("Authorization") or "").strip().partition(" ")
        return value.strip() if self.server.auth and kind.lower() == "bearer" else None

    def signed_in(self):
        """Server mode: an access token (then cookies are ignored), a valid session cookie, or the command line's key.
        Desktop mode needs none (127.0.0.1 only). Sets who (for the security log) and, for a token, its rights.
        A kept session's cookie is sent again now and then, so it lasts 30 days from the last use."""
        auth = self.server.auth
        if not auth:
            return True
        if self.base:
            self.who = "Home Assistant"
            return True
        if self.from_command_line():
            self.who = "command line"
            return True
        bearer = self.bearer()
        if bearer is not None:
            try:
                found = auth.token(bearer, str(self.client_ip()), self.device())
            except signin.Refused as problem:
                self.refusal = problem
                return False
            if found:
                self.who, self.rights = f"token {found['name']}", found["rights"]
            return bool(found)
        token = self.token()
        session = auth.check(token)
        if session and session["renew"]:
            self.send_cookie(token, session["max_age"])
        if session and session["role"] == "viewer":
            self.who, self.rights = "family", "viewer"
        return bool(session)

    def token(self):
        """This browser's session ID (the cookie value; the __Host- one under HTTPS), or ''."""
        return signin.cookie_value(self.headers.get("Cookie"), self.client()[1])

    def send_cookie(self, token, max_age=None):
        if not self.base:                         # never a cookie for Home Assistant's own site
            self.cookies.append(signin.cookie(token, max_age, self.client()[1]))

    def end_headers(self):
        trusted = not hasattr(self, "headers") or self.client()[1] or host_name(self.client()[2]) in LOCAL_NAMES
        for name, value in security_headers(self.nonce, trusted, bool(self.base)):
            self.send_header(name, value)
        for value in self.cookies:
            self.send_header("Set-Cookie", value)
        super().end_headers()

    def not_signed_in(self):
        """401 for an API call without a session or with a wrong token; 429 while a wrong token's address waits."""
        if self.refusal:
            wait = self.refusal.wait
            self.reply(429, json.dumps({"error": str(self.refusal), "wait": wait}), headers=[("Retry-After", str(wait))])
        elif self.bearer() is not None:
            self.send_json(401, {"error": "That access token is not right, or it was removed or ended."})
        else:
            self.send_json(401, {"error": "Set up first." if self.server.auth.needed() else "Sign in first."})

    def auth_page(self):
        """The page for a browser without a session: setup while no password is set (the code field only for
        browsers on other devices, and through a proxy), else sign-in. "Not encrypted" shows for plain HTTP from
        another device."""
        setup = self.server.auth.needed()
        ip, https, _ = self.client()
        plain_http = not https and not (ip and ip.is_loopback)
        self.send_page(functools.partial(page_for_auth, "setup" if setup else "signin", setup and not self.local(), plain_http))

    def send_page(self, make):
        """An HTML page made by `make(nonce=...)`, with a new script nonce each time (the same one goes in the CSP)."""
        self.nonce = secrets.token_urlsafe(16)
        self.reply(200, make(nonce=self.nonce), "text/html")

    def health(self):
        """/healthz for Docker and monitors: 200 {"ok": true}, or 503 with a short reason, and a newer version when
        there is one ("update", and "update_level": "critical" for a security fix). It says only whether ClarityNet
        works, nothing about the devices, so it needs no sign-in."""
        ok, why = self.scanner.health()
        latest = self.scanner.updater.latest() if self.scanner.updater else None
        update = {"update": latest["version"], **({"update_level": "critical"} if latest["level"] == "critical" else {})} if latest else {}
        self.send_json(200 if ok else 503, {"ok": True, **update} if ok else {"ok": False, "why": why, **update})

    def metrics(self):
        """/metrics for Prometheus (metrics.render): server mode with Settings > Integrations > Prometheus metrics on
        (else 404), and an access token (read only is enough); never a session cookie."""
        if not self.server.auth or not self.scanner.store.settings["metrics"]:
            self.send_json(404, {"error": "Not found"})
        elif self.bearer() is None:
            self.reply(401, json.dumps({"error": "Send an access token: Authorization: Bearer cn_..."}),
                       headers=[("WWW-Authenticate", "Bearer")])
        elif not self.signed_in():
            self.not_signed_in()
        else:
            self.reply(200, metrics.render(self.scanner.snapshot(), self.scanner.counters()), "text/plain; version=0.0.4")

    def do_HEAD(self):
        if self.path.split("?", 1)[0] == "/healthz":
            self.health()
        else:
            self.send_json(404, {"error": "Not found"})

    def do_OPTIONS(self):
        """No cross-site requests (CORS) of any kind: no Access-Control headers, ever."""
        self.read_body()
        self.reply(405, json.dumps({"error": "Not allowed"}), headers=[("Allow", "GET, HEAD, POST")])

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        v1 = path in V1
        api = v1 or self.path in ("/api/state", "/api/export", "/api/backup")
        if path == "/healthz":
            self.health()
        elif path == "/manifest.webmanifest":
            self.reply(200, MANIFEST, "application/manifest+json")
        elif path in ICONS:
            self.reply(200, web_file(path[1:]), "image/png")
        elif path == "/metrics":
            self.metrics()
        elif not (self.path in PAGES or api and (self.api_ok() or v1 and self.bearer() is not None)):
            self.send_json(404, {"error": "Not found"})
        elif not self.signed_in():
            if api:
                self.not_signed_in()
            else:
                self.auth_page()
        elif self.rights in signin.TOKEN_RIGHTS and not v1:   # a token reads the v1 API only, never the page or its private state
            self.send_json(403, {"error": "Access tokens can read /api/v1 only."})
        elif self.rights == "viewer" and self.path == "/api/backup":
            self.send_json(403, {"error": VIEWING_ONLY})
        elif v1:
            try:
                self.send_json(200, self.V1_GET[path](self))
            except ValueError as problem:
                self.send_json(400, {"error": str(problem)})
        elif self.path in PAGES:
            self.send_page(functools.partial(page_for, base=self.base))
        elif self.path == "/api/state":
            self.send_state()
        elif self.path == "/api/backup":         # Settings > Data and backup > Download backup (the owner only: tokens stop above)
            self.note("backup")
            self.reply(200, self.scanner.store.export(), headers=[
                ("Content-Disposition", f'attachment; filename="claritynet-backup-{time.strftime("%Y-%m-%d")}.json"')])
        else:                                     # same file as --save
            shot = self.scanner.snapshot(self.shown())
            if self.rights == "viewer":
                shot = {key: value for key, value in shot.items() if key not in VIEWER_HIDDEN}
            self.reply(200, page_for(shot), "text/html")

    def do_POST(self):
        """Run the action for the path. It returns the answer, or None to answer with the new state.
        ValueError means a bad request (400; alerts.Invalid also names the field and says what is wrong); ScanError
        and OSError carry a message for the person (500)."""
        self.read_body()
        if not (self.api_ok() or self.bearer() is not None):   # a token is never sent by a browser on its own
            self.send_json(403, {"error": "Not allowed"})
            return
        if self.too_big:
            self.send_json(413, {"error": "That file is too big. A backup is at most 5 MB." if self.path == "/api/restore"
                                 else "That request is too big."})
            return
        if self.path in OWNER and not self.server.auth:         # desktop mode has no sign-in
            self.send_json(404, {"error": "Not found"})
            return
        if self.path not in OPEN and not self.signed_in():
            self.not_signed_in()
            return
        if self.rights == "read" or self.rights == "change" and self.path in NO_TOKEN:
            self.send_json(403, {"error": "This access token can't do that." if self.rights == "change" else "This access token can only read."})
            return
        if self.rights == "viewer" and self.path not in VIEWER_OK:     # family view: look, ping, nothing else
            self.send_json(403, {"error": VIEWING_ONLY})
            return
        if self.path == "/api/quit":
            started = self.scanner.switch.by if self.scanner.switch else ""   # a server: its command line, or the
            if self.scanner.server and not (self.from_command_line() or started == "task" and self.rights == "owner"):
                self.send_json(403, {"error": "Not on a server."})          # owner's Stop on the task's server (a confirm)
                return
            if self.scanner.switch and self.scanner.switch.busy():
                sign_in_start_off(startup_file())     # the new server at boot asked: it replaces the sign-in start
                if SYSTEM == "Windows":           # and its icon shows now, in this desktop (the server has none)
                    set_tray(self.scanner.store.settings["tray"])
                    if self.scanner.store.settings["tray"]:
                        start_tray()
            self.send_json(200, {"ok": True})     # after the steps above, so the one who asked finds them done
            if not self.scanner.server:           # a server writes its own last line (cli.main)
                print("\n  Stopped from the dashboard.\n")
            elif not self.from_command_line():
                log("INFO", "Stopped by the owner from the dashboard. It starts again when Windows restarts.")
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        if self.path not in self.POST:
            self.send_json(404, {"error": "Not found"})
            return
        action, unreadable = self.POST[self.path]
        try:
            answer = action(self)
        except Invalid as problem:
            self.send_json(400, {"error": str(problem), "field": problem.field})
        except ValueError:
            self.send_json(400, {"error": unreadable})
        except Forbidden as problem:
            self.send_json(403, {"error": str(problem)})
        except signin.Refused as problem:
            wait = {"wait": problem.wait} if problem.wait else {}
            self.reply(problem.status, json.dumps({"error": str(problem), "field": problem.field, **wait}),
                       headers=[("Retry-After", str(problem.wait))] if problem.wait else ())
        except (ScanError, OSError) as problem:
            self.send_json(500, {"error": str(problem)})
        else:
            if self.path in PRESENCE:
                self.scanner.share()
            if answer is None:
                self.send_state()
            else:
                self.send_json(202 if isinstance(answer, Accepted) else 200, answer)
            if self.server.after_change:          # the tray icon shows the new counts (Windows)
                self.server.after_change()

    # ---- POST actions (listed in POST below) ----

    def scan_now(self):
        self.scanner.start()

    def settings(self):
        data, store = self.body(), self.scanner.store
        was = dict(store.settings)
        if self.scanner.server and data.get("every") == 0:   # a server always scans
            raise ValueError
        store.configure(data)
        self.scanner.wake.set()                   # quiet hours or the daily summary may be due now
        if self.scanner.server:                   # names only: a value may one day be a secret
            log("INFO", f"Settings changed by owner: {', '.join(sorted(k for k in data if k in was)) or 'nothing'}")
        if data.get("notify") and not was["notify"] and not self.scanner.demo and not self.scanner.server:
            desktop_notify("Alerts are on", "You will get a notice here when a new device joins, or a watched device joins or leaves.")
        if store.settings["internet"] and store.settings["internet"] != was["internet"]:
            self.scanner.start()                  # the internet check was turned on: measure it now
        if "updates" in data and self.scanner.updater:
            self.scanner.updater.wake()           # automatic updates turned on or off: look again now
        if "tray" in data:
            self.scanner.tray_changed()           # the icon of a server at boot hears it at once
            if self.scanner.switch:
                self.scanner.switch.tray(store.settings["tray"])     # the sign-in entry of the icon

    def clear(self):
        data = self.body()
        key = data.get("key")
        if key is not None and not valid_key(key):
            raise ValueError
        self.scanner.store.clear(data.get("what"), key)
        if data.get("what") == "all" and self.scanner.alerts:
            self.scanner.alerts.forget()          # held alerts (alerts.json) are device data too

    def restore(self):
        """Settings > Data and backup > Restore from backup: {"file": {...}, "mode": "preview" | "add" | "replace", "settings": bool}.
        A preview answers {"preview": counts} and changes nothing; a refused file says why (alerts.Invalid). The owner
        only (NO_TOKEN)."""
        data, store = self.body(), self.scanner.store
        mode = data.get("mode")
        counts = store.restore(data.get("file"), mode, data.get("settings") is True, self.scanner.server)
        if mode == "preview":
            return {"preview": counts}
        if mode == "replace" and self.scanner.alerts:
            self.scanner.alerts.forget()          # held alerts name devices that may be gone now
        self.note("restore", mode)
        if self.scanner.server:
            log("INFO", f"Backup restored ({'replaced everything' if mode == 'replace' else 'added'}): {counts['devices']} devices")
        self.scanner.wake.set()                   # restored settings: quiet hours or the summary may be due
        self.scanner.start()                      # the list from the backup, with what is here now

    def desktop_only(self):
        """Actions on this computer's own screen or sign-in make no sense from another device."""
        if self.scanner.server:
            raise Forbidden("Not on a server.")

    def startup(self):
        self.desktop_only()
        if self.scanner.demo:
            raise ScanError("Not in the demo.")
        set_startup(bool(self.body().get("on")), self.server.asked_port)

    def service(self):
        """Settings > General > Server mode on Windows: {"on": true | false}. The desktop app: only its own page, never
        a token, and the browser must name this page (Origin; curl and other programs on this computer get 403). The
        body gives only on or off: the command, port, folder and account come from this program (ServerSwitch). The
        Windows approval prompt is the real consent. Answers 202 {port} at once; S.boot shows how it goes.
        A server the Windows task started: {"on": false} from the owner (never a family session or a token) or its
        icon (the command line's key) turns server mode off there (ServerSwitch.turn_off_here), then it stops."""
        if self.scanner.server:
            switch = self.scanner.switch
            if self.body().get("on") is not False or not switch:
                raise ValueError
            switch.turn_off_here()
            log("INFO", f"Server mode turned off by {self.who}. ClarityNet stops now and no longer starts with the computer.")
            threading.Timer(0.5, self.server.shutdown).start()     # after this answer is sent; cli.main saves
            return {"off": True}
        if not self.headers.get("Origin"):
            raise Forbidden("Not allowed")
        on = self.body().get("on")
        if not isinstance(on, bool) or not self.scanner.switch:
            raise ValueError
        self.scanner.switch.start(on)
        return Accepted(port=self.server.asked_port)

    def tray(self):
        """The notification area icon of a Windows server at boot (ClarityNet --tray, tray.Companion): the counts for its
        tooltip (scanner.counts), when the server started, whether the icon is on, and "rev". {"after": rev, "wait": s}
        answers when that changes, or after `wait` seconds (Scanner.tray_state). Its key only: no browser asks."""
        if not self.from_command_line():
            raise Forbidden("Not allowed")
        data = self.body()
        after, wait = data.get("after"), data.get("wait", 0)
        if (after is not None and type(after) is not int) or type(wait) not in (int, float) or not 0 <= wait:   # NaN too
            raise ValueError
        return self.scanner.tray_state(after, wait)

    def open_on(self):
        self.desktop_only()
        data = self.body()
        ip = self.ip_of(data.get("key"))
        if not ip or self.scanner.demo:
            raise ValueError
        open_on_computer(ip, data.get("what"))
        return {"ok": True}

    def ping(self):
        key = self.body().get("key")
        ip, cidr = self.ip_of(key), self.scanner.network.get("cidr")
        if not ip or not cidr or ipaddress.ip_address(ip) not in ipaddress.ip_network(cidr):
            raise ValueError
        if self.scanner.demo:                     # made-up answers: the demo addresses may exist on a real network
            time.sleep(1.2)
            results = [{"ms": round(random.uniform(2, 30), 1), "how": "ping"} for _ in range(3)]
        else:
            results = probe(ip)
        return {"key": key, "ip": ip, "results": results}

    def makers(self):
        download_vendors()

    def find(self):
        self.scanner.find(bool(self.body().get("on")))

    def change(self):
        """Changes made in the dashboard: rename, retype, mark known, forget, wake."""
        action, data, store = self.path.rsplit("/", 1)[1], self.body(), self.scanner.store
        keys = data.get("keys") if action == "known" else [data.get("key")]
        if not isinstance(keys, list) or not keys or not all(map(valid_key, keys)):
            raise ValueError
        if action == "device":
            store.update(keys[0], {k: data[k] for k in (*CLEAN, "seen") if k in data})
        elif action == "known":
            for key in keys:
                store.update(key, {"known": True})
        elif action == "forget":
            store.forget(keys[0])
        else:
            mac = store.get(keys[0]).get("mac") or keys[0]
            if not MAC.fullmatch(mac):
                raise ValueError
            cidr = self.scanner.network.get("cidr")
            wake(mac, str(ipaddress.ip_network(cidr).broadcast_address) if cidr else "")

    def network(self):
        """Rename a network, choose its alerts, port checks or limited data, or forget it:
        {"id", "name" | "alerts" | "ports" | "limited" | "forget"}; or the same for several: {"ids": [...], ...}."""
        data = self.body()
        ids = data.get("ids") if "ids" in data else [data.get("id")]
        if not isinstance(ids, list) or not all(map(valid_key, ids)):
            raise ValueError
        self.scanner.store.set_networks(ids, {k: data[k] for k in ("name", "alerts", "ports", "limited", "forget") if k in data})
        if "limited" in data and self.scanner.updater:
            self.scanner.updater.wake()
        if data.get("ports"):
            self.scanner.plan_checks()            # turned on here: check this network's devices now, slowly

    def services(self):
        """Check what one device offers, now (slowly, in the background): {"key", "deep"?: true for about 100 ports}."""
        data = self.body()
        key, deep = data.get("key"), data.get("deep", False)
        if not valid_key(key) or not isinstance(deep, bool):
            raise ValueError
        self.scanner.check_services([key], deep)

    def password_in(self, data):
        password = data.get("password")
        if not isinstance(password, str) or not password:
            raise ValueError
        return password

    def owner_setup(self):
        """The setup page: {"code" (not needed from the server itself), "password"}. Signs this browser in."""
        data = self.body()
        code = data.get("code", "")
        if not isinstance(code, str):
            raise ValueError
        token = self.server.auth.setup(self.password_in(data), code, str(self.client_ip()), self.local(), self.device())
        self.send_cookie(token, signin.KEEP_IDLE)
        return {"ok": True}

    def device(self):
        return signin.device_name(self.headers.get("User-Agent"))

    def note(self, event, what=""):
        """A line in the security log (server mode), by whoever made this request, from its address and device."""
        if self.server.auth:
            self.server.auth.security.add(event, self.who, str(self.client_ip()), self.device(), what)

    def sign_in(self):
        """{"password", "keep"}: a new session (a new ID every time; the one this browser had ends), or with two-step
        sign-in on {"need": "code", "pending"}: no session until /api/login/code gets the code."""
        data, auth = self.body(), self.server.auth
        keep, address, device = data.get("keep", True) is not False, str(self.client_ip()), self.device()
        known = auth.security.known(device, address)
        what, value = auth.login(self.password_in(data), keep, address, device)
        if what == "code":
            return {"need": "code", "pending": value}
        return self.signed_in_now(value, keep, known)

    def sign_in_code(self):
        """{"pending", "code"} or {"pending", "recovery"}: the second step of signing in (two-step verification)."""
        data, auth = self.body(), self.server.auth
        pending, code, recovery = data.get("pending"), data.get("code", ""), data.get("recovery", "")
        if not (isinstance(pending, str) and isinstance(code, str) and isinstance(recovery, str) and (code or recovery)):
            raise ValueError
        address, device = str(self.client_ip()), self.device()
        known = auth.security.known(device, address)
        token, keep = auth.login_code(pending, code, recovery, address, device)
        return self.signed_in_now(token, keep, known)

    def signed_in_now(self, token, keep, known):
        """A sign-in passed: the session this browser had ends and the new cookie goes out. A device and address that
        never signed in before (`known`: in the security log's 90 days) may send an alert."""
        self.server.auth.sessions.end(self.token())
        self.send_cookie(token, signin.KEEP_IDLE if keep else None)
        alerts, address, device, base = self.scanner.alerts, str(self.client_ip()), self.device(), self.scanner.link_base()
        if not known and alerts and self.scanner.store.rule("signin", self.scanner.server):
            alerts.send([{"event": "signin", "time": time.time(), "device": None, "signin": {"device": device, "address": address},
                          "link": sessions_link(base), "rule": "signin", "level": "normal"}], base)
        return {"ok": True}

    def sign_out(self):
        """This browser only: its session ends and its cookie is deleted."""
        auth = self.server.auth
        session = auth.check(self.token())
        if session:
            self.who = "family" if session["role"] == "viewer" else "owner"
            self.note("signout")
            auth.sessions.end(self.token())
        self.send_cookie("", 0)
        return {"ok": True}

    def change_password(self):
        """Settings > Security: {"current", "new"}. Every other device is signed out; this one gets a new session. In
        Home Assistant's panel (no session there) with no password yet: {"new"} sets the one the port asks for."""
        data, auth = self.body(), self.server.auth
        current, new = data.get("current"), data.get("new")
        if not (isinstance(new, str) and new):
            raise ValueError
        if self.base and auth.needed():
            auth.set(new)
            self.note("setup")
            log("INFO", "Owner password set in Home Assistant.")
            return {"ok": True}
        if not (isinstance(current, str) and current):
            raise ValueError
        token, keep = auth.change(current, new, self.token(), str(self.client_ip()), self.device())
        if self.base:                             # no cookie for Home Assistant's site: that new session is not needed
            auth.sessions.end(token)
        self.send_cookie(token, signin.KEEP_IDLE if keep else None)
        return {"ok": True}

    def passphrase(self):
        """Four random words for a new password (the page has no word list of its own)."""
        return {"passphrase": "-".join(secrets.choice(words()) for _ in range(4))}

    def sessions(self):
        """Settings > Security: where the owner is signed in (public ids only, never a session ID)."""
        return {"sessions": self.server.auth.sessions.public(self.token())}

    def end_sessions(self):
        """{"id"}: sign out that session; {"others": true}: every one but this. Ending its own, this browser's
        cookie goes too (the page then shows the sign-in card). Returns the sessions left."""
        data, sessions = self.body(), self.server.auth.sessions
        if data.get("others") is True:
            sessions.end_others(self.token())
            self.note("others")
        elif valid_key(data.get("id")):
            ended = sessions.end_id(data["id"])
            if ended:
                self.note("ended", ended)
        else:
            raise ValueError
        left = sessions.public(self.token())
        if not any(row["current"] for row in left):
            self.send_cookie("", 0)
        return {"sessions": left}

    def channels(self):
        """Alert channels: {"action": "add" | "edit" | "remove" | "test" | "link", ...} (alerts.Alerts.act)."""
        if not self.scanner.alerts:
            raise ValueError
        return self.scanner.alerts.act(self.body(), self.scanner.link_base(), told=self.channel_told)

    def channel_told(self, what, config):
        """An alert channel was added, changed or removed: a line in the security log, named as the page shows it."""
        self.note(f"channel_{what}", config.get("name") or label(config))

    def integrations(self):
        """Settings > Integrations > Home Assistant (MQTT): {"action": "save" | "test", "mqtt": {...}} (mqtt.Mqtt.act).
        A save is a line in the security log."""
        mqtt, data = self.scanner.mqtt, self.body()
        if not mqtt:
            raise ValueError
        answer = mqtt.act(data)
        if data.get("action") == "save":
            self.note("mqtt", "on" if mqtt.config()["on"] else "off")
        return answer

    def alert_action(self):
        """An "It's mine" button on a phone alert (ntfy): {"code"}, with no session: the one-time code is the right to
        mark that one device known, once, for a day (auth.ActionCodes). 410 when it was used, is too old, or its device
        was forgotten; an unknown code counts as a wrong try (429 while this address waits)."""
        code, auth, alerts, store = self.body().get("code"), self.server.auth, self.scanner.alerts, self.scanner.store
        if not isinstance(code, str) or not code or not alerts:
            raise ValueError
        address, device = str(self.client_ip()), self.device()
        auth.throttle.gate(address, "code")
        try:
            key, _ = alerts.use_code(code)        # "known" is the only action
        except signin.Refused as problem:
            if str(problem) == signin.TOO_OLD:
                auth.failed(address, device, "action_failed")
            raise
        with store.lock:                          # forgotten meanwhile? (one lock for the look and the change)
            if key not in store.devices:
                raise signin.Refused(410, "That device is gone.")
            store.update(key, {"known": True})
        self.who = ""
        self.note("alert_known", self.scanner.alert_device(key)["name"])
        return {"ok": True}

    def security_log(self):
        """Settings > Security > Activity: {"before"?: time} -> 20 entries older than that, newest first."""
        before = self.body().get("before")
        if before is not None and (type(before) not in (int, float) or (type(before) is float and math.isnan(before))):
            raise ValueError
        entries, more = self.server.auth.security.page(before)
        return {"entries": entries, "more": more}

    def owner_again(self, data):
        """A change that lets someone in (a new access token, a family password, two-step on) needs the owner password
        again, {"current"} (ASVS 7.5.1), so a browser left signed in can't hand out a way back in. Home Assistant's
        panel with no password yet has none to ask (Home Assistant signed the owner in)."""
        auth = self.server.auth
        if self.base and auth.needed():
            return
        current = data.get("current")
        if not (isinstance(current, str) and current):
            raise signin.Refused(400, "Type your password.", "current")
        auth.confirm(current, str(self.client_ip()), self.device())

    def family_view(self):
        """Settings > Family view: {"password", "current"} turns it on (or sets a new family password),
        {"off": true} turns it off. Either way every family device is signed out."""
        data = self.body()
        password = None if data.get("off") is True else self.password_in(data)
        if password is not None:
            self.owner_again(data)
        self.server.auth.set_viewer(password, str(self.client_ip()), self.device())

    def two_step(self):
        """Settings > Security > Two-step verification: {"action": "begin", "current"} -> the secret and its otpauth://
        address (the page draws the QR code); {"action": "confirm", "code"} -> the recovery codes, shown once;
        {"action": "off", "password"}."""
        data, auth = self.body(), self.server.auth
        action, address, device = data.get("action"), str(self.client_ip()), self.device()
        if action == "begin":
            self.owner_again(data)
            secret = auth.two_step_begin()
            return {"secret": secret, "uri": signin.otp_uri(secret, socket.gethostname().split(".")[0])}
        if action == "confirm" and isinstance(data.get("code"), str):
            return {"recovery": auth.two_step_confirm(data["code"], address, device)}
        if action != "off":
            raise ValueError
        auth.two_step_off(self.password_in(data), address, device)

    def tokens(self):
        """Settings > Integrations > Access tokens: the list (never a token or its hash)."""
        return {"tokens": self.server.auth.tokens.public()}

    def new_token(self):
        """{"name", "rights": "read" | "change", "days": 30 | 90 | 365 | 0, "current"} -> the token, shown this one time."""
        data, tokens = self.body(), self.server.auth.tokens
        self.owner_again(data)
        token, made = tokens.make(data.get("name"), data.get("rights"), data.get("days"))
        self.note("token_new", made["name"])
        return {"token": token, "id": made["id"], "tokens": tokens.public()}

    def remove_token(self):
        """{"id"}: the program that used it gets 401 from now on."""
        tokens = self.server.auth.tokens
        self.note("token_removed", tokens.remove(self.body().get("id")))
        return {"tokens": tokens.public()}

    # ---- the v1 read API (docs/api.md): field names are a promise, pinned by a test ----

    def v1_devices(self):
        """The devices of the network scanned now, the ones that left included."""
        return {"devices": [{"key": d["key"], "name": d["name"], "kind": d["kind"], "ip": d["ip"], "mac": d["mac"],
                             "maker": d["vendor"], "online": not (d["away"] or d["missing"]), "last_seen": d["last_seen"],
                             "known": d["known"], "watched": d["watch"], "important": d["important"]} for d in self.scanner.snapshot()["devices"]]}

    def v1_events(self):
        """?since=<unix time>: devices that joined, came back or left after it, oldest first."""
        try:
            since = float(parse_qs(urlsplit(self.path).query)["since"][-1])
        except (KeyError, ValueError):
            raise ValueError("Add ?since= and a time in seconds since 1970, like ?since=1767225600.") from None
        if math.isnan(since):
            raise ValueError("Add ?since= and a time in seconds since 1970, like ?since=1767225600.")
        return {"events": [{"time": e["t"], "key": e["key"], "name": e["name"], "event": e["what"]}
                           for e in reversed(self.scanner.store.recent()) if e["t"] > since]}

    V1_GET = {"/api/v1/devices": v1_devices, "/api/v1/events": v1_events}

    UNREADABLE = "That request could not be read."
    def update(self):
        """Updates: {"action": "check" | "download" | "install" | "cancel" | "later" (with "for") | "seen"}."""
        if not self.scanner.updater:
            raise ValueError
        self.scanner.updater.act(self.body())

    POST = {    # path -> (action, message for a bad request)
        "/api/scan": (scan_now, UNREADABLE),
        "/api/settings": (settings, "That setting could not be read."),
        "/api/clear": (clear, "That could not be cleared."),
        "/api/restore": (restore, "That file could not be read."),
        "/api/startup": (startup, "That setting could not be read."),
        "/api/service": (service, "Server mode is changing already."),
        "/api/tray": (tray, UNREADABLE),
        "/api/open": (open_on, "That can't be opened here."),
        "/api/ping": (ping, "That device is not on the network right now."),
        "/api/makers": (makers, UNREADABLE),
        "/api/find": (find, UNREADABLE),
        "/api/device": (change, UNREADABLE),
        "/api/forget": (change, UNREADABLE),
        "/api/known": (change, UNREADABLE),
        "/api/wake": (change, UNREADABLE),
        "/api/network": (network, UNREADABLE),
        "/api/services": (services, "That device is not here right now."),
        "/api/update": (update, UNREADABLE),
        "/api/channels": (channels, "That alert channel could not be read."),
        "/api/integrations": (integrations, "That could not be read."),
        "/api/setup": (owner_setup, UNREADABLE),
        "/api/login": (sign_in, "Type your password."),
        "/api/login/code": (sign_in_code, "Type the code from your app."),
        "/api/logout": (sign_out, UNREADABLE),
        "/api/password": (change_password, "Type your current password and a new one."),
        "/api/passphrase": (passphrase, UNREADABLE),
        "/api/sessions": (sessions, UNREADABLE),
        "/api/sessions/end": (end_sessions, UNREADABLE),
        "/api/security-log": (security_log, UNREADABLE),
        "/api/alert-action": (alert_action, UNREADABLE),
        "/api/tokens": (tokens, UNREADABLE),
        "/api/tokens/new": (new_token, "Choose a name, what it may do and when it ends."),
        "/api/tokens/remove": (remove_token, "That token is gone already."),
        "/api/viewer": (family_view, "Type a password for your family."),
        "/api/two-step": (two_step, "Type the 6-digit code from your app."),
    }


def port_answers(port):
    """True when a program already accepts connections on this port of this computer."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


class DashboardServer(ThreadingHTTPServer):
    """The dashboard's web server. `scanner` is the running Scanner; `asked_port` is the port the person chose
    (--port), even when another program had it; `key` the secret the command line on this computer sends
    (running.json); `auth` the owner password and sessions (server mode), or None (desktop mode: no sign-in).
    `listen`: the address to listen on; anything but this computer's own needs `auth` (never on the network
    without sign-in). `allow`: the networks it answers (None: home networks in server mode, else this computer
    only; this computer always); `names`: more names it may be opened by (--host-name). `tls`: (certificate, key)
    files for HTTPS (--tls-cert, --tls-key; TlsError when they can't be used); `proxies`: networks of reverse proxies
    whose X-Forwarded-* headers count (--trusted-proxy). `ingress`: the Home Assistant Supervisor's address (the add-on),
    whose panel requests count as the owner's (Handler.ingress_path), or None.
    Raises OSError when another program has the port. Binding alone can't tell: Windows (and macOS
    with SO_REUSEADDR) let 127.0.0.1:port bind next to a program listening on 0.0.0.0:port, and
    would then take its traffic. So first knock on the port; on Windows also hold it exclusively,
    so no other program can bind next to the dashboard either."""

    MOST_OPEN, SLOT_WAIT = 64, 5                  # connections at once (a thread each); one more waits this long
    request_queue_size = 16                       # connections the system holds while all slots are taken

    def __init__(self, port, scanner, asked_port=None, key="", auth=None, listen="127.0.0.1", allow=None, names=(), tls=None, proxies=(),
                 ingress=None):
        where = ipaddress.ip_address(listen)
        if not (where.is_loopback or auth):
            raise ValueError("ClarityNet never listens on the network without sign-in.")
        self.tls, self.proxies, self.hinted = tls, tuple(proxies), False
        self.ingress = plain_ip(ingress) if ingress and auth else None      # never without sign-in on the port
        self.context = tls_context(*tls) if tls else None
        self.tls_lock, self.tls_seen, self.tls_looked = threading.Lock(), tls_stamp(*tls) if tls else None, time.monotonic()
        self.scanner, self.asked_port, self.key, self.auth = scanner, asked_port or port, key, auth
        self.listen, self.host_names = listen, tuple(names)
        self.allow = HOME if allow is None and scanner.server else tuple(allow or ())
        me = socket.gethostname().lower()
        self.names = LOCAL_NAMES | (frozenset((me, me.split(".")[0], me.split(".")[0] + ".local", *names)) if scanner.server else frozenset())
        self.after_change = None                  # called after each change (cli: the tray icon's counts)
        self.slots = threading.BoundedSemaphore(self.MOST_OPEN)
        self.refused_at, self.refused_lock = OrderedDict(), threading.Lock()    # address -> when it was last logged
        self.address_family = socket.AF_INET6 if where.version == 6 else socket.AF_INET
        super().__init__((listen, port), Handler)

    def proxied(self, ip):
        """True when this socket address is a --trusted-proxy one."""
        return bool(ip) and any(ip in net for net in self.proxies)

    def proxy_hint(self, handler):
        """A reverse proxy on this computer that ClarityNet doesn't trust yet makes every device look like this
        computer: say once how to fix it."""
        if not self.hinted and self.auth and handler.loopback() and handler.forwarded() and not self.proxied(plain_ip(handler.client_address[0])):
            self.hinted = True
            log("WARN", "A reverse proxy on this computer sends requests here. Start ClarityNet with --trusted-proxy 127.0.0.1 "
                        "so it sees each device's own address.")

    def tls_now(self):
        """The TLS settings for a new connection: replaced certificate files are looked for at most every
        TLS_LOOK_EVERY seconds first."""
        now = time.monotonic()
        if now - self.tls_looked >= TLS_LOOK_EVERY:
            self.tls_looked = now
            self.reload_tls()
        return self.context

    def reload_tls(self, force=False):
        """Load the certificate files again when they changed (or always: `force`, SIGHUP). Files that can't be
        used (a renewal half done: a new certificate, the old key) keep the certificate from before, with one
        warning for each change of the files."""
        with self.tls_lock:
            stamp = tls_stamp(*self.tls)
            if stamp == self.tls_seen and not force:
                return
            self.tls_seen = stamp
            try:
                self.context = tls_context(*self.tls)
            except TlsError as problem:
                log("WARN", f"New certificate not used: {problem} The one from before is still used.")
                return
        log("INFO", "Certificate loaded again.")

    def get_request(self):
        """A new connection; under HTTPS wrapped in TLS. The handshake runs later in the connection's own thread
        (finish_request), so a slow client can't hold up the others."""
        request, address = super().get_request()
        if self.context is not None:
            request = self.tls_now().wrap_socket(request, server_side=True, do_handshake_on_connect=False)
        return request, address

    def finish_request(self, request, client_address):
        """In the connection's thread: the TLS handshake first. Plain HTTP on an HTTPS port, TLS 1.0 or 1.1, and
        clients that go quiet (30 s) are closed here."""
        if self.context is not None:
            request.settimeout(Handler.timeout)
            try:
                request.do_handshake()
            except OSError:                       # ssl.SSLError and timeouts are OSErrors
                return
        super().finish_request(request, client_address)

    def allowed(self, ip):
        """True when this source may be answered: this computer, or one of the allowed networks."""
        return bool(ip) and (ip.is_loopback or any(ip in net for net in self.allow))

    def refused(self, ip):
        """Log a refused source, at most once an hour for each address."""
        now = time.monotonic()
        with self.refused_lock:
            last = self.refused_at.pop(ip, None)
            self.refused_at[ip] = now if last is None or now - last >= REFUSED_LOG_EVERY else last
            while len(self.refused_at) > MOST_REFUSED:
                self.refused_at.popitem(last=False)
            if self.refused_at[ip] != now:
                return
        log("WARN", f"Refused {ip}: not on your home network. Start ClarityNet with --allow-from to allow it.")

    def urls(self):
        """Where to open the dashboard: the --host-name names, then (listening on every address) each private IPv4
        address of this computer and its name.local, else the one address it listens on. Looks the addresses up
        each time (they change with DHCP), so call it now and then, not per request."""
        where, port = ipaddress.ip_address(self.listen), self.server_address[1]
        hosts = list(self.host_names)
        if where.is_unspecified:
            hosts += local_addresses()
            hosts.append(socket.gethostname().lower().split(".")[0] + ".local")
        else:
            hosts.append(str(where))
        scheme = "https" if self.tls else "http"
        return [f"{scheme}://[{host}]:{port}" if ":" in host else f"{scheme}://{host}:{port}" for host in dict.fromkeys(hosts)]

    def process_request(self, request, client_address):
        """A thread for this connection when a slot is free (within SLOT_WAIT); else it is closed. Slow or broken
        clients can't take every thread, and the slots free up as their 30 s timeouts end."""
        if self.slots.acquire(timeout=self.SLOT_WAIT):
            super().process_request(request, client_address)
        else:
            super().shutdown_request(request)

    def shutdown_request(self, request):
        """Every connection that got a slot ends here (its thread calls it), so the slot is free again."""
        self.slots.release()
        super().shutdown_request(request)

    exclusive = hasattr(socket, "SO_EXCLUSIVEADDRUSE")     # Windows only
    if exclusive:
        allow_reuse_address = False

    def server_bind(self):
        port = self.server_address[1]
        if port and port_answers(port):
            raise OSError(errno.EADDRINUSE, f"port {port} is in use")
        if self.exclusive:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        if self.address_family == socket.AF_INET6 and self.listen == "::":
            try:                                  # IPv4 too, where the system allows both on one socket
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except (AttributeError, OSError):
                pass
        socketserver.TCPServer.server_bind(self)  # not HTTPServer's: its getfqdn() can take many seconds (macOS)
        self.server_name, self.server_port = self.listen, self.server_address[1]


def scan_line(scanner):
    """Server mode: what one scan found, for the log (Docker, systemd)."""
    shot = scanner.snapshot()
    if shot["error"]:
        return f"Scan failed: {shot['error']}"
    here = [device for device in shot["devices"] if not device["away"]]
    joined = [device["name"] for device in here if device["joined"]]
    names = ", ".join(joined[:3]) + (f" and {len(joined) - 3} more" if len(joined) > 3 else "")
    return f"Scan done: {len(here)} device{'' if len(here) == 1 else 's'}, {len(joined)} new" + (f" ({names})" if joined else "")


def print_devices(scanner):
    """The same list, as plain text in the terminal."""
    shot = scanner.snapshot()
    if shot["error"]:
        print(f"\n  {shot['error']}")
        return
    rows = [device for device in shot["devices"] if not device["away"]]
    name = plain(next((n["name"] for n in shot["networks"] if n["connected"]), ""))
    where = f"{name} ({shot['network']['cidr']})" if name else shot["network"]["cidr"]
    print(f"\n  {len(rows)} device{'' if len(rows) == 1 else 's'} on {where}"
          f" at {time.strftime('%H:%M:%S')}\n")
    print(f"  {'IP address':<17}{'Hardware address':<20}{'Status':<15}Name")
    for device in rows:
        status = "this computer" if device["self"] else "responding" if device["responding"] else "quiet"
        maker = f"  ({plain(device['vendor'])})" if device["vendor"] and device["vendor"] not in device["name"] else ""
        new = "  NEW" if device["joined"] else ""      # names come from the devices: no control characters reach the terminal
        print(f"  {device['ip']:<17}{device['mac'] or '-':<20}{status:<15}{plain(device['name'])}{maker}{new}")
    print()
