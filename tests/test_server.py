# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""server.py: the page, every API route and its checks, unchanged-state polling and the terminal list."""

import base64
import contextlib
import http.client
import io
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import ssl
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import support
from claritynet import actions as actions_mod
from claritynet import auth
from claritynet import scanner as scanner_mod
from claritynet import server
from claritynet import log as log_mod
from claritynet.alerts import Alerts, Secrets
from claritynet.auth import Auth
from claritynet.mqtt import Mqtt
from claritynet.scanner import Scanner
from claritynet.server import DashboardServer
from claritynet.store import Store
from claritynet.system import ScanError
from support import raw_device
from test_alerts import Fake

NAS = "00:11:32:d4:90:6a"           # a demo device at 192.168.1.50
GOOD = "plum-vivid-otter-canal"


def serve(scanner):
    """A dashboard server on a free port, in the background. Returns (server, port, its thread)."""
    dashboard = DashboardServer(0, scanner)
    thread = threading.Thread(target=dashboard.serve_forever, daemon=True)
    thread.start()
    return dashboard, dashboard.server_address[1], thread


class Client:
    def __init__(self, port, context=None):
        self.port, self.context = port, context                 # context: HTTPS with these TLS settings

    def call(self, method, path, body=None, api=True, headers=None):
        """(status, headers, raw body). `body` may be a dict (sent as JSON) or bytes."""
        sent = {"X-ClarityNet": "1"} if api else {}
        sent.update(headers or {})
        data = json.dumps(body).encode("utf-8") if isinstance(body, dict) else body
        if data is not None:
            sent["Content-Type"] = "application/json"
        conn = (http.client.HTTPSConnection("127.0.0.1", self.port, timeout=10, context=self.context) if self.context
                else http.client.HTTPConnection("127.0.0.1", self.port, timeout=10))
        try:
            conn.request(method, path, body=data, headers=sent)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def post(self, path, body=None):
        status, _, raw = self.call("POST", path, {} if body is None else body)
        return status, json.loads(raw)


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = Scanner(demo=True, store=Store(None))
        with mock.patch.object(scanner_mod.time, "sleep"):
            cls.scanner.run()
        cls.dashboard, port, _ = serve(cls.scanner)
        cls.client = Client(port)

    @classmethod
    def tearDownClass(cls):
        cls.dashboard.shutdown()
        cls.dashboard.server_close()

    def test_page_and_export(self):
        status, headers, page = self.client.call("GET", "/", api=False)
        self.assertEqual((status, headers["Content-Type"]), (200, "text/html; charset=utf-8"))
        self.assertTrue(b"const SNAPSHOT = null;" in page)               # live page: no results baked in
        status, _, report = self.client.call("GET", "/api/export")
        self.assertEqual(status, 200)
        self.assertFalse(b"const SNAPSHOT = null;" in report)
        self.assertTrue(b'"demo": true' in report)

    def test_only_this_computer_may_ask(self):
        status, headers, raw = self.client.call("GET", "/", api=False, headers={"Host": "evil.example"})    # DNS rebinding
        self.assertEqual((status, headers["Content-Type"], raw), (400, "text/plain; charset=utf-8", (server.UNKNOWN_HOST + "\n").encode()))
        self.assertEqual(self.client.call("GET", "/", api=False, headers={"Host": "localhost:1"})[0], 200)
        self.assertEqual(self.client.call("GET", "/api/state", api=False)[0], 404)       # no dashboard header
        self.assertEqual(self.client.call("POST", "/api/scan", {}, api=False)[0], 403)
        self.assertEqual(self.client.call("GET", "/api/state", headers={"Host": "192.168.1.23"})[0], 400)
        self.assertEqual(self.client.call("GET", "/healthz", api=False, headers={"Host": socket.gethostname()})[0], 400)   # desktop: no names

    def test_state_is_sent_only_when_it_changed(self):
        status, headers, raw = self.client.call("GET", "/api/state")
        tag = headers["X-ClarityNet-Tag"]
        self.assertEqual((status, json.loads(raw)["demo"]), (200, True))
        status, _, raw = self.client.call("GET", "/api/state", headers={"X-ClarityNet-Have": tag})
        self.assertEqual((status, raw), (204, b""))
        self.client.post("/api/device", {"key": NAS, "note": "changed " + self.id()})
        status, headers, _ = self.client.call("GET", "/api/state", headers={"X-ClarityNet-Have": tag})
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["X-ClarityNet-Tag"], tag)

    def test_networks_shown_renamed_and_forgotten(self):
        status, headers, raw = self.client.call("GET", "/api/state")
        state, tag = json.loads(raw), headers["X-ClarityNet-Tag"]
        cafe = state["networks"][1]["id"]
        status, headers, raw = self.client.call("GET", "/api/state", headers={"X-ClarityNet-Have": tag, "X-ClarityNet-Net": cafe})
        self.assertEqual((status, json.loads(raw)["viewing"]), (200, cafe))     # another network: no stale 204
        self.assertEqual(self.client.post("/api/network", {"id": cafe, "name": "Corner cafe"})[1]["networks"][1]["name"], "Corner cafe")
        self.assertEqual(self.client.post("/api/network", {"id": state["networks"][0]["id"], "forget": True})[0], 400)
        self.assertEqual(self.client.post("/api/network", {"id": 5})[0], 400)
        past = [n["id"] for n in state["networks"] if not n["connected"]][:3]
        status, after = self.client.post("/api/network", {"ids": past, "alerts": True})
        self.assertEqual((status, [n["alerts"] for n in after["networks"] if n["id"] in past]), (200, [True] * 3))
        for body in ({"ids": "x", "alerts": True}, {"ids": [past[0], 5], "alerts": True}, {"ids": [], "alerts": True}):
            self.assertEqual(self.client.post("/api/network", body)[0], 400, body)
        status, after = self.client.post("/api/network", {"ids": past[1:], "forget": True})
        self.assertEqual((status, len(after["networks"])), (200, len(state["networks"]) - 2))

    def test_bad_requests(self):
        self.assertEqual(self.client.call("POST", "/api/nope", {})[0], 404)
        self.assertEqual(self.client.call("GET", "/api/nope")[0], 404)
        for body in (b"not json", b"[1, 2]"):
            self.assertEqual(self.client.call("POST", "/api/device", body)[0], 400, body[:20])
        status, _, raw = self.client.call("POST", "/api/device", json.dumps({"key": "x" * 20000}).encode())
        self.assertEqual((status, json.loads(raw)), (413, {"error": "That request is too big."}))
        for body in ({"key": ""}, {"key": 5}, {"key": "x" * 65}, {}):
            self.assertEqual(self.client.post("/api/device", body), (400, {"error": "That request could not be read."}))

    def test_replies_are_never_lost_when_the_body_is_not_used(self):
        """A reply sent before the body is read can be destroyed by a connection reset (seen on Windows)."""
        replies = [self.client.call("POST", path, body)[0] for _ in range(60)
                   for path, body in (("/api/startup", {"on": True, "padding": "x" * 3000}),
                                      ("/api/device", json.dumps({"key": "x" * 40000}).encode()))]
        self.assertEqual(set(replies), {500, 413})

    def test_rename_mark_known_and_forget(self):
        status, state = self.client.post("/api/device", {"key": NAS, "label": "  Office   NAS ", "kind": "tv", "bogus": 1})
        nas = next(d for d in state["devices"] if d["key"] == NAS)
        self.assertEqual((status, nas["name"], nas["kind"]), (200, "Office NAS", "tv"))
        status, state = self.client.post("/api/known", {"keys": ["9a:be:07:c3:11:f0", "00:09:bf:3e:52:c7"]})
        self.assertFalse(any(d["new"] for d in state["devices"]))
        self.assertEqual(self.client.post("/api/known", {"keys": "not a list"})[0], 400)
        self.scanner.store.devices["ff:00:00:00:00:01"] = {"label": "Gone"}
        self.client.post("/api/forget", {"key": "ff:00:00:00:00:01"})
        self.assertNotIn("ff:00:00:00:00:01", self.scanner.store.devices)

    def test_settings_and_clear(self):
        with mock.patch.object(server, "desktop_notify") as notify:
            status, state = self.client.post("/api/settings", {"every": 300, "notify": True})
        self.assertEqual((status, state["settings"]["every"], state["settings"]["notify"]), (200, 300, True))
        notify.assert_not_called()                                      # the demo sends no desktop alerts
        self.client.post("/api/settings", {"every": 0, "notify": False})
        self.assertEqual(self.client.post("/api/clear", {"what": "nonsense"}), (400, {"error": "That could not be cleared."}))
        self.assertEqual(self.client.post("/api/clear", {"what": "device", "key": 7})[0], 400)
        status, state = self.client.post("/api/clear", {"what": "history"})
        self.assertEqual((status, state["data"]["answers"]), (200, 0))

    def test_alert_rules_and_important_devices(self):
        """#42: /api/settings takes rules, /api/device takes "important"; the page gets both."""
        status, state = self.client.post("/api/settings", {"rules": {"address": True, "new": False}})
        self.assertEqual((status, state["alerts"]["rules"]["address"], state["alerts"]["rules"]["new"], state["alerts"]["rules"]["watch"]),
                         (200, True, False, True))
        for bad in ({"rules": {"address": "yes"}}, {"rules": {"bogus": True}}, {"rules": []}):
            self.assertEqual(self.client.post("/api/settings", bad), (400, {"error": "That setting could not be read."}))
        status, state = self.client.post("/api/device", {"key": NAS, "important": 15})
        self.assertEqual((status, next(d for d in state["devices"] if d["key"] == NAS)["important"]), (200, 15))
        status, state = self.client.post("/api/device", {"key": NAS, "important": 0})
        self.assertEqual(next(d for d in state["devices"] if d["key"] == NAS)["important"], 0)

    def test_quiet_hours_and_daily_summary(self):
        """#43: /api/settings takes quiet hours and the daily summary, refuses a start equal to the end, and wakes the
        schedule so a change counts at once."""
        self.scanner.wake.clear()
        status, state = self.client.post("/api/settings", {"quiet": {"on": True, "from": "22:30", "to": "06:45", "new_break": True},
                                                          "summary": {"on": True, "at": "07:15"}})
        self.assertEqual((status, state["settings"]["quiet"], state["settings"]["summary"]["at"]),
                         (200, {"on": True, "from": "22:30", "to": "06:45", "new_break": True}, "07:15"))
        self.assertTrue(self.scanner.wake.is_set())
        self.assertEqual(self.client.post("/api/settings", {"quiet": {"from": "06:45"}}),
                         (400, {"error": "Pick two different times.", "field": "quiet"}))
        for bad in ({"quiet": {"from": "25:00"}}, {"quiet": {"on": "yes"}}, {"summary": {"at": 7}}, {"summary": {"since": 1}}, {"quiet": []}):
            self.assertEqual(self.client.post("/api/settings", bad), (400, {"error": "That setting could not be read."}))
        self.client.post("/api/settings", {"quiet": {"on": False}, "summary": {"on": False}})

    def test_internet_check_setting(self):
        with mock.patch.object(self.scanner, "start") as start:
            status, state = self.client.post("/api/settings", {"internet": "1.1.1.1"})
            self.assertEqual((status, state["settings"]["internet"], state["internet"]["target"]), (200, "1.1.1.1", "1.1.1.1"))
            start.assert_called_once_with()                             # turned on: measured at once
            self.client.post("/api/settings", {"internet": "1.1.1.1", "notify": False})
            for bad in ("192.168.1.1", "-c 9 1.1.1.1", 7):
                self.assertEqual(self.client.post("/api/settings", {"internet": bad}), (400, {"error": "That setting could not be read."}))
            status, state = self.client.post("/api/settings", {"internet": ""})
        self.assertEqual((status, state["internet"]["target"], start.call_count), (200, "", 1))   # no scan for the same or off

    def test_wake(self):
        with mock.patch.object(server, "wake") as wake:
            self.assertEqual(self.client.post("/api/wake", {"key": NAS})[0], 200)
            self.assertEqual(self.client.post("/api/wake", {"key": "192.168.1.200"})[0], 400)    # no hardware address
        wake.assert_called_once_with(NAS, "192.168.1.255")

    def test_demo_limits(self):
        self.assertEqual(self.client.post("/api/startup", {"on": True}), (500, {"error": "Not in the demo."}))
        self.assertEqual(self.client.post("/api/open", {"key": NAS, "what": "files"})[0], 400)
        with mock.patch.object(server.time, "sleep"):
            status, answer = self.client.post("/api/ping", {"key": NAS})
        self.assertEqual((status, answer["ip"], len(answer["results"])), (200, "192.168.1.50", 3))
        self.assertEqual(self.client.post("/api/ping", {"key": "no-such-device"})[0], 400)

    def test_scan_and_makers(self):
        with mock.patch.object(self.scanner, "start") as start:
            self.assertEqual(self.client.post("/api/scan")[0], 200)
        start.assert_called_once()
        with mock.patch.object(server, "download_vendors"):
            self.assertEqual(self.client.post("/api/makers")[0], 200)
        with mock.patch.object(server, "download_vendors", side_effect=ScanError("The maker list didn't download.")):
            self.assertEqual(self.client.post("/api/makers"), (500, {"error": "The maker list didn't download."}))

    def test_terminal_list(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            server.print_devices(self.scanner)
        text = out.getvalue()
        self.assertIn("devices on Home (192.168.1.0/24)", text)
        self.assertIn("this computer", text)
        self.assertIn("192.168.1.50", text)
        self.assertNotIn("Old-Laptop", text)                            # away devices are not listed


class Backups(unittest.TestCase):
    """#51: GET /api/backup downloads, POST /api/restore previews, adds or replaces (its own 5 MB limit)."""

    def setUp(self):
        self.scanner = Scanner(demo=True, store=Store(None))
        with mock.patch.object(scanner_mod.time, "sleep"):
            self.scanner.run()
        self.dashboard, port, _ = serve(self.scanner)
        self.addCleanup(self.dashboard.server_close)
        self.addCleanup(self.dashboard.shutdown)
        self.client = Client(port)
        patcher = mock.patch.object(self.scanner, "start")
        self.start = patcher.start()
        self.addCleanup(patcher.stop)

    def backup(self):
        status, headers, raw = self.client.call("GET", "/api/backup")
        self.assertEqual(status, 200)
        self.assertRegex(headers["Content-Disposition"], r'^attachment; filename="claritynet-backup-\d{4}-\d{2}-\d{2}\.json"$')
        self.assertEqual(headers["Cache-Control"], "no-store")
        return json.loads(raw)

    def test_download_then_restore(self):
        data = self.backup()
        self.assertEqual(data["networks"][self.scanner.store.current]["devices"][NAS]["ip"], "192.168.1.50")
        self.assertEqual(self.client.call("GET", "/api/backup", api=False)[0], 404)          # only the page asks
        self.scanner.store.update(NAS, {"label": "Renamed here"})
        status, answer = self.client.post("/api/restore", {"file": data, "mode": "preview"})
        self.assertEqual((status, set(answer["preview"])), (200, {"networks", "devices", "named", "groups", "made"}))
        self.assertEqual(self.scanner.store.devices[NAS]["label"], "Renamed here")         # a preview changes nothing
        self.start.assert_not_called()
        status, state = self.client.post("/api/restore", {"file": data, "mode": "replace"})
        self.assertEqual(status, 200)
        self.assertIn("devices", state)                                                  # the new state, for the page
        self.assertNotIn("label", self.scanner.store.devices[NAS])
        self.start.assert_called_once_with()                                             # scanned again at once

    def test_refused_files_say_why(self):
        status, answer = self.client.post("/api/restore", {"file": {"version": 9}, "mode": "add"})
        self.assertEqual((status, answer["field"]), (400, "file"))
        self.assertIn("newer ClarityNet", answer["error"])
        for body in ({"file": self.backup(), "mode": "merge"}, {"mode": "preview"}, {"file": [], "mode": "add"}):
            status, answer = self.client.post("/api/restore", body)
            self.assertEqual(status, 400, body)
        self.assertEqual(self.client.call("POST", "/api/restore", b"[" * 100000)[0], 400)   # nested too deep for json

    def test_five_mb_on_restore_only(self):
        data = self.backup()
        data["networks"][self.scanner.store.current]["devices"][NAS]["note"] = "x" * 400
        big = dict(data)
        big["networks"] = {f"n{i}": {"devices": {NAS: {"note": "x" * 400}}} for i in range(2000)}   # about 1 MB
        status, answer = self.client.post("/api/restore", {"file": big, "mode": "preview"})
        self.assertEqual((status, answer["preview"]["networks"]), (200, 2000))
        self.assertEqual(self.client.call("POST", "/api/settings", json.dumps({"x": "y" * 20000}).encode())[0], 413)
        status, _, raw = self.client.call("POST", "/api/restore", json.dumps({"file": {"pad": "x" * (5 * 1024 * 1024)}}).encode())
        self.assertEqual((status, json.loads(raw)), (413, {"error": "That file is too big. A backup is at most 5 MB."}))


BASELINE = {"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options",
            "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Permissions-Policy", "Cache-Control"}
HOSTILE = "\"'><img src=x onerror=alert(1)>\x1b[31mRED\x1b[0m\u202e"


class Hardening(unittest.TestCase):
    """Security headers on every answer, the page nonce, Origin and OPTIONS, the server name, body size, idle
    connections and the connection limit (the same in desktop mode and server mode)."""

    @classmethod
    def setUpClass(cls):
        cls.scanner = Scanner(demo=True, store=Store(None))
        with mock.patch.object(scanner_mod.time, "sleep"):
            cls.scanner.run()
        cls.dashboard, cls.port, _ = serve(cls.scanner)
        cls.client = Client(cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.dashboard.shutdown()
        cls.dashboard.server_close()

    def assertBaseline(self, headers, what):
        self.assertLessEqual(BASELINE, set(headers), what)
        self.assertEqual(headers["Server"], "claritynet", what)
        self.assertEqual((headers["X-Content-Type-Options"], headers["Referrer-Policy"], headers["X-Frame-Options"]),
                         ("nosniff", "no-referrer", "DENY"), what)
        self.assertEqual((headers["Cross-Origin-Opener-Policy"], headers["Cross-Origin-Resource-Policy"], headers["Cache-Control"]),
                         ("same-origin", "same-origin", "no-store"), what)
        self.assertEqual(headers["Permissions-Policy"], "camera=(), microphone=(), geolocation=()", what)
        self.assertFalse([name for name in headers if name.lower().startswith("access-control")], what)

    def test_every_answer_has_the_headers(self):
        for _ in range(3):                         # the demo's state can move on between two calls (a new minute)
            tag = self.client.call("GET", "/api/state")[1]["X-ClarityNet-Tag"]
            status, headers, _ = self.client.call("GET", "/api/state", headers={"X-ClarityNet-Have": tag})
            if status == 204:
                break
        self.assertEqual(status, 204)
        self.assertBaseline(headers, "204")
        calls = [("GET", "/", None, {}, False, 200), ("GET", "/api/state", None, {}, True, 200), ("GET", "/api/export", None, {}, True, 200),
                 ("GET", "/healthz", None, {}, False, 200), ("HEAD", "/healthz", None, {}, False, 200),
                 ("GET", "/nope", None, {}, False, 404), ("POST", "/api/device", {}, {}, True, 400),
                 ("POST", "/api/scan", {}, {}, False, 403), ("POST", "/api/device", b"x" * 20000, {}, True, 413),
                 ("OPTIONS", "/api/scan", None, {}, False, 405), ("PUT", "/api/scan", None, {}, True, 501),
                 ("POST", "/api/startup", {"on": True}, {}, True, 500)]
        for method, path, body, extra, api, status in calls:
            with mock.patch.object(self.scanner, "start"):
                got, headers, _ = self.client.call(method, path, body, api=api, headers=extra)
            self.assertEqual(got, status, (method, path))
            self.assertBaseline(headers, (method, path))
            if path != "/":
                self.assertIn("script-src 'none';", headers["Content-Security-Policy"], (method, path))

    def test_page_nonce_is_new_each_load_and_matches_the_csp(self):
        nonces = []
        for _ in range(2):
            _, headers, page = self.client.call("GET", "/", api=False)
            csp = headers["Content-Security-Policy"]
            nonce = re.search(r"script-src 'nonce-([\w-]{22})';", csp).group(1)
            self.assertEqual(page.decode("utf-8").count(f'<script nonce="{nonce}">'), 2)
            self.assertEqual(page.count(b"<script"), 2)
            nonces.append(nonce)
        self.assertNotEqual(*nonces)
        for part in ("default-src 'none'", "style-src 'self' 'unsafe-inline'", "img-src 'self' data:", "font-src data:",
                     "connect-src 'self'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"):
            self.assertIn(part, csp)
        report = server.page_for(self.scanner.snapshot())
        self.assertNotIn("nonce=", report)                                     # a saved report opens as a file
        self.assertNotIn("nonce=", self.client.call("GET", "/api/export")[2].decode("utf-8"))

    def test_origin_must_be_this_page(self):
        here = f"http://127.0.0.1:{self.port}"
        with mock.patch.object(self.scanner, "start") as start:
            for headers, status in (({"Origin": "https://evil.example"}, 403), ({"Origin": "null"}, 403), ({"Origin": ""}, 403),
                                    ({"Origin": f"http://localhost:{self.port}"}, 403), ({"Origin": f"http://127.0.0.1:{self.port + 1}"}, 403),
                                    ({"Referer": "https://evil.example/page"}, 403), ({"Origin": here}, 200),
                                    ({"Referer": here + "/"}, 200), ({}, 200)):
                self.assertEqual(self.client.call("POST", "/api/scan", {}, headers=headers)[0], status, headers)
            self.assertEqual(self.client.call("GET", "/api/state", headers={"Origin": "https://evil.example"})[0], 404)
            self.assertEqual(self.client.call("GET", "/api/scan")[0], 404)               # a change is never a GET
        self.assertEqual(start.call_count, 3)

    def test_options_is_405_without_cors(self):
        status, headers, _ = self.client.call("OPTIONS", "/api/state", api=False,
                                              headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
        self.assertEqual((status, headers["Allow"]), (405, "GET, HEAD, POST"))
        self.assertFalse([name for name in headers if name.lower().startswith("access-control")])

    def test_idle_connection_is_dropped(self):
        self.assertEqual(server.Handler.timeout, 30)
        with mock.patch.object(server.Handler, "timeout", 0.3), socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            started = time.monotonic()
            self.assertEqual(sock.recv(100), b"")                              # closed by the server, nothing sent
        self.assertLess(time.monotonic() - started, 3)

    def hold(self, count):
        socks = [socket.create_connection(("127.0.0.1", self.port), timeout=5) for _ in range(count)]
        for sock in socks:
            self.addCleanup(sock.close)
        return socks

    def test_a_dashboard_still_loads_while_60_connections_wait(self):
        self.hold(60)
        self.assertEqual(self.client.call("GET", "/", api=False)[0], 200)
        self.assertEqual(self.client.call("GET", "/api/state")[0], 200)

    def test_at_most_64_connections(self):
        self.assertEqual(self.dashboard.MOST_OPEN, 64)
        self.dashboard.SLOT_WAIT = 0.3
        self.addCleanup(delattr, self.dashboard, "SLOT_WAIT")
        held = self.hold(64)
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as extra:
            extra.sendall(b"GET /healthz HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            try:
                self.assertEqual(extra.recv(100), b"")                         # closed without an answer
            except ConnectionError:
                pass                                                           # Windows: a reset, as it held unread data
        held[0].sendall(b"GET /healthz HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")      # the first 64 still work
        self.assertTrue(held[0].recv(100).startswith(b"HTTP/1.0 200"))
        self.assertEqual(self.client.call("GET", "/healthz", api=False)[0], 200)    # its slot is free again

    def test_hostile_names_stay_text(self):
        self.scanner.store.devices[NAS]["label"] = HOSTILE
        self.addCleanup(self.scanner.store.devices[NAS].pop, "label")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            server.print_devices(self.scanner)
        line = next(row for row in out.getvalue().splitlines() if "192.168.1.50" in row)
        self.assertIn("<img src=x onerror=alert(1)> [31mRED [0m", line)
        self.assertFalse(re.search("[\x00-\x1f\x7f-\x9f\u202e]", out.getvalue().replace("\n", "")))
        report = server.page_for(self.scanner.snapshot())
        self.assertNotIn("<img src=x", report)
        self.assertIn("\\u003cimg src=x onerror=alert(1)>", report)       # inside the JSON, as text


class RealScannerRoutes(unittest.TestCase):
    """Routes the demo refuses: sign-in start, opening files and the live check."""

    def setUp(self):
        self.scanner = Scanner(store=Store(None))
        self.scanner.devices = [raw_device()]
        self.scanner.network = {"cidr": "192.168.1.0/24"}
        self.dashboard, port, self.thread = serve(self.scanner)
        self.dashboard.asked_port = 9000
        self.client = Client(port)
        self.addCleanup(self.dashboard.server_close)
        self.addCleanup(self.dashboard.shutdown)

    def test_startup_keeps_the_chosen_port(self):
        with mock.patch.object(server, "set_startup") as set_startup:
            self.assertEqual(self.client.post("/api/startup", {"on": True})[0], 200)
        set_startup.assert_called_once_with(True, 9000)

    def test_open_and_ping_use_the_device_address(self):
        with mock.patch.object(server, "open_on_computer") as opened:
            self.assertEqual(self.client.post("/api/open", {"key": NAS, "what": "files"}), (200, {"ok": True}))
        opened.assert_called_once_with("192.168.1.50", "files")
        with mock.patch.object(server, "probe", return_value=[{"ms": 1.0, "how": "ping"}]):
            self.assertEqual(self.client.post("/api/ping", {"key": NAS})[1]["results"], [{"ms": 1.0, "how": "ping"}])

    def test_services_checks_one_present_device(self):
        with mock.patch.object(self.scanner, "check_services") as check:
            self.assertEqual(self.client.post("/api/services", {"key": NAS})[0], 200)
            self.assertEqual(self.client.post("/api/services", {"key": NAS, "deep": True})[0], 200)
            for bad in ("yes", 1, None):
                self.assertEqual(self.client.post("/api/services", {"key": NAS, "deep": bad})[0], 400)
        self.assertEqual([c.args for c in check.call_args_list], [([NAS], False), ([NAS], True)])
        self.assertEqual(self.client.post("/api/services", {"key": 5})[0], 400)
        self.assertEqual(self.client.post("/api/services", {"key": "nowhere"})[0], 400)   # not here: a ValueError

    def test_changes_tell_the_tray(self):
        told = threading.Event()                  # it runs right after the reply is sent: wait for it
        self.dashboard.after_change = mock.Mock(side_effect=told.set)
        self.addCleanup(setattr, self.dashboard, "after_change", None)
        self.assertEqual(self.client.post("/api/device", {"key": NAS, "label": "NAS"})[0], 200)
        self.assertTrue(told.wait(5))
        self.dashboard.after_change.assert_called_once_with()

    def test_find_starts_and_stops(self):
        with mock.patch.object(self.scanner, "find") as find:
            self.assertEqual(self.client.post("/api/find", {"on": True})[0], 200)
            self.assertEqual(self.client.post("/api/find", {"on": False})[0], 200)
        self.assertEqual(find.call_args_list, [mock.call(True), mock.call(False)])

    def test_device_outside_the_network_is_not_pinged(self):
        self.scanner.network = {"cidr": "10.0.0.0/24"}
        with mock.patch.object(server, "probe") as probe:
            self.assertEqual(self.client.post("/api/ping", {"key": NAS})[0], 400)
        probe.assert_not_called()

    def test_quit_stops_the_server(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.client.post("/api/quit"), (200, {"ok": True}))
            self.thread.join(5)
        self.assertFalse(self.thread.is_alive())                       # serve_forever returned
        self.assertIn("Stopped from the dashboard", out.getvalue())


    def test_ping_reaches_a_device_missing_from_the_last_scan(self):
        self.scanner.devices = []
        self.scanner.store.seen([raw_device()], 1_000_000, "home", "192.168.1.0/24")
        self.scanner.store.seen([], 1_000_300, "home", "192.168.1.0/24")       # missing, not gone yet
        with mock.patch.object(server, "probe", return_value=[{"ms": None, "how": ""}]) as probe:
            self.assertEqual(self.client.post("/api/ping", {"key": NAS})[0], 200)
        probe.assert_called_once_with("192.168.1.50")


class ServiceRoute(unittest.TestCase):
    """Settings > General > Server mode: POST /api/service, only from this desktop app's own page (actions faked: no
    approval prompt, nothing installed)."""

    def setUp(self):
        self.switch = mock.Mock(spec=actions_mod.ServerSwitch)
        self.switch.by = "terminal"
        self.switch.state.return_value = {"state": "off"}
        self.switch.busy.return_value = False
        self.scanner = Scanner(store=Store(None), switch=self.switch)
        self.dashboard, self.port, _ = serve(self.scanner)
        self.dashboard.asked_port = 9000
        self.client = Client(self.port)
        self.here = {"Origin": f"http://127.0.0.1:{self.port}"}
        self.addCleanup(self.dashboard.server_close)
        self.addCleanup(self.dashboard.shutdown)

    def post(self, body, headers=None):
        status, _, raw = self.client.call("POST", "/api/service", body, headers=headers)
        return status, json.loads(raw)

    def test_the_page_turns_it_on_with_nothing_from_the_body(self):
        self.assertEqual(self.post({"on": True, "port": 1, "user": "evil", "cmd": "calc"}, self.here), (202, {"port": 9000}))
        self.switch.start.assert_called_once_with(True)                  # the port, folder and account come from the program
        state = json.loads(self.client.call("GET", "/api/state")[2])
        self.assertEqual(state["boot"], {"state": "off"})

    def test_refusals(self):
        self.assertEqual(self.post({"on": True}), (403, {"error": "Not allowed"}))     # no Origin: curl or another program
        self.assertEqual(self.post({"on": True}, {"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.post({"on": "yes"}, self.here), (400, {"error": "Server mode is changing already."}))
        self.switch.start.side_effect = ValueError                       # one at a time
        self.assertEqual(self.post({"on": True}, self.here)[0], 400)
        self.switch.start.side_effect = ScanError("Not in the demo.")
        self.assertEqual(self.post({"on": True}, self.here), (500, {"error": "Not in the demo."}))
        self.scanner.server = True                                      # a server: never turned on, and off only
        self.switch.start.reset_mock(side_effect=True)                  # where the Windows task started it
        self.assertEqual(self.post({"on": True}, self.here)[0], 400)
        self.switch.turn_off_here.side_effect = ScanError("Run the command shown on this page.")
        self.assertEqual(self.post({"on": False}, self.here), (500, {"error": "Run the command shown on this page."}))
        self.switch.start.assert_not_called()
        self.assertIn("/api/service", server.NO_TOKEN)                   # an access token can never do it
        self.assertIn("boot", server.VIEWER_HIDDEN)
        self.assertIn("boot", server.LIVE_ONLY)                          # a saved report leaves it out

    def test_the_quit_from_the_new_server_removes_the_sign_in_start(self):
        """Windows: the icon of the new server takes its place, and shows now (when Settings > General says so)."""
        for busy, tray, calls in ((False, True, 0), (True, True, 1), (True, False, 1)):
            self.switch.busy.return_value = busy
            self.scanner.store.settings["tray"] = tray
            with mock.patch.object(server, "sign_in_start_off") as off, mock.patch.object(self.dashboard, "shutdown"), \
                    mock.patch.object(server, "SYSTEM", "Windows"), mock.patch.object(server, "set_tray") as set_tray, \
                    mock.patch.object(server, "start_tray") as start_tray, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.client.post("/api/quit")[0], 200)
            self.assertEqual((off.call_count, set_tray.call_count, start_tray.call_count), (calls, calls, calls if tray else 0))
            if calls:
                set_tray.assert_called_once_with(tray)


class ServerMode(unittest.TestCase):
    """--server: actions for this computer's own screen are refused, a page can't quit, the command line can."""

    def setUp(self):
        self.scanner = Scanner(store=Store(None), server=True)
        self.scanner.devices = [raw_device(ports=[445])]
        self.scanner.network = {"cidr": "192.168.1.0/24"}
        self.scanner.address = "http://127.0.0.1:8765/"
        self.dashboard = DashboardServer(0, self.scanner, key="local-key")
        self.thread = threading.Thread(target=self.dashboard.serve_forever, daemon=True)
        self.thread.start()
        self.client = Client(self.dashboard.server_address[1])
        self.addCleanup(self.dashboard.server_close)
        self.addCleanup(self.dashboard.shutdown)

    def test_desktop_actions_are_refused(self):
        with mock.patch.object(server, "set_startup") as set_startup, mock.patch.object(server, "open_on_computer") as opened:
            self.assertEqual(self.client.post("/api/startup", {"on": True}), (403, {"error": "Not on a server."}))
            self.assertEqual(self.client.post("/api/open", {"key": NAS, "what": "files"}), (403, {"error": "Not on a server."}))
        set_startup.assert_not_called()
        opened.assert_not_called()

    def test_scans_cannot_be_turned_off_and_no_desktop_notice(self):
        with mock.patch.object(server, "desktop_notify") as notify, mock.patch.object(server, "log"):
            self.assertEqual(self.client.post("/api/settings", {"every": 0})[0], 400)
            self.assertEqual(self.client.post("/api/settings", {"every": 900, "notify": True})[0], 200)
        notify.assert_not_called()
        self.assertEqual(self.scanner.store.settings["every"], 900)

    def test_the_task_server_turns_off_and_stops_from_its_page(self):
        """The Windows task's server: Turn off (server mode) and Stop ClarityNet on its page, for the owner. Its icon
        (--tray) asks for counts with the key only, and its option changes the sign-in entry."""
        switch = self.scanner.switch = mock.Mock(spec=actions_mod.ServerSwitch)
        switch.by, switch.state.return_value = "task", {"state": "server", "by": "task"}
        switch.busy.return_value = False                                         # no new server waits: nothing starts
        self.scanner.counts = (5, 4, 1)
        with mock.patch.object(self.dashboard, "shutdown") as shutdown, contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(server, "log"):
            self.assertEqual(self.client.post("/api/service", {"on": False}), (200, {"off": True}))
            switch.turn_off_here.assert_called_once_with()
            self.assertEqual(self.client.post("/api/quit")[0], 200)              # Stop ClarityNet, after a confirm
            for _ in range(20):
                if shutdown.call_count == 2:
                    break
                time.sleep(0.1)
            self.assertEqual(shutdown.call_count, 2)
        self.assertEqual(self.client.post("/api/tray"), (403, {"error": "Not allowed"}))
        status, _, raw = self.client.call("POST", "/api/tray", {}, headers={"X-ClarityNet-Key": "local-key"})
        self.assertEqual((status, json.loads(raw)), (200, {"counts": [5, 4, 1], "started": self.scanner.started, "tray": True,
                                                           "rev": self.scanner.tray_rev}))
        for bad in ({"wait": -1}, {"wait": "5"}, {"after": "1"}, {"after": True}):
            self.assertEqual(self.client.call("POST", "/api/tray", bad, headers={"X-ClarityNet-Key": "local-key"})[0], 400)
        rev = self.scanner.tray_rev
        with mock.patch.object(server, "log"):                                   # "Settings changed" line
            self.assertEqual(self.client.post("/api/settings", {"tray": False})[0], 200)
        self.assertEqual(self.scanner.tray_rev, rev + 1)                         # the icon's waiting question answers now
        switch.tray.assert_called_once_with(False)
        switch.by = "terminal"                                                   # started by hand: Ctrl+C there
        self.assertEqual(self.client.post("/api/quit"), (403, {"error": "Not on a server."}))

    def test_the_page_cannot_quit_the_command_line_can(self):
        self.assertEqual(self.client.post("/api/quit"), (403, {"error": "Not on a server."}))
        status, _, _ = self.client.call("POST", "/api/quit", {}, headers={"X-ClarityNet-Key": "wrong"})
        self.assertEqual(status, 403)
        self.assertTrue(self.thread.is_alive())
        status, _, _ = self.client.call("POST", "/api/quit", {}, headers={"X-ClarityNet-Key": "local-key"})
        self.assertEqual(status, 200)
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())

    def test_state_says_server_but_saved_reports_do_not(self):
        shot = self.scanner.snapshot()
        self.assertEqual((shot["server"], shot["listen"], shot["startup"]), (True, "http://127.0.0.1:8765/", None))
        report = server.page_for(shot)
        self.assertNotIn('"server":', report)
        self.assertNotIn('"listen":', report)

    def test_one_line_per_scan(self):
        store = self.scanner.store
        store.seen([raw_device(mac="00:04:0e:5a:1c:90", ip="192.168.1.1", gateway=True)], 1_000_000, "home", "192.168.1.0/24")
        found = [raw_device(mac="00:04:0e:5a:1c:90", ip="192.168.1.1", gateway=True),
                 *(raw_device(mac=f"00:11:32:d4:90:{n:02x}", ip=f"192.168.1.{n}", host=f"Tab-{n}.lan") for n in range(10, 15))]
        store.seen(found, 1_000_060, "home", "192.168.1.0/24")
        self.scanner.devices, self.scanner.finished = found, 1_000_060
        self.assertEqual(server.scan_line(self.scanner), "Scan done: 6 devices, 5 new (Tab-10, Tab-11, Tab-12 and 2 more)")
        self.scanner.error = "This computer isn't connected to a network."
        self.assertEqual(server.scan_line(self.scanner), "Scan failed: This computer isn't connected to a network.")


class Channels(unittest.TestCase):
    """/api/channels: alert channels added, tested, changed and removed; secrets never leave the server."""

    def setUp(self):
        self.fake = Fake()
        self.addCleanup(self.fake.close)
        store = Store(None)
        self.secrets_file = support.SANDBOX / self.id() / "secrets.json"
        self.scanner = Scanner(store=store, server=True, alerts=Alerts(store, self.secrets_file))
        self.scanner.addresses = ["http://192.168.1.20:8765"]
        self.dashboard, port, _ = serve(self.scanner)
        self.addCleanup(self.dashboard.server_close)
        self.addCleanup(self.dashboard.shutdown)
        self.client = Client(port)

    def test_add_test_edit_remove(self):
        out = io.StringIO()
        with mock.patch.object(log_mod, "server", True), contextlib.redirect_stdout(out):
            status, raw = self.client.call("POST", "/api/channels", {"action": "add", "kind": "webhook", "name": "Hub",
                                                                   "url": self.fake.url + "/hook/secret-path", "secret": "hmac-key-1234"})[::2]
            self.assertEqual(status, 200)
            shown = json.loads(raw)["alerts"]
            self.assertEqual(shown["auto"], "http://192.168.1.20:8765")
            channel = shown["channels"][0]
            self.assertEqual((channel["name"], channel["url"], channel["secret"], channel["site"], channel["last"]),
                             ("Hub", "••••path", "••••1234", self.fake.url, None))
            self.assertEqual(self.client.post("/api/channels", {"action": "test", "id": channel["id"]}), (200, {"ok": True, "text": "Sent"}))
            sent = json.loads(self.fake.got[0]["body"])
            self.assertEqual((sent["event"], sent["link"], self.fake.got[0]["path"]), ("test", "http://192.168.1.20:8765", "/hook/secret-path"))
            status, state = self.client.post("/api/channels", {"action": "edit", "id": channel["id"], "name": "Home hub"})
            self.assertEqual((status, state["alerts"]["channels"][0]["name"]), (200, "Home hub"))
            status, state = self.client.post("/api/channels", {"action": "remove", "id": channel["id"]})
            self.assertEqual((status, state["alerts"]["channels"]), (200, []))
        text = out.getvalue()
        self.assertIn("Alert channel added: webhook (127.0.0.1)", text)
        for secret in ("secret-path", "hmac-key-1234", "/hook"):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, raw.decode("utf-8"))

    def test_problems_name_the_field(self):
        self.assertEqual(self.client.post("/api/channels", {"action": "add", "kind": "ntfy", "topic": "no spaces"}),
                         (400, {"error": "Type a topic. Use only letters, numbers, - and _, at most 64 characters.", "field": "topic"}))
        self.assertEqual(self.client.post("/api/channels", {"action": "fly"}), (400, {"error": "That alert channel could not be read."}))
        self.assertEqual(self.client.post("/api/channels", {"action": "test", "kind": "ntfy", "server": self.fake.url, "topic": "t"}),
                         (200, {"ok": True, "text": "Sent"}))                # a test before saving: what the form holds
        self.scanner.alerts = None
        self.assertEqual(self.client.post("/api/channels", {"action": "link", "link": ""})[0], 400)

    def test_secrets_never_in_state_export_or_reports(self):
        self.client.post("/api/channels", {"action": "add", "kind": "ntfy", "server": self.fake.url, "topic": "claritynet-private-topic",
                                         "token": "tk_never_shown_7890"})
        self.client.post("/api/channels", {"action": "link", "link": "http://nas.home:8765"})
        status, _, state = self.client.call("GET", "/api/state")
        self.assertNotIn("tk_never_shown_7890", state.decode("utf-8"))
        self.assertEqual(json.loads(state)["alerts"]["channels"][0]["token"], "••••7890")
        self.assertNotIn("channels", json.loads(state)["settings"])
        _, _, export = self.client.call("GET", "/api/export")
        for text in (export.decode("utf-8"), server.page_for(self.scanner.snapshot())):
            for secret in ("tk_never_shown_7890", "7890", "claritynet-private-topic", "nas.home", '"alerts":'):
                self.assertNotIn(secret, text)
        self.assertIn("tk_never_shown_7890", self.secrets_file.read_text(encoding="utf-8"))


class Health(unittest.TestCase):
    """/healthz needs no header or sign-in, says only ok and why, and HEAD has no body."""

    def setUp(self):
        self.scanner = Scanner(store=Store(None), server=True)
        self.dashboard, port, _ = serve(self.scanner)
        self.addCleanup(self.dashboard.server_close)
        self.addCleanup(self.dashboard.shutdown)
        self.client = Client(port)

    def test_ok_and_not_ok(self):
        status, headers, raw = self.client.call("GET", "/healthz", api=False, headers={"Host": "localhost:8765"})
        self.assertEqual((status, json.loads(raw), headers["Cache-Control"]), (200, {"ok": True}, "no-store"))
        self.scanner.devices, self.scanner.error, self.scanner.scans = [raw_device()], "No network at 192.168.1.2.", 1
        status, _, raw = self.client.call("GET", "/healthz?from=kuma", api=False)
        self.assertEqual((status, json.loads(raw)), (503, {"ok": False, "why": "The last scan failed"}))   # no address, no devices
        self.assertEqual(set(json.loads(raw)), {"ok", "why"})

    def test_a_newer_version_is_named_and_nothing_else(self):
        """#21: "update" when one is out, "update_level" only for a security fix; nothing else about updates."""
        self.scanner.updater = mock.Mock()
        self.scanner.updater.latest.return_value = {"version": "1.2.0", "level": "important", "reason": "x", "notes": ["y"]}
        self.assertEqual(json.loads(self.client.call("GET", "/healthz", api=False)[2]), {"ok": True, "update": "1.2.0"})
        self.scanner.updater.latest.return_value = {"version": "1.2.1", "level": "critical", "reason": "x", "notes": []}
        self.assertEqual(json.loads(self.client.call("GET", "/healthz", api=False)[2]),
                         {"ok": True, "update": "1.2.1", "update_level": "critical"})
        self.scanner.error, self.scanner.scans = "No network.", 1
        self.assertEqual(json.loads(self.client.call("GET", "/healthz", api=False)[2]),
                         {"ok": False, "why": "The last scan failed", "update": "1.2.1", "update_level": "critical"})
        self.scanner.updater.latest.return_value = None
        self.assertEqual(json.loads(self.client.call("GET", "/healthz", api=False)[2]), {"ok": False, "why": "The last scan failed"})

    def test_head_has_no_body(self):
        status, headers, raw = self.client.call("HEAD", "/healthz", api=False)
        self.assertEqual((status, raw, headers["Content-Type"]), (200, b"", "application/json; charset=utf-8"))
        self.assertEqual(self.client.call("HEAD", "/api/state", api=False)[0], 404)

    def test_quick(self):
        started = time.monotonic()
        self.assertEqual(self.client.call("GET", "/healthz", api=False)[0], 200)
        self.assertLess(time.monotonic() - started, 0.5)          # 100 ms is the aim; CI machines are slower


class Logs(unittest.TestCase):
    def test_settings_changes_log_names_not_values(self):
        scanner = Scanner(store=Store(None), server=True)
        dashboard, port, _ = serve(scanner)
        self.addCleanup(dashboard.server_close)
        self.addCleanup(dashboard.shutdown)
        with mock.patch.object(scanner, "start"), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(Client(port).post("/api/settings", {"internet": "cloudflare", "gone": 20, "x\nINFO fake": 1})[0], 200)
        line = out.getvalue()
        self.assertRegex(line, r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d  INFO  Settings changed by owner: gone, internet\n$")
        for secret in ("cloudflare", "1.1.1.1", "20", "fake"):
            self.assertNotIn(secret, line.split("INFO", 1)[1])


class Page(unittest.TestCase):
    def test_page_is_whole_and_offline(self):
        page = server.page_for({"devices": [], "note": "</script>"})
        self.assertNotIn("/*APP_CSS*/", page)
        self.assertNotIn("/*APP_JS*/", page)
        self.assertNotIn('</script>"', page)                           # the snapshot can't end the script early
        self.assertIn("font/woff2;base64,", page)
        self.assertIn('<p class="made-with" id="made-with" hidden></p>', page)   # filled in saved reports only
        self.assertNotIn("googleapis", page)
        for name in server.JS_FILES + server.CSS_FILES:
            self.assertIn("SPDX-License-Identifier: Apache-2.0", server.read_web(name), name)

    def test_bug_report_link_fills_only_fields_the_form_has(self):
        # #81: "Report a bug" fills the GitHub form by its field ids; a renamed field or option would be left empty.
        forms = support.ROOT / ".github" / "ISSUE_TEMPLATE"
        form = (forms / "bug_report.yml").read_text(encoding="utf-8")
        js = server.read_web("settings.js")
        for name in re.findall(r"template[=:] ?\"?([\w.]+\.yml)", js):
            self.assertTrue((forms / name).is_file(), name)
        ids = set(re.findall(r"^\s+id: (\w+)$", form, re.M))
        sent = {"version"} | set(re.findall(r'query\.set\("(\w+)"', js))
        self.assertEqual({"version", "system", "install"}, sent)
        self.assertLessEqual(sent, ids)
        options = re.search(r"id: install\n.*?options:\n((?: +- [^\n]*\n)+)", form, re.S).group(1)
        options = {line.strip()[2:] for line in options.splitlines()}
        install = re.search(r"const FORM_INSTALL = \{(.*?)\};", js, re.S).group(1)
        self.assertLessEqual(set(re.findall(r': "([^"]+)"', install)), options)
        ways = set(re.findall(r'_way\("([a-z-]+)"', (support.ROOT / "src/claritynet/update.py").read_text(encoding="utf-8")))
        ways |= {"installer-user", "installer-all"}
        self.assertLessEqual(set(re.findall(r'"?([a-z-]+)"?: "', install)), ways)

    def test_help_and_feedback_shows_in_about_and_family_view(self):
        # #81: About and updates and Family view (flatPage) both show the help links and the star card.
        js = server.read_web("settings.js")
        self.assertIn('about: () => [group("about", "", aboutCard(), "", true), ...helpGroups()],', js)
        self.assertRegex(re.search(r"function flatPage\(\) \{.*?\n\}", js, re.S).group(0), r"\.\.\.helpGroups\(\)")
        page = server.page_for()
        for text in ("Help and feedback", "Report a bug", "Star on GitHub", "Report it in private"):
            self.assertIn(text, page)

    def test_whats_new_in_this_version_is_inside_the_page(self):
        # Settings > About and updates: the notes of the running version, from the build (web/release-notes.json).
        def notes(data):
            server.release_notes.cache_clear()
            raw = data if isinstance(data, bytes) else json.dumps(data).encode("utf-8")
            with mock.patch.object(server, "web_file", side_effect=lambda name: raw if name == "release-notes.json" else real(name)):
                return server.page_for()
        real = server.web_file
        self.addCleanup(server.release_notes.cache_clear)
        line = "Health check at `/healthz` </script>"
        grouped = [{"title": "Server mode", "notes": [line]}]
        page = notes({"version": server.__version__, "notes": [line], "sections": grouped})
        self.assertIn("const NOTES = " + json.dumps(grouped).replace("<", "\\u003c") + ";", page)
        self.assertNotIn("</script>\"", page)
        plain = notes({"version": server.__version__, "notes": [line], "sections": []})     # no headings: no title made up
        self.assertIn("const NOTES = " + json.dumps([{"title": "", "notes": [line]}]).replace("<", "\\u003c") + ";", plain)
        for other in ({"version": "0.9.0", "notes": [line]}, {"version": server.__version__, "notes": "x"}, [line], b"{broken"):
            self.assertIn("const NOTES = [];", notes(other))                    # another version's file, or a bad one
        with mock.patch.object(server, "web_file", side_effect=FileNotFoundError):
            server.release_notes.cache_clear()
            self.assertEqual(server.release_notes(), [])                         # a source checkout has none
        js = server.read_web("settings.js") + server.read_web("updates.js")
        self.assertIn('NOTES.length ? `<button class="ab-notes" type="button" data-upd="mine" aria-haspopup="dialog">Release notes</button>`', js)
        self.assertIn('(group.title ? `<h3>${esc(group.title)}</h3>` : "")', js)        # a heading only when the notes have one
        self.assertIn('`<li>${noteHTML(n)}</li>`', js)
        self.assertIn('esc(noteLine(line)).replace(/`([^`]+)`/g, "<code>$1</code>")', js)   # escaped first, then code

    def test_windows_approval_is_never_promised_and_its_icon_shows_only_on_windows(self):
        # An administrator account with Windows' default settings may get no prompt: the page says "may ask".
        page = server.page_for()
        self.assertNotRegex(page, r"(?<!If )Windows asks for( administrator)? approval")
        self.assertIn("Windows may ask for approval.", page)
        tip = re.search(r"servermode: \(\) => \[.*?\]\)?,\n", page, re.S).group(0)
        self.assertIn('S.platform === "Windows" ? ["- A small icon in the notification area', tip)

    def test_every_detail_width_has_a_grid_rule(self):
        # A saved report has no settings card, so Identity and Activity use c6.
        css = "".join(server.read_web(name) for name in server.CSS_FILES)
        widths = set(re.findall(r"\bc\d{1,2}\b", server.read_web("detail.js")))
        self.assertIn("c6", widths)
        for cls in widths:
            self.assertTrue("." + cls + "{grid-column:" in css, cls)

    def test_phone_offer_follows_the_radar_size(self):
        """At 320 px the mini radar is smaller; the card under it spans the row with the radar's own width, not a
        fixed one (a fixed 126 px made the page 23 px too wide)."""
        css = server.read_web("mobile.css")
        self.assertIn(".watch-offer{width:calc(100% + var(--dial) + 14px)", css)
        self.assertIn(".dial{justify-self:end;width:var(--dial)", css)
        self.assertEqual(re.findall(r"--dial:(\d+)px", css), ["112", "92"])   # phones, then 380 px and less



class Signed(unittest.TestCase):
    """A server-mode dashboard with sign-in on a free port, its Auth in a folder of its own, and helpers."""

    def setUp(self):
        for patcher in (mock.patch.object(auth, "SCRYPT", (2 ** 10, 8, 1)), mock.patch.object(auth, "RECOVERY_SCRYPT", (2 ** 10, 8, 1)),
                        mock.patch.object(auth, "log")):
            patcher.start()
            self.addCleanup(patcher.stop)
        folder = support.SANDBOX / f"signin-{self.id()}"
        self.scanner = Scanner(store=Store(None), server=True)
        self.scanner.devices = [raw_device(host="Living-Room-TV.lan")]
        self.scanner.network = {"cidr": "192.168.1.0/24"}
        self.auth = Auth(folder)
        self.dashboard = DashboardServer(0, self.scanner, key="local-key", auth=self.auth)
        self.thread = threading.Thread(target=self.dashboard.serve_forever, daemon=True)
        self.thread.start()
        self.client = Client(self.dashboard.server_address[1])
        self.addCleanup(self.dashboard.server_close)
        self.addCleanup(self.dashboard.shutdown)

    def remote(self):
        """Requests as if from another device at home (the test client is on 127.0.0.1)."""
        patcher = mock.patch.object(server.Handler, "loopback", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def setup(self, **body):
        status, headers, raw = self.client.call("POST", "/api/setup", dict({"password": GOOD}, **body))
        return status, headers, json.loads(raw)

    def signed_in(self):
        status, headers, _ = self.setup()
        self.assertEqual(status, 200)
        return {"Cookie": headers["Set-Cookie"].split(";")[0]}

    def login(self, agent=""):
        status, headers, _ = self.client.call("POST", "/api/login", {"password": GOOD}, headers={"User-Agent": agent} if agent else None)
        self.assertEqual(status, 200)
        return {"Cookie": headers["Set-Cookie"].split(";")[0]}

    PHONE = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"


class SignIn(Signed):
    """Server mode with sign-in: setup, then every route needs a session (or the command line's key)."""

    def test_before_setup_only_the_setup_page(self):
        status, headers, page = self.client.call("GET", "/", api=False)
        self.assertEqual((status, headers["Cache-Control"]), (200, "no-store"))
        self.assertIn(b'{"kind": "setup", "code": false, "plain": false}', page)               # from the server itself: no code
        self.assertNotIn(b"SNAPSHOT", page)
        self.assertNotIn(b"Living-Room", page)
        self.assertEqual(self.client.call("GET", "/api/state"), (401, mock.ANY, b'{"error": "Set up first."}'))
        self.remote()
        self.assertIn(b'{"kind": "setup", "code": true, "plain": false}', self.client.call("GET", "/", api=False)[2])

    def test_setup_signs_in_and_closes(self):
        status, headers, answer = self.setup()
        self.assertEqual((status, answer), (200, {"ok": True}))
        self.assertRegex(headers["Set-Cookie"], r"^claritynet_sid=[\w-]{43}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000$")
        cookie = {"Cookie": headers["Set-Cookie"].split(";")[0]}
        self.assertEqual(self.client.call("GET", "/api/state", headers=cookie)[0], 200)
        status, _, page = self.client.call("GET", "/", api=False, headers=cookie)
        self.assertIn(b"const SNAPSHOT = null;", page)                          # the dashboard
        self.assertEqual(self.setup()[0], 409)
        auth.log.assert_called_once_with("INFO", "Owner password set. Setup is closed.")
        self.assertIn(b'{"kind": "signin", "code": false, "plain": false}', self.client.call("GET", "/", api=False)[2])

    def test_remote_setup_needs_the_code(self):
        code = self.auth.new_code()
        self.remote()
        self.assertEqual(self.setup(), (400, mock.ANY, {"error": "That setup code is not right.", "field": "code"}))
        self.assertEqual(self.setup(code="WRONG")[0], 400)
        self.assertEqual(self.setup(code=code)[0], 200)
        self.assertEqual(self.setup(code=code)[0], 409)                          # the code no longer works

    def test_every_route_needs_a_session(self):
        for path in [*server.Handler.POST, "/api/quit"]:
            if path in server.OPEN:
                continue
            self.assertEqual(self.client.call("POST", path, {})[0], 401, path)
        for path in ("/api/state", "/api/export"):
            self.assertEqual(self.client.call("GET", path)[0], 401, path)
        cookie = self.signed_in()
        for path in server.Handler.POST:
            if path not in server.OPEN:
                with mock.patch.object(self.scanner, "start"), mock.patch.object(server, "download_vendors"), \
                        mock.patch.object(server, "log"):
                    self.assertNotEqual(self.client.call("POST", path, {}, headers=cookie)[0], 401, path)
        for path in ("/api/state", "/api/export"):
            self.assertEqual(self.client.call("GET", path, headers=cookie)[0], 200, path)
        self.assertEqual(self.client.call("POST", "/api/quit", {}, headers=cookie)[0], 403)     # a page never stops a server
        self.assertEqual(self.client.call("GET", "/api/state", headers={"Cookie": "claritynet_sid=made-up"})[0], 401)

    def test_sign_in_page_has_no_device_data(self):
        self.auth.set(GOOD)
        status, _, page = self.client.call("GET", "/", api=False)
        self.assertEqual(status, 200)
        self.assertIn(b'{"kind": "signin", "code": false, "plain": false}', page)
        for secret in (b"SNAPSHOT", b"Living-Room", b"192.168.1.50", b"00:11:32", b"\"able\", \"ace\""):
            self.assertNotIn(secret, page)

    def test_sign_in_new_id_each_time_and_sign_out(self):
        self.auth.set(GOOD)
        status, headers, raw = self.client.call("POST", "/api/login", {"password": "not the right one at all", "keep": True})
        self.assertEqual((status, json.loads(raw)["error"], "Set-Cookie" in headers), (401, "That password is not right.", False))
        status, headers, _ = self.client.call("POST", "/api/login", {"password": GOOD, "keep": False})
        self.assertEqual((status, headers["Set-Cookie"].endswith("Path=/")), (200, True))       # not kept: no Max-Age
        first = {"Cookie": headers["Set-Cookie"].split(";")[0]}
        status, headers, _ = self.client.call("POST", "/api/login", {"password": GOOD}, headers=first)
        second = {"Cookie": headers["Set-Cookie"].split(";")[0]}
        self.assertNotEqual(first, second)
        self.assertEqual(self.client.call("GET", "/api/state", headers=first)[0], 401)          # the old ID ended
        self.assertEqual(self.client.call("GET", "/api/state", headers=second)[0], 200)
        status, headers, _ = self.client.call("POST", "/api/logout", {}, headers=second)
        self.assertEqual((status, headers["Set-Cookie"]), (200, "claritynet_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"))
        self.assertEqual(self.client.call("GET", "/api/state", headers=second)[0], 401)
        self.assertEqual(self.client.call("POST", "/api/login", {"keep": True})[0], 400)

    def test_too_many_wrong_passwords_wait(self):
        self.auth.set(GOOD)
        for _ in range(5):
            self.assertEqual(self.client.call("POST", "/api/login", {"password": "not the right one at all"})[0], 401)
        status, headers, raw = self.client.call("POST", "/api/login", {"password": GOOD})
        self.assertEqual((status, headers["Retry-After"], json.loads(raw)), (429, "30", {"error": "Too many tries.", "field": "password", "wait": 30}))
        self.assertNotIn("Set-Cookie", headers)
        auth.log.assert_called_once_with("WARN", "Too many wrong tries from 127.0.0.1: it must wait 30 s before the next one.")

    def test_wrong_setup_codes_wait(self):
        code = self.auth.new_code()
        self.remote()
        for _ in range(5):
            self.assertEqual(self.setup(code="ZZZZ-ZZZZ")[0], 400)
        status, headers, answer = self.setup(code=code)
        self.assertEqual((status, headers["Retry-After"], answer["field"], answer["wait"]), (429, "30", "code", 30))

    def test_cookie_needs_the_dashboard_header(self):
        cookie = self.signed_in()
        self.assertEqual(self.client.call("GET", "/api/state", api=False, headers=cookie)[0], 404)
        self.assertEqual(self.client.call("POST", "/api/scan", {}, api=False, headers=cookie)[0], 403)

    def test_command_line_key_only_from_this_computer(self):
        key = {"X-ClarityNet-Key": "local-key"}
        self.assertEqual(self.client.call("GET", "/api/state", headers=key)[0], 200)            # a second start finds it
        self.assertEqual(self.client.call("GET", "/api/state", headers={"X-ClarityNet-Key": "nope"})[0], 401)
        self.remote()
        self.assertEqual(self.client.call("GET", "/api/state", headers=key)[0], 401)
        self.assertEqual(self.client.call("POST", "/api/quit", {}, headers=key)[0], 401)
        self.assertTrue(self.thread.is_alive())

    def listed(self, cookie):
        status, _, raw = self.client.call("POST", "/api/sessions", {}, headers=cookie)
        self.assertEqual(status, 200)
        return json.loads(raw)["sessions"]

    def test_sessions_list_shows_devices_never_secrets(self):
        self.auth.set(GOOD)
        laptop, phone = self.login(), self.login(self.PHONE)
        rows = self.listed(laptop)
        self.assertEqual([(r["device"], r["address"], r["current"]) for r in rows],
                         [("Browser on unknown system", "127.0.0.1", True), ("Chrome on Android", "127.0.0.1", False)])
        self.assertEqual(set(rows[0]), {"id", "device", "address", "last", "role", "current"})
        raw = self.client.call("POST", "/api/sessions", {}, headers=laptop)[2].decode()
        for cookie in (laptop, phone):
            token = cookie["Cookie"].split("=", 1)[1]
            self.assertNotIn(token, raw)
            self.assertNotIn(auth.digest(token), raw)

    def test_sign_out_one_others_or_this_device(self):
        self.auth.set(GOOD)
        laptop, phone, tablet = self.login(), self.login(self.PHONE), self.login()
        phone_id = self.listed(phone)[0]["id"]
        status, _, raw = self.client.call("POST", "/api/sessions/end", {"id": phone_id}, headers=laptop)
        self.assertEqual((status, len(json.loads(raw)["sessions"])), (200, 2))
        self.assertEqual(self.client.call("GET", "/api/state", headers=phone)[0], 401)          # at once
        status, headers, raw = self.client.call("POST", "/api/sessions/end", {"others": True}, headers=laptop)
        self.assertEqual((status, [r["current"] for r in json.loads(raw)["sessions"]], "Set-Cookie" in headers), (200, [True], False))
        self.assertEqual(self.client.call("GET", "/api/state", headers=tablet)[0], 401)
        mine = self.listed(laptop)[0]["id"]
        status, headers, raw = self.client.call("POST", "/api/sessions/end", {"id": mine}, headers=laptop)
        self.assertEqual((status, json.loads(raw), headers["Set-Cookie"]), (200, {"sessions": []}, auth.cookie("", 0)))
        self.assertEqual(self.client.call("GET", "/api/state", headers=laptop)[0], 401)
        for body in ({}, {"id": 5}, {"others": "yes"}):
            self.assertEqual(self.client.call("POST", "/api/sessions/end", body, headers=self.login())[0], 400, body)

    def test_change_password(self):
        self.auth.set(GOOD)
        here, other = self.login(), self.login(self.PHONE)
        status, _, raw = self.client.call("POST", "/api/password", {"current": "not the right one at all", "new": "a brand new pass phrase"}, headers=here)
        self.assertEqual((status, json.loads(raw)), (400, {"error": "Your current password is not right.", "field": "current"}))
        status, _, raw = self.client.call("POST", "/api/password", {"current": GOOD, "new": "short"}, headers=here)
        self.assertEqual((status, json.loads(raw)["field"]), (400, "new"))
        status, headers, raw = self.client.call("POST", "/api/password", {"current": GOOD, "new": "a brand new pass phrase"}, headers=here)
        self.assertEqual((status, json.loads(raw)), (200, {"ok": True}))
        renewed = {"Cookie": headers["Set-Cookie"].split(";")[0]}
        self.assertTrue(headers["Set-Cookie"].endswith("Max-Age=2592000"))                    # still kept
        self.assertEqual([self.client.call("GET", "/api/state", headers=c)[0] for c in (here, other, renewed)], [401, 401, 200])
        self.assertEqual(self.client.call("POST", "/api/login", {"password": GOOD})[0], 401)
        self.assertEqual(self.client.call("POST", "/api/login", {"password": "a brand new pass phrase"})[0], 200)

    def test_wrong_current_passwords_wait(self):
        self.auth.set(GOOD)
        here = self.login()
        for _ in range(5):
            self.assertEqual(self.client.call("POST", "/api/password", {"current": "not the right one at all", "new": "a brand new pass phrase"}, headers=here)[0], 400)
        status, headers, raw = self.client.call("POST", "/api/password", {"current": GOOD, "new": "a brand new pass phrase"}, headers=here)
        self.assertEqual((status, headers["Retry-After"], json.loads(raw)["field"]), (429, "30", "current"))
        self.assertEqual(self.client.call("GET", "/api/state", headers=here)[0], 200)          # still signed in

    def test_passphrase(self):
        cookie = self.signed_in()
        words = json.loads(self.client.call("POST", "/api/passphrase", {}, headers=cookie)[2])["passphrase"].split("-")
        self.assertEqual(len(words), 4)
        self.assertTrue(set(words) <= set(server.words()))


class AskAgain(Signed):
    """ASVS 7.5.1: a new access token, a family password and turning two-step on need the owner password again, so a
    browser left signed in can't hand out a way back in."""

    CHANGES = (("/api/tokens/new", {"name": "Script", "rights": "change", "days": 0}),
               ("/api/viewer", {"password": "kettle-meadow-lantern-pebble"}),
               ("/api/two-step", {"action": "begin"}))

    def test_needs_the_owner_password(self):
        cookie = self.signed_in()
        for path, body in self.CHANGES:
            for current, said in ((None, "Type your password."), ("not the right one at all", "Your password is not right.")):
                sent = dict(body, **({"current": current} if current else {}))
                status, _, raw = self.client.call("POST", path, sent, headers=cookie)
                self.assertEqual((status, json.loads(raw)), (400, {"error": said, "field": "current"}), path)
        state = json.loads(self.client.call("GET", "/api/state", headers=cookie)[2])
        self.assertEqual((self.auth.tokens.public(), state["family"], state["two_step"]["on"], self.auth.new_two), ([], False, False, None))
        self.assertEqual(sum(e.get("count", 1) for e in self.auth.security.page()[0] if e["event"] == "failed"), 3)   # wrong ones count
        for path, body in self.CHANGES:
            self.assertEqual(self.client.call("POST", path, dict(body, current=GOOD), headers=cookie)[0], 200, path)
        self.assertEqual(self.client.call("POST", "/api/viewer", {"off": True}, headers=cookie)[0], 200)      # less access: no


class AlertAction(Signed):
    """#44: "It's mine" on a phone alert: /api/alert-action {"code"}, no session; each code once, for its device."""
    TV = "aa:bb:cc:dd:ee:01"

    def setUp(self):
        super().setUp()
        self.scanner.alerts = Alerts(self.scanner.store, server=True)
        self.scanner.store.seen([support.found(NAS, ip="192.168.1.50"), support.found(self.TV, ip="192.168.1.60")],
                                time.time(), "net", "192.168.1.0/24")
        self.auth.set(GOOD)

    def tap(self, code, headers=None):
        status, _, raw = self.client.call("POST", "/api/alert-action", {"code": code}, headers=headers)
        return status, json.loads(raw)

    def test_marks_only_its_device_known_once_without_a_session(self):
        code = self.scanner.alerts._code_for(NAS)
        self.assertEqual(self.tap(code), (200, {"ok": True}))
        self.assertTrue(self.scanner.store.get(NAS).get("known"))
        self.assertFalse(self.scanner.store.get(self.TV).get("known"))         # device B is never touched
        self.assertEqual(self.tap(code), (410, {"error": "Already done.", "field": ""}))
        entry = self.auth.security.page()[0][0]
        self.assertEqual((entry["event"], entry["who"], entry["what"]), ("alert_known", "", "Living-Room-TV"))
        self.scanner.store.update(self.TV, {"known": True})                    # marked in the dashboard first: fine
        self.assertEqual(self.tap(self.scanner.alerts._code_for(self.TV)), (200, {"ok": True}))

    def test_too_old_gone_and_unreadable(self):
        old = self.scanner.alerts._code_for(NAS)
        with mock.patch.object(auth.time, "time", return_value=time.time() + auth.ACTION_LIFE + 1):
            self.assertEqual(self.tap(old), (410, {"error": "This alert is too old.", "field": ""}))
        gone = self.scanner.alerts._code_for(self.TV)
        self.scanner.store.forget(self.TV)
        self.assertEqual(self.tap(gone), (410, {"error": "That device is gone.", "field": ""}))
        self.assertEqual(self.tap(gone)[0], 410)                               # used up
        for body in ({"code": 5}, {}, {"code": ""}):
            self.assertEqual(self.client.call("POST", "/api/alert-action", body)[0], 400, body)
        self.assertEqual(self.client.call("POST", "/api/alert-action", {"code": "x"}, api=False)[0], 403)   # no X-ClarityNet
        self.assertEqual(self.client.call("POST", "/api/alert-action", {"code": "x"}, headers={"Origin": "https://ntfy.sh"})[0], 403)

    def test_wrong_codes_are_throttled_and_logged(self):
        for _ in range(auth.FREE_TRIES - 1):
            self.assertEqual(self.tap("guess")[0], 410)
        status, _, raw = self.client.call("POST", "/api/alert-action", {"code": "guess"})
        self.assertEqual(status, 410)                                          # the 5th starts a wait
        status, headers, raw = self.client.call("POST", "/api/alert-action", {"code": self.scanner.alerts._code_for(NAS)})
        self.assertEqual((status, headers["Retry-After"]), (429, str(auth.FIRST_WAIT)))
        self.assertFalse(self.scanner.store.get(NAS).get("known"))
        self.assertIn("action_failed", [e["event"] for e in self.auth.security.page()[0]])

    def test_desktop_mode_has_no_such_route(self):
        dashboard, port, _ = serve(Scanner(store=Store(None)))
        self.addCleanup(dashboard.server_close)
        self.addCleanup(dashboard.shutdown)
        self.assertEqual(Client(port).post("/api/alert-action", {"code": "x"})[0], 404)


class SecurityActivity(Signed):
    """#35: Settings > Security > Activity (/api/security-log), owner only, 20 at a time; what the routes log."""

    def log(self, cookie, before=None):
        status, _, raw = self.client.call("POST", "/api/security-log", {} if before is None else {"before": before}, headers=cookie)
        self.assertEqual(status, 200)
        return json.loads(raw)

    def test_owner_only_and_paged_newest_first(self):
        self.assertEqual(self.client.call("POST", "/api/security-log", {})[0], 401)
        cookie = self.signed_in()
        for n in range(25):
            self.auth.security.add("signin", "owner", "192.168.1.9", f"Device {n}")
        first = self.log(cookie)
        self.assertEqual((len(first["entries"]), first["entries"][0]["device"], first["more"]), (20, "Device 24", True))
        self.assertEqual(set(first["entries"][0]), {"at", "event", "who", "address", "device"})
        second = self.log(cookie, first["entries"][-1]["at"])
        self.assertEqual(([e["event"] for e in second["entries"]][-1], second["more"]), ("setup", False))   # 5 more and the setup
        for bad in ({"before": "x"}, {"before": True}, []):
            self.assertEqual(self.client.call("POST", "/api/security-log", bad, headers=cookie)[0], 400, bad)

    def test_sign_outs_and_alert_channels_are_logged(self):
        self.auth.set(GOOD)
        laptop, phone = self.login(), self.login(self.PHONE)
        rows = json.loads(self.client.call("POST", "/api/sessions", {}, headers=laptop)[2])["sessions"]
        self.client.call("POST", "/api/sessions/end", {"id": rows[1]["id"]}, headers=laptop)
        other = self.login()
        self.client.call("POST", "/api/sessions/end", {"others": True}, headers=laptop)
        self.scanner.alerts = Alerts(self.scanner.store)
        hook = {"action": "add", "kind": "webhook", "name": "Home Assistant", "url": "https://ha.example/api/webhook/secret-path"}
        self.assertEqual(self.client.call("POST", "/api/channels", hook, headers=laptop)[0], 200)
        channel = self.scanner.alerts.channels()[0]["id"]
        self.client.call("POST", "/api/channels", {"action": "remove", "id": channel}, headers=laptop)
        self.client.call("POST", "/api/logout", {}, headers=laptop)
        self.client.call("POST", "/api/logout", {}, headers=other)              # ended already: nothing to log
        entries = self.log(self.login())["entries"]
        self.assertEqual([(e["event"], e.get("what", "")) for e in reversed(entries)], [
            ("signin", ""), ("signin", ""), ("ended", "Chrome on Android"), ("signin", ""), ("others", ""),
            ("channel_added", "Home Assistant"), ("channel_removed", "Home Assistant"), ("signout", ""), ("signin", "")])
        self.assertNotIn("secret-path", json.dumps(entries))
        self.assertNotIn(phone["Cookie"].split("=", 1)[1], (self.auth.security.path).read_text(encoding="utf-8"))

    def test_new_device_alert_only_when_on_and_only_once(self):
        self.auth.set(GOOD)
        self.scanner.alerts = mock.Mock()
        self.login(self.PHONE)
        self.scanner.alerts.send.assert_not_called()                             # off by default
        self.scanner.store.configure({"rules": {"signin": True}})
        self.scanner.store.set_alerting(alert_link="http://192.168.1.20:8765")
        self.login("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1")
        sent = self.scanner.alerts.send.call_args[0][0]
        self.assertEqual((sent[0]["event"], sent[0]["signin"]), ("signin", {"device": "Safari on iPhone", "address": "127.0.0.1"}))
        self.assertEqual(sent[0]["link"], "http://192.168.1.20:8765/#settings/security/devices")   # where it can be signed out
        self.login(self.PHONE)                                                   # signed in before (while the alert was off)
        self.login("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1")
        self.assertEqual(self.scanner.alerts.send.call_count, 1)


class AccessTokens(Signed):
    """#37: tokens made in Settings, Authorization: Bearer, rights, the v1 read API."""

    def make(self, cookie, rights="read", name="Home Assistant", days=30):
        status, _, raw = self.client.call("POST", "/api/tokens/new", {"name": name, "rights": rights, "days": days, "current": GOOD}, headers=cookie)
        self.assertEqual(status, 200)
        return json.loads(raw)

    def bearer(self, token, method="GET", path="/api/v1/devices", body=None, cookie=None):
        headers = {"Authorization": f"Bearer {token}", **(cookie or {})}
        return self.client.call(method, path, body, api=False, headers=headers)

    def test_make_list_remove_never_shows_the_token_again(self):
        cookie = self.signed_in()
        made = self.make(cookie)
        self.assertRegex(made["token"], r"^cn_[0-9A-Za-z]{43}$")
        listed = json.loads(self.client.call("POST", "/api/tokens", {}, headers=cookie)[2])["tokens"]
        self.assertEqual([(t["name"], t["rights"]) for t in listed], [("Home Assistant", "read")])
        self.assertEqual(set(listed[0]), {"id", "name", "rights", "made", "ends", "used"})
        self.assertNotIn(made["token"], json.dumps(listed))
        self.assertEqual(self.bearer(made["token"])[0], 200)
        status, _, raw = self.client.call("POST", "/api/tokens/remove", {"id": made["id"]}, headers=cookie)
        self.assertEqual((status, json.loads(raw)), (200, {"tokens": []}))
        self.assertEqual(self.bearer(made["token"])[0], 401)                    # at once
        self.assertEqual(self.client.call("POST", "/api/tokens/remove", {"id": made["id"]}, headers=cookie)[0], 400)
        for bad in ({"name": "x", "rights": "admin", "days": 30, "current": GOOD}, {"name": "x", "rights": "read", "days": 7, "current": GOOD}):
            self.assertEqual(self.client.call("POST", "/api/tokens/new", bad, headers=cookie)[0], 400, bad)
        status, _, raw = self.client.call("POST", "/api/tokens/new", {"name": " ", "rights": "read", "days": 30, "current": GOOD}, headers=cookie)
        self.assertEqual((status, json.loads(raw)["field"]), (400, "name"))
        events = [(e["event"], e.get("what")) for e in self.auth.security.page()[0]]
        self.assertEqual(events[:3], [("token_failed", None), ("token_removed", "Home Assistant"), ("token_new", "Home Assistant")])
        self.assertNotIn(made["token"], self.auth.security.path.read_text(encoding="utf-8"))

    def test_read_token_reads_only(self):
        read = self.make(self.signed_in())["token"]
        self.assertEqual(self.bearer(read, "GET", "/api/v1/events?since=0")[0], 200)
        with mock.patch.object(self.scanner, "start") as scan:
            self.assertEqual(self.bearer(read, "POST", "/api/scan", {})[0], 403)
        scan.assert_not_called()
        self.assertEqual(self.bearer(read, "GET", "/")[0], 403)                 # never the page ...
        self.assertEqual(self.client.call("GET", "/api/state", headers={"Authorization": f"Bearer {read}"})[0], 403)   # ... or its state
        self.assertEqual(self.bearer(read, "GET", "/api/export")[0], 404)

    def test_change_token_changes_without_the_header_but_never_the_owners_things(self):
        cookie = self.signed_in()
        change = self.make(cookie, "change", "Script")["token"]
        with mock.patch.object(self.scanner, "start") as scan:
            self.assertEqual(self.bearer(change, "POST", "/api/scan", {})[0], 200)
        scan.assert_called_once()
        for path in server.SESSION_ONLY:
            self.assertEqual(self.bearer(change, "POST", path, {})[0], 403, path)   # tokens can't make tokens
        self.assertEqual(self.bearer(change, "POST", "/api/quit", {})[0], 403)
        self.assertTrue(self.thread.is_alive())

    def test_only_the_owner_updates(self):
        """#21: starting, cancelling or postponing an update is the owner's: no token may, whatever its rights."""
        cookie = self.signed_in()
        self.scanner.updater = mock.Mock(shown_version="1.1.0", **{"state.return_value": {}})
        for rights in ("read", "change"):
            token = self.make(cookie, rights, f"Script {rights}")["token"]
            for action in ({"action": "install"}, {"action": "cancel"}, {"action": "later", "for": "1h"}):
                self.assertEqual(self.bearer(token, "POST", "/api/update", action)[0], 403, (rights, action))
        self.scanner.updater.act.assert_not_called()
        self.assertEqual(self.client.call("POST", "/api/update", {"action": "install"})[0], 401)     # signed out
        self.assertEqual(self.client.call("POST", "/api/update", {"action": "install"}, headers=cookie)[0], 200)
        self.scanner.updater.act.assert_called_once_with({"action": "install"})

    def test_only_the_owner_backs_up_and_restores(self):
        """#51: a backup holds every name and note, and a restore can replace everything: never with a token."""
        cookie = self.signed_in()
        status, _, raw = self.client.call("GET", "/api/backup", headers=cookie)
        self.assertEqual(status, 200)
        backup = json.loads(raw)
        for rights in ("read", "change"):
            token = self.make(cookie, rights, f"Script {rights}")["token"]
            self.assertEqual(self.client.call("GET", "/api/backup", headers={"Authorization": f"Bearer {token}"})[0], 403, rights)
            self.assertEqual(self.bearer(token, "POST", "/api/restore", {"file": backup, "mode": "preview"})[0], 403, rights)
        self.assertEqual(self.client.call("POST", "/api/restore", {"file": backup, "mode": "preview"})[0], 401)   # signed out
        with mock.patch.object(self.scanner, "start"), mock.patch.object(server, "log") as logged:
            status, _, raw = self.client.call("POST", "/api/restore", {"file": backup, "mode": "add"}, headers=cookie)
        self.assertEqual(status, 200)
        logged.assert_called_once_with("INFO", "Backup restored (added): 0 devices")
        events = [(e["event"], e.get("what")) for e in self.auth.security.page()[0]]
        self.assertEqual(events[0], ("restore", "add"))
        self.assertIn(("backup", None), events)

    def test_cookies_are_ignored_with_a_bearer_header(self):
        cookie = self.signed_in()
        self.assertEqual(self.bearer("cn_wrong", "GET", "/api/v1/devices", cookie=cookie)[0], 401)
        self.assertEqual(self.bearer("cn_wrong", "POST", "/api/scan", {}, cookie=cookie)[0], 401)
        self.assertEqual(self.client.call("GET", "/api/v1/devices", headers=cookie)[0], 200)      # the page's own way still works

    def test_wrong_tokens_wait_like_wrong_passwords(self):
        self.signed_in()
        for _ in range(5):
            status, _, raw = self.bearer("cn_" + "w" * 43)
            self.assertEqual((status, json.loads(raw)["error"]), (401, "That access token is not right, or it was removed or ended."))
        status, headers, raw = self.bearer("cn_" + "w" * 43)
        self.assertEqual((status, headers["Retry-After"], json.loads(raw)["wait"]), (429, "30", 30))
        self.assertEqual(self.client.call("GET", "/api/v1/devices", api=False)[0], 404)  # no token, no header: nothing here

    def test_v1_field_names_are_pinned(self):
        """docs/api.md promises these names; a change here is a change of the API."""
        read = self.make(self.signed_in())["token"]
        device = json.loads(self.bearer(read)[2])["devices"][0]
        self.assertEqual(set(device), {"key", "name", "kind", "ip", "mac", "maker", "online", "last_seen", "known", "watched", "important"})
        self.assertEqual((device["ip"], device["name"], device["online"]), ("192.168.1.50", "Living-Room-TV", True))
        self.scanner.store.events = [(100.0, NAS, "joined"), (200.0, NAS, "left"), (300.0, NAS, "back")]
        status, _, raw = self.bearer(read, "GET", "/api/v1/events?since=150")
        self.assertEqual(status, 200)
        events = json.loads(raw)["events"]
        self.assertEqual([(e["time"], e["event"]) for e in events], [(200.0, "left"), (300.0, "back")])
        self.assertEqual(set(events[0]), {"time", "key", "name", "event"})
        for bad in ("", "?since=", "?since=yesterday", "?since=nan"):
            status, _, raw = self.bearer(read, "GET", "/api/v1/events" + bad)
            self.assertEqual((status, "since" in json.loads(raw)["error"]), (400, True), bad)

    def test_tokens_never_in_logs_or_saved_reports(self):
        cookie = self.signed_in()
        with mock.patch.object(server, "log") as server_log:
            made = self.make(cookie, "change", "Garage script")
            self.bearer(made["token"])
            self.bearer(made["token"] + "x")
        said = repr(auth.log.call_args_list) + repr(server_log.call_args_list)
        self.assertNotIn(made["token"], said)
        page = self.client.call("GET", "/api/export", headers=cookie)[2].decode()
        self.assertNotIn(made["token"], page)
        self.assertNotIn(auth.digest(made["token"]), page)
        self.assertNotIn("Garage script", page)


class Metrics(Signed):
    """#55: /metrics, off by default, then only with an access token."""
    make, bearer = AccessTokens.make, AccessTokens.bearer

    def test_off_404_then_a_token_reads_it(self):
        quiet = mock.patch.object(server, "log")                                      # "Settings changed" lines
        quiet.start()
        self.addCleanup(quiet.stop)
        cookie = self.signed_in()
        read = self.make(cookie)["token"]
        self.assertEqual(self.bearer(read, path="/metrics")[0], 404)                   # off by default
        self.assertEqual(self.client.call("POST", "/api/settings", {"metrics": True}, headers=cookie)[0], 200)
        self.assertIs(self.scanner.store.settings["metrics"], True)
        status, headers, raw = self.client.call("GET", "/metrics", api=False)
        self.assertEqual((status, headers.get("WWW-Authenticate")), (401, "Bearer"))   # no token
        self.assertEqual(self.client.call("GET", "/metrics", headers=cookie)[0], 401)  # a session is not enough
        self.assertEqual(self.bearer(read + "x", path="/metrics")[0], 401)
        status, headers, raw = self.bearer(read, path="/metrics")
        self.assertEqual((status, headers["Content-Type"]), (200, "text/plain; version=0.0.4; charset=utf-8"))
        text = raw.decode()
        self.assertIn('claritynet_devices{state="online"} 1\n', text)
        self.assertIn("claritynet_build_info{", text)
        self.assertNotIn("Living-Room-TV", text)                                      # a visitor: counted, no series
        change = self.make(cookie, "change", "Script")["token"]
        self.assertEqual(self.bearer(change, path="/metrics")[0], 200)
        self.assertEqual(self.client.call("POST", "/api/settings", {"metrics": False}, headers=cookie)[0], 200)
        self.assertEqual(self.bearer(read, path="/metrics")[0], 404)

    def test_desktop_mode_has_no_metrics(self):
        scanner = Scanner(demo=True, store=Store(None))
        scanner.store.settings["metrics"] = True
        dashboard, port, _ = serve(scanner)
        self.addCleanup(dashboard.server_close)
        self.addCleanup(dashboard.shutdown)
        self.assertEqual(Client(port).call("GET", "/metrics", headers={"Authorization": "Bearer cn_x"})[0], 404)

    def test_setting_is_kept_and_read_back_safely(self):
        store = Store(support.SANDBOX / f"{self.id()}.json")
        store.configure({"metrics": True})
        self.assertIs(Store(store.path).load().settings["metrics"], True)
        store.configure({"metrics": "yes"})                                            # not a bool: no change
        self.assertIs(store.settings["metrics"], True)
        store.path.write_text(json.dumps({"settings": {"metrics": "on"}}), encoding="utf-8")
        self.assertIs(Store(store.path).load().settings["metrics"], False)


class HomeScreen(Signed):
    """#52: the manifest and icons open without sign-in and say nothing about the network; only live pages link them."""

    def test_manifest_and_icons_without_sign_in(self):
        self.remote()                                                                  # another device, not set up yet
        status, headers, raw = self.client.call("GET", "/manifest.webmanifest", api=False)
        self.assertEqual((status, headers["Content-Type"]), (200, "application/manifest+json; charset=utf-8"))
        self.assertIn("manifest-src 'self'", headers["Content-Security-Policy"])
        manifest = json.loads(raw)
        self.assertEqual({k: manifest[k] for k in ("name", "short_name", "display", "start_url", "scope")},
                         {"name": "ClarityNet", "short_name": "ClarityNet", "display": "standalone", "start_url": "/", "scope": "/"})
        self.assertEqual((manifest["theme_color"], manifest["background_color"]), ("#F2F3F6", "#F2F3F6"))
        self.assertEqual(manifest["user_preferences"]["color_scheme_dark"], {"background_color": "#11141A", "theme_color": "#11141A"})
        self.assertEqual([(i["src"], i["sizes"], i["purpose"]) for i in manifest["icons"]],
                         [("/icon-192.png", "192x192", "any"), ("/icon-512.png", "512x512", "any"), ("/icon-maskable.png", "512x512", "maskable")])
        self.assertNotIn(b"Living-Room-TV", raw)
        self.assertNotIn(b"192.168", raw)
        for path, size in (("/icon-192.png", 192), ("/icon-512.png", 512), ("/icon-maskable.png", 512), ("/apple-touch-icon.png", 180)):
            status, headers, png = self.client.call("GET", path, api=False)
            self.assertEqual((status, headers["Content-Type"]), (200, "image/png"), path)
            self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n", path)
            self.assertEqual(int.from_bytes(png[16:20], "big"), size, path)
            self.assertEqual(int.from_bytes(png[20:24], "big"), size, path)
        self.assertEqual(self.client.call("GET", "/icon-1024.png", api=False)[0], 404)
        self.assertEqual(self.client.call("GET", "/manifest.webmanifest", api=False, headers={"Host": "evil.example"})[0], 400)

    def test_live_and_sign_in_pages_link_them_saved_reports_do_not(self):
        live = server.page_for(nonce="abc")
        for tag in ('<link rel="manifest" href="/manifest.webmanifest">', '<link rel="apple-touch-icon" href="/apple-touch-icon.png">',
                    '<meta name="theme-color" content="#F2F3F6" media="(prefers-color-scheme: light)"',
                    '<meta name="theme-color" content="#11141A" media="(prefers-color-scheme: dark)"',
                    '<meta name="apple-mobile-web-app-capable" content="yes">', '<meta name="apple-mobile-web-app-title" content="ClarityNet">'):
            self.assertIn(tag, live)
        self.assertNotIn("<!--HOME-->", live)
        report = server.page_for({"devices": []})
        self.assertNotIn("manifest", report)
        self.assertNotIn("apple-touch-icon", report)
        self.assertNotIn("<!--HOME-->", report)
        self.assertIn('rel="manifest"', server.page_for_auth("signin", nonce="abc"))
        status, _, page = self.client.call("GET", "/", api=False)                     # the sign-in page, before setup
        self.assertEqual(status, 200)
        self.assertIn(b'rel="manifest"', page)
        self.assertNotIn(b"serviceWorker", page)                                      # no service worker


FAMILY = "kettle-meadow-lantern-pebble"


class FamilyView(Signed):
    """#38: a family session can look and ping, nothing else; its state leaves out alert channels and files."""

    def family(self, owner):
        status, answer = self.call_json("POST", "/api/viewer", {"password": FAMILY, "current": GOOD}, owner)
        self.assertEqual(status, 200, answer)
        status, headers, raw = self.client.call("POST", "/api/login", {"password": FAMILY})
        self.assertEqual((status, json.loads(raw)), (200, {"ok": True}))
        return {"Cookie": headers["Set-Cookie"].split(";")[0]}

    def call_json(self, method, path, body, headers):
        status, _, raw = self.client.call(method, path, body, headers=headers)
        return status, json.loads(raw) if raw else None

    def test_family_can_only_look_and_ping(self):
        family = self.family(self.signed_in())
        for path in [*server.Handler.POST, "/api/quit"]:              # walks every route: a new one is denied by default
            if path in server.OPEN:
                continue
            with mock.patch.object(self.scanner, "start"), mock.patch.object(server, "download_vendors"):
                status, answer = self.call_json("POST", path, {"key": NAS}, family)
            if path in server.VIEWER_OK:
                self.assertNotEqual(status, 403, path)
            else:
                self.assertEqual((status, answer), (403, {"error": "Viewing only."}), path)
        self.assertEqual(server.VIEWER_OK, ("/api/ping",))
        self.assertEqual(self.client.call("GET", "/api/backup", headers=family)[0], 403)
        for path in ("/", "/api/export", "/api/v1/devices"):
            self.assertEqual(self.client.call("GET", path, api=path != "/", headers=family)[0], 200, path)
        self.assertEqual(self.client.call("POST", "/api/logout", {}, headers=family)[0], 200)
        self.assertEqual(self.client.call("GET", "/api/state", headers=family)[0], 401)

    def test_state_says_the_role_and_hides_secrets_from_family(self):
        owner = self.signed_in()
        family = self.family(owner)
        state = self.call_json("GET", "/api/state", None, family)[1]
        self.assertEqual(state["role"], "viewer")
        for key in server.VIEWER_HIDDEN:
            self.assertNotIn(key, state)
        self.assertNotIn("family", state)
        self.assertNotIn("two_step", state)
        self.assertEqual(state["devices"][0]["name"], "Living-Room-TV")
        mine = self.call_json("GET", "/api/state", None, owner)[1]
        self.assertEqual((mine["role"], mine["family"], mine["two_step"]), ("owner", True, {"on": False, "left": 0}))
        self.assertIn("alerts", mine)
        self.assertNotIn(b'"role"', server.page_for(self.scanner.snapshot()).encode("utf-8"))   # a saved report has none

    def test_family_password_rules_and_off(self):
        owner = self.signed_in()
        self.assertEqual(self.call_json("POST", "/api/viewer", {"password": GOOD, "current": GOOD}, owner),
                         (400, {"error": "Pick a different password from yours.", "field": "password"}))
        self.assertEqual(self.call_json("POST", "/api/viewer", {}, owner)[0], 400)
        family = self.family(owner)
        sessions = self.call_json("POST", "/api/sessions", {}, owner)[1]["sessions"]
        self.assertEqual(sorted(row["role"] for row in sessions), ["owner", "viewer"])
        self.assertEqual(self.call_json("POST", "/api/viewer", {"off": True}, owner)[0], 200)
        self.assertEqual(self.client.call("GET", "/api/state", headers=family)[0], 401)       # signed out at once
        self.assertEqual(self.client.call("GET", "/api/state", headers=owner)[0], 200)
        self.assertEqual(self.client.call("POST", "/api/login", {"password": FAMILY})[0], 401)
        token, _ = self.auth.tokens.make("Script", "change", 30)
        self.assertEqual(self.client.call("POST", "/api/viewer", {"off": True}, headers={"Authorization": "Bearer " + token})[0], 403)


class TwoStepSignIn(Signed):
    """#39: with two-step verification on, the password alone gives no session."""

    def call_json(self, path, body, headers=None):
        status, answer_headers, raw = self.client.call("POST", path, body, headers=headers)
        return status, answer_headers, json.loads(raw)

    def code(self, secret):
        return auth.totp(base64.b32decode(secret), int(time.time() // auth.TOTP_STEP))

    def turn_on(self, owner):
        status, _, begun = self.call_json("/api/two-step", {"action": "begin", "current": GOOD}, owner)
        self.assertEqual(status, 200)
        self.assertRegex(begun["uri"], r"^otpauth://totp/ClarityNet:[^?]+\?secret=" + begun["secret"] + "&issuer=ClarityNet&algorithm=SHA1&digits=6&period=30$")
        status, _, wrong = self.call_json("/api/two-step", {"action": "confirm", "code": "abc"}, owner)
        self.assertEqual((status, wrong), (400, {"error": "That code is not right.", "field": "code"}))
        status, _, done = self.call_json("/api/two-step", {"action": "confirm", "code": self.code(begun["secret"])}, owner)
        self.assertEqual((status, len(done["recovery"])), (200, 10))
        return begun["secret"], done["recovery"]

    def test_password_then_code(self):
        secret, codes = self.turn_on(self.signed_in())
        status, headers, answer = self.call_json("/api/login", {"password": GOOD})
        self.assertEqual((status, answer["need"]), (200, "code"))
        self.assertNotIn("Set-Cookie", headers)                                  # a right password alone: no session
        status, headers, answer = self.call_json("/api/login/code", {"pending": answer["pending"], "code": "12x"})
        self.assertEqual((status, answer["field"]), (401, "code"))
        self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(self.call_json("/api/login/code", {"pending": "made-up", "code": "123456"})[2]["field"], "pending")
        self.assertEqual(self.client.call("POST", "/api/login/code", {"pending": "x"})[0], 400)
        pending = self.call_json("/api/login", {"password": GOOD})[2]["pending"]
        status, headers, answer = self.call_json("/api/login/code", {"pending": pending, "recovery": codes[0]})
        self.assertEqual((status, answer), (200, {"ok": True}))
        cookie = {"Cookie": headers["Set-Cookie"].split(";")[0]}
        state = json.loads(self.client.call("GET", "/api/state", headers=cookie)[2])
        self.assertEqual(state["two_step"], {"on": True, "left": 9})
        self.assertEqual(self.call_json("/api/two-step", {"action": "off", "password": "wrong password here"}, cookie)[0], 400)
        self.assertEqual(self.call_json("/api/two-step", {"action": "off", "password": GOOD}, cookie)[0], 200)
        self.assertEqual(self.call_json("/api/login", {"password": GOOD})[2], {"ok": True})

    def test_codes_never_reach_the_log(self):
        with mock.patch.object(server, "log") as server_log:
            secret, codes = self.turn_on(self.signed_in())
            pending = self.call_json("/api/login", {"password": GOOD})[2]["pending"]
            self.call_json("/api/login/code", {"pending": pending, "code": "000000"})
        written = repr(auth.log.call_args_list) + repr(server_log.call_args_list) + (support.SANDBOX / f"signin-{self.id()}" / "security.json").read_text(encoding="utf-8")
        for secret_text in (secret, pending, *codes, *(c.replace("-", "") for c in codes)):
            self.assertNotIn(secret_text, written)


TLS_FILES = Path(__file__).with_name("tls")


def der(name):
    """A test certificate's bytes, as the server sends it in the handshake."""
    text = (TLS_FILES / name).read_text(encoding="utf-8")
    return ssl.PEM_cert_to_DER_cert(text[text.index("-----BEGIN"):])


def trusting():
    """TLS settings of a client that trusts the test certificate "a" (made for localhost and 127.0.0.1)."""
    return ssl.create_default_context(cafile=str(TLS_FILES / "a-cert.pem"))


def any_certificate():
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return context


class Https(unittest.TestCase):
    """#36: HTTPS with the owner's certificate (test certificates in tests/tls, made once with openssl)."""

    def start(self, proxies=(), names=()):
        for patcher in (mock.patch.object(auth, "SCRYPT", (2 ** 10, 8, 1)), mock.patch.object(auth, "log"), mock.patch.object(server, "log")):
            patcher.start()
            self.addCleanup(patcher.stop)
        folder = support.SANDBOX / f"tls-{self.id()}"
        folder.mkdir(parents=True, exist_ok=True)
        self.cert, self.key = folder / "cert.pem", folder / "key.pem"
        shutil.copy(TLS_FILES / "a-cert.pem", self.cert)
        shutil.copy(TLS_FILES / "a-key.pem", self.key)
        self.auth = Auth(None)
        self.dashboard = DashboardServer(0, Scanner(store=Store(None), server=True), key="local-key", auth=self.auth,
                                         tls=(str(self.cert), str(self.key)), proxies=proxies, names=names)
        threading.Thread(target=self.dashboard.serve_forever, daemon=True).start()
        self.addCleanup(self.dashboard.server_close)
        self.addCleanup(self.dashboard.shutdown)
        self.port = self.dashboard.server_address[1]
        return Client(self.port, trusting())

    def served(self):
        """The certificate the server sends to a new connection."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as raw:
            with any_certificate().wrap_socket(raw, server_hostname="localhost") as tls:
                return tls.getpeercert(binary_form=True)

    def test_https_works_and_plain_http_fails(self):
        client = self.start()
        status, headers, page = client.call("GET", "/", api=False)
        self.assertEqual(status, 200)
        self.assertIn(b'"plain": false', page)                                   # encrypted: no "Not encrypted" line
        self.assertNotIn("Strict-Transport-Security", headers)                  # no HSTS (a certificate may go away)
        self.assertEqual(headers["Cross-Origin-Opener-Policy"], "same-origin")
        with self.assertRaises((OSError, http.client.HTTPException)):
            Client(self.port).call("GET", "/healthz", api=False)
        self.assertEqual(client.call("GET", "/healthz", api=False)[0], 200)      # the server still answers
        self.assertTrue(all(url.startswith("https://") for url in self.dashboard.urls()))

    def test_tls_1_1_is_refused(self):
        self.start()
        old = any_certificate()
        with contextlib.suppress(ValueError, ssl.SSLError):                    # some OpenSSL builds won't even offer it
            old.set_ciphers("DEFAULT:@SECLEVEL=0")
            old.minimum_version = ssl.TLSVersion.TLSv1
        old.maximum_version = ssl.TLSVersion.TLSv1_1
        with self.assertRaises(OSError):
            Client(self.port, old).call("GET", "/healthz", api=False)
        modern = any_certificate()
        modern.minimum_version = modern.maximum_version = ssl.TLSVersion.TLSv1_2
        self.assertEqual(Client(self.port, modern).call("GET", "/healthz", api=False)[0], 200)

    def test_https_cookie_is_host_prefixed_and_secure(self):
        client = self.start()
        status, headers, _ = client.call("POST", "/api/setup", {"password": GOOD})
        self.assertEqual(status, 200)
        self.assertRegex(headers["Set-Cookie"], r"^__Host-claritynet_sid=[\w-]{43}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000$")
        token = headers["Set-Cookie"].split(";")[0].split("=", 1)[1]
        self.assertEqual(client.call("GET", "/api/state", headers={"Cookie": f"__Host-claritynet_sid={token}"})[0], 200)
        self.assertEqual(client.call("GET", "/api/state", headers={"Cookie": f"claritynet_sid={token}"})[0], 401)

    def test_replaced_certificate_files_are_used_without_a_restart(self):
        self.start()
        self.assertEqual(self.served(), der("a-cert.pem"))
        shutil.copy(TLS_FILES / "b-cert.pem", self.cert)                         # a renewal: the new certificate first ...
        os.utime(self.cert, ns=(time.time_ns(), time.time_ns() + 10 ** 9))
        self.dashboard.tls_looked -= server.TLS_LOOK_EVERY
        self.assertEqual(self.served(), der("a-cert.pem"))                       # ... with the old key: the old one stays
        server.log.assert_called_once_with("WARN", mock.ANY)
        self.assertIn("don't belong together", server.log.call_args[0][1])
        shutil.copy(TLS_FILES / "b-key.pem", self.key)                           # ... then the new key
        os.utime(self.key, ns=(time.time_ns(), time.time_ns() + 2 * 10 ** 9))
        self.assertEqual(self.served(), der("a-cert.pem"))                       # not looked at again yet
        self.dashboard.tls_looked -= server.TLS_LOOK_EVERY
        self.assertEqual(self.served(), der("b-cert.pem"))
        server.log.assert_called_with("INFO", "Certificate loaded again.")
        self.dashboard.reload_tls(force=True)                                    # SIGHUP: at once, even unchanged
        self.assertEqual(server.log.call_count, 3)

    def test_bad_files_stop_the_start(self):
        sandbox = support.SANDBOX / "tls-bad"
        for tls in ((TLS_FILES / "a-cert.pem", TLS_FILES / "b-key.pem"), (TLS_FILES / "a-cert.pem", sandbox / "missing.pem"),
                    (TLS_FILES / "a-key.pem", TLS_FILES / "a-key.pem")):
            with self.assertRaises(server.TlsError, msg=tls):
                DashboardServer(0, Scanner(store=Store(None), server=True), auth=Auth(None), tls=tuple(map(str, tls)))


class TrustedProxy(unittest.TestCase):
    """#36: X-Forwarded-* count only from --trusted-proxy addresses; a proxy on this computer never skips the setup code."""

    def start(self, proxies=(), names=(), password=True):
        for patcher in (mock.patch.object(auth, "SCRYPT", (2 ** 10, 8, 1)), mock.patch.object(auth, "log"), mock.patch.object(server, "log")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.auth = Auth(None)
        if password:
            self.auth.set(GOOD)
        dashboard = DashboardServer(0, Scanner(store=Store(None), server=True), auth=self.auth,
                                    proxies=[ipaddress.ip_network(p) for p in proxies], names=names)
        threading.Thread(target=dashboard.serve_forever, daemon=True).start()
        self.addCleanup(dashboard.server_close)
        self.addCleanup(dashboard.shutdown)
        return Client(dashboard.server_address[1])

    def wrong(self, client, headers, times=5):
        for _ in range(times):
            client.call("POST", "/api/login", {"password": "not the right one at all"}, headers=headers)

    FAKE = {"X-Forwarded-For": "192.168.1.50", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "evil.example"}

    def test_without_trusted_proxy_forwarded_headers_change_nothing(self):
        for proxies in ((), ("10.9.9.9",)):                                     # none, or one at another address
            client = self.start(proxies)
            self.wrong(client, self.FAKE)
            auth.log.assert_called_with("WARN", "Too many wrong tries from 127.0.0.1: it must wait 30 s before the next one.")
            self.assertEqual(self.auth.security.page()[0][0]["address"], "127.0.0.1")
            status, headers, _ = Client(client.port).call("POST", "/api/login", {"password": GOOD}, headers=dict(self.FAKE, **{"X-Forwarded-For": "192.168.1.51"}))
            self.assertEqual(status, 429)                                        # the same address: still waiting
            fresh = self.start(proxies)
            status, headers, _ = fresh.call("POST", "/api/login", {"password": GOOD}, headers=self.FAKE)
            self.assertTrue(headers["Set-Cookie"].startswith("claritynet_sid="), proxies)   # no HTTPS cookie from a header

    def test_trusted_proxy_gives_the_visitor_address_scheme_and_name(self):
        client = self.start(("127.0.0.1",), names=("nas.home",))
        chain = {"X-Forwarded-For": "203.0.113.9, 192.168.1.50", "Host": "127.0.0.1:8765"}    # the left one may be made up
        self.wrong(client, chain)
        auth.log.assert_called_with("WARN", "Too many wrong tries from 192.168.1.50: it must wait 30 s before the next one.")
        self.assertEqual(self.auth.security.page()[0][0]["address"], "192.168.1.50")
        status, headers, _ = client.call("POST", "/api/login", {"password": GOOD}, headers={"X-Forwarded-For": "192.168.1.60", "X-Forwarded-Proto": "https"})
        self.assertTrue(headers["Set-Cookie"].startswith("__Host-claritynet_sid="))      # another visitor: not waiting, HTTPS cookie
        self.assertIn("; Secure;", headers["Set-Cookie"])
        self.assertEqual(client.call("GET", "/", api=False, headers={"X-Forwarded-For": "192.168.1.60", "X-Forwarded-Host": "evil.example"})[0], 400)
        self.assertEqual(client.call("GET", "/", api=False, headers={"X-Forwarded-For": "192.168.1.60", "X-Forwarded-Host": "nas.home"})[0], 200)
        self.assertEqual(client.call("GET", "/", api=False, headers={"X-Forwarded-For": "203.0.113.9"})[0], 403)    # not a home address
        origin = {"X-Forwarded-For": "192.168.1.60", "X-Forwarded-Host": "nas.home:8443", "Origin": "https://nas.home:8443"}
        self.assertEqual(client.call("POST", "/api/login", {"password": GOOD}, headers=origin)[0], 200)   # Origin matches the visitor's name

    def test_a_proxy_on_this_computer_never_skips_the_setup_code(self):
        """A reverse proxy on the server connects from 127.0.0.1 too: only a straight browser on localhost skips the code."""
        client = self.start(password=False, names=("nas.home",))
        straight = client.call("GET", "/", api=False)[2]
        self.assertIn(b'"code": false', straight)
        for headers in ({"X-Forwarded-For": "192.168.1.50"}, {"X-Real-IP": "192.168.1.50"}, {"Host": "nas.home"}):
            self.assertIn(b'"code": true', client.call("GET", "/", api=False, headers=headers)[2], headers)
            status, _, raw = client.call("POST", "/api/setup", {"password": GOOD}, headers=headers)
            self.assertEqual((status, json.loads(raw)["field"]), (400, "code"), headers)
        server.log.assert_called_once_with("WARN", mock.ANY)                    # once: how to trust the proxy
        self.assertIn("--trusted-proxy 127.0.0.1", server.log.call_args[0][1])
        trusted = self.start(("127.0.0.1",), password=False)
        self.assertIn(b'"code": true', trusted.call("GET", "/", api=False)[2])  # a trusted proxy that sends no headers either

    def test_not_encrypted_shows_only_for_plain_http_from_another_device(self):
        client = self.start(("127.0.0.1",))
        self.assertIn(b'"plain": false', client.call("GET", "/", api=False)[2])                       # this computer
        self.assertIn(b'"plain": true', client.call("GET", "/", api=False, headers={"X-Forwarded-For": "192.168.1.50"})[2])
        self.assertIn(b'"plain": false', client.call("GET", "/", api=False, headers={"X-Forwarded-For": "192.168.1.50", "X-Forwarded-Proto": "https"})[2])


class HomeAssistant(unittest.TestCase):
    """#49: Home Assistant's panel (ingress) counts as the owner only from the Supervisor's address, under its path."""

    PANEL = {"X-Ingress-Path": "/api/hassio_ingress/Tk_9-x", "Host": "homeassistant.local:8123"}

    def start(self, ingress="127.0.0.1", password=True, mqtt=None):
        for patcher in (mock.patch.object(auth, "SCRYPT", (2 ** 10, 8, 1)), mock.patch.object(auth, "log"), mock.patch.object(server, "log")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.auth = Auth(None)
        if password:
            self.auth.set(GOOD)
        self.scanner = Scanner(store=mqtt.store if mqtt else Store(None), server=True, mqtt=mqtt)
        dashboard = DashboardServer(0, self.scanner, auth=self.auth, ingress=ingress)
        threading.Thread(target=dashboard.serve_forever, daemon=True).start()
        self.addCleanup(dashboard.server_close)
        self.addCleanup(dashboard.shutdown)
        return dashboard, Client(dashboard.server_address[1])

    def test_the_page_under_the_panel_path(self):
        page = server.page_for(base="/api/hassio_ingress/abc")
        self.assertIn('const BASE = "/api/hassio_ingress/abc";', page)
        self.assertNotIn('rel="manifest"', page)                                    # the home screen is Home Assistant's there
        straight = server.page_for()
        self.assertIn('const BASE = "";', straight)
        self.assertIn('rel="manifest"', straight)
        self.assertIn('const BASE = /*BASE*/"";', server.page_for_auth("signin"))   # the sign-in page never runs in the panel

    def test_panel_requests_from_the_supervisor_count_as_the_owner(self):
        _, client = self.start()
        status, headers, raw = client.call("GET", "/", api=False, headers=self.PANEL)   # any name: Home Assistant's
        self.assertEqual(status, 200)
        self.assertIn(b'const BASE = "/api/hassio_ingress/Tk_9-x";', raw)
        self.assertEqual(headers["X-Frame-Options"], "SAMEORIGIN")                     # shown in Home Assistant's frame
        self.assertIn("frame-ancestors 'self'", headers["Content-Security-Policy"])
        self.assertNotIn("Set-Cookie", headers)
        status, headers, raw = client.call("GET", "/api/state", headers=self.PANEL)
        state = json.loads(raw)
        self.assertEqual((status, state["role"], state["ingress"], state["password"]), (200, "owner", True, True))
        origin = dict(self.PANEL, Origin="https://ha.example.com", **{"X-Forwarded-Host": "ha.example.com"})
        self.assertEqual(client.call("POST", "/api/settings", {"gone": 20}, headers=origin)[0], 200)
        self.assertEqual(self.scanner.store.settings["gone"], 20)
        self.assertEqual(client.call("POST", "/api/settings", {"gone": 30}, headers=dict(self.PANEL, Origin="https://evil.example"))[0], 403)
        self.assertEqual(client.call("POST", "/api/settings", {"gone": 30}, headers=dict(self.PANEL, Origin="http://homeassistant.local:8123"))[0], 200)

    def test_the_same_address_without_the_panel_header_signs_in_as_usual(self):
        _, client = self.start()
        status, headers, raw = client.call("GET", "/", api=False)
        self.assertEqual((status, headers["X-Frame-Options"]), (200, "DENY"))
        self.assertIn(b'"kind": "signin"', raw)
        self.assertEqual(client.call("GET", "/api/state")[0], 401)
        self.assertEqual(client.call("GET", "/", api=False, headers={"Host": "homeassistant.local:8123"})[0], 400)

    def test_a_panel_header_from_elsewhere_is_not_trusted(self):
        for ingress, headers in (("10.9.9.9", self.PANEL), ("127.0.0.1", dict(self.PANEL, **{"X-Ingress-Path": '/x"><script>'})),
                                 ("127.0.0.1", dict(self.PANEL, **{"X-Ingress-Path": "relative/path"}))):
            _, client = self.start(ingress)
            local = dict(headers, Host="127.0.0.1")
            status, answer_headers, raw = client.call("GET", "/", api=False, headers=local)
            self.assertIn(b'"kind": "signin"', raw, (ingress, headers))
            self.assertEqual(answer_headers["X-Frame-Options"], "DENY")
            self.assertEqual(client.call("GET", "/api/state", headers=local)[0], 401)
            self.assertEqual(client.call("GET", "/", api=False, headers=headers)[0], 400)      # nor any name
        desktop = DashboardServer(0, Scanner(store=Store(None)), ingress="127.0.0.1")
        desktop.server_close()
        self.assertIsNone(desktop.ingress)                                                  # never without sign-in

    def test_the_panel_sets_the_password_for_the_port(self):
        _, client = self.start(password=False)
        self.assertIs(json.loads(client.call("GET", "/api/state", headers=self.PANEL)[2])["password"], False)
        status, _, raw = client.call("POST", "/api/password", {"new": "short"}, headers=self.PANEL)
        self.assertEqual((status, json.loads(raw)["field"]), (400, "password"))       # the page shows it under the new one
        status, headers, _ = client.call("POST", "/api/password", {"new": GOOD}, headers=self.PANEL)
        self.assertEqual(status, 200)
        self.assertNotIn("Set-Cookie", headers)
        self.assertFalse(self.auth.needed())
        entry = self.auth.security.page()[0][0]
        self.assertEqual((entry["event"], entry["who"]), ("setup", "Home Assistant"))
        self.assertEqual(client.call("POST", "/api/password", {"new": GOOD + "x"}, headers=self.PANEL)[0], 400)   # now: the current one too
        self.assertIn(b'"kind": "signin"', client.call("GET", "/", api=False)[2])          # the port asks for it
        status, headers, _ = client.call("POST", "/api/password", {"current": GOOD, "new": GOOD + "x"}, headers=self.PANEL)
        self.assertEqual(status, 200)
        self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(self.auth.sessions.public(""), [])                                # no session left over

    def test_the_panel_asks_the_password_again_only_when_there_is_one(self):
        body = {"name": "Prometheus", "rights": "read", "days": 365}
        _, client = self.start(password=False)                                              # Home Assistant signed the owner in
        self.assertEqual(client.call("POST", "/api/tokens/new", body, headers=self.PANEL)[0], 200)
        _, client = self.start()
        status, _, raw = client.call("POST", "/api/tokens/new", body, headers=self.PANEL)
        self.assertEqual((status, json.loads(raw)["field"]), (400, "current"))
        self.assertEqual(client.call("POST", "/api/tokens/new", dict(body, current=GOOD), headers=self.PANEL)[0], 200)

    def test_changes_reach_home_assistant_at_once(self):
        shared = mock.Mock(store=Store(None), **{"state.return_value": {}})
        _, client = self.start(mqtt=shared)
        self.scanner.finished = time.time()                                                 # a scan worked
        self.assertEqual(client.call("POST", "/api/device", {"key": NAS, "watch": True}, headers=self.PANEL)[0], 200)
        shared.sync.assert_called_once()
        client.call("POST", "/api/ping", {"key": NAS}, headers=self.PANEL)                  # changes nothing Home Assistant shows
        shared.sync.assert_called_once()

    def test_home_assistant_mqtt_settings(self):
        _, client = self.start(mqtt=Mqtt(Store(None), Secrets(None)))
        signed = {"Cookie": "claritynet_sid=" + self.auth.login(GOOD, True, "127.0.0.1")[1]}
        status, _, raw = client.call("POST", "/api/integrations", {"action": "save", "mqtt": {"on": True, "host": "mqtt://x"}}, headers=signed)
        self.assertEqual((status, json.loads(raw)["field"]), (400, "host"))
        self.assertEqual(client.call("POST", "/api/integrations", {"action": "nope", "mqtt": {}}, headers=signed)[0], 400)
        status, _, raw = client.call("POST", "/api/integrations", {"action": "save", "mqtt": {"host": "core-mosquitto", "user": "ha", "password": "pw"}}, headers=signed)
        state = json.loads(raw)
        self.assertEqual((status, state["mqtt"]["host"], state["mqtt"]["password"], state["mqtt"]["on"]), (200, "core-mosquitto", "••••", False))
        self.assertNotIn("mqtt", state["settings"])
        self.assertEqual(self.auth.security.page()[0][0]["event"], "mqtt")
        self.assertNotIn("core-mosquitto", server.page_for(self.scanner.snapshot()))       # never in a saved report
        self.assertIn("mqtt", server.VIEWER_HIDDEN)


class NetworkAccess(unittest.TestCase):
    """#28: who may connect (source address) and by which name (Host), in server mode and desktop mode."""

    def start(self, server_mode=True, **options):
        scanner = Scanner(store=Store(None), server=server_mode)
        dashboard = DashboardServer(0, scanner, auth=Auth(None) if server_mode else None, **options)
        threading.Thread(target=dashboard.serve_forever, daemon=True).start()
        self.addCleanup(dashboard.server_close)
        self.addCleanup(dashboard.shutdown)
        return dashboard, Client(dashboard.server_address[1])

    def source(self, address):
        """Requests as if from this address (the test client is on 127.0.0.1)."""
        patcher = mock.patch.object(server.Handler, "client_ip", return_value=server.plain_ip(address))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_home_networks_are_answered_others_refused(self):
        dashboard, client = self.start()
        for address in ("192.168.1.23", "10.1.2.3", "172.20.0.5", "100.101.102.103", "fe80::1", "fd12::5", "::ffff:192.168.1.9"):
            self.assertTrue(dashboard.allowed(server.plain_ip(address)), address)
        for address in ("8.8.8.8", "2001:db8::1", "172.32.0.1", "::ffff:8.8.8.8"):
            self.assertFalse(dashboard.allowed(server.plain_ip(address)), address)
        self.source("8.8.8.8")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            for path in ("/", "/healthz", "/api/state"):
                status, headers, raw = client.call("GET", path)
                self.assertEqual((status, headers["Content-Type"], raw), (403, "text/plain; charset=utf-8", (server.NOT_ALLOWED + "\n").encode()), path)
            self.assertEqual(client.call("POST", "/api/login", {"password": GOOD})[0], 403)
        self.assertEqual(out.getvalue().count("WARN  Refused 8.8.8.8: not on your home network. Start ClarityNet with --allow-from to allow it."), 1)

    def test_a_refused_address_is_logged_once_an_hour(self):
        dashboard, _ = self.start()
        clock = [5000.0]
        with mock.patch.object(server.time, "monotonic", side_effect=lambda: clock[0]), contextlib.redirect_stdout(io.StringIO()) as out:
            for step in (0, 10, 3000, 600, 1):
                clock[0] += step
                dashboard.refused(server.plain_ip("8.8.8.8"))
            dashboard.refused(server.plain_ip("1.1.1.1"))
        self.assertEqual((out.getvalue().count("Refused 8.8.8.8"), out.getvalue().count("Refused 1.1.1.1")), (2, 1))

    def test_allow_from_replaces_the_list_and_loopback_always_works(self):
        dashboard, client = self.start(allow=[ipaddress.ip_network("192.168.1.0/24")])
        self.assertEqual([dashboard.allowed(server.plain_ip(a)) for a in ("192.168.1.9", "192.168.2.9", "10.0.0.1", "127.0.0.1", "::1")],
                         [True, False, False, True, True])
        self.assertEqual(client.call("GET", "/healthz", api=False)[0], 200)                    # local checks still work

    def test_host_names(self):
        dashboard, client = self.start(names=("nas.home",))
        me = socket.gethostname().lower()
        for host in ("localhost", "LOCALHOST:8765", "127.0.0.1:1", "[::1]:8765", "nas.home", "nas.home.:8765", me, me.split(".")[0] + ".local"):
            self.assertEqual(client.call("GET", "/", api=False, headers={"Host": host})[0], 200, host)
        for host in ("evil.example", "nas.home.evil.example", "192.168.1.23", "", "[fe80::1%25eth0]"):
            status, _, raw = client.call("GET", "/", api=False, headers={"Host": host})
            self.assertEqual((status, raw.decode().strip()), (400, server.UNKNOWN_HOST), host)

    def test_the_address_the_browser_used_is_known(self):
        dashboard, client = self.start()
        with mock.patch.object(socket.socket, "getsockname", return_value=("::ffff:192.168.1.20", 8765, 0, 0)):
            status, headers, _ = client.call("GET", "/healthz", api=False, headers={"Host": "192.168.1.20:8765"})
        self.assertEqual(status, 200)
        self.assertNotIn("Cross-Origin-Opener-Policy", headers)                 # browsers ignore it on plain http there, with an error
        self.assertIn("Cross-Origin-Opener-Policy", client.call("GET", "/healthz", api=False)[1])

    def test_parsing(self):
        self.assertEqual([str(server.plain_ip(a)) for a in ("::ffff:10.0.0.2", "fe80::1%eth0", "192.168.1.5")], ["10.0.0.2", "fe80::1", "192.168.1.5"])
        self.assertIsNone(server.plain_ip("nas"))
        self.assertEqual([server.host_name(h) for h in ("NAS.Home.:8765", "[FE80::1%25eth0]:80", "[::ffff:192.168.1.2]", "pi", None)],
                         ["nas.home", "fe80::1", "192.168.1.2", "pi", ""])

    def test_never_on_the_network_without_sign_in(self):
        with self.assertRaisesRegex(ValueError, "without sign-in"):
            DashboardServer(0, Scanner(store=Store(None), server=True), listen="0.0.0.0")

    def test_addresses_to_open(self):
        dashboard, _ = self.start(names=("nas.home",))
        port = dashboard.server_address[1]
        self.assertEqual(dashboard.urls(), [f"http://nas.home:{port}", f"http://127.0.0.1:{port}"])
        dashboard.listen = "0.0.0.0"                                            # as if on every address (no firewall question here)
        with mock.patch.object(server, "local_addresses", return_value=["192.168.1.20", "172.17.0.1"]), \
                mock.patch.object(server.socket, "gethostname", return_value="RaspberryPi.lan"):
            self.assertEqual(dashboard.urls(), [f"http://nas.home:{port}", f"http://192.168.1.20:{port}", f"http://172.17.0.1:{port}", f"http://raspberrypi.local:{port}"])

    def test_ipv6(self):
        try:
            dashboard, client = self.start(listen="::1")
        except OSError:
            self.skipTest("no IPv6 here")
        conn = http.client.HTTPConnection("::1", dashboard.server_address[1], timeout=10)
        self.addCleanup(conn.close)
        conn.request("GET", "/healthz")
        self.assertEqual(conn.getresponse().status, 200)                        # Host: [::1]:port

    def test_desktop_mode_answers_only_this_computer(self):
        dashboard, client = self.start(server_mode=False)
        self.assertEqual(dashboard.allow, ())
        self.source("192.168.1.23")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(client.call("GET", "/", api=False)[0], 403)


class DesktopHasNoSignIn(unittest.TestCase):
    def test_sign_in_routes_are_not_there(self):
        dashboard, port, _ = serve(Scanner(store=Store(None)))
        self.addCleanup(dashboard.server_close)
        self.addCleanup(dashboard.shutdown)
        for path in server.OWNER:
            self.assertEqual(Client(port).call("POST", path, {"password": GOOD})[0], 404, path)
        self.assertIn(b"const SNAPSHOT = null;", Client(port).call("GET", "/", api=False)[2])


class AuthPage(unittest.TestCase):
    def test_setup_page_is_whole_and_offline(self):
        page = server.page_for_auth("setup", True)
        for left in ("/*AUTH_CSS*/", "/*AUTH_JS*/", "/*AUTH*/null", "/*WORDS*/[]", "googleapis"):
            self.assertNotIn(left, page)
        self.assertIn("font/woff2;base64,", page)
        words = server.words()
        self.assertEqual(len(words), 1295)                                       # EFF short list 1 without "yo-yo"
        self.assertGreater(4 * math.log2(len(words)), 41)                        # 4 words: over 41 bits
        self.assertTrue(all(re.fullmatch(r"[a-z]{3,5}", w) for w in words))    # no dash; 4 words and 3 dashes: never under 15
        self.assertGreaterEqual(4 * 3 + 3, auth.SHORTEST)
        self.assertEqual(len(set(words)), len(words))
        for name in ("auth.html", "auth.css", "auth.js", "signin.js"):
            self.assertIn("SPDX-License-Identifier: Apache-2.0", server.read_web(name), name)
        self.assertIn("SPDX-License-Identifier: CC-BY-3.0", server.read_web("words.txt"))     # credited in NOTICE

    def test_sign_in_page_has_no_words(self):
        page = server.page_for_auth("signin")
        self.assertIn("const WORDS = /*WORDS*/[];", page)


class Updates(unittest.TestCase):
    """The update route and state, with the demo's made-up update (nothing is downloaded)."""

    @classmethod
    def setUpClass(cls):
        from claritynet.update import Updater
        store = Store(None)
        cls.updater = Updater(store, demo=True)
        cls.scanner = Scanner(demo=True, store=store, updater=cls.updater)
        with mock.patch.object(scanner_mod.time, "sleep"):
            cls.scanner.run()
        cls.dashboard, port, _ = serve(cls.scanner)
        cls.client = Client(port)

    @classmethod
    def tearDownClass(cls):
        cls.dashboard.shutdown()
        cls.dashboard.server_close()

    def test_state_carries_the_update_but_saved_reports_do_not(self):
        status, state = self.client.post("/api/update", {"action": "seen"})
        self.assertEqual(status, 200)
        self.assertEqual(state["update"]["latest"]["version"], "1.2.0")
        status, _, report = self.client.call("GET", "/api/export")
        self.assertEqual(status, 200)
        baked = json.loads(re.search(rb"const SNAPSHOT = (.*?);     //", report).group(1))
        self.assertNotIn("update", baked)
        self.assertEqual(baked["version"], state["version"])

    def test_a_page_asking_for_the_state_counts_as_someone_looking(self):
        self.updater.last_view = 0
        self.client.call("GET", "/api/state")
        self.assertGreater(self.updater.last_view, 0)

    def test_check_later_and_bad_actions(self):
        with mock.patch.object(self.updater, "check") as check:
            self.assertEqual(self.client.post("/api/update", {"action": "check"})[0], 200)
        check.assert_called_once_with(manual=True)
        status, state = self.client.post("/api/update", {"action": "later", "for": "1h"})
        self.assertEqual((status, state["update"]["later"]["version"]), (200, "1.2.0"))
        self.assertEqual(state["update"]["notice"], None)
        self.assertEqual(self.client.post("/api/update", {"action": "nothing"}), (400, {"error": server.Handler.UNREADABLE}))
        self.assertEqual(self.client.post("/api/update", {"action": "later", "for": "never"})[1],
                         {"error": "That choice isn't available for this update."})

    def test_automatic_updates_switch(self):
        status, state = self.client.post("/api/settings", {"updates": False})
        self.assertEqual((status, state["update"]["auto"]), (200, False))
        self.client.post("/api/settings", {"updates": True})

    def test_limited_data_on_a_network(self):
        net = self.scanner.store.current
        status, state = self.client.post("/api/network", {"id": net, "limited": True})
        self.assertEqual((status, state["update"]["limited"]), (200, True))
        self.assertEqual(self.client.post("/api/network", {"id": net, "limited": "yes"})[0], 400)
        self.client.post("/api/network", {"id": net, "limited": None})

    def test_no_updater_no_route(self):
        plain = Scanner(demo=True, store=Store(None))
        self.assertNotIn("update", plain.snapshot())

if __name__ == "__main__":
    unittest.main()
