# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""server.py: the page, every API route and its checks, unchanged-state polling and the terminal list."""

import contextlib
import http.client
import io
import ipaddress
import json
import re
import socket
import threading
import time
import unittest
from unittest import mock

import support
from claritynet import auth
from claritynet import scanner as scanner_mod
from claritynet import server
from claritynet import log as log_mod
from claritynet.alerts import Alerts
from claritynet.auth import Auth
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
    def __init__(self, port):
        self.port = port

    def call(self, method, path, body=None, api=True, headers=None):
        """(status, headers, raw body). `body` may be a dict (sent as JSON) or bytes."""
        sent = {"X-ClarityNet": "1"} if api else {}
        sent.update(headers or {})
        data = json.dumps(body).encode("utf-8") if isinstance(body, dict) else body
        if data is not None:
            sent["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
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
        check.assert_called_once_with([NAS])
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
        with mock.patch.object(server, "desktop_notify") as notify:
            self.assertEqual(self.client.post("/api/settings", {"every": 0})[0], 400)
            self.assertEqual(self.client.post("/api/settings", {"every": 900, "notify": True})[0], 200)
        notify.assert_not_called()
        self.assertEqual(self.scanner.store.settings["every"], 900)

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


class Places(unittest.TestCase):
    """/api/places: alert places added, tested, changed and removed; secrets never leave the server."""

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
            status, raw = self.client.call("POST", "/api/places", {"action": "add", "kind": "webhook", "name": "Hub",
                                                                   "url": self.fake.url + "/hook/secret-path", "secret": "hmac-key-1234"})[::2]
            self.assertEqual(status, 200)
            shown = json.loads(raw)["alerts"]
            self.assertEqual(shown["auto"], "http://192.168.1.20:8765")
            place = shown["places"][0]
            self.assertEqual((place["name"], place["url"], place["secret"], place["site"], place["last"]),
                             ("Hub", "••••path", "••••1234", self.fake.url, None))
            self.assertEqual(self.client.post("/api/places", {"action": "test", "id": place["id"]}), (200, {"ok": True, "text": "Sent"}))
            sent = json.loads(self.fake.got[0]["body"])
            self.assertEqual((sent["event"], sent["link"], self.fake.got[0]["path"]), ("test", "http://192.168.1.20:8765", "/hook/secret-path"))
            status, state = self.client.post("/api/places", {"action": "edit", "id": place["id"], "name": "Home hub"})
            self.assertEqual((status, state["alerts"]["places"][0]["name"]), (200, "Home hub"))
            status, state = self.client.post("/api/places", {"action": "remove", "id": place["id"]})
            self.assertEqual((status, state["alerts"]["places"]), (200, []))
        text = out.getvalue()
        self.assertIn("Alert place added: webhook (127.0.0.1)", text)
        for secret in ("secret-path", "hmac-key-1234", "/hook"):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, raw.decode("utf-8"))

    def test_problems_name_the_field(self):
        self.assertEqual(self.client.post("/api/places", {"action": "add", "kind": "ntfy", "topic": "no spaces"}),
                         (400, {"error": "Type a topic: letters, numbers, - and _ only, at most 64.", "field": "topic"}))
        self.assertEqual(self.client.post("/api/places", {"action": "fly"}), (400, {"error": "That alert place could not be read."}))
        self.assertEqual(self.client.post("/api/places", {"action": "test", "kind": "ntfy", "server": self.fake.url, "topic": "t"}),
                         (200, {"ok": True, "text": "Sent"}))                # a test before saving: what the form holds
        self.scanner.alerts = None
        self.assertEqual(self.client.post("/api/places", {"action": "link", "link": ""})[0], 400)

    def test_secrets_never_in_state_export_or_reports(self):
        self.client.post("/api/places", {"action": "add", "kind": "ntfy", "server": self.fake.url, "topic": "claritynet-private-topic",
                                         "token": "tk_never_shown_7890"})
        self.client.post("/api/places", {"action": "link", "link": "http://nas.home:8765"})
        status, _, state = self.client.call("GET", "/api/state")
        self.assertNotIn("tk_never_shown_7890", state.decode("utf-8"))
        self.assertEqual(json.loads(state)["alerts"]["places"][0]["token"], "••••7890")
        self.assertNotIn("places", json.loads(state)["settings"])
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

    def test_every_detail_width_has_a_grid_rule(self):
        # A saved report has no settings card, so Identity and Activity use c6.
        css = "".join(server.read_web(name) for name in server.CSS_FILES)
        widths = set(re.findall(r"\bc\d{1,2}\b", server.read_web("detail.js")))
        self.assertIn("c6", widths)
        for cls in widths:
            self.assertTrue("." + cls + "{grid-column:" in css, cls)



class SignIn(unittest.TestCase):
    """Server mode with sign-in: setup, then every route needs a session (or the command line's key)."""

    def setUp(self):
        for patcher in (mock.patch.object(auth, "SCRYPT", (2 ** 10, 8, 1)), mock.patch.object(auth, "log")):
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
        """Requests as if from another device at home (the server listens on 127.0.0.1 only until #28)."""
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

    def test_before_setup_only_the_setup_page(self):
        status, headers, page = self.client.call("GET", "/", api=False)
        self.assertEqual((status, headers["Cache-Control"]), (200, "no-store"))
        self.assertIn(b'{"kind": "setup", "code": false}', page)               # from the server itself: no code
        self.assertNotIn(b"SNAPSHOT", page)
        self.assertNotIn(b"Living-Room", page)
        self.assertEqual(self.client.call("GET", "/api/state"), (401, mock.ANY, b'{"error": "Set up first."}'))
        self.remote()
        self.assertIn(b'{"kind": "setup", "code": true}', self.client.call("GET", "/", api=False)[2])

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
        self.assertIn(b'{"kind": "signin", "code": false}', self.client.call("GET", "/", api=False)[2])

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
                with mock.patch.object(self.scanner, "start"), mock.patch.object(server, "download_vendors"):
                    self.assertNotEqual(self.client.call("POST", path, {}, headers=cookie)[0], 401, path)
        for path in ("/api/state", "/api/export"):
            self.assertEqual(self.client.call("GET", path, headers=cookie)[0], 200, path)
        self.assertEqual(self.client.call("POST", "/api/quit", {}, headers=cookie)[0], 403)     # a page never stops a server
        self.assertEqual(self.client.call("GET", "/api/state", headers={"Cookie": "claritynet_sid=made-up"})[0], 401)

    def test_sign_in_page_has_no_device_data(self):
        self.auth.set(GOOD)
        status, _, page = self.client.call("GET", "/", api=False)
        self.assertEqual(status, 200)
        self.assertIn(b'{"kind": "signin", "code": false}', page)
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

    def login(self, agent=""):
        status, headers, _ = self.client.call("POST", "/api/login", {"password": GOOD}, headers={"User-Agent": agent} if agent else None)
        self.assertEqual(status, 200)
        return {"Cookie": headers["Set-Cookie"].split(";")[0]}

    def listed(self, cookie):
        status, _, raw = self.client.call("POST", "/api/sessions", {}, headers=cookie)
        self.assertEqual(status, 200)
        return json.loads(raw)["sessions"]

    PHONE = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"

    def test_sessions_list_shows_devices_never_secrets(self):
        self.auth.set(GOOD)
        laptop, phone = self.login(), self.login(self.PHONE)
        rows = self.listed(laptop)
        self.assertEqual([(r["device"], r["address"], r["current"]) for r in rows],
                         [("Browser on unknown system", "127.0.0.1", True), ("Chrome on Android", "127.0.0.1", False)])
        self.assertEqual(set(rows[0]), {"id", "device", "address", "last", "current"})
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
        self.assertGreaterEqual(len(words), 1296)                                # 4 words: over 41 bits
        self.assertTrue(all(re.fullmatch(r"[a-z]{3,6}", w) for w in words))    # 4 words and 3 dashes: never under 15
        self.assertEqual(len(set(words)), len(words))
        for name in ("auth.html", "auth.css", "auth.js", "signin.js", "words.txt"):
            self.assertIn("SPDX-License-Identifier: Apache-2.0", server.read_web(name), name)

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
        self.assertNotIn(b'"update"', report)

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
